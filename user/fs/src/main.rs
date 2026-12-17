//! The filesystem server (spec section 4): a POSIX-shaped tree of files and
//! directories on a block device, with a write-ahead journal so that no
//! acknowledged write is ever lost.
//!
//! **No global namespace.** Each client sees only its own container, a
//! tree under its own root directory, picked by the badge the Component
//! Manager put on its capability (its component number, the same across
//! its restarts). The root is made on the first change.
//!
//! **Crash-only.** Starting is recovery: mount replays a committed journal
//! transaction left by an instance (or a machine) that stopped before
//! finishing it, then checks that every block and inode is accounted for.
//!
//! **Group commit.** Requests are served one at a time, but answered in
//! groups: the server sets each caller aside (`ReplySave`) and takes the
//! next request already waiting, until none is (or the group is full).
//! Every change of the group goes into one transaction of at most
//! [`JMAX`] blocks, and then:
//!
//! 1. the changed blocks (data, directory, indirect, inode, bitmap) are
//!    written to the journal area, then a flush;
//! 2. the journal header, naming their home blocks and holding a checksum
//!    over them, is written, then a flush. The group is committed: only
//!    now is any of its requests answered (`ReplyTo`, ring completions);
//! 3. the blocks are written home, a flush, and the header is cleared.
//!
//! So clients calling at once share two flushes, not two each. A request
//! sees the changes of those before it in its group: reading a block the
//! group changed reads its buffer, not the disk. A crash before step 2
//! completes leaves no valid header (the checksum fails or it is the
//! cleared one), and nothing in the group was acknowledged; its callers
//! learn the server restarted, and call again. A crash after it replays at
//! the next mount.
//!
//! A request that fails changes nothing: every check comes before the
//! first change, but for running out of space. So a request that may
//! change something starts a group of its own when fewer than eight
//! blocks or two inodes are free; failing half-way, it reloads the inodes
//! and bitmap from the disk, which outside a group holds the latest
//! state. Block calls the driver fails with `PeerRestarted` (it was
//! restarted) are retried.
//!
//! Disk layout, in 4 KiB blocks: 0 superblock, 1 journal header, 2-49
//! journal blocks, 50-81 inodes (2048 of 64 bytes; 0 is never used),
//! 82-89 the block bitmap, then data. An unformatted disk is formatted at
//! mount. Each bitmap block covers a group of 32768 blocks (128 MiB), so
//! a disk may be up to 1 GiB. A file's blocks are taken from the group
//! its inode number picks (the number modulo the groups), the lowest free
//! one first, and from the next group when that one is full: so a file's
//! blocks lie together, and files are spread over the disk.
//!
//! Symbolic links (`fs::SYMLINK`) are inodes of their own kind whose one
//! data block holds the target. A path is walked one component at a time
//! from the container's root; meeting a link, the walker splices its
//! target in front of the rest of the path and goes on, from the root for
//! an absolute target, at most `fs::MAX_LINKS` times. `..` (allowed only
//! in targets) goes to the parent, and stays at the root.
//!
//! Inode: container (u16), kind (u8), flags (u8: 1 = root), generation
//! (u32), size (u64), parent (u32), 4 spare bytes, 9 direct blocks and one
//! indirect block (u32 each). A handle is `inode | generation << 32`, so a
//! handle to a removed file never reaches the inode's next owner.
//! Directory entry, 64 bytes: inode (u32), kind (u8), name length (u8),
//! name.
//!
//! **Rings.** A client may also submit requests through a ring (spec
//! section 3, Tier 2): a page of submission and completion queues and data
//! pages, shared with this server ([`fs::ring`]). The server takes
//! submissions while there are any, and sleeps only after saying so in
//! the ring's flags; a client that submits then rings its doorbell, a
//! notification bound to this server's thread, so one `Recv` waits for
//! both calls and doorbells. A completion is posted only once the change
//! is committed, and the client's completion notification is signalled
//! only if it said it sleeps. The ring pages belong to the manager, not
//! the client, so a client restarting cannot unmap them from under this
//! server.
//!
//! Slots: 0 the `block` service, 1 the `fs` endpoint (receive), 2 untyped
//! memory, 3 where a client's frame arrives.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::interfaces::fs::ring;
use superior_objects::interfaces::{Status, block, fs, record};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const BLOCK_EP: u64 = 0;
const SERVICE: u64 = 1;
const UNTYPED: u64 = 2;
const LENT: u64 = 3;
/// Sentinel, if the manifest gives it (`manages record`).
const RECORD: u64 = 4;
/// Buffers, one frame each, mapped at `BUF_VA + 4096 * (slot - BUF0)`.
const BUF0: u64 = 8;
const B_HDR: u64 = BUF0;
const B_INODES: u64 = BUF0 + 1; // INODE_BLOCKS of them
const B_BITMAP: u64 = B_INODES + INODE_BLOCKS; // BITMAP_BLOCKS of them
/// Replay, format and the mount check (BITMAP_BLOCKS of them: the
/// blocks the check has seen).
const B_SCRATCH: u64 = B_BITMAP + BITMAP_BLOCKS;
/// Directory blocks read while looking names up.
const B_LOOK: u64 = B_SCRATCH + BITMAP_BLOCKS;
/// Indirect blocks read to map a file block.
const B_IND: u64 = B_LOOK + 1;
/// File data on its way to a client, or from one.
const B_DATA: u64 = B_IND + 1;
/// The path(s) of the request.
const B_PATH: u64 = B_DATA + 1;
/// Paths being walked, with link targets spliced in (two: a rename walks
/// both of its paths).
const B_WALK: u64 = B_PATH + 1;
const B_WALK2: u64 = B_WALK + 1;
/// A link's target, read while walking.
const B_LINK: u64 = B_WALK2 + 1;
/// Blocks a group changes that have no buffer of their own.
const B_TX: u64 = B_LINK + 1;
const NTX: u64 = 40;
/// At most what one request changes: journal blocks, and buffers. A group
/// closes before a request that might not fit.
const PER_OP: usize = 11 + BITMAP_BLOCKS as usize;
const PER_OP_BUFS: u64 = 6;
/// Requests in a group at most (calls set aside, ring submissions).
const MAX_PEND: usize = 16;
/// The blocks more than one file holds (`fs::CLONE`): `(block, others)`
/// pairs of u32s. It is not on the disk: a mount counts it again.
const B_SHARE: u64 = B_TX + NTX;
const SHARE_PAGES: u64 = 4;
const MAX_SHARED: usize = SHARE_PAGES as usize * 4096 / 8;
/// While counting: the blocks some file holds.
const B_FILES: u64 = B_SHARE + SHARE_PAGES;
const BUFS: u64 = B_FILES + BITMAP_BLOCKS - BUF0;
const BUF_VA: u64 = USER_BASE + 0x4000_0000;
const LENT_VA: u64 = USER_BASE + 0x5000_0000;

/// Rings, one per client container at most.
const MAX_RINGS: usize = 4;
/// Each ring's pages, `ring::PAGES` slots per ring.
const RING_PAGES: u64 = BUF0 + BUFS;
/// Each ring's completion notification.
const RING_NTFN: u64 = RING_PAGES + MAX_RINGS as u64 * ring::PAGES;
/// The doorbell: a notification bound to this thread.
const DOORBELL: u64 = RING_NTFN + MAX_RINGS as u64;
/// A capability being granted in a reply.
const MINT: u64 = DOORBELL + 1;
/// Each lease's capability, which the lent one is copied from, so that
/// ending the lease takes back every copy.
const LEASE_SLOTS: u64 = MINT + 1;
const MAX_LEASES: usize = 16;
/// Of those, one lender's at a time: no component can take them all.
const MAX_PER_LENDER: usize = 4;
/// The bit of a leased capability's badge (a client's is its component
/// number); below it, which lease (bits 0 to 7) and a number no earlier
/// lease in that place had.
const LEASE_BIT: u64 = 1 << 48;
/// Ring `r`'s pages are mapped at `RING_VA + r * RING_STRIDE`.
const RING_VA: u64 = USER_BASE + 0x7000_0000;
const RING_STRIDE: u64 = 0x10_0000;
// Rights masks.
const READ: u64 = 1;
const WRITE: u64 = 2;
const GRANT: u64 = 4;
const GRANT_REPLY: u64 = 8;
const ALL: u64 = 0x1f;

// Disk layout, in blocks.
const SUPER: u64 = 0;
const JHDR: u64 = 1;
const JDATA: u64 = 2;
const JMAX: usize = 48;
const INODES: u64 = JDATA + JMAX as u64;
const INODE_BLOCKS: u64 = 128;
const BITMAP: u64 = INODES + INODE_BLOCKS;
const BITMAP_BLOCKS: u64 = 8;
const DATA: u64 = BITMAP + BITMAP_BLOCKS;
/// Blocks one bitmap block covers: a group.
const GROUP: u64 = 8 * fs::BLOCK;
const MAX_DISK: u64 = BITMAP_BLOCKS * GROUP;
const INODE_SIZE: u64 = 64;
const NINODES: u64 = INODE_BLOCKS * fs::BLOCK / INODE_SIZE;
/// Inodes in an inode block.
const PER_INODE_BLOCK: u64 = fs::BLOCK / INODE_SIZE;
/// The superblock's word saying how many inode blocks may hold inodes
/// (the rest are all zero, as formatted): only those are read at mount
/// and walked by lookups, so a disk with few files mounts as fast as
/// when there were 32 inode blocks.
const SUPER_INODE_BLOCKS: usize = 16;
const DIRECT: u64 = 9;
const PER_IND: u64 = fs::BLOCK / 4;
const ENTRIES: u64 = fs::BLOCK / fs::ENTRY as u64;

const KIND_FILE: u8 = fs::KIND_FILE as u8;
const KIND_DIR: u8 = fs::KIND_DIR as u8;
const KIND_LINK: u8 = fs::KIND_LINK as u8;
const ROOT: u8 = 1;

const SUPER_MAGIC: u64 = u64::from_le_bytes(*b"SUPFS007");
const JOURNAL_MAGIC: u64 = u64::from_le_bytes(*b"SUPJRNL2");
const FNV: u64 = 0xcbf2_9ce4_8422_2325;

macro_rules! say {
    ($($t:tt)*) => { print_line(format_args!("fs: {}", format_args!($($t)*))) };
}

fn ticks() -> u64 {
    syscall(Syscall::Ticks, 0, [0; 4]).msg[0]
}

/// Stops this instance: the manager restarts it, and mount recovers.
fn crash(why: &str) -> ! {
    say!("cannot go on: {why}; crashing so a new instance recovers");
    // SAFETY: deliberately not: nothing is mapped here, so this faults.
    unsafe { ((USER_BASE + 0x6000_0000) as *const u64).read_volatile() };
    superior_sys::park()
}

fn buf(slot: u64) -> &'static mut [u8] {
    bufs(slot, 1)
}

/// `n` buffers from `slot`, as one: they are mapped one after another.
fn bufs(slot: u64, n: u64) -> &'static mut [u8] {
    // SAFETY: every buffer frame is mapped at its address for good, one
    // after another, and the server is single-threaded.
    unsafe { core::slice::from_raw_parts_mut((BUF_VA + 4096 * (slot - BUF0)) as *mut u8, 4096 * n as usize) }
}

/// The block bitmap, every block of it.
fn bitmap() -> &'static mut [u8] {
    bufs(B_BITMAP, BITMAP_BLOCKS)
}

fn word(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn set_word(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn u32_at(b: &[u8], off: usize) -> u64 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) as u64
}

fn set_u32(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// A block call to the driver, lending buffer `slot`; retried while the
/// driver is being restarted under it.
fn block_call(op: u64, blockno: u64, slot: Option<u64>) {
    let x = CapTransfer {
        grant: slot.map(|s| s as u16),
        accept: None,
    };
    let sectors = fs::BLOCK / block::SECTOR;
    for _ in 0..100 {
        let r = syscall_x(
            Syscall::Call,
            BLOCK_EP,
            [op, blockno * sectors, sectors, 0],
            x,
        );
        if r.status == 0 && r.msg[0] == Status::Ok as u64 {
            return;
        }
        if r.status != Error::PeerRestarted.code() && r.status != 0 {
            break;
        }
        syscall(Syscall::Yield, 0, [0; 4]);
    }
    crash("the block device keeps failing");
}

/// Block `b` into buffer `slot`: from the buffer holding it if the open
/// group changed it, else from the disk.
fn read_block(b: u64, slot: u64) {
    match in_group(b) {
        Some(s) if s != slot => buf(slot).copy_from_slice(buf(s)),
        Some(_) => {}
        None => disk_read(b, slot),
    }
}

/// Block `b` as on the disk (mount, recovery, undoing a failed request).
/// Makes buffer `slot`'s frame and maps it, zeroed.
fn make_buffer(slot: u64) {
    let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, slot, 0]);
    let mapped = syscall(Syscall::FrameMap, slot, [BUF_VA + 4096 * (slot - BUF0), 1, 0, 0]);
    if made.status != 0 || mapped.status != 0 {
        crash("no memory for buffers");
    }
}

fn disk_read(b: u64, slot: u64) {
    block_call(block::READ, b, Some(slot));
}

fn write_block(b: u64, slot: u64) {
    block_call(block::WRITE, b, Some(slot));
}

fn flush() {
    block_call(block::FLUSH, 0, None);
}

/// Maps the client's frame (writable or not); false if it cannot be.
fn map_lent(writable: bool) -> bool {
    syscall(Syscall::FrameMap, LENT, [LENT_VA, writable as u64, 0, 0]).status == 0
}

fn unmap_lent() {
    syscall(Syscall::FrameUnmap, LENT, [0; 4]);
}

fn lent_bytes() -> &'static mut [u8] {
    // SAFETY: called only while the client's frame is mapped at LENT_VA
    // (writable when written).
    unsafe { core::slice::from_raw_parts_mut(LENT_VA as *mut u8, 4096) }
}

/// Where a request's data is: the frame a call lent, or a ring's data
/// pages (a byte range of them).
#[derive(Clone, Copy)]
enum Io {
    None,
    Lent,
    Shared { va: u64, len: usize },
}

impl Io {
    /// The data, mapped; `None` if there is none or it cannot be mapped.
    /// Every call is paired with [`Io::end`].
    fn begin(self, writable: bool) -> Option<&'static mut [u8]> {
        match self {
            Io::None => None,
            Io::Lent => map_lent(writable).then(lent_bytes),
            // SAFETY: a ring's pages stay mapped while it is attached, and
            // the range lies inside its data pages. The client may change
            // them meanwhile; that only garbles its own request.
            Io::Shared { va, len } => {
                Some(unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) })
            }
        }
    }

    fn end(self) {
        if let Io::Lent = self {
            unmap_lent();
        }
    }
}

type R<T> = Result<T, Status>;

fn reply(r: R<[u64; 3]>) -> [u64; 4] {
    match r {
        Ok([a, b, c]) => [Status::Ok as u64, a, b, c],
        Err(s) => [s as u64, 0, 0, 0],
    }
}

/// An inode, in its buffer.
#[derive(Clone, Copy)]
struct Inode {
    ino: u64,
    slot: u64,
    off: usize,
}

impl Inode {
    fn of(ino: u64) -> Inode {
        Inode {
            ino,
            slot: B_INODES + ino * INODE_SIZE / fs::BLOCK,
            off: (ino * INODE_SIZE % fs::BLOCK) as usize,
        }
    }
    fn bytes(&self) -> &'static mut [u8] {
        &mut buf(self.slot)[self.off..self.off + INODE_SIZE as usize]
    }
    fn container(&self) -> u64 {
        u16::from_le_bytes(self.bytes()[0..2].try_into().unwrap()) as u64
    }
    fn kind(&self) -> u8 {
        self.bytes()[2]
    }
    fn is_root(&self) -> bool {
        self.bytes()[3] & ROOT != 0
    }
    fn generation(&self) -> u64 {
        u32_at(self.bytes(), 4)
    }
    fn handle(&self) -> u64 {
        self.ino | self.generation() << 32
    }
    fn size(&self) -> u64 {
        word(self.bytes(), 8)
    }
    fn set_size(&self, n: u64) {
        set_word(self.bytes(), 8, n);
    }
    fn parent(&self) -> u64 {
        u32_at(self.bytes(), 16)
    }
    fn set_parent(&self, p: u64) {
        set_u32(self.bytes(), 16, p);
    }
    /// The double indirect block: `PER_IND` indirect blocks of `PER_IND`
    /// blocks each, after the indirect block's.
    fn dind(&self) -> u64 {
        u32_at(self.bytes(), 20)
    }
    fn set_dind(&self, b: u64) {
        set_u32(self.bytes(), 20, b);
    }
    /// Direct block `i` (`i < DIRECT`), or the indirect block (`DIRECT`).
    fn ptr(&self, i: u64) -> u64 {
        u32_at(self.bytes(), 24 + 4 * i as usize)
    }
    fn set_ptr(&self, i: u64, b: u64) {
        set_u32(self.bytes(), 24 + 4 * i as usize, b);
    }
    fn home(&self) -> u64 {
        INODES + (self.slot - B_INODES)
    }
    fn is_free(&self) -> bool {
        self.kind() == 0
    }
}

/// The blocks the open group changes, (home block, buffer): its
/// transaction, which [`read_block`] reads them from too.
static HOMES: [AtomicU64; JMAX] = [const { AtomicU64::new(0) }; JMAX];
static SLOTS: [AtomicU64; JMAX] = [const { AtomicU64::new(0) }; JMAX];
static COUNT: AtomicUsize = AtomicUsize::new(0);

fn group_len() -> usize {
    COUNT.load(Ordering::Relaxed)
}

fn group() -> impl Iterator<Item = (u64, u64)> {
    (0..group_len()).map(|j| {
        (
            HOMES[j].load(Ordering::Relaxed),
            SLOTS[j].load(Ordering::Relaxed),
        )
    })
}

/// The buffer holding block `home`, if the open group changed it.
fn in_group(home: u64) -> Option<u64> {
    group().find(|&(h, _)| h == home).map(|(_, s)| s)
}

/// The open group's transaction: the blocks are in [`HOMES`] and
/// [`SLOTS`]; this counts its buffers, and every change made.
struct Tx {
    used: u64,
    touched: u64,
}

impl Tx {
    fn new() -> Tx {
        Tx {
            used: 0,
            touched: 0,
        }
    }

    /// Empties the group (committed and home, or undone).
    fn reset(&mut self) {
        COUNT.store(0, Ordering::Relaxed);
        self.used = 0;
    }

    fn add(&mut self, home: u64, slot: u64) {
        self.touched += 1;
        if in_group(home).is_some() {
            return;
        }
        let n = group_len();
        if n == JMAX {
            crash("a group outgrew the journal");
        }
        HOMES[n].store(home, Ordering::Relaxed);
        SLOTS[n].store(slot, Ordering::Relaxed);
        COUNT.store(n + 1, Ordering::Relaxed);
    }

    /// Block `home` in a buffer of the group: zeroed if `fresh`, else as
    /// on the disk (or as the group already changed it).
    fn get(&mut self, home: u64, fresh: bool) -> &'static mut [u8] {
        self.touched += 1;
        if let Some(s) = in_group(home) {
            return buf(s);
        }
        if self.used == NTX {
            crash("a group ran out of buffers");
        }
        let slot = B_TX + self.used;
        self.used += 1;
        if fresh {
            buf(slot).fill(0);
        } else {
            disk_read(home, slot);
        }
        self.add(home, slot);
        buf(slot)
    }

    fn inode(&mut self, n: Inode) {
        self.add(n.home(), n.slot);
    }

    /// The bitmap block covering block `b`.
    fn bitmap(&mut self, b: u64) {
        self.add(BITMAP + b / GROUP, B_BITMAP + b / GROUP);
    }
}

/// A client's path: no `..`, no long names, no NUL.
fn plain(path: &[u8]) -> R<()> {
    let bad = path
        .split(|&c| c == b'/')
        .any(|c| c == b".." || c.len() > fs::MAX_NAME || c.contains(&0));
    if bad { Err(Status::Invalid) } else { Ok(()) }
}

/// The next component of `p` from `at`, skipping `/` and `.`: its range.
fn next_component(p: &[u8], mut at: usize) -> Option<(usize, usize)> {
    loop {
        while at < p.len() && p[at] == b'/' {
            at += 1;
        }
        if at == p.len() {
            return None;
        }
        let end = p[at..].iter().position(|&c| c == b'/').map_or(p.len(), |i| at + i);
        if &p[at..end] != b"." {
            return Some((at, end));
        }
        at = end;
    }
}

/// Where a path leads.
#[derive(Clone, Copy)]
enum Walked {
    /// A directory reached with no last name: the root, or through `..`.
    Dir(Inode),
    /// The last component, in its directory (it may not exist).
    Entry(Inode, &'static [u8]),
}

/// A directory entry found by name: the entry's block and index, and
/// what it names.
#[derive(Clone, Copy)]
struct Found {
    blockno: u64,
    idx: usize,
    ino: u64,
}

/// A request of the open group, to answer once it commits.
#[derive(Clone, Copy)]
enum Pend {
    /// A call, set aside in this place.
    Call(u64),
    /// A ring submission, completed with this tag.
    Ring(usize, u64),
}

/// A directory one client lent (`fs::LEASE`).
#[derive(Clone, Copy)]
struct Lease {
    /// The badge of the capability lent.
    badge: u64,
    owner: u64,
    /// The directory's handle.
    dir: u64,
    /// The tick it is over at.
    until: u64,
    /// The container files may be cloned into (`CLONE`), 0 for none: the
    /// one the manager named in the capability the lease was made through.
    borrower: u64,
}

struct Fs {
    blocks: u64,
    /// Pairs in use in the share table ([`B_SHARE`]).
    nshared: core::cell::Cell<usize>,
    leases: [Option<Lease>; MAX_LEASES],
    /// The last lease's number.
    lent: u64,
    /// While a leased call is served: the directory that is all it sees.
    view: Option<u64>,
    /// Inode blocks that may hold inodes ([`SUPER_INODE_BLOCKS`]).
    ihigh: core::cell::Cell<u64>,
    seq: u64,
    /// The open group's requests and their answers.
    pend: [(Pend, [u64; 4]); MAX_PEND],
    npend: usize,
    /// Of those, each ring's: its submissions taken but not completed.
    ring_pend: [u32; MAX_RINGS],
    /// The ring to look at first, so that each gets its turn.
    next_ring: usize,
    /// Requests answered after a commit, the commits, and the most
    /// requests one commit answered.
    grouped: u64,
    commits: u64,
    largest: usize,
    rings: [Option<Ring>; MAX_RINGS],
    /// Requests taken from rings, doorbells that woke this server, and
    /// completion signals sent.
    ring_ops: u64,
    wakeups: u64,
    signals: u64,
}

/// A client's ring.
#[derive(Clone, Copy)]
struct Ring {
    container: u64,
    /// Pages attached so far.
    attached: u64,
    started: bool,
}

/// A word of a ring's header.
fn hdr(page: u64, off: usize) -> &'static AtomicU32 {
    // SAFETY: the ring page is mapped while the ring is attached, and the
    // offsets are inside it and aligned.
    unsafe { &*((page + off as u64) as *const AtomicU32) }
}

impl Fs {
    fn mount() -> Fs {
        let start = ticks();
        // The inode blocks' buffers are made as they are wanted
        // (`make_inode_buffer`): a restart makes only those of the blocks
        // in use.
        for i in 0..BUFS {
            if !(B_INODES..B_INODES + INODE_BLOCKS).contains(&(BUF0 + i)) {
                make_buffer(BUF0 + i);
            }
        }
        // The disk driver may itself be restarting (killed, say, as this
        // server was): give it up to 2 s to answer before crashing, which
        // counts against this server's restart limit.
        let mut blocks = 0;
        for _ in 0..200 {
            let info = syscall(Syscall::Call, BLOCK_EP, [block::INFO, block::VERSION, 0, 0]);
            blocks = (info.msg[1] * block::SECTOR / fs::BLOCK).min(MAX_DISK);
            if info.status == 0 && blocks > DATA + 8 {
                break;
            }
            blocks = 0;
            superior_sys::sleep(1);
        }
        if blocks == 0 {
            crash("no usable block device");
        }
        let mut f = Fs {
            blocks,
            nshared: core::cell::Cell::new(0),
            ihigh: core::cell::Cell::new(0),
            seq: 0,
            pend: [(Pend::Call(0), [0; 4]); MAX_PEND],
            npend: 0,
            ring_pend: [0; MAX_RINGS],
            next_ring: 0,
            grouped: 0,
            commits: 0,
            largest: 0,
            rings: [None; MAX_RINGS],
            leases: [None; MAX_LEASES],
            lent: 0,
            view: None,
            ring_ops: 0,
            wakeups: 0,
            signals: 0,
        };
        // The doorbell, and each ring's completion notification.
        for slot in (RING_NTFN..RING_NTFN + MAX_RINGS as u64).chain([DOORBELL]) {
            let made = syscall(
                Syscall::Retype,
                UNTYPED,
                [ObjectType::Notification as u64, 0, slot, 0],
            );
            if made.status != 0 {
                crash("no memory for notifications");
            }
        }
        if syscall(Syscall::NotificationBind, DOORBELL, [0; 4]).status != 0 {
            crash("cannot bind the doorbell");
        }
        disk_read(SUPER, B_SCRATCH);
        if word(buf(B_SCRATCH), 0) != SUPER_MAGIC {
            f.format();
        }
        disk_read(SUPER, B_SCRATCH);
        f.ihigh.set(word(buf(B_SCRATCH), SUPER_INODE_BLOCKS).min(INODE_BLOCKS));
        for k in 0..f.ihigh.get() {
            make_buffer(B_INODES + k);
        }
        let replayed = f.replay();
        f.reload();
        f.count_shares();
        say!(
            "mounted in {} ticks: {} blocks{}",
            ticks() - start,
            f.blocks,
            match replayed {
                0 => "; journal clean",
                _ => "; replayed a committed transaction",
            }
        );
        f.check();
        f
    }

    /// Reads the inodes and the bitmap from the disk, dropping changes
    /// not committed.
    fn reload(&self) {
        for i in 0..self.ihigh.get() {
            disk_read(INODES + i, B_INODES + i);
        }
        for k in 0..BITMAP_BLOCKS {
            disk_read(BITMAP + k, B_BITMAP + k);
        }
    }

    fn format(&mut self) {
        // Said first: the injector may kill the server before the end.
        say!("formatting {} blocks", self.blocks);
        buf(B_SCRATCH).fill(0);
        write_block(JHDR, B_SCRATCH);
        for b in 0..INODE_BLOCKS {
            write_block(INODES + b, B_SCRATCH);
        }
        for k in 0..BITMAP_BLOCKS {
            write_block(BITMAP + k, B_SCRATCH);
        }
        flush();
        set_word(buf(B_SCRATCH), 0, SUPER_MAGIC);
        set_word(buf(B_SCRATCH), 8, self.blocks);
        write_block(SUPER, B_SCRATCH);
        flush();
        say!("formatted {} blocks", self.blocks);
    }

    /// The checksum of the header (magic, sequence, count and homes) and
    /// the journal blocks, whose hashes `each` gives.
    fn header_sum(hdr: &[u8], mut each: impl FnMut(usize) -> u64) -> u64 {
        let count = word(hdr, 16) as usize;
        let mut h = fnv(fnv(FNV, &hdr[..24]), &hdr[32..32 + 8 * count]);
        for j in 0..count {
            h ^= each(j);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        h
    }

    /// Replays a committed transaction, if the header holds one. Returns
    /// how many blocks it wrote home.
    fn replay(&mut self) -> usize {
        disk_read(JHDR, B_HDR);
        let hdr = buf(B_HDR);
        let count = word(hdr, 16) as usize;
        if word(hdr, 0) != JOURNAL_MAGIC || count == 0 || count > JMAX {
            return 0;
        }
        self.seq = word(hdr, 8);
        // Every journal block must match the checksum before any goes home.
        let sum = Fs::header_sum(hdr, |j| {
            disk_read(JDATA + j as u64, B_SCRATCH);
            fnv(FNV, buf(B_SCRATCH))
        });
        if sum != word(hdr, 24) {
            return 0; // torn: never committed, never acknowledged
        }
        for j in 0..count {
            let home = word(buf(B_HDR), 32 + 8 * j);
            disk_read(JDATA + j as u64, B_SCRATCH);
            write_block(home, B_SCRATCH);
        }
        flush();
        self.clear_header();
        count
    }

    fn clear_header(&self) {
        buf(B_HDR).fill(0);
        write_block(JHDR, B_HDR);
        flush();
    }

    /// Steps 1 and 2: makes the group's changes durable in the journal.
    /// Step 3 is [`Fs::checkpoint`].
    fn commit(&mut self) {
        let n = group_len();
        if n == 0 {
            return;
        }
        for (j, (_, slot)) in group().enumerate() {
            write_block(JDATA + j as u64, slot);
        }
        flush();
        self.seq += 1;
        let hdr = buf(B_HDR);
        hdr.fill(0);
        set_word(hdr, 0, JOURNAL_MAGIC);
        set_word(hdr, 8, self.seq);
        set_word(hdr, 16, n as u64);
        for (j, (home, _)) in group().enumerate() {
            set_word(hdr, 32 + 8 * j, home);
        }
        let sum = Fs::header_sum(hdr, |j| fnv(FNV, buf(SLOTS[j].load(Ordering::Relaxed))));
        set_word(hdr, 24, sum);
        write_block(JHDR, B_HDR);
        flush();
    }

    /// Step 3: writes the committed blocks home and clears the header.
    fn checkpoint(&mut self) {
        if group_len() == 0 {
            return;
        }
        for (home, slot) in group() {
            write_block(home, slot);
        }
        flush();
        self.clear_header();
    }

    // ---- blocks ----

    fn is_used(&self, b: u64) -> bool {
        bitmap()[b as usize / 8] & 1 << (b % 8) != 0
    }

    /// The disk's groups ([`GROUP`]).
    fn groups(&self) -> u64 {
        self.blocks.div_ceil(GROUP)
    }

    /// A free block for inode `ino`'s file: the lowest in the group its
    /// number picks, or in the next with one.
    fn alloc(&self, tx: &mut Tx, ino: u64) -> R<u64> {
        let map = bitmap();
        let groups = self.groups();
        for k in 0..groups {
            let g = (ino + k) % groups;
            let (mut b, end) = ((g * GROUP).max(DATA), ((g + 1) * GROUP).min(self.blocks));
            while b < end {
                if b % 8 == 0 && b + 8 <= end && map[b as usize / 8] == 0xff {
                    b += 8;
                } else if map[b as usize / 8] & 1 << (b % 8) == 0 {
                    map[b as usize / 8] |= 1 << (b % 8);
                    tx.bitmap(b);
                    return Ok(b);
                } else {
                    b += 1;
                }
            }
        }
        Err(Status::NoSpace)
    }

    // ---- blocks files share ----

    fn share_table(&self) -> &'static mut [u8] {
        bufs(B_SHARE, SHARE_PAGES)
    }

    /// Where the pair for block `b` is, if other files hold it.
    fn shared_at(&self, b: u64) -> Option<usize> {
        let t = self.share_table();
        (0..self.nshared.get()).find(|&k| u32_at(t, 8 * k) == b)
    }

    /// One more file holds `b`; the caller has seen there is room.
    fn share(&self, b: u64) {
        let t = self.share_table();
        match self.shared_at(b) {
            Some(k) => {
                let others = u32_at(t, 8 * k + 4);
                set_u32(t, 8 * k + 4, others + 1);
            }
            None => {
                let k = self.nshared.get();
                if k == MAX_SHARED {
                    crash("more blocks are shared than the table holds");
                }
                set_u32(t, 8 * k, b);
                set_u32(t, 8 * k + 4, 1);
                self.nshared.set(k + 1);
            }
        }
    }

    /// One file lets go of `b`: whether others still hold it.
    fn unshare(&self, b: u64) -> bool {
        let Some(k) = self.shared_at(b) else { return false };
        let t = self.share_table();
        let others = u32_at(t, 8 * k + 4) - 1;
        set_u32(t, 8 * k + 4, others);
        if others == 0 {
            let last = self.nshared.get() - 1;
            t.copy_within(8 * last..8 * last + 8, 8 * k);
            self.nshared.set(last);
        }
        true
    }

    /// Calls `each` with every block file `n` may share: its direct and
    /// first indirect ones (`CLONE` takes no larger file, and a clone
    /// that grows past them grows with blocks of its own).
    fn sharable(&self, n: Inode, mut each: impl FnMut(u64)) {
        (0..DIRECT).map(|i| n.ptr(i)).filter(|&b| b != 0).for_each(&mut each);
        let ind = n.ptr(DIRECT);
        if ind != 0 {
            read_block(ind, B_IND);
            (0..PER_IND as usize).map(|i| u32_at(buf(B_IND), 4 * i)).filter(|&b| b != 0).for_each(each);
        }
    }

    /// Counts the shared blocks from the inodes: at mount, and after a
    /// failed request is undone.
    fn count_shares(&self) {
        let seen = bufs(B_FILES, BITMAP_BLOCKS);
        seen.fill(0);
        self.nshared.set(0);
        for ino in 1..self.inodes_end() {
            let n = Inode::of(ino);
            if n.is_free() || n.kind() != KIND_FILE {
                continue;
            }
            self.sharable(n, |b| {
                if (DATA..self.blocks).contains(&b) {
                    if seen[b as usize / 8] & 1 << (b % 8) != 0 {
                        self.share(b);
                    }
                    seen[b as usize / 8] |= 1 << (b % 8);
                }
            });
        }
    }

    fn free(&self, tx: &mut Tx, b: u64) {
        if (DATA..self.blocks).contains(&b) {
            if self.unshare(b) {
                return;
            }
            bitmap()[b as usize / 8] &= !(1 << (b % 8));
            tx.bitmap(b);
        }
    }

    /// The disk block holding file block `bi`, or 0 (a hole).
    fn bmap(&self, n: Inode, bi: u64) -> u64 {
        if bi < DIRECT {
            return n.ptr(bi);
        }
        if bi >= fs::MAX_BLOCKS {
            return 0;
        }
        if bi < DIRECT + PER_IND {
            return match n.ptr(DIRECT) {
                0 => 0,
                ind => {
                    read_block(ind, B_IND);
                    u32_at(buf(B_IND), 4 * (bi - DIRECT) as usize)
                }
            };
        }
        let j = bi - DIRECT - PER_IND;
        let dind = n.dind();
        if dind == 0 {
            return 0;
        }
        read_block(dind, B_IND);
        match u32_at(buf(B_IND), 4 * (j / PER_IND) as usize) {
            0 => 0,
            ind => {
                read_block(ind, B_IND);
                u32_at(buf(B_IND), 4 * (j % PER_IND) as usize)
            }
        }
    }

    /// Entry `i` of indirect block `ind` (in the transaction), made if it
    /// is 0; with whether it was.
    fn entry_write(&self, tx: &mut Tx, ino: u64, ind: u64, i: u64) -> R<(u64, bool)> {
        let at = 4 * i as usize;
        Ok(match u32_at(tx.get(ind, false), at) {
            0 => {
                let b = self.alloc(tx, ino)?;
                set_u32(tx.get(ind, false), at, b);
                (b, true)
            }
            b => (b, false),
        })
    }

    /// A block of inode `ino`'s own with what shared block `b` holds, in
    /// a buffer of the transaction: the write goes to it, and the files
    /// that share `b` still do.
    fn copy_block(&self, tx: &mut Tx, ino: u64, b: u64) -> R<u64> {
        let own = self.alloc(tx, ino)?;
        tx.get(own, true);
        read_block(b, in_group(own).unwrap());
        self.unshare(b);
        Ok(own)
    }

    /// The disk block holding file block `bi`, made if it is a hole (or
    /// shared), in a buffer of the transaction.
    fn bmap_write(&self, tx: &mut Tx, n: Inode, bi: u64) -> R<&'static mut [u8]> {
        if bi >= fs::MAX_BLOCKS {
            return Err(Status::NoSpace);
        }
        let (b, fresh) = if bi < DIRECT {
            match n.ptr(bi) {
                0 => {
                    let b = self.alloc(tx, n.ino)?;
                    n.set_ptr(bi, b);
                    tx.inode(n);
                    (b, true)
                }
                b if n.kind() == KIND_FILE && self.shared_at(b).is_some() => {
                    let own = self.copy_block(tx, n.ino, b)?;
                    n.set_ptr(bi, own);
                    tx.inode(n);
                    (own, false)
                }
                b => (b, false),
            }
        } else if bi < DIRECT + PER_IND {
            let ind = match n.ptr(DIRECT) {
                0 => {
                    let b = self.alloc(tx, n.ino)?;
                    n.set_ptr(DIRECT, b);
                    tx.inode(n);
                    tx.get(b, true);
                    b
                }
                b => b,
            };
            match self.entry_write(tx, n.ino, ind, bi - DIRECT)? {
                (b, false) if n.kind() == KIND_FILE && self.shared_at(b).is_some() => {
                    let own = self.copy_block(tx, n.ino, b)?;
                    set_u32(tx.get(ind, false), 4 * (bi - DIRECT) as usize, own);
                    (own, false)
                }
                found => found,
            }
        } else {
            let j = bi - DIRECT - PER_IND;
            let dind = match n.dind() {
                0 => {
                    let b = self.alloc(tx, n.ino)?;
                    n.set_dind(b);
                    tx.inode(n);
                    tx.get(b, true);
                    b
                }
                b => b,
            };
            let (ind, fresh) = self.entry_write(tx, n.ino, dind, j / PER_IND)?;
            if fresh {
                tx.get(ind, true);
            }
            self.entry_write(tx, n.ino, ind, j % PER_IND)?
        };
        Ok(tx.get(b, fresh))
    }

    /// Frees every block of `n` from file block `from` on.
    fn free_from(&self, tx: &mut Tx, n: Inode, from: u64) {
        for bi in from..DIRECT {
            let b = n.ptr(bi);
            if b != 0 {
                self.free(tx, b);
                n.set_ptr(bi, 0);
                tx.inode(n);
            }
        }
        let ind = n.ptr(DIRECT);
        if ind != 0 && from < DIRECT + PER_IND {
            if from <= DIRECT {
                self.free_all(tx, ind);
                n.set_ptr(DIRECT, 0);
                tx.inode(n);
            } else {
                self.free_entries(tx, ind, from - DIRECT);
            }
        }
        let dind = n.dind();
        if dind == 0 {
            return;
        }
        let first = from.saturating_sub(DIRECT + PER_IND);
        // The double indirect block, in a transaction buffer: its
        // indirect blocks are read through B_IND meanwhile.
        let t = tx.get(dind, false);
        let k0 = first / PER_IND;
        for k in k0..PER_IND {
            let ind = u32_at(t, 4 * k as usize);
            if ind == 0 {
                continue;
            }
            if k == k0 && first % PER_IND != 0 {
                // The indirect block block `first` falls in loses its tail.
                self.free_entries(tx, ind, first % PER_IND);
            } else {
                self.free_all(tx, ind);
                set_u32(t, 4 * k as usize, 0);
            }
        }
        if first == 0 {
            self.free(tx, dind);
            n.set_dind(0);
            tx.inode(n);
        }
    }

    /// Frees indirect block `ind` and every block it names.
    fn free_all(&self, tx: &mut Tx, ind: u64) {
        read_block(ind, B_IND);
        for i in 0..PER_IND as usize {
            let b = u32_at(buf(B_IND), 4 * i);
            if b != 0 {
                self.free(tx, b);
            }
        }
        self.free(tx, ind);
    }

    /// Frees the blocks indirect block `ind` names from entry `from` on,
    /// changing it in the transaction.
    fn free_entries(&self, tx: &mut Tx, ind: u64, from: u64) {
        let t = tx.get(ind, false);
        for i in from as usize..PER_IND as usize {
            let b = u32_at(t, 4 * i);
            if b != 0 {
                self.free(tx, b);
                set_u32(t, 4 * i, 0);
            }
        }
    }

    // ---- inodes and directories ----

    /// One past the last inode that may be in use.
    fn inodes_end(&self) -> u64 {
        self.ihigh.get() * PER_INODE_BLOCK
    }

    /// Lets inode block `k` hold inodes: the superblock says so, on the
    /// disk, before anything is put there (a crash after this leaves a
    /// block of zeros counted, which costs a read and nothing else).
    fn grow_inodes(&self, k: u64) {
        if k < self.ihigh.get() {
            return;
        }
        // Its buffer: zeroed, as the block is on the disk.
        make_buffer(B_INODES + k);
        self.ihigh.set(k + 1);
        let sb = buf(B_SCRATCH);
        sb.fill(0);
        set_word(sb, 0, SUPER_MAGIC);
        set_word(sb, 8, self.blocks);
        set_word(sb, SUPER_INODE_BLOCKS, k + 1);
        write_block(SUPER, B_SCRATCH);
        flush();
    }

    fn root(&self, c: u64) -> Option<Inode> {
        if let Some(top) = self.view {
            return Some(Inode::of(top));
        }
        (1..self.inodes_end())
            .map(Inode::of)
            .find(|n| n.container() == c && n.kind() == KIND_DIR && n.is_root())
    }

    /// The caller's root, made if it has none.
    fn ensure_root(&self, tx: &mut Tx, c: u64) -> R<Inode> {
        if let Some(r) = self.root(c) {
            return Ok(r);
        }
        self.alloc_inode(tx, c, KIND_DIR, 0).map(|r| {
            r.bytes()[3] = ROOT;
            r
        })
    }

    /// The caller's root for a request making `path`, which fails with
    /// `at_root` if it names the root. With no root yet, it is made only
    /// if the path names a child of it (anything deeper is not there), so
    /// that a request failing has changed nothing.
    fn root_for(&self, tx: &mut Tx, c: u64, path: &[u8], at_root: Status) -> R<Inode> {
        if let Some(r) = self.root(c) {
            return Ok(r);
        }
        plain(path)?;
        match next_component(path, 0) {
            None => Err(at_root),
            Some((_, e)) if next_component(path, e).is_none() => self.ensure_root(tx, c),
            Some(_) => Err(Status::NotFound),
        }
    }

    fn alloc_inode(&self, tx: &mut Tx, c: u64, kind: u8, parent: u64) -> R<Inode> {
        let n = match (1..self.inodes_end()).map(Inode::of).find(|n| n.is_free()) {
            Some(n) => n,
            // None free in the blocks in use: the first of the next.
            None if self.ihigh.get() < INODE_BLOCKS => {
                let k = self.ihigh.get();
                self.grow_inodes(k);
                Inode::of((k * PER_INODE_BLOCK).max(1))
            }
            None => return Err(Status::NoSpace),
        };
        let generation = (n.generation() + 1) & 0xffff_ffff;
        let b = n.bytes();
        b.fill(0);
        b[0..2].copy_from_slice(&(c as u16).to_le_bytes());
        b[2] = kind;
        set_u32(b, 4, generation.max(1));
        n.set_parent(parent);
        tx.inode(n);
        Ok(n)
    }

    /// Frees `n` and its blocks. Its generation stays, so the next owner
    /// gets a new one.
    fn free_inode(&self, tx: &mut Tx, n: Inode) {
        self.free_from(tx, n, 0);
        let generation = n.generation();
        n.bytes().fill(0);
        set_u32(n.bytes(), 4, generation);
        tx.inode(n);
    }

    /// The caller's handle `h`.
    fn node(&self, c: u64, h: u64) -> R<Inode> {
        let ino = h & 0xffff_ffff;
        if ino == 0 || ino >= self.inodes_end() {
            return Err(Status::NotFound);
        }
        let n = Inode::of(ino);
        if n.is_free() || n.container() != c || n.generation() != h >> 32 {
            return Err(Status::NotFound);
        }
        if self.view.is_some_and(|top| !self.within(n, top)) {
            return Err(Status::NotFound);
        }
        Ok(n)
    }

    /// Whether `n` is directory `top` or lies under it.
    fn within(&self, n: Inode, top: u64) -> bool {
        let mut at = n;
        for _ in 0..NINODES {
            if at.ino == top {
                return true;
            }
            if at.is_root() || at.parent() == 0 {
                break;
            }
            at = Inode::of(at.parent());
        }
        false
    }

    fn lookup(&self, dir: Inode, name: &[u8]) -> Option<Found> {
        for bi in 0..dir.size() / fs::BLOCK {
            let b = self.bmap(dir, bi);
            if b == 0 {
                continue;
            }
            read_block(b, B_LOOK);
            let blk = buf(B_LOOK);
            for idx in 0..ENTRIES as usize {
                let e = &blk[idx * fs::ENTRY..(idx + 1) * fs::ENTRY];
                let ino = u32_at(e, 0);
                if ino != 0 && fs::Entry(e).name() == name {
                    return Some(Found {
                        blockno: b,
                        idx,
                        ino,
                    });
                }
            }
        }
        None
    }

    fn is_empty_dir(&self, dir: Inode) -> bool {
        (0..dir.size() / fs::BLOCK).all(|bi| match self.bmap(dir, bi) {
            0 => true,
            b => {
                read_block(b, B_LOOK);
                (0..ENTRIES as usize).all(|i| u32_at(buf(B_LOOK), i * fs::ENTRY) == 0)
            }
        })
    }

    /// Reads link `n`'s target into `B_LINK`; its length.
    fn target(&self, n: Inode) -> usize {
        let len = (n.size() as usize).min(fs::MAX_LINK as usize);
        match n.ptr(0) {
            0 => buf(B_LINK)[..len].fill(0),
            b => read_block(b, B_LINK),
        }
        len
    }

    /// Walks `path` from `root`, in buffer `wb`, following symbolic links
    /// in every component but the last, and in the last if `follow`.
    fn walk(&self, root: Inode, path: &[u8], follow: bool, wb: u64) -> R<Walked> {
        plain(path)?;
        let w = buf(wb);
        let mut len = path.len().min(w.len());
        w[..len].copy_from_slice(&path[..len]);
        let (mut dir, mut at, mut links) = (root, 0, 0);
        loop {
            let Some((s, e)) = next_component(&w[..len], at) else {
                return Ok(Walked::Dir(dir));
            };
            at = e;
            let c = &buf(wb)[s..e];
            if c == b".." {
                // Only from a link's target; never above the root.
                if dir.ino != root.ino {
                    dir = Inode::of(dir.parent());
                }
                continue;
            }
            if c.len() > fs::MAX_NAME || c.contains(&0) {
                return Err(Status::Invalid);
            }
            let last = next_component(&w[..len], at).is_none();
            let found = self.lookup(dir, c);
            let n = found.map(|f| Inode::of(f.ino));
            match n {
                Some(n) if n.kind() == KIND_LINK && (follow || !last) => {
                    links += 1;
                    if links > fs::MAX_LINKS {
                        return Err(Status::TooManyLinks);
                    }
                    // The target, then the rest of the path.
                    let t = self.target(n);
                    let rest = len - at;
                    if t == 0 || t + 1 + rest > w.len() {
                        return Err(Status::Invalid);
                    }
                    w.copy_within(at..len, t + 1);
                    w[..t].copy_from_slice(&buf(B_LINK)[..t]);
                    w[t] = b'/';
                    len = t + 1 + rest;
                    at = 0;
                    if w[0] == b'/' {
                        dir = root;
                    }
                }
                _ if last => return Ok(Walked::Entry(dir, c)),
                Some(n) if n.kind() == KIND_DIR => dir = n,
                Some(_) => return Err(Status::NotDir),
                None => return Err(Status::NotFound),
            }
        }
    }

    /// The directory and last name `path` names, its last component not
    /// followed; `Invalid` for a directory reached with no last name.
    fn entry(&self, root: Inode, path: &[u8], wb: u64) -> R<(Inode, &'static [u8])> {
        match self.walk(root, path, false, wb)? {
            Walked::Entry(d, n) => Ok((d, n)),
            Walked::Dir(_) => Err(Status::Invalid),
        }
    }

    fn add_entry(&self, tx: &mut Tx, dir: Inode, name: &[u8], n: Inode) -> R<()> {
        let mut at = None;
        'find: for bi in 0..dir.size() / fs::BLOCK {
            let b = self.bmap(dir, bi);
            if b == 0 {
                continue;
            }
            read_block(b, B_LOOK);
            for idx in 0..ENTRIES as usize {
                if u32_at(buf(B_LOOK), idx * fs::ENTRY) == 0 {
                    at = Some((tx.get(b, false), idx));
                    break 'find;
                }
            }
        }
        let (blk, idx) = match at {
            Some(a) => a,
            None => {
                let bi = dir.size() / fs::BLOCK;
                let blk = self.bmap_write(tx, dir, bi)?;
                dir.set_size(dir.size() + fs::BLOCK);
                tx.inode(dir);
                (blk, 0)
            }
        };
        let e = &mut blk[idx * fs::ENTRY..(idx + 1) * fs::ENTRY];
        e.fill(0);
        set_u32(e, 0, n.ino);
        e[4] = n.kind();
        e[5] = name.len() as u8;
        e[6..6 + name.len()].copy_from_slice(name);
        Ok(())
    }

    fn entry_mut(tx: &mut Tx, f: Found) -> &'static mut [u8] {
        &mut tx.get(f.blockno, false)[f.idx * fs::ENTRY..(f.idx + 1) * fs::ENTRY]
    }

    // ---- operations ----

    /// Copies the path(s) out of the request's data.
    fn take_path(len: u64, io: Io) -> R<&'static [u8]> {
        let src = io.begin(false).ok_or(Status::Invalid)?;
        let ok = len <= fs::BLOCK && len as usize <= src.len();
        let p = &mut buf(B_PATH)[..len.min(fs::BLOCK) as usize];
        if ok {
            p.copy_from_slice(&src[..len as usize]);
        }
        io.end();
        ok.then_some(&*p).ok_or(Status::Invalid)
    }

    fn open(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let path = Fs::take_path(m[1], io)?;
        let flags = m[2];
        let create = flags & fs::CREATE != 0;
        let root = match self.root(c) {
            Some(r) => r,
            None if !create => return Err(Status::NotFound),
            // An empty container: made only for a request that then
            // succeeds (see root_for).
            None => {
                plain(path)?;
                let excl = flags & fs::EXCL != 0;
                match next_component(path, 0) {
                    None if excl => return Err(Status::Exists),
                    None => self.ensure_root(tx, c)?,
                    Some((_, e))
                        if next_component(path, e).is_none() && flags & fs::DIRECTORY == 0 =>
                    {
                        self.ensure_root(tx, c)?
                    }
                    Some(_) => return Err(Status::NotFound),
                }
            }
        };
        // With EXCL a link is not followed: its name is taken.
        let follow = flags & fs::NOFOLLOW == 0 && !(create && flags & fs::EXCL != 0);
        let (dir, name) = match self.walk(root, path, follow, B_WALK)? {
            Walked::Dir(d) if flags & fs::EXCL != 0 && create => {
                let _ = d;
                return Err(Status::Exists);
            }
            Walked::Dir(d) => return Ok([d.handle(), d.size(), fs::KIND_DIR]),
            Walked::Entry(d, n) => (d, n),
        };
        let r = match self.lookup(dir, name) {
            Some(f) => {
                let n = Inode::of(f.ino);
                if n.kind() == KIND_LINK && !(create && flags & fs::EXCL != 0) {
                    // Only with NOFOLLOW is a link the last thing reached.
                    Err(Status::TooManyLinks)
                } else if create && flags & fs::EXCL != 0 {
                    Err(Status::Exists)
                } else if flags & fs::DIRECTORY != 0 && n.kind() != KIND_DIR {
                    Err(Status::NotDir)
                } else if flags & fs::TRUNC != 0 && n.kind() == KIND_FILE {
                    self.truncate_to(tx, n, 0).map(|_| n)
                } else {
                    Ok(n)
                }
            }
            None if !create || flags & fs::DIRECTORY != 0 => Err(Status::NotFound),
            None => self
                .alloc_inode(tx, c, KIND_FILE, dir.ino)
                .and_then(|n| {
                    self.add_entry(tx, dir, name, n)?;
                    Ok(n)
                }),
        };
        let n = r?;
        Ok([n.handle(), n.size(), n.kind() as u64])
    }

    fn mkdir(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let path = Fs::take_path(m[1], io)?;
        let root = self.root_for(tx, c, path, Status::Exists)?;
        let (dir, name) = match self.walk(root, path, false, B_WALK)? {
            Walked::Entry(d, n) => (d, n),
            Walked::Dir(_) => return Err(Status::Exists),
        };
        if let Some(f) = self.lookup(dir, name) {
            return match Inode::of(f.ino).kind() {
                KIND_DIR => Ok([0; 3]),
                _ => Err(Status::Exists),
            };
        }
        let r = self
            .alloc_inode(tx, c, KIND_DIR, dir.ino)
            .and_then(|n| self.add_entry(tx, dir, name, n));
        r.map(|_| [0; 3])
    }

    fn unlink(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let path = Fs::take_path(m[1], io)?;
        let root = self.root(c).ok_or(Status::NotFound)?;
        let (dir, name) = self.entry(root, path, B_WALK)?;
        let f = self.lookup(dir, name).ok_or(Status::NotFound)?;
        let n = Inode::of(f.ino);
        if n.kind() == KIND_DIR && !self.is_empty_dir(n) {
            return Err(Status::NotEmpty);
        }
        Fs::entry_mut(tx, f).fill(0);
        self.free_inode(tx, n);
        Ok([0; 3])
    }

    fn rename(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let (l1, l2) = (m[1], m[2]);
        let both = Fs::take_path(l1.saturating_add(l2), io)?;
        let (from, to) = both.split_at(l1 as usize);
        let root = self.root(c).ok_or(Status::NotFound)?;
        let (sdir, sname) = self.entry(root, from, B_WALK)?;
        let (ddir, dname) = self.entry(root, to, B_WALK2)?;
        let src = self.lookup(sdir, sname).ok_or(Status::NotFound)?;
        let n = Inode::of(src.ino);
        let dst = self.lookup(ddir, dname);
        if dst.is_some_and(|d| d.ino == src.ino) {
            return Ok([0; 3]);
        }
        if n.kind() == KIND_DIR {
            // Not into itself: walk up from the new parent to the root.
            let mut up = ddir;
            loop {
                if up.ino == n.ino {
                    return Err(Status::Invalid);
                }
                if up.is_root() || up.parent() == 0 {
                    break;
                }
                up = Inode::of(up.parent());
            }
        }
        let r = match dst {
            Some(d) => {
                let old = Inode::of(d.ino);
                match (n.kind(), old.kind()) {
                    (KIND_DIR, KIND_FILE | KIND_LINK) => Err(Status::NotDir),
                    (KIND_FILE | KIND_LINK, KIND_DIR) => Err(Status::IsDir),
                    (KIND_DIR, _) if !self.is_empty_dir(old) => Err(Status::NotEmpty),
                    _ => {
                        self.free_inode(tx, old);
                        let e = Fs::entry_mut(tx, d);
                        set_u32(e, 0, n.ino);
                        e[4] = n.kind();
                        Ok(())
                    }
                }
            }
            None => self.add_entry(tx, ddir, dname, n),
        };
        let r = r.map(|_| {
            Fs::entry_mut(tx, src).fill(0);
            if n.parent() != ddir.ino {
                n.set_parent(ddir.ino);
                tx.inode(n);
            }
            [0; 3]
        });
        r
    }

    fn symlink(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let (l1, l2) = (m[1], m[2]);
        let both = Fs::take_path(l1.saturating_add(l2), io)?;
        let (path, target) = both.split_at(l1 as usize);
        if target.is_empty() || target.len() as u64 > fs::MAX_LINK || target.contains(&0) {
            return Err(Status::Invalid);
        }
        let root = self.root_for(tx, c, path, Status::Exists)?;
        let (dir, name) = match self.walk(root, path, false, B_WALK)? {
            Walked::Entry(d, n) => (d, n),
            Walked::Dir(_) => return Err(Status::Exists),
        };
        if let Some(f) = self.lookup(dir, name) {
            let n = Inode::of(f.ino);
            let t = if n.kind() == KIND_LINK { self.target(n) } else { 0 };
            return match n.kind() == KIND_LINK && buf(B_LINK)[..t] == *target {
                true => Ok([0; 3]),
                false => Err(Status::Exists),
            };
        }
        let r = self.alloc_inode(tx, c, KIND_LINK, dir.ino).and_then(|n| {
            let blk = self.bmap_write(tx, n, 0)?;
            blk[..target.len()].copy_from_slice(target);
            n.set_size(target.len() as u64);
            tx.inode(n);
            self.add_entry(tx, dir, name, n)
        });
        r.map(|_| [0; 3])
    }

    fn readlink(&mut self, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let path = Fs::take_path(m[1], io)?;
        let root = self.root(c).ok_or(Status::NotFound)?;
        let (dir, name) = self.entry(root, path, B_WALK)?;
        let n = Inode::of(self.lookup(dir, name).ok_or(Status::NotFound)?.ino);
        if n.kind() != KIND_LINK {
            return Err(Status::Invalid);
        }
        let t = self.target(n);
        let out = io.begin(true).ok_or(Status::Invalid)?;
        let ok = out.len() >= t;
        if ok {
            out[..t].copy_from_slice(&buf(B_LINK)[..t]);
        }
        io.end();
        if ok { Ok([t as u64, 0, 0]) } else { Err(Status::Invalid) }
    }

    fn truncate_to(&self, tx: &mut Tx, n: Inode, size: u64) -> R<()> {
        if n.kind() != KIND_FILE {
            return Err(Status::IsDir);
        }
        if size > fs::MAX_FILE {
            return Err(Status::NoSpace);
        }
        if size < n.size() {
            // Bytes past the end read as zero, so the end's block is
            // cleared beyond it.
            let tail = size % fs::BLOCK;
            if tail != 0 {
                if self.bmap(n, size / fs::BLOCK) != 0 {
                    self.bmap_write(tx, n, size / fs::BLOCK)?[tail as usize..].fill(0);
                }
            }
            self.free_from(tx, n, size.div_ceil(fs::BLOCK));
        }
        n.set_size(size);
        tx.inode(n);
        Ok(())
    }

    fn truncate(&mut self, tx: &mut Tx, c: u64, m: [u64; 4]) -> R<[u64; 3]> {
        let n = self.node(c, m[1])?;
        let r = self.truncate_to(tx, n, m[2]);
        r.map(|_| [0; 3])
    }

    /// A file's range `[off, off + len)` of at most a block, as up to two
    /// (file block, offset in it, bytes) pieces.
    fn pieces(off: u64, len: u64) -> [(u64, usize, usize); 2] {
        let first = (fs::BLOCK - off % fs::BLOCK).min(len);
        [
            (off / fs::BLOCK, (off % fs::BLOCK) as usize, first as usize),
            (off / fs::BLOCK + 1, 0, (len - first) as usize),
        ]
    }

    fn read(&mut self, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let n = self.node(c, m[1])?;
        let (off, len) = (m[2], m[3]);
        if n.kind() != KIND_FILE {
            return Err(Status::IsDir);
        }
        if len > fs::BLOCK {
            return Err(Status::Invalid);
        }
        let len = len.min(n.size().saturating_sub(off));
        let out = io.begin(true).ok_or(Status::Invalid)?;
        if out.len() < len as usize {
            io.end();
            return Err(Status::Invalid);
        }
        let mut at = 0;
        for (bi, o, k) in Fs::pieces(off, len) {
            if k == 0 {
                continue;
            }
            let dst = &mut out[at..at + k];
            match self.bmap(n, bi) {
                0 => dst.fill(0),
                b => {
                    read_block(b, B_DATA);
                    dst.copy_from_slice(&buf(B_DATA)[o..o + k]);
                }
            }
            at += k;
        }
        io.end();
        Ok([len, 0, 0])
    }

    fn write(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let n = self.node(c, m[1])?;
        let (off, len) = (m[2], m[3]);
        if n.kind() != KIND_FILE {
            return Err(Status::IsDir);
        }
        if len == 0 || len > fs::BLOCK {
            return Err(Status::Invalid);
        }
        if off.saturating_add(len) > fs::MAX_FILE {
            return Err(Status::NoSpace);
        }
        // The data first: data it cannot reach is refused before anything
        // changes. (A copy: a ring client may change its pages meanwhile.)
        let src = io.begin(false).ok_or(Status::Invalid)?;
        let ok = src.len() >= len as usize;
        if ok {
            buf(B_DATA)[..len as usize].copy_from_slice(&src[..len as usize]);
        }
        io.end();
        if !ok {
            return Err(Status::Invalid);
        }
        let mut at = 0;
        let mut r = Ok(());
        for (bi, o, k) in Fs::pieces(off, len) {
            if k == 0 {
                continue;
            }
            match self.bmap_write(tx, n, bi) {
                Ok(blk) => blk[o..o + k].copy_from_slice(&buf(B_DATA)[at..at + k]),
                Err(e) => {
                    r = Err(e);
                    break;
                }
            }
            at += k;
        }
        if r.is_ok() && off + len > n.size() {
            n.set_size(off + len);
            tx.inode(n);
        }
        r.map(|_| [0; 3])
    }

    fn readdir(&mut self, c: u64, m: [u64; 4], io: Io) -> R<[u64; 3]> {
        let n = self.node(c, m[1])?;
        if n.kind() != KIND_DIR {
            return Err(Status::NotDir);
        }
        let out = io.begin(true).ok_or(Status::Invalid)?;
        // With each entry's position after the entries, if asked for.
        let positions = m[3] & fs::READDIR_POSITIONS != 0;
        if positions && out.len() < fs::POSITIONS_AT + 4 * fs::POSITIONS_MAX {
            io.end();
            return Err(Status::Invalid);
        }
        let room = if positions { fs::POSITIONS_MAX } else { out.len().min(fs::BLOCK as usize) / fs::ENTRY };
        let total = n.size() / fs::BLOCK * ENTRIES;
        let (mut i, mut count) = (m[2], 0usize);
        let mut loaded = u64::MAX;
        while i < total && count < room {
            let bi = i / ENTRIES;
            if bi != loaded {
                match self.bmap(n, bi) {
                    0 => buf(B_LOOK).fill(0),
                    b => read_block(b, B_LOOK),
                }
                loaded = bi;
            }
            let idx = (i % ENTRIES) as usize;
            let e = &buf(B_LOOK)[idx * fs::ENTRY..(idx + 1) * fs::ENTRY];
            if u32_at(e, 0) != 0 {
                out[count * fs::ENTRY..(count + 1) * fs::ENTRY].copy_from_slice(e);
                if positions {
                    let at = fs::POSITIONS_AT + 4 * count;
                    out[at..at + 4].copy_from_slice(&(i as u32).to_le_bytes());
                }
                count += 1;
            }
            i += 1;
        }
        io.end();
        Ok([count as u64, i, 0])
    }

    fn statfs(&self) -> [u64; 3] {
        let blocks = (DATA..self.blocks).filter(|&b| !self.is_used(b)).count();
        let inodes = (1..self.inodes_end()).filter(|&i| Inode::of(i).is_free()).count() as u64
            + (INODE_BLOCKS - self.ihigh.get()) * PER_INODE_BLOCK
            - (self.ihigh.get() == 0) as u64;
        [blocks as u64, inodes, 0]
    }

    /// The mount check: every block in use belongs to exactly one inode,
    /// every inode in use to exactly one directory entry (roots to none),
    /// and the bitmap says so.
    fn check(&self) {
        let seen = bufs(B_SCRATCH, BITMAP_BLOCKS);
        seen.fill(0);
        let mut refs = [0u8; NINODES as usize];
        let (mut used, mut files, mut dirs, mut links) = (0u64, 0u64, 0u64, 0u64);
        let mut bad: Option<(&str, u64)> = None;
        let mut mark = |b: u64, bad: &mut Option<(&str, u64)>| {
            if !(DATA..self.blocks).contains(&b) {
                bad.get_or_insert(("a block outside the data area", b));
            } else if seen[b as usize / 8] & 1 << (b % 8) != 0 {
                bad.get_or_insert(("a block used twice", b));
            } else {
                seen[b as usize / 8] |= 1 << (b % 8);
                used += 1;
            }
        };
        // Blocks a file's data was seen in: only those may come again, and
        // only if the share table has them.
        let data = bufs(B_FILES, BITMAP_BLOCKS);
        data.fill(0);
        for ino in 1..self.inodes_end() {
            let n = Inode::of(ino);
            if n.is_free() {
                continue;
            }
            let file = n.kind() == KIND_FILE;
            let mut mark_data = |b: u64, bad: &mut Option<(&str, u64)>| {
                let at = b as usize / 8;
                let again = (DATA..self.blocks).contains(&b) && data[at] & 1 << (b % 8) != 0;
                if !(file && again && self.shared_at(b).is_some()) {
                    mark(b, bad);
                    if file && (DATA..self.blocks).contains(&b) {
                        data[at] |= 1 << (b % 8);
                    }
                }
            };
            match n.kind() {
                KIND_FILE => files += 1,
                KIND_LINK => {
                    links += 1;
                    if n.size() == 0 || n.size() > fs::MAX_LINK || n.ptr(0) == 0 {
                        bad.get_or_insert(("a link without a target", ino));
                    }
                }
                _ => dirs += 1,
            }
            for i in 0..DIRECT {
                if n.ptr(i) != 0 {
                    mark_data(n.ptr(i), &mut bad);
                }
            }
            let ind = n.ptr(DIRECT);
            if ind != 0 {
                mark_data(ind, &mut bad);
                read_block(ind, B_IND);
                for i in 0..PER_IND as usize {
                    let b = u32_at(buf(B_IND), 4 * i);
                    if b != 0 {
                        mark_data(b, &mut bad);
                    }
                }
            }
            let dind = n.dind();
            if dind != 0 {
                mark(dind, &mut bad);
                // The double block through B_LOOK, each indirect one
                // through B_IND.
                read_block(dind, B_LOOK);
                for k in 0..PER_IND as usize {
                    let ind = u32_at(buf(B_LOOK), 4 * k);
                    if ind == 0 {
                        continue;
                    }
                    mark(ind, &mut bad);
                    read_block(ind, B_IND);
                    for i in 0..PER_IND as usize {
                        let b = u32_at(buf(B_IND), 4 * i);
                        if b != 0 {
                            mark(b, &mut bad);
                        }
                    }
                }
            }
            if n.kind() == KIND_DIR {
                for bi in 0..n.size() / fs::BLOCK {
                    let b = self.bmap(n, bi);
                    if b == 0 {
                        continue;
                    }
                    read_block(b, B_LOOK);
                    for idx in 0..ENTRIES as usize {
                        let e = &buf(B_LOOK)[idx * fs::ENTRY..];
                        let child = u32_at(e, 0);
                        if child == 0 {
                            continue;
                        }
                        let k = Inode::of(child.min(self.inodes_end().max(2) - 1));
                        if child >= self.inodes_end()
                            || k.is_free()
                            || k.container() != n.container()
                            || k.kind() != e[4]
                            || k.parent() != ino
                        {
                            bad.get_or_insert(("an entry naming the wrong inode", ino));
                        } else {
                            refs[child as usize] = refs[child as usize].saturating_add(1);
                        }
                    }
                }
            }
        }
        for ino in 1..self.inodes_end() {
            let n = Inode::of(ino);
            let want = match n.is_free() || n.is_root() {
                true => 0,
                false => 1,
            };
            if refs[ino as usize] != want {
                bad.get_or_insert(("an inode not in exactly one directory", ino));
            }
        }
        for b in DATA..self.blocks {
            if (seen[b as usize / 8] & 1 << (b % 8) != 0) != self.is_used(b) {
                bad.get_or_insert(("the bitmap disagrees about a block", b));
            }
        }
        // On a disk of more than one group, which hold blocks in use.
        if self.groups() > 1 {
            let per = (GROUP / 8) as usize;
            let groups = (0..self.groups() as usize)
                .filter(|&g| seen[g * per..((g + 1) * per).min(seen.len())].iter().any(|&w| w != 0))
                .count();
            say!("check: blocks in use in {groups} of {} groups", self.groups());
        }
        match bad {
            None if links == 0 => say!(
                "check: {used} blocks used by {files} files and {dirs} directories; all accounted for"
            ),
            None => say!(
                "check: {used} blocks used by {files} files, {dirs} directories and {links} symbolic links; all accounted for"
            ),
            Some((what, n)) => say!("check FAILED: {what} ({n})"),
        }
    }

    /// One request of container `c`, from a call or a ring, into the open
    /// group: the answer, to give once the group commits.
    fn op(&mut self, tx: &mut Tx, c: u64, m: [u64; 4], io: Io) -> [u64; 4] {
        let (open, touched) = (group_len() > 0, tx.touched);
        let r = match m[0] {
            fs::OPEN => self.open(tx, c, m, io),
            fs::READ => self.read(c, m, io),
            fs::WRITE => self.write(tx, c, m, io),
            fs::STAT => self.node(c, m[1]).map(|n| [n.size(), n.kind() as u64, 0]),
            fs::MKDIR => self.mkdir(tx, c, m, io),
            fs::UNLINK => self.unlink(tx, c, m, io),
            fs::RENAME => self.rename(tx, c, m, io),
            fs::READDIR => self.readdir(c, m, io),
            fs::TRUNCATE => self.truncate(tx, c, m),
            fs::STATFS => Ok(self.statfs()),
            fs::SYMLINK => self.symlink(tx, c, m, io),
            fs::READLINK => self.readlink(c, m, io),
            _ => Err(Status::Invalid),
        };
        if r.is_err() && tx.touched != touched {
            // Out of space half-way: never with others in the group (see
            // admit), so the disk holds the state before this request.
            if open {
                crash("a request failed half-way through a group");
            }
            tx.reset();
            self.reload();
            self.count_shares();
        }
        reply(r)
    }

    /// Whether fewer blocks or inodes are free than one request may take.
    fn low(&self) -> bool {
        let blocks = (DATA..self.blocks).rev().filter(|&b| !self.is_used(b)).take(8).count();
        let inodes = (1..NINODES).rev().filter(|&i| i >= self.inodes_end() || Inode::of(i).is_free()).take(2).count();
        blocks < 8 || inodes < 2
    }

    /// Before request `op` joins the open group: closes it if the request
    /// might not fit, or might change something and run out of space.
    fn admit(&mut self, tx: &mut Tx, op: u64) {
        let n = group_len();
        if n == 0 {
            return;
        }
        let reads = matches!(op, fs::READ | fs::STAT | fs::READDIR | fs::STATFS | fs::READLINK);
        if n + PER_OP > JMAX || tx.used + PER_OP_BUFS > NTX || !reads && self.low() {
            self.close(tx);
        }
    }

    /// Closes the open group: commits its changes at once, answers its
    /// requests, then writes the blocks home.
    fn close(&mut self, tx: &mut Tx) {
        let changed = group_len() > 0;
        self.commit();
        for i in 0..self.npend {
            match self.pend[i] {
                (Pend::Call(k), m) => {
                    syscall(Syscall::ReplyTo, k, m);
                }
                (Pend::Ring(r, tag), m) => self.post(r, tag, m),
            }
        }
        for r in 0..MAX_RINGS {
            if core::mem::take(&mut self.ring_pend[r]) > 0 && self.rings[r].is_some() {
                self.ring_posted(r);
            }
        }
        if changed {
            self.grouped += self.npend as u64;
            self.commits += 1;
            if self.npend > self.largest.max(1) {
                self.largest = self.npend;
                say!(
                    "group commit: {} requests answered by one commit ({} requests in {} commits so far)",
                    self.npend,
                    self.grouped,
                    self.commits
                );
            }
        }
        self.npend = 0;
        self.checkpoint();
        tx.reset();
    }

    /// A call: served into the group and set aside, or (changing the
    /// rings, or granting a capability) alone after it.
    fn call(&mut self, tx: &mut Tx, badge: u64, m: [u64; 4], lent: bool) {
        // Leases are made, ended and used one at a time, after the group:
        // a borrower sees only what is on the disk.
        if badge & LEASE_BIT != 0 || matches!(m[0], fs::LEASE | fs::END_LEASE) {
            self.close(tx);
            let mut grant = None;
            let answer = if badge & LEASE_BIT != 0 {
                let r = self.leased(tx, badge, m, lent);
                // What a clone changed is on the disk before its answer.
                self.close(tx);
                r
            } else if m[0] == fs::LEASE {
                let borrower = badge >> 16 & 0xffff;
                reply(self.lease(badge & 0xffff, borrower, m, lent).map(|(id, cap)| {
                    grant = Some(cap);
                    [id, 0, 0]
                }))
            } else {
                let at = (m[1] & 0xff) as usize;
                let mine = self.leases.get(at).copied().flatten();
                match mine.filter(|l| l.badge == m[1] && l.owner == badge & 0xffff) {
                    Some(_) => {
                        self.end_lease(at);
                        reply(Ok([0; 3]))
                    }
                    None => reply(Err(Status::NotFound)),
                }
            };
            if lent {
                syscall(Syscall::CapDelete, LENT, [0; 4]);
            }
            let x = CapTransfer {
                grant: grant.map(|g| g as u16),
                accept: None,
            };
            syscall_x(Syscall::Reply, 0, answer, x);
            if grant.is_some() {
                syscall(Syscall::CapDelete, MINT, [0; 4]);
            }
            return;
        }
        let c = badge & 0xffff;
        if c == 0 || matches!(m[0], fs::RING_ATTACH | fs::RING_START | fs::RING_DOORBELL) {
            self.close(tx);
            let (reply, grant) = self.control(c, m, lent);
            if lent {
                syscall(Syscall::CapDelete, LENT, [0; 4]);
            }
            let x = CapTransfer {
                grant: grant.map(|g| g as u16),
                accept: None,
            };
            syscall_x(Syscall::Reply, 0, reply, x);
            if grant.is_some() {
                syscall(Syscall::CapDelete, MINT, [0; 4]);
            }
            return;
        }
        self.admit(tx, m[0]);
        let io = if lent { Io::Lent } else { Io::None };
        let reply = self.op(tx, c, m, io);
        if lent {
            syscall(Syscall::CapDelete, LENT, [0; 4]);
        }
        let saved = syscall(Syscall::ReplySave, 0, [0; 4]);
        if saved.status == 0 {
            self.pend[self.npend] = (Pend::Call(saved.msg[0]), reply);
            self.npend += 1;
            if self.npend == MAX_PEND {
                self.close(tx);
            }
        } else {
            // Nowhere to set it aside: answered with the group, now.
            self.close(tx);
            syscall(Syscall::Reply, 0, reply);
        }
    }

    /// A call changing the rings: the reply, and a capability to grant
    /// with it.
    fn control(&mut self, c: u64, m: [u64; 4], lent: bool) -> ([u64; 4], Option<u64>) {
        if c == 0 {
            return (reply(Err(Status::Denied)), None);
        }
        match m[0] {
            fs::RING_ATTACH => (reply(self.ring_attach(c, m[1], lent)), None),
            fs::RING_START => match self.ring_start(c) {
                Ok(g) => (reply(Ok([0; 3])), Some(g)),
                Err(e) => (reply(Err(e)), None),
            },
            fs::RING_DOORBELL => match self.ring_doorbell(c) {
                Ok(g) => (reply(Ok([0; 3])), Some(g)),
                Err(e) => (reply(Err(e)), None),
            },
            _ => (reply(Err(Status::Invalid)), None),
        }
    }

    // ---- leases ----

    /// Tells Sentinel, if there is one, of what a lease came to. A call it
    /// was restarted under is made again; without it (no capability, or it
    /// gave up) the lease goes on unrecorded.
    fn record(&self, kind: u64, owner: u64, borrower: u64, lease: u64) {
        let what = kind | owner << 16 | borrower << 32;
        for _ in 0..3 {
            let r = syscall(Syscall::Call, RECORD, [record::APPEND, what, lease, 0]);
            if r.status != Error::PeerRestarted.code() {
                break;
            }
        }
    }

    /// `LEASE`: the reply's words and the capability to grant.
    fn lease(&mut self, c: u64, borrower: u64, m: [u64; 4], lent: bool) -> R<(u64, u64)> {
        let io = if lent { Io::Lent } else { Io::None };
        let path = Fs::take_path(m[1], io)?;
        if m[2] == 0 {
            return Err(Status::Invalid);
        }
        let root = self.root(c).ok_or(Status::NotFound)?;
        let dir = match self.walk(root, path, true, B_WALK)? {
            Walked::Dir(d) => d,
            Walked::Entry(d, name) => {
                let f = self.lookup(d, name).ok_or(Status::NotFound)?;
                Inode::of(f.ino)
            }
        };
        if dir.kind() != KIND_DIR {
            return Err(Status::NotDir);
        }
        let now = ticks();
        let live = self.leases.iter().flatten().filter(|l| l.owner == c && l.until > now);
        if live.count() >= MAX_PER_LENDER {
            return Err(Status::NoSpace);
        }
        let at = self
            .leases
            .iter()
            .position(|l| l.is_none_or(|l| l.until <= now))
            .ok_or(Status::NoSpace)?;
        self.end_lease(at);
        // Ticks count from the boot, so a number past them is one that no
        // lease of an earlier instance of this server had either.
        self.lent = (self.lent + 1).max(now << 8);
        let badge = LEASE_BIT | (self.lent & 0xff_ffff_ffff) << 8 | at as u64;
        let slot = LEASE_SLOTS + at as u64;
        if syscall(Syscall::CapMint, SERVICE, [slot, WRITE | GRANT | GRANT_REPLY, badge, 0]).status != 0 {
            return Err(Status::Invalid);
        }
        let cap = Fs::mint(slot, WRITE | GRANT | GRANT_REPLY, 0)?;
        self.record(record::LENT, c, borrower, badge);
        self.leases[at] = Some(Lease {
            badge,
            owner: c,
            dir: dir.handle(),
            until: now.saturating_add(m[2]),
            borrower,
        });
        Ok((badge, cap))
    }

    /// Ends lease `at`, if one is there: its capability and every copy go.
    fn end_lease(&mut self, at: usize) {
        if let Some(l) = self.leases[at].take() {
            self.record(record::ENDED, l.owner, l.borrower, l.badge);
        }
        syscall(Syscall::CapRevoke, LEASE_SLOTS + at as u64, [0; 4]);
        syscall(Syscall::CapDelete, LEASE_SLOTS + at as u64, [0; 4]);
    }

    /// A call through a lent capability: reading under its directory,
    /// cloning from it into the borrower's container, and nothing else.
    fn leased(&mut self, tx: &mut Tx, badge: u64, m: [u64; 4], lent: bool) -> [u64; 4] {
        let lease = self
            .leases
            .get((badge & 0xff) as usize)
            .copied()
            .flatten()
            .filter(|l| l.badge == badge && ticks() < l.until);
        let allowed = match m[0] {
            fs::OPEN => m[2] & !(fs::DIRECTORY | fs::NOFOLLOW) == 0,
            fs::READ | fs::STAT | fs::READDIR | fs::READLINK => true,
            fs::CLONE => lease.is_some_and(|l| l.borrower != 0),
            _ => false,
        };
        // The directory, unless it has been removed since.
        let dir = lease.and_then(|l| Some((l.owner, self.node(l.owner, l.dir).ok()?)));
        let Some((owner, dir)) = dir.filter(|_| allowed) else {
            return reply(Err(Status::Denied));
        };
        let io = if lent { Io::Lent } else { Io::None };
        let borrower = lease.map_or(0, |l| l.borrower);
        if m[0] == fs::CLONE {
            let r = self.clone_file(tx, (owner, dir.ino), borrower, m, io);
            if r[0] == Status::Ok as u64 {
                self.record(record::CLONED, owner, borrower, badge);
            }
            return r;
        }
        self.view = Some(dir.ino);
        let r = self.op(tx, owner, m, io);
        self.view = None;
        if m[0] == fs::OPEN && r[0] == Status::Ok as u64 {
            self.record(record::OPENED, owner, borrower, badge);
        }
        r
    }

    /// `CLONE`: a new file in container `to` sharing the blocks of one in
    /// the directory lent by `from`, undone whole if it fails half-way.
    fn clone_file(&mut self, tx: &mut Tx, from: (u64, u64), to: u64, m: [u64; 4], io: Io) -> [u64; 4] {
        let touched = tx.touched;
        let r = self.try_clone(tx, from, to, m, io);
        if r.is_err() && tx.touched != touched {
            tx.reset();
            self.reload();
            self.count_shares();
        }
        reply(r.map(|_| [0; 3]))
    }

    fn try_clone(&mut self, tx: &mut Tx, from: (u64, u64), to: u64, m: [u64; 4], io: Io) -> R<()> {
        let len = m[1].checked_add(m[2]).ok_or(Status::Invalid)?;
        let paths = Fs::take_path(len, io)?;
        let (source, dest) = paths.split_at(m[1] as usize);
        // The source, seen as the borrower sees it.
        self.view = Some(from.1);
        let found = self.root(from.0).ok_or(Status::NotFound).and_then(|root| {
            match self.walk(root, source, false, B_WALK)? {
                Walked::Dir(_) => Err(Status::IsDir),
                Walked::Entry(d, name) => self.lookup(d, name).ok_or(Status::NotFound),
            }
        });
        self.view = None;
        let src = Inode::of(found?.ino);
        match src.kind() {
            KIND_FILE => {}
            KIND_DIR => return Err(Status::IsDir),
            _ => return Err(Status::TooManyLinks),
        }
        // Larger files are not cloned; the caller copies them.
        let mut blocks = 0;
        self.sharable(src, |_| blocks += 1);
        if src.size() > (DIRECT + PER_IND) * fs::BLOCK || self.nshared.get() + blocks > MAX_SHARED {
            return Err(Status::NoSpace);
        }
        let root = self.root(to).ok_or(Status::NotFound)?;
        let (dir, name) = match self.walk(root, dest, true, B_WALK2)? {
            Walked::Dir(_) => return Err(Status::Exists),
            Walked::Entry(d, name) => (d, name),
        };
        if self.lookup(dir, name).is_some() {
            return Err(Status::Exists);
        }
        let n = self.alloc_inode(tx, to, KIND_FILE, dir.ino)?;
        self.add_entry(tx, dir, name, n)?;
        for i in 0..DIRECT {
            n.set_ptr(i, src.ptr(i));
        }
        let ind = src.ptr(DIRECT);
        if ind != 0 {
            // An indirect block of its own, so that either file's can change.
            let own = self.alloc(tx, n.ino)?;
            tx.get(own, true);
            read_block(ind, in_group(own).unwrap());
            n.set_ptr(DIRECT, own);
        }
        n.set_size(src.size());
        tx.inode(n);
        // Last, when nothing can fail: counted as the files now hold them.
        self.sharable(src, |b| self.share(b));
        Ok(())
    }

    // ---- rings ----

    fn ring_of(&self, c: u64) -> Option<usize> {
        self.rings
            .iter()
            .position(|r| r.is_some_and(|r| r.container == c))
    }

    /// Takes page `page` of container `c`'s ring, lent in this call.
    fn ring_attach(&mut self, c: u64, page: u64, lent: bool) -> R<[u64; 3]> {
        if !lent || page >= ring::PAGES {
            return Err(Status::Invalid);
        }
        if page == 0 {
            if let Some(r) = self.ring_of(c) {
                self.detach(r);
            }
            let r = self
                .rings
                .iter()
                .position(|r| r.is_none())
                .ok_or(Status::InUse)?;
            self.rings[r] = Some(Ring {
                container: c,
                attached: 0,
                started: false,
            });
        }
        let r = self.ring_of(c).ok_or(Status::Invalid)?;
        let mut g = self.rings[r].unwrap();
        if g.started || page != g.attached {
            return Err(Status::Invalid);
        }
        let slot = RING_PAGES + r as u64 * ring::PAGES + page;
        // A copy of what was lent: the lent capability goes after the call.
        if syscall(Syscall::CapMint, LENT, [slot, ALL, 0, 0]).status != 0 {
            return Err(Status::Invalid);
        }
        let va = RING_VA + r as u64 * RING_STRIDE + page * 4096;
        if syscall(Syscall::FrameMap, slot, [va, 1, 0, 0]).status != 0 {
            syscall(Syscall::CapDelete, slot, [0; 4]);
            return Err(Status::Invalid);
        }
        g.attached += 1;
        self.rings[r] = Some(g);
        Ok([0; 3])
    }

    /// Drops ring `r`: its pages, and the client's copies of its
    /// completion notification.
    fn detach(&mut self, r: usize) {
        let Some(g) = self.rings[r].take() else {
            return;
        };
        for p in 0..g.attached {
            // Deleting the capability unmaps the page.
            syscall(
                Syscall::CapDelete,
                RING_PAGES + r as u64 * ring::PAGES + p,
                [0; 4],
            );
        }
        syscall(Syscall::CapRevoke, RING_NTFN + r as u64, [0; 4]);
    }

    /// Starts container `c`'s ring; the completion notification to grant.
    fn ring_start(&mut self, c: u64) -> R<u64> {
        let r = self.ring_of(c).ok_or(Status::NotFound)?;
        let mut g = self.rings[r].unwrap();
        if g.started || g.attached != ring::PAGES {
            return Err(Status::Invalid);
        }
        let page = RING_VA + r as u64 * RING_STRIDE;
        for off in (0..ring::SQ).step_by(4) {
            hdr(page, off).store(0, Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        g.started = true;
        self.rings[r] = Some(g);
        Fs::mint(RING_NTFN + r as u64, READ, 0)
    }

    /// The doorbell, badged with ring `r`'s bit, to grant.
    fn ring_doorbell(&mut self, c: u64) -> R<u64> {
        let r = self.ring_of(c).ok_or(Status::NotFound)?;
        if !self.rings[r].unwrap().started {
            return Err(Status::Invalid);
        }
        Fs::mint(DOORBELL, WRITE, 1 << r)
    }

    fn mint(src: u64, rights: u64, badge: u64) -> R<u64> {
        syscall(Syscall::CapDelete, MINT, [0; 4]);
        match syscall(Syscall::CapMint, src, [MINT, rights, badge, 0]).status {
            0 => Ok(MINT),
            _ => Err(Status::Invalid),
        }
    }

    /// Takes one ring submission into the open group, from the first ring
    /// (in turn) with one and room for its completion. Returns whether it
    /// did. Its completion, and its slot, are given back when the group
    /// commits.
    fn take_ring(&mut self, tx: &mut Tx) -> bool {
        for k in 0..MAX_RINGS {
            let r = (self.next_ring + k) % MAX_RINGS;
            let Some(g) = self.rings[r].filter(|g| g.started) else {
                continue;
            };
            let page = RING_VA + r as u64 * RING_STRIDE;
            let taken = self.ring_pend[r];
            let head = hdr(page, ring::SQ_HEAD).load(Ordering::Relaxed);
            let tail = hdr(page, ring::SQ_TAIL).load(Ordering::Acquire);
            let cq_tail = hdr(page, ring::CQ_TAIL).load(Ordering::Relaxed);
            let cq_head = hdr(page, ring::CQ_HEAD).load(Ordering::Acquire);
            if tail.wrapping_sub(head) > ring::ENTRIES
                || cq_tail.wrapping_sub(cq_head) > ring::ENTRIES
            {
                say!("ring {r}: indices out of range; dropping it");
                self.detach(r);
                continue;
            }
            let next = head.wrapping_add(taken);
            if next == tail || tail.wrapping_sub(head) < taken {
                continue;
            }
            if cq_tail.wrapping_sub(cq_head) + taken >= ring::ENTRIES {
                continue; // no room for the completion: the client reaps first
            }
            let sqe = page as usize + ring::SQ + (next % ring::ENTRIES) as usize * ring::SQE;
            // SAFETY: inside the ring page, mapped while attached.
            let w = |i: usize| unsafe { ((sqe + 8 * i) as *const u64).read_volatile() };
            let (op, tag, m, off) = (w(0), w(1), [w(0), w(2), w(3), w(4)], w(5));
            let reply = if op >= fs::RING_ATTACH || off >= ring::DATA {
                reply(Err(Status::Invalid))
            } else {
                // Closing the group first only makes room in the ring.
                self.admit(tx, op);
                let io = Io::Shared {
                    va: page + 4096 + off,
                    len: (ring::DATA - off).min(fs::BLOCK) as usize,
                };
                self.op(tx, g.container, m, io)
            };
            self.pend[self.npend] = (Pend::Ring(r, tag), reply);
            self.npend += 1;
            self.ring_pend[r] += 1;
            self.ring_ops += 1;
            self.next_ring = (r + 1) % MAX_RINGS;
            if self.npend == MAX_PEND {
                self.close(tx);
            }
            return true;
        }
        false
    }

    /// Completes ring `r`'s oldest submission taken, with tag `tag` and
    /// answer `m`: the group holding it has committed.
    fn post(&mut self, r: usize, tag: u64, m: [u64; 4]) {
        if self.rings[r].is_none() {
            return; // dropped since
        }
        let page = RING_VA + r as u64 * RING_STRIDE;
        let head = hdr(page, ring::SQ_HEAD).load(Ordering::Relaxed);
        let cq_tail = hdr(page, ring::CQ_TAIL).load(Ordering::Relaxed);
        let cq_head = hdr(page, ring::CQ_HEAD).load(Ordering::Acquire);
        if cq_tail.wrapping_sub(cq_head) >= ring::ENTRIES {
            say!("ring {r}: completions overrun; dropping it");
            self.detach(r);
            return;
        }
        let cqe = page as usize + ring::CQ + (cq_tail % ring::ENTRIES) as usize * ring::CQE;
        for (i, v) in [tag, m[0], m[1], m[2], m[3]].iter().enumerate() {
            // SAFETY: inside the ring page, mapped while attached.
            unsafe { ((cqe + 8 * i) as *mut u64).write_volatile(*v) };
        }
        hdr(page, ring::CQ_TAIL).store(cq_tail.wrapping_add(1), Ordering::Release);
        hdr(page, ring::SQ_HEAD).store(head.wrapping_add(1), Ordering::Release);
    }

    /// After posting ring `r`'s completions: wakes its client if it sleeps
    /// waiting for as many as it has (coalesced), or whatever it asked
    /// for if the ring is out of work or room, so it can refill it.
    fn ring_posted(&mut self, r: usize) {
        let page = RING_VA + r as u64 * RING_STRIDE;
        let have = hdr(page, ring::CQ_TAIL)
            .load(Ordering::Relaxed)
            .wrapping_sub(hdr(page, ring::CQ_HEAD).load(Ordering::Acquire));
        self.wake_client(r, page, have);
        let idle = hdr(page, ring::SQ_HEAD).load(Ordering::Relaxed)
            == hdr(page, ring::SQ_TAIL).load(Ordering::Acquire);
        if (idle || have >= ring::ENTRIES) && self.rings[r].is_some() {
            fence(Ordering::SeqCst);
            self.wake_client(r, page, ring::ENTRIES);
        }
    }

    /// Signals ring `r`'s client if it sleeps waiting for at most
    /// `pending` completions; clears its request, so it is signalled once.
    fn wake_client(&mut self, r: usize, page: u64, pending: u32) {
        let w = hdr(page, ring::CLIENT_WAITING);
        let want = w.load(Ordering::Acquire);
        if want != 0
            && want <= pending
            && w.compare_exchange(want, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            syscall(Syscall::Signal, RING_NTFN + r as u64, [0; 4]);
            self.signals += 1;
        }
    }

    /// Whether some ring has a submission it has room to complete.
    fn ring_work(&self) -> bool {
        (0..MAX_RINGS).any(|r| {
            let page = RING_VA + r as u64 * RING_STRIDE;
            self.rings[r].is_some_and(|g| g.started)
                && hdr(page, ring::SQ_HEAD).load(Ordering::Relaxed)
                    != hdr(page, ring::SQ_TAIL).load(Ordering::Acquire)
                && hdr(page, ring::CQ_TAIL)
                    .load(Ordering::Relaxed)
                    .wrapping_sub(hdr(page, ring::CQ_HEAD).load(Ordering::Acquire))
                    < ring::ENTRIES
        })
    }

    /// Tells every ring's client whether this server sleeps.
    fn need_wakeup(&self, on: bool) {
        for r in 0..MAX_RINGS {
            if self.rings[r].is_some_and(|g| g.started) {
                let page = RING_VA + r as u64 * RING_STRIDE;
                hdr(page, ring::FLAGS).store(on as u32 * ring::NEED_WAKEUP, Ordering::Relaxed);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    let mut f = Fs::mount();
    let mut tx = Tx::new();
    let accept = CapTransfer {
        grant: None,
        accept: Some(LENT as u16),
    };
    loop {
        // Ring submissions first, into the group.
        if f.take_ring(&mut tx) {
            continue;
        }
        let r = if f.npend > 0 || group_len() > 0 {
            // A group is open: take what else is waiting, and close it
            // when nothing is.
            let r = syscall_x(Syscall::NBRecv, SERVICE, [0; 4], accept);
            if r.status == Error::WouldBlock.code() {
                f.close(&mut tx);
                continue;
            }
            r
        } else {
            // About to sleep: ask for the doorbell, then look once more,
            // so a submission made meanwhile is either seen here or
            // rings it.
            f.need_wakeup(true);
            fence(Ordering::SeqCst);
            if f.ring_work() {
                f.need_wakeup(false);
                continue;
            }
            let r = syscall_x(Syscall::Recv, SERVICE, [0; 4], accept);
            f.need_wakeup(false);
            r
        };
        if r.status == Error::Notified.code() {
            f.wakeups += 1;
            if f.wakeups % 64 == 0 {
                say!(
                    "rings: {} requests, {} doorbells, {} completion signals",
                    f.ring_ops,
                    f.wakeups,
                    f.signals
                );
            }
            continue;
        }
        if r.status != 0 {
            f.close(&mut tx);
            continue;
        }
        f.call(&mut tx, r.badge, r.msg, r.cap == Some(LENT as u16));
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    say!("panic: {info}");
    crash("panic")
}
