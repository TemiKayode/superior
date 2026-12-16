//! `arg 47`, the filesystem server's share of the IPC-interface fuzzer
//! (`boot/fuzz-fs.manifest`, `cargo xtask fuzz-test`). It has a boot and
//! a disk of its own: the other fuzzer writes sectors at random.
//!
//! It calls the real filesystem server with every operation and numbers
//! past them; paths made of the components that matter to a path walk
//! (`..`, `.`, empty, too long, not UTF-8, links to links); handles it was
//! given and ones it made up; a frame, an endpoint or nothing lent; and
//! the shared ring, set up properly and then filled with rubbish. It
//! lends folders to itself (`lends`), clones out of them and calls through
//! the lease with anything at all.
//!
//! The server may answer anything it defines, but it must answer and not
//! crash. Every few calls a file the fuzzer never names, `keep/canary`,
//! must read back as written.

use super::fuzz::{Rng, rng};
use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::interfaces::{Status, fs};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const FS: u64 = 0;
const CONTROL: u64 = 1;
const UNTYPED: u64 = 2;
/// The filesystem, badged to lend to the fuzzer itself, and its lease.
const LENDER: u64 = 3;
const LEASE: u64 = 6;
/// The frame paths and data are lent in, and the one given as the ring.
const BUF: u64 = 4;
const RING: u64 = 5;
const BUF_VA: u64 = USER_BASE + 0x4000_0000;
const RING_VA: u64 = USER_BASE + 0x4001_0000;
/// Where the ring's doorbell and completion notification arrive.
const DOORBELL: u64 = 16;
const COMPLETION: u64 = 17;

const CALLS: u64 = 6000;
const CHECK_EVERY: u64 = 40;
const CANARY: &[u8] = b"the fuzzer never names this file, so it must not change\n";

/// Path components. None is `keep` or `canary`.
const PARTS: [&[u8]; 12] = [b"a", b"b", b"c", b"d", b"..", b".", b"", b"l", b"m", b"\xff\xfe", b"a b", b"\0"];

fn buffer() -> &'static mut [u8] {
    // SAFETY: the frame in BUF is mapped here.
    unsafe { core::slice::from_raw_parts_mut(BUF_VA as *mut u8, 4096) }
}

fn lend(m: [u64; 4], grant: Option<u16>, accept: Option<u16>) -> superior_sys::Ret {
    syscall_x(Syscall::Call, FS, m, CapTransfer { grant, accept })
}

/// A call naming `path`: its reply.
fn path_call(op: u64, path: &[u8], extra: u64) -> [u64; 4] {
    buffer()[..path.len()].copy_from_slice(path);
    lend([op, path.len() as u64, extra, 0], Some(BUF as u16), None).msg
}

/// Writes a random path at `at` in the buffer: its length.
fn path(rng: &mut Rng, at: usize) -> usize {
    let b = &mut buffer()[at..];
    let mut n = 0;
    let parts = if rng.chance(20) { 40 } else { 1 + rng.below(4) };
    for k in 0..parts {
        if k > 0 || rng.chance(4) {
            b[n] = b'/';
            n += 1;
        }
        if rng.chance(30) {
            // A name at, or past, the longest allowed.
            let len = fs::MAX_NAME - 1 + rng.below(4) as usize;
            if n + len >= 1900 {
                break;
            }
            b[n..n + len].fill(b'x');
            n += len;
        } else {
            let p = PARTS[rng.below(PARTS.len() as u64) as usize];
            if n + p.len() >= 1900 {
                break;
            }
            b[n..n + p.len()].copy_from_slice(p);
            n += p.len();
        }
    }
    n
}

pub fn fuzzer() -> ! {
    let mut t = Checks(0, "fuzz-fs");
    let mut rng = rng();
    for (slot, va) in [(BUF, BUF_VA), (RING, RING_VA)] {
        let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, slot, 0]).status == 0;
        let mapped = syscall(Syscall::FrameMap, slot, [va, 1, 0, 0]).status == 0;
        t.check(made && mapped, format_args!("a frame to lend"));
    }
    say!("fuzz-fs: {CALLS} calls");

    let ok = Status::Ok as u64;
    path_call(fs::MKDIR, b"keep", 0);
    let r = path_call(fs::OPEN, b"keep/canary", fs::CREATE);
    let canary = r[1];
    buffer()[..CANARY.len()].copy_from_slice(CANARY);
    let w = lend([fs::WRITE, canary, 0, CANARY.len() as u64], Some(BUF as u16), None);
    t.check(r[0] == ok && w.msg[0] == ok, format_args!("keep/canary written"));
    let kept = path_call(fs::OPEN, b"keep", 0)[1];

    // Handles the server gave, to use again.
    let mut handles = [0u64; 16];
    let mut seen = [0u64; 18];
    let (mut refused, mut rings, mut opened) = (0u64, 0u64, 0u64);
    let mut clones = 0u64;
    for n in 0..CALLS {
        let op = match rng.below(20) {
            0 => rng.word(),
            1 => 19 + rng.below(40),
            2..=5 => fs::OPEN,
            _ => 1 + rng.below(18),
        };
        // The ring's operations are mostly made in order, below.
        if matches!(op, fs::RING_ATTACH | fs::RING_START) && rng.chance(8) {
            for page in 0..fs::ring::PAGES {
                lend([fs::RING_ATTACH, page, 0, 0], Some(RING as u16), None);
            }
            syscall(Syscall::CapDelete, COMPLETION, [0; 4]);
            syscall(Syscall::CapDelete, DOORBELL, [0; 4]);
            rings += (lend([fs::RING_START, 0, 0, 0], None, Some(COMPLETION as u16)).msg[0] == ok) as u64;
            lend([fs::RING_DOORBELL, 0, 0, 0], None, Some(DOORBELL as u16));
        }
        let mut handle = match rng.below(4) {
            0 => rng.word(),
            _ => handles[rng.below(handles.len() as u64) as usize],
        };
        if handle == canary || handle == kept {
            handle = 0;
        }
        let mut msg = [op, rng.word(), rng.word(), rng.word()];
        match op {
            // A lease asked for is taken by no one: the server's table
            // fills, and its entries time out.
            fs::OPEN | fs::MKDIR | fs::UNLINK | fs::READLINK | fs::LEASE => {
                let len = path(&mut rng, 0) as u64;
                if !rng.chance(10) {
                    msg[1] = len;
                }
                // Open flags: mostly ones that exist.
                if op == fs::OPEN && !rng.chance(8) {
                    msg[2] = rng.below(32);
                }
            }
            fs::RENAME | fs::SYMLINK => {
                let from = path(&mut rng, 0);
                let to = path(&mut rng, from) as u64;
                if !rng.chance(10) {
                    msg[1] = from as u64;
                    msg[2] = to;
                }
            }
            fs::READ | fs::WRITE | fs::STAT | fs::READDIR | fs::TRUNCATE => {
                msg[1] = handle;
                if op == fs::READDIR && !rng.chance(8) {
                    msg[3] = rng.below(2);
                }
            }
            _ => {}
        }
        let grant = match rng.below(10) {
            0 => None,
            1 => Some(FS as u16),
            2 => Some(rng.below(32) as u16),
            _ => Some(BUF as u16),
        };
        // A page given to the ring stays with the server.
        let grant = if op == fs::RING_ATTACH && grant == Some(BUF as u16) { Some(RING as u16) } else { grant };
        let r = lend(msg, grant, None);
        if r.status == Error::InvalidCapability.code() || r.status == Error::InsufficientRights.code() {
            refused += 1;
        } else if r.status != 0 {
            t.check(false, format_args!("call {n} [{msg:x?}] failed in the kernel: status {}", r.status));
            break;
        } else {
            let s = r.msg[0];
            seen[s.min(17) as usize] += 1;
            if s > 16 {
                t.check(false, format_args!("call {n} (op {op:#x}) answered with status {s:#x}, not one it defines"));
            }
            if op == fs::OPEN && s == ok {
                handles[(opened % handles.len() as u64) as usize] = r.msg[1];
                opened += 1;
            }
        }
        // A lease on the canary's folder or some other, and calls through
        // it: clones above all, which share blocks with what they came
        // from, so writing them must leave it alone.
        if rng.chance(12) {
            let len = match rng.below(3) {
                0 => path(&mut rng, 0),
                k => {
                    let dir: &[u8] = if k == 1 { b"keep" } else { b"" };
                    buffer()[..dir.len()].copy_from_slice(dir);
                    dir.len()
                }
            };
            syscall(Syscall::CapDelete, LEASE, [0; 4]);
            let x = CapTransfer { grant: Some(BUF as u16), accept: Some(LEASE as u16) };
            syscall_x(Syscall::Call, LENDER, [fs::LEASE, len as u64, 200, 0], x);
        }
        if rng.chance(4) {
            let from: &[u8] = if rng.chance(2) { b"canary" } else { b"keep/canary" };
            let to: &[u8] = [&b"a"[..], b"b", b"c", b"d"][rng.below(4) as usize];
            buffer()[..from.len()].copy_from_slice(from);
            buffer()[from.len()..from.len() + to.len()].copy_from_slice(to);
            let mut m = [fs::CLONE, from.len() as u64, to.len() as u64, 0];
            if rng.chance(6) {
                m = [rng.below(24), rng.word(), rng.word(), rng.word()];
            }
            let x = CapTransfer { grant: Some(BUF as u16), accept: None };
            let r = syscall_x(Syscall::Call, LEASE, m, x);
            if r.status == 0 && r.msg[0] > 16 {
                t.check(false, format_args!("call {n} through a lease answered {:#x}", r.msg[0]));
            }
            if r.status == 0 && r.msg[0] == ok && m[0] == fs::CLONE {
                clones += 1;
                // Write the clone at once: its own block, not the canary's.
                let h = path_call(fs::OPEN, to, 0);
                buffer()[..16].fill(b'!');
                lend([fs::WRITE, h[1], rng.below(64), 16], Some(BUF as u16), None);
                if rng.chance(2) {
                    lend([fs::TRUNCATE, h[1], rng.below(16), 0], None, None);
                }
                if rng.chance(2) {
                    path_call(fs::UNLINK, to, 0);
                }
            }
        }
        // Rubbish in the ring's header and queues, then its doorbell.
        if rng.chance(6) {
            for _ in 0..1 + rng.below(12) {
                let at = match rng.below(3) {
                    0 => rng.below(48),
                    1 => fs::ring::SQ as u64 / 8 + rng.below(128),
                    _ => fs::ring::SQ_TAIL as u64 / 8,
                };
                let mut v = rng.word();
                if v == canary || v == kept {
                    v = 0;
                }
                // SAFETY: a word of the ring's frame, mapped at RING_VA.
                unsafe { ((RING_VA + at * 8) as *mut u64).write_volatile(v) };
            }
            syscall(Syscall::Signal, DOORBELL, [1, 0, 0, 0]);
        }
        if (n + 1) % CHECK_EVERY == 0 {
            probe(&mut t, canary, n + 1);
        }
    }
    probe(&mut t, canary, CALLS);
    say!(
        "fuzz-fs: fs: ok {}, not found {}, invalid {}, exists {}, not a directory {}, other {}",
        seen[0],
        seen[1],
        seen[4],
        seen[6],
        seen[8],
        seen.iter().sum::<u64>() - seen[0] - seen[1] - seen[4] - seen[6] - seen[8]
    );
    say!("fuzz-fs: {opened} files opened, {rings} rings started, {refused} calls refused by the kernel");
    t.check(clones > 0, format_args!("{clones} files cloned and written"));
    say!("fuzz-fs: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

/// The server still answers, and the file the fuzzer never named is as it
/// was written.
fn probe(t: &mut Checks, canary: u64, after: u64) {
    let ok = Status::Ok as u64;
    let r = path_call(fs::OPEN, b"keep/canary", 0);
    buffer()[..CANARY.len()].fill(0);
    let read = lend([fs::READ, r[1], 0, 4096], Some(BUF as u16), None).msg;
    if r[0] != ok || r[1] != canary || r[2] != CANARY.len() as u64 || read[0] != ok || &buffer()[..CANARY.len()] != CANARY {
        t.check(false, format_args!("after {after} calls keep/canary opens as {r:x?} and reads as {read:x?}"));
    }
}
