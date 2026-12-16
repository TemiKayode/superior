//! `arg 55`, the copy-on-write test (`boot/cow.manifest`, `cargo xtask
//! cow-test`): a component lends a folder to itself (`lends`), so it can
//! clone files out of it and then change either side. Blocks are shared
//! until one side writes, the count survives a restart of the server, and
//! nothing is leaked once every file is gone.

use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_objects::interfaces::{Status, fs};
use superior_sys::tree::{Buf, call, named};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const VA: u64 = USER_BASE + 0x4000_0000;
const FS: u64 = 0;
const CONTROL: u64 = 1;
const UNTYPED: u64 = 2;
const FRAME: u64 = 4;
const LEASE: u64 = 5;
/// The capability the manager badged with who may borrow: ourselves.
const LENDER: u64 = 6;
/// `[OP_KILL, component]`: the fault injector's.
const OP_KILL: u64 = 3;
/// The filesystem server's number in the manifest.
const SERVER: u64 = 2;

/// Blocks of the big file: past the inode's 9 direct ones.
const BIG: u64 = 20;

fn handle(f: Buf, path: &str, flags: u64) -> u64 {
    named(FS, f, fs::OPEN, path.as_bytes(), flags).map_or(u64::MAX, |r| r[1])
}

fn put(f: Buf, path: &str, at: u64, byte: u8, len: u64) -> bool {
    let h = handle(f, path, fs::CREATE);
    f.bytes()[..len as usize].fill(byte);
    call(FS, f, [fs::WRITE, h, at, len]).is_ok()
}

/// Whether the `len` bytes at `at` of `path` are all `byte`.
fn is(f: Buf, path: &str, at: u64, byte: u8, len: u64) -> bool {
    let h = handle(f, path, 0);
    call(FS, f, [fs::READ, h, at, len]).is_ok_and(|r| r[1] == len && f.bytes()[..len as usize].iter().all(|&b| b == byte))
}

fn letter(block: u64) -> u8 {
    b'a' + (block % 26) as u8
}

/// Whether blocks `blocks` of `path` hold their letters.
fn whole(f: Buf, path: &str, blocks: impl IntoIterator<Item = u64>) -> bool {
    blocks.into_iter().all(|k| is(f, path, k * fs::BLOCK, letter(k), fs::BLOCK))
}

fn size(f: Buf, path: &str) -> u64 {
    named(FS, f, fs::OPEN, path.as_bytes(), 0).map_or(u64::MAX, |r| r[2])
}

fn free(f: Buf) -> u64 {
    call(FS, f, [fs::STATFS, 0, 0, 0]).map_or(0, |r| r[1])
}

fn unlink(f: Buf, path: &str) -> bool {
    named(FS, f, fs::UNLINK, path.as_bytes(), 0).is_ok()
}

fn lend(f: Buf, through: u64) -> bool {
    syscall(Syscall::CapDelete, LEASE, [0; 4]);
    f.bytes()[..3].copy_from_slice(b"src");
    let x = CapTransfer {
        grant: Some(f.slot as u16),
        accept: Some(LEASE as u16),
    };
    let r = syscall_x(Syscall::Call, through, [fs::LEASE, 3, 100_000, 0], x);
    r.status == 0 && r.msg[0] == Status::Ok as u64
}

fn clone(f: Buf, from: &str, to: &str) -> Result<(), Status> {
    let (a, b) = (from.as_bytes(), to.as_bytes());
    f.bytes()[..a.len()].copy_from_slice(a);
    f.bytes()[a.len()..a.len() + b.len()].copy_from_slice(b);
    call(LEASE, f, [fs::CLONE, a.len() as u64, b.len() as u64, 0]).map(drop)
}

pub fn client() -> ! {
    let mut t = Checks(0, "cow");
    syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, FRAME, 0]);
    syscall(Syscall::FrameMap, FRAME, [VA, 1, 0, 0]);
    let f = Buf { slot: FRAME, va: VA };

    // Folders with their entry blocks made, to count from.
    let made = ["src", "out"].iter().all(|d| named(FS, f, fs::MKDIR, d.as_bytes(), 0).is_ok())
        && ["src/x", "out/x"].iter().all(|p| put(f, p, 0, b'x', 1) && unlink(f, p));
    let empty = free(f);
    let wrote = put(f, "src/small", 0, b's', 5) && (0..BIG).all(|k| put(f, "src/big", k * fs::BLOCK, letter(k), fs::BLOCK));
    t.check(made && wrote, format_args!("a small file and one of {BIG} blocks"));

    t.check(lend(f, FS) && clone(f, "small", "out/no") == Err(Status::Denied), format_args!("no borrower, no clone"));
    let before = free(f);
    let cloned = lend(f, LENDER) && clone(f, "small", "out/small").is_ok() && clone(f, "big", "out/big").is_ok();
    let used = before - free(f);
    t.check(cloned && used == 1, format_args!("cloned both, for {used} block (the big file's indirect one)"));
    let again = clone(f, "small", "out/small");
    let folder = clone(f, "", "out/dir");
    t.check(
        again == Err(Status::Exists) && folder == Err(Status::IsDir),
        format_args!("no clone over a file, or of a folder ({again:?}, {folder:?})"),
    );

    // Either side writes: only its own.
    let changed = put(f, "src/small", 0, b'S', 5)
        && put(f, "out/big", 2 * fs::BLOCK, b'Z', 100)
        && put(f, "out/big", 15 * fs::BLOCK, b'Y', 100);
    t.check(
        changed && is(f, "out/small", 0, b's', 5) && is(f, "src/small", 0, b'S', 5),
        format_args!("writing the original leaves its clone"),
    );
    t.check(
        whole(f, "src/big", 0..BIG)
            && is(f, "out/big", 2 * fs::BLOCK, b'Z', 100)
            && is(f, "out/big", 2 * fs::BLOCK + 100, letter(2), 100)
            && is(f, "out/big", 15 * fs::BLOCK, b'Y', 100)
            && is(f, "out/big", 15 * fs::BLOCK + 100, letter(15), 100),
        format_args!("writing the clone leaves the original, direct and indirect"),
    );
    let h = handle(f, "out/big", 0);
    let cut = call(FS, f, [fs::TRUNCATE, h, 12 * fs::BLOCK + 10, 0]).is_ok()
        && call(FS, f, [fs::TRUNCATE, h, 14 * fs::BLOCK, 0]).is_ok();
    t.check(
        cut && whole(f, "src/big", 0..BIG) && is(f, "out/big", 12 * fs::BLOCK + 10, 0, 100),
        format_args!("cutting the clone short leaves the original"),
    );

    let killed = syscall(Syscall::Call, CONTROL, [OP_KILL, SERVER, 0, 0]);
    t.check(killed.status == 0 && killed.msg[0] == 0, format_args!("the server killed"));
    t.check(
        size(f, "out/big") == 14 * fs::BLOCK && whole(f, "src/big", 0..BIG),
        format_args!("the new one reads the same"),
    );
    let gone = unlink(f, "src/big") && unlink(f, "src/small");
    let filled = (0..BIG).all(|k| put(f, "src/new", k * fs::BLOCK, b'#', fs::BLOCK));
    t.check(
        gone && filled && is(f, "out/small", 0, b's', 5) && whole(f, "out/big", [0, 1, 3, 4, 9, 10, 11]),
        format_args!("with the originals gone and their room reused, the clones hold"),
    );
    let cleared = ["src/new", "out/big", "out/small"].iter().all(|p| unlink(f, p));
    let left = free(f);
    t.check(cleared && left == empty, format_args!("every block given back ({left} free, {empty} before)"));

    say!("cow: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}
