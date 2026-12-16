//! `args 51 and 52`, the folder-lease test (`boot/fs-lease.manifest`,
//! `cargo xtask lease-test`): the owner (51) lends a directory of its
//! container to the borrower (52), which has no other way to the
//! filesystem, and the borrower checks what it can and cannot reach.

use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::interfaces::{Status, fs};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const BUF_VA: u64 = USER_BASE + 0x4000_0000;
const OK: u64 = Status::Ok as u64;
const DENIED: u64 = Status::Denied as u64;
const NOT_FOUND: u64 = Status::NotFound as u64;
const INVALID: u64 = Status::Invalid as u64;
/// What a call through a capability taken back answers, in place of a
/// server's status.
const GONE: u64 = u64::MAX;

/// The owner's: the filesystem, the borrower, the manager, memory, its
/// frame and a lease.
const FS: u64 = 0;
const BORROWER: u64 = 1;
const CONTROL: u64 = 2;
const UNTYPED: u64 = 3;
const BUF: u64 = 4;
const LEASE: u64 = 5;

/// The borrower's: where it is called, memory, its frame, the lease, and
/// a second one.
const SERVICE: u64 = 0;
const B_UNTYPED: u64 = 1;
const B_BUF: u64 = 4;
const FIRST: u64 = 5;
const SECOND: u64 = 6;

/// What the borrower is told to do.
const LIVE: u64 = 1;
const MOVED: u64 = 2;
const OVER: u64 = 3;
const TAKE: u64 = 4;

fn buffer() -> &'static mut [u8] {
    // SAFETY: the frame is mapped here.
    unsafe { core::slice::from_raw_parts_mut(BUF_VA as *mut u8, 4096) }
}

fn frame(t: &mut Checks, untyped: u64, slot: u64) {
    let made = syscall(Syscall::Retype, untyped, [ObjectType::Frame as u64, 0, slot, 0]).status == 0;
    let mapped = syscall(Syscall::FrameMap, slot, [BUF_VA, 1, 0, 0]).status == 0;
    t.check(made && mapped, format_args!("a frame to lend"));
}

/// A call to the server through `cap`, lending the frame in `buf`: its
/// reply, or `GONE`.
fn call(cap: u64, buf: u64, m: [u64; 4]) -> [u64; 4] {
    let r = syscall_x(Syscall::Call, cap, m, CapTransfer { grant: Some(buf as u16), accept: None });
    match r.status {
        0 => r.msg,
        s if s == Error::InvalidCapability.code() => [GONE; 4],
        s => [1000 + s, 0, 0, 0],
    }
}

/// A call naming `a` then `b`: `[op, their lengths..., extra]`.
fn named(cap: u64, buf: u64, op: u64, a: &str, b: &str, extra: u64) -> [u64; 4] {
    buffer()[..a.len()].copy_from_slice(a.as_bytes());
    buffer()[a.len()..a.len() + b.len()].copy_from_slice(b.as_bytes());
    let mut m = [op, a.len() as u64, extra, 0];
    if !b.is_empty() {
        m[2] = b.len() as u64;
    }
    call(cap, buf, m)
}

fn open(cap: u64, buf: u64, path: &str, flags: u64) -> [u64; 4] {
    named(cap, buf, fs::OPEN, path, "", flags)
}

/// The file `path`'s bytes are `want`.
fn reads(cap: u64, path: &str, want: &str) -> bool {
    let h = open(cap, B_BUF, path, 0);
    let r = call(cap, B_BUF, [fs::READ, h[1], 0, 64]);
    h[0] == OK && r[0] == OK && &buffer()[..r[1] as usize] == want.as_bytes()
}

/// Lends directory `path` for `ticks`: `[status, lease]`, the capability
/// in `LEASE`.
fn lend(path: &str, ticks: u64) -> [u64; 4] {
    syscall(Syscall::CapDelete, LEASE, [0; 4]);
    buffer()[..path.len()].copy_from_slice(path.as_bytes());
    let x = CapTransfer { grant: Some(BUF as u16), accept: Some(LEASE as u16) };
    syscall_x(Syscall::Call, FS, [fs::LEASE, path.len() as u64, ticks, 0], x).msg
}

pub fn owner() -> ! {
    let mut t = Checks(0, "lease");
    frame(&mut t, UNTYPED, BUF);
    let made = named(FS, BUF, fs::MKDIR, "lent", "", 0)[0] == OK && named(FS, BUF, fs::MKDIR, "lent/sub", "", 0)[0] == OK;
    let mut wrote = true;
    for (path, text) in [("lent/a.txt", "alpha"), ("lent/sub/b.txt", "bravo"), ("secret.txt", "secret")] {
        let h = open(FS, BUF, path, fs::CREATE)[1];
        buffer()[..text.len()].copy_from_slice(text.as_bytes());
        wrote &= call(FS, BUF, [fs::WRITE, h, 0, text.len() as u64])[0] == OK;
    }
    let linked = [("lent/inside", "sub/b.txt"), ("lent/abs", "/secret.txt"), ("lent/up", "../secret.txt")]
        .iter()
        .all(|(p, to)| named(FS, BUF, fs::SYMLINK, p, to, 0)[0] == OK);
    t.check(made && wrote && linked, format_args!("a folder to lend, with links out of it, and a secret beside it"));
    let secret = open(FS, BUF, "secret.txt", 0)[1];

    let refused = [lend("lent/a.txt", 100)[0], lend("nothing", 100)[0], lend("lent", 0)[0]];
    t.check(
        refused == [Status::NotDir as u64, NOT_FOUND, INVALID],
        format_args!("a file, a missing folder and no time are not lent ({refused:?})"),
    );

    let tell = |cmd: u64, arg: u64, cap: Option<u64>| {
        let x = CapTransfer { grant: cap.map(|c| c as u16), accept: None };
        let r = syscall_x(Syscall::Call, BORROWER, [cmd, arg, 0, 0], x);
        r.status == 0 && r.msg[0] == 0
    };
    let a = lend("lent", 100_000);
    t.check(a[0] == OK, format_args!("the folder lent"));
    t.check(tell(LIVE, secret, Some(LEASE)), format_args!("the borrower reads the folder, and nothing else"));
    let moved = named(FS, BUF, fs::RENAME, "lent/a.txt", "a.txt", 0)[0] == OK;
    t.check(moved && tell(MOVED, 0, None), format_args!("a file moved out of the folder is out of the lease"));
    let ended = call(FS, BUF, [fs::END_LEASE, a[1], 0, 0])[0];
    let again = call(FS, BUF, [fs::END_LEASE, a[1], 0, 0])[0];
    t.check(ended == OK && again == NOT_FOUND, format_args!("the lease ended, once"));
    t.check(tell(OVER, GONE, None), format_args!("the borrower's capability is gone"));

    let b = lend("lent", 50);
    t.check(b[0] == OK && b[1] != a[1], format_args!("the folder lent again, for half a second"));
    t.check(tell(TAKE, 0, Some(LEASE)), format_args!("the borrower reads it again"));
    superior_sys::sleep(100);
    t.check(tell(OVER, DENIED, None), format_args!("the lease is over when its time is up"));

    say!("lease: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

pub fn borrower() -> ! {
    let mut t = Checks(0, "lease: borrower");
    frame(&mut t, B_UNTYPED, B_BUF);
    let mut held = FIRST;
    let mut a_txt = 0;
    loop {
        let accept = if held == FIRST && a_txt == 0 { FIRST } else { SECOND };
        let r = syscall_x(Syscall::Recv, SERVICE, [0; 4], CapTransfer { grant: None, accept: Some(accept as u16) });
        if r.status != 0 {
            continue;
        }
        let before = t.0;
        let [cmd, arg, ..] = r.msg;
        match cmd {
            LIVE => a_txt = live(&mut t, held, arg),
            MOVED => {
                let got = call(held, B_BUF, [fs::READ, a_txt, 0, 64])[0];
                t.check(got == NOT_FOUND, format_args!("the moved file's handle reads {got}"));
            }
            OVER => {
                let got = open(held, B_BUF, "sub/b.txt", 0)[0];
                t.check(got == arg, format_args!("opening after the lease answers {got:#x}"));
            }
            TAKE => {
                held = SECOND;
                t.check(reads(held, "sub/b.txt", "bravo"), format_args!("the second lease reads"));
            }
            _ => t.check(false, format_args!("told to do {cmd}")),
        }
        syscall(Syscall::Reply, 0, [t.0 - before, 0, 0, 0]);
    }
}

/// While the lease holds: a.txt's handle.
fn live(t: &mut Checks, cap: u64, secret: u64) -> u64 {
    let root = open(cap, B_BUF, "", 0);
    let entries = call(cap, B_BUF, [fs::READDIR, root[1], 0, 0]);
    t.check(root[0] == OK && entries[0] == OK && entries[1] == 5, format_args!("the folder lists its {} entries", entries[1]));
    let a = open(cap, B_BUF, "a.txt", 0)[1];
    t.check(
        reads(cap, "a.txt", "alpha") && reads(cap, "sub/b.txt", "bravo") && reads(cap, "inside", "bravo"),
        format_args!("its files read, through a link inside it too"),
    );
    let out = [open(cap, B_BUF, "abs", 0)[0], open(cap, B_BUF, "up", 0)[0], open(cap, B_BUF, "../secret.txt", 0)[0]];
    t.check(out == [NOT_FOUND, NOT_FOUND, INVALID], format_args!("no link or path leads out ({out:?})"));
    let by_handle = [call(cap, B_BUF, [fs::STAT, secret, 0, 0])[0], call(cap, B_BUF, [fs::READ, secret, 0, 64])[0]];
    t.check(by_handle == [NOT_FOUND; 2], format_args!("nor does the secret's handle ({by_handle:?})"));
    // Every handle there might be: only the folder's own answer.
    let mut answered = 0;
    for ino in 1..64u64 {
        for generation in 0..4u64 {
            answered += (call(cap, B_BUF, [fs::STAT, ino | generation << 32, 0, 0])[0] == OK) as u64;
        }
    }
    t.check(answered == 7, format_args!("guessing handles finds {answered}: the folder, its 2 files, 1 folder and 3 links"));
    let writes = [
        open(cap, B_BUF, "new", fs::CREATE)[0],
        open(cap, B_BUF, "a.txt", fs::TRUNC)[0],
        call(cap, B_BUF, [fs::WRITE, a, 0, 1])[0],
        call(cap, B_BUF, [fs::TRUNCATE, a, 0, 0])[0],
        named(cap, B_BUF, fs::MKDIR, "new", "", 0)[0],
        named(cap, B_BUF, fs::UNLINK, "a.txt", "", 0)[0],
        named(cap, B_BUF, fs::RENAME, "a.txt", "z", 0)[0],
        named(cap, B_BUF, fs::SYMLINK, "new", "a.txt", 0)[0],
        call(cap, B_BUF, [fs::STATFS, 0, 0, 0])[0],
        named(cap, B_BUF, fs::LEASE, "sub", "", 100)[0],
        call(cap, B_BUF, [fs::END_LEASE, 0, 0, 0])[0],
        call(cap, B_BUF, [fs::RING_ATTACH, 0, 0, 0])[0],
    ];
    t.check(writes == [DENIED; 12], format_args!("nothing changes, and it cannot lend on ({writes:?})"));
    t.check(reads(cap, "a.txt", "alpha"), format_args!("and the file is as it was"));
    a
}
