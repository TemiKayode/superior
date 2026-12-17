//! `arg 56`, the assistant's and Sentinel's share of the IPC-interface
//! fuzzer (`boot/fuzz-assist.manifest`, `cargo xtask fuzz-test`).
//!
//! It gives the assistant every kind of thing to work on: leases on all
//! sorts of folders (more folders than it can queue, links, nothing),
//! leases that are over, its own filesystem capability, a frame, Sentinel,
//! or nothing at all, with any operation, and it reads through what comes
//! back. It calls Sentinel with anything, as a reader.
//!
//! Both must answer every call with a status they define and never crash;
//! nothing of the fuzzer's may change; Sentinel takes no entry from it and
//! never loses count; and every so often a real task must still work.
//!
//! Not lent: the assistant's own endpoint. A component that is handed an
//! endpoint and calls it waits for its answer, and the assistant waiting
//! on itself never gets one (a known limit of calls without a time limit).

use super::fuzz::{Rng, rng};
use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::interfaces::{Status, assist, fs, record};
use superior_sys::tree::{Buf, call, named};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const VA: u64 = USER_BASE + 0x4000_0000;
const FS: u64 = 0;
const ASSISTANT: u64 = 1;
const CONTROL: u64 = 2;
const UNTYPED: u64 = 3;
const FRAME: u64 = 4;
const SOURCE: u64 = 5;
const STAGE: u64 = 6;
const LENDER: u64 = 9;
const AUDIT: u64 = 10;

const CALLS: u64 = 1500;
const CHECK_EVERY: u64 = 100;
const CANARY: &[u8] = b"lent, read, and never changed\n";
/// Folders under `many`: more than the assistant can queue.
const MANY: u64 = 80;

fn write(f: Buf, path: &str, bytes: &[u8]) -> bool {
    let Ok(h) = named(FS, f, fs::OPEN, path.as_bytes(), fs::CREATE) else {
        return false;
    };
    f.bytes()[..bytes.len()].copy_from_slice(bytes);
    call(FS, f, [fs::WRITE, h[1], 0, bytes.len() as u64]).is_ok()
}

fn reads_canary(f: Buf, cap: u64, path: &str) -> bool {
    let Ok(h) = named(cap, f, fs::OPEN, path.as_bytes(), 0) else {
        return false;
    };
    call(cap, f, [fs::READ, h[1], 0, 64]).is_ok_and(|r| &f.bytes()[..r[1] as usize] == CANARY)
}

/// The leases this component has made and may still hold.
type Held = [u64; 128];

/// Ends them all: there is room for only a few at a time.
fn end_all(f: Buf, held: &mut Held) {
    for id in held.iter_mut().filter(|id| **id != 0) {
        let _ = call(FS, f, [fs::END_LEASE, *id, 0, 0]);
        *id = 0;
    }
}

/// Lends `path` through `through` for `ticks` into `SOURCE`: whether it
/// was.
fn lend(f: Buf, held: &mut Held, through: u64, path: &str, ticks: u64) -> bool {
    syscall(Syscall::CapDelete, SOURCE, [0; 4]);
    f.bytes()[..path.len()].copy_from_slice(path.as_bytes());
    let x = CapTransfer {
        grant: Some(f.slot as u16),
        accept: Some(SOURCE as u16),
    };
    let r = syscall_x(Syscall::Call, through, [fs::LEASE, path.len() as u64, ticks, 0], x);
    let made = r.status == 0 && r.msg[0] == Status::Ok as u64;
    if made {
        let at = held.iter().position(|&id| id == 0).unwrap_or(0);
        held[at] = r.msg[1];
    }
    made
}

fn count() -> u64 {
    syscall(Syscall::Call, AUDIT, [record::COUNT, 0, 0, 0]).msg[1]
}

/// `many/NN`.
fn number(out: &mut [u8; 7], k: u64) -> &str {
    *out = *b"many/00";
    out[5] += (k / 10 % 10) as u8;
    out[6] += (k % 10) as u8;
    core::str::from_utf8(out).unwrap_or("many")
}

/// A real task from start to end: whether the assistant did it.
fn task(f: Buf, held: &mut Held) -> bool {
    end_all(f, held);
    if !lend(f, held, LENDER, "keep", 100_000) {
        return false;
    }
    syscall(Syscall::CapDelete, STAGE, [0; 4]);
    let x = CapTransfer {
        grant: Some(SOURCE as u16),
        accept: Some(STAGE as u16),
    };
    let r = syscall_x(Syscall::Call, ASSISTANT, [assist::COPY, assist::VERSION, 0, 0], x);
    let did = r.status == 0 && r.msg[0] == Status::Ok as u64 && r.msg[1] == 1 && reads_canary(f, STAGE, "canary");
    let d = syscall(Syscall::Call, ASSISTANT, [assist::DONE, 0, 0, 0]);
    did && d.status == 0 && d.msg[0] == Status::Ok as u64
}

pub fn fuzzer() -> ! {
    let mut t = Checks(0, "fuzz-assist");
    let mut rng: Rng = rng();
    let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, FRAME, 0]).status == 0
        && syscall(Syscall::FrameMap, FRAME, [VA, 1, 0, 0]).status == 0;
    let f = Buf { slot: FRAME, va: VA };
    let mut made = made
        && ["keep", "work", "work/sub", "work/sub/sub", "many", "empty"]
            .iter()
            .all(|d| named(FS, f, fs::MKDIR, d.as_bytes(), 0).is_ok())
        && write(f, "keep/canary", CANARY)
        && write(f, "work/a", b"a")
        && write(f, "work/sub/b", b"b")
        && write(f, "work/sub/sub/c", b"c");
    let mut name = [0u8; 7];
    for k in 0..MANY {
        made &= named(FS, f, fs::MKDIR, number(&mut name, k).as_bytes(), 0).is_ok();
    }
    // A link out of the folder: the link's path, then its target.
    f.bytes()[..18].copy_from_slice(b"work/link../canary");
    made &= call(FS, f, [fs::SYMLINK, 9, 9, 0]).is_ok();
    t.check(made, format_args!("folders to lend"));
    let mut held: Held = [0; 128];
    t.check(task(f, &mut held), format_args!("the assistant does a task"));
    say!("fuzz-assist: {CALLS} calls");

    let (mut staged, mut failed, mut refused, mut recorded) = (0u64, 0u64, 0u64, count());
    let dirs = ["keep", "work", "work/sub", "many", "empty", "", "work/a", "nothing"];
    for n in 0..CALLS {
        if rng.chance(3) {
            // Sentinel, with anything.
            let op = match rng.below(5) {
                0 => rng.word(),
                k => k,
            };
            let msg = [op, if rng.chance(2) { rng.below(200) } else { rng.word() }, rng.word(), rng.word()];
            let grant = rng.chance(8).then_some(FRAME as u16);
            let r = syscall_x(Syscall::Call, AUDIT, msg, CapTransfer { grant, accept: None });
            if r.status != 0 || r.msg[0] > 16 {
                t.check(false, format_args!("call {n}: sentinel answered {:#x}, {:#x}", r.status, r.msg[0]));
                break;
            }
            if op == record::APPEND && r.msg[0] != Status::Denied as u64 {
                t.check(false, format_args!("call {n}: sentinel took an entry from a reader"));
            }
            continue;
        }
        // Something for the assistant to work on.
        let grant = match rng.below(12) {
            0 => None,
            1 => Some(FRAME),
            2 => Some(AUDIT),
            3 => Some(FS),
            4 => Some(rng.below(32)).filter(|&s| s != ASSISTANT && s != CONTROL),
            5 => Some(SOURCE),
            k => {
                let dir = dirs[rng.below(dirs.len() as u64) as usize];
                let through = if k < 8 { FS } else { LENDER };
                let ticks = [1, 3, 100, 10_000][rng.below(4) as usize];
                lend(f, &mut held, through, dir, ticks);
                Some(SOURCE)
            }
        };
        let msg = match rng.below(10) {
            0 => [rng.word(), rng.word(), rng.word(), rng.word()],
            1 => [assist::COPY, rng.word(), 0, 0],
            2 => [assist::DONE, rng.word(), 0, 0],
            _ => [assist::COPY, assist::VERSION, rng.below(3), 0],
        };
        syscall(Syscall::CapDelete, STAGE, [0; 4]);
        // Now and then nowhere to put what comes back.
        let accept = if rng.chance(10) { FRAME } else { STAGE };
        let x = CapTransfer {
            grant: grant.map(|s| s as u16),
            accept: Some(accept as u16),
        };
        let r = syscall_x(Syscall::Call, ASSISTANT, msg, x);
        if r.status == Error::InvalidCapability.code() || r.status == Error::InsufficientRights.code() {
            refused += 1;
        } else if r.status != 0 {
            t.check(false, format_args!("call {n} [{msg:x?}] failed in the kernel: status {}", r.status));
            break;
        } else if r.msg[0] > 16 {
            t.check(false, format_args!("call {n} [{msg:x?}] answered {:#x}", r.msg[0]));
        } else if r.msg[0] == Status::Ok as u64 && msg[0] == assist::COPY {
            staged += 1;
            // Anything through the preview; it is read-only.
            let h = named(STAGE, f, fs::OPEN, b"a", 0).map_or(0, |r| r[1]);
            let op = rng.below(24);
            let got = call(STAGE, f, [op, if rng.chance(3) { rng.word() } else { h }, rng.below(64), rng.below(64)]);
            if got.is_ok() && matches!(op, fs::WRITE | fs::TRUNCATE | fs::UNLINK | fs::RENAME | fs::MKDIR | fs::SYMLINK) {
                t.check(false, format_args!("call {n}: the preview served operation {op}"));
            }
        } else {
            failed += 1;
        }
        if (n + 1) % CHECK_EVERY == 0 {
            let now = count();
            let ok = task(f, &mut held) && reads_canary(f, FS, "keep/canary") && now >= recorded;
            recorded = now;
            if !ok {
                t.check(false, format_args!("after {} calls a task no longer works as it did", n + 1));
                break;
            }
        }
    }
    // With all but one of the fuzzer's own places taken, the assistant
    // still has its own.
    end_all(f, &mut held);
    let filled = (0..3).all(|_| lend(f, &mut held, FS, "work", 100_000));
    syscall(Syscall::CapDelete, STAGE, [0; 4]);
    let full = lend(f, &mut held, LENDER, "keep", 100_000) && !lend(f, &mut held, FS, "work", 100_000);
    t.check(filled && full, format_args!("a lender's places run out, and only its own"));
    t.check(task(f, &mut held) && reads_canary(f, FS, "keep/canary"), format_args!("a task still works"));
    t.check(
        staged > 0 && failed > 0 && count() >= recorded,
        format_args!("{staged} tasks staged, {failed} refused by the assistant, {refused} by the kernel"),
    );
    say!("fuzz-assist: {} entries recorded", count());
    say!("fuzz-assist: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}
