//! `arg 53`, the assistant test (`boot/assist.manifest`, `cargo xtask
//! assist-test`): the owner of some photos lends the folder to the
//! assistant (`user/assistant`), looks at what it staged, and takes it or
//! leaves it.
//!
//! What is taken is pulled into the owner's own container first and
//! looked at there: the assistant can still change its staged copy, but
//! not what the owner holds.

use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_objects::interfaces::{Status, assist, fs, record};
use superior_sys::tree::{Buf, Copied, Frames, call, named};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const VA: u64 = USER_BASE + 0x4000_0000;
const FS: u64 = 0;
const ASSISTANT: u64 = 1;
const CONTROL: u64 = 2;
const UNTYPED: u64 = 3;
/// Three frames: list, data and queue.
const FRAMES: u64 = 4;
const SOURCE: u64 = 7;
const STAGE: u64 = 8;
/// The filesystem, badged by the manager to lend to the assistant.
const LENDER: u64 = 9;
/// Sentinel's record, to read.
const AUDIT: u64 = 10;

fn frames() -> Frames {
    for i in 0..3 {
        syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, FRAMES + i, 0]);
        syscall(Syscall::FrameMap, FRAMES + i, [VA + i * 4096, 1, 0, 0]);
    }
    Frames {
        list: Buf { slot: FRAMES, va: VA },
        data: Buf {
            slot: FRAMES + 1,
            va: VA + 4096,
        },
        queue: VA + 2 * 4096,
        dirs: 16,
    }
}

fn write(f: &Frames, path: &str, text: &str) -> bool {
    let Ok(h) = named(FS, f.data, fs::OPEN, path.as_bytes(), fs::CREATE) else {
        return false;
    };
    f.data.bytes()[..text.len()].copy_from_slice(text.as_bytes());
    call(FS, f.data, [fs::WRITE, h[1], 0, text.len() as u64]).is_ok()
}

fn holds(f: &Frames, cap: u64, path: &str, want: &str) -> bool {
    let Ok(h) = named(cap, f.data, fs::OPEN, path.as_bytes(), 0) else {
        return false;
    };
    call(cap, f.data, [fs::READ, h[1], 0, 64]).is_ok_and(|r| &f.data.bytes()[..r[1] as usize] == want.as_bytes())
}

/// Everything under `top`: how many files, folders and links.
fn count(f: &Frames, cap: u64, top: &str) -> Result<Copied, Status> {
    let mut n = Copied::default();
    f.walk(cap, top.as_bytes(), |_, kind| {
        match kind {
            fs::KIND_DIR => n.folders += 1,
            fs::KIND_FILE => n.files += 1,
            _ => n.skipped += 1,
        }
        Ok(())
    })?;
    Ok(n)
}

/// Lends `photos` for `ticks`: the lease's number, its capability in
/// `SOURCE`.
fn lend(f: &Frames, ticks: u64) -> Option<u64> {
    syscall(Syscall::CapDelete, SOURCE, [0; 4]);
    f.data.bytes()[..6].copy_from_slice(b"photos");
    let x = CapTransfer {
        grant: Some(f.data.slot as u16),
        accept: Some(SOURCE as u16),
    };
    let r = syscall_x(Syscall::Call, LENDER, [fs::LEASE, 6, ticks, 0], x);
    (r.status == 0 && r.msg[0] == Status::Ok as u64).then_some(r.msg[1])
}

/// Asks the assistant to copy what `SOURCE` lends: its reply, the staged
/// folder's capability in `STAGE`.
fn ask() -> [u64; 4] {
    syscall(Syscall::CapDelete, STAGE, [0; 4]);
    let x = CapTransfer {
        grant: Some(SOURCE as u16),
        accept: Some(STAGE as u16),
    };
    syscall_x(Syscall::Call, ASSISTANT, [assist::COPY, assist::VERSION, 0, 0], x).msg
}

fn done() -> bool {
    let r = syscall(Syscall::Call, ASSISTANT, [assist::DONE, 0, 0, 0]);
    r.status == 0 && r.msg[0] == Status::Ok as u64
}

/// Moves what was pulled into `album`, unless a name there is taken.
fn commit(f: &Frames) -> Result<u64, Status> {
    let h = named(FS, f.data, fs::OPEN, b"pulled", fs::DIRECTORY)?[1];
    let (mut cookie, mut moved) = (0, 0);
    loop {
        let r = call(FS, f.list, [fs::READDIR, h, cookie, 0])?;
        if r[1] == 0 {
            return Ok(moved);
        }
        cookie = r[2];
        for entry in f.list.bytes().chunks(fs::ENTRY).take(r[1] as usize) {
            let name = fs::Entry(entry).name();
            let from = superior_sys::tree::Path::join(b"pulled", name)?;
            let to = superior_sys::tree::Path::join(b"album", name)?;
            match named(FS, f.data, fs::OPEN, to.as_bytes(), fs::NOFOLLOW) {
                Err(Status::NotFound) => {}
                _ => return Err(Status::Exists),
            }
            let (a, b) = (from.as_bytes(), to.as_bytes());
            f.data.bytes()[..a.len()].copy_from_slice(a);
            f.data.bytes()[a.len()..a.len() + b.len()].copy_from_slice(b);
            call(FS, f.data, [fs::RENAME, a.len() as u64, b.len() as u64, 0])?;
            moved += 1;
        }
    }
}

pub fn owner() -> ! {
    let mut t = Checks(0, "assist");
    let f = frames();
    let ok = Status::Ok as u64;
    let made = ["photos", "photos/trip", "album"]
        .iter()
        .all(|d| named(FS, f.data, fs::MKDIR, d.as_bytes(), 0).is_ok())
        && [
            ("photos/a.txt", "alpha"),
            ("photos/trip/b.txt", "bravo"),
            ("album/keep.txt", "keep"),
            ("secret.txt", "secret"),
        ]
        .iter()
        .all(|(p, text)| write(&f, p, text));
    f.data.bytes()[..19].copy_from_slice(b"photos/out../secret");
    let linked = call(FS, f.data, [fs::SYMLINK, 10, 9, 0]).is_ok();
    t.check(made && linked, format_args!("photos, an album and a secret"));
    let before = Copied {
        files: 1,
        folders: 0,
        skipped: 0,
        shared: 0,
    };
    let two = Copied {
        files: 2,
        folders: 1,
        skipped: 0,
        shared: 0,
    };

    // Leave it: the staged copy goes, and the album is as it was.
    let lease = lend(&f, 60_000);
    let r = ask();
    t.check(
        lease.is_some() && r == [ok, 2, 1, 1],
        format_args!("the assistant stages the lent photos, but no link out ({r:?})"),
    );
    t.check(count(&f, STAGE, "") == Ok(two), format_args!("the preview holds them"));
    // The preview shares the photos' blocks: a photo changed after the
    // assistant took it leaves the preview as it was.
    let changed = write(&f, "photos/a.txt", "ALPHA");
    let kept = holds(&f, STAGE, "a.txt", "alpha");
    t.check(changed && kept && write(&f, "photos/a.txt", "alpha"), format_args!("copy on write: the preview keeps what it took"));
    t.check(
        holds(&f, STAGE, "a.txt", "alpha") && holds(&f, STAGE, "trip/b.txt", "bravo"),
        format_args!("as they are"),
    );
    let writes = named(STAGE, f.data, fs::OPEN, b"new", fs::CREATE).map(|_| ());
    t.check(writes == Err(Status::Denied), format_args!("the preview is read-only"));
    t.check(count(&f, FS, "album") == Ok(before), format_args!("nothing is in the album yet"));
    let gone = done() && named(STAGE, f.data, fs::OPEN, b"", fs::DIRECTORY).map(|_| ()) == Err(Status::Denied);
    t.check(
        gone && count(&f, FS, "album") == Ok(before),
        format_args!("left: the preview is gone and the album as it was"),
    );

    // Take it.
    let r = ask();
    t.check(r == [ok, 2, 1, 1], format_args!("staged again ({r:?})"));
    let pulled = f.copy(STAGE, b"", FS, b"pulled");
    t.check(pulled == Ok(two) && done(), format_args!("pulled into the owner's container"));
    let ended = lease.is_some_and(|id| call(FS, f.data, [fs::END_LEASE, id, 0, 0]).is_ok());
    let gone = named(SOURCE, f.data, fs::OPEN, b"a.txt", 0).map(|_| ()) == Err(Status::Denied);
    t.check(ended && gone, format_args!("the lease on the photos ended with the task"));
    let moved = commit(&f);
    t.check(moved == Ok(2), format_args!("committed ({moved:?})"));
    t.check(
        holds(&f, FS, "album/a.txt", "alpha")
            && holds(&f, FS, "album/trip/b.txt", "bravo")
            && holds(&f, FS, "album/keep.txt", "keep")
            && holds(&f, FS, "photos/a.txt", "alpha"),
        format_args!("the album has them, and the photos are untouched"),
    );

    // A lease that is over gets nothing staged.
    let short = lend(&f, 20);
    superior_sys::sleep(50);
    let r = ask();
    t.check(
        short.is_some() && r[0] == Status::Denied as u64,
        format_args!("a lease that ran out stages nothing ({r:?})"),
    );

    // What Sentinel holds of the first lease.
    let entry = |i: u64| syscall(Syscall::Call, AUDIT, [record::READ, i, 0, 0]).msg;
    let total = syscall(Syscall::Call, AUDIT, [record::COUNT, 0, 0, 0]).msg[1];
    let mut kinds = [0u64; 5];
    let mut borrowed = true;
    for i in 0..total {
        let e = entry(i);
        if e[0] == ok && lease.is_some_and(|id| e[2] == id) {
            kinds[(e[1] & 0xffff).min(4) as usize] += e[1] >> 48;
            // Lent by one component to another.
            let borrower = e[1] >> 32 & 0xffff;
            borrowed &= borrower != 0 && borrower != e[1] >> 16 & 0xffff;
        }
    }
    t.check(
        borrowed && kinds[record::LENT as usize] == 1 && kinds[record::CLONED as usize] >= 2 && kinds[record::ENDED as usize] == 1,
        format_args!("sentinel's record holds the lending, the assistant's clones and the end ({kinds:?} of {total})"),
    );
    let forged = syscall(Syscall::Call, AUDIT, [record::APPEND, record::ENDED, 0, 0]).msg[0];
    let after = syscall(Syscall::Call, AUDIT, [record::COUNT, 0, 0, 0]).msg[1];
    t.check(
        forged == Status::Denied as u64 && after == total,
        format_args!("nobody else can write the record"),
    );

    // Lending over and over crowds out only the lender's own entries.
    let me = lease.map_or(0, |id| (0..total).map(entry).find(|e| e[0] == ok && e[2] == id).map_or(0, |e| e[1] >> 16 & 0xffff));
    let others = |n: u64| (0..n).map(entry).filter(|e| e[0] == ok && e[1] >> 16 & 0xffff != me).count();
    let before = others(total);
    let mut lent = 0;
    for _ in 0..2 * record::KEPT {
        let Some(id) = lend(&f, 100_000) else { break };
        lent += call(FS, f.data, [fs::END_LEASE, id, 0, 0]).is_ok() as u64;
    }
    let now = syscall(Syscall::Call, AUDIT, [record::COUNT, 0, 0, 0]).msg[1];
    t.check(
        me != 0 && before > 0 && lent == 2 * record::KEPT && others(now) == before,
        format_args!("after {lent} more lendings the assistant's {before} entries are still there"),
    );
    let held: [_; 4] = core::array::from_fn(|_| lend(&f, 100_000));
    let fifth = lend(&f, 100_000);
    t.check(
        held.iter().all(Option::is_some) && fifth.is_none(),
        format_args!("one lender holds four leases at most"),
    );

    say!("assist: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

/// `arg 58`, the record window's test (`boot/record.manifest`): one real
/// task for the assistant and two bare lendings, for the window to show.
pub fn feed() -> ! {
    let f = frames();
    let mut made = ["photos", "photos/trip"].iter().all(|d| named(FS, f.data, fs::MKDIR, d.as_bytes(), 0).is_ok())
        && write(&f, "photos/a.txt", "alpha")
        && write(&f, "photos/trip/b.txt", "bravo");
    let task = lend(&f, 60_000);
    made &= task.is_some() && ask()[0] == Status::Ok as u64 && done();
    made &= task.is_some_and(|id| call(FS, f.data, [fs::END_LEASE, id, 0, 0]).is_ok());
    for _ in 0..2 {
        let id = lend(&f, 60_000);
        made &= id.is_some_and(|id| call(FS, f.data, [fs::END_LEASE, id, 0, 0]).is_ok());
    }
    print_line(format_args!("record-feed: {}", if made { "done" } else { "[fail]" }));
    superior_sys::park()
}
