//! The assistant: an unprivileged component that works only on what it is
//! lent, one task at a time, and changes nothing of the lender's. It has
//! its own container on the filesystem server and no other access; a
//! folder reaches it as a lease (`fs::LEASE`), and its work goes back as
//! one, for the lender to look at and take or leave.
//!
//! It has no model: its one task, "copy these files", has one plan.
//!
//! Manifest slots: 0 the filesystem server, 1 where it is called
//! (`assist`), 2 memory.

#![no_std]
#![no_main]

use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_objects::interfaces::{Status, assist, fs};
use superior_sys::tree::{self, Buf, Frames};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const FS: u64 = 0;
const SERVICE: u64 = 1;
const UNTYPED: u64 = 2;
/// The list frame, the data frame, then the queue's.
const FRAME_SLOTS: u64 = 4;
const QUEUE_PAGES: u64 = 4;
/// The source folder, as lent for this task.
const SOURCE: u64 = 10;
/// The lease on the staged copy, as it is made.
const STAGE: u64 = 11;
const VA: u64 = USER_BASE + 0x4000_0000;

/// The folder of the assistant's container the work is staged in.
const STAGED: &[u8] = b"staged";
/// How long the lender has to look at the work: ten minutes.
const PREVIEW_TICKS: u64 = 10 * 60 * superior_objects::abi::TICK_HZ;

fn frames() -> Frames {
    for i in 0..2 + QUEUE_PAGES {
        let slot = FRAME_SLOTS + i;
        let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, slot, 0]).status == 0;
        let mapped = syscall(Syscall::FrameMap, slot, [VA + i * 4096, 1, 0, 0]).status == 0;
        assert!(made && mapped, "no memory for buffers");
    }
    Frames {
        list: Buf { slot: FRAME_SLOTS, va: VA },
        data: Buf {
            slot: FRAME_SLOTS + 1,
            va: VA + 4096,
        },
        queue: VA + 2 * 4096,
        dirs: QUEUE_PAGES as usize * 4096 / tree::SLOT,
    }
}

/// Ends the preview of the last task, if there is one, and removes its
/// staged copy.
fn clear(f: &Frames, lease: &mut Option<u64>) -> Result<(), Status> {
    if let Some(id) = lease.take() {
        // Over already if its time ran out.
        let _ = tree::call(FS, f.data, [fs::END_LEASE, id, 0, 0]);
    }
    f.remove(FS, STAGED)
}

/// Stages a copy of the folder lent in `SOURCE` and lends it back, in
/// `STAGE`.
fn copy(f: &Frames, lease: &mut Option<u64>) -> Result<tree::Copied, Status> {
    clear(f, lease)?;
    let done = f.fork(SOURCE, FS, STAGED)?;
    f.data.bytes()[..STAGED.len()].copy_from_slice(STAGED);
    let x = CapTransfer {
        grant: Some(f.data.slot as u16),
        accept: Some(STAGE as u16),
    };
    let r = syscall_x(Syscall::Call, FS, [fs::LEASE, STAGED.len() as u64, PREVIEW_TICKS, 0], x);
    if r.status != 0 || r.msg[0] != Status::Ok as u64 || r.cap.is_none() {
        let why = Status::from_u64(r.msg[0]);
        return Err(if why == Status::Ok { Status::DeviceError } else { why });
    }
    *lease = Some(r.msg[1]);
    Ok(done)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    let f = frames();
    let mut lease = None;
    loop {
        syscall(Syscall::CapDelete, SOURCE, [0; 4]);
        let x = CapTransfer {
            grant: None,
            accept: Some(SOURCE as u16),
        };
        let r = syscall_x(Syscall::Recv, SERVICE, [0; 4], x);
        if r.status != 0 {
            continue;
        }
        let mut grant = None;
        let reply = match r.msg {
            [assist::COPY, assist::VERSION, ..] if r.cap.is_some() => match copy(&f, &mut lease) {
                Ok(d) => {
                    print_line(format_args!(
                        "assistant: staged {} files ({} shared) and {} folders, left {} links",
                        d.files, d.shared, d.folders, d.skipped
                    ));
                    grant = Some(STAGE as u16);
                    [Status::Ok as u64, d.files, d.folders, d.skipped]
                }
                Err(e) => {
                    // Nothing half done is left.
                    let _ = clear(&f, &mut lease);
                    [e as u64, 0, 0, 0]
                }
            },
            [assist::DONE, ..] => match clear(&f, &mut lease) {
                Ok(()) => [Status::Ok as u64, 0, 0, 0],
                Err(e) => [e as u64, 0, 0, 0],
            },
            _ => [Status::Invalid as u64, 0, 0, 0],
        };
        syscall_x(Syscall::Reply, 0, reply, CapTransfer { grant, accept: None });
        syscall(Syscall::CapDelete, STAGE, [0; 4]);
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print_line(format_args!("assistant: panic: {info}"));
    superior_sys::park()
}
