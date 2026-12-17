//! The SDK's example (`docs/sdk.md`): one program run as two components, a
//! service that greets whoever it is told about, and a client that asks.
//! The argument in the manifest says which it is.

#![no_std]
#![no_main]

use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

/// Where each maps the frame the name and the greeting travel in.
const VA: u64 = USER_BASE + 0x4000_0000;

/// `[GREET, length]`, with a frame lent holding a name of `length` bytes.
/// Reply `[OK, length]`, the greeting written over the name; `[BAD]` if
/// there is no frame or the name is too long.
const GREET: u64 = 1;
const OK: u64 = 0;
const BAD: u64 = 1;
const HELLO: &[u8] = b"hello, ";

/// The frame at `VA`, once mapped.
fn frame() -> &'static mut [u8] {
    // SAFETY: the caller has mapped a writable frame of 4 KiB at VA.
    unsafe { core::slice::from_raw_parts_mut(VA as *mut u8, 4096) }
}

/// The service: slot 0 is where it is called (`provides hello 0`).
fn service() -> ! {
    const SERVICE: u64 = 0;
    /// A capability lent with a call arrives here.
    const LENT: u64 = 1;
    loop {
        // Empty the slot, so that the next frame can arrive in it.
        syscall(Syscall::CapDelete, LENT, [0; 4]);
        let accept = CapTransfer { grant: None, accept: Some(LENT as u16) };
        let r = syscall_x(Syscall::Recv, SERVICE, [0; 4], accept);
        if r.status != 0 {
            continue;
        }
        // Never trust what a caller says: check the operation, the length,
        // and that what was lent really is a frame that can be mapped.
        let [op, len, ..] = r.msg;
        let fits = len <= 4096 - HELLO.len() as u64;
        let mapped = op == GREET && fits && r.cap.is_some() && syscall(Syscall::FrameMap, LENT, [VA, 1, 0, 0]).status == 0;
        let reply = if mapped {
            let len = len as usize;
            let f = frame();
            f.copy_within(..len, HELLO.len());
            f[..HELLO.len()].copy_from_slice(HELLO);
            syscall(Syscall::FrameUnmap, LENT, [0; 4]);
            [OK, (HELLO.len() + len) as u64, 0, 0]
        } else {
            [BAD, 0, 0, 0]
        };
        syscall(Syscall::Reply, 0, reply);
    }
}

/// The client: slot 0 is the service (`uses hello 0`), 1 memory, 2 the
/// manager.
fn client() -> ! {
    const HELLO_SERVICE: u64 = 0;
    const MEMORY: u64 = 1;
    const MANAGER: u64 = 2;
    const FRAME: u64 = 3;
    /// `[OP_SHUTDOWN, failures]` to the manager ends the test.
    const OP_SHUTDOWN: u64 = 2;

    let made = syscall(Syscall::Retype, MEMORY, [ObjectType::Frame as u64, 0, FRAME, 0]).status == 0
        && syscall(Syscall::FrameMap, FRAME, [VA, 1, 0, 0]).status == 0;
    let name = b"Superior";
    let mut good = made;
    if made {
        frame()[..name.len()].copy_from_slice(name);
        // Lending the frame: the service gets a capability to it for this
        // call; this component keeps its own.
        let lend = CapTransfer { grant: Some(FRAME as u16), accept: None };
        let r = syscall_x(Syscall::Call, HELLO_SERVICE, [GREET, name.len() as u64, 0, 0], lend);
        let said = &frame()[..(r.msg[1] as usize).min(4096)];
        good = r.status == 0 && r.msg[0] == OK && said == b"hello, Superior";
        let said = core::str::from_utf8(said).unwrap_or("?");
        print_line(format_args!("[{}] hello: the service said \"{said}\"", if good { "pass" } else { "fail" }));
        // A request it should refuse: nothing lent.
        let r = syscall(Syscall::Call, HELLO_SERVICE, [GREET, 3, 0, 0]);
        let refused = r.status == 0 && r.msg[0] == BAD;
        print_line(format_args!("[{}] hello: a call with no frame is refused", if refused { "pass" } else { "fail" }));
        good &= refused;
    }
    syscall(Syscall::Call, MANAGER, [OP_SHUTDOWN, !good as u64, 0, 0]);
    superior_sys::park()
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(arg: u64) -> ! {
    match arg {
        0 => service(),
        _ => client(),
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print_line(format_args!("hello: panic: {info}"));
    superior_sys::park()
}
