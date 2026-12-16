//! The Scheduler Policy Service, first piece: it turns a mode into CPU
//! budgets for the components that accept one (`governed` in the manifest).
//! It holds no scheduling authority of its own: it asks the Component
//! Manager (`scheduling-control`), which applies its own limits (`sched` in
//! the interfaces). Advice from hardware (HFI) is not read yet.
//!
//! A component restarted gets its manifest's budget again, until the next
//! mode is set.
//!
//! Slots: 0 where it is called (`policy`), 1 the manager.

#![no_std]
#![no_main]

use superior_objects::abi::Syscall;
use superior_objects::interfaces::{Status, policy, sched};
use superior_sys::{print_line, syscall};

const SERVICE: u64 = 0;
const MANAGER: u64 = 1;

/// Gives every governed component `budget` ticks in `period` (both 0: the
/// manifest's): the status, and how many took it.
fn apply(budget: u64, period: u64) -> (u64, u64) {
    for k in 0.. {
        let r = syscall(Syscall::Call, MANAGER, [sched::OP_BUDGET, k, budget, period]);
        match r.msg[0] {
            s if r.status == 0 && s == Status::Ok as u64 => {}
            s if r.status == 0 && s == Status::NotFound as u64 => return (Status::Ok as u64, k),
            s if r.status == 0 => return (s, k),
            _ => return (Status::DeviceError as u64, k),
        }
    }
    (Status::Ok as u64, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    let mut r = syscall(Syscall::Recv, SERVICE, [0; 4]);
    loop {
        let budget = match (r.msg[0], r.msg[1]) {
            (policy::SET_MODE, policy::PERFORMANCE) => Some((0, 0)),
            (policy::SET_MODE, policy::BALANCED) => Some((50, 100)),
            (policy::SET_MODE, policy::SAVING) => Some((20, 100)),
            (policy::CUSTOM, b) => Some((b, r.msg[2])),
            _ => None,
        };
        let reply = match budget {
            Some((b, p)) => {
                let (status, n) = apply(b, p);
                print_line(format_args!("sps: {b} ticks in {p} for {n} components (status {status})"));
                [status, n, 0, 0]
            }
            None => [Status::Invalid as u64, 0, 0, 0],
        };
        r = syscall(Syscall::ReplyRecv, SERVICE, reply);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    superior_sys::park()
}
