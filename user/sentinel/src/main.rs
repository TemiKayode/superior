//! Sentinel, first piece: the record of every folder lent, everything done
//! through a lease and every lease ended (`record` in the interfaces). The
//! filesystem server writes it; a component that only `uses record` can
//! read it and no more, and one that has no capability to it, like the
//! assistant, can do neither. There is no operation that changes or
//! removes an entry.
//!
//! The entries are in the component's state page, which outlives its
//! instances: the last [`record::KEPT`] are kept, older ones overwritten.
//! They are gone with a reboot.
//!
//! Slots: 0 where it is called (`record`), 1 its state page.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};
use superior_objects::abi::Syscall;
use superior_objects::interfaces::{Status, record};
use superior_objects::manifest::MANAGER_BADGE;
use superior_sys::{USER_BASE, print_line, syscall};

const SERVICE: u64 = 0;
const STATE: u64 = 1;
const VA: u64 = USER_BASE + 0x4000_0000;
/// An entry's words: who and what, the lease, the tick.
const WORDS: usize = 3;
const _: () = assert!((1 + record::KEPT as usize * WORDS) * 8 <= 4096);

/// Word `k` of the state page: the count, then the entries.
fn word(k: usize) -> &'static AtomicU64 {
    // SAFETY: the page is mapped at VA, and `k` is inside it.
    unsafe { &*((VA as usize + k * 8) as *const AtomicU64) }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    if syscall(Syscall::FrameMap, STATE, [VA, 1, 0, 0]).status != 0 {
        print_line(format_args!("sentinel: [fail] no state page"));
        superior_sys::park()
    }
    let mut r = syscall(Syscall::Recv, SERVICE, [0; 4]);
    loop {
        let total = word(0).load(Ordering::Acquire);
        let reply = match r.msg[0] {
            // Only the writer's badge has the manager's mark.
            record::APPEND if r.badge & MANAGER_BADGE != 0 => {
                let at = 1 + (total % record::KEPT) as usize * WORDS;
                word(at).store(r.msg[1], Ordering::Relaxed);
                word(at + 1).store(r.msg[2], Ordering::Relaxed);
                word(at + 2).store(superior_sys::ticks(), Ordering::Relaxed);
                // Counted once it is whole.
                word(0).store(total + 1, Ordering::Release);
                [Status::Ok as u64, 0, 0, 0]
            }
            record::APPEND => [Status::Denied as u64, 0, 0, 0],
            record::COUNT => [Status::Ok as u64, total, 0, 0],
            record::READ => {
                let i = r.msg[1];
                if i < total && total - i <= record::KEPT {
                    let at = 1 + (i % record::KEPT) as usize * WORDS;
                    let w = |k: usize| word(at + k).load(Ordering::Relaxed);
                    [Status::Ok as u64, w(0), w(1), w(2)]
                } else {
                    [Status::NotFound as u64, 0, 0, 0]
                }
            }
            _ => [Status::Invalid as u64, 0, 0, 0],
        };
        r = syscall(Syscall::ReplyRecv, SERVICE, reply);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    superior_sys::park()
}
