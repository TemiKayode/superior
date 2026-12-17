//! Sentinel, first piece: the record of every folder lent, everything done
//! through a lease and every lease ended (`record` in the interfaces). The
//! filesystem server writes it; a component that only `uses record` can
//! read it and no more, and one that has no capability to it, like the
//! assistant, can do neither. There is no operation that changes or
//! removes an entry.
//!
//! What is done again through a lease is counted in that lease's entry, and
//! when the record is full it is the lender with the most entries that
//! loses its oldest: neither a busy borrower nor a lender of many folders
//! can push another's entries out.
//!
//! The entries are in the component's state page, which outlives its
//! instances. They are gone with a reboot.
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
/// An entry's words: what (with how many times), the lease, the tick, and
/// one more than its number (0: no entry).
const WORDS: usize = 4;
const KEPT: usize = record::KEPT as usize;
const _: () = assert!((1 + KEPT * WORDS) * 8 <= 4096);
/// The bits of `what` that say which entry it is.
const WHAT: u64 = (1 << 48) - 1;
const ONCE: u64 = 1 << 48;

/// Word `k` of the state page: the count, then the entries.
fn word(k: usize) -> &'static AtomicU64 {
    // SAFETY: the page is mapped at VA, and `k` is inside it.
    unsafe { &*((VA as usize + k * 8) as *const AtomicU64) }
}

fn get(entry: usize, k: usize) -> u64 {
    word(1 + entry * WORDS + k).load(Ordering::Acquire)
}

fn set(entry: usize, k: usize, v: u64) {
    word(1 + entry * WORDS + k).store(v, Ordering::Release);
}

fn lender(what: u64) -> u64 {
    what >> 16 & 0xffff
}

/// Where a new entry of `what` goes: an empty place, else that of the
/// oldest entry of whichever lender has the most (counting the new one).
fn place(what: u64) -> usize {
    if let Some(e) = (0..KEPT).find(|&e| get(e, 3) == 0) {
        return e;
    }
    let held = |who: u64| (0..KEPT).filter(|&e| lender(get(e, 0)) == who).count() + (lender(what) == who) as usize;
    let mut most = (0, 0);
    for e in 0..KEPT {
        let who = lender(get(e, 0));
        let n = held(who);
        if n > most.0 {
            most = (n, who);
        }
    }
    (0..KEPT).filter(|&e| lender(get(e, 0)) == most.1).min_by_key(|&e| get(e, 3)).unwrap_or(0)
}

fn append(what: u64, lease: u64) {
    let what = what & WHAT;
    let now = superior_sys::ticks();
    if let Some(e) = (0..KEPT).find(|&e| get(e, 3) != 0 && get(e, 0) & WHAT == what && get(e, 1) == lease) {
        set(e, 0, get(e, 0).saturating_add(ONCE));
        set(e, 2, now);
        return;
    }
    let number = word(0).load(Ordering::Acquire);
    let e = place(what);
    // Empty while it is written; counted once it is whole.
    set(e, 3, 0);
    set(e, 0, what | ONCE);
    set(e, 1, lease);
    set(e, 2, now);
    set(e, 3, number + 1);
    word(0).store(number + 1, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    if syscall(Syscall::FrameMap, STATE, [VA, 1, 0, 0]).status != 0 {
        print_line(format_args!("sentinel: [fail] no state page"));
        superior_sys::park()
    }
    let mut r = syscall(Syscall::Recv, SERVICE, [0; 4]);
    loop {
        let reply = match r.msg[0] {
            // Only the writer's badge has the manager's mark.
            record::APPEND if r.badge & MANAGER_BADGE != 0 => {
                append(r.msg[1], r.msg[2]);
                [Status::Ok as u64, 0, 0, 0]
            }
            record::APPEND => [Status::Denied as u64, 0, 0, 0],
            record::COUNT => [Status::Ok as u64, word(0).load(Ordering::Acquire), 0, 0],
            record::READ => match r.msg[1].checked_add(1).and_then(|n| (0..KEPT).find(|&e| get(e, 3) == n)) {
                Some(e) => [Status::Ok as u64, get(e, 0), get(e, 1), get(e, 2)],
                None => [Status::NotFound as u64, 0, 0, 0],
            },
            record::BEFORE => {
                let limit = r.msg[1].saturating_add(1);
                let newest = (0..KEPT).filter(|&e| get(e, 3) != 0 && get(e, 3) <= limit).max_by_key(|&e| get(e, 3));
                match newest {
                    Some(e) => [Status::Ok as u64, get(e, 0), get(e, 1), get(e, 3) - 1],
                    None => [Status::NotFound as u64, 0, 0, 0],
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
