//! `arg 57`, the scheduling-policy test (`boot/sched.manifest`, `cargo
//! xtask sched-test`): a governed component measures how much of the CPU
//! it gets as the policy changes, and tries to go past the limits.

use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::Syscall;
use superior_objects::interfaces::{Status, policy, sched};
use superior_sys::{print_line, syscall, ticks};

const POLICY: u64 = 0;
const CONTROL: u64 = 1;
/// How long each measurement spins.
const WINDOW: u64 = 500;

/// A gap this long between two readings of the clock is time not running;
/// a shorter one is the clock moving on under a running thread (under
/// emulation it can jump a few ticks at once).
const STEP: u64 = 2;

/// Of `WINDOW` ticks of the clock, how many this thread ran in.
fn share() -> u64 {
    let start = ticks();
    let (mut last, mut ran) = (start, 0);
    loop {
        let now = ticks();
        if now >= start + WINDOW {
            return ran;
        }
        let gap = now - last;
        if gap <= STEP {
            ran += gap;
        }
        last = now;
    }
}

fn ask(op: u64, a: u64, b: u64) -> [u64; 4] {
    syscall(Syscall::Call, POLICY, [op, a, b, 0]).msg
}

pub fn client() -> ! {
    let mut t = Checks(0, "sched");
    let ok = Status::Ok as u64;
    let full = share();
    t.check(full > WINDOW * 3 / 4, format_args!("unhindered: {full} of {WINDOW} ticks"));
    let r = ask(policy::SET_MODE, policy::SAVING, 0);
    let saving = share();
    t.check(
        r[0] == ok && r[1] == 1 && saving > full / 10 && saving < full * 3 / 10,
        format_args!("saving, 20 in 100: {saving} of {WINDOW}"),
    );
    let r = ask(policy::SET_MODE, policy::BALANCED, 0);
    let balanced = share();
    t.check(
        r[0] == ok && balanced > full * 4 / 10 && balanced < full * 13 / 20,
        format_args!("balanced, 50 in 100: {balanced} of {WINDOW}"),
    );
    let low = ask(policy::CUSTOM, 1, 100)[0];
    let over = ask(policy::CUSTOM, 200, 100)[0];
    let long = ask(policy::CUSTOM, 1000, 100_000)[0];
    let still = share();
    t.check(
        low != ok && over != ok && long != ok && still > full * 4 / 10 && still < full * 13 / 20,
        format_args!("the manager refuses under a tenth, over the whole and too long a period ({low}, {over}, {long}); still {still}"),
    );
    // Without `scheduling-control`, the manager does not listen.
    let own = syscall(Syscall::Call, CONTROL, [sched::OP_BUDGET, 0, 100, 100]).msg[0];
    t.check(own != ok, format_args!("a component cannot set its own budget"));
    let r = ask(policy::SET_MODE, policy::PERFORMANCE, 0);
    let back = share();
    t.check(r[0] == ok && back > full * 9 / 10, format_args!("performance again: {back} of {WINDOW}"));

    say!("sched: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}
