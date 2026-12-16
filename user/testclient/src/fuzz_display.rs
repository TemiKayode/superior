//! `args 49 and 50`, the display and input share of the IPC-interface
//! fuzzer (`cargo xtask fuzz-test`): 49 (`boot/fuzz-display.manifest`)
//! calls the compositor's windows and the input driver, 50
//! (`boot/fuzz-gpu.manifest`, with no compositor) the display driver.
//!
//! Every operation and numbers past them, rectangles, sizes and positions
//! past the screen and past a word's halves, pages attached out of order,
//! and frames, endpoints or nothing lent. Windows and surfaces are also
//! built properly now and then, so that calls get past the first check.
//!
//! The servers may answer anything they define, but they must answer and
//! not crash, and what the fuzzer keeps to itself (a window; the display's
//! modes) must stay.

use super::fuzz::{Rng, rng};
use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::idl::{display, window};
use superior_objects::interfaces::{Status, input};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

/// The compositor, or the display driver.
const SERVER: u64 = 0;
const CONTROL: u64 = 1;
const UNTYPED: u64 = 2;
const INPUT: u64 = 3;
const BUF: u64 = 4;
const BUF_VA: u64 = USER_BASE + 0x4000_0000;
/// Where what a reply grants arrives.
const GRANTED: u64 = 16;

const CALLS: u64 = 6000;

fn lend(server: u64, m: [u64; 4], grant: Option<u16>) -> superior_sys::Ret {
    syscall(Syscall::CapDelete, GRANTED, [0; 4]);
    syscall_x(Syscall::Call, server, m, CapTransfer { grant, accept: Some(GRANTED as u16) })
}

/// What is lent: mostly the frame.
fn grant(rng: &mut Rng) -> Option<u16> {
    match rng.below(10) {
        0 => None,
        1 => Some(SERVER as u16),
        2 => Some(rng.below(32) as u16),
        _ => Some(BUF as u16),
    }
}

fn pair(rng: &mut Rng, a: u64, b: u64) -> u64 {
    if rng.chance(5) { rng.word() } else { rng.below(a) | rng.below(b) << 16 }
}

fn frame(t: &mut Checks) {
    let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, BUF, 0]).status == 0;
    let mapped = syscall(Syscall::FrameMap, BUF, [BUF_VA, 1, 0, 0]).status == 0;
    t.check(made && mapped, format_args!("a frame to lend"));
}

/// What the replies were.
#[derive(Default)]
struct Tally {
    seen: [u64; 18],
    refused: u64,
}

impl Tally {
    /// Counts a reply; a failure if it is not one a server may give.
    fn count(&mut self, t: &mut Checks, n: u64, m: [u64; 4], r: &superior_sys::Ret) -> bool {
        if r.status == Error::InvalidCapability.code() || r.status == Error::InsufficientRights.code() {
            self.refused += 1;
            return false;
        }
        if r.status != 0 {
            t.check(false, format_args!("call {n} [{m:x?}] failed in the kernel: status {}", r.status));
            return false;
        }
        let s = r.msg[0];
        self.seen[s.min(17) as usize] += 1;
        if s > 16 {
            t.check(false, format_args!("call {n} [{m:x?}] answered with status {s:#x}, not one it defines"));
        }
        s == Status::Ok as u64
    }

    fn report(&self, who: &str) {
        let s = &self.seen;
        say!(
            "fuzz-gfx: {who}: ok {}, not found {}, in use {}, denied {}, invalid {}, empty {}, other {}; {} refused by the kernel",
            s[0],
            s[1],
            s[2],
            s[3],
            s[4],
            s[11],
            s.iter().sum::<u64>() - s[0] - s[1] - s[2] - s[3] - s[4] - s[11],
            self.refused
        );
    }
}

fn finish(t: &mut Checks) -> ! {
    say!("fuzz-gfx: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

/// A window of `w` by `h` with every page attached and shown: its number.
fn whole_window(w: u64, h: u64, at: u64) -> Option<(u64, u64)> {
    let r = lend(SERVER, window::create(w | h << 16, at), None).msg;
    if r[0] != Status::Ok as u64 {
        return None;
    }
    let pages = (w * h * 4).div_ceil(4096);
    let attached = (0..pages).filter(|&p| lend(SERVER, window::attach(r[1], p), Some(BUF as u16)).msg[0] == 0).count();
    let shown = lend(SERVER, window::commit(r[1], w << 32 | h << 48), None).msg[0];
    (attached as u64 == pages && shown == Status::Ok as u64).then_some((r[1], pages))
}

pub fn windows() -> ! {
    let mut t = Checks(0, "fuzz-gfx");
    let mut rng = rng();
    frame(&mut t);
    let ok = Status::Ok as u64;
    let screen = lend(SERVER, window::info(), None).msg;
    let canary = whole_window(64, 32, 0);
    t.check(screen[0] == ok && canary.is_some(), format_args!("the screen and the canary window"));
    let canary = canary.map_or(0, |c| c.0);
    say!("fuzz-gfx: {CALLS} calls");
    let (mut windows, mut inputs) = (Tally::default(), Tally::default());
    let mut made = 0u64;
    for n in 0..CALLS {
        if rng.chance(12) {
            let m = [
                if rng.chance(6) { rng.word() } else { rng.below(5) },
                if rng.chance(8) { rng.word() } else { input::VERSION },
                rng.word(),
                rng.word(),
            ];
            let g = grant(&mut rng);
            let r = lend(INPUT, m, g);
            inputs.count(&mut t, n, m, &r);
            continue;
        }
        if rng.chance(60) {
            made += whole_window(1 + rng.below(200), 1 + rng.below(100), pair(&mut rng, 500, 400)).is_some() as u64;
        }
        let op = match rng.below(20) {
            0 => rng.word(),
            1 => 23 + rng.below(40),
            2 | 3 => window::DESTROY,
            _ => 1 + rng.below(22),
        };
        let mut id = if rng.chance(6) { rng.word() } else { rng.below(window::MAX_WINDOWS) };
        if id == canary {
            id = window::MAX_WINDOWS;
        }
        let mut m = [op, id, rng.word(), rng.word()];
        match op {
            window::INFO if !rng.chance(4) => m[1] = window::VERSION,
            window::CREATE => {
                m[1] = pair(&mut rng, 900, 700);
                m[2] = pair(&mut rng, 900, 700);
            }
            window::ATTACH if !rng.chance(4) => m[2] = rng.below(8),
            window::COMMIT if !rng.chance(4) => m[2] = pair(&mut rng, 300, 300) | pair(&mut rng, 300, 300) << 32,
            window::MOVE_TO => m[2] = pair(&mut rng, 900, 700),
            window::SET_SIZE => m[2] = pair(&mut rng, 900, 700),
            window::STYLE if !rng.chance(4) => m[2] = rng.below(8),
            window::SET_LAYOUT if !rng.chance(4) => m[1] = rng.below(window::LAYOUTS + 2),
            _ => {}
        }
        let g = grant(&mut rng);
        let r = lend(SERVER, m, g);
        windows.count(&mut t, n, m, &r);
        if (n + 1) % 40 == 0 {
            let now = lend(SERVER, window::info(), None).msg;
            let shown = lend(SERVER, window::commit(canary, 64 << 32 | 32 << 48), None).msg[0];
            if now[0] != ok || now[1..3] != screen[1..3] || shown != ok {
                t.check(false, format_args!("after {} calls: INFO gives {now:?}, the canary window's COMMIT {shown}", n + 1));
            }
        }
    }
    windows.report("windows");
    inputs.report("input");
    say!("fuzz-gfx: {made} windows built whole");
    finish(&mut t)
}

pub fn gpu() -> ! {
    let mut t = Checks(0, "fuzz-gfx");
    let mut rng = rng();
    frame(&mut t);
    let ok = Status::Ok as u64;
    let info = lend(SERVER, display::info(), None).msg;
    t.check(info[0] == ok && info[1] > 0, format_args!("the display has {} modes", info[1]));
    say!("fuzz-gfx: {CALLS} calls");
    let mut tally = Tally::default();
    let (mut surfaces, mut modes_set) = (0u64, 0u64);
    for n in 0..CALLS {
        // A surface big enough for some modes, or the most there may be.
        if rng.chance(400) {
            let pages = if rng.chance(3) { display::SURFACE_PAGES } else { 469 };
            surfaces += ((0..pages).filter(|&p| lend(SERVER, display::attach(p), Some(BUF as u16)).msg[0] == 0).count() as u64 == pages) as u64;
            modes_set += (lend(SERVER, display::set_mode(info[2]), None).msg[0] == ok) as u64;
        }
        let op = match rng.below(20) {
            0 => rng.word(),
            1 => 8 + rng.below(40),
            _ => 1 + rng.below(7),
        };
        let mut m = [op, rng.word(), rng.word(), rng.word()];
        match op {
            display::INFO if !rng.chance(4) => m[1] = display::VERSION,
            display::MODE | display::SET_MODE if !rng.chance(4) => m[1] = rng.below(info[1] + 3),
            display::ATTACH if !rng.chance(4) => m[1] = rng.below(8),
            display::FLUSH if !rng.chance(4) => m[1] = pair(&mut rng, 1100, 900) | pair(&mut rng, 1100, 900) << 32,
            _ => {}
        }
        let g = grant(&mut rng);
        let r = lend(SERVER, m, g);
        tally.count(&mut t, n, m, &r);
        if (n + 1) % 40 == 0 {
            let now = lend(SERVER, display::info(), None).msg;
            if now != info {
                t.check(false, format_args!("after {} calls INFO gives {now:?}, not {info:?}", n + 1));
            }
        }
    }
    tally.report("display");
    say!("fuzz-gfx: {surfaces} surfaces attached whole, {modes_set} modes set");
    finish(&mut t)
}
