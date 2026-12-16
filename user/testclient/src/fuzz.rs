//! `arg 46`, the IPC-interface fuzzer (`boot/fuzz.manifest`, `cargo xtask
//! fuzz-test`).
//!
//! It calls the real servers, through the real kernel, with calls a
//! well-behaved client would never make: every operation of each
//! interface and numbers past them, arguments drawn from edge values
//! (0, all ones, around powers of two and page sizes, the sign bit, user
//! addresses) as well as at random, and capabilities that do not belong:
//! frames, endpoints and empty slots lent where a page is expected, and
//! replies accepted into slots already full.
//!
//! A server may answer anything, but it must answer, and with a status it
//! defines; it may never crash (the manager's `faulted` line, or a call
//! cut off with `PeerRestarted`, fails the test) or hang (the test times
//! out). Every few calls the fuzzer also checks each server still does
//! its job, against a model of what it should hold:
//!
//! - echo: the value sent plus one, and the fuzzer's own badge;
//! - counter: the value the fuzzer's adds sum to, with retried request
//!   ids answered from the journal and not applied twice;
//! - the Memory Server: pages in use are exactly the heap pages touched
//!   plus the frames the fuzzer holds, never more than its quota;
//! - the PCI bus server: the disk driver's device stays the driver's;
//! - the disk driver: the disk's size never changes.
//!
//! Operations that crash or stop on purpose are left out: counter's
//! `CRASH` and `ADD_CRASH`, and the manager's shut down, exit, suspend and
//! restart. Any device the fuzzer manages to open is closed again at once,
//! so it never drives real hardware with random writes.
//!
//! The seed is fixed, so a run is repeatable; `SUPERIOR_FUZZ_SEED` at build
//! time (`cargo xtask fuzz-test` passes it on) picks another.

use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, SERVICE_UNAVAILABLE, Syscall};
use superior_objects::interfaces::{Status, block, mem, pci};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const MEM: u64 = 0;
const COUNTER: u64 = 1;
const ECHO: u64 = 2;
const PCI: u64 = 3;
const BLOCK: u64 = 4;
const CONTROL: u64 = 5;
/// Slots frames arrive in, and the fuzzer's other spare slots.
const FIRST_FREE: u64 = 16;
const FREE_SLOTS: u64 = 16;
/// The quota and heap the manifest gives.
const QUOTA: u64 = 16;
const HEAP_TOUCHED: u64 = 4;
const HEAP: u64 = USER_BASE + mem::HEAP_OFFSET;

/// Calls in all, and how often the servers are checked.
const CALLS: u64 = 6000;
const CHECK_EVERY: u64 = 40;

const SEED: u64 = match option_env!("SUPERIOR_FUZZ_SEED") {
    Some(s) => parse(s.as_bytes()),
    None => 0x5eed_f00d_cafe_0001,
};

const fn parse(s: &[u8]) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < s.len() {
        let d = s[i];
        if d >= b'0' && d <= b'9' {
            v = v.wrapping_mul(10).wrapping_add((d - b'0') as u64);
        }
        i += 1;
    }
    v
}

/// xorshift64*: small and fast; quality is beside the point.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(super) fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
    /// An argument word: mostly edge values, some small, some anything.
    pub(super) fn word(&mut self) -> u64 {
        const EDGES: [u64; 24] = [
            0,
            1,
            2,
            3,
            7,
            8,
            15,
            16,
            255,
            256,
            511,
            512,
            4095,
            4096,
            4097,
            0xffff,
            0x1_0000,
            u32::MAX as u64,
            1 << 32,
            i64::MAX as u64,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
            USER_BASE,
        ];
        match self.below(8) {
            0..=3 => EDGES[self.below(EDGES.len() as u64) as usize],
            4 | 5 => self.below(64),
            6 => EDGES[self.below(EDGES.len() as u64) as usize].wrapping_add(self.below(5)).wrapping_sub(2),
            _ => self.next(),
        }
    }
}

/// The run's generator, from `SEED`.
pub(super) fn rng() -> Rng {
    // SplitMix64 of the seed: every seed its own start, never zero.
    let mut z = SEED.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Rng((z ^ (z >> 31)) | 1)
}

/// One interface under fuzz.
struct Target {
    name: &'static str,
    slot: u64,
    /// Its operations; numbers past these are tried too.
    ops: &'static [u64],
    /// Left out: crash or stop on purpose.
    skip: &'static [u64],
    /// Replies start with a `Status`.
    status: bool,
    calls: u64,
    /// Replies by status (index 17: anything else).
    seen: [u64; 18],
}

impl Target {
    const fn new(name: &'static str, slot: u64, ops: &'static [u64], skip: &'static [u64], status: bool) -> Target {
        Target { name, slot, ops, skip, status, calls: 0, seen: [0; 18] }
    }
}

/// What the fuzzer knows it holds, to check the servers against.
struct Model {
    /// Memory Server handles of frames held, and the slot each is in.
    frames: [(u64, u64); FREE_SLOTS as usize],
    held: usize,
    /// Counter: the value, and the last request id and its value.
    counter: u64,
    last: Option<(u64, u64)>,
    /// The disk's size, from the first INFO.
    disk: u64,
    badge: u64,
}

impl Model {
    fn slot_full(&self, slot: u64) -> bool {
        self.frames[..self.held].iter().any(|&(_, s)| s == slot)
    }
}

pub fn fuzzer() -> ! {
    let mut t = Checks(0, "fuzz");
    let mut rng = rng();
    say!("fuzz: seed {SEED}, {CALLS} calls");
    // The heap pages the model counts.
    for p in 0..HEAP_TOUCHED {
        // SAFETY: the heap is ours; pages appear on first touch.
        unsafe { ((HEAP + p * 4096) as *mut u64).write_volatile(p) };
    }
    let mut m = Model { frames: [(0, 0); FREE_SLOTS as usize], held: 0, counter: 0, last: None, disk: 0, badge: 0 };
    // Where things start: echo gives the badge, counter its value, the
    // disk its size.
    let r = syscall(Syscall::Call, ECHO, [41, 0, 0, 0]);
    m.badge = r.msg[1];
    t.check(r.status == 0 && r.msg[0] == 42, format_args!("echo answers before fuzzing"));
    m.counter = syscall(Syscall::Call, COUNTER, [1, 0, 0, 0]).msg[0];
    let r = syscall(Syscall::Call, BLOCK, [block::INFO, block::VERSION, 0, 0]);
    m.disk = r.msg[1];
    t.check(r.status == 0 && r.msg[0] == Status::Ok as u64 && m.disk > 0, format_args!("the disk has {} sectors", m.disk));

    let mut targets = [
        Target::new("echo", ECHO, &[0, 1, 2], &[], false),
        Target::new("counter", COUNTER, &[1, 2], &[3, 4], false),
        Target::new("mem", MEM, &[mem::INFO, mem::FRAME, mem::FREE, mem::FAULT, mem::RELEASE, mem::SHARE, mem::CLONE], &[], true),
        Target::new(
            "pci",
            PCI,
            &[
                pci::OPEN,
                pci::BAR_PAGE,
                pci::CONFIG_READ,
                pci::BUS_MASTER,
                pci::MSIX,
                pci::MSI_VECTOR,
                pci::OPEN_CLASS,
                pci::MSI,
                pci::INTX,
                pci::IO_READ,
                pci::IO_WRITE,
                pci::CLOSE,
                pci::BAR_FRAME,
            ],
            &[],
            true,
        ),
        Target::new("block", BLOCK, &[block::INFO, block::READ, block::WRITE, block::FLUSH], &[], true),
        // The manager's control operations: 2 shut down, 5 exit, 7
        // suspend, 21 restart are left out.
        Target::new("control", CONTROL, &[1, 3, 4, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22], &[2, 5, 7, 21], false),
    ];

    let mut crashed = 0u64;
    let mut refused = 0u64;
    let mut dropped = 0u64;
    for n in 0..CALLS {
        let k = rng.below(targets.len() as u64) as usize;
        let target = &mut targets[k];
        let op = loop {
            let op = match rng.below(10) {
                0 => rng.word(),
                1 => target.ops.len() as u64 + rng.below(40),
                _ => target.ops[rng.below(target.ops.len() as u64) as usize],
            };
            if !target.skip.contains(&op) {
                break op;
            }
        };
        let mut msg = [op, rng.word(), rng.word(), rng.word()];
        // The version word is right more often than not, so calls get past
        // it to the rest.
        if target.status && rng.below(3) != 0 {
            msg[1] = 1;
        }
        // Counter's request ids: often the last one again (a retry).
        if target.slot == COUNTER && op == 2 && rng.chance(4) {
            if let Some((id, _)) = m.last {
                msg[1] = id;
            }
        }
        // Memory Server FREE: often a handle the fuzzer holds.
        if target.slot == MEM && op == mem::FREE && m.held > 0 && rng.chance(2) {
            msg[1] = m.frames[rng.below(m.held as u64) as usize].0;
        }
        // A capability to lend, and a slot to take one into. Lending a frame
        // the fuzzer holds, or an endpoint, or an empty slot.
        let grant = match rng.below(4) {
            0 if m.held > 0 => Some(m.frames[rng.below(m.held as u64) as usize].1 as u16),
            1 => Some(rng.below(FIRST_FREE + FREE_SLOTS) as u16),
            _ => None,
        };
        let accept = if rng.chance(2) { Some((FIRST_FREE + rng.below(FREE_SLOTS)) as u16) } else { None };
        let r = syscall_x(Syscall::Call, target.slot, msg, CapTransfer { grant, accept });
        target.calls += 1;

        // The manager answers what it does not know with all ones, which is
        // also how it says a service is gone: from it, that is an answer.
        // So does echo, sent all ones but one.
        let gone = r.status == 0 && r.msg[0] == SERVICE_UNAVAILABLE && target.slot != CONTROL && !(target.slot == ECHO && op == u64::MAX - 1);
        if r.status == Error::PeerRestarted.code() || gone {
            crashed += 1;
            t.check(
                false,
                format_args!("{} restarted under call {n}: [{op:#x}, {:#x}, {:#x}, {:#x}] grant {grant:?} accept {accept:?}", target.name, msg[1], msg[2], msg[3]),
            );
            continue;
        }
        // The kernel refusing the call itself (lending an empty slot, or a
        // capability without the right to pass it on) is right: the server
        // never saw it.
        if r.status == Error::InvalidCapability.code() || r.status == Error::InsufficientRights.code() {
            refused += 1;
            continue;
        }
        if r.status != 0 {
            t.check(false, format_args!("{}: call {n} failed in the kernel: status {}", target.name, r.status));
            continue;
        }
        if target.status {
            let s = r.msg[0];
            target.seen[if s <= 16 { s as usize } else { 17 }] += 1;
            if s > 16 {
                t.check(false, format_args!("{} answered call {n} (op {op:#x}) with status {s:#x}, not one it defines", target.name));
            }
        }
        // A capability that arrived, unasked or not, goes back where it can
        // do no harm, except a frame the Memory Server granted.
        let granted_frame = target.slot == MEM && op == mem::FRAME && r.msg[0] == Status::Ok as u64;
        if let Some(slot) = r.cap {
            if granted_frame && !m.slot_full(slot as u64) && m.held < m.frames.len() {
                m.frames[m.held] = (r.msg[1], slot as u64);
                m.held += 1;
            } else if !m.slot_full(slot as u64) {
                syscall(Syscall::CapDelete, slot as u64, [0; 4]);
            }
        } else if granted_frame {
            // Granted, but the slot was full: the server keeps it charged
            // unless it took it back. Give it back by handle so the model
            // stays exact, and check that this works.
            let back = syscall(Syscall::Call, MEM, [mem::FREE, r.msg[1], 0, 0]);
            dropped += 1;
            if back.msg[0] != Status::Ok as u64 {
                t.check(false, format_args!("mem: a frame granted into a full slot (call {n}) could not be freed by its handle: status {}", back.msg[0]));
            }
        }
        // Model updates.
        match (target.slot, op) {
            (COUNTER, 2) => {
                let (id, amount) = (msg[1], msg[2]);
                let expect = match m.last {
                    Some((last, value)) if id != 0 && last == id => (value, 1),
                    _ => (m.counter.wrapping_add(amount), 0),
                };
                if (r.msg[0], r.msg[1]) != expect {
                    t.check(false, format_args!("counter: add {amount} (request {id}) gave {}, {}; expected {}, {}", r.msg[0], r.msg[1], expect.0, expect.1));
                }
                if expect.1 == 0 {
                    m.counter = expect.0;
                    m.last = Some((id, expect.0));
                }
            }
            (MEM, mem::FREE) if r.msg[0] == Status::Ok as u64 => {
                if let Some(i) = m.frames[..m.held].iter().position(|&(h, _)| h == msg[1]) {
                    m.frames[i] = m.frames[m.held - 1];
                    m.held -= 1;
                } else {
                    t.check(false, format_args!("mem: freed handle {:#x} (call {n}), which the fuzzer was never given", msg[1]));
                }
            }
            (PCI, pci::OPEN) | (PCI, pci::OPEN_CLASS) if r.msg[0] == Status::Ok as u64 => {
                // Opened something: give it back at once.
                say!("fuzz: call {n} opened a PCI function ([{op}, {:#x}, {:#x}]); closing it", msg[1], msg[2]);
                syscall(Syscall::Call, PCI, [pci::CLOSE, 0, 0, 0]);
            }
            _ => {}
        }
        if (n + 1) % CHECK_EVERY == 0 {
            probe(&mut t, &mut m, n + 1);
        }
    }
    probe(&mut t, &mut m, CALLS);
    for target in &targets {
        if target.status {
            let s = &target.seen;
            say!(
                "fuzz: {}: {} calls; ok {}, not found {}, in use {}, denied {}, invalid {}, other {}",
                target.name,
                target.calls,
                s[0],
                s[1],
                s[2],
                s[3],
                s[4],
                s[5..].iter().sum::<u64>()
            );
        } else {
            say!("fuzz: {}: {} calls", target.name, target.calls);
        }
    }
    say!("fuzz: {refused} calls refused by the kernel (a capability that could not be lent)");
    say!("fuzz: {dropped} frames granted into a full slot, each freed again by its handle");
    t.check(crashed == 0, format_args!("{CALLS} calls to six interfaces: no server crashed or hung"));
    say!("fuzz: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

/// Checks every server still does its job, against the model. Only
/// failures are reported, with the call count they were found after.
fn probe(t: &mut Checks, m: &mut Model, after: u64) {
    let r = syscall(Syscall::Call, ECHO, [after, 0, 0, 0]);
    if r.status != 0 || r.msg[0] != after + 1 || r.msg[1] != m.badge {
        t.check(false, format_args!("echo after {after} calls: {:?}", r.msg));
    }
    let r = syscall(Syscall::Call, COUNTER, [1, 0, 0, 0]);
    if r.status != 0 || r.msg[0] != m.counter {
        t.check(false, format_args!("counter after {after} calls holds {}, the model {}", r.msg[0], m.counter));
    }
    let r = syscall(Syscall::Call, MEM, [mem::INFO, mem::VERSION, 0, 0]);
    let used = HEAP_TOUCHED + m.held as u64;
    if r.status != 0 || r.msg[0] != Status::Ok as u64 || r.msg[1] != QUOTA || r.msg[2] != used {
        t.check(
            false,
            format_args!("mem after {after} calls: quota {}, {} pages in use; the model says {QUOTA} and {used}", r.msg[1], r.msg[2]),
        );
        // Carry on from what the server says, so one slip is reported once.
        m.held = (r.msg[2].saturating_sub(HEAP_TOUCHED) as usize).min(m.held);
    }
    // The driver's device is the driver's.
    let r = syscall(Syscall::Call, PCI, [pci::OPEN, pci::VERSION, 0x1af4 << 16 | 0x1042, 0]);
    if r.msg[0] == Status::Ok as u64 {
        t.check(false, format_args!("pci after {after} calls: the disk driver's device was handed to the fuzzer"));
        syscall(Syscall::Call, PCI, [pci::CLOSE, 0, 0, 0]);
    }
    let r = syscall(Syscall::Call, BLOCK, [block::INFO, block::VERSION, 0, 0]);
    if r.status != 0 || r.msg[0] != Status::Ok as u64 || r.msg[1] != m.disk {
        t.check(false, format_args!("block after {after} calls: INFO gave {:?}", r.msg));
    }
}
