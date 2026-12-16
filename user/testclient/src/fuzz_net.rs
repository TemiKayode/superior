//! `arg 48`, the network server's and resolver's share of the
//! IPC-interface fuzzer (`boot/fuzz-net.manifest`, `cargo xtask
//! fuzz-test`). QEMU's network is restricted for this boot, so nothing the
//! fuzzer addresses reaches the host or beyond it.
//!
//! It calls the real servers with every operation and numbers past them;
//! addresses that go somewhere (this host, over the loopback, so TCP
//! connections are made and accepted) and ones that do not; handles it
//! was given and ones it made up; lengths past the frame; the network
//! server's ring, set up and then filled with rubbish; and names the
//! resolver should refuse, with a few it should ask about.
//!
//! The servers may answer anything they define, but they must answer and
//! not crash. Every few calls a UDP socket the fuzzer never passes to them
//! must still get its own datagram back.

use super::fuzz::{Rng, rng};
use super::{Checks, OP_SHUTDOWN};
use superior_objects::abi::{CapTransfer, Error, ObjectType, Syscall};
use superior_objects::interfaces::{Status, dns, fs, net};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};

const NET: u64 = 0;
const CONTROL: u64 = 1;
const UNTYPED: u64 = 2;
const DNS: u64 = 3;
/// The frame data is lent in, and the one given as the ring.
const BUF: u64 = 4;
const RING: u64 = 5;
const BUF_VA: u64 = USER_BASE + 0x4000_0000;
const RING_VA: u64 = USER_BASE + 0x4001_0000;
/// Where the ring's doorbell and notifications arrive.
const DOORBELL: u64 = 16;
const COMPLETION: u64 = 17;
const NOTIFY: u64 = 18;

const CALLS: u64 = 6000;
const CHECK_EVERY: u64 = 100;
const CANARY_PORT: u16 = 5353;
/// The port the fuzzer mostly listens on and connects to.
const PORT: u64 = 8080;

fn buffer() -> &'static mut [u8] {
    // SAFETY: the frame in BUF is mapped here.
    unsafe { core::slice::from_raw_parts_mut(BUF_VA as *mut u8, 4096) }
}

fn lend(server: u64, m: [u64; 4], grant: Option<u16>, accept: Option<u16>) -> superior_sys::Ret {
    if let Some(slot) = accept {
        syscall(Syscall::CapDelete, slot as u64, [0; 4]);
    }
    syscall_x(Syscall::Call, server, m, CapTransfer { grant, accept })
}

/// An address word: mostly this host, so that traffic arrives.
fn address(rng: &mut Rng, own: u64) -> u64 {
    let port = match rng.below(8) {
        0 => rng.word() & 0xffff,
        1 => CANARY_PORT as u64 + 1,
        _ => PORT,
    };
    let ip = match rng.below(10) {
        0 => u32::from_be_bytes([127, 0, 0, 1]) as u64,
        1 => u32::from_be_bytes([255, 255, 255, 255]) as u64,
        2 => u32::from_be_bytes([224, 0, 0, 1]) as u64,
        3 => 0,
        4 => rng.word(),
        _ => own >> 16,
    };
    ip << 16 | port
}

/// A name in the buffer: its length. Rarely one the resolver asks about,
/// which takes it seconds to give up on.
fn name(rng: &mut Rng) -> usize {
    let b = buffer();
    if rng.chance(40) {
        b[..7].copy_from_slice(b"a.b.cde");
        b[0] = b'a' + rng.below(26) as u8;
        return 7;
    }
    let len = match rng.below(4) {
        0 => 250 + rng.below(8) as usize,
        _ => 1 + rng.below(80) as usize,
    };
    for c in &mut b[..len] {
        *c = [b'a', b'.', b'.', b'-', b'_', b' ', 0, 0xff][rng.below(8) as usize];
    }
    // Malformed for certain: an empty label.
    b[0] = b'.';
    b[len - 1] = b'.';
    len
}

pub fn fuzzer() -> ! {
    let mut t = Checks(0, "fuzz-net");
    let mut rng = rng();
    for (slot, va) in [(BUF, BUF_VA), (RING, RING_VA)] {
        let made = syscall(Syscall::Retype, UNTYPED, [ObjectType::Frame as u64, 0, slot, 0]).status == 0;
        let mapped = syscall(Syscall::FrameMap, slot, [va, 1, 0, 0]).status == 0;
        t.check(made && mapped, format_args!("a frame to lend"));
    }
    let ok = Status::Ok as u64;
    // This host's address, once DHCP has given one.
    let mut own = 0;
    for _ in 0..1000 {
        let r = lend(NET, [net::INFO, net::VERSION, 0, 0], None, None);
        if r.msg[0] == ok {
            own = r.msg[1];
            break;
        }
        superior_sys::sleep(2);
    }
    let r = lend(NET, [net::UDP_BIND, CANARY_PORT as u64, 0, 0], None, Some(NOTIFY as u16));
    let canary = r.msg[1];
    t.check(own != 0 && r.msg[0] == ok, format_args!("an address and the canary socket"));
    let to_canary = own & !0xffff | CANARY_PORT as u64;
    // A connection to itself, before anything is fuzzed.
    let l = lend(NET, [net::TCP_LISTEN, PORT, 0, 0], None, Some(NOTIFY as u16)).msg;
    let c = lend(NET, [net::TCP_CONNECT, own & !0xffff | PORT, 0, 0], None, Some(NOTIFY as u16)).msg;
    let mut a = [0; 4];
    for _ in 0..200 {
        a = lend(NET, [net::TCP_ACCEPT, l[1], 0, 0], None, Some(NOTIFY as u16)).msg;
        if a[0] != Status::Empty as u64 {
            break;
        }
        superior_sys::sleep(1);
    }
    t.check(a[0] == ok, format_args!("a TCP connection to itself: listen {}, connect {}, accept {}", l[0], c[0], a[0]));
    // The listener stays open for the fuzzed connections to arrive on.
    let listener = l[1];
    for h in [a[1], c[1]] {
        lend(NET, [net::CLOSE, h, 0, 0], None, None);
    }
    say!("fuzz-net: {CALLS} calls");

    // Handles the server gave, to use again.
    let mut handles = [0u64; 16];
    let mut seen = [0u64; 18];
    let (mut refused, mut rings, mut opened, mut names) = (0u64, 0u64, 0u64, 0u64);
    let mut accepted = 0u64;
    // The last connection made.
    let mut connection = 0;
    for n in 0..CALLS {
        let to_dns = rng.chance(10);
        let server = if to_dns { DNS } else { NET };
        let op = match rng.below(20) {
            0 => rng.word(),
            1 => 27 + rng.below(40),
            _ if to_dns => 1 + rng.below(4),
            _ => 1 + rng.below(26),
        };
        // The ring's operations are mostly made in order, here.
        if !to_dns && matches!(op, net::RING_ATTACH | net::RING_START) && rng.chance(4) {
            for page in 0..fs::ring::PAGES {
                lend(NET, [net::RING_ATTACH, page, 0, 0], Some(RING as u16), None);
            }
            rings += (lend(NET, [net::RING_START, 0, 0, 0], None, Some(COMPLETION as u16)).msg[0] == ok) as u64;
            lend(NET, [net::RING_DOORBELL, 0, 0, 0], None, Some(DOORBELL as u16));
        }
        let mut handle = match rng.below(5) {
            0 => rng.word(),
            _ => handles[rng.below(handles.len() as u64) as usize],
        };
        if handle == canary || (op == net::CLOSE && handle == listener) {
            handle = 0;
        }
        let mut msg = [op, handle, rng.word(), rng.word()];
        if to_dns {
            let len = name(&mut rng) as u64;
            names += 1;
            msg[1] = if rng.chance(8) { rng.word() } else { dns::VERSION };
            if !rng.chance(10) {
                msg[2] = len;
                if op == dns::RECORDS {
                    msg[2] |= rng.below(40) << 16;
                }
            }
        } else {
            match op {
                net::INFO | net::LEASE | net::STATS | net::TCP_STATS | net::LINK_STATS | net::RING_STATS | net::INFO6 => {
                    msg[1] = if rng.chance(4) { rng.word() } else { net::VERSION };
                }
                net::UDP_BIND | net::TCP_LISTEN => {
                    msg[1] = if rng.chance(8) { rng.word() } else { PORT + rng.below(3) };
                }
                net::TCP_CONNECT => msg[1] = address(&mut rng, own),
                net::TCP_CONNECT6 => msg[1] = PORT,
                net::SEND => msg[2] = address(&mut rng, own),
                net::SEND6 => msg[2] = PORT,
                net::TCP_ACCEPT if !rng.chance(4) => msg[1] = listener,
                net::TCP_SHUTDOWN | net::TCP_STATE | net::TCP_PEER if rng.chance(2) => msg[1] = connection,
                _ => {}
            }
            // An address of 16 bytes, IPv4-mapped or ::1, for the IPv6
            // operations.
            if matches!(op, net::SEND6 | net::TCP_CONNECT6) && !rng.chance(4) {
                let b = buffer();
                b[..16].fill(0);
                if rng.chance(2) {
                    b[10..12].fill(0xff);
                    b[12..16].copy_from_slice(&((own >> 16) as u32).to_be_bytes());
                } else {
                    b[15] = 1;
                }
            }
        }
        let grant = match rng.below(10) {
            0 => None,
            1 => Some(NET as u16),
            2 => Some(rng.below(32) as u16),
            _ => Some(BUF as u16),
        };
        // A page given to the ring stays with the server.
        let grant = if !to_dns && op == net::RING_ATTACH && grant == Some(BUF as u16) { Some(RING as u16) } else { grant };
        let r = lend(server, msg, grant, Some(NOTIFY as u16));
        if r.status == Error::InvalidCapability.code() || r.status == Error::InsufficientRights.code() {
            refused += 1;
        } else if r.status != 0 {
            t.check(false, format_args!("call {n} [{msg:x?}] failed in the kernel: status {}", r.status));
            break;
        } else {
            let s = r.msg[0];
            seen[s.min(17) as usize] += 1;
            if s > 16 {
                t.check(false, format_args!("call {n} (op {op:#x}) answered with status {s:#x}, not one it defines"));
            }
            let made = matches!(op, net::UDP_BIND | net::ICMP_BIND | net::TCP_CONNECT | net::TCP_CONNECT6 | net::TCP_LISTEN | net::TCP_ACCEPT);
            accepted += (!to_dns && op == net::TCP_ACCEPT && s == ok) as u64;
            if !to_dns && made && s == ok {
                handles[(opened % handles.len() as u64) as usize] = r.msg[1];
                opened += 1;
                match op {
                    net::TCP_CONNECT | net::TCP_CONNECT6 | net::TCP_ACCEPT => connection = r.msg[1],
                    _ => {}
                }
            }
        }
        // Rubbish in the ring's header and queues, then its doorbell.
        if rng.chance(6) {
            for _ in 0..1 + rng.below(12) {
                let at = match rng.below(3) {
                    0 => rng.below(48),
                    1 => fs::ring::SQ as u64 / 8 + rng.below(128),
                    _ => fs::ring::SQ_TAIL as u64 / 8,
                };
                let mut v = rng.word();
                if v == canary {
                    v = 0;
                }
                // SAFETY: a word of the ring's frame, mapped at RING_VA.
                unsafe { ((RING_VA + at * 8) as *mut u64).write_volatile(v) };
            }
            syscall(Syscall::Signal, DOORBELL, [1, 0, 0, 0]);
        }
        // Sockets are few: close one now and then.
        if rng.chance(12) {
            let h = handles[rng.below(handles.len() as u64) as usize];
            if h != canary && h != listener {
                lend(NET, [net::CLOSE, h, 0, 0], None, None);
            }
        }
        if (n + 1) % CHECK_EVERY == 0 {
            probe(&mut t, canary, to_canary, n + 1);
        }
    }
    probe(&mut t, canary, to_canary, CALLS);
    say!(
        "fuzz-net: ok {}, not found {}, in use {}, invalid {}, no space {}, empty {}, unreachable {}, other {}",
        seen[0],
        seen[1],
        seen[2],
        seen[4],
        seen[10],
        seen[11],
        seen[12],
        seen.iter().sum::<u64>() - [0, 1, 2, 4, 10, 11, 12].iter().map(|&i| seen[i]).sum::<u64>()
    );
    say!("fuzz-net: {opened} sockets made, {accepted} TCP connections accepted, {rings} rings started, {names} names, {refused} calls refused by the kernel");
    say!("fuzz-net: done ({} failed)", t.0);
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, t.0, 0, 0]);
    superior_sys::park()
}

/// The canary socket sends itself a datagram and gets it back, past
/// whatever else has been sent to its port.
fn probe(t: &mut Checks, canary: u64, to_canary: u64, after: u64) {
    let ok = Status::Ok as u64;
    let want = *b"canary..";
    let mut token = want;
    token[6..].copy_from_slice(&(after as u16).to_le_bytes());
    // What was queued before is dropped first, to make room.
    for _ in 0..64 {
        if lend(NET, [net::RECV, canary, 0, 0], Some(BUF as u16), None).msg[0] != ok {
            break;
        }
    }
    buffer()[..8].copy_from_slice(&token);
    let sent = lend(NET, [net::SEND, canary, to_canary, 8], Some(BUF as u16), None).msg[0];
    for _ in 0..200 {
        buffer()[..8].fill(0);
        let r = lend(NET, [net::RECV, canary, 0, 0], Some(BUF as u16), None).msg;
        if r[0] == ok && r[1] == 8 && buffer()[..8] == token {
            return;
        }
        if r[0] != ok {
            superior_sys::sleep(1);
        }
    }
    t.check(false, format_args!("after {after} calls the canary's datagram did not come back (send status {sent})"));
}
