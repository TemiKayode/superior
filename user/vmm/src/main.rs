//! The virtual machine monitor: a guest at EL1, under the kernel's EL2.
//!
//! It builds the machine from capabilities: a guest space (stage-2 tables,
//! `ObjectType::GuestSpace`) with RAM at [`GUEST_RAM`] made of frames it
//! also maps itself, to load the guest; a thread in that space, which is
//! the guest's vCPU; and an endpoint that is the vCPU's fault handler, so
//! every guest exit arrives here as a [`FaultKind::GuestExit`] call. Its
//! reply resumes the guest. The machine's devices are what it emulates on
//! those exits: a PL011 UART at QEMU `virt`'s address ([`UART`]), polled,
//! whose transmitted bytes it prints line by line, and PSCI by `hvc`
//! (`PSCI_VERSION`, `SYSTEM_OFF`).
//!
//! The guest, for now, is a few instructions of our own ([`guest`]):
//! it reads which exception level it runs at, prints a line saying so
//! through the UART (waiting on its flag register before each byte),
//! asks PSCI's version and turns the machine off, handing the version
//! back so the VMM sees its answer arrived. Then the VMM asks the
//! Component Manager (control, slot 1) to shut down with pass, or fail.
//!
//! Slots: 0 untyped memory, 1 control; what it makes from 2 on.

#![no_std]
#![no_main]

use superior_objects::abi::{
    FaultKind, FaultReply, MAP_EXEC, MAP_WRITE, ObjectType, REGS_GET, Syscall,
};
use superior_objects::stage2;
use superior_sys::{USER_BASE, print_line, syscall};

const MEMORY: u64 = 0;
const CONTROL: u64 = 1;
const SPACE: u64 = 2;
const VCPU: u64 = 3;
const EXITS: u64 = 4;
/// The guest's RAM frames, and the copies the VMM maps for itself.
const RAM: u64 = 8;
const RAM_PAGES: u64 = 4;
const RAM_MINE: u64 = RAM + RAM_PAGES;

/// Guest-physical layout, as QEMU `virt`'s: RAM at 1 GiB, the PL011 at
/// 0x900_0000.
const GUEST_RAM: u64 = 0x4000_0000;
const UART: u64 = 0x0900_0000;
/// PL011 registers: data, and flags (TXFE and RXFE: transmit empty,
/// nothing received; never TXFF, so the guest never waits).
const UARTDR: u64 = 0x00;
const UARTFR: u64 = 0x18;
const UARTFR_IDLE: u64 = 1 << 7 | 1 << 4;
/// Where the VMM sees the guest's RAM.
const WINDOW: u64 = USER_BASE + 0x4000_0000;

/// PSCI 0.2 function IDs (SMC32 calling convention), and version 1.0.
const PSCI_VERSION: u64 = 0x8400_0000;
const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_1_0: u64 = 0x1_0000;

const OP_SHUTDOWN: u64 = 2;

#[cfg(target_arch = "aarch64")]
mod guest {
    // The guest: position-independent, run from the start of its RAM with
    // its MMU off. x1 = the UART, x2 = the next byte of the message.
    core::arch::global_asm!(
        ".section .rodata.guest, \"a\"",
        ".balign 8",
        ".global superior_guest_start",
        ".global superior_guest_end",
        "superior_guest_start:",
        "    ldr x1, .Lguest_uart",
        "    adr x2, .Lguest_message",
        "    mrs x3, CurrentEL",
        "    lsr x3, x3, #2",
        "    add w3, w3, #0x30",
        "    adr x4, .Lguest_level",
        "    strb w3, [x4]",
        ".Lguest_next:",
        "    ldrb w4, [x2], #1",
        "    cbz w4, .Lguest_done",
        ".Lguest_wait:",
        "    ldr w5, [x1, #0x18]",
        "    tbnz w5, #5, .Lguest_wait",
        "    str w4, [x1]",
        "    b .Lguest_next",
        ".Lguest_done:",
        "    movz x0, #0x8400, lsl #16",
        "    hvc #0",
        "    mov x1, x0",
        "    movz x0, #0x8400, lsl #16",
        "    movk x0, #8",
        "    hvc #0",
        ".Lguest_halt:",
        "    wfi",
        "    b .Lguest_halt",
        "    .balign 8",
        ".Lguest_uart:",
        "    .quad 0x09000000",
        ".Lguest_message:",
        "    .ascii \"hello from a guest at EL\"",
        ".Lguest_level:",
        "    .ascii \"?\\n\"",
        "    .byte 0",
        "    .balign 8",
        "superior_guest_end:",
    );

    unsafe extern "C" {
        static superior_guest_start: u8;
        static superior_guest_end: u8;
    }

    /// The guest's code and data.
    pub fn image() -> &'static [u8] {
        // SAFETY: the two symbols bound the bytes assembled above, in this
        // program's read-only data.
        unsafe {
            let start = &raw const superior_guest_start;
            let end = &raw const superior_guest_end;
            core::slice::from_raw_parts(start, end as usize - start as usize)
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
mod guest {
    pub fn image() -> &'static [u8] {
        &[]
    }
}

fn ok(r: superior_sys::Ret, what: &'static str) -> Result<(), &'static str> {
    if r.status == 0 { Ok(()) } else { Err(what) }
}

/// Makes the machine and starts its vCPU.
fn build() -> Result<(), &'static str> {
    let retype = |ty: ObjectType, bits: u64, slot: u64| syscall(Syscall::Retype, MEMORY, [ty as u64, bits, slot, 0]);
    ok(retype(ObjectType::GuestSpace, 14, SPACE), "no guest space (is the kernel at EL2?)")?;
    ok(retype(ObjectType::Endpoint, 0, EXITS), "no endpoint")?;
    let image = guest::image();
    if image.is_empty() || image.len() as u64 > RAM_PAGES * 4096 {
        return Err("no guest for this architecture");
    }
    for p in 0..RAM_PAGES {
        ok(retype(ObjectType::Frame, 0, RAM + p), "no memory for the guest's RAM")?;
        ok(syscall(Syscall::CapMint, RAM + p, [RAM_MINE + p, 0xff, 0, 0]), "no copy of a RAM frame")?;
        ok(syscall(Syscall::FrameMap, RAM_MINE + p, [WINDOW + p * 4096, 1, 0, 0]), "could not map the guest's RAM here")?;
    }
    // SAFETY: WINDOW is RAM_PAGES pages, mapped writable just above.
    unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), WINDOW as *mut u8, image.len()) };
    for p in 0..RAM_PAGES {
        let at = GUEST_RAM + p * 4096;
        ok(
            syscall(Syscall::FrameMapInto, RAM + p, [at, MAP_WRITE | MAP_EXEC, SPACE, 0]),
            "could not map RAM into the guest space",
        )?;
    }
    print_line(format_args!(
        "vmm: guest space with {} KiB of RAM at {GUEST_RAM:#x}, the guest's {} bytes loaded",
        RAM_PAGES * 4,
        image.len()
    ));
    ok(retype(ObjectType::Thread, 0, VCPU), "no thread for the vCPU")?;
    ok(syscall(Syscall::ThreadSetVSpace, VCPU, [SPACE, 0, 0, 0]), "the vCPU's space")?;
    let top = GUEST_RAM + RAM_PAGES * 4096;
    let configured = (0..=255u64).rev().any(|prio| syscall(Syscall::ThreadConfigure, VCPU, [GUEST_RAM, top, 0, prio]).status == 0);
    if !configured {
        return Err("could not configure the vCPU");
    }
    ok(syscall(Syscall::ThreadSetFaultHandler, VCPU, [EXITS, 0, 0, 0]), "the vCPU's exits")?;
    ok(syscall(Syscall::ThreadResume, VCPU, [0; 4]), "could not start the vCPU")?;
    print_line(format_args!("vmm: vCPU started at EL1, pc {GUEST_RAM:#x}; its exits come here"));
    Ok(())
}

/// The guest's register `i` (`x0`-`x30`; 31 the zero register).
fn reg(i: u8) -> u64 {
    if i >= 31 {
        return 0;
    }
    syscall(Syscall::ThreadRegisters, VCPU, [REGS_GET, i as u64, 0, 0]).msg[0]
}

/// What the machine's devices have seen so far.
struct Machine {
    exits: u64,
    line: [u8; 120],
    len: usize,
    printed: u64,
    lines: u64,
    /// The line the guest printed, checked at the end.
    said_el1: bool,
}

/// How to answer an exit: a reply, or the end of the run (pass or not).
enum Next {
    Reply([u64; 4]),
    Done(Result<(), &'static str>),
}

impl Machine {
    fn exit(&mut self, msg: [u64; 4]) -> Next {
        self.exits += 1;
        if msg[0] != FaultKind::GuestExit as u64 {
            return Next::Done(Err("the vCPU faulted, not a guest exit"));
        }
        let (ipa, pc, esr) = (msg[1], msg[2], msg[3]);
        match stage2::ec(esr) {
            stage2::EC_DABT_LOWER => {
                let Some(m) = stage2::mmio(esr) else {
                    return Next::Done(Err("a data abort the syndrome does not describe"));
                };
                if ipa & !0xfff != UART {
                    print_line(format_args!("vmm: guest touched {ipa:#x} (pc {pc:#x}): nothing is there"));
                    return Next::Done(Err("the guest touched memory with no device"));
                }
                if m.write {
                    if ipa - UART == UARTDR {
                        self.put(m.stored(reg(m.reg)) as u8);
                    }
                    Next::Reply([FaultReply::Emulate as u64, 31, 0, 0])
                } else {
                    let raw = if ipa - UART == UARTFR { UARTFR_IDLE } else { 0 };
                    Next::Reply([FaultReply::Emulate as u64, m.reg as u64, m.loaded(raw), 0])
                }
            }
            // The pc is already past the `hvc`: PSCI's answer in x0.
            stage2::EC_HVC64 => match reg(0) {
                PSCI_VERSION => Next::Reply([FaultReply::ResumeAt as u64, pc, PSCI_1_0, 0]),
                PSCI_SYSTEM_OFF => Next::Done(self.off(reg(1))),
                f => {
                    print_line(format_args!("vmm: guest called PSCI function {f:#x}: not supported"));
                    Next::Reply([FaultReply::ResumeAt as u64, pc, u64::MAX, 0])
                }
            },
            stage2::EC_WFX => Next::Reply([FaultReply::Emulate as u64, 31, 0, 0]),
            ec => {
                print_line(format_args!("vmm: guest exit with class {ec:#x} (syndrome {esr:#x}) at pc {pc:#x}"));
                Next::Done(Err("a guest exit the VMM does not handle"))
            }
        }
    }

    /// A byte the guest wrote to the UART's data register.
    fn put(&mut self, b: u8) {
        self.printed += 1;
        if b != b'\n' && self.len < self.line.len() {
            self.line[self.len] = b;
            self.len += 1;
            return;
        }
        let text = core::str::from_utf8(&self.line[..self.len]).unwrap_or("(not UTF-8)");
        print_line(format_args!("vmm: guest says: {text}"));
        self.said_el1 |= text == "hello from a guest at EL1";
        self.lines += 1;
        self.len = 0;
    }

    /// PSCI `SYSTEM_OFF`, with the version PSCI gave the guest in x1.
    fn off(&self, version: u64) -> Result<(), &'static str> {
        print_line(format_args!(
            "vmm: guest turned itself off (PSCI SYSTEM_OFF) after {} exits; {} bytes printed in {} line{}; PSCI_VERSION answered {version:#x}",
            self.exits,
            self.printed,
            self.lines,
            if self.lines == 1 { "" } else { "s" }
        ));
        if !self.said_el1 {
            return Err("the guest did not say it ran at EL1");
        }
        if version != PSCI_1_0 {
            return Err("the guest did not get PSCI_VERSION's answer");
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_arg: u64) -> ! {
    let result = build().and_then(|()| {
        let mut m = Machine { exits: 0, line: [0; 120], len: 0, printed: 0, lines: 0, said_el1: false };
        let mut r = syscall(Syscall::Recv, EXITS, [0; 4]);
        loop {
            if r.status != 0 {
                break Err("receiving the vCPU's exits failed");
            }
            match m.exit(r.msg) {
                Next::Reply(reply) => r = syscall(Syscall::ReplyRecv, EXITS, reply),
                Next::Done(d) => break d,
            }
        }
    });
    let failures = match result {
        Ok(()) => {
            print_line(format_args!("[pass] vmm: a guest ran at EL1, printed through an emulated PL011 and stopped by hvc"));
            0
        }
        Err(e) => {
            print_line(format_args!("[fail] vmm: {e}"));
            1
        }
    };
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, failures, 0, 0]);
    superior_sys::park()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    superior_sys::park()
}
