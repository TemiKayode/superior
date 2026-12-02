//! The virtual machine monitor: Linux in a guest at EL1, under the
//! kernel's EL2.
//!
//! It builds the machine from capabilities: a guest space (stage-2 tables,
//! `ObjectType::GuestSpace`) with [`RAM_SIZE`] of RAM at [`GUEST_RAM`]; a
//! thread in that space, which is the guest's vCPU; and an endpoint that
//! is the vCPU's fault handler, so every guest exit the kernel does not
//! handle itself arrives here as a [`FaultKind::GuestExit`] call, and the
//! reply resumes the guest. The RAM is the pages of two bundle files the
//! Component Manager hands it (`file` in `boot/vmm.manifest`): Alpine's
//! linux-virt kernel Image, placed as its header says, and an initramfs;
//! then a device tree it writes, describing the machine; then fresh pages
//! from spare RAM for the rest.
//!
//! The machine is QEMU `virt`'s layout, cut down to what Linux needs to
//! reach its init: one CPU, a GICv3 (distributor and redistributor
//! emulated here, `superior_objects::vdev::Gic`; the CPU interface is the
//! hardware's, which the kernel virtualises), the architected timer (the
//! guest's own virtual timer, which the kernel delivers), a PL011 for the
//! console (`vdev::Pl011`; its interrupt pended through the kernel,
//! `REGS_IRQ`) and PSCI over `hvc`. The guest's console lines are printed
//! here; when Linux turns the machine off (PSCI `SYSTEM_OFF`) after its
//! init said so, the VMM asks the Component Manager (control, slot 1) to
//! shut down with pass, or fail.
//!
//! Slots: 0 untyped memory, 1 control; what it makes from 2; the spare
//! blocks from [`SPARE`]; the Image's pages from [`IMAGE`], the
//! initramfs's from [`INITRD`]; the guest's other RAM pages from [`RAM`].

#![no_std]
#![no_main]

use superior_objects::abi::{
    Error, FaultKind, FaultReply, MAP_EXEC, MAP_WRITE, ObjectType, REGS_GET, REGS_IRQ, Syscall,
};
use superior_objects::fdt;
use superior_objects::stage2;
use superior_objects::vdev::{Gic, Pl011, gic, pl011, psci};
use superior_sys::{USER_BASE, print_line, syscall};

const MEMORY: u64 = 0;
const CONTROL: u64 = 1;
const SPACE: u64 = 2;
const VCPU: u64 = 3;
const EXITS: u64 = 4;
const SCRATCH: u64 = 5;
const DTB: u64 = 6;
const DTB_MINE: u64 = 7;
const SPARE: u64 = 16;
const SPARE_COUNT: u64 = 32;
const IMAGE: u64 = 1024;
const INITRD: u64 = 8192;
const RAM: u64 = 16384;

const PAGE: u64 = 4096;
/// Guest-physical layout, as QEMU `virt`'s: RAM at 1 GiB, the GIC's
/// distributor and redistributor, the PL011.
const GUEST_RAM: u64 = 0x4000_0000;
const RAM_SIZE: u64 = 128 << 20;
const RAM_PAGES: u64 = RAM_SIZE / PAGE;
const GICD: u64 = 0x0800_0000;
const GICR: u64 = 0x080a_0000;
const UART: u64 = 0x0900_0000;
/// The UART's interrupt: SPI 1.
const UART_IRQ: u64 = 33;
/// Where the device tree and the initramfs go: near the end of RAM, past
/// the kernel.
const DTB_IPA: u64 = GUEST_RAM + RAM_SIZE - (2 << 20);
const INITRD_IPA: u64 = GUEST_RAM + RAM_SIZE - (16 << 20);
/// Where the VMM sees a page it writes or reads for the guest.
const WINDOW: u64 = USER_BASE + 0x4000_0000;

const BOOTARGS: &str = "console=ttyAMA0 earlycon=pl011,0x9000000 panic=-1";
/// What the initramfs's init prints (xtask writes it).
const INIT_SAYS: &str = "superior-vmm-init: hello from Linux's init, pid 1";

const OP_SHUTDOWN: u64 = 2;

fn ok(r: superior_sys::Ret, what: &'static str) -> Result<(), &'static str> {
    if r.status == 0 { Ok(()) } else { Err(what) }
}

/// Frames from the spare blocks, one block after another.
struct Spare {
    block: u64,
}

impl Spare {
    fn frame(&mut self, slot: u64) -> Result<(), &'static str> {
        while self.block < SPARE_COUNT {
            let r = syscall(Syscall::Retype, SPARE + self.block, [ObjectType::Frame as u64, 0, slot, 0]);
            if r.status == 0 {
                return Ok(());
            }
            self.block += 1;
        }
        Err("out of spare memory for the guest's RAM")
    }
}

/// Maps a frame into the guest, readable, writable and executable.
fn map(slot: u64, ipa: u64) -> superior_sys::Ret {
    syscall(Syscall::FrameMapInto, slot, [ipa, MAP_WRITE | MAP_EXEC, SPACE, 0])
}

/// Maps a bundle file's pages (from `slot` on, until an empty slot) into
/// the guest from `ipa`, in at most `room` pages: how many.
fn map_file(slot: u64, ipa: u64, room: u64) -> Result<u64, &'static str> {
    for i in 0..room {
        let r = map(slot + i, ipa + i * PAGE);
        if r.status == Error::InvalidCapability as u64 {
            return if i == 0 { Err("a file is missing") } else { Ok(i) };
        }
        ok(r, "could not map a file's page into the guest")?;
    }
    Err("a file does not fit where it goes in the guest")
}

/// Runs `f` on the frame in `slot`, mapped here (through a copy of its
/// capability in `copy`, so the frame itself stays free to map into the
/// guest).
fn with_page<T>(slot: u64, copy: u64, f: impl FnOnce(&mut [u8; PAGE as usize]) -> T) -> Result<T, &'static str> {
    ok(syscall(Syscall::CapMint, slot, [copy, 0xff, 0, 0]), "no copy of a page")?;
    let r = ok(syscall(Syscall::FrameMap, copy, [WINDOW, 1, 0, 0]), "could not map a page here").map(|()| {
        // SAFETY: a page is mapped at WINDOW, writable, until the unmap
        // below.
        f(unsafe { &mut *(WINDOW as *mut [u8; PAGE as usize]) })
    });
    let _ = syscall(Syscall::FrameUnmap, copy, [0; 4]);
    let _ = syscall(Syscall::CapDelete, copy, [0; 4]);
    r
}

/// The arm64 Image header: the offset from a 2 MiB-aligned base it must be
/// loaded at, and the size it takes there (its bss included).
fn image_header() -> Result<(u64, u64), &'static str> {
    let (magic, text_offset, size) = with_page(IMAGE, SCRATCH, |p| {
        let word = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().unwrap_or([0; 8]));
        (word(56) as u32, word(8), word(16))
    })?;
    if magic != 0x644d_5241 {
        return Err("the image file is not an arm64 Linux Image");
    }
    Ok((text_offset, size))
}

/// The guest's device tree, into `buf`: its size.
fn device_tree(buf: &mut [u8], initrd: (u64, u64)) -> Option<usize> {
    const GIC_PHANDLE: u32 = 1;
    const CLOCK_PHANDLE: u32 = 2;
    let mut w = fdt::Writer::new(buf);
    w.begin("");
    w.cells("#address-cells", &[2]);
    w.cells("#size-cells", &[2]);
    w.str("compatible", "linux,dummy-virt");
    w.str("model", "Superior VMM guest");
    w.cells("interrupt-parent", &[GIC_PHANDLE]);
    w.begin("chosen");
    w.str("bootargs", BOOTARGS);
    w.str("stdout-path", "/pl011@9000000");
    w.u64s("linux,initrd-start", &[initrd.0]);
    w.u64s("linux,initrd-end", &[initrd.1]);
    w.end();
    w.begin("memory@40000000");
    w.str("device_type", "memory");
    w.u64s("reg", &[GUEST_RAM, RAM_SIZE]);
    w.end();
    w.begin("cpus");
    w.cells("#address-cells", &[1]);
    w.cells("#size-cells", &[0]);
    w.begin("cpu@0");
    w.str("device_type", "cpu");
    w.str("compatible", "arm,armv8");
    w.cells("reg", &[0]);
    w.str("enable-method", "psci");
    w.end();
    w.end();
    w.begin("psci");
    w.strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    w.str("method", "hvc");
    w.end();
    w.begin("intc@8000000");
    w.str("compatible", "arm,gic-v3");
    w.cells("#interrupt-cells", &[3]);
    w.flag("interrupt-controller");
    w.u64s("reg", &[GICD, gic::DIST_SIZE, GICR, gic::REDIST_SIZE]);
    w.cells("phandle", &[GIC_PHANDLE]);
    w.end();
    // Secure, non-secure physical, virtual and hypervisor timers' PPIs,
    // level-triggered: Linux at EL1 takes the virtual one.
    w.begin("timer");
    w.str("compatible", "arm,armv8-timer");
    w.cells("interrupts", &[1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4]);
    w.flag("always-on");
    w.end();
    w.begin("apb-pclk");
    w.str("compatible", "fixed-clock");
    w.cells("#clock-cells", &[0]);
    w.cells("clock-frequency", &[24_000_000]);
    w.str("clock-output-names", "clk24mhz");
    w.cells("phandle", &[CLOCK_PHANDLE]);
    w.end();
    w.begin("pl011@9000000");
    w.strs("compatible", &["arm,pl011", "arm,primecell"]);
    w.u64s("reg", &[UART, pl011::SIZE]);
    w.cells("interrupts", &[0, (UART_IRQ - 32) as u32, 4]);
    w.cells("clocks", &[CLOCK_PHANDLE, CLOCK_PHANDLE]);
    w.strs("clock-names", &["uartclk", "apb_pclk"]);
    w.end();
    w.end();
    w.finish()
}

/// Makes the machine and starts its vCPU.
fn build() -> Result<(), &'static str> {
    let retype = |ty: ObjectType, bits: u64, slot: u64| syscall(Syscall::Retype, MEMORY, [ty as u64, bits, slot, 0]);
    // Stage-2 tables for 128 MiB: 64 page tables and a few more.
    ok(retype(ObjectType::GuestSpace, 20, SPACE), "no guest space (is the kernel at EL2?)")?;
    ok(retype(ObjectType::Endpoint, 0, EXITS), "no endpoint")?;

    let (text_offset, image_size) = image_header()?;
    let entry = GUEST_RAM + text_offset;
    if entry + image_size > INITRD_IPA {
        return Err("the kernel does not fit below the initramfs");
    }
    let image_pages = map_file(IMAGE, entry, (INITRD_IPA - entry) / PAGE)?;
    let initrd_pages = map_file(INITRD, INITRD_IPA, (DTB_IPA - INITRD_IPA) / PAGE)?;
    let initrd = (INITRD_IPA, INITRD_IPA + initrd_pages * PAGE);

    let mut spare = Spare { block: 0 };
    spare.frame(DTB)?;
    let size = with_page(DTB, DTB_MINE, |p| device_tree(&mut p[..], initrd))?.ok_or("the device tree does not fit a page")?;
    ok(map(DTB, DTB_IPA), "could not map the device tree into the guest")?;

    // The rest of RAM: fresh (zeroed) pages.
    let image = (entry - GUEST_RAM) / PAGE..(entry - GUEST_RAM) / PAGE + image_pages;
    let initramfs = (INITRD_IPA - GUEST_RAM) / PAGE..(INITRD_IPA - GUEST_RAM) / PAGE + initrd_pages;
    let dtb = (DTB_IPA - GUEST_RAM) / PAGE;
    for p in 0..RAM_PAGES {
        if image.contains(&p) || initramfs.contains(&p) || p == dtb {
            continue;
        }
        spare.frame(RAM + p)?;
        ok(map(RAM + p, GUEST_RAM + p * PAGE), "could not map RAM into the guest space")?;
    }
    print_line(format_args!(
        "vmm: guest space with {} MiB of RAM at {GUEST_RAM:#x}: Linux's Image ({} KiB) at {entry:#x}, its initramfs ({} KiB) at {INITRD_IPA:#x}, a device tree ({size} bytes) at {DTB_IPA:#x}",
        RAM_SIZE >> 20,
        image_pages * 4,
        initrd_pages * 4
    ));

    ok(retype(ObjectType::Thread, 0, VCPU), "no thread for the vCPU")?;
    ok(syscall(Syscall::ThreadSetVSpace, VCPU, [SPACE, 0, 0, 0]), "the vCPU's space")?;
    let configured = (0..=255u64)
        .rev()
        .any(|prio| syscall(Syscall::ThreadConfigure, VCPU, [entry, DTB_IPA, DTB_IPA, prio]).status == 0);
    if !configured {
        return Err("could not configure the vCPU");
    }
    ok(syscall(Syscall::ThreadSetFaultHandler, VCPU, [EXITS, 0, 0, 0]), "the vCPU's exits")?;
    ok(syscall(Syscall::ThreadResume, VCPU, [0; 4]), "could not start the vCPU")?;
    print_line(format_args!("vmm: vCPU started at EL1, pc {entry:#x}, x0 {DTB_IPA:#x} (the device tree); its exits come here"));
    Ok(())
}

/// The guest's register `i` (`x0`-`x30`; 31 the zero register).
fn reg(i: u8) -> u64 {
    if i >= 31 {
        return 0;
    }
    syscall(Syscall::ThreadRegisters, VCPU, [REGS_GET, i as u64, 0, 0]).msg[0]
}

/// Pends interrupt `id` for the guest.
fn interrupt(id: u64) {
    syscall(Syscall::ThreadRegisters, VCPU, [REGS_IRQ, id, 0, 0]);
}

/// Whether `text` has `word` in it (not `str::contains`, whose searcher
/// is in the prebuilt core library, which is not position-independent).
fn has(text: &str, word: &str) -> bool {
    text.as_bytes().windows(word.len()).any(|w| w == word.as_bytes())
}

/// The machine's devices, and what the guest has said so far.
struct Machine {
    uart: Pl011,
    gic: Gic,
    /// The UART's interrupt line, as last pended.
    uart_line: bool,
    exits: u64,
    sgis: u64,
    line: [u8; 160],
    len: usize,
    lines: u64,
    linux_version: bool,
    init_said: bool,
    panicked: bool,
    unknown_sysregs: u32,
}

/// How to answer an exit: a reply, or the end of the run (pass or not).
enum Next {
    Reply([u64; 4]),
    Done(Result<(), &'static str>),
}

const EMULATE: u64 = FaultReply::Emulate as u64;

impl Machine {
    fn exit(&mut self, msg: [u64; 4]) -> Next {
        self.exits += 1;
        if msg[0] != FaultKind::GuestExit as u64 {
            return Next::Done(Err("the vCPU faulted, not a guest exit"));
        }
        let (ipa, pc, esr) = (msg[1], msg[2], msg[3]);
        let next = match stage2::ec(esr) {
            stage2::EC_DABT_LOWER => self.mmio(ipa, pc, esr),
            // The pc is already past the `hvc`: PSCI's answer in x0.
            stage2::EC_HVC64 => match psci::call(reg(0), reg(1)) {
                psci::Call::Answer(v) => Next::Reply([FaultReply::ResumeAt as u64, pc, v, 0]),
                psci::Call::Off | psci::Call::CpuOff => Next::Done(self.off()),
                psci::Call::Reset => {
                    self.flush();
                    Next::Done(Err(if self.panicked { "Linux panicked and reset the machine" } else { "Linux reset the machine" }))
                }
            },
            stage2::EC_SYSREG => self.sysreg(esr, pc),
            ec => {
                print_line(format_args!("vmm: guest exit with class {ec:#x} (syndrome {esr:#x}) at pc {pc:#x}"));
                Next::Done(Err("a guest exit the VMM does not handle"))
            }
        };
        self.update_uart_line();
        next
    }

    /// A guest access to a device: the UART, the distributor or the
    /// redistributor.
    fn mmio(&mut self, ipa: u64, pc: u64, esr: u64) -> Next {
        let Some(m) = stage2::mmio(esr) else {
            print_line(format_args!("vmm: guest access at {ipa:#x} (pc {pc:#x}, syndrome {esr:#x}) the syndrome does not describe"));
            return Next::Done(Err("a data abort the syndrome does not describe"));
        };
        let written = if m.write { m.stored(reg(m.reg)) } else { 0 };
        let read = match ipa {
            UART..=0x0900_0fff => {
                let off = ipa - UART;
                if m.write {
                    if let Some(b) = self.uart.write(off & !3, written as u32) {
                        self.put(b);
                    }
                    None
                } else {
                    Some(self.uart.read(off & !3) as u64)
                }
            }
            GICD..=0x0800_ffff => {
                if m.write {
                    self.gic.dist_write(ipa - GICD, m.size, written);
                    None
                } else {
                    Some(self.gic.dist_read(ipa - GICD, m.size))
                }
            }
            GICR..=0x080b_ffff => {
                if m.write {
                    self.gic.redist_write(ipa - GICR, m.size, written);
                    None
                } else {
                    Some(self.gic.redist_read(ipa - GICR, m.size))
                }
            }
            _ => {
                print_line(format_args!("vmm: guest touched {ipa:#x} (pc {pc:#x}): nothing is there"));
                return Next::Done(Err("the guest touched memory with no device"));
            }
        };
        match read {
            Some(raw) => Next::Reply([EMULATE, m.reg as u64, m.loaded(raw), 0]),
            None => Next::Reply([EMULATE, 31, 0, 0]),
        }
    }

    /// A trapped system register: the SGI register (an SGI to itself, the
    /// one CPU), or another, read as 0 and written to no effect.
    fn sysreg(&mut self, esr: u64, pc: u64) -> Next {
        let s = stage2::sysreg(esr);
        if s.id == stage2::ICC_SGI1R_EL1 && !s.read {
            let v = reg(s.rt);
            // Not "all but self" (IRM), affinity 0, CPU 0 in its list.
            if v & 1 << 40 == 0 && v & 0x00ff_00ff_0000 == 0 && v & 1 != 0 {
                self.sgis += 1;
                interrupt((v >> 24) & 0xf);
            }
        } else if self.unknown_sysregs < 8 {
            self.unknown_sysregs += 1;
            print_line(format_args!("vmm: guest {} system register {:#x} at pc {pc:#x}: as 0", if s.read { "read" } else { "wrote" }, s.id));
        }
        Next::Reply([EMULATE, if s.read { s.rt as u64 } else { 31 }, 0, 0])
    }

    /// Pends the UART's interrupt when its line rises (an unmasked
    /// interrupt raised, and the interrupt enabled at the distributor).
    fn update_uart_line(&mut self) {
        let level = self.uart.irq() && self.gic.enabled(UART_IRQ as u32);
        if level && !self.uart_line {
            interrupt(UART_IRQ);
        }
        self.uart_line = level;
    }

    /// A byte the guest transmitted.
    fn put(&mut self, b: u8) {
        match b {
            b'\r' => {}
            b'\n' => self.flush(),
            _ => {
                if self.len == self.line.len() {
                    self.flush();
                }
                self.line[self.len] = b;
                self.len += 1;
            }
        }
    }

    /// Prints the line the guest is on.
    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        let text = core::str::from_utf8(&self.line[..self.len]).unwrap_or("(not UTF-8)");
        print_line(format_args!("vmm: guest: {text}"));
        self.linux_version |= has(text, "Linux version");
        self.init_said |= has(text, INIT_SAYS);
        self.panicked |= has(text, "Kernel panic");
        self.lines += 1;
        self.len = 0;
    }

    /// PSCI `SYSTEM_OFF`.
    fn off(&mut self) -> Result<(), &'static str> {
        self.flush();
        print_line(format_args!(
            "vmm: Linux turned the machine off (PSCI SYSTEM_OFF) after {} exits; {} lines on its console, {} SGIs",
            self.exits, self.lines, self.sgis
        ));
        if !self.linux_version {
            return Err("Linux did not print its version");
        }
        if !self.init_said {
            return Err("the initramfs's init did not say hello");
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_arg: u64) -> ! {
    let result = build().and_then(|()| {
        let mut m = Machine {
            uart: Pl011::default(),
            gic: Gic::default(),
            uart_line: false,
            exits: 0,
            sgis: 0,
            line: [0; 160],
            len: 0,
            lines: 0,
            linux_version: false,
            init_said: false,
            panicked: false,
            unknown_sysregs: 0,
        };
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
            print_line(format_args!("[pass] vmm: Linux ran in a guest to its init, which printed through the emulated PL011 and turned the machine off"));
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
