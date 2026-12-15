//! The virtual machine monitor: Linux in a guest at EL1, under the
//! kernel's EL2, on two vCPUs, with a root filesystem on a virtio disk.
//!
//! It builds the machine from capabilities: a guest space (stage-2 tables,
//! `ObjectType::GuestSpace`) with [`RAM_SIZE`] of RAM at [`GUEST_RAM`];
//! threads in that space, which are the guest's vCPUs; and an endpoint
//! that is their fault handler (a copy per vCPU, badged with its number
//! plus one), so every guest exit the kernel does not handle itself
//! arrives here as a [`FaultKind::GuestExit`] call, and the reply resumes
//! that vCPU. The RAM is the pages of two bundle files the Component
//! Manager hands it (`file` in `boot/vmm.manifest`): Alpine's linux-virt
//! kernel Image, placed as its header says, and an initramfs; then a
//! device tree it writes, describing the machine; then fresh pages from
//! spare RAM for the rest. Every guest page is also mapped here, at
//! [`GUEST_WINDOW`], for the virtqueues; a third file, `rootfs`, is the
//! disk's contents, mapped here at [`DISK_WINDOW`].
//!
//! The machine is QEMU `virt`'s layout, cut down: [`CPUS`] CPUs (the
//! first started here, the others by the guest with PSCI `CPU_ON`), a
//! GICv3 (distributor and a redistributor per CPU emulated here,
//! `superior_objects::vdev::Gic`; the CPU interface is the hardware's,
//! which the kernel virtualises, and SGIs written to `ICC_SGI1R_EL1` trap
//! here and are pended on their target vCPUs), the architected timer (each
//! vCPU's own virtual timer, which the kernel delivers), a PL011 for the
//! console (`vdev::Pl011`), two virtio-mmio devices (`vdev::VirtioMmio`):
//! a block device on the `rootfs` file and a console, and PSCI over `hvc`.
//! Interrupts are pended through the kernel (`REGS_IRQ`). The guest's
//! console lines (both consoles) are printed here; when Linux turns the
//! machine off (PSCI `SYSTEM_OFF`) after its init said what it should, the
//! VMM asks the Component Manager (control, slot 1) to shut down with
//! pass, or fail.
//!
//! Slots: 0 untyped memory, 1 control; what it makes from 2; the vCPUs
//! from [`VCPUS`] and their exit endpoints from [`EXIT_COPIES`]; the spare
//! blocks from [`SPARE`]; the Image's pages from [`IMAGE`], the
//! initramfs's from [`INITRD`], the disk's from [`ROOTFS`]; the guest's
//! other RAM pages from [`RAM`]; copies of every guest page, mapped here,
//! from [`MINE`].

#![no_std]
#![no_main]

use superior_objects::abi::{
    Error, FaultKind, FaultReply, MAP_EXEC, MAP_WRITE, ObjectType, REGS_GET, REGS_IRQ, REGS_VCPU_ID, Syscall,
};
use superior_objects::fdt;
use superior_objects::stage2;
use superior_objects::vdev::{self, Gic, GuestMemory, Pl011, VirtioMmio, gic, pl011, psci, virtio};
use superior_sys::{USER_BASE, print_line, syscall};

const MEMORY: u64 = 0;
const CONTROL: u64 = 1;
const SPACE: u64 = 2;
const EXITS: u64 = 4;
const SCRATCH: u64 = 5;
const VCPUS: u64 = 8;
const EXIT_COPIES: u64 = 12;
const GUEST: u64 = 15;
const SPARE: u64 = 16;
const SPARE_COUNT: u64 = 32;
const IMAGE: u64 = 1024;
const INITRD: u64 = 9216;
const ROOTFS: u64 = 12800;
const RAM: u64 = 16384;
const MINE: u64 = 65536;

/// The guest's CPUs.
const CPUS: usize = 2;

const PAGE: u64 = 4096;
/// Guest-physical layout, as QEMU `virt`'s: RAM at 1 GiB, the GIC's
/// distributor and redistributors, the PL011, the virtio-mmio devices.
const GUEST_RAM: u64 = 0x4000_0000;
const RAM_SIZE: u64 = 128 << 20;
const RAM_PAGES: u64 = RAM_SIZE / PAGE;
const GICD: u64 = 0x0800_0000;
const GICR: u64 = 0x080a_0000;
const GICR_END: u64 = GICR + CPUS as u64 * gic::REDIST_SIZE;
const UART: u64 = 0x0900_0000;
const VIRTIO: u64 = 0x0a00_0000;
const DEVICES: usize = 2;
const VIRTIO_END: u64 = VIRTIO + DEVICES as u64 * virtio::SIZE;
/// The UART's interrupt: SPI 1; the virtio devices': SPI 16 on.
const UART_IRQ: u64 = 33;
const VIRTIO_IRQ: u64 = 48;
/// Which virtio device is which.
const BLOCK: usize = 0;
const CONSOLE: usize = 1;
/// Where the device tree and the initramfs go: near the end of RAM, past
/// the kernel.
const DTB_IPA: u64 = GUEST_RAM + RAM_SIZE - (2 << 20);
const INITRD_IPA: u64 = GUEST_RAM + RAM_SIZE - (16 << 20);
/// Where the VMM sees a page it reads before the guest's RAM is mapped
/// here; the guest's RAM; the disk.
const WINDOW: u64 = USER_BASE + 0x4000_0000;
const GUEST_WINDOW: u64 = USER_BASE + 0x1_0000_0000;
const DISK_WINDOW: u64 = USER_BASE + 0x2_0000_0000;
/// The disk's most pages (as `rootfs`'s slots allow).
const DISK_PAGES: u64 = RAM - ROOTFS;

/// Which guest the bundle's `guest` file (a page at [`GUEST`]) says to
/// run: Linux with its root filesystem on the virtio disk, or Android's
/// generic kernel and ramdisk, and a system partition on the virtio disk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Guest {
    Linux,
    Android,
}

impl Guest {
    fn bootargs(self) -> &'static str {
        match self {
            Guest::Linux => "console=ttyAMA0 earlycon=pl011,0x9000000 panic=-1",
            // Init's messages to /dev/kmsg not rate-limited.
            Guest::Android => {
                "console=ttyAMA0 earlycon=pl011,0x9000000 panic=-1 printk.devkmsg=on androidboot.hardware=superior"
            }
        }
    }

    fn name(self) -> &'static str {
        match self {
            Guest::Linux => "Linux",
            Guest::Android => "Android",
        }
    }
}

/// What Android's first-stage init logs as it starts.
const ANDROID_SAYS: &str = "init: init first stage started!";
/// What the `/system/bin/init` on Android's system partition (xtask writes
/// it) prints first.
const SYSTEM_SAYS: &str = "superior-android-system: /system/bin/init ran as pid 1";
/// What the root filesystem's init prints (xtask writes it), on the
/// virtio console.
const INIT_SAYS: &str = "superior-vmm-rootfs: hello from the root filesystem on the virtio disk";
/// What the initramfs's init writes to the disk past the root filesystem.
const DISK_MARK: &str = "superior-vmm-disk-check";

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

/// Makes the frame in `slot` guest page `p`: mapped into the guest,
/// readable, writable and executable, and (through a copy) here.
fn share(slot: u64, p: u64) -> superior_sys::Ret {
    let r = syscall(Syscall::FrameMapInto, slot, [GUEST_RAM + p * PAGE, MAP_WRITE | MAP_EXEC, SPACE, 0]);
    if r.status != 0 {
        return r;
    }
    let r = syscall(Syscall::CapMint, slot, [MINE + p, 0xff, 0, 0]);
    if r.status != 0 {
        return r;
    }
    syscall(Syscall::FrameMap, MINE + p, [GUEST_WINDOW + p * PAGE, 1, 0, 0])
}

/// Makes a bundle file's pages (from `slot` on, until an empty slot) the
/// guest's from `ipa`, in at most `room` pages: how many.
fn share_file(slot: u64, ipa: u64, room: u64) -> Result<u64, &'static str> {
    let first = (ipa - GUEST_RAM) / PAGE;
    for i in 0..room {
        let r = share(slot + i, first + i);
        if r.status == Error::InvalidCapability as u64 {
            return if i == 0 { Err("a file is missing") } else { Ok(i) };
        }
        ok(r, "could not map a file's page into the guest")?;
    }
    Err("a file does not fit where it goes in the guest")
}

/// Maps the disk's pages here, writable: how many.
fn map_disk() -> Result<u64, &'static str> {
    for i in 0..DISK_PAGES {
        let r = syscall(Syscall::FrameMap, ROOTFS + i, [DISK_WINDOW + i * PAGE, 1, 0, 0]);
        if r.status == Error::InvalidCapability as u64 {
            return if i == 0 { Err("the rootfs file is missing") } else { Ok(i) };
        }
        ok(r, "could not map the disk's page here")?;
    }
    Err("the rootfs file is bigger than the disk may be")
}

/// Runs `f` on the page in `slot`, read through a copy of its capability
/// mapped here for the while.
fn peek<T>(slot: u64, f: impl FnOnce(&[u8; PAGE as usize]) -> T) -> Result<T, &'static str> {
    ok(syscall(Syscall::CapMint, slot, [SCRATCH, 0xff, 0, 0]), "no copy of a page")?;
    let r = ok(syscall(Syscall::FrameMap, SCRATCH, [WINDOW, 0, 0, 0]), "could not map a page here").map(|()| {
        // SAFETY: a page is mapped at WINDOW until the unmap below.
        f(unsafe { &*(WINDOW as *const [u8; PAGE as usize]) })
    });
    let _ = syscall(Syscall::FrameUnmap, SCRATCH, [0; 4]);
    let _ = syscall(Syscall::CapDelete, SCRATCH, [0; 4]);
    r
}

/// The guest the `guest` file names.
fn guest_kind() -> Result<Guest, &'static str> {
    peek(GUEST, |p| match p {
        p if p.starts_with(b"android") => Some(Guest::Android),
        p if p.starts_with(b"linux") => Some(Guest::Linux),
        _ => None,
    })
    .map_err(|_| "the guest file is missing")?
    .ok_or("the guest file names no guest")
}

/// The arm64 Image header: the offset from a 2 MiB-aligned base it must be
/// loaded at, and the size it takes there (its bss included).
fn image_header() -> Result<(u64, u64), &'static str> {
    let (magic, text_offset, size) = peek(IMAGE, |p| {
        let word = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().unwrap_or([0; 8]));
        (word(56) as u32, word(8), word(16))
    })?;
    if magic != 0x644d_5241 {
        return Err("the image file is not an arm64 Linux Image");
    }
    Ok((text_offset, size))
}

/// The guest's device tree, into `buf`: its size.
fn device_tree(buf: &mut [u8], initrd: (u64, u64), bootargs: &str) -> Option<usize> {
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
    w.str("bootargs", bootargs);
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
    const NAMES: [&str; 4] = ["cpu@0", "cpu@1", "cpu@2", "cpu@3"];
    for (i, name) in NAMES.iter().enumerate().take(CPUS) {
        w.begin(name);
        w.str("device_type", "cpu");
        w.str("compatible", "arm,armv8");
        w.cells("reg", &[i as u32]);
        w.str("enable-method", "psci");
        w.end();
    }
    w.end();
    w.begin("psci");
    w.strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    w.str("method", "hvc");
    w.end();
    w.begin("intc@8000000");
    w.str("compatible", "arm,gic-v3");
    w.cells("#interrupt-cells", &[3]);
    w.flag("interrupt-controller");
    w.u64s("reg", &[GICD, gic::DIST_SIZE, GICR, GICR_END - GICR]);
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
    const VIRTIO_NAMES: [&str; DEVICES] = ["virtio_mmio@a000000", "virtio_mmio@a000200"];
    for (i, name) in VIRTIO_NAMES.iter().enumerate() {
        w.begin(name);
        w.str("compatible", "virtio,mmio");
        w.u64s("reg", &[VIRTIO + i as u64 * virtio::SIZE, virtio::SIZE]);
        w.cells("interrupts", &[0, (VIRTIO_IRQ - 32) as u32 + i as u32, 1]);
        w.flag("dma-coherent");
        w.end();
    }
    w.end();
    w.finish()
}

/// The guest's RAM, as mapped here.
struct GuestRam;

impl GuestRam {
    fn at(gpa: u64, len: usize) -> Option<u64> {
        let off = gpa.checked_sub(GUEST_RAM)?;
        (off.checked_add(len as u64)? <= RAM_SIZE).then_some(GUEST_WINDOW + off)
    }
}

impl GuestMemory for GuestRam {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(va) = GuestRam::at(gpa, buf.len()) else { return false };
        // SAFETY: the guest's RAM is mapped at GUEST_WINDOW for good; the
        // guest may change it meanwhile, which a device copes with as
        // hardware would.
        unsafe { core::ptr::copy_nonoverlapping(va as *const u8, buf.as_mut_ptr(), buf.len()) };
        true
    }

    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        let Some(va) = GuestRam::at(gpa, data.len()) else { return false };
        // SAFETY: as for `read`.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len()) };
        true
    }
}

/// The vCPU threads' priority (the highest the kernel lets it give).
fn vcpu_priority() -> Option<u64> {
    (0..=255u64).rev().find(|&prio| syscall(Syscall::ThreadConfigure, VCPUS, [0, 0, 0, prio]).status == 0)
}

/// Makes vCPU `i` and starts it at `entry` with `x0`, its exits to here.
fn start_vcpu(i: usize, entry: u64, x0: u64, prio: u64) -> Result<(), &'static str> {
    let t = VCPUS + i as u64;
    if i != 0 {
        ok(syscall(Syscall::Retype, MEMORY, [ObjectType::Thread as u64, 0, t, 0]), "no thread for a vCPU")?;
        ok(syscall(Syscall::ThreadSetVSpace, t, [SPACE, 0, 0, 0]), "a vCPU's space")?;
    }
    ok(syscall(Syscall::ThreadConfigure, t, [entry, 0, x0, prio]), "could not configure a vCPU")?;
    ok(syscall(Syscall::ThreadRegisters, t, [REGS_VCPU_ID, i as u64, 0, 0]), "could not number a vCPU")?;
    ok(syscall(Syscall::CapMint, EXITS, [EXIT_COPIES + i as u64, 0xff, i as u64 + 1, 0]), "no copy of the exit endpoint")?;
    ok(syscall(Syscall::ThreadSetFaultHandler, t, [EXIT_COPIES + i as u64, 0, 0, 0]), "a vCPU's exits")?;
    ok(syscall(Syscall::ThreadResume, t, [0; 4]), "could not start a vCPU")
}

/// Makes the machine and starts its first vCPU: the vCPU threads'
/// priority, the disk's size in pages, and the guest.
fn build() -> Result<(u64, u64, Guest), &'static str> {
    let guest = guest_kind()?;
    let retype = |ty: ObjectType, bits: u64, slot: u64| syscall(Syscall::Retype, MEMORY, [ty as u64, bits, slot, 0]);
    // Stage-2 tables for 128 MiB: 64 page tables and a few more.
    ok(retype(ObjectType::GuestSpace, 20, SPACE), "no guest space (is the kernel at EL2?)")?;
    ok(retype(ObjectType::Endpoint, 0, EXITS), "no endpoint")?;

    let (text_offset, image_size) = image_header()?;
    let entry = GUEST_RAM + text_offset;
    if entry + image_size > INITRD_IPA {
        return Err("the kernel does not fit below the initramfs");
    }
    let image_pages = share_file(IMAGE, entry, (INITRD_IPA - entry) / PAGE)?;
    let initrd_pages = share_file(INITRD, INITRD_IPA, (DTB_IPA - INITRD_IPA) / PAGE)?;
    let initrd = (INITRD_IPA, INITRD_IPA + initrd_pages * PAGE);

    // The rest of RAM: fresh (zeroed) pages.
    let mut spare = Spare { block: 0 };
    let image = (entry - GUEST_RAM) / PAGE..(entry - GUEST_RAM) / PAGE + image_pages;
    let initramfs = (INITRD_IPA - GUEST_RAM) / PAGE..(INITRD_IPA - GUEST_RAM) / PAGE + initrd_pages;
    for p in 0..RAM_PAGES {
        if image.contains(&p) || initramfs.contains(&p) {
            continue;
        }
        spare.frame(RAM + p)?;
        ok(share(RAM + p, p), "could not map RAM into the guest space")?;
    }
    let dtb = GuestRam::at(DTB_IPA, PAGE as usize).ok_or("the device tree is not in RAM")?;
    // SAFETY: the device tree's page is guest RAM, mapped here, and the
    // guest is not running yet.
    let size = device_tree(unsafe { &mut *(dtb as *mut [u8; PAGE as usize]) }, initrd, guest.bootargs())
        .ok_or("the device tree does not fit a page")?;
    let disk_pages = map_disk()?;
    print_line(format_args!(
        "vmm: {} guest space with {} MiB of RAM at {GUEST_RAM:#x}: its kernel's Image ({} KiB) at {entry:#x}",
        guest.name(),
        RAM_SIZE >> 20,
        image_pages * 4,
    ));
    print_line(format_args!(
        "vmm: its initramfs ({} KiB) at {INITRD_IPA:#x}, a device tree ({size} bytes) at {DTB_IPA:#x}, a {} KiB disk",
        initrd_pages * 4,
        disk_pages * 4
    ));

    ok(retype(ObjectType::Thread, 0, VCPUS), "no thread for the vCPU")?;
    ok(syscall(Syscall::ThreadSetVSpace, VCPUS, [SPACE, 0, 0, 0]), "the vCPU's space")?;
    let prio = vcpu_priority().ok_or("could not configure the vCPU")?;
    start_vcpu(0, entry, DTB_IPA, prio)?;
    print_line(format_args!(
        "vmm: vCPU 0 of {CPUS} started at EL1, pc {entry:#x}, x0 {DTB_IPA:#x} (the device tree); its exits come here"
    ));
    Ok((prio, disk_pages, guest))
}

/// vCPU `cpu`'s register `i` (`x0`-`x30`; 31 the zero register).
fn reg(cpu: usize, i: u8) -> u64 {
    if i >= 31 {
        return 0;
    }
    syscall(Syscall::ThreadRegisters, VCPUS + cpu as u64, [REGS_GET, i as u64, 0, 0]).msg[0]
}

/// Pends interrupt `id` for vCPU `cpu`.
fn interrupt(cpu: usize, id: u64) {
    syscall(Syscall::ThreadRegisters, VCPUS + cpu as u64, [REGS_IRQ, id, 0, 0]);
}

/// Whether `text` has `word` in it (not `str::contains`, whose searcher
/// is in the prebuilt core library, which is not position-independent).
fn has(text: &str, word: &str) -> bool {
    text.as_bytes().windows(word.len()).any(|w| w == word.as_bytes())
}

/// A console's line so far.
struct Line {
    name: &'static str,
    buf: [u8; 160],
    len: usize,
}

impl Line {
    const fn new(name: &'static str) -> Line {
        Line { name, buf: [0; 160], len: 0 }
    }

    /// A byte: the line, when it ends.
    fn put(&mut self, b: u8, out: &mut Said) {
        match b {
            b'\r' => {}
            b'\n' => self.flush(out),
            _ => {
                if self.len == self.buf.len() {
                    self.flush(out);
                }
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
    }

    fn flush(&mut self, out: &mut Said) {
        if self.len == 0 {
            return;
        }
        let text = core::str::from_utf8(&self.buf[..self.len]).unwrap_or("(not UTF-8)");
        print_line(format_args!("vmm: guest {}: {text}", self.name));
        out.heard(text);
        self.len = 0;
    }
}

/// What the guest has said, on either console.
#[derive(Default)]
struct Said {
    lines: u64,
    linux_version: bool,
    second_cpu: bool,
    init_said: bool,
    android_init: bool,
    system_init: bool,
    panicked: bool,
}

impl Said {
    fn heard(&mut self, text: &str) {
        self.lines += 1;
        self.linux_version |= has(text, "Linux version");
        self.second_cpu |= has(text, "CPU1: Booted secondary processor");
        self.init_said |= has(text, INIT_SAYS);
        self.android_init |= has(text, ANDROID_SAYS);
        self.system_init |= has(text, SYSTEM_SAYS);
        self.panicked |= has(text, "Kernel panic");
    }
}

/// The machine's devices, its vCPUs, and what the guest has said so far.
struct Machine {
    guest: Guest,
    uart: Pl011,
    gic: Gic,
    /// The UART's interrupt line, as last pended.
    uart_line: bool,
    devices: [VirtioMmio; DEVICES],
    disk: &'static mut [u8],
    ram: GuestRam,
    prio: u64,
    on: [bool; CPUS],
    exits: u64,
    sgis: u64,
    requests: u64,
    console: Line,
    hvc: Line,
    said: Said,
    unknown_sysregs: u32,
}

/// How to answer an exit: a reply, none (the vCPU stays stopped), or the
/// end of the run (pass or not).
enum Next {
    Reply([u64; 4]),
    Stop,
    Done(Result<(), &'static str>),
}

const EMULATE: u64 = FaultReply::Emulate as u64;

impl Machine {
    fn exit(&mut self, cpu: usize, msg: [u64; 4]) -> Next {
        self.exits += 1;
        if msg[0] != FaultKind::GuestExit as u64 {
            return Next::Done(Err("a vCPU faulted, not a guest exit"));
        }
        let (ipa, pc, esr) = (msg[1], msg[2], msg[3]);
        let next = match stage2::ec(esr) {
            stage2::EC_DABT_LOWER => self.mmio(cpu, ipa, pc, esr),
            // The pc is already past the `hvc`: PSCI's answer in x0.
            stage2::EC_HVC64 => self.psci(cpu, pc),
            stage2::EC_SYSREG => self.sysreg(cpu, esr, pc),
            ec => {
                print_line(format_args!("vmm: guest exit with class {ec:#x} (syndrome {esr:#x}) at pc {pc:#x} on vCPU {cpu}"));
                Next::Done(Err("a guest exit the VMM does not handle"))
            }
        };
        self.update_uart_line();
        next
    }

    fn psci(&mut self, cpu: usize, pc: u64) -> Next {
        let answer = |v: u64| Next::Reply([FaultReply::ResumeAt as u64, pc, v, 0]);
        match psci::call(reg(cpu, 0), reg(cpu, 1), reg(cpu, 2), reg(cpu, 3)) {
            psci::Call::Answer(v) => answer(v),
            psci::Call::Off if self.guest == Guest::Android => Next::Done(self.android_end("turned off")),
            psci::Call::Off => Next::Done(self.off()),
            // Android's init, finding no partitions to mount, reboots.
            psci::Call::Reset if self.guest == Guest::Android => Next::Done(self.android_end("reset")),
            psci::Call::CpuOff => {
                self.on[cpu] = false;
                Next::Stop
            }
            psci::Call::Reset => {
                self.flush();
                Next::Done(Err(if self.said.panicked { "Linux panicked and reset the machine" } else { "Linux reset the machine" }))
            }
            psci::Call::AffinityInfo { target } => match self.cpu_of(target) {
                Some(t) => answer(if self.on[t] { psci::ON } else { psci::OFF }),
                None => answer(psci::INVALID_PARAMETERS),
            },
            psci::Call::CpuOn { target, entry, context } => match self.cpu_of(target) {
                None => answer(psci::INVALID_PARAMETERS),
                Some(t) if self.on[t] => answer(psci::ALREADY_ON),
                Some(t) => match start_vcpu(t, entry, context, self.prio) {
                    Ok(()) => {
                        self.on[t] = true;
                        print_line(format_args!("vmm: vCPU {cpu} started vCPU {t} (PSCI CPU_ON) at pc {entry:#x}"));
                        answer(psci::SUCCESS)
                    }
                    Err(e) => Next::Done(Err(e)),
                },
            },
        }
    }

    /// The vCPU an MPIDR names: Aff0, the others 0.
    fn cpu_of(&self, mpidr: u64) -> Option<usize> {
        let t = (mpidr & 0xff_00ff_ffff) as usize;
        (t < CPUS).then_some(t)
    }

    /// A guest access to a device.
    fn mmio(&mut self, cpu: usize, ipa: u64, pc: u64, esr: u64) -> Next {
        let Some(m) = stage2::mmio(esr) else {
            print_line(format_args!("vmm: guest access at {ipa:#x} (pc {pc:#x}, syndrome {esr:#x}) the syndrome does not describe"));
            return Next::Done(Err("a data abort the syndrome does not describe"));
        };
        let written = if m.write { m.stored(reg(cpu, m.reg)) } else { 0 };
        let read = match ipa {
            UART..=0x0900_0fff => {
                let off = ipa - UART;
                if m.write {
                    if let Some(b) = self.uart.write(off & !3, written as u32) {
                        self.console.put(b, &mut self.said);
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
            GICR..GICR_END => {
                if m.write {
                    self.gic.redist_write(ipa - GICR, m.size, written);
                    None
                } else {
                    Some(self.gic.redist_read(ipa - GICR, m.size))
                }
            }
            VIRTIO..VIRTIO_END => {
                let (dev, off) = (((ipa - VIRTIO) / virtio::SIZE) as usize, (ipa - VIRTIO) % virtio::SIZE);
                if m.write {
                    if let Some(q) = self.devices[dev].write(off, written as u32) {
                        self.serve(dev, q as usize);
                    }
                    None
                } else {
                    let config = self.config(dev);
                    Some(self.devices[dev].read(off, m.size, &config))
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

    /// A virtio device's configuration space: the disk's capacity (in
    /// sectors) and most segments a request; the console's none.
    fn config(&self, dev: usize) -> [u8; 16] {
        let mut c = [0u8; 16];
        if dev == BLOCK {
            c[..8].copy_from_slice(&(self.disk.len() as u64 / virtio::SECTOR).to_le_bytes());
            c[12..16].copy_from_slice(&(virtio::QUEUE_MAX - 2).to_le_bytes());
        }
        c
    }

    /// Serves what the driver made available on device `dev`'s queue `q`,
    /// and interrupts the guest if it used any.
    fn serve(&mut self, dev: usize, q: usize) {
        // The console's receive queue keeps the buffers it is given, for
        // input that never comes.
        if (dev, q) == (CONSOLE, 0) {
            return;
        }
        let mut used = false;
        while let Some(chain) = self.devices[dev].pop(q, &self.ram) {
            let len = match (dev, q) {
                (BLOCK, 0) => {
                    self.requests += 1;
                    vdev::block_request(&chain, &mut self.ram, self.disk)
                }
                // The console's transmit queue: print what it sends.
                (CONSOLE, 1) => {
                    for b in &chain.bufs[..chain.len] {
                        let mut at = 0;
                        while at < b.len as u64 && !b.write {
                            let mut chunk = [0u8; 64];
                            let n = (b.len as u64 - at).min(64) as usize;
                            if !self.ram.read(b.addr + at, &mut chunk[..n]) {
                                break;
                            }
                            for &c in &chunk[..n] {
                                self.hvc.put(c, &mut self.said);
                            }
                            at += n as u64;
                        }
                    }
                    0
                }
                _ => 0,
            };
            used |= self.devices[dev].push(q, &mut self.ram, chain.head, len);
        }
        let irq = VIRTIO_IRQ + dev as u64;
        if used && self.gic.enabled(irq as u32) {
            interrupt(0, irq);
        }
    }

    /// A trapped system register: the SGI register (an SGI to the vCPUs it
    /// names), or another, read as 0 and written to no effect.
    fn sysreg(&mut self, cpu: usize, esr: u64, pc: u64) -> Next {
        let s = stage2::sysreg(esr);
        if s.id == stage2::ICC_SGI1R_EL1 && !s.read {
            let v = reg(cpu, s.rt);
            let targets = vdev::sgi_targets(v, cpu, CPUS);
            for t in (0..CPUS).filter(|t| targets & 1 << t != 0) {
                self.sgis += 1;
                interrupt(t, (v >> 24) & 0xf);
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
            interrupt(0, UART_IRQ);
        }
        self.uart_line = level;
    }

    fn flush(&mut self) {
        self.console.flush(&mut self.said);
        self.hvc.flush(&mut self.said);
    }

    /// The end of an Android guest's run: it passes once the first-stage
    /// init has started (with nothing to mount, it then gives up).
    fn android_end(&mut self, how: &str) -> Result<(), &'static str> {
        self.flush();
        print_line(format_args!(
            "vmm: Android's kernel {how} the machine (PSCI) after {} exits; {} lines on its console, {} SGIs",
            self.exits, self.said.lines, self.sgis
        ));
        if !self.said.linux_version {
            return Err("Android's kernel did not print its version");
        }
        if self.said.panicked {
            return Err("Android's kernel panicked");
        }
        if !self.said.second_cpu {
            return Err("Android's kernel did not bring up its second CPU");
        }
        if !self.said.android_init {
            return Err("Android's first-stage init did not start");
        }
        if !self.said.system_init {
            return Err("Android's first-stage init did not run the system partition's init");
        }
        Ok(())
    }

    /// PSCI `SYSTEM_OFF`.
    fn off(&mut self) -> Result<(), &'static str> {
        self.flush();
        print_line(format_args!(
            "vmm: Linux turned the machine off (PSCI SYSTEM_OFF) after {} exits; {} lines on its consoles, {} SGIs, {} disk requests",
            self.exits, self.said.lines, self.sgis, self.requests
        ));
        if !self.said.linux_version {
            return Err("Linux did not print its version");
        }
        if !self.said.second_cpu {
            return Err("Linux did not bring up its second CPU");
        }
        if !self.said.init_said {
            return Err("the root filesystem's init did not say hello on the virtio console");
        }
        // The sector the initramfs's init wrote, past the romfs (whose
        // size is its superblock's second word).
        let romfs = self.disk.get(8..12).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
        let wrote = self.disk.get(romfs..).is_some_and(|rest| rest.windows(DISK_MARK.len()).any(|w| w == DISK_MARK.as_bytes()));
        if !wrote {
            return Err("the guest's write did not reach the disk");
        }
        print_line(format_args!("vmm: the guest's write past its root filesystem is on the disk"));
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_arg: u64) -> ! {
    let mut kind = Guest::Linux;
    let result = build().and_then(|(prio, disk_pages, guest)| {
        kind = guest;
        let mut on = [false; CPUS];
        on[0] = true;
        let mut m = Machine {
            guest,
            uart: Pl011::default(),
            gic: Gic::new(CPUS),
            uart_line: false,
            devices: [
                VirtioMmio::new(virtio::DEVICE_BLOCK, virtio::BLK_F_SEG_MAX),
                VirtioMmio::new(virtio::DEVICE_CONSOLE, 0),
            ],
            // SAFETY: the disk's pages are mapped at DISK_WINDOW, writable,
            // for good, and nothing else here touches them.
            disk: unsafe { core::slice::from_raw_parts_mut(DISK_WINDOW as *mut u8, (disk_pages * PAGE) as usize) },
            ram: GuestRam,
            prio,
            on,
            exits: 0,
            sgis: 0,
            requests: 0,
            console: Line::new("ttyAMA0"),
            hvc: Line::new("hvc0"),
            said: Said::default(),
            unknown_sysregs: 0,
        };
        let mut r = syscall(Syscall::Recv, EXITS, [0; 4]);
        loop {
            if r.status != 0 {
                break Err("receiving the vCPUs' exits failed");
            }
            let Some(cpu) = (r.badge as usize).checked_sub(1).filter(|&c| c < CPUS) else {
                break Err("an exit from no vCPU of ours");
            };
            match m.exit(cpu, r.msg) {
                Next::Reply(reply) => r = syscall(Syscall::ReplyRecv, EXITS, reply),
                Next::Stop => r = syscall(Syscall::Recv, EXITS, [0; 4]),
                Next::Done(d) => break d,
            }
        }
    });
    let failures = match result {
        Ok(()) if kind == Guest::Android => {
            print_line(format_args!(
                "[pass] vmm: Android's kernel ran in a guest on {CPUS} vCPUs, and its first-stage init mounted the system partition and ran its init"
            ));
            0
        }
        Ok(()) => {
            print_line(format_args!(
                "[pass] vmm: Linux ran in a guest on {CPUS} vCPUs, mounted its root filesystem from the virtio disk, and its init spoke on the virtio console and turned the machine off"
            ));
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
