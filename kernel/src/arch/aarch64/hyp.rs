//! EL2, where the kernel runs guests: virtual machines whose vCPUs are
//! threads in a guest space (stage-2 tables, `superior_objects::stage2`).
//!
//! Entered at EL2, each CPU leaves a small hypervisor behind before it
//! steps down to EL1 (`el2_to_el1`): EL2's exception vectors, a stack, and
//! an identity map of the kernel's GiB of RAM (EL2's MMU on, so it sees
//! memory as EL1 does). The kernel itself stays at EL1, as before. To run
//! a guest it calls `hvc #1` with the guest's general registers (the
//! vCPU's [`UserFrame`]: `x0`-`x30`, `SP_EL0`, pc, pstate) and its EL1
//! system registers ([`VcpuState`]); EL2 swaps the EL1 system registers
//! with the host's, turns stage 2 on (`HCR_EL2.VM`, `VTTBR_EL2` with the
//! space's VMID) and `eret`s into the guest at EL1. Whatever the guest
//! does that EL2 traps (`hvc`, `smc`, `wfi`, an access stage 2 does not
//! map, a trapped system register) or any physical interrupt (`IMO`,
//! `FMO`: the host's timer, other CPUs' kicks, devices) brings it back:
//! EL2 saves the guest's registers, puts the host's back, and returns from
//! the host's `hvc` with what happened. The scheduler then treats the vCPU
//! as a thread that faulted ([`crate::task::handle_guest_exit`]).
//!
//! The kernel's tick is the virtual timer, which a guest has as its own:
//! while a guest runs, the host's deadline is on EL2's physical timer
//! instead (PPI [`TIMER_PPI`]), so a guest that never exits is still
//! preempted.
//!
//! Interrupts reach a guest through the GICv3's virtual CPU interface: a
//! vCPU has four list registers, its VMCR and active priorities, swapped
//! in and out with it. Its VMM pends an interrupt (`REGS_IRQ`, for the
//! devices it emulates: [`VcpuState::pend`]); at each entry pending ones go
//! into free list registers. The guest's own timer (the virtual one, its
//! counter offset by `CNTVOFF_EL2` so it starts at 0) is the kernel's to
//! deliver: when it is due, PPI [`VTIMER_PPI`] goes into a list register
//! tied to the physical interrupt (HW), which is made active while the
//! guest runs, so the timer does not fire again until the guest's EOI
//! deactivates it. A guest's `wfi` traps, and the kernel puts the vCPU to
//! sleep until its timer is due or its VMM pends an interrupt
//! ([`wfi_wait`]).

use super::exceptions::UserFrame;
use super::vm;
use crate::memory::{MapError, TablePool};
use crate::smp::MAX_CPUS;
use core::sync::atomic::{AtomicBool, Ordering};
use superior_objects::stage2;

/// EL2's physical timer's interrupt (a PPI), which holds the host's next
/// tick while a guest runs.
pub const TIMER_PPI: u32 = 26;

/// The EL1 registers a vCPU has of its own, swapped with the host's at
/// each entry and exit, by index into [`VcpuState::sys`] (the order of
/// the `SWAP_EL1` macros below).
const SCTLR: usize = 0;
const SP_EL1: usize = 11;
const CNTV_CTL: usize = 23;
const CNTV_CVAL: usize = 24;
pub const SYSREGS: usize = 25;

/// The guest's virtual timer's interrupt (a PPI).
pub const VTIMER_PPI: u32 = 27;
/// Interrupt IDs a VMM may pend: SGIs, PPIs and the first 32 SPIs.
pub const VIRQS: u32 = 64;

/// The vGIC registers a vCPU has, by index into [`VcpuState::vgic`] (the
/// order of the loads and stores in the world switch below): QEMU's GICv3
/// has four list registers, and with 5 priority bits one active-priority
/// register per group.
const LRS: usize = 4;
const ICH_HCR: usize = 7;
const VGIC_REGS: usize = 8;
/// A list register: its state (pending, active), HW (tied to a physical
/// interrupt, whose ID is then bits 41:32), group 1, priority 0xa0 (below
/// the masks Linux sets), and the virtual interrupt's ID.
const LR_PENDING: u64 = 1 << 62;
const LR_STATE: u64 = 3 << 62;
const LR_HW: u64 = 1 << 61;
const LR_GROUP1: u64 = 1 << 60;
const LR_PRIORITY: u64 = 0xa0 << 48;

fn list_register(id: u32) -> u64 {
    let hw = if id == VTIMER_PPI { LR_HW | (id as u64) << 32 } else { 0 };
    LR_PENDING | LR_GROUP1 | LR_PRIORITY | hw | id as u64
}

/// The physical counter.
fn counter() -> u64 {
    let c: u64;
    // SAFETY: reads the counter, which EL1 may (CNTHCTL_EL2.EL1PCTEN).
    unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nostack)) };
    c
}

/// The counter's frequency.
pub fn counter_hz() -> u64 {
    let f: u64;
    // SAFETY: reads CNTFRQ_EL0.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nostack)) };
    f
}

/// A vCPU's EL1 system registers while it is not running.
/// Its vGIC registers, its counter offset and MPIDR are its own too, and
/// the interrupts pended for it not yet in a list register.
#[derive(Clone, Copy)]
pub struct VcpuState {
    sys: [u64; SYSREGS],
    vgic: [u64; VGIC_REGS],
    cntvoff: u64,
    vmpidr: u64,
    pending: u64,
}

/// Now, as a machine's epoch: its vCPUs' virtual counters count from it.
pub fn epoch() -> u64 {
    counter()
}

impl VcpuState {
    pub const ZERO: VcpuState = VcpuState { sys: [0; SYSREGS], vgic: [0; VGIC_REGS], cntvoff: 0, vmpidr: 0, pending: 0 };

    /// A CPU out of reset, as Linux's boot protocol wants it: the MMU and
    /// caches off (SCTLR_EL1's RES1 bits alone), `sp` its EL1 stack; its
    /// counter at 0 at `epoch` (its machine's, from [`epoch`]), CPU 0 of
    /// its machine (MPIDR affinity 0), its virtual CPU interface on
    /// (ICH_HCR_EL2.En).
    pub fn reset(sp: u64, epoch: u64) -> VcpuState {
        let mut s = VcpuState::ZERO;
        s.sys[SCTLR] = 0x30d0_0800;
        s.sys[SP_EL1] = sp;
        s.cntvoff = epoch;
        s.vmpidr = 1 << 31;
        s.vgic[ICH_HCR] = 1;
        s
    }

    /// Pends interrupt `id` (below [`VIRQS`]) for the guest: it goes into
    /// a list register at the vCPU's next entry.
    pub fn pend(&mut self, id: u64) -> bool {
        if id >= VIRQS as u64 {
            return false;
        }
        self.pending |= 1 << id;
        true
    }

    /// Makes it CPU `id` (below 256) of its machine: MPIDR affinity 0.
    pub fn set_id(&mut self, id: u64) -> bool {
        if id >= 256 {
            return false;
        }
        self.vmpidr = 1 << 31 | id;
        true
    }

    /// Forgets the pended interrupts: [`load`] took them.
    pub fn taken(&mut self) {
        self.pending = 0;
    }
}

/// For a guest's `wfi`: `None` if an interrupt is there for it already
/// (pended, in a list register, or its timer due), else how many counter
/// ticks until its timer is due (`u64::MAX` if its timer is off).
pub fn wfi_wait(state: &VcpuState) -> Option<u64> {
    if state.pending != 0 || state.vgic[..LRS].iter().any(|l| l & LR_PENDING != 0) {
        return None;
    }
    let ctl = state.sys[CNTV_CTL];
    if ctl & 3 != 1 {
        return Some(u64::MAX);
    }
    let now = counter().wrapping_sub(state.cntvoff);
    let cval = state.sys[CNTV_CVAL];
    if now >= cval { None } else { Some(cval - now) }
}

/// A vCPU starts at EL1 with its own stack pointer (EL1h), every
/// interrupt masked.
pub const ENTRY_PSTATE: u64 = 0x3c5;

/// A vCPU's frame as `ThreadConfigure` starts it: at `entry`, at EL1,
/// `x0` = `arg` (where Linux's boot protocol wants its device tree).
pub fn entry_frame(entry: u64, arg: u64) -> UserFrame {
    let mut f = UserFrame::new_thread(entry, 0, arg);
    f.spsr = ENTRY_PSTATE;
    f
}

/// [`FaultReply::Emulate`](superior_objects::abi::FaultReply::Emulate):
/// past the instruction that exited, with register `reg` (if it names
/// one of `x0`-`x30`) set to `value`.
pub fn emulate(frame: &mut UserFrame, reg: u64, value: u64) {
    frame.elr = frame.elr.wrapping_add(4);
    if reg < 31 {
        frame.x[reg as usize] = value;
    }
}

/// Whether `pstate` may be loaded for a guest: AArch64, at EL0 or EL1.
/// The frame of a vCPU only ever holds what EL2 saved from the guest or
/// [`ENTRY_PSTATE`]; this is a last check that nothing ever `eret`s a
/// guest into EL2.
fn guest_pstate(pstate: u64) -> bool {
    matches!(pstate & 0x1f, 0b00000 | 0b00100 | 0b00101)
}

/// `HCR_EL2` while a guest runs: stage 2 (VM), set/way invalidates as
/// clean-and-invalidate (SWIO), physical interrupts and SErrors to EL2
/// (FMO, IMO, AMO), the guest's TLB and cache maintenance broadcast to
/// every CPU it may move to (FB, BSU inner shareable), `wfi` and `smc`
/// trapped (TWI, TSC), and EL1 in AArch64 (RW).
const HCR_GUEST: u64 = 1 << 0 | 1 << 1 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 9 | 1 << 10 | 1 << 13 | 1 << 19 | 1 << 31;
/// `HCR_EL2` for the host: EL1 in AArch64, nothing trapped (as
/// `el2_to_el1` leaves it).
const HCR_HOST: u64 = 1 << 31;

/// EL2's own translation: `TCR_EL2` (39-bit addresses from level 1, 4 KiB
/// granules, write-back inner-shareable walks, 40-bit physical addresses,
/// RES1 bits 23 and 31), `SCTLR_EL2` (MMU, caches, stack alignment check
/// and its RES1 bits), and the one level-1 table: the kernel's GiB of RAM
/// as a normal write-back block (AP\[1\] is RES1 at EL2).
pub const TCR_EL2: u64 = 25 | 1 << 8 | 1 << 10 | 3 << 12 | 2 << 16 | 1 << 23 | 1 << 31;
pub const SCTLR_EL2: u64 = 0x30c5_0830 | 1 << 0 | 1 << 2 | 1 << 3 | 1 << 12;
const RAM_BLOCK_EL2: u64 = vm::KERNEL_RAM.start | 1 | 1 << 2 | 3 << 8 | 1 << 10 | 1 << 6;

#[repr(C, align(4096))]
pub struct Table([u64; 512]);

/// EL2's identity map (in `.rodata`: built before `.bss` is cleared, and
/// never changed).
#[no_mangle]
pub static HYP_L1: Table = {
    let mut t = [0u64; 512];
    t[(vm::KERNEL_RAM.start >> 30) as usize] = RAM_BLOCK_EL2;
    Table(t)
};
const _: () = assert!(vm::KERNEL_RAM.end - vm::KERNEL_RAM.start == 1 << 30);

/// Each CPU's stack at EL2: just the two registers a vector saves first.
pub const STACK_SHIFT: u32 = 8;
#[repr(C, align(16))]
pub struct Stacks([u8; MAX_CPUS << STACK_SHIFT]);
#[no_mangle]
pub static mut HYP_STACKS: Stacks = Stacks([0; MAX_CPUS << STACK_SHIFT]);

/// What EL2 needs to switch one CPU between the host and a guest, at
/// offsets the assembly below names. EL2 reaches it, and the frame, by
/// physical address.
#[repr(C, align(64))]
struct Context {
    host_gpr: [u64; 13],
    host_elr: u64,
    host_spsr: u64,
    hcr: u64,
    vttbr: u64,
    frame: u64,
    esr: u64,
    far: u64,
    hpfar: u64,
    kind: u64,
    guest: [u64; SYSREGS],
    host: [u64; SYSREGS],
    vgic: [u64; VGIC_REGS],
    cntvoff: u64,
    vmpidr: u64,
    /// Not touched by EL2: interrupts pended and not yet in a list
    /// register.
    pending: u64,
}

const HOST_GPR: usize = 0;
const HOST_ELR: usize = 104;
const HOST_SPSR: usize = 112;
const HCR: usize = 120;
const VTTBR: usize = 128;
const FRAME: usize = 136;
const ESR: usize = 144;
const FAR: usize = 152;
const HPFAR: usize = 160;
const KIND: usize = 168;
const GUEST: usize = 176;
const HOST: usize = GUEST + 8 * SYSREGS;
const VGIC: usize = HOST + 8 * SYSREGS;
const CNTVOFF: usize = VGIC + 8 * VGIC_REGS;
const VMPIDR: usize = CNTVOFF + 8;
const _: () = {
    assert!(core::mem::offset_of!(Context, host_elr) == HOST_ELR);
    assert!(core::mem::offset_of!(Context, host_spsr) == HOST_SPSR);
    assert!(core::mem::offset_of!(Context, hcr) == HCR);
    assert!(core::mem::offset_of!(Context, vttbr) == VTTBR);
    assert!(core::mem::offset_of!(Context, frame) == FRAME);
    assert!(core::mem::offset_of!(Context, esr) == ESR);
    assert!(core::mem::offset_of!(Context, far) == FAR);
    assert!(core::mem::offset_of!(Context, hpfar) == HPFAR);
    assert!(core::mem::offset_of!(Context, kind) == KIND);
    assert!(core::mem::offset_of!(Context, guest) == GUEST);
    assert!(core::mem::offset_of!(Context, host) == HOST);
    assert!(core::mem::offset_of!(Context, vgic) == VGIC);
    assert!(core::mem::offset_of!(Context, cntvoff) == CNTVOFF);
    assert!(core::mem::offset_of!(Context, vmpidr) == VMPIDR);
    assert!(core::mem::size_of::<UserFrame>() == 272);
};

const CONTEXT_ZERO: Context = Context {
    host_gpr: [0; 13],
    host_elr: 0,
    host_spsr: 0,
    hcr: 0,
    vttbr: 0,
    frame: 0,
    esr: 0,
    far: 0,
    hpfar: 0,
    kind: 0,
    guest: [0; SYSREGS],
    host: [0; SYSREGS],
    vgic: [0; VGIC_REGS],
    cntvoff: 0,
    vmpidr: 0,
    pending: 0,
};

/// Each CPU's context: its vCPU's system registers while that runs here.
static mut CONTEXTS: [Context; MAX_CPUS] = [CONTEXT_ZERO; MAX_CPUS];
/// The CPU's next return to a thread is into the guest loaded in its
/// context ([`load`]), not to user mode.
static PENDING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static AVAILABLE: AtomicBool = AtomicBool::new(false);

/// The kernel was entered at EL2, which `el2_to_el1` set up for guests.
pub fn init(from_el2: bool) {
    AVAILABLE.store(from_el2, Ordering::Relaxed);
}

/// Whether guests can run: the kernel was entered at EL2.
pub fn available() -> bool {
    AVAILABLE.load(Ordering::Relaxed)
}

/// This CPU's part: EL2's timer's interrupt on, so a guest that runs
/// past the host's deadline is stopped.
pub fn init_cpu() {
    if available() {
        super::gic::unmask(TIMER_PPI);
    }
}

fn context(cpu: usize) -> *mut Context {
    // SAFETY: only the address is taken; each CPU uses its own entry.
    unsafe { core::ptr::addr_of_mut!(CONTEXTS[cpu]) }
}

/// This CPU next runs the vCPU whose registers are `state` (its general
/// registers are the frame the scheduler returns with), in the guest
/// space whose top-level table is `root`, tagged `vmid`. The interrupts
/// pended for it come along: the caller then forgets them
/// ([`VcpuState::taken`]).
pub fn load(state: &VcpuState, root: u64, vmid: u8) {
    let cpu = super::cpu_id();
    // SAFETY: this CPU's context, which only it touches, outside a guest.
    unsafe {
        let c = &mut *context(cpu);
        c.guest = state.sys;
        c.vgic = state.vgic;
        c.cntvoff = state.cntvoff;
        c.vmpidr = state.vmpidr;
        c.pending = state.pending;
        c.hcr = HCR_GUEST;
        c.vttbr = stage2::vttbr(root, vmid);
    }
    PENDING[cpu].store(true, Ordering::Release);
}

/// This CPU next returns to a user thread.
pub fn unload() {
    PENDING[super::cpu_id()].store(false, Ordering::Release);
}

/// The registers of the vCPU this CPU ran last, as it left the guest.
pub fn save(state: &mut VcpuState) {
    // SAFETY: as in `load`.
    let c = unsafe { &*context(super::cpu_id()) };
    state.sys = c.guest;
    state.vgic = c.vgic;
    // Those pended meanwhile, by its VMM on another CPU, stay.
    state.pending |= c.pending;
}

/// Before an entry: the guest's timer, if due, and the interrupts pended
/// for it into free list registers (one already there is pended again,
/// but for the timer's, tied to the physical interrupt, which may not be
/// pending and active at once); those with no free register wait. While
/// the timer's is there, the physical interrupt is active.
fn fill_list_registers(c: &mut Context) {
    let now = counter().wrapping_sub(c.cntvoff);
    if c.guest[CNTV_CTL] & 3 == 1 && now >= c.guest[CNTV_CVAL] {
        c.pending |= 1 << VTIMER_PPI;
    }
    let mut bits = c.pending;
    while bits != 0 {
        let id = bits.trailing_zeros();
        bits &= bits - 1;
        let lrs = &mut c.vgic[..LRS];
        if let Some(l) = lrs.iter_mut().find(|l| **l & LR_STATE != 0 && **l as u32 == id) {
            if id != VTIMER_PPI {
                *l |= LR_PENDING;
            }
        } else if let Some(l) = lrs.iter_mut().find(|l| **l & LR_STATE == 0) {
            *l = list_register(id);
        } else {
            continue;
        }
        c.pending &= !(1 << id);
    }
    if timer_in_flight(c) {
        super::gic::set_ppi_active(VTIMER_PPI, true);
    }
}

/// The guest's timer interrupt is in a list register, pending or active.
fn timer_in_flight(c: &Context) -> bool {
    c.vgic[..LRS].iter().any(|l| l & LR_STATE != 0 && *l as u32 == VTIMER_PPI)
}

/// Why a guest stopped running.
#[derive(Clone, Copy, Debug)]
pub enum Exit {
    /// An interrupt (now pending at EL1): the guest only lost the CPU.
    Interrupt,
    /// Something for its VMM: the syndrome, and for an abort the
    /// guest-physical address it hit (else 0).
    Trap { esr: u64, ipa: u64 },
}

/// Called by the common exception exit (`exception_return`) before it
/// restores `frame`: while the scheduler has chosen a vCPU, runs it until
/// it exits and lets the scheduler deal with that, which may choose a
/// vCPU again. Then the frame is a user thread's, returned to as usual.
#[no_mangle]
extern "C" fn hyp_dispatch(frame: &mut UserFrame) {
    let cpu = super::cpu_id();
    while PENDING[cpu].swap(false, Ordering::AcqRel) {
        let exit = run(cpu, frame);
        crate::task::handle_guest_exit(frame, exit);
    }
}

fn run(cpu: usize, frame: &mut UserFrame) -> Exit {
    if !guest_pstate(frame.spsr) {
        frame.spsr = ENTRY_PSTATE;
    }
    let ctx = context(cpu);
    // SAFETY: as in `load`.
    fill_list_registers(unsafe { &mut *ctx });
    let frame_pa = frame as *mut UserFrame as u64 - vm::KERNEL_OFFSET;
    // SAFETY: EL2 swaps the EL1 system registers with the guest's and
    // back, and returns with every host register this names as kept
    // (x18-x30, the stack pointer) as it was; the frame and the context
    // are this CPU's, in RAM that EL2 maps at their physical addresses.
    unsafe {
        core::arch::asm!(
            "hvc #1",
            inout("x0") frame_pa => _,
            inout("x1") ctx as u64 - vm::KERNEL_OFFSET => _,
            clobber_abi("C"),
            options(nostack)
        );
    }
    // SAFETY: as in `load`.
    let c = unsafe { &*ctx };
    // The host's tick is on this interrupt again.
    if timer_in_flight(c) {
        super::gic::set_ppi_active(VTIMER_PPI, false);
    }
    if c.kind != 0 {
        return Exit::Interrupt;
    }
    let ipa = match stage2::ec(c.esr) {
        stage2::EC_DABT_LOWER | stage2::EC_IABT_LOWER => stage2::fault_ipa(c.hpfar, c.far),
        _ => 0,
    };
    Exit::Trap { esr: c.esr, ipa }
}

/// Takes the interrupt that made a guest exit, at EL1, where the kernel's
/// handlers are: unmasks interrupts for an instant (the handler sees a
/// kernel-mode frame, as when the kernel idles).
pub fn take_interrupt() {
    // SAFETY: as in `idle_wait`: the interrupt handler saves and restores
    // everything.
    unsafe { core::arch::asm!("msr daifclr, #3", "isb", "msr daifset, #3", options(nostack)) };
}

/// Drops every guest's TLB entries on every CPU (after a stage-2 mapping
/// is removed, or a guest space destroyed): only EL2 may.
pub fn flush_guest_tlbs() {
    if !available() {
        return;
    }
    // SAFETY: EL2's `hvc #2` invalidates the EL1&0 TLB entries of every
    // VMID on every CPU, and returns.
    unsafe { core::arch::asm!("hvc #2", out("x0") _, options(nostack)) };
}

/// A guest space's tables, in RAM the kernel maps, with new ones from the
/// space's pool.
struct GuestTables<'a> {
    pool: &'a mut TablePool,
}

impl stage2::Tables for GuestTables<'_> {
    fn read(&self, table: u64, i: usize) -> u64 {
        // SAFETY: a table page of the space, in RAM; `i` < 512.
        unsafe { (vm::phys_ptr(table) as *const u64).add(i).read_volatile() }
    }
    fn write(&mut self, table: u64, i: usize, v: u64) {
        // SAFETY: as above.
        unsafe { (vm::phys_ptr(table) as *mut u64).add(i).write_volatile(v) };
        // SAFETY: a barrier, so the table walker sees the entry.
        unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    }
    fn alloc(&mut self) -> Option<u64> {
        self.pool.alloc(vm::zero_frame)
    }
}

/// Maps the frame at `pa` at guest-physical `ipa` in the guest space with
/// top-level table `root` (always readable; device memory, which is
/// never executable, unless `pa` is RAM). Normal memory is cleaned to the
/// point of coherency first: the guest starts with its MMU off, seeing
/// memory uncached.
pub fn guest_map(root: u64, ipa: u64, pa: u64, write: bool, exec: bool, pool: &mut TablePool) -> Result<(), MapError> {
    let device = !crate::memory::is_ram(pa);
    if !device {
        vm::clean_to_poc(pa);
    }
    let desc = stage2::page(pa, device, write, exec);
    stage2::map(&mut GuestTables { pool }, root, ipa, desc).map_err(|e| match e {
        stage2::MapError::InUse => MapError::InUse,
        _ => MapError::OutOfMemory,
    })
}

/// Removes the mapping at `ipa` (the caller then flushes the TLBs).
pub fn guest_unmap(root: u64, ipa: u64) {
    let mut none = TablePool::Own { next: 0, end: 0 };
    stage2::unmap(&mut GuestTables { pool: &mut none }, root, ipa);
}

// The vectors at EL2, and the world switch. `SWAP_EL1 save, load` stores
// the EL1 registers in the context at offset `save` and loads them from
// offset `load` (x1 = the context; x2, x3 scratch). The virtual timer is
// turned off before its compare value changes and on again after.
core::arch::global_asm!(
    ".macro SAVE_REG reg, at",
    "    mrs x2, \\reg",
    "    str x2, [x1, #\\at]",
    ".endm",
    ".macro LOAD_REG reg, at",
    "    ldr x2, [x1, #\\at]",
    "    msr \\reg, x2",
    ".endm",
    ".macro SWAP_EL1 save, load",
    "    SAVE_REG sctlr_el1, (\\save + 0)",
    "    SAVE_REG ttbr0_el1, (\\save + 8)",
    "    SAVE_REG ttbr1_el1, (\\save + 16)",
    "    SAVE_REG tcr_el1, (\\save + 24)",
    "    SAVE_REG mair_el1, (\\save + 32)",
    "    SAVE_REG amair_el1, (\\save + 40)",
    "    SAVE_REG vbar_el1, (\\save + 48)",
    "    SAVE_REG contextidr_el1, (\\save + 56)",
    "    SAVE_REG tpidr_el1, (\\save + 64)",
    "    SAVE_REG tpidr_el0, (\\save + 72)",
    "    SAVE_REG tpidrro_el0, (\\save + 80)",
    "    SAVE_REG sp_el1, (\\save + 88)",
    "    SAVE_REG elr_el1, (\\save + 96)",
    "    SAVE_REG spsr_el1, (\\save + 104)",
    "    SAVE_REG esr_el1, (\\save + 112)",
    "    SAVE_REG far_el1, (\\save + 120)",
    "    SAVE_REG afsr0_el1, (\\save + 128)",
    "    SAVE_REG afsr1_el1, (\\save + 136)",
    "    SAVE_REG par_el1, (\\save + 144)",
    "    SAVE_REG cpacr_el1, (\\save + 152)",
    "    SAVE_REG cntkctl_el1, (\\save + 160)",
    "    SAVE_REG csselr_el1, (\\save + 168)",
    "    SAVE_REG mdscr_el1, (\\save + 176)",
    "    SAVE_REG cntv_ctl_el0, (\\save + 184)",
    "    SAVE_REG cntv_cval_el0, (\\save + 192)",
    "    msr cntv_ctl_el0, xzr",
    "    LOAD_REG sctlr_el1, (\\load + 0)",
    "    LOAD_REG ttbr0_el1, (\\load + 8)",
    "    LOAD_REG ttbr1_el1, (\\load + 16)",
    "    LOAD_REG tcr_el1, (\\load + 24)",
    "    LOAD_REG mair_el1, (\\load + 32)",
    "    LOAD_REG amair_el1, (\\load + 40)",
    "    LOAD_REG vbar_el1, (\\load + 48)",
    "    LOAD_REG contextidr_el1, (\\load + 56)",
    "    LOAD_REG tpidr_el1, (\\load + 64)",
    "    LOAD_REG tpidr_el0, (\\load + 72)",
    "    LOAD_REG tpidrro_el0, (\\load + 80)",
    "    LOAD_REG sp_el1, (\\load + 88)",
    "    LOAD_REG elr_el1, (\\load + 96)",
    "    LOAD_REG spsr_el1, (\\load + 104)",
    "    LOAD_REG esr_el1, (\\load + 112)",
    "    LOAD_REG far_el1, (\\load + 120)",
    "    LOAD_REG afsr0_el1, (\\load + 128)",
    "    LOAD_REG afsr1_el1, (\\load + 136)",
    "    LOAD_REG par_el1, (\\load + 144)",
    "    LOAD_REG cpacr_el1, (\\load + 152)",
    "    LOAD_REG cntkctl_el1, (\\load + 160)",
    "    LOAD_REG csselr_el1, (\\load + 168)",
    "    LOAD_REG mdscr_el1, (\\load + 176)",
    "    LOAD_REG cntv_cval_el0, (\\load + 192)",
    "    LOAD_REG cntv_ctl_el0, (\\load + 184)",
    ".endm",
    ".macro HANG",
    "    .balign 0x80",
    "1:  wfe",
    "    b 1b",
    ".endm",
    ".section .text",
    ".balign 2048",
    ".global hyp_vectors",
    "hyp_vectors:",
    // From EL2 itself (EL2 never faults when all is well), either stack.
    "    HANG", "    HANG", "    HANG", "    HANG",
    "    HANG", "    HANG", "    HANG", "    HANG",
    // From EL1 or EL0 in AArch64: the host's calls and guests' exits.
    "    .balign 0x80",
    "    stp x0, x1, [sp, #-16]!",
    "    mrs x0, hcr_el2",
    "    tbz x0, #0, hyp_host_call",
    "    mov x0, #0",
    "    b hyp_guest_exit",
    "    .balign 0x80",
    "    stp x0, x1, [sp, #-16]!",
    "    mov x0, #1",
    "    b hyp_guest_exit",
    "    .balign 0x80",
    "    stp x0, x1, [sp, #-16]!",
    "    mov x0, #1",
    "    b hyp_guest_exit",
    "    .balign 0x80",
    "    stp x0, x1, [sp, #-16]!",
    "    mov x0, #2",
    "    b hyp_guest_exit",
    // From AArch32: never (EL1 and EL0 are AArch64).
    "    HANG", "    HANG", "    HANG", "    HANG",
    "    .balign 0x80",
    // `hvc` from the host: #1 runs a guest (x0 = its frame, x1 = this
    // CPU's context, both physical); #2 flushes guests' TLB entries.
    "hyp_host_call:",
    "    ldp x0, x1, [sp], #16",
    "    mrs x2, esr_el2",
    "    and x2, x2, #0xffff",
    "    cmp x2, #1",
    "    b.eq hyp_enter_guest",
    "    cmp x2, #2",
    "    b.ne 2f",
    "    dsb ishst",
    "    tlbi alle1is",
    "    dsb ish",
    "    isb",
    "    mov x0, #0",
    "    eret",
    "2:  mov x0, #-1",
    "    eret",
    "hyp_enter_guest:",
    "    msr tpidr_el2, x1",
    "    str x0, [x1, #{frame}]",
    "    stp x18, x19, [x1, #{gpr} + 0]",
    "    stp x20, x21, [x1, #{gpr} + 16]",
    "    stp x22, x23, [x1, #{gpr} + 32]",
    "    stp x24, x25, [x1, #{gpr} + 48]",
    "    stp x26, x27, [x1, #{gpr} + 64]",
    "    stp x28, x29, [x1, #{gpr} + 80]",
    "    str x30, [x1, #{gpr} + 96]",
    "    mrs x2, elr_el2",
    "    mrs x3, spsr_el2",
    "    stp x2, x3, [x1, #{elr}]",
    "    SWAP_EL1 {host}, {guest}",
    // The host's next tick, on EL2's timer while the guest has the
    // virtual one; the guest may read the physical counter but not use
    // the physical timer (CNTHCTL_EL2.EL1PCTEN alone).
    "    ldr x2, [x1, #{host} + {cntv_cval}]",
    "    msr cnthp_cval_el2, x2",
    "    ldr x2, [x1, #{host} + {cntv_ctl}]",
    "    and x2, x2, #1",
    "    msr cnthp_ctl_el2, x2",
    "    mov x2, #1",
    "    msr cnthctl_el2, x2",
    // Its vGIC, counter offset and MPIDR.
    "    ldr x2, [x1, #{vgic} + 0]",
    "    msr ich_lr0_el2, x2",
    "    ldr x2, [x1, #{vgic} + 8]",
    "    msr ich_lr1_el2, x2",
    "    ldr x2, [x1, #{vgic} + 16]",
    "    msr ich_lr2_el2, x2",
    "    ldr x2, [x1, #{vgic} + 24]",
    "    msr ich_lr3_el2, x2",
    "    ldr x2, [x1, #{vgic} + 32]",
    "    msr ich_vmcr_el2, x2",
    "    ldr x2, [x1, #{vgic} + 40]",
    "    msr ich_ap0r0_el2, x2",
    "    ldr x2, [x1, #{vgic} + 48]",
    "    msr ich_ap1r0_el2, x2",
    "    ldr x2, [x1, #{vgic} + 56]",
    "    msr ich_hcr_el2, x2",
    "    ldr x2, [x1, #{cntvoff}]",
    "    msr cntvoff_el2, x2",
    "    ldr x2, [x1, #{vmpidr}]",
    "    msr vmpidr_el2, x2",
    "    ldr x2, [x1, #{hcr}]",
    "    msr hcr_el2, x2",
    "    ldr x2, [x1, #{vttbr}]",
    "    msr vttbr_el2, x2",
    "    isb",
    "    ldp x2, x3, [x0, #256]",
    "    msr elr_el2, x2",
    "    msr spsr_el2, x3",
    "    ldp x30, x2, [x0, #240]",
    "    msr sp_el0, x2",
    "    ldp x2, x3, [x0, #16]",
    "    ldp x4, x5, [x0, #32]",
    "    ldp x6, x7, [x0, #48]",
    "    ldp x8, x9, [x0, #64]",
    "    ldp x10, x11, [x0, #80]",
    "    ldp x12, x13, [x0, #96]",
    "    ldp x14, x15, [x0, #112]",
    "    ldp x16, x17, [x0, #128]",
    "    ldp x18, x19, [x0, #144]",
    "    ldp x20, x21, [x0, #160]",
    "    ldp x22, x23, [x0, #176]",
    "    ldp x24, x25, [x0, #192]",
    "    ldp x26, x27, [x0, #208]",
    "    ldp x28, x29, [x0, #224]",
    "    ldp x0, x1, [x0, #0]",
    "    eret",
    // A guest stopped: x0 = why (0 a trap, 1 an interrupt, 2 an SError),
    // its x0 and x1 on the stack.
    "hyp_guest_exit:",
    "    mrs x1, tpidr_el2",
    "    str x0, [x1, #{kind}]",
    "    ldr x0, [x1, #{frame}]",
    "    stp x2, x3, [x0, #16]",
    "    stp x4, x5, [x0, #32]",
    "    stp x6, x7, [x0, #48]",
    "    stp x8, x9, [x0, #64]",
    "    stp x10, x11, [x0, #80]",
    "    stp x12, x13, [x0, #96]",
    "    stp x14, x15, [x0, #112]",
    "    stp x16, x17, [x0, #128]",
    "    stp x18, x19, [x0, #144]",
    "    stp x20, x21, [x0, #160]",
    "    stp x22, x23, [x0, #176]",
    "    stp x24, x25, [x0, #192]",
    "    stp x26, x27, [x0, #208]",
    "    stp x28, x29, [x0, #224]",
    "    ldp x2, x3, [sp], #16",
    "    stp x2, x3, [x0, #0]",
    "    mrs x2, sp_el0",
    "    stp x30, x2, [x0, #240]",
    "    mrs x2, elr_el2",
    "    mrs x3, spsr_el2",
    "    stp x2, x3, [x0, #256]",
    "    mrs x2, esr_el2",
    "    str x2, [x1, #{esr}]",
    "    mrs x2, far_el2",
    "    str x2, [x1, #{far}]",
    "    mrs x2, hpfar_el2",
    "    str x2, [x1, #{hpfar}]",
    "    msr cnthp_ctl_el2, xzr",
    "    mrs x2, ich_lr0_el2",
    "    str x2, [x1, #{vgic} + 0]",
    "    mrs x2, ich_lr1_el2",
    "    str x2, [x1, #{vgic} + 8]",
    "    mrs x2, ich_lr2_el2",
    "    str x2, [x1, #{vgic} + 16]",
    "    mrs x2, ich_lr3_el2",
    "    str x2, [x1, #{vgic} + 24]",
    "    mrs x2, ich_vmcr_el2",
    "    str x2, [x1, #{vgic} + 32]",
    "    mrs x2, ich_ap0r0_el2",
    "    str x2, [x1, #{vgic} + 40]",
    "    mrs x2, ich_ap1r0_el2",
    "    str x2, [x1, #{vgic} + 48]",
    "    msr ich_hcr_el2, xzr",
    "    msr cntvoff_el2, xzr",
    "    mrs x2, mpidr_el1",
    "    msr vmpidr_el2, x2",
    "    SWAP_EL1 {guest}, {host}",
    "    mov x2, #{hcr_host}",
    "    msr hcr_el2, x2",
    "    msr vttbr_el2, xzr",
    "    mov x2, #3",
    "    msr cnthctl_el2, x2",
    "    ldp x2, x3, [x1, #{elr}]",
    "    msr elr_el2, x2",
    "    msr spsr_el2, x3",
    "    ldp x18, x19, [x1, #{gpr} + 0]",
    "    ldp x20, x21, [x1, #{gpr} + 16]",
    "    ldp x22, x23, [x1, #{gpr} + 32]",
    "    ldp x24, x25, [x1, #{gpr} + 48]",
    "    ldp x26, x27, [x1, #{gpr} + 64]",
    "    ldp x28, x29, [x1, #{gpr} + 80]",
    "    ldr x30, [x1, #{gpr} + 96]",
    "    isb",
    "    eret",
    frame = const FRAME,
    gpr = const HOST_GPR,
    elr = const HOST_ELR,
    hcr = const HCR,
    vttbr = const VTTBR,
    esr = const ESR,
    far = const FAR,
    hpfar = const HPFAR,
    kind = const KIND,
    guest = const GUEST,
    host = const HOST,
    vgic = const VGIC,
    cntvoff = const CNTVOFF,
    vmpidr = const VMPIDR,
    hcr_host = const HCR_HOST,
    cntv_ctl = const 8 * CNTV_CTL,
    cntv_cval = const 8 * CNTV_CVAL,
);
