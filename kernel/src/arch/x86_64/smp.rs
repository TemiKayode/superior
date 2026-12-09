//! Starting the other CPUs.
//!
//! A CPU starts in real mode at a page below 1 MiB (the start-up message
//! names it). The trampoline below is copied there; it loads a small GDT
//! of its own, turns on protected mode, then long mode with paging on the
//! kernel's own tables (in which the page is identity-mapped for the
//! switch), and jumps to [`ap_main`] on the CPU's own kernel stack. CPU 0
//! fills in the trampoline's data (tables, stack, number, entry) before
//! each start and waits for the CPU to come up before the next.
//!
//! Waking from S3 ([`super::sleep`]) goes through the same trampoline: the
//! firmware starts CPU 0 in real mode at the page the FACS names, and it
//! lands in [`super::sleep`]'s wake entry instead; then the other CPUs,
//! which lost everything, are started again ([`restart_secondaries`]).

use super::{apic, gdt, interrupts, syscall, vm};
use crate::smp::{self, MAX_CPUS};
use core::sync::atomic::{AtomicU64, Ordering};

/// The start-up page, if the memory map had one.
pub static STARTUP_PAGE: AtomicU64 = AtomicU64::new(0);
/// CPU 0's CR0 and CR4 (and XCR0 if it uses XSAVE), which every CPU
/// copies.
static CR0: AtomicU64 = AtomicU64::new(0);
static CR4: AtomicU64 = AtomicU64::new(0);
static XCR0: AtomicU64 = AtomicU64::new(0);
const CR4_PAE: u64 = 1 << 5;
const CR4_OSXSAVE: u64 = 1 << 18;

core::arch::global_asm!(
    ".pushsection .rodata.ap_trampoline, \"a\"",
    ".balign 16",
    ".global sup_ap_start",
    "sup_ap_start:",
    ".code16",
    "    cli",
    "    cld",
    "    mov %cs, %ax",
    "    mov %ax, %ds",
    // Waking from S3 on a BIOS machine: the firmware does not start the
    // graphics again, so the screen would stay dark. As Linux does
    // (`acpi_sleep=s3_bios,s3_mode`): run the video BIOS's start-up at
    // C000:0003, then find the VESA mode with the screen's size and depth
    // that has a linear framebuffer, and set it. With the VBE blocks at
    // 0x400 and 0x600 in this page, past the code, and the stack above,
    // about 2 KiB (video BIOSes want a deep one).
    "    cmpb $0, sup_ap_video - sup_ap_start",
    "    je 9f",
    "    mov %ax, %ss",
    "    movl $0xff0, %esp",
    "    mov %ax, %es",
    "    movb $1, 0x704",
    // Seen and heard with no screen: Caps Lock's light and a low beep
    // (440 Hz), the wake reached here.
    "    mov $4, %bl",
    "    call sup_ap_leds",
    "    mov $2712, %bx",
    "    call sup_ap_beep",
    // The video steps only on a BIOS machine (2); any S3 wake gets here.
    "    cmpb $2, sup_ap_video - sup_ap_start",
    "    jne 9f",
    "    push %ds",
    "    mov $0xc000, %bx",
    "    mov %bx, %ds",
    "    cmpw $0xaa55, 0",
    "    pop %ds",
    "    jne 9f",
    "    lcall $0xc000, $3",
    "    cli",
    "    cld",
    "    mov %cs, %ax",
    "    mov %ax, %ds",
    "    mov %ax, %es",
    "    mov %ax, %ss",
    "    movl $0xff0, %esp",
    "    movb $2, 0x704",
    // Num Lock's light too and a middle beep (660 Hz): the video BIOS's
    // start-up came back.
    "    mov $6, %bl",
    "    call sup_ap_leds",
    "    mov $1808, %bx",
    "    call sup_ap_beep",
    "    cmpw $0, sup_ap_vw - sup_ap_start",
    "    je 9f",
    "    movl $0x32454256, 0x400", // "VBE2"
    "    mov $0x4f00, %ax",
    "    mov $0x400, %di",
    "    int $0x10",
    "    cli",
    "    cld",
    "    mov %cs, %bx",
    "    mov %bx, %ds",
    "    mov %bx, %es",
    "    cmp $0x4f, %ax",
    "    jne 9f",
    "    movb $3, 0x704",
    // The mode list (a far pointer at 14), at most 256 modes.
    "    movw $256, 0x700",
    "    mov 0x40e, %si",
    "    mov 0x410, %ax",
    "    mov %ax, %fs",
    "3:  mov %fs:(%si), %cx",
    "    cmp $0xffff, %cx",
    "    je 9f",
    "    decw 0x700",
    "    jz 9f",
    "    push %fs",
    "    push %si",
    "    push %cx",
    "    mov $0x4f01, %ax",
    "    mov $0x600, %di",
    "    int $0x10",
    "    cli",
    "    cld",
    "    pop %cx",
    "    pop %si",
    "    pop %fs",
    "    mov %cs, %bx",
    "    mov %bx, %ds",
    "    mov %bx, %es",
    "    cmp $0x4f, %ax",
    "    jne 4f",
    // A linear framebuffer, the width, the height, the bits per pixel.
    "    testb $0x80, 0x600",
    "    jz 4f",
    "    mov 0x612, %ax",
    "    cmp sup_ap_vw - sup_ap_start, %ax",
    "    jne 4f",
    "    mov 0x614, %ax",
    "    cmp sup_ap_vh - sup_ap_start, %ax",
    "    jne 4f",
    "    movb 0x619, %al",
    "    cmpb sup_ap_vbpp - sup_ap_start, %al",
    "    jne 4f",
    "    mov %cx, 0x706",
    "    mov %cx, %bx",
    "    or $0x4000, %bx",
    "    mov $0x4f02, %ax",
    "    int $0x10",
    "    mov %cs, %bx",
    "    mov %bx, %ds",
    "    mov %ax, 0x702",
    "    movb $4, 0x704",
    "    jmp 9f",
    "4:  add $2, %si",
    "    jmp 3b",
    // A beep of about 0.15 s on the PC speaker, PIT divisor in %bx; the
    // length timed by port 0x80 writes (about a microsecond each).
    // Silence first, as long again, so beeps in a row can be counted.
    "sup_ap_beep:",
    "    mov $0xffff, %cx",
    "7:  out %al, $0x80",
    "    out %al, $0x80",
    "    out %al, $0x80",
    "    loop 7b",
    "    mov $0xb6, %al",
    "    out %al, $0x43",
    "    mov %bl, %al",
    "    out %al, $0x42",
    "    mov %bh, %al",
    "    out %al, $0x42",
    "    in $0x61, %al",
    "    or $3, %al",
    "    out %al, $0x61",
    "    mov $0xffff, %cx",
    "6:  out %al, $0x80",
    "    out %al, $0x80",
    "    loop 6b",
    "    in $0x61, %al",
    "    and $0xfc, %al",
    "    out %al, $0x61",
    "    ret",
    // The keyboard's lights to %bl (bit 0 Scroll, 1 Num, 2 Caps Lock):
    // command 0xed, then the mask, each once the controller's input
    // buffer is empty, and each answer read (or given up on).
    "sup_ap_leds:",
    "    mov $0xed, %ah",
    "    call 7f",
    "    mov %bl, %ah",
    "7:  mov $0xffff, %cx",
    "8:  in $0x64, %al",
    "    test $2, %al",
    "    loopnz 8b",
    "    mov %ah, %al",
    "    out %al, $0x60",
    "    mov $0xffff, %cx",
    "5:  in $0x64, %al",
    "    test $1, %al",
    "    loopz 5b",
    "    in $0x60, %al",
    "    ret",
    "9:  cli",
    "    cld",
    "    mov %cs, %ax",
    "    mov %ax, %ds",
    // %esi: the page's address, kept through every mode.
    "    movzwl %ax, %esi",
    "    shll $4, %esi",
    "    lgdtl sup_ap_gdtr - sup_ap_start",
    "    movl %cr0, %eax",
    "    orl $1, %eax",
    "    movl %eax, %cr0",
    "    ljmpl *(sup_ap_far32 - sup_ap_start)",
    ".code32",
    "sup_ap_pm32:",
    "    movw $0x10, %ax",
    "    movw %ax, %ds",
    "    movw %ax, %es",
    "    movw %ax, %ss",
    "    movl $0x20, %eax",
    "    movl %eax, %cr4",
    "    movl (sup_ap_cr3 - sup_ap_start)(%esi), %eax",
    "    movl %eax, %cr3",
    // EFER: syscall, long mode, no-execute.
    "    movl $0xc0000080, %ecx",
    "    rdmsr",
    "    orl $0x901, %eax",
    "    wrmsr",
    "    movl (sup_ap_cr0 - sup_ap_start)(%esi), %eax",
    "    movl %eax, %cr0",
    "    ljmpl *(sup_ap_far64 - sup_ap_start)(%esi)",
    ".code64",
    "sup_ap_lm64:",
    "    movl %esi, %esi",
    "    movq (sup_ap_stack - sup_ap_start)(%rsi), %rsp",
    "    movq (sup_ap_cpu - sup_ap_start)(%rsi), %rdi",
    "    movq (sup_ap_entry - sup_ap_start)(%rsi), %rax",
    "    jmpq *%rax",
    // The S3 wake's own entry (the FACS waking vector points here, not
    // at the start). A BIOS may come here from protected mode with its own
    // CS:IP split of the address and odd segment caches, as Linux's
    // wakeup code warns: first a very low beep (220 Hz, about 0.25 s)
    // with no memory or stack, in instructions that mean the same in
    // 16- and 32-bit code; then a far jump to the page's own segment and
    // the start, where the stack pointer is set whole.
    ".code16",
    ".global sup_wake_start",
    "sup_wake_start:",
    "    cli",
    "    mov $0xb6, %al",
    "    out %al, $0x43",
    "    mov $0x30, %al",
    "    out %al, $0x42",
    "    mov $0x15, %al",
    "    out %al, $0x42",
    "    in $0x61, %al",
    "    or $3, %al",
    "    out %al, $0x61",
    "    mov $4, %ch",
    "1:  mov $0, %dh",
    "2:  mov $0, %dl",
    "3:  out %al, $0x80",
    "    dec %dl",
    "    jnz 3b",
    "    dec %dh",
    "    jnz 2b",
    "    dec %ch",
    "    jnz 1b",
    "    in $0x61, %al",
    "    and $0xfc, %al",
    "    out %al, $0x61",
    // Whether this code is being read as 16- or 32-bit (a BIOS may leave
    // CS's cache 32-bit): as 16-bit these bytes are `mov $0, %ax` and a
    // short jump to the 16-bit way; as 32-bit, one `mov` and on into the
    // 32-bit way. Either way, as Linux does: DS onto this page, the wake
    // GDT, protected mode, and a far jump to its 16-bit code segment, so
    // every segment cache is loaded whole.
    "    .byte 0xb8, 0, 0, 0xeb, 4f - 5f",
    "5:",
    ".code32",
    "    .byte 0x66, 0xb8",
    ".global sup_wake_ds32",
    "sup_wake_ds32: .word 0",
    "    mov %ax, %ds",
    "    lgdtl sup_wake_gdtr - sup_ap_start",
    "    mov %cr0, %eax",
    "    or $1, %al",
    "    mov %eax, %cr0",
    "    ljmpw $0x08, $(6f - sup_ap_start)",
    ".code16",
    "4:  .byte 0xb8",
    ".global sup_wake_ds16",
    "sup_wake_ds16: .word 0",
    "    mov %ax, %ds",
    "    lgdtl sup_wake_gdtr - sup_ap_start",
    "    mov %cr0, %eax",
    "    or $1, %al",
    "    mov %eax, %cr0",
    "    ljmpw $0x08, $(6f - sup_ap_start)",
    // 16-bit protected mode, segments based at this page: the data
    // segments loaded, then back to real mode at the page's start.
    "6:  mov $0x10, %ax",
    "    mov %ax, %ds",
    "    mov %ax, %es",
    "    mov %ax, %ss",
    "    mov %ax, %fs",
    "    mov %ax, %gs",
    "    mov %cr0, %eax",
    "    and $0xfe, %al",
    "    mov %eax, %cr0",
    "    .byte 0xea",
    "    .word 0",
    ".global sup_wake_seg",
    "sup_wake_seg: .word 0",
    // The wake GDT: 16-bit code (0x08) and data (0x10) of 64 KiB, their
    // base the page (patched in).
    ".balign 8",
    ".global sup_wake_gdt",
    "sup_wake_gdt:",
    "    .quad 0",
    "    .quad 0x00009a000000ffff",
    "    .quad 0x000092000000ffff",
    ".global sup_wake_gdtr",
    "sup_wake_gdtr:",
    "    .word 23",
    "    .long 0",
    ".balign 8",
    "sup_ap_gdt:",
    "    .quad 0",
    "    .quad 0x00cf9a000000ffff", // 0x08: 32-bit code
    "    .quad 0x00cf92000000ffff", // 0x10: data
    "    .quad 0x00af9a000000ffff", // 0x18: 64-bit code
    ".global sup_ap_gdtr",
    "sup_ap_gdtr:",
    "    .word 31",
    "    .long 0",
    ".balign 8",
    ".global sup_ap_far32",
    "sup_ap_far32:",
    "    .long 0",
    "    .word 0x08",
    ".balign 8",
    ".global sup_ap_far64",
    "sup_ap_far64:",
    "    .long 0",
    "    .word 0x18",
    ".balign 8",
    ".global sup_ap_cr3",
    "sup_ap_cr3: .quad 0",
    ".global sup_ap_cr0",
    "sup_ap_cr0: .quad 0",
    ".global sup_ap_stack",
    "sup_ap_stack: .quad 0",
    ".global sup_ap_cpu",
    "sup_ap_cpu: .quad 0",
    ".global sup_ap_entry",
    "sup_ap_entry: .quad 0",
    // S3 wake only: whether to start the video BIOS again, and the VESA
    // mode to set (0 width: none).
    ".global sup_ap_video",
    "sup_ap_video: .byte 0",
    ".global sup_ap_vbpp",
    "sup_ap_vbpp: .byte 0",
    ".global sup_ap_vw",
    "sup_ap_vw: .word 0",
    ".global sup_ap_vh",
    "sup_ap_vh: .word 0",
    ".global sup_ap_pm32_at",
    "sup_ap_pm32_at: .quad sup_ap_pm32 - sup_ap_start",
    ".global sup_ap_lm64_at",
    "sup_ap_lm64_at: .quad sup_ap_lm64 - sup_ap_start",
    ".global sup_ap_gdt_at",
    "sup_ap_gdt_at: .quad sup_ap_gdt - sup_ap_start",
    ".global sup_ap_end",
    "sup_ap_end:",
    ".code64",
    ".popsection",
    options(att_syntax)
);

extern "C" {
    static sup_ap_start: u8;
    static sup_ap_end: u8;
    static sup_ap_gdtr: u8;
    static sup_ap_far32: u8;
    static sup_ap_far64: u8;
    static sup_ap_cr3: u8;
    static sup_ap_cr0: u8;
    static sup_ap_stack: u8;
    static sup_ap_cpu: u8;
    static sup_ap_entry: u8;
    static sup_ap_video: u8;
    static sup_ap_vbpp: u8;
    static sup_ap_vw: u8;
    static sup_ap_vh: u8;
    static sup_ap_pm32_at: u64;
    static sup_ap_lm64_at: u64;
    static sup_ap_gdt_at: u64;
    static sup_wake_start: u8;
    static sup_wake_seg: u8;
    static sup_wake_ds16: u8;
    static sup_wake_ds32: u8;
    static sup_wake_gdt: u8;
    static sup_wake_gdtr: u8;
}

/// Where `sym` lands in the copy at `page`.
fn at(page: u64, sym: *const u8) -> *mut u8 {
    let off = sym as u64 - (&raw const sup_ap_start) as u64;
    vm::phys_ptr(page + off)
}

/// Notes CPU 0's control registers, for the others to copy.
pub fn note_boot_cpu() {
    use x86_64::registers::control::{Cr0, Cr4};
    CR0.store(Cr0::read_raw(), Ordering::Relaxed);
    let cr4 = Cr4::read_raw();
    CR4.store(cr4, Ordering::Relaxed);
    if cr4 & CR4_OSXSAVE != 0 {
        let xcr0 = x86_64::registers::xcontrol::XCr0::read_raw();
        XCR0.store(xcr0, Ordering::Relaxed);
    }
}

/// Each CPU's local APIC ID, by CPU number (`u32::MAX` for none yet):
/// CPU 0 is the boot CPU, the rest in the order they were started.
static APIC_OF: [core::sync::atomic::AtomicU32; MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(u32::MAX) }; MAX_CPUS];

/// CPU `cpu`'s local APIC ID.
pub fn apic_of(cpu: usize) -> u32 {
    APIC_OF[cpu].load(Ordering::Relaxed)
}

/// The number of the CPU with local APIC ID `apic` (0 if none has it).
pub fn cpu_of(apic: u32) -> usize {
    (0..MAX_CPUS).find(|&c| APIC_OF[c].load(Ordering::Relaxed) == apic).unwrap_or(0)
}

/// Records the boot CPU's APIC ID as CPU 0's, once its local APIC is on.
pub fn note_boot_apic() {
    APIC_OF[0].store(apic::id() as u32, Ordering::Relaxed);
}

/// The other CPUs to start, by APIC ID: those the ACPI MADT lists
/// enabled, but the boot CPU; without a MADT, IDs 1, 2, ... (until one
/// does not come up).
fn others() -> [Option<u32>; MAX_CPUS] {
    let mut out = [None; MAX_CPUS];
    let boot = apic_of(0);
    match super::acpi::cpus() {
        Some(ids) => {
            for (slot, id) in out.iter_mut().skip(1).zip(ids.filter(|&id| id != boot)) {
                *slot = Some(id);
            }
        }
        None => {
            for (cpu, slot) in out.iter_mut().enumerate().skip(1) {
                *slot = Some(cpu as u32);
            }
        }
    }
    out
}

/// Copies the trampoline to the start-up page and fills in what every
/// start shares (its GDT, jumps, tables, CR0, and `entry`), with the page
/// identity-mapped for the switch to long mode (until [`uninstall`]).
/// Returns the page, if there is one the trampoline can use.
fn install(entry: u64) -> Option<u64> {
    let page = STARTUP_PAGE.load(Ordering::Relaxed);
    let root = vm::kernel_root();
    if page == 0 || root >= 1 << 32 || vm::identity_map(page, true).is_err() {
        return None;
    }
    // SAFETY: the trampoline's bytes, and the start-up page, which nothing
    // else uses; the patched fields are inside the copy.
    unsafe {
        let len = (&raw const sup_ap_end) as usize - (&raw const sup_ap_start) as usize;
        core::ptr::copy_nonoverlapping(&raw const sup_ap_start, vm::phys_ptr(page), len);
        let gdt = page + (&raw const sup_ap_gdt_at).read();
        (at(page, &raw const sup_ap_gdtr).add(2) as *mut u32).write_unaligned(gdt as u32);
        let pm32 = page + (&raw const sup_ap_pm32_at).read();
        (at(page, &raw const sup_ap_far32) as *mut u32).write_unaligned(pm32 as u32);
        let lm64 = page + (&raw const sup_ap_lm64_at).read();
        (at(page, &raw const sup_ap_far64) as *mut u32).write_unaligned(lm64 as u32);
        (at(page, &raw const sup_ap_cr3) as *mut u64).write_unaligned(root);
        // Paging, protection, and CPU 0's other bits, but caching on.
        let cr0 = CR0.load(Ordering::Relaxed) | 1 << 31 | 1;
        (at(page, &raw const sup_ap_cr0) as *mut u64).write_unaligned(cr0);
        (at(page, &raw const sup_ap_entry) as *mut u64).write_unaligned(entry);
    }
    Some(page)
}

/// Takes the start-up page's identity mapping away again.
fn uninstall(page: u64) {
    let _ = vm::identity_map(page, false);
}

/// Sets the stack and CPU number the next CPU through the trampoline at
/// `page` starts with.
fn set_start(page: u64, stack: u64, cpu: usize) {
    // SAFETY: fields inside the trampoline's copy; no CPU is in it (the
    // last one started came up, or none was).
    unsafe {
        (at(page, &raw const sup_ap_stack) as *mut u64).write_unaligned(stack);
        (at(page, &raw const sup_ap_cpu) as *mut u64).write_unaligned(cpu as u64);
    }
}

/// Readies the trampoline for CPU 0 to wake from S3 into `entry` (with
/// `stack`, which `entry` replaces): the page to give the firmware, with
/// it identity-mapped until [`wake_done`].
pub fn prepare_wake(entry: u64, stack: u64) -> Option<u64> {
    let page = install(entry)?;
    set_start(page, stack, 0);
    // The wake entry's segment, and its GDT's 16-bit segments based at
    // the page (base bits 0-23 at bytes 2-4; the page is below 1 MiB).
    // SAFETY: fields inside the trampoline's copy; no CPU is in it.
    unsafe {
        let seg = (page >> 4) as u16;
        for field in [&raw const sup_wake_seg, &raw const sup_wake_ds16, &raw const sup_wake_ds32] {
            (at(page, field) as *mut u16).write_unaligned(seg);
        }
        let gdt = at(page, &raw const sup_wake_gdt);
        for desc in 1..3 {
            let base = gdt.add(desc * 8 + 2);
            base.write(page as u8);
            base.add(1).write((page >> 8) as u8);
            base.add(2).write((page >> 16) as u8);
        }
        let gdt_at = page + ((&raw const sup_wake_gdt) as u64 - (&raw const sup_ap_start) as u64);
        (at(page, &raw const sup_wake_gdtr).add(2) as *mut u32).write_unaligned(gdt_at as u32);
    }
    // A BIOS machine's screen: started again by its video BIOS on the way
    // through, in the mode it had (see the trampoline).
    // The VBE blocks and stack are in the page from 0x400: the code must
    // end before.
    let len = (&raw const sup_ap_end) as usize - (&raw const sup_ap_start) as usize;
    if len <= 0x400 {
        // 1: any S3 wake (the lights and beep on the way through); 2: a
        // BIOS machine, the video steps too.
        let bios = BIOS_BOOT.load(Ordering::Relaxed);
        let mode = super::fbcon::screen()
            .map(|(_, _, g)| (g.width as u16, g.height as u16, (g.bytes_per_pixel * 8) as u8))
            .unwrap_or((0, 0, 0));
        // SAFETY: fields inside the trampoline's copy; no CPU is in it.
        unsafe {
            at(page, &raw const sup_ap_video).write(1 + bios as u8);
            vm::phys_ptr(page + WAKE_STEP).write(0);
            at(page, &raw const sup_ap_vbpp).write(mode.2);
            (at(page, &raw const sup_ap_vw) as *mut u16).write_unaligned(mode.0);
            (at(page, &raw const sup_ap_vh) as *mut u16).write_unaligned(mode.1);
        }
    }
    Some(page)
}

/// The real-mode address the firmware resumes at, for the FACS: the
/// wake's own entry in the start-up page `page` from [`prepare_wake`].
pub fn wake_vector(page: u64) -> u32 {
    let off = (&raw const sup_wake_start) as usize - (&raw const sup_ap_start) as usize;
    (page as usize + off) as u32
}

/// Where in the start-up page the S3 wake's video steps record how far
/// they got (1 in, 2 the video BIOS started, 3 VBE answered, 4 a mode
/// set), then VBE's answer to setting the mode and the mode.
const WAKE_STEP: u64 = 0x704;

/// After an S3 wake, before [`wake_done`]: how far the video steps got
/// on the way through the trampoline, VBE's status and the mode.
pub fn wake_video(page: u64) -> Option<(u8, u16, u16)> {
    if !BIOS_BOOT.load(Ordering::Relaxed) {
        return None;
    }
    // SAFETY: the start-up page, still mapped; nothing else writes it.
    unsafe {
        let step = vm::phys_ptr(page + WAKE_STEP).read_volatile();
        let status = (vm::phys_ptr(page + 0x702) as *const u16).read_unaligned();
        let mode = (vm::phys_ptr(page + 0x706) as *const u16).read_unaligned();
        Some((step, status, mode))
    }
}

/// Whether the machine booted from a BIOS (not UEFI): set from the memory
/// map's kinds of region. Only then is there a video BIOS to run on wake.
pub static BIOS_BOOT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// CPU 0 is awake (or did not sleep): the start-up page is not needed.
pub fn wake_done(page: u64) {
    uninstall(page);
}

/// Starts the other CPUs ([`others`]), up to [`MAX_CPUS`] in all, each
/// numbered in turn; stops at one that does not come up. Returns how many
/// CPUs are online.
pub fn start_secondaries() -> usize {
    let Some(page) = install(ap_main as *const () as u64) else {
        return smp::online();
    };
    for (cpu, apic) in others().into_iter().enumerate().skip(1) {
        let Some(apic) = apic else { break };
        APIC_OF[cpu].store(apic, Ordering::Relaxed);
        if !start_one(page, cpu, apic) {
            APIC_OF[cpu].store(u32::MAX, Ordering::Relaxed);
            break;
        }
    }
    uninstall(page);
    smp::online()
}

/// After S3: starts the CPUs that were online before it again, as they
/// were numbered (they lost all their state, and run the scheduler
/// afresh). Returns how many CPUs are online.
pub fn restart_secondaries(before: usize) -> usize {
    smp::ONLINE.store(1, Ordering::Release);
    let Some(page) = install(ap_main as *const () as u64) else {
        return smp::online();
    };
    for cpu in 1..before {
        let apic = apic_of(cpu);
        crate::smp::restarted(cpu);
        if apic == u32::MAX || !start_one(page, cpu, apic) {
            break;
        }
    }
    uninstall(page);
    smp::online()
}

/// Starts CPU `cpu` (local APIC ID `apic`) through the trampoline at
/// `page`; returns whether it came up.
fn start_one(page: u64, cpu: usize, apic: u32) -> bool {
    {
        // Below a page kept free for the first entry to user mode.
        let stack = gdt::kernel_stack_top(cpu) - 4096;
        set_start(page, stack, cpu);
        apic::start_cpu(apic as usize, page);
        // Up to 200 ms to come up; QEMU starts nothing for an ID it does
        // not have.
        let mut waited = 0;
        while smp::online() <= cpu && waited < 200 {
            apic::delay_us(1000);
            waited += 1;
        }
        smp::online() > cpu
    }
}

/// Loads CPU 0's CR4 (and XCR0) on this CPU: after the trampoline, which
/// sets only what long mode needs.
pub fn restore_control_registers() {
    // SAFETY: the same settings CPU 0 runs with.
    unsafe {
        let cr4 = CR4.load(Ordering::Relaxed) | CR4_PAE;
        x86_64::registers::control::Cr4::write_raw(cr4);
        if cr4 & CR4_OSXSAVE != 0 {
            core::arch::asm!(
                "xsetbv",
                in("ecx") 0,
                in("eax") XCR0.load(Ordering::Relaxed) as u32,
                in("edx") (XCR0.load(Ordering::Relaxed) >> 32) as u32,
                options(nostack)
            );
        }
    }
}

/// A started CPU in long mode on its own stack: CPU 0's control
/// registers, its own GDT, TSS and `syscall` set-up, the IDT, its APIC and
/// timer; then it schedules.
extern "C" fn ap_main(cpu: u64) -> ! {
    let cpu = cpu as usize;
    restore_control_registers();
    gdt::init(cpu);
    interrupts::load();
    syscall::init(cpu);
    apic::init_ap();
    debug_assert_eq!(apic::id() as u32, apic_of(cpu));
    smp::ONLINE.fetch_add(1, Ordering::AcqRel);
    crate::task::start()
}
