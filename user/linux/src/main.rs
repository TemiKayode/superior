//! The Linux personality (Phase 3): runs unmodified Linux programs.
//!
//! Each Linux process is an address space of its own with one or more
//! threads (tasks) the kernel marks foreign (`ThreadRegisters`,
//! `REGS_FOREIGN`): a thread's `syscall` (x86-64) or `svc` (AArch64) does
//! not reach the kernel's system calls but comes here as a
//! [`FaultKind::ForeignSyscall`] fault, badged with the task's index. This
//! server reads the arguments, does what Linux would,
//! and resumes the thread after the instruction with the result, every
//! other register as it was. A call that must wait (`wait4` for a child
//! that is still running, reading an empty pipe, writing a full one) is set
//! aside (`ReplySave`) and answered (`ReplyTo`) when it can be.
//!
//! Loading is Linux's: the program (a position-independent executable)
//! and the interpreter it names (`PT_INTERP`, musl's dynamic linker, also
//! its C library) are mapped, a stack built with the arguments, environment
//! and auxiliary vector, and the thread started at the interpreter. Pages
//! that are never written (code and read-only data) are the bundle file's
//! own pages, shared by every process; the rest are each process's own and
//! also mapped here, in a mirror window per process, so system calls read
//! and write a process's memory in place. A shared library musl's linker
//! maps (`mmap` of a bundle file) is loaded the same way. Anonymous
//! mappings and the stack are made a page at a time as they are first
//! touched (a page fault, retried once the page is there).
//!
//! Processes: `fork` (or `clone` without `CLONE_VM`) copies the address
//! space's own pages and the descriptors, and the kernel copies the
//! thread's registers (`REGS_FORK_FROM`); `execve` replaces the address
//! space and thread under the same pid; `exit` leaves a zombie for
//! `wait4`. Threads: `clone` with `CLONE_THREAD` adds a task to the
//! process, its registers the caller's but for its stack (and thread
//! pointer); `futex` waits and wakes on a word of the process's memory;
//! `exit` ends a thread (clearing its `CLONE_CHILD_CLEARTID` word and
//! waking its joiner), `exit_group` the process. Files ([`fs`]): an
//! in-memory tree with `/bin` (BusyBox and a link per applet), the
//! interpreter, pigz, fptest, smptest and mmaptest (`user/linux-fptest`,
//! `user/linux-smptest`, `user/linux-mmaptest`, for the test) in
//! `/usr/bin` and zlib in `/lib`; glibc's dynamic linker and C library
//! where Debian puts them, and GNU hello, linked against them; `/tmp`,
//! `/dev/null`; pipes; the console. They last as long as this server,
//! but for what is made outside them, which is the filesystem server's
//! (this component's container there: the root, with `/home`), and so on
//! its disk.
//!
//! Slots: 0 the untyped memory everything is made from, cut into eight
//! blocks (slots 8 to 15): seven for processes, revoked when one exits or
//! execs, and one for this server's state and the files' pages (from
//! [`STATE_SLOTS`]). From 920 the rest of RAM, cut into spare blocks (from
//! [`SPARE_BLOCKS`]) lent to a process that outgrows its own. 1 the
//! manager's control endpoint, 2 the endpoint faults arrive on, 6 the
//! filesystem server (its buffer frame in [`remote::BUF`]). The
//! bundle's files' pages from 16: musl's, mmaptest's from 177, pigz's
//! from 180, smptest's
//! from 213, zlib's from 216, fptest's from 250, BusyBox's from 252, and
//! glibc's dynamic linker's from 8192, hello's from 8256, glibc's from
//! 8320, the toolchain's from 8832 (tcc, make, libtcc, the archive of the
//! rest), and binutils' from 9472 (as, ld and their libraries) (`file`
//! in the manifest), up to 2^16. The CSpace is in two levels (2^23
//! slots: a root CNode of 2^13, each slot a CNode of 2^10, a leaf); the
//! manager makes the leaves for those slots, and this server the rest as
//! a process needs them, from that process's memory, so they go when it
//! does. Process `i` owns the slots from `PROC_SLOTS + i * MISC_SPAN`
//! (65536 on, 4096 each) for its address space, then its threads (each
//! with a badged fault endpoint), and two slots for each of its pages
//! (its 1 GiB window's, then its far segments') from `PAGE_SLOTS * (i + 1)`
//! ([`page_slot`]): the page's frame
//! (or a file's page mapped there) and the mirror's copy. So its memory
//! is bounded by its window and by RAM, not by slots. (What is lent to
//! another server stays below 2^16, as a transfer names a slot in 16
//! bits: the shared pages, the exec buffer and the framebuffer, after the
//! files' pool.)
//!
//! Signals ([`signal`]): actions per process, masks per thread, `kill`
//! and `tkill`, handlers run on the thread's stack and returned from. The terminal ([`tty`]): the serial
//! console with Linux's line discipline, settings and foreground process
//! group, so `^C` interrupts a job and `^Z` stops one (job control:
//! [`signal`]); `poll` and `nanosleep` wait on it and on the timer.
//!
//! A process's threads run on any CPU, at once: `sched_getaffinity`
//! gives every CPU online, and `membarrier` has each CPU in the address
//! space pass a barrier (`REGS_BARRIER`).
//!
//! `munmap` gives a process's own pages back: unmapped, their frames are
//! kept and used (zeroed) for the next pages it makes, and `mmap` puts a
//! mapping in the lowest free space, so freed space is used again too.
//!
//! Sockets ([`sock`]): TCP, UDP and ping, over IPv4 and IPv6, each the network server's (slot
//! 7, its buffer frame in [`sock::BUF`]); a call waiting on one is tried
//! again every tick.
//!
//! Not yet: `vfork`'s kind of `clone` (memory shared without
//! `CLONE_THREAD`), fixed-address (non-PIE) executables.

#![no_std]
#![no_main]

mod fs;
mod remote;
mod signal;
mod sock;
mod tty;
mod unix;
mod wl;

use fs::{FileKind, Fs, Kind, MAX_FILES, MAX_IMAGES, MAX_PIPES, Open, PIPE_BUF, Pipe, ROOT};
use signal::{Action, Next, SA_RESTART, SIGALRM, SIGCHLD, SIGPIPE, SIGSEGV, SYSCALL_LEN, TRAMPOLINE, TRAMPOLINE_CODE};
use superior_objects::abi::{
    CapTransfer, Error, FaultKind, FaultReply, MAP_EXEC, MAP_WRITE, ObjectType, REGS_COUNT, REGS_FOREIGN, REGS_FORK_FROM, REGS_FP_GET,
    REGS_BARRIER, REGS_FP_SET, REGS_FP_WORDS, REGS_GET, REGS_SET, REGS_SET_TLS, REGS_SYSCALL, REGS_SYSCALL_MORE, REGS_TLS, Syscall, TICK_HZ,
};
use superior_objects::elf::{Elf, Machine, Segment};
use superior_objects::idl::window;
use superior_sys::{USER_BASE, print_line, syscall};

macro_rules! say {
    ($($t:tt)*) => { print_line(format_args!($($t)*)) };
}

const CONTROL: u64 = 1;
const EP: u64 = 2;
/// The rest of RAM (`untyped spare` in the manifest): blocks in slots
/// from here, the first empty one after the last; the spare blocks are
/// cut from them.
const UNTYPED_SPARE: u64 = 920;
const UNTYPED_SPARE_COUNT: u64 = 32;
/// Each process's block, then the state's and files' (`FS_BLOCK`), cut
/// from the rest of RAM (the component's own memory holds its files).
const BLOCKS: u64 = 8;
const BLOCK_BITS: u64 = 20;
/// Blocks lent to processes that outgrow their own, one at a time (4 MiB
/// each: up to 768 MiB in all, on a machine with the RAM), in the slots
/// after the framebuffer's.
const SPARE_BLOCKS: u64 = 32768;
const SPARE_BITS: u64 = 22;
const SPARES: usize = 192;
/// The block this server's state is in, from the rest of RAM.
const STATE_BLOCK: u64 = 1100;
const STATE_BLOCK_BITS: u64 = 22;
/// The notification this server's thread is bound to (so `Recv` also
/// returns when it is signalled), and two badged copies of it: the UART's
/// interrupt (bit 0) and the timer for sleepers (bit 1).
const NTFN: u64 = 1001;
const NTFN_UART: u64 = 1002;
const NTFN_TIMER: u64 = 1003;
/// Another, the framebuffer window's events (bit 2), lent to the
/// compositor.
const NTFN_WINDOW: u64 = 1005;
/// The bundle's files (`file` in the manifest), their first slots: musl's
/// dynamic linker, BusyBox, pigz, zlib, and fptest, smptest and mmaptest
/// (if there: not on the second boot).
const INTERP_FILE: u64 = 16;
const MMAPTEST_FILE: u64 = 177;
const PIGZ_FILE: u64 = 180;
const SMPTEST_FILE: u64 = 213;
const LIBZ_FILE: u64 = 216;
const FPTEST_FILE: u64 = 250;
const PROGRAM_FILE: u64 = 252;
const PROGRAM_END: u64 = 512;
/// glibc's dynamic linker, GNU hello and glibc, past the processes' slots.
const GLIBC_LD_FILE: u64 = 8192;
const HELLO_FILE: u64 = 8256;
const LIBC_FILE: u64 = 8320;
const LIBC_PAGES: u64 = 512;
/// The toolchain: tcc, make, tcc's library, and an archive (ustar) of the
/// rest (C headers, start files, runtime libraries, gcc's linker plugin;
/// up to 1.5 MiB), unpacked into the tree here.
const TCC_FILE: u64 = 8832;
const MAKE_FILE: u64 = 8864;
const LIBTCC_FILE: u64 = 8960;
const TOOLS_FILE: u64 = 9088;
const TOOLS_END: u64 = AS_FILE;
/// Where the first page of a program in a file of the tree (not the
/// bundle's) is read, for its headers, as it is loaded: `EXEC_PAGES`
/// pages cut from a block of the rest of RAM. Its segments are read from
/// the file a page at a time. In the slots after the shared pages'.
const EXEC_BLOCK: u64 = SHM_SLOTS + SHM_PAGES;
const EXEC_SLOTS: u64 = EXEC_BLOCK + 1;
const EXEC_PAGES: u64 = 1;
/// GNU binutils' assembler and linker, their libraries (BFD, CTF, SFrame,
/// and the opcodes AArch64's assembler links to) and zstd's, which BFD
/// links to.
const AS_FILE: u64 = 9472;
const LD_FILE: u64 = 9664;
const LIBBFD_FILE: u64 = 10112;
const LIBCTF_FILE: u64 = 10432;
const LIBSFRAME_FILE: u64 = 10496;
const LIBZSTD_FILE: u64 = 10528;
const LIBOPCODES_FILE: u64 = 10752;
/// gcc: its driver, compiler proper (cc1, some 30 MB) and collect2 (which
/// runs ld), its runtime library (libgcc.a; libgcc_s), and the libraries
/// cc1 links to (GMP, MPFR, MPC, isl).
const CC1_FILE: u64 = 11072;
const GCC_FILE: u64 = 19328;
const COLLECT2_FILE: u64 = 19664;
const LIBGCC_A_FILE: u64 = 19840;
const LIBGMP_FILE: u64 = 20608;
const LIBMPFR_FILE: u64 = 20736;
const LIBMPC_FILE: u64 = 20912;
const LIBISL_FILE: u64 = 20960;
const LIBGCC_S_FILE: u64 = 21504;
/// links, a text browser, and what it links to: OpenSSL's libssl and
/// libcrypto, libevent and libbz2.
const LINKS_FILE: u64 = 21552;
const LIBCRYPTO_FILE: u64 = 22128;
const LIBSSL_FILE: u64 = 23216;
const LIBEVENT_FILE: u64 = 23376;
const LIBBZ2_FILE: u64 = 23472;
const LINKS_END: u64 = 23504;
/// libwayland's client library, the libffi it calls through, and
/// libxkbcommon: what a Wayland program links against. At the end of the
/// slots a manifest can name (2^16).
const LIBWAYLAND_FILE: u64 = 65360;
const LIBFFI_FILE: u64 = 65392;
const LIBXKBCOMMON_FILE: u64 = 65424;
const WAYLAND_END: u64 = 65520;
const _: () = assert!(LINKS_END <= LIBWAYLAND_FILE && WAYLAND_END <= ROOT_CNODE);
/// The CSpace (`cspace 23 10 16` in the manifest): a root CNode of 2^13
/// slots, each a leaf CNode of 2^10; the manager makes the leaves for
/// the slots below 2^16, this server the processes' ([`State::leaf`]).
const CSPACE_BITS: u64 = 23;
const LEAF_BITS: u64 = 10;
/// The root CNode (`cnode` in the manifest), and where a leaf is made
/// before it is put in the root.
const ROOT_CNODE: u64 = 65534;
const LEAF_SCRATCH: u64 = 65535;
/// This server's state's pages (each process's frames among it), then
/// the files' (the pool), after links'; then the shared pages, the exec
/// buffer and the framebuffer.
const STATE_SLOTS: u64 = 23552;
const STATE_PAGES: u64 = 1024;
const POOL_SLOTS: u64 = STATE_SLOTS + STATE_PAGES;
const _: () = assert!(LINKS_END <= STATE_SLOTS);
/// The signal restorer's page ([`signal::TRAMPOLINE`]).
const TRAMPOLINE_SLOT: u64 = 1000;
/// Each process's slots for its address space and threads, past the
/// manifest's: 4096 each.
const PROC_SLOTS: u64 = 1 << 16;
const MISC_SPAN: u64 = 1 << 12;
/// Each process's page slots ([`page_slot`]): two for each of its pages
/// ([`page_index`]: its window's, then its far segments'), from
/// `PAGE_SLOTS * (i + 1)`.
const PAGE_SLOTS: u64 = 1 << 20;
const MAX_PROCS: usize = 7;
/// The longest program path `/proc/self/exe` gives.
const EXE_MAX: usize = 160;
/// The size of a process's address space object, which holds its page
/// tables: 2 MiB, from a spare block (a process's own is 1 MiB).
const SPACE_BITS: u64 = 21;
/// Threads, in all processes (Firefox's parent alone has some 40 once
/// its window is up, and each content process some 20 more).
const MAX_TASKS: usize = 256;
const FS_BLOCK: u64 = BLOCKS + MAX_PROCS as u64;
const OP_SHUTDOWN: u64 = 2;
const ALL: u64 = 0x1f;
const WRITE_RIGHT: u64 = 1 << 1;
const PAGE: u64 = 4096;
/// Descriptors a process may have (Firefox holds over 32 open at once).
const MAX_FDS: usize = 128;

/// Where things are mapped here.
const INTERP_VA: u64 = USER_BASE + 0x1_0000_0000;
const PROGRAM_VA: u64 = USER_BASE + 0x1_1000_0000;
const STATE_VA: u64 = USER_BASE + 0x1_2000_0000;
const _: () = assert!(core::mem::size_of::<State>() <= (STATE_PAGES * PAGE) as usize);
const POOL_VA: u64 = USER_BASE + 0x1_3000_0000;
const TRAMPOLINE_VA: u64 = USER_BASE + 0x1_4000_0000;
const PIGZ_VA: u64 = USER_BASE + 0x1_5000_0000;
const LIBZ_VA: u64 = USER_BASE + 0x1_5800_0000;
const FPTEST_VA: u64 = USER_BASE + 0x1_5c00_0000;
const SMPTEST_VA: u64 = USER_BASE + 0x1_5d00_0000;
const MMAPTEST_VA: u64 = USER_BASE + 0x1_5e00_0000;
const LIBC_VA: u64 = USER_BASE + 0x1_7000_0000;
const GLIBC_LD_VA: u64 = USER_BASE + 0x1_7400_0000;
const HELLO_VA: u64 = USER_BASE + 0x1_7500_0000;
const TCC_VA: u64 = USER_BASE + 0x1_7600_0000;
const MAKE_VA: u64 = USER_BASE + 0x1_7700_0000;
const LIBTCC_VA: u64 = USER_BASE + 0x1_7800_0000;
const TOOLS_VA: u64 = USER_BASE + 0x1_7900_0000;
const EXEC_VA: u64 = USER_BASE + 0x1_7a00_0000;
const AS_VA: u64 = USER_BASE + 0x1_7b00_0000;
const LD_VA: u64 = USER_BASE + 0x1_7c00_0000;
const LIBBFD_VA: u64 = USER_BASE + 0x1_7d00_0000;
const LIBCTF_VA: u64 = USER_BASE + 0x1_7e00_0000;
const LIBSFRAME_VA: u64 = USER_BASE + 0x1_7f00_0000;
const LIBZSTD_VA: u64 = USER_BASE + 0x1_8000_0000;
const LIBOPCODES_VA: u64 = USER_BASE + 0x1_8100_0000;
const GCC_VA: u64 = USER_BASE + 0x1_8200_0000;
const COLLECT2_VA: u64 = USER_BASE + 0x1_8300_0000;
const LIBGCC_A_VA: u64 = USER_BASE + 0x1_8400_0000;
const LIBGMP_VA: u64 = USER_BASE + 0x1_8500_0000;
const LIBMPFR_VA: u64 = USER_BASE + 0x1_8600_0000;
const LIBMPC_VA: u64 = USER_BASE + 0x1_8700_0000;
const LIBISL_VA: u64 = USER_BASE + 0x1_8800_0000;
const LIBGCC_S_VA: u64 = USER_BASE + 0x1_8900_0000;
const CC1_VA: u64 = USER_BASE + 0x1_9000_0000;
const LINKS_VA: u64 = USER_BASE + 0x1_9400_0000;
const LIBCRYPTO_VA: u64 = USER_BASE + 0x1_9600_0000;
const LIBSSL_VA: u64 = USER_BASE + 0x1_9700_0000;
const LIBEVENT_VA: u64 = USER_BASE + 0x1_9800_0000;
const LIBBZ2_VA: u64 = USER_BASE + 0x1_9900_0000;
const LIBWAYLAND_VA: u64 = USER_BASE + 0x1_9d00_0000;
const LIBFFI_VA: u64 = USER_BASE + 0x1_9e00_0000;
const LIBXKBCOMMON_VA: u64 = USER_BASE + 0x1_9f00_0000;
/// The framebuffer (`/dev/fb0`): a window of the compositor's (`uses
/// window` in the manifest), FB_W by FB_H, XRGB8888, its pages cut from
/// a block of the rest of RAM, here at FB_VA and lent to the compositor;
/// a process that maps it shares them. Shown where Linux's would be on a
/// screen already: when a program pans it, writes to it or closes it.
const WINDOWS: u64 = 1004;
const FB_BLOCK: u64 = EXEC_SLOTS + EXEC_PAGES;
const FB_BLOCK_BITS: u64 = 19;
const FB_SLOTS: u64 = FB_BLOCK + 1;
const FB_W: u64 = 320;
const FB_H: u64 = 240;
const FB_PAGES: u64 = (FB_W * FB_H * 4).div_ceil(PAGE);
const FB_AT: (u64, u64) = (240, 180);
const FB_VA: u64 = USER_BASE + 0x1_9a00_0000;
/// While a process has the framebuffer mapped, it is shown as it is drawn,
/// as a screen would show it: every FB_PERIOD ticks (25 times a second).
const FB_PERIOD: u64 = TICK_HZ / 25;
const _: () = assert!(FB_PAGES << 12 <= 1 << FB_BLOCK_BITS && FB_SLOTS + FB_PAGES <= SPARE_BLOCKS);
const _: () = assert!(SPARE_BLOCKS + SPARES as u64 <= LIBWAYLAND_FILE && SPARES < CACHE_OWNER as usize);
const _: () = assert!(PAGE_SLOTS == 2 * PAGES as u64);
const _: () = assert!(PROC_SLOTS + MAX_PROCS as u64 * MISC_SPAN <= PAGE_SLOTS);
const _: () = assert!(PAGE_SLOTS * (MAX_PROCS as u64 + 1) <= 1 << CSPACE_BITS);
const _: () = assert!(MISC_SPAN % (1 << LEAF_BITS) == 0 && PROC_SLOTS % (1 << LEAF_BITS) == 0);
/// Shared memory (`memfd_create`): a block of the rest of RAM cut into
/// SHM_PAGES pages, here at SHM_VA, in the slots after the files' pool
/// (below 2^16: a slot a capability is granted from is named in 16 bits,
/// and these are lent to the compositor).
/// A memory file holds a run of them, which the processes that map it
/// share ([`Shm`]).
const SHM_BLOCK: u64 = POOL_SLOTS + fs::POOL_PAGES as u64;
const SHM_BLOCK_BITS: u64 = 24;
const SHM_SLOTS: u64 = SHM_BLOCK + 1;
const SHM_PAGES: u64 = 1 << (SHM_BLOCK_BITS - 12);
const SHM_VA: u64 = USER_BASE + 0x1_9c00_0000;
const MAX_SHM: usize = 64;
const _: () = assert!(SHM_SLOTS + SHM_PAGES <= LIBWAYLAND_FILE && FB_VA + FB_PAGES * PAGE <= SHM_VA);
const _: () = assert!(SHM_VA + SHM_PAGES * PAGE <= LIBWAYLAND_VA && FB_SLOTS + FB_PAGES <= SPARE_BLOCKS);
/// The page cache ([`Cache`]): pages of the disk's files that processes
/// map (libraries' code and read-only data, fonts), each read once and
/// shared by every process that maps it. Its frames are cut from spare
/// blocks taken for it (up to CACHE_BLOCKS), each block's in a leaf CNode
/// cut from the block itself, in the slots from CACHE_SLOTS (a leaf's
/// worth for each); here at CACHE_VA. When it is full, or a process
/// wants a spare block and none is free, its oldest block goes whole.
/// Up to 128 MiB: room for what a browser's libraries are read for (much
/// of libxul's 100 MiB and more).
const CACHE_BLOCKS: usize = 32;
const CACHE_PAGES: usize = CACHE_BLOCKS << LEAF_BITS;
const CACHE_SLOTS: u64 = 1 << 18;
const CACHE_VA: u64 = USER_BASE + 0x4c_0000_0000;
/// What [`State::spare_owner`] says of a spare block the cache has.
const CACHE_OWNER: u8 = 0xfe;
/// Runs a process keeps free of the page cache's, for memory files and
/// the framebuffer (without one of those, a library is copied instead).
const RUN_SPARE: usize = 32;
const _: () = assert!(PROC_SLOTS + MAX_PROCS as u64 * MISC_SPAN <= CACHE_SLOTS && CACHE_SLOTS + CACHE_PAGES as u64 <= PAGE_SLOTS);
const _: () = assert!(MIRROR + MAX_PROCS as u64 * MIRROR_SPAN <= CACHE_VA && CACHE_BLOCKS < SPARES);

/// A memory file: `size` bytes in the `pages` shared pages from `first`.
/// Its pages are given back once it is closed and no process maps them
/// ([`State::shm_sweep`]).
#[derive(Clone, Copy)]
struct Shm {
    used: bool,
    /// Open files on it (a memfd, and its reopenings through
    /// `/proc/self/fd`).
    opens: u16,
    first: u16,
    pages: u16,
    size: u64,
}

/// Where Alpine puts gcc's own files: under its target's name.
const CC1_PATH: &[u8] = if cfg!(target_arch = "x86_64") {
    b"/usr/libexec/gcc/x86_64-alpine-linux-musl/12.2.1/cc1"
} else {
    b"/usr/libexec/gcc/aarch64-alpine-linux-musl/12.2.1/cc1"
};
const COLLECT2_PATH: &[u8] = if cfg!(target_arch = "x86_64") {
    b"/usr/libexec/gcc/x86_64-alpine-linux-musl/12.2.1/collect2"
} else {
    b"/usr/libexec/gcc/aarch64-alpine-linux-musl/12.2.1/collect2"
};
const LIBGCC_A_PATH: &[u8] = if cfg!(target_arch = "x86_64") {
    b"/usr/lib/gcc/x86_64-alpine-linux-musl/12.2.1/libgcc.a"
} else {
    b"/usr/lib/gcc/aarch64-alpine-linux-musl/12.2.1/libgcc.a"
};
/// Where Debian puts glibc.
const LIBC_PATH: &[u8] = if cfg!(target_arch = "x86_64") {
    b"/lib/x86_64-linux-gnu/libc.so.6"
} else {
    b"/lib/aarch64-linux-gnu/libc.so.6"
};

/// A process's address space: everything inside [`CHILD`, `CHILD_END`)
/// (1 GiB: room for a program to set aside large spans, as browsers do,
/// what it touches costing a page and two slots each), in the kernel's
/// low user window (from 64 KiB), so a
/// fixed-address program, linked at 4 MiB, is loaded where it is linked:
/// where a position-independent one goes ([`PROGRAM_BASE`]). A program
/// has up to 96 MiB (cc1 is 38), then the interpreter, then mappings.
const CHILD: u64 = 0x1_0000;
const SPAN: u64 = 0x4000_0000;
const CHILD_END: u64 = CHILD + SPAN;
const PROGRAM_BASE: u64 = CHILD + 0x40_0000;
const INTERP_BASE: u64 = CHILD + 0x600_0000;
const MMAP_BASE: u64 = CHILD + 0x680_0000;
const STACK_TOP: u64 = CHILD_END - 0x10_0000;
const STACK_PAGES: u64 = 32;
const BRK_MAX: u64 = 0x80_0000;
/// Process `i`'s page of index `k` ([`page_index`]) is here at
/// [`mirror_va`]: `MIRROR + i * MIRROR_SPAN + k * PAGE`.
const MIRROR: u64 = USER_BASE + 0x48_0000_0000;
const MIRROR_SPAN: u64 = PAGES as u64 * PAGE;
const CHILD_PAGES: usize = (SPAN / PAGE) as usize;
/// Far segments: room for a reservation too big for the window, as a
/// sandbox's heap is (Firefox's wasm2c sandboxes, expat among them, set
/// aside 12 GiB to keep 8 GiB aligned to 4 GiB). Segment `j` is at
/// `FAR_BASE + j * FAR_STRIDE` (4 GiB-aligned), a reservation of up to
/// FAR_STRIDE bytes from there; its first FAR_PAGES pages can be made as
/// the window's are (on first touch), past them a touch is a fault, as
/// a sandbox's guard pages are.
const FAR_SEGMENTS: usize = 8;
const FAR_BASE: u64 = 32 << 30;
const FAR_STRIDE: u64 = 32 << 30;
const FAR_PAGES: usize = 1 << 15;
/// A `fork` of a process with at least this many pages of its own (16
/// MiB) shares them until written; one of a smaller process copies them.
const COW_PAGES: u32 = 4096;
/// A process's pages: its window's, then each far segment's.
const PAGES: usize = CHILD_PAGES + FAR_SEGMENTS * FAR_PAGES;
const _: () = assert!(FAR_BASE >= CHILD_END && FAR_BASE % (4 << 30) == 0 && FAR_STRIDE % (4 << 30) == 0);
const _: () = assert!(FAR_BASE + FAR_SEGMENTS as u64 * FAR_STRIDE <= 1 << 39 && FAR_PAGES as u64 * PAGE <= FAR_STRIDE);

/// The index of process memory's page at `va` (any address in it): a
/// window page's, or a far segment's that can be made; or none.
fn page_index(va: u64) -> Option<usize> {
    if (CHILD..CHILD_END).contains(&va) {
        return Some(((va - CHILD) / PAGE) as usize);
    }
    let off = va.checked_sub(FAR_BASE)?;
    let (j, at) = ((off / FAR_STRIDE) as usize, off % FAR_STRIDE);
    (j < FAR_SEGMENTS && at < FAR_PAGES as u64 * PAGE).then(|| CHILD_PAGES + j * FAR_PAGES + (at / PAGE) as usize)
}

/// The address of page index `k` ([`page_index`]).
fn index_va(k: usize) -> u64 {
    if k < CHILD_PAGES {
        return CHILD + k as u64 * PAGE;
    }
    let f = k - CHILD_PAGES;
    FAR_BASE + (f / FAR_PAGES) as u64 * FAR_STRIDE + (f % FAR_PAGES) as u64 * PAGE
}

/// Where process `i`'s page of index `k` is here (in the mirror).
fn mirror_va(i: usize, k: usize) -> u64 {
    MIRROR + i as u64 * MIRROR_SPAN + k as u64 * PAGE
}

/// Far segment `j`'s base.
fn far_base(j: usize) -> u64 {
    FAR_BASE + j as u64 * FAR_STRIDE
}

const MACHINE: Machine = if cfg!(target_arch = "x86_64") { Machine::X86_64 } else { Machine::Aarch64 };
const PLATFORM: &str = if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" };

// Linux error numbers (and those in `fs`).
use fs::{EBADF, EEXIST, EINVAL, EISDIR, ENFILE, ENOENT, ENOSPC, ENOTDIR, EPIPE};
const EPERM: u64 = 1;
const ESRCH: u64 = 3;
const EINTR: u64 = 4;
const ENOEXEC: u64 = 8;
const ECHILD: u64 = 10;
const EIO: u64 = 5;
const EAGAIN: u64 = 11;
const ENOMEM: u64 = 12;
const EACCES: u64 = 13;
const E2BIG: u64 = 7;
const EFAULT: u64 = 14;
const ENODEV: u64 = 19;
const ENXIO: u64 = 6;
const EMFILE: u64 = 24;
const ENOTTY: u64 = 25;
const ESPIPE: u64 = 29;
const ERANGE: u64 = 34;
const ENOSYS: u64 = 38;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_ACCMODE: u32 = 3;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;
const O_NONBLOCK: u32 = 0o4000;
const O_DIRECTORY: u32 = if cfg!(target_arch = "x86_64") { 0o200000 } else { 0o40000 };
const O_NOFOLLOW: u32 = if cfg!(target_arch = "x86_64") { 0o400000 } else { 0o100000 };
const O_CLOEXEC: u32 = 0o2000000;
const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
/// `waitid`'s own options: ended children (it waits for none unless
/// asked), and leaving the child to be waited for again.
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
/// Not Linux's: marks a [`Blocked::Wait`] as `waitid`'s (its `status`
/// then where the `siginfo_t` goes).
const WAITID: u64 = 1 << 40;
const ETIMEDOUT: u64 = 110;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

const fn err(e: u64) -> u64 {
    e.wrapping_neg()
}

/// The system calls answered, Linux's names; [`decode`] maps each ISA's
/// numbers and turns the old x86-64 path calls into their `*at` forms.
// Some exist only in x86-64's table (`fork`, `dup2`, `arch_prctl`, `pause`).
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sys {
    Read,
    Write,
    Writev,
    Readv,
    Openat,
    Close,
    Fstat,
    Fstatat,
    Lseek,
    Pread,
    Mmap,
    Munmap,
    Brk,
    Ioctl,
    Faccessat,
    Pipe2,
    Dup,
    Dup2,
    Dup3,
    Fcntl,
    Fork,
    Vfork,
    Clone,
    Execve,
    Exit,
    Wait4,
    Waitid,
    Uname,
    Ftruncate,
    /// `fsync`, `fdatasync`: nothing to do, as every write to the disk is
    /// durable once the filesystem server answers it.
    Fsync,
    Getdents64,
    Getcwd,
    Chdir,
    Fchdir,
    Renameat,
    Mkdirat,
    Unlinkat,
    Symlinkat,
    Readlinkat,
    Link,
    Statfs,
    Fstatfs,
    Fallocate,
    Getresid,
    Umask,
    Getpid,
    Getppid,
    Getpgid,
    Setpgid,
    Zero,
    ArchPrctl,
    ClockGettime,
    ClockGetres,
    Gettimeofday,
    Getrandom,
    Prlimit,
    Getrlimit,
    Getrusage,
    /// `epoll_create`, `epoll_create1`.
    EpollCreate,
    EpollCtl,
    /// `epoll_wait`, `epoll_pwait` (the mask not applied): a timeout in
    /// milliseconds in a[3]; `epoll_pwait2`: a[5] 1, a timespec's address
    /// in a[4].
    EpollWait,
    Sysinfo,
    Times,
    /// Answered with `ENOSYS` without a word: callers expect it.
    Quiet,
    /// `EINVAL`: callers copy by reading and writing instead.
    Sendfile,
    Sigaction,
    Sigprocmask,
    Sigpending,
    Getpriority,
    Setpriority,
    Sigsuspend,
    Sigreturn,
    Pause,
    Kill,
    /// `tkill` and `tgkill`, the thread id first: a process's one thread
    /// is the process.
    Tkill,
    /// `clock_nanosleep`'s arguments; `nanosleep` becomes one.
    Nanosleep,
    Getsid,
    Setsid,
    /// `poll`'s arguments, the timeout in milliseconds.
    Poll,
    /// `ppoll`'s, the timeout a `timespec`.
    Ppoll,
    /// `exit` ends a thread; `exit_group` ([`Sys::Exit`]) the process.
    ExitThread,
    Gettid,
    SetTidAddress,
    Futex,
    SchedGetaffinity,
    Membarrier,
    Setitimer,
    /// Sockets ([`sock`]); `accept` is `accept4` with no flags.
    Socket,
    Bind,
    Listen,
    Accept,
    Connect,
    Sendto,
    Recvfrom,
    Sendmsg,
    Recvmsg,
    Shutdown,
    Getsockname,
    Getpeername,
    Setsockopt,
    Getsockopt,
    Socketpair,
    MemfdCreate,
    EventFd,
    EventFd2,
    /// Protections are not kept (pages stay as they were made), but for
    /// spans made both writable and executable ([`Proc::jit`]).
    Mprotect,
    Unsupported(u64),
}

/// The call and its arguments, normalized.
fn decode(nr: u64, a: [u64; 6]) -> (Sys, [u64; 6]) {
    // x86-64's old path calls become their `*at` forms.
    #[cfg(target_arch = "x86_64")]
    let cwd = AT_FDCWD as i64 as u64;
    #[cfg(target_arch = "x86_64")]
    let s = match nr {
        0 => Sys::Read,
        1 => Sys::Write,
        2 => return (Sys::Openat, [cwd, a[0], a[1], a[2], 0, 0]),
        3 => Sys::Close,
        4 => return (Sys::Fstatat, [cwd, a[0], a[1], 0, 0, 0]),
        5 => Sys::Fstat,
        6 => return (Sys::Fstatat, [cwd, a[0], a[1], AT_SYMLINK_NOFOLLOW, 0, 0]),
        8 => Sys::Lseek,
        17 => Sys::Pread,
        9 => Sys::Mmap,
        28 | 131 | 273 | 90..=94 | 268 | 260 | 280 | 105 | 106 | 24 => Sys::Zero,
        10 => Sys::Mprotect,
        7 => Sys::Poll,
        271 => Sys::Ppoll,
        13 => Sys::Sigaction,
        14 => Sys::Sigprocmask,
        15 => Sys::Sigreturn,
        34 => Sys::Pause,
        35 => return (Sys::Nanosleep, [0, 0, a[0], a[1], 0, 0]),
        62 => Sys::Kill,
        127 => Sys::Sigpending,
        130 => Sys::Sigsuspend,
        200 => Sys::Tkill,
        230 => Sys::Nanosleep,
        234 => return (Sys::Tkill, [a[1], a[2], 0, 0, 0, 0]),
        11 => Sys::Munmap,
        12 => Sys::Brk,
        16 => Sys::Ioctl,
        19 => Sys::Readv,
        20 => Sys::Writev,
        21 => return (Sys::Faccessat, [cwd, a[0], a[1], 0, 0, 0]),
        22 => return (Sys::Pipe2, [a[0], 0, 0, 0, 0, 0]),
        25 => return (Sys::Mmap, [0; 6]),
        32 => Sys::Dup,
        33 => Sys::Dup2,
        39 => Sys::Getpid,
        186 => Sys::Gettid,
        202 => Sys::Futex,
        204 => Sys::SchedGetaffinity,
        218 => Sys::SetTidAddress,
        324 => Sys::Membarrier,
        38 => Sys::Setitimer,
        41 => Sys::Socket,
        42 => Sys::Connect,
        43 => return (Sys::Accept, [a[0], a[1], a[2], 0, 0, 0]),
        288 => Sys::Accept,
        44 => Sys::Sendto,
        45 => Sys::Recvfrom,
        46 => Sys::Sendmsg,
        47 => Sys::Recvmsg,
        48 => Sys::Shutdown,
        49 => Sys::Bind,
        50 => Sys::Listen,
        51 => Sys::Getsockname,
        52 => Sys::Getpeername,
        54 => Sys::Setsockopt,
        55 => Sys::Getsockopt,
        53 => Sys::Socketpair,
        319 => Sys::MemfdCreate,
        284 => Sys::EventFd,
        290 => Sys::EventFd2,
        40 => Sys::Sendfile,
        56 => Sys::Clone,
        57 => Sys::Fork,
        140 => Sys::Getpriority,
        141 => Sys::Setpriority,
        58 => Sys::Vfork,
        59 => Sys::Execve,
        60 => Sys::ExitThread,
        231 => Sys::Exit,
        61 => Sys::Wait4,
        247 => Sys::Waitid,
        63 => Sys::Uname,
        72 => Sys::Fcntl,
        77 => Sys::Ftruncate,
        // readahead (187) too: a hint, taken as done.
        74 | 75 | 187 => Sys::Fsync,
        79 => Sys::Getcwd,
        80 => Sys::Chdir,
        81 => Sys::Fchdir,
        82 => return (Sys::Renameat, [cwd, a[0], cwd, a[1], 0, 0]),
        83 => return (Sys::Mkdirat, [cwd, a[0], a[1], 0, 0, 0]),
        84 => return (Sys::Unlinkat, [cwd, a[0], AT_REMOVEDIR, 0, 0, 0]),
        87 => return (Sys::Unlinkat, [cwd, a[0], 0, 0, 0, 0]),
        88 => return (Sys::Symlinkat, [a[0], cwd, a[1], 0, 0, 0]),
        86 | 265 => Sys::Link,
        285 => Sys::Fallocate,
        118 | 120 => Sys::Getresid,
        137 => Sys::Statfs,
        138 => Sys::Fstatfs,
        89 => return (Sys::Readlinkat, [cwd, a[0], a[1], a[2], 0, 0]),
        95 => Sys::Umask,
        96 => Sys::Gettimeofday,
        97 => Sys::Getrlimit,
        98 => Sys::Getrusage,
        99 => Sys::Sysinfo,
        100 => Sys::Times,
        102 | 104 | 107 | 108 => Sys::Zero,
        109 => Sys::Setpgid,
        110 => Sys::Getppid,
        111 => return (Sys::Getpgid, [0; 6]),
        112 => Sys::Setsid,
        121 => Sys::Getpgid,
        124 => Sys::Getsid,
        158 => Sys::ArchPrctl,
        217 => Sys::Getdents64,
        228 => Sys::ClockGettime,
        229 => Sys::ClockGetres,
        257 => Sys::Openat,
        258 => Sys::Mkdirat,
        262 => Sys::Fstatat,
        263 => Sys::Unlinkat,
        264 | 316 => Sys::Renameat,
        266 => Sys::Symlinkat,
        267 => Sys::Readlinkat,
        269 | 439 => Sys::Faccessat,
        292 => Sys::Dup3,
        293 => Sys::Pipe2,
        302 => Sys::Prlimit,
        318 => Sys::Getrandom,
        332 | 334 | 157 => Sys::Quiet,
        213 | 291 => Sys::EpollCreate,
        233 => Sys::EpollCtl,
        232 | 281 => return (Sys::EpollWait, [a[0], a[1], a[2], a[3], 0, 0]),
        441 => return (Sys::EpollWait, [a[0], a[1], a[2], 0, a[3], 1]),
        n => Sys::Unsupported(n),
    };
    #[cfg(target_arch = "aarch64")]
    let s = match nr {
        17 => Sys::Getcwd,
        23 => Sys::Dup,
        24 => Sys::Dup3,
        25 => Sys::Fcntl,
        29 => Sys::Ioctl,
        34 => Sys::Mkdirat,
        35 => Sys::Unlinkat,
        36 => Sys::Symlinkat,
        37 => Sys::Link,
        47 => Sys::Fallocate,
        148 | 150 => Sys::Getresid,
        43 => Sys::Statfs,
        44 => Sys::Fstatfs,
        38 | 276 => Sys::Renameat,
        46 => Sys::Ftruncate,
        82 | 83 | 213 => Sys::Fsync,
        141 => Sys::Getpriority,
        140 => Sys::Setpriority,
        48 | 439 => Sys::Faccessat,
        49 => Sys::Chdir,
        50 => Sys::Fchdir,
        56 => Sys::Openat,
        57 => Sys::Close,
        59 => Sys::Pipe2,
        61 => Sys::Getdents64,
        62 => Sys::Lseek,
        67 => Sys::Pread,
        63 => Sys::Read,
        64 => Sys::Write,
        65 => Sys::Readv,
        66 => Sys::Writev,
        71 => Sys::Sendfile,
        78 => Sys::Readlinkat,
        79 => Sys::Fstatat,
        80 => Sys::Fstat,
        93 => Sys::ExitThread,
        94 => Sys::Exit,
        96 => Sys::SetTidAddress,
        98 => Sys::Futex,
        123 => Sys::SchedGetaffinity,
        283 => Sys::Membarrier,
        103 => Sys::Setitimer,
        198 => Sys::Socket,
        200 => Sys::Bind,
        201 => Sys::Listen,
        202 => return (Sys::Accept, [a[0], a[1], a[2], 0, 0, 0]),
        242 => Sys::Accept,
        203 => Sys::Connect,
        204 => Sys::Getsockname,
        205 => Sys::Getpeername,
        206 => Sys::Sendto,
        207 => Sys::Recvfrom,
        211 => Sys::Sendmsg,
        212 => Sys::Recvmsg,
        208 => Sys::Setsockopt,
        209 => Sys::Getsockopt,
        199 => Sys::Socketpair,
        279 => Sys::MemfdCreate,
        19 => Sys::EventFd2,
        210 => Sys::Shutdown,
        172 => Sys::Getpid,
        178 => Sys::Gettid,
        113 => Sys::ClockGettime,
        114 => Sys::ClockGetres,
        153 => Sys::Times,
        154 => Sys::Setpgid,
        155 => Sys::Getpgid,
        156 => Sys::Getsid,
        157 => Sys::Setsid,
        160 => Sys::Uname,
        163 => Sys::Getrlimit,
        165 => Sys::Getrusage,
        179 => Sys::Sysinfo,
        166 => Sys::Umask,
        169 => Sys::Gettimeofday,
        173 => Sys::Getppid,
        174..=177 | 99 | 124 | 132 | 144 | 146 | 52..=55 | 88 | 233 => Sys::Zero,
        226 => Sys::Mprotect,
        101 => return (Sys::Nanosleep, [0, 0, a[0], a[1], 0, 0]),
        115 => Sys::Nanosleep,
        73 => Sys::Ppoll,
        129 => Sys::Kill,
        130 => Sys::Tkill,
        131 => return (Sys::Tkill, [a[1], a[2], 0, 0, 0, 0]),
        133 => Sys::Sigsuspend,
        134 => Sys::Sigaction,
        135 => Sys::Sigprocmask,
        136 => Sys::Sigpending,
        139 => Sys::Sigreturn,
        214 => Sys::Brk,
        215 => Sys::Munmap,
        216 => return (Sys::Mmap, [0; 6]),
        220 => return (Sys::Clone, [a[0], a[1], a[2], a[4], a[3], 0]),
        221 => Sys::Execve,
        222 => Sys::Mmap,
        260 => Sys::Wait4,
        95 => Sys::Waitid,
        261 => Sys::Prlimit,
        278 => Sys::Getrandom,
        291 | 293 | 167 => Sys::Quiet,
        20 => Sys::EpollCreate,
        21 => Sys::EpollCtl,
        22 => return (Sys::EpollWait, [a[0], a[1], a[2], a[3], 0, 0]),
        441 => return (Sys::EpollWait, [a[0], a[1], a[2], 0, a[3], 1]),
        n => Sys::Unsupported(n),
    };
    (s, a)
}

fn sys(nr: Syscall, a0: u64, m: [u64; 4]) -> Result<[u64; 4], u64> {
    let r = syscall(nr, a0, m);
    if r.status == 0 { Ok(r.msg) } else { Err(r.status) }
}

/// Maps the pages of the `file` in consecutive slots from `slot` at `va`
/// (read-only), as many as there are; the file's bytes, padded to a page.
fn map_file(slot: u64, va: u64, max: u64) -> &'static [u8] {
    let mut n = 0;
    while n < max && sys(Syscall::FrameMap, slot + n, [va + n * PAGE, 0, 0, 0]).is_ok() {
        n += 1;
    }
    // SAFETY: the n pages from va were just mapped and stay mapped.
    unsafe { core::slice::from_raw_parts(va as *const u8, (n * PAGE) as usize) }
}

/// A call that waits, to be tried again when something changes.
#[repr(u8)]
#[derive(Clone, Copy)]
enum Blocked {
    None = 0,
    Read { fd: u64, buf: u64, len: u64 },
    Write { fd: u64, buf: u64, len: u64 },
    Writev { fd: u64, iov: u64, cnt: u64 },
    Wait { pid: i64, status: u64, options: u64 },
    /// `nanosleep`, until this tick.
    Sleep { until: u64 },
    /// `sigsuspend` or `pause`: until a signal is taken.
    Suspend,
    /// `poll`: until a descriptor is ready, or the tick `until`.
    Poll { fds: u64, n: u64, until: u64 },
    /// `epoll_wait`: until a descriptor epoll instance `fd` watches is
    /// ready, or the tick `until`.
    EpollWait { fd: u64, events: u64, max: u64, until: u64 },
    /// `vfork` (or `clone` with `CLONE_VFORK`): until child `pid` has
    /// exec'd or ended.
    Vfork { pid: u32 },
    /// `futex`: until woken at `addr` or the tick `until`; `seq` orders
    /// the waiters.
    Futex { addr: u64, until: u64, seq: u64 },
    /// Its process stopped as its call was answered: the answer, given
    /// once it continues.
    Stopped { value: u64 },
    /// A socket call (`connect`, `accept`, `sendto`, `recvfrom`), made
    /// again until it can be answered.
    Net { call: Sys, a: [u64; 6] },
}

/// What a process's parent has yet to hear from `wait4`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Report {
    None = 0,
    /// It stopped (`WUNTRACED`).
    Stopped,
    /// It continued (`WCONTINUED`).
    Continued,
}

/// What a system call comes to.
enum Out {
    Ret(u64),
    /// Resume elsewhere (`rt_sigreturn`): at `pc`, with `value` in the
    /// result register.
    Resume { pc: u64, value: u64 },
    Block(Blocked),
    /// The thread that asked is gone (it exited or became another
    /// program): no answer.
    Gone,
}

struct Proc {
    used: bool,
    zombie: bool,
    pid: u32,
    ppid: u32,
    /// Its process group and session.
    pgid: u32,
    sid: u32,
    /// Signals sent to the process and not yet taken (by any of its
    /// threads); what each signal does.
    pending: u64,
    actions: [Action; 64],
    /// Its wait status once a zombie.
    status: u32,
    /// Stopped (job control), by which signal, and what its parent has
    /// yet to hear.
    stopped: bool,
    stop_sig: u8,
    report: Report,
    /// A `vfork` child that has yet to exec or end: its parent waits.
    vfork: bool,
    /// The process whose memory (address space, pages, mappings, break)
    /// this one uses: itself, but for a `vfork` child, which borrows its
    /// parent's until it execs or ends ([`State::mem`]).
    mem: u8,
    /// Slots used of its address space's and threads' ([`MISC_SPAN`]).
    cursor: u64,
    cwd: u16,
    /// Its program's path, from the root (what `/proc/self/exe` links
    /// to), `exe_len` bytes of it.
    exe: [u8; EXE_MAX],
    exe_len: u8,
    /// Open-file description + 1, per descriptor.
    fds: [u8; MAX_FDS],
    cloexec: u128,
    brk_start: u64,
    brk: u64,
    /// Its own pages (mapped in the mirror too).
    present: [u64; PAGES / 64],
    /// Pages whose slots ([`page_slot`]) hold a frame `munmap` gave back:
    /// in it no more, still mapped in the mirror, to be used again
    /// ([`State::map_page`]); and how many.
    parked: [u64; PAGES / 64],
    nparked: u32,
    /// Pages of anonymous mappings not yet touched: each becomes one of
    /// its own when first used (a page fault there, or a system call
    /// writing there).
    reserved: [u64; PAGES / 64],
    /// Which of its own pages hold code (a program from a file of the
    /// tree, copied): executable, never writable, in its space.
    code: [u64; PAGES / 64],
    /// Its pages shared since a `fork` ([`State::own`]). If `lender` is
    /// not 0, pages it borrows from process `lender - 1`: not in its space
    /// (nor `present`), what is there the lender's page, until it touches
    /// one and gets a copy of its own. Else pages it lends to processes
    /// that borrow from it: its own, read-only in its space until it
    /// writes one. A process that borrows lends nothing (a `fork` of it
    /// copies what it has).
    cow: [u64; PAGES / 64],
    lender: u8,
    /// The end of each far segment's reservation ([`FAR_BASE`]), from its
    /// base; 0 for a segment it does not use.
    far: [u64; FAR_SEGMENTS],
    /// Which pages of its shared runs are mapped in its space so far
    /// ([`State::take_shared`]).
    mapped: [u64; CHILD_PAGES / 64],
    /// The runs of shared pages it maps (bundle files' and the disk's
    /// files' code and read-only data; the restorer page first; links and
    /// its six libraries have some 24, GTK's program on x86-64, whose
    /// libraries have three read-only segments each, some 200). The
    /// disk's files take runs only while [`RUN_SPARE`] stay free.
    shared: [Shared; 384],
    nshared: usize,
    /// Libraries loaded by `mmap` ([`mmap_file`]): their span and inode.
    libs: [(u64, u64, u16); 96],
    nlibs: usize,
    /// `setitimer`'s real-time timer: the tick `SIGALRM` is due (0: none),
    /// and the ticks between one and the next (0: once).
    alarm: u64,
    alarm_every: u64,
    /// Spans it asked to be both written and run (`mmap` or `mprotect`
    /// with `PROT_WRITE | PROT_EXEC`: a JIT's code buffer, QEMU's). The
    /// kernel maps no page both, so a page there is writable until code
    /// in it is run, then executable until it is written ([`State::flip_jit`]).
    jit: [(u64, u64); 4],
    njit: usize,
}

/// A thread: Linux's task. Every process has one or more; they share its
/// address space, descriptors and signal actions.
struct Task {
    used: bool,
    /// Its process.
    proc: u8,
    tid: u32,
    /// Its thread's slot and its fault endpoint's (badged with the task's
    /// index + 1), in its process's span.
    thread: u64,
    fault: u64,
    blocked: Blocked,
    /// Where its waiting call was set aside, and where it resumes.
    place: u64,
    pc: u64,
    /// Signals sent to this thread alone (`tkill`); held back; the mask
    /// to restore after a `sigsuspend` (`suspended`).
    pending: u64,
    mask: u64,
    saved_mask: u64,
    suspended: bool,
    /// Suspended where it ran, its process stopped.
    frozen: bool,
    /// Where to write 0 and wake a futex when it ends
    /// (`CLONE_CHILD_CLEARTID`, `set_tid_address`).
    clear_tid: u64,
}

/// A file from the bundle: its bytes (mapped here) and its first page's
/// slot.
#[derive(Clone, Copy)]
struct Img {
    bytes: &'static [u8],
    slot: u64,
}

/// A run of pages every process maps from a bundle file: [start, end) at
/// `ptr` here, the file's page slots from `slot`, with `flags`. Or, if
/// `file` is not 0, from a file of the disk's (its handle there), its
/// pages from `fpage` on, through the page cache ([`Cache`]).
#[derive(Clone, Copy)]
struct Shared {
    start: u64,
    end: u64,
    ptr: u64,
    slot: u64,
    flags: u64,
    file: u64,
    fpage: u64,
}

/// The page cache's index: page `k` (slot `CACHE_SLOTS + k`, here at
/// `CACHE_VA + k * PAGE`) holds page `fpage[k]` of file `file[k]` (0: it
/// holds nothing), found through `table` (an open-addressed hash of
/// `k + 1`, 0 empty). Block `b`'s pages are `b << LEAF_BITS` on, `used[b]`
/// of them made, from spare block `block[b] - 1` (0: none), taken at
/// `age[b]`; `cur` the block pages are being made in.
struct Cache {
    file: [u64; CACHE_PAGES],
    fpage: [u32; CACHE_PAGES],
    table: [u16; 2 * CACHE_PAGES],
    block: [u8; CACHE_BLOCKS],
    used: [u16; CACHE_BLOCKS],
    age: [u64; CACHE_BLOCKS],
    cur: Option<usize>,
    stamp: u64,
    /// Pages read from files into it, and mapped from it into processes.
    reads: u64,
    maps: u64,
}

impl Cache {
    fn hash(file: u64, fpage: u64) -> usize {
        let h = (file ^ fpage.rotate_left(40)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (h >> 32) as usize % (2 * CACHE_PAGES)
    }

    /// The page holding page `fpage` of `file`, if one does.
    fn find(&self, file: u64, fpage: u64) -> Option<usize> {
        let mut h = Self::hash(file, fpage);
        loop {
            let k = (self.table[h] as usize).checked_sub(1)?;
            if self.file[k] == file && self.fpage[k] as u64 == fpage {
                return Some(k);
            }
            h = (h + 1) % (2 * CACHE_PAGES);
        }
    }

    fn insert(&mut self, k: usize, file: u64, fpage: u64) {
        (self.file[k], self.fpage[k]) = (file, fpage as u32);
        let mut h = Self::hash(file, fpage);
        while self.table[h] != 0 {
            h = (h + 1) % (2 * CACHE_PAGES);
        }
        self.table[h] = k as u16 + 1;
    }

    /// Makes the table again from what the pages hold (after some were
    /// emptied).
    fn rehash(&mut self) {
        self.table.fill(0);
        for k in 0..CACHE_PAGES {
            if self.file[k] != 0 {
                let (file, fpage) = (self.file[k], self.fpage[k] as u64);
                self.insert(k, file, fpage);
            }
        }
    }
}

struct State {
    fs: Fs,
    files: [Open; MAX_FILES],
    /// Each open file's edges: bumped when something new comes to it that
    /// an edge-triggered watch reports ([`edged`]).
    edges: [u32; MAX_FILES],
    pipes: [Pipe; MAX_PIPES],
    epolls: [Epoll; MAX_EPOLLS],
    procs: [Proc; MAX_PROCS],
    /// The arguments and environment of the program being started, here
    /// for their size ([`State::exec`]).
    exec_args: Strs,
    exec_env: Strs,
    tasks: [Task; MAX_TASKS],
    /// Process and thread ids come from one count, as Linux's do.
    next_pid: u32,
    /// Futex waits so far: the order waiters are woken in.
    futex_seq: u64,
    /// Which process (its index + 1) each spare block is lent to
    /// ([`CACHE_OWNER`]: the page cache has it).
    spare_owner: [u8; SPARES],
    cache: Cache,
    /// Which of the root CNode's slots hold a leaf made for a process
    /// ([`State::leaf`]).
    leaves: [u64; (1usize << (CSPACE_BITS - LEAF_BITS)) / 64],
    /// The restorer page's run, which every process maps.
    trampoline: Shared,
    images: [Img; MAX_IMAGES],
    /// Console output not yet printed: the line being written.
    line: [u8; 160],
    len: usize,
    /// The wait status of the run's first process, once it is gone.
    top_status: Option<u32>,
    /// The terminal (the serial console).
    tty: tty::Tty,
    /// Whether the framebuffer's pages are there, and its window's number
    /// plus one (0 until it is made, or once the compositor lost it).
    fb_pages: bool,
    fb_window: u64,
    fb_shown: bool,
    /// When a mapped framebuffer is next shown (ticks).
    fb_next: u64,
    /// The input devices' events not yet read (the keys', the pointer's),
    /// and what the window's events last said: the modifier keys held,
    /// the buttons held, where the pointer is.
    input: [Events; 2],
    input_mods: u8,
    input_buttons: u8,
    input_at: (i32, i32),
    /// Unix domain sockets.
    unix: [unix::Unix; unix::MAX_UNIX],
    /// Memory files, whether their pages are there, and which are taken.
    shm: [Shm; MAX_SHM],
    shm_pages: bool,
    shm_used: [u64; (SHM_PAGES / 64) as usize],
}

/// An input device's events, oldest first: (when, in ticks; type; code;
/// value). The oldest go when it is full, as Linux's do.
struct Events {
    ev: [(u64, u16, u16, i32); 128],
    head: usize,
    len: usize,
}

impl Events {
    fn push(&mut self, at: u64, ty: u16, code: u16, value: i32) {
        let n = self.ev.len();
        if self.len == n {
            self.head = (self.head + 1) % n;
            self.len -= 1;
        }
        self.ev[(self.head + self.len) % n] = (at, ty, code, value);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<(u64, u16, u16, i32)> {
        if self.len == 0 {
            return None;
        }
        let e = self.ev[self.head];
        self.head = (self.head + 1) % self.ev.len();
        self.len -= 1;
        Some(e)
    }
}

/// Linux's event types and codes the input devices use.
const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;
const REL_HWHEEL: u16 = 6;
const REL_WHEEL: u16 = 8;
const BTN_LEFT: u16 = 0x110;
/// Linux's key code for each USB HID keyboard usage up to 0x67 (0: none),
/// as Linux's HID driver maps them; and for the modifier byte's bits
/// (Control, Shift, Alt, Meta; left, then right).
const HID_KEYS: [u8; 0x68] = [
    0, 0, 0, 0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44, 2, 3,
    4, 5, 6, 7, 8, 9, 10, 11, 28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64,
    65, 66, 67, 68, 87, 88, 99, 70, 119, 110, 102, 104, 111, 107, 109, 106, 105, 108, 103, 69, 98, 55, 74, 78, 96, 79, 80, 81,
    75, 76, 77, 71, 72, 73, 82, 83, 86, 127, 116, 117,
];
const MOD_KEYS: [u16; 8] = [29, 42, 56, 125, 97, 54, 100, 126];

const _: () = assert!(core::mem::size_of::<State>() as u64 <= STATE_PAGES * PAGE);

/// Strings gathered from a process (arguments, environment).
struct Strs {
    buf: [u8; STRS_BYTES],
    len: usize,
    off: [(u16, u16); MAX_STRS],
    n: usize,
}

/// A new program's arguments, or its environment: as many as gcc gives
/// collect2 and ld (some forty, long paths among them).
const STRS_BYTES: usize = 16384;
const MAX_STRS: usize = 256;
/// The longest one.
const MAX_STR: usize = 4096;

impl Strs {
    fn clear(&mut self) {
        (self.len, self.n) = (0, 0);
    }
    fn push(&mut self, s: &[u8]) -> bool {
        if self.n == self.off.len() || self.len + s.len() > self.buf.len() {
            return false;
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s);
        self.off[self.n] = (self.len as u16, s.len() as u16);
        self.len += s.len();
        self.n += 1;
        true
    }
    fn get(&self, k: usize) -> &[u8] {
        let (o, l) = self.off[k];
        &self.buf[o as usize..(o + l) as usize]
    }
}

fn misc_base(i: usize) -> u64 {
    PROC_SLOTS + i as u64 * MISC_SPAN
}
fn space_slot(i: usize) -> u64 {
    misc_base(i)
}
/// The slot of process `i`'s page `k` (of its window): its frame, or a
/// file's page mapped there; the slot after is the frame's copy for the
/// mirror.
fn page_slot(i: usize, k: usize) -> u64 {
    PAGE_SLOTS * (i as u64 + 1) + 2 * k as u64
}
fn bit(a: &[u64], k: usize) -> bool {
    a[k / 64] & 1 << (k % 64) != 0
}
fn block_slot(i: usize) -> u64 {
    BLOCKS + i as u64
}

impl State {
    // ---- memory ------------------------------------------------------

    /// Makes an object of process `i`'s in `slot`: from its block, or a
    /// spare block it has been lent, or one lent now.
    fn retype(&mut self, i: usize, ty: ObjectType, size: u64, slot: u64) -> Result<(), u64> {
        let msg = [ty as u64, size, slot, 0];
        if sys(Syscall::Retype, block_slot(i), msg).is_ok() {
            return Ok(());
        }
        for k in 0..SPARES {
            if self.spare_owner[k] as usize == i + 1 && sys(Syscall::Retype, SPARE_BLOCKS + k as u64, msg).is_ok() {
                return Ok(());
            }
        }
        // None free: the page cache's oldest, if it has one.
        let k = match self.spare_owner.iter().position(|&o| o == 0) {
            Some(k) => k,
            None => self.cache_shrink().ok_or(ENOMEM)?,
        };
        self.spare_owner[k] = i as u8 + 1;
        sys(Syscall::Retype, SPARE_BLOCKS + k as u64, msg).map(drop).map_err(|_| ENOMEM)
    }

    /// Gives back the page cache's oldest block: its pages go, and every
    /// process's copy of them (a process touching one again gets it read
    /// again, [`State::take_shared`]). The spare block's index, now free.
    fn cache_shrink(&mut self) -> Option<usize> {
        let c = &self.cache;
        let b = (0..CACHE_BLOCKS).filter(|&b| c.block[b] != 0).min_by_key(|&b| c.age[b])?;
        Some(self.cache_drop(b))
    }

    /// Gives back the cache's block `b` (one it has); its spare block's
    /// index.
    fn cache_drop(&mut self, b: usize) -> usize {
        let c = &mut self.cache;
        let k = c.block[b] as usize - 1;
        let _ = syscall(Syscall::CapRevoke, SPARE_BLOCKS + k as u64, [0; 4]);
        c.block[b] = 0;
        c.used[b] = 0;
        if c.cur == Some(b) {
            c.cur = None;
        }
        let first = b << LEAF_BITS;
        c.file[first..first + (1 << LEAF_BITS)].fill(0);
        c.rehash();
        self.spare_owner[k] = 0;
        self.forget_leaves(CACHE_SLOTS + first as u64, 1 << LEAF_BITS);
        k
    }

    /// A page of the cache's not yet holding anything, made now: in its
    /// newest block, or a block taken for it (a free spare block, or its
    /// oldest when it has all it may, or there is none).
    fn cache_alloc(&mut self) -> Option<usize> {
        let mut fresh = false;
        loop {
            if let Some(b) = self.cache.cur {
                let k = (b << LEAF_BITS) + self.cache.used[b] as usize;
                let made = (self.cache.used[b] as usize) < 1 << LEAF_BITS
                    && sys(Syscall::Retype, SPARE_BLOCKS + self.cache.block[b] as u64 - 1, [ObjectType::Frame as u64, 0, CACHE_SLOTS + k as u64, 0]).is_ok();
                if made {
                    if sys(Syscall::FrameMap, CACHE_SLOTS + k as u64, [CACHE_VA + k as u64 * PAGE, 1, 0, 0]).is_err() {
                        let _ = syscall(Syscall::CapDelete, CACHE_SLOTS + k as u64, [0; 4]);
                        return None;
                    }
                    self.cache.used[b] += 1;
                    return Some(k);
                }
                self.cache.cur = None;
                if fresh {
                    // A block with no room for one page: no use trying.
                    return None;
                }
            }
            let held = self.cache.block.iter().filter(|&&s| s != 0).count();
            let k = match self.spare_owner.iter().position(|&o| o == 0) {
                Some(k) if held < CACHE_BLOCKS => k,
                _ => self.cache_shrink()?,
            };
            let b = self.cache.block.iter().position(|&s| s == 0)?;
            self.spare_owner[k] = CACHE_OWNER;
            let c = &mut self.cache;
            (c.block[b], c.used[b], c.age[b], c.cur) = (k as u8 + 1, 0, c.stamp, Some(b));
            c.stamp += 1;
            // Its leaf, from the block: it goes with it.
            let r = ((CACHE_SLOTS >> LEAF_BITS) as usize) + b;
            let leaf = sys(Syscall::Retype, SPARE_BLOCKS + k as u64, [ObjectType::CNode as u64, LEAF_BITS, LEAF_SCRATCH, 0]).is_ok()
                && sys(Syscall::CNodeCopy, ROOT_CNODE, [r as u64, LEAF_SCRATCH, ALL, 0]).is_ok();
            let _ = syscall(Syscall::CapDelete, LEAF_SCRATCH, [0; 4]);
            if !leaf {
                self.cache_drop(b);
                return None;
            }
            self.leaves[r / 64] |= 1 << (r % 64);
            fresh = true;
        }
    }

    /// The cache's page holding page `fpage` of `file`: found, or read
    /// now (zeros past the file's end).
    fn cache_page(&mut self, file: u64, fpage: u64) -> Option<usize> {
        if let Some(k) = self.cache.find(file, fpage) {
            return Some(k);
        }
        let k = self.cache_alloc()?;
        // SAFETY: the page is mapped here, writable, a whole page at its
        // address, and holds nothing yet: no process has it.
        let page = unsafe { core::slice::from_raw_parts_mut((CACHE_VA + k as u64 * PAGE) as *mut u8, PAGE as usize) };
        let mut n = 0;
        while n < page.len() {
            match remote::read(file, fpage * PAGE + n as u64, &mut page[n..]) {
                Ok(0) => break,
                Ok(got) => n += got,
                // Left holding nothing: made again for the next.
                Err(_) => return None,
            }
        }
        page[n..].fill(0);
        self.cache.insert(k, file, fpage);
        self.cache.reads += 1;
        Some(k)
    }

    /// Forgets the cache's pages of file `ino` (before it is written):
    /// processes that have them keep them, as Linux allows a private
    /// mapping's, and those that touch them next get the new bytes.
    fn cache_forget(&mut self, ino: u16) {
        let Some(file) = self.fs.handle(ino) else { return };
        let c = &mut self.cache;
        let mut gone = false;
        for f in c.file.iter_mut().filter(|f| **f == file) {
            (*f, gone) = (0, true);
        }
        if gone {
            c.rehash();
        }
    }

    /// Process `i`'s run holding `va`, if one does.
    fn run(&self, i: usize, va: u64) -> Option<Shared> {
        let p = &self.procs[self.mem(i)];
        p.shared[..p.nshared].iter().copied().find(|s| (s.start..s.end).contains(&va))
    }

    /// Makes sure the leaf CNode holding process `i`'s `slot` is in the
    /// root: made from the process's memory, so it goes (and what it
    /// holds) when the process's blocks are revoked.
    fn leaf(&mut self, i: usize, slot: u64) -> Result<(), u64> {
        let r = (slot >> LEAF_BITS) as usize;
        debug_assert!(slot >= PROC_SLOTS);
        if bit(&self.leaves, r) {
            return Ok(());
        }
        self.retype(i, ObjectType::CNode, LEAF_BITS, LEAF_SCRATCH)?;
        let copied = sys(Syscall::CNodeCopy, ROOT_CNODE, [r as u64, LEAF_SCRATCH, ALL, 0]);
        let _ = syscall(Syscall::CapDelete, LEAF_SCRATCH, [0; 4]);
        copied.map_err(|_| ENOMEM)?;
        self.leaves[r / 64] |= 1 << (r % 64);
        Ok(())
    }

    /// Forgets the leaves of the slots `from..from + n` (destroyed with
    /// the blocks they were made from).
    fn forget_leaves(&mut self, from: u64, n: u64) {
        for r in (from >> LEAF_BITS) as usize..((from + n) >> LEAF_BITS) as usize {
            self.leaves[r / 64] &= !(1 << (r % 64));
        }
    }

    /// The process whose memory process `i` uses (see [`Proc::mem`]):
    /// what every reach into a process's memory goes through.
    fn mem(&self, i: usize) -> usize {
        self.procs[i].mem as usize
    }

    fn is_present(&self, i: usize, va: u64) -> bool {
        let i = self.mem(i);
        page_index(va).is_some_and(|k| bit(&self.procs[i].present, k))
    }

    fn is_code(&self, i: usize, va: u64) -> bool {
        let i = self.mem(i);
        page_index(va).is_some_and(|k| bit(&self.procs[i].code, k))
    }

    /// Whether `va` is in process `i`'s pages, in an anonymous mapping's
    /// page not yet made (see [`Proc::reserved`]).
    fn is_reserved(&self, i: usize, va: u64) -> bool {
        let i = self.mem(i);
        page_index(va).is_some_and(|k| bit(&self.procs[i].reserved, k))
    }

    fn set_reserved(&mut self, i: usize, va: u64, on: bool) {
        let i = self.mem(i);
        let Some(k) = page_index(va) else { return };
        let w = &mut self.procs[i].reserved[k / 64];
        if on { *w |= 1 << (k % 64) } else { *w &= !(1 << (k % 64)) }
    }

    /// Makes the reserved page at `va` (any address in it) one of process
    /// `i`'s own. Whether it was reserved and is now made.
    fn take_reserved(&mut self, i: usize, va: u64) -> bool {
        let page = va & !(PAGE - 1);
        if !self.is_reserved(i, page) || self.map_private(i, page).is_err() {
            return false;
        }
        self.set_reserved(i, page, false);
        true
    }

    /// Marks [`start`, `end`) of process `i` as a span to be both written
    /// and run ([`Proc::jit`]), or not: what was marked there before is
    /// cut out first.
    fn set_jit(&mut self, i: usize, start: u64, end: u64, on: bool) {
        let i = self.mem(i);
        let p = &mut self.procs[i];
        let mut kept = [(0, 0); 9];
        let mut n = 0;
        for &(s, e) in &p.jit[..p.njit] {
            for (a, b) in [(s, e.min(start)), (s.max(end), e)] {
                if a < b {
                    kept[n] = (a, b);
                    n += 1;
                }
            }
        }
        if on {
            kept[n] = (start, end);
            n += 1;
        }
        // A fifth span is dropped (so far a JIT keeps one).
        p.njit = n.min(p.jit.len());
        p.jit[..p.njit].copy_from_slice(&kept[..p.njit]);
    }

    /// A fault at `va` in process `i` (x86-64's error `code`: bit 1 a
    /// write, bit 4 an instruction fetch) on a page of its own in a span
    /// both written and run: the page remapped executable (not writable)
    /// for a fetch, writable (not executable) for a write. Whether it was.
    /// What it wrote is in the frame, and the instruction cache is the
    /// program's to keep in step, as on Linux (QEMU cleans and
    /// invalidates the lines it writes).
    fn flip_jit(&mut self, i: usize, va: u64, code: u64) -> bool {
        let i = self.mem(i);
        let page = va & !(PAGE - 1);
        let Some(k) = page_index(page).filter(|_| self.is_present(i, page)) else {
            return false;
        };
        let p = &self.procs[i];
        if !p.jit[..p.njit].iter().any(|&(s, e)| (s..e).contains(&page)) {
            return false;
        }
        // Shared since a fork: made its own first (a remap here would
        // let it write the frame others read).
        if bit(&p.cow, k) && !self.own(i, k) {
            return false;
        }
        let (fetch, write, exec) = (code & 1 << 4 != 0, code & 1 << 1 != 0, self.is_code(i, page));
        if !(fetch && !exec || write && exec) {
            return false;
        }
        let slot = page_slot(i, k);
        let _ = syscall(Syscall::FrameUnmap, slot, [0; 4]);
        let flags = if fetch { MAP_EXEC } else { MAP_WRITE };
        if sys(Syscall::FrameMapInto, slot, [page, flags, space_slot(i), 0]).is_err() {
            return false;
        }
        let w = &mut self.procs[i].code[k / 64];
        if fetch { *w |= 1 << (k % 64) } else { *w &= !(1 << (k % 64)) }
        true
    }

    /// Where byte `va` of process `i` is here, if it is mapped, and
    /// whether it is the process's own (writable) page.
    fn locate(&self, i: usize, va: u64) -> Option<(*mut u8, bool)> {
        let i = self.mem(i);
        let k = page_index(va)?;
        if self.borrows(i, k) {
            // The lender's page, read-only: a write makes it its own first.
            let l = self.procs[i].lender as usize - 1;
            return Some(((mirror_va(l, k) + va % PAGE) as *mut u8, false));
        }
        if self.is_present(i, va) {
            // Code is not written, by the process or for it.
            return Some(((mirror_va(i, k) + va % PAGE) as *mut u8, !self.is_code(i, va)));
        }
        let s = self.run(i, va)?;
        let at = if s.file == 0 {
            s.ptr + va - s.start
        } else {
            CACHE_VA + self.cache.find(s.file, s.fpage + (va - s.start) / PAGE)? as u64 * PAGE + va % PAGE
        };
        Some((at as *mut u8, false))
    }

    fn copy_in(&self, i: usize, va: u64, buf: &mut [u8]) -> bool {
        let mut done = 0;
        while done < buf.len() {
            let at = va + done as u64;
            let n = (PAGE - at % PAGE).min((buf.len() - done) as u64) as usize;
            let Some((p, _)) = self.locate(i, at) else {
                // A disk file's page not in the cache: read from the file.
                if let Some(s) = self.run(i, at).filter(|s| s.file != 0) {
                    let off = (s.fpage + (at - s.start) / PAGE) * PAGE + at % PAGE;
                    let got = remote::read(s.file, off, &mut buf[done..done + n]).unwrap_or(0);
                    buf[done + got..done + n].fill(0);
                    done += n;
                    continue;
                }
                // A page not yet made reads as zeros.
                if !self.is_reserved(i, at) {
                    return false;
                }
                buf[done..done + n].fill(0);
                done += n;
                continue;
            };
            // SAFETY: p..p+n lies in one mapped page.
            unsafe { core::ptr::copy_nonoverlapping(p, buf[done..].as_mut_ptr(), n) };
            done += n;
        }
        true
    }

    fn copy_out(&mut self, i: usize, va: u64, data: &[u8]) -> bool {
        let mut done = 0;
        while done < data.len() {
            let at = va + done as u64;
            // Shared since a fork: this process's own first.
            let m = self.mem(i);
            if let Some(k) = page_index(at).filter(|&k| bit(&self.procs[m].cow, k))
                && !self.own(m, k)
            {
                return false;
            }
            if !self.is_present(i, at & !(PAGE - 1)) {
                self.take_reserved(i, at);
            }
            let Some((p, true)) = self.locate(i, at) else { return false };
            let n = (PAGE - at % PAGE).min((data.len() - done) as u64) as usize;
            // SAFETY: p..p+n lies in one of the process's own pages, mapped
            // writable here; the process waits on this server meanwhile.
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), p, n) };
            done += n;
        }
        true
    }

    fn put(&mut self, i: usize, va: u64, data: &[u8]) -> Result<u64, u64> {
        if self.copy_out(i, va, data) { Ok(0) } else { Err(EFAULT) }
    }

    fn word(&self, i: usize, va: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.copy_in(i, va, &mut b).then(|| u64::from_le_bytes(b))
    }

    /// A NUL-terminated string at `va`, into `buf`; its length.
    fn cstr(&self, i: usize, va: u64, buf: &mut [u8]) -> Result<usize, u64> {
        for k in 0..buf.len() {
            let mut b = [0];
            if !self.copy_in(i, va + k as u64, &mut b) {
                return Err(EFAULT);
            }
            if b[0] == 0 {
                return Ok(k);
            }
            buf[k] = b[0];
        }
        Err(fs::ENAMETOOLONG)
    }

    /// A fresh zeroed page of process `i`'s own at page-aligned `va`
    /// (writable), mapped in the mirror too, unless it has one there: a
    /// frame `munmap` gave back if there is one (zeroed), else a new one.
    fn map_private(&mut self, i: usize, va: u64) -> Result<(), u64> {
        self.map_page(i, va, None)
    }

    /// As [`State::map_private`], but a page of code holding `bytes`
    /// (written here first): executable in the process, not writable.
    fn map_code(&mut self, i: usize, va: u64, bytes: &[u8]) -> Result<(), u64> {
        self.map_page(i, va, Some(bytes))
    }

    fn map_page(&mut self, i: usize, va: u64, code: Option<&[u8]>) -> Result<(), u64> {
        let i = self.mem(i);
        let Some(k) = page_index(va) else { return Err(EFAULT) };
        if self.is_present(i, va) {
            return Ok(());
        }
        let mirror = mirror_va(i, k);
        let slot = page_slot(i, k);
        self.leaf(i, slot)?;
        let p = &mut self.procs[i];
        // A file's page mapped there: its slot is wanted. Only the window's
        // pages can be one (`mapped` covers no far page).
        if k < CHILD_PAGES && bit(&p.mapped, k) {
            let _ = syscall(Syscall::CapDelete, slot, [0; 4]);
            p.mapped[k / 64] &= !(1 << (k % 64));
        }
        let drop_frame = |slot: u64| {
            let _ = syscall(Syscall::CapDelete, slot + 1, [0; 4]);
            let _ = syscall(Syscall::CapDelete, slot, [0; 4]);
            ENOMEM
        };
        if bit(&p.parked, k) {
            // Its own frame from before, still in the mirror.
            p.parked[k / 64] &= !(1 << (k % 64));
            p.nparked -= 1;
            // SAFETY: the frame is mapped here, writable, a whole page at
            // `mirror`; the process has it nowhere (munmap took it away)
            // and waits on this server meanwhile.
            unsafe { core::ptr::write_bytes(mirror as *mut u8, 0, PAGE as usize) };
        } else if p.nparked > 0 {
            // A frame another page gave back, moved to this page's slot.
            let w = p.parked.iter().position(|&w| w != 0).ok_or(ENOMEM)?;
            let j = w * 64 + p.parked[w].trailing_zeros() as usize;
            let from = page_slot(i, j);
            sys(Syscall::CapMint, from, [slot, ALL, 0, 0]).map_err(|_| ENOMEM)?;
            let _ = syscall(Syscall::FrameUnmap, from + 1, [0; 4]);
            let _ = syscall(Syscall::CapDelete, from + 1, [0; 4]);
            let _ = syscall(Syscall::CapDelete, from, [0; 4]);
            p.parked[w] &= !(1 << (j % 64));
            p.nparked -= 1;
            sys(Syscall::CapMint, slot, [slot + 1, ALL, 0, 0]).map_err(|_| drop_frame(slot))?;
            sys(Syscall::FrameMap, slot + 1, [mirror, 1, 0, 0]).map_err(|_| drop_frame(slot))?;
            // SAFETY: as above, just mapped at `mirror`.
            unsafe { core::ptr::write_bytes(mirror as *mut u8, 0, PAGE as usize) };
        } else {
            self.retype(i, ObjectType::Frame, 0, slot)?;
            sys(Syscall::CapMint, slot, [slot + 1, ALL, 0, 0]).map_err(|_| drop_frame(slot))?;
            sys(Syscall::FrameMap, slot + 1, [mirror, 1, 0, 0]).map_err(|_| drop_frame(slot))?;
        }
        if let Some(bytes) = code {
            let len = bytes.len().min(PAGE as usize);
            // SAFETY: the page is mapped here, writable, at `mirror`, and
            // not yet in the process.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), mirror as *mut u8, len) };
        }
        let flags = if code.is_some() { MAP_EXEC } else { MAP_WRITE };
        let p = &mut self.procs[i];
        if sys(Syscall::FrameMapInto, slot, [va, flags, space_slot(i), 0]).is_err() {
            // Kept for another try.
            p.parked[k / 64] |= 1 << (k % 64);
            p.nparked += 1;
            return Err(ENOMEM);
        }
        p.present[k / 64] |= 1 << (k % 64);
        if code.is_some() {
            p.code[k / 64] |= 1 << (k % 64);
        }
        Ok(())
    }

    /// `munmap` of process `i`'s own page at `va`, if it has one there:
    /// unmapped from it, its frame kept (in the mirror still) to be used
    /// again ([`State::map_private`]).
    fn unmap_private(&mut self, i: usize, va: u64) {
        let i = self.mem(i);
        let Some(k) = page_index(va) else { return };
        if bit(&self.procs[i].cow, k) {
            if self.borrows(i, k) {
                // Borrowed: nothing of its own there, and no longer the
                // lender's page either.
                self.procs[i].cow[k / 64] &= !(1 << (k % 64));
                return;
            }
            // Lent: the borrowers' copies made first, as the frame may be
            // used again for another page.
            self.own(i, k);
        }
        if !self.is_present(i, va) {
            return;
        }
        let p = &mut self.procs[i];
        let _ = syscall(Syscall::FrameUnmap, page_slot(i, k), [0; 4]);
        p.parked[k / 64] |= 1 << (k % 64);
        p.nparked += 1;
        p.present[k / 64] &= !(1 << (k % 64));
        p.code[k / 64] &= !(1 << (k % 64));
    }

    /// Whether process `i` (its memory's) borrows page `k` ([`Proc::cow`]).
    fn borrows(&self, i: usize, k: usize) -> bool {
        self.procs[i].lender != 0 && bit(&self.procs[i].cow, k)
    }

    /// Process `i`'s page `k`, shared since a `fork` ([`Proc::cow`]),
    /// made its alone and writable: if it borrows it, a page of its own
    /// with the lender's bytes; if it lends it, each borrower's made so
    /// first, then the page remapped writable. Whether it is (a copy
    /// needs memory).
    fn own(&mut self, i: usize, k: usize) -> bool {
        if !bit(&self.procs[i].cow, k) {
            return true;
        }
        let va = index_va(k);
        if self.procs[i].lender != 0 {
            // The lender has not written the page since the fork (that
            // would have made this copy first), and still has it.
            // Still borrowed if there is no memory for it (a fault there
            // then ends it, said to be for want of memory).
            let l = self.procs[i].lender as usize - 1;
            if self.map_private(i, va).is_err() {
                return false;
            }
            // SAFETY: both pages are mapped whole in the mirror, the new
            // one writable; they are not the same page.
            unsafe { core::ptr::copy_nonoverlapping(mirror_va(l, k) as *const u8, mirror_va(i, k) as *mut u8, PAGE as usize) };
            self.procs[i].cow[k / 64] &= !(1 << (k % 64));
            return true;
        }
        for c in 0..MAX_PROCS {
            if self.procs[c].used && self.procs[c].lender as usize == i + 1 && bit(&self.procs[c].cow, k) && !self.own(c, k) {
                return false;
            }
        }
        let slot = page_slot(i, k);
        let _ = syscall(Syscall::FrameUnmap, slot, [0; 4]);
        if sys(Syscall::FrameMapInto, slot, [va, MAP_WRITE, space_slot(i), 0]).is_err() {
            return false;
        }
        self.procs[i].cow[k / 64] &= !(1 << (k % 64));
        true
    }

    /// Process `i`'s memory about to go: each page it lends made each
    /// borrower's own, and what it borrows forgotten.
    fn end_sharing(&mut self, i: usize) {
        if self.procs[i].lender == 0 {
            for c in 0..MAX_PROCS {
                if !self.procs[c].used || self.procs[c].lender as usize != i + 1 {
                    continue;
                }
                for w in 0..PAGES / 64 {
                    let mut m = self.procs[c].cow[w];
                    while m != 0 {
                        // Out of memory, the page is gone from it: a touch
                        // there then ends it, as running out would.
                        self.own(c, w * 64 + m.trailing_zeros() as usize);
                        m &= m - 1;
                    }
                }
                self.procs[c].cow = [0; PAGES / 64];
                self.procs[c].lender = 0;
            }
        }
        self.procs[i].cow = [0; PAGES / 64];
        self.procs[i].lender = 0;
    }

    /// Process `m`'s page `k` (one of its own, not code) lent to process
    /// `c`, just made by `fork`: read-only in `m` until it writes, and in
    /// `c` nothing until it touches it ([`State::own`]).
    fn lend(&mut self, m: usize, c: usize, k: usize) -> Result<(), u64> {
        if !bit(&self.procs[m].cow, k) {
            let slot = page_slot(m, k);
            let _ = syscall(Syscall::FrameUnmap, slot, [0; 4]);
            sys(Syscall::FrameMapInto, slot, [index_va(k), 0, space_slot(m), 0]).map_err(|_| ENOMEM)?;
            self.procs[m].cow[k / 64] |= 1 << (k % 64);
        }
        self.procs[c].cow[k / 64] |= 1 << (k % 64);
        Ok(())
    }

    /// Whether process `i`'s fault at `va` is on a page shared since a
    /// `fork`, now made its own to be tried again: any touch of one it
    /// borrows, or a write (x86-64's error `code`, which the kernel gives
    /// on aarch64 too: bit 0 a present page, bit 1 a write) to one it
    /// lends.
    fn cow_fault(&mut self, i: usize, va: u64, code: u64) -> bool {
        let i = self.mem(i);
        let Some(k) = page_index(va).filter(|&k| bit(&self.procs[i].cow, k)) else {
            return false;
        };
        (self.procs[i].lender != 0 || code & 3 == 3) && self.own(i, k)
    }

    /// Whether process `i`'s own page at `va` is mapped for the access
    /// that faulted there (x86-64's error `code`: bit 1 a write, bit 4 an
    /// instruction fetch): code to read and run, a lent page to read, any
    /// other to read and write. The fault is then out of date, from before
    /// another of its threads had the page made or remapped, and is tried
    /// again however often the thread faulted there before.
    fn allows(&self, i: usize, va: u64, code: u64) -> bool {
        let i = self.mem(i);
        let Some(k) = page_index(va).filter(|_| self.is_present(i, va & !(PAGE - 1))) else {
            return false;
        };
        let (fetch, write) = (code & 1 << 4 != 0, code & 1 << 1 != 0);
        let exec = self.is_code(i, va);
        (!fetch || exec) && (!write || !exec && !bit(&self.procs[i].cow, k))
    }

    /// Whether process `i` has anything at page `va`: a page of its own, a
    /// reserved one, a bundle file's, or a library's span.
    fn taken(&self, i: usize, va: u64) -> bool {
        let i = self.mem(i);
        let p = &self.procs[i];
        self.is_present(i, va)
            || self.is_reserved(i, va)
            || page_index(va).is_some_and(|k| bit(&p.cow, k))
            || p.shared[..p.nshared].iter().any(|s| (s.start..s.end).contains(&va))
            || p.libs[..p.nlibs].iter().any(|&(s, e, _)| (s..e).contains(&va))
    }

    /// Where `mmap` puts `len` bytes (page-aligned) in process `i`: the
    /// lowest place in the mapping area with nothing there, and a free
    /// page after it (a guard). So space `munmap` gave back is used again.
    fn place(&self, i: usize, len: u64) -> Result<u64, u64> {
        let limit = STACK_TOP - STACK_PAGES * PAGE;
        let mut at = MMAP_BASE;
        let mut va = MMAP_BASE;
        while va < limit {
            if self.taken(i, va) {
                at = va + PAGE;
            } else if va + PAGE - at >= len + PAGE {
                return Ok(at);
            }
            va += PAGE;
        }
        Err(ENOMEM)
    }

    /// Maps the bundle file's page in `file_slot` at `va` in process `i`
    /// (read-only, or executable).
    fn map_shared(&mut self, i: usize, va: u64, file_slot: u64, flags: u64) -> Result<(), u64> {
        let i = self.mem(i);
        let k = ((va - CHILD) / PAGE) as usize;
        let slot = page_slot(i, k);
        self.leaf(i, slot)?;
        let p = &mut self.procs[i];
        if bit(&p.parked, k) {
            // A frame given back there: its slot is wanted.
            let _ = syscall(Syscall::FrameUnmap, slot + 1, [0; 4]);
            let _ = syscall(Syscall::CapDelete, slot + 1, [0; 4]);
            let _ = syscall(Syscall::CapDelete, slot, [0; 4]);
            p.parked[k / 64] &= !(1 << (k % 64));
            p.nparked -= 1;
        }
        sys(Syscall::CapMint, file_slot, [slot, ALL, 0, 0]).map_err(|_| ENOMEM)?;
        if sys(Syscall::FrameMapInto, slot, [va, flags, space_slot(i), 0]).is_err() {
            let _ = syscall(Syscall::CapDelete, slot, [0; 4]);
            return Err(ENOMEM);
        }
        Ok(())
    }

    /// Maps the page of a shared run at `va` (any address in it) in
    /// process `i`, on its first touch: a run's pages are mapped only as
    /// they are used, so a slot is spent on each page a program touches,
    /// not on each it has (cc1's code alone is some 7000 pages). Whether
    /// it is now mapped (or was, by another of its threads meanwhile) for
    /// the access that faulted (`code` as for [`State::allows`]): any may
    /// be read, however often it is evicted from the page cache.
    fn take_shared(&mut self, i: usize, va: u64, code: u64) -> bool {
        let i = self.mem(i);
        let page = va & !(PAGE - 1);
        if !(CHILD..CHILD_END).contains(&page) || self.is_present(i, page) {
            return false;
        }
        let k = ((page - CHILD) / PAGE) as usize;
        let mapped = bit(&self.procs[i].mapped, k);
        let Some(s) = self.run(i, page) else { return false };
        let (fetch, write) = (code & 1 << 4 != 0, code & 1 << 1 != 0);
        if fetch && s.flags & MAP_EXEC == 0 || write && s.flags & MAP_WRITE == 0 {
            return false;
        }
        if s.file == 0 {
            if mapped {
                return true;
            }
            if self.map_shared(i, page, s.slot + (page - s.start) / PAGE, s.flags).is_err() {
                return false;
            }
            self.procs[i].mapped[k / 64] |= 1 << (k % 64);
            return true;
        }
        // A disk file's page, from the cache. Its slot's leaf first: making
        // it may take a block from the cache, which takes its pages.
        if self.leaf(i, page_slot(i, k)).is_err() {
            return false;
        }
        let fpage = s.fpage + (page - s.start) / PAGE;
        let Some(c) = self.cache_page(s.file, fpage) else {
            // No room in the cache: a page of its own holding the bytes.
            let mut buf = [0u8; PAGE as usize];
            let mut n = 0;
            while let Ok(got @ 1..) = remote::read(s.file, fpage * PAGE + n as u64, &mut buf[n..]) {
                n += got;
            }
            return if s.flags & MAP_EXEC != 0 {
                self.map_code(i, page, &buf).is_ok()
            } else {
                self.map_private(i, page).is_ok() && self.copy_out(i, page, &buf)
            };
        };
        let frame = CACHE_SLOTS + c as u64;
        if mapped {
            // There already (another thread mapped it meanwhile), unless
            // its block was given back, taking the copy with it: then
            // mapped again.
            let slot = page_slot(i, k);
            if let Err(e) = sys(Syscall::CapMint, frame, [slot, ALL, 0, 0]) {
                return e == Error::SlotOccupied.code();
            }
            if sys(Syscall::FrameMapInto, slot, [page, s.flags, space_slot(i), 0]).is_err() {
                let _ = syscall(Syscall::CapDelete, slot, [0; 4]);
                return false;
            }
        } else {
            if self.map_shared(i, page, frame, s.flags).is_err() {
                return false;
            }
            self.procs[i].mapped[k / 64] |= 1 << (k % 64);
        }
        self.cache.maps += 1;
        true
    }

    /// Loads an image (the file whose pages are in slots from
    /// `file_slot`) in process `i`: a position-independent one at `base`, a
    /// fixed-address program where it is linked (as the program, below the
    /// mapping area, only). (entry, program headers' address, their count,
    /// the image's end). Pages that are written get a copy; the rest are
    /// the file's own, shared; or, for a file of the tree, every page is
    /// read from the file into one of its own, code into pages of code
    /// ([`State::map_code`]).
    fn load(&mut self, i: usize, src: Src, base: u64) -> Result<(u64, u64, u64, u64), &'static str> {
        let i = self.mem(i);
        let elf = src.elf().map_err(|_| "not an ELF executable")?;
        if elf.machine != MACHINE {
            return Err("not for this machine");
        }
        let (base, limit) = match (elf.pie, base) {
            (true, _) => (base, CHILD_END),
            (false, PROGRAM_BASE) => (0, MMAP_BASE),
            (false, _) => return Err("a fixed-address library or interpreter"),
        };
        let (phoff, phnum) = elf.program_headers();
        let mut phdr = base + phoff;
        let mut end = 0;
        // A file of the disk's: its code and read-only data shared from
        // the page cache, as the file's own pages; unless segments share
        // a page (a linker that packs them), when each page is a copy.
        let cached = match src {
            Src::Tree { ino, .. } => {
                let mut seen = [(0u64, 0u64); 16];
                let mut n = 0;
                let mut packed = false;
                for seg in elf.segments().flatten().filter(|s| s.mem_size != 0) {
                    let (lo, hi) = (seg.vaddr & !(PAGE - 1), (seg.vaddr + seg.mem_size).next_multiple_of(PAGE));
                    packed |= n == seen.len() || seen[..n].iter().any(|&(a, b)| lo < b && a < hi);
                    if n < seen.len() {
                        seen[n] = (lo, hi);
                        n += 1;
                    }
                }
                self.fs.handle(ino).filter(|_| !packed)
            }
            Src::Bundle { .. } => None,
        };
        for seg in elf.segments() {
            let seg = seg.map_err(|_| "a bad segment")?;
            if seg.mem_size == 0 {
                continue;
            }
            let (lo, hi) = (seg.vaddr & !(PAGE - 1), (seg.vaddr + seg.mem_size).next_multiple_of(PAGE));
            if base + lo < CHILD || hi.checked_add(base).is_none_or(|h| h > limit) {
                return Err("a segment outside the process's space");
            }
            // The program headers' address: where the segment holding
            // them puts them (in a position-independent image, at their
            // offset).
            if (seg.file_offset..seg.file_offset + seg.file_size).contains(&phoff) {
                phdr = base + seg.vaddr + (phoff - seg.file_offset);
            }
            end = end.max(hi);
            let (image, file_slot) = match src {
                Src::Bundle { bytes, slot } => (bytes, slot),
                Src::Tree { ino, .. } => {
                    if seg.executable && seg.writable {
                        return Err("an unsupported segment layout");
                    }
                    let p = &self.procs[i];
                    let shareable = !seg.writable && seg.vaddr % PAGE == seg.file_offset % PAGE && seg.mem_size <= seg.file_size;
                    match cached.filter(|_| shareable && p.nshared + RUN_SPARE < p.shared.len()) {
                        Some(file) => {
                            let run = Shared {
                                start: base + lo,
                                end: base + hi,
                                ptr: 0,
                                slot: 0,
                                flags: if seg.executable { MAP_EXEC } else { 0 },
                                file,
                                fpage: (seg.file_offset - (seg.vaddr - lo)) / PAGE,
                            };
                            let p = &mut self.procs[i];
                            if !p.shared[..p.nshared].iter().any(|s| s.start == run.start) {
                                for page in (run.start..run.end).step_by(PAGE as usize) {
                                    self.set_reserved(i, page, false);
                                    self.unmap_private(i, page);
                                }
                                let p = &mut self.procs[i];
                                p.shared[p.nshared] = run;
                                p.nshared += 1;
                            }
                        }
                        None => self.load_pages(i, ino, &seg, base, lo, hi)?,
                    }
                    continue;
                }
            };
            if seg.writable {
                for page in (lo..hi).step_by(PAGE as usize) {
                    self.map_private(i, base + page).map_err(|_| "out of memory")?;
                }
                if !self.copy_out(i, base + seg.vaddr, elf.file_bytes(&seg)) {
                    return Err("out of memory");
                }
                continue;
            }
            if seg.executable && seg.writable {
                return Err("an unsupported segment layout");
            }
            if seg.vaddr % PAGE != seg.file_offset % PAGE {
                return Err("an unsupported segment layout");
            }
            let first_page = (seg.file_offset - (seg.vaddr - lo)) / PAGE;
            let run = Shared {
                start: base + lo,
                end: base + hi,
                ptr: image.as_ptr() as u64 + first_page * PAGE,
                slot: file_slot + first_page,
                flags: if seg.executable { MAP_EXEC } else { 0 },
                file: 0,
                fpage: 0,
            };
            if (first_page + (hi - lo) / PAGE) * PAGE > image.len() as u64 {
                return Err("a segment past the file's end");
            }
            let p = &mut self.procs[i];
            if !p.shared[..p.nshared].iter().any(|s| s.start == run.start) {
                if p.nshared == p.shared.len() {
                    return Err("too many segments");
                }
                p.shared[p.nshared] = run;
                p.nshared += 1;
            }
        }
        Ok((base + elf.entry, phdr, phnum as u64, base + end))
    }

    /// Segment `seg`'s pages [`lo`, `hi`) of a program in file `ino` of
    /// the tree, each read from the file (zeros past its bytes) into a
    /// page of process `i`'s own at `base` on.
    fn load_pages(&mut self, i: usize, ino: u16, seg: &Segment, base: u64, lo: u64, hi: u64) -> Result<(), &'static str> {
        let i = self.mem(i);
        for page in (lo..hi).step_by(PAGE as usize) {
            let mut buf = [0u8; PAGE as usize];
            let (from, to) = (page.max(seg.vaddr), (page + PAGE).min(seg.vaddr + seg.file_size));
            let mut at = from;
            while at < to {
                let got = self.fs.read(ino, seg.file_offset + (at - seg.vaddr), &mut buf[(at - page) as usize..(to - page) as usize]);
                if got == 0 {
                    return Err("the file is cut short");
                }
                at += got as u64;
            }
            if self.is_present(i, base + page) {
                // A page an earlier segment has too (a linker that packs
                // them, as tcc does on AArch64): this one's bytes and zeros
                // written into it, the rest kept.
                let end = (page + PAGE).min(seg.vaddr + seg.mem_size);
                let mirror = page_index(base + page).map_or(0, |k| mirror_va(i, k));
                let at = (from - page) as usize;
                // SAFETY: the page is mapped here, writable, at `mirror`;
                // [at, end - page) is within it.
                unsafe { core::ptr::copy_nonoverlapping(buf[at..].as_ptr(), (mirror as *mut u8).add(at), (end - from) as usize) };
                continue;
            }
            let made = if seg.executable {
                self.map_code(i, base + page, &buf)
            } else {
                self.map_private(i, base + page).map(|_| {
                    self.copy_out(i, base + page, &buf);
                })
            };
            made.map_err(|_| "out of memory")?;
        }
        Ok(())
    }

    // ---- processes ---------------------------------------------------

    fn new_proc(&mut self, ppid: u32) -> Option<usize> {
        let i = self.procs.iter().position(|p| !p.used)?;
        let pid = self.next_pid;
        self.next_pid += 1;
        let p = &mut self.procs[i];
        p.used = true;
        p.zombie = false;
        p.pid = pid;
        p.ppid = ppid;
        p.status = 0;
        p.stopped = false;
        p.report = Report::None;
        p.vfork = false;
        p.mem = i as u8;
        p.cursor = 0;
        p.cwd = ROOT;
        p.exe_len = 0;
        p.fds = [0; MAX_FDS];
        p.cloexec = 0;
        p.present = [0; PAGES / 64];
        p.reserved = [0; PAGES / 64];
        p.code = [0; PAGES / 64];
        p.cow = [0; PAGES / 64];
        p.lender = 0;
        p.mapped = [0; CHILD_PAGES / 64];
        p.parked = [0; PAGES / 64];
        p.far = [0; FAR_SEGMENTS];
        p.nparked = 0;
        (p.alarm, p.alarm_every) = (0, 0);
        p.njit = 0;
        (p.pgid, p.sid) = (pid, pid);
        p.pending = 0;
        p.actions = [Action { handler: 0, flags: 0, restorer: 0, mask: 0 }; 64];
        Some(i)
    }

    /// A new task in process `i` (its thread made later), with its
    /// own id, or `tid` if given.
    fn new_task(&mut self, i: usize, tid: Option<u32>) -> Option<usize> {
        let t = self.tasks.iter().position(|t| !t.used)?;
        let tid = tid.unwrap_or_else(|| {
            self.next_pid += 1;
            self.next_pid - 1
        });
        self.tasks[t] = Task {
            used: true,
            proc: i as u8,
            tid,
            thread: 0,
            fault: 0,
            blocked: Blocked::None,
            place: 0,
            pc: 0,
            pending: 0,
            mask: 0,
            saved_mask: 0,
            suspended: false,
            frozen: false,
            clear_tid: 0,
        };
        Some(t)
    }

    /// Makes process `i`'s address space, and task `t`'s thread and fault
    /// endpoint, at the start of the process's slots.
    fn make_space(&mut self, i: usize, t: usize) -> Result<(), &'static str> {
        let b = space_slot(i);
        self.leaf(i, b).map_err(|_| "no room for an address space")?;
        // Room for its page tables, paid for now: 511 of them, enough for
        // all but a few MiB of its 1 GiB window touched (each leaf table
        // maps 2 MiB). 127 (512 KiB) held a process to some 250 MiB.
        self.retype(i, ObjectType::AddressSpace, SPACE_BITS, b).map_err(|_| "no address space")?;
        self.procs[i].cursor = 1;
        self.make_thread(t).map_err(|_| "no thread")
    }

    /// Makes task `t`'s thread and its fault endpoint, in the next slots
    /// of its process's slots.
    fn make_thread(&mut self, t: usize) -> Result<(), u64> {
        let i = self.tasks[t].proc as usize;
        let p = &mut self.procs[i];
        if p.cursor + 2 > MISC_SPAN {
            return Err(ENOMEM);
        }
        let s = misc_base(i) + p.cursor;
        p.cursor += 2;
        self.leaf(i, s).and_then(|()| self.leaf(i, s + 1)).map_err(|_| EAGAIN)?;
        self.retype(i, ObjectType::Thread, 0, s).map_err(|_| EAGAIN)?;
        sys(Syscall::CapMint, EP, [s + 1, WRITE_RIGHT, t as u64 + 1, 0]).map_err(|_| EAGAIN)?;
        (self.tasks[t].thread, self.tasks[t].fault) = (s, s + 1);
        Ok(())
    }

    /// Readies task `t`'s thread: at `entry` with stack `top`, or with
    /// another task's registers (`fork`, `clone`). Not yet started.
    fn configure(&mut self, t: usize, entry: u64, top: u64, from: Option<usize>) -> Result<(), &'static str> {
        let (th, i) = (self.tasks[t].thread, self.mem(self.tasks[t].proc as usize));
        let made = |r: Result<[u64; 4], u64>, what| r.map(drop).map_err(|_| what);
        made(sys(Syscall::ThreadSetVSpace, th, [space_slot(i), 0, 0, 0]), "set address space")?;
        made(sys(Syscall::ThreadConfigure, th, [entry, top, 0, 5]), "configure the thread")?;
        made(sys(Syscall::ThreadSetFaultHandler, th, [self.tasks[t].fault, 0, 0, 0]), "set fault handler")?;
        made(sys(Syscall::ThreadRegisters, th, [REGS_FOREIGN, 1, 0, 0]), "make the thread foreign")?;
        if let Some(f) = from {
            made(sys(Syscall::ThreadRegisters, th, [REGS_FORK_FROM, self.tasks[f].thread, 0, 0]), "copy registers")?;
        }
        Ok(())
    }

    /// The tasks of process `i`.
    fn tasks_of(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        (0..MAX_TASKS).filter(move |&t| self.tasks[t].used && self.tasks[t].proc as usize == i)
    }

    /// Destroys process `i`'s address space, thread and pages (its own,
    /// not memory it borrows). A `vfork` child still borrowing them is
    /// killed first, as it has nothing left to run in.
    fn unmake_space(&mut self, i: usize) {
        for c in 0..MAX_PROCS {
            if c != i && self.procs[c].used && !self.procs[c].zombie && self.mem(c) == i {
                self.exit(c, signal::SIGKILL);
            }
        }
        // Pages it lends: each borrower's made its own (they go with its
        // blocks), and pages it borrows given back.
        self.end_sharing(i);
        // Files' pages mapped (minted from this server's), then its
        // address space and threads; its frames and leaves go with its
        // blocks.
        for w in 0..CHILD_PAGES / 64 {
            let mut m = self.procs[i].mapped[w];
            while m != 0 {
                let k = w * 64 + m.trailing_zeros() as usize;
                let _ = syscall(Syscall::CapDelete, page_slot(i, k), [0; 4]);
                m &= m - 1;
            }
        }
        for s in misc_base(i)..misc_base(i) + self.procs[i].cursor {
            let _ = syscall(Syscall::CapDelete, s, [0; 4]);
        }
        let _ = syscall(Syscall::CapRevoke, block_slot(i), [0; 4]);
        for k in 0..SPARES {
            if self.spare_owner[k] as usize == i + 1 {
                let _ = syscall(Syscall::CapRevoke, SPARE_BLOCKS + k as u64, [0; 4]);
                self.spare_owner[k] = 0;
            }
        }
        self.forget_leaves(misc_base(i), MISC_SPAN);
        self.forget_leaves(page_slot(i, 0), PAGE_SLOTS);
        let p = &mut self.procs[i];
        p.cursor = 0;
        p.present = [0; PAGES / 64];
        p.reserved = [0; PAGES / 64];
        p.code = [0; PAGES / 64];
        p.cow = [0; PAGES / 64];
        p.lender = 0;
        p.mapped = [0; CHILD_PAGES / 64];
        p.parked = [0; PAGES / 64];
        p.far = [0; FAR_SEGMENTS];
        p.nparked = 0;
    }

    /// Runs bundle file `image` (a program) as task `t`'s process, its
    /// address space made afresh, with `argv` and `envp`, and the
    /// interpreter the program names, if it names one.
    fn exec(&mut self, t: usize, image: Prog, execfn: &[u8]) -> Result<(), &'static str> {
        let i = self.tasks[t].proc as usize;
        // Its path from the root, links followed, for `/proc/self/exe`.
        let mut exe = [0u8; EXE_MAX];
        let n = self.fs.resolve(self.procs[i].cwd, execfn, true).map_or(0, |ino| self.path_of(ino, &mut exe));
        (self.procs[i].exe, self.procs[i].exe_len) = (exe, n as u8);
        self.make_space(i, t)?;
        let tramp = self.trampoline;
        let p = &mut self.procs[i];
        (p.shared[0], p.nshared, p.nlibs, p.njit) = (tramp, 1, 0, 0);
        let src = match image {
            Prog::Image(k) => Src::Bundle { bytes: self.images[k].bytes, slot: self.images[k].slot },
            // SAFETY: the file's first bytes, read into the buffer at
            // EXEC_VA, which nothing else uses until the next exec.
            Prog::File { ino, len, head } => Src::Tree { head: unsafe { core::slice::from_raw_parts(EXEC_VA as *const u8, head) }, ino, len },
        };
        let (entry, phdr, phnum, end) = self.load(i, src, PROGRAM_BASE)?;
        let (start, interp_base) = match src.elf().ok().and_then(|e| e.interpreter()) {
            Some(path) => {
                let ino = self.fs.resolve(ROOT, path, true).map_err(|_| "its interpreter is missing")?;
                let k = self.fs.image(ino).ok_or("its interpreter is not a program")?;
                let Img { bytes, slot } = self.images[k];
                (self.load(i, Src::Bundle { bytes, slot }, INTERP_BASE)?.0, INTERP_BASE)
            }
            None => (entry, 0),
        };
        for p in 1..=STACK_PAGES {
            self.set_reserved(i, STACK_TOP - p * PAGE, true);
        }
        let p = &mut self.procs[i];
        p.brk_start = end + PAGE;
        p.brk = p.brk_start;

        // The stack Linux gives a new program: strings at the top, then
        // the auxiliary vector, environment and argument pointers, argc.
        let mut top = STACK_TOP;
        let mut argp = [0u64; MAX_STRS];
        let mut envp_at = [0u64; MAX_STRS];
        let mut s = [0u8; MAX_STR];
        let (nargs, nenv) = (self.exec_args.n, self.exec_env.n);
        // The arguments and environment, each copied a piece at a time
        // (one may be longer than a piece: a shell script given with
        // `sh -c`, say).
        for (env, n) in [(false, nargs), (true, nenv)] {
            for k in 0..n {
                let len = if env { self.exec_env.get(k) } else { self.exec_args.get(k) }.len();
                top -= len as u64 + 1;
                for at in (0..len).step_by(MAX_STR) {
                    let m = (len - at).min(MAX_STR);
                    s[..m].copy_from_slice(&if env { self.exec_env.get(k) } else { self.exec_args.get(k) }[at..at + m]);
                    if !self.copy_out(i, top + at as u64, &s[..m]) {
                        return Err("stack");
                    }
                }
                if !self.copy_out(i, top + len as u64, &[0]) {
                    return Err("stack");
                }
                if env { envp_at[k] = top } else { argp[k] = top }
            }
        }
        let mut push_str = |st: &mut State, s: &[u8]| -> Result<u64, &'static str> {
            top -= s.len() as u64 + 1;
            if st.copy_out(i, top, s) && st.copy_out(i, top + s.len() as u64, &[0]) { Ok(top) } else { Err("stack") }
        };
        let execfn = push_str(self, execfn)?;
        let platform = push_str(self, PLATFORM.as_bytes())?;
        let random = push_str(self, &superior_sys::random().unwrap_or([0x5a; 32])[..16])?;
        let aux: [(u64, u64); 17] = [
            (3, phdr),
            (4, 56),
            (5, phnum),
            (6, PAGE),
            (7, interp_base),
            (8, 0),
            (9, entry),
            (11, 0),
            (12, 0),
            (13, 0),
            (14, 0),
            (15, platform),
            (16, 0),
            (17, TICK_HZ),
            (23, 0),
            (25, random),
            (31, execfn),
        ];
        let words = 1 + nargs + 1 + nenv + 1 + 2 * (aux.len() + 1);
        // At argc, on a 16-byte boundary, as Linux starts a program (glibc's
        // dynamic linker relies on it; musl's realigns its stack itself).
        let sp = (top - 8 * words as u64) & !15;
        let mut words = [0u64; 1 + MAX_STRS + 1 + MAX_STRS + 1 + 36];
        let mut n = 0;
        let mut w = |v: u64| {
            words[n] = v;
            n += 1;
        };
        w(nargs as u64);
        argp[..nargs].iter().for_each(|&p| w(p));
        w(0);
        envp_at[..nenv].iter().for_each(|&p| w(p));
        w(0);
        for (k, v) in aux {
            w(k);
            w(v);
        }
        w(0);
        w(0);
        for (k, v) in words[..n].iter().enumerate() {
            if !self.copy_out(i, sp + 8 * k as u64, &v.to_le_bytes()) {
                return Err("stack");
            }
        }
        self.configure(t, start, sp, None)?;
        if cfg!(target_arch = "x86_64") {
            // An x86-64 thread starts as if called, 8 below its stack's
            // top: put the stack pointer (Linux's register 15) at argc,
            // and the entry (16) back.
            let th = self.tasks[t].thread;
            sys(Syscall::ThreadRegisters, th, [REGS_SET, 15, sp, start]).map_err(|_| "set the stack pointer")?;
        }
        sys(Syscall::ThreadResume, self.tasks[t].thread, [0; 4]).map(drop).map_err(|_| "start the thread")
    }

    /// Process `i` ends with wait status `status`: its descriptors are
    /// closed, its address space destroyed, and it waits as a zombie for
    /// its parent (if it has one).
    fn exit(&mut self, i: usize, status: u32) {
        for fd in 0..MAX_FDS {
            self.close(i, fd);
        }
        self.unmake_space(i);
        for t in 0..MAX_TASKS {
            if self.tasks[t].used && self.tasks[t].proc as usize == i {
                self.tasks[t].used = false;
            }
        }
        let pid = self.procs[i].pid;
        for c in 0..MAX_PROCS {
            if self.procs[c].used && self.procs[c].ppid == pid && c != i {
                self.procs[c].ppid = 0;
                if self.procs[c].zombie {
                    self.procs[c].used = false;
                }
            }
        }
        let ppid = self.procs[i].ppid;
        if let Some(parent) = self.procs.iter().position(|q| q.used && !q.zombie && q.pid == ppid) {
            self.post(parent, SIGCHLD);
        }
        let p = &mut self.procs[i];
        p.zombie = true;
        p.stopped = false;
        p.status = status;
        if p.ppid == 0 {
            p.used = false;
            if self.top_status.is_none() && pid == self.first_pid() {
                self.top_status = Some(status);
            }
        }
    }

    /// Task `t` ends (`exit`): its thread is destroyed, and the word
    /// `clear_tid` names is cleared and its futex woken, for `pthread_join`.
    /// The last thread's end is its process's, with wait status `status`.
    fn exit_thread(&mut self, t: usize, status: u32) {
        let i = self.tasks[t].proc as usize;
        if self.tasks_of(i).count() == 1 {
            return self.exit(i, status);
        }
        let task = &mut self.tasks[t];
        task.used = false;
        let (clear, th, fault) = (task.clear_tid, task.thread, task.fault);
        let _ = syscall(Syscall::CapDelete, th, [0; 4]);
        let _ = syscall(Syscall::CapDelete, fault, [0; 4]);
        if clear != 0 && self.copy_out(i, clear, &0u32.to_le_bytes()) {
            futex_wake(self, i, clear, 1, None);
        }
    }

    fn first_pid(&self) -> u32 {
        RUN_PID.load(core::sync::atomic::Ordering::Relaxed)
    }

    // ---- descriptors -------------------------------------------------

    fn file(&self, i: usize, fd: u64) -> Option<usize> {
        let f = *self.procs[i].fds.get(fd as usize)?;
        (f != 0).then(|| f as usize - 1)
    }

    fn new_file(&mut self, kind: FileKind, ino: u16, pipe: u8, flags: u32) -> Option<usize> {
        let f = self.files.iter().position(|f| f.kind == FileKind::Closed)?;
        self.files[f] = Open { kind, refs: 1, ino, pipe, flags, off: 0 };
        Some(f)
    }

    /// The lowest free descriptor from `min`, given open file `f`.
    fn new_fd(&mut self, i: usize, f: usize, min: u64, cloexec: bool) -> Result<u64, u64> {
        let p = &mut self.procs[i];
        let fd = (min as usize..MAX_FDS).find(|&d| p.fds[d] == 0).ok_or(EMFILE)?;
        p.fds[fd] = f as u8 + 1;
        p.cloexec = if cloexec { p.cloexec | 1 << fd } else { p.cloexec & !(1 << fd) };
        Ok(fd as u64)
    }

    /// Whether a process maps memory file `k`'s pages.
    fn shm_mapped(&self, k: usize) -> bool {
        let s = self.shm[k];
        let pages = SHM_SLOTS + s.first as u64..SHM_SLOTS + s.first as u64 + s.pages as u64;
        self.procs.iter().any(|p| p.used && !p.zombie && p.shared[..p.nshared].iter().any(|r| pages.contains(&r.slot)))
    }

    /// Gives back the pages of memory files closed and no longer mapped.
    fn shm_sweep(&mut self) {
        for k in 0..MAX_SHM {
            if self.shm[k].used && self.shm[k].opens == 0 && !self.shm_mapped(k) {
                let s = self.shm[k];
                self.shm_take(s.first as u64, s.pages as u64, false);
                self.shm[k].used = false;
            }
        }
    }

    /// Marks shared pages [first, first + n) taken or free.
    fn shm_take(&mut self, first: u64, n: u64, taken: bool) {
        for p in first..first + n {
            let (w, b) = ((p / 64) as usize, p % 64);
            self.shm_used[w] = if taken { self.shm_used[w] | 1 << b } else { self.shm_used[w] & !(1 << b) };
        }
    }

    fn shm_free(&self, first: u64, n: u64) -> bool {
        first + n <= SHM_PAGES && (first..first + n).all(|p| self.shm_used[(p / 64) as usize] & 1 << (p % 64) == 0)
    }

    /// Memory file `k`'s bytes from `off`, at most `n`, up to its size.
    fn shm_bytes(&self, k: usize, off: u64, n: usize) -> &[u8] {
        let s = self.shm[k];
        let n = (n as u64).min(s.size.saturating_sub(off)) as usize;
        // SAFETY: the file's pages, mapped here for this server's life;
        // [off, off + n) lies within its size, so within them.
        unsafe { core::slice::from_raw_parts((SHM_VA + s.first as u64 * PAGE + off) as *const u8, n) }
    }

    /// `ftruncate` of memory file `k`: what is cut off reads as zeros
    /// if it grows again. It grows in place, or, while no process maps
    /// it, moves to pages with room.
    fn shm_resize(&mut self, k: usize, size: u64) -> Result<(), u64> {
        const EFBIG: u64 = 27;
        let s = self.shm[k];
        let base = SHM_VA + s.first as u64 * PAGE;
        let zero = |from: u64, to: u64| {
            // SAFETY: shared pages, mapped here for this server's life.
            unsafe { core::ptr::write_bytes((SHM_VA + from) as *mut u8, 0, (to - from) as usize) }
        };
        if size > SHM_PAGES * PAGE {
            return Err(EFBIG);
        }
        let need = size.div_ceil(PAGE);
        let have = s.pages as u64;
        if size < s.size {
            zero(base - SHM_VA + size, base - SHM_VA + s.size);
        }
        if need > have {
            let first = s.first as u64;
            if have > 0 && self.shm_free(first + have, need - have) {
                self.shm_take(first + have, need - have, true);
            } else {
                if have > 0 && self.shm_mapped(k) {
                    return Err(ENOMEM);
                }
                self.shm_sweep();
                let to = (0..SHM_PAGES).find(|&p| self.shm_free(p, need)).ok_or(ENOMEM)?;
                self.shm_take(to, need, true);
                if have > 0 {
                    // SAFETY: two runs of shared pages, apart (the new one
                    // was free), mapped here.
                    unsafe { core::ptr::copy_nonoverlapping(base as *const u8, (SHM_VA + to * PAGE) as *mut u8, s.size as usize) };
                    self.shm_take(first, have, false);
                }
                self.shm[k].first = to as u16;
            }
            let first = self.shm[k].first as u64;
            zero((first + have) * PAGE, (first + need) * PAGE);
            if have == 0 || self.shm[k].first != s.first {
                zero(first * PAGE + s.size, (first + have) * PAGE);
            }
            self.shm[k].pages = need as u16;
        }
        self.shm[k].size = size;
        Ok(())
    }

    /// The framebuffer's window, made (and its pages lent) the first time.
    fn fb(&mut self) -> Result<u64, u64> {
        if !self.fb_pages {
            return Err(ENODEV);
        }
        if self.fb_window != 0 {
            return Ok(self.fb_window - 1);
        }
        let ok = |m: Option<[u64; 4]>| m.filter(|m| m[0] == 0);
        let n = ok(fb_call(window::create(FB_W | FB_H << 16, FB_AT.0 | FB_AT.1 << 16), None)).ok_or(ENODEV)?[1];
        if !(0..FB_PAGES).all(|p| ok(fb_call(window::attach(n, p), Some(FB_SLOTS + p))).is_some()) {
            let _ = fb_call(window::destroy(n), None);
            return Err(ENODEV);
        }
        // Its events (the input devices') signal this server.
        let _ = fb_call(window::listen(n), Some(NTFN_WINDOW));
        self.fb_window = n + 1;
        Ok(n)
    }

    /// Shows the whole framebuffer as it is now; if the compositor
    /// restarted (and lost the window), the window is made again.
    fn fb_show(&mut self) {
        for _ in 0..2 {
            let Ok(n) = self.fb() else { return };
            if fb_call(window::commit(n, FB_W << 32 | FB_H << 48), None).is_some_and(|m| m[0] == 0) {
                if !self.fb_shown {
                    self.fb_shown = true;
                    say!("linux: /dev/fb0 shown: window {n}, {FB_W}x{FB_H} at {},{}", FB_AT.0, FB_AT.1);
                }
                return;
            }
            self.fb_window = 0;
        }
    }

    fn close(&mut self, i: usize, fd: usize) {
        let Some(f) = self.file(i, fd as u64) else { return };
        let fb = self.files[f].kind == FileKind::Node && self.fs.kind(self.files[f].ino) == Kind::Fb;
        self.procs[i].fds[fd] = 0;
        self.procs[i].cloexec &= !(1 << fd);
        self.release(f);
        if fb {
            self.fb_show();
        }
    }

    /// Drops a reference to open file `f` (a descriptor's, or a message's
    /// in flight on a Unix socket), closing it with the last.
    fn release(&mut self, f: usize) {
        let o = &mut self.files[f];
        o.refs -= 1;
        if o.refs == 0 {
            let (kind, k) = (o.kind, o.pipe as usize);
            o.kind = FileKind::Closed;
            match kind {
                FileKind::PipeRead => self.pipes[k].readers -= 1,
                FileKind::PipeWrite => self.pipes[k].writers -= 1,
                FileKind::Socket => sock::close(k),
                FileKind::Epoll => self.epolls[k].used = false,
                FileKind::Unix => self.unix_close(k),
                FileKind::Shm => {
                    self.shm[k].opens = self.shm[k].opens.saturating_sub(1);
                    self.shm_sweep();
                }
                _ => {}
            }
        }
    }

    /// Closes Unix socket `k`: its peer reads to the end of what it has,
    /// then sees the end, and may no longer write; connections it had yet
    /// to accept are closed, and descriptors in flight to it dropped.
    fn unix_close(&mut self, k: usize) {
        let u = &mut self.unix[k];
        let (peer, nback, backlog, nrights) = (u.peer, u.nback as usize, u.backlog, u.nrights);
        let rights = u.rights;
        u.phase = unix::Phase::Free;
        if peer != 0 {
            let p = &mut self.unix[peer as usize - 1];
            (p.peer, p.eof, p.broken) = (0, true, true);
        }
        for &s in &backlog[..nback] {
            self.unix_close(s as usize - 1);
        }
        for r in &rights[..nrights] {
            for &f in &r.files[..r.n as usize] {
                self.release(f as usize);
            }
        }
    }

    /// The directory `dirfd` names for a path relative to it.
    fn dir_of(&self, i: usize, dirfd: u64) -> Result<u16, u64> {
        if dirfd as i32 == AT_FDCWD {
            return Ok(self.procs[i].cwd);
        }
        let f = self.file(i, dirfd).ok_or(EBADF)?;
        let o = &self.files[f];
        if o.kind != FileKind::Node || self.fs.kind(o.ino) != Kind::Dir {
            return Err(ENOTDIR);
        }
        Ok(o.ino)
    }

    // ---- console -----------------------------------------------------

    fn output(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' || self.len == self.line.len() {
                self.flush();
            }
            if b != b'\n' {
                self.line[self.len] = b;
                self.len += 1;
            }
        }
    }

    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        if let Ok(s) = core::str::from_utf8(&self.line[..self.len]) {
            say!("linux: > {s}");
        }
        self.len = 0;
    }
}

static RUN_PID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The Unix time when the uptime was 0, from the kernel's real-time clock
/// the first time it is asked for (0 where there is none). `now` is the
/// uptime in ticks.
fn epoch(now: u64) -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static EPOCH: AtomicU64 = AtomicU64::new(u64::MAX);
    match EPOCH.load(Ordering::Relaxed) {
        u64::MAX => {
            let e = superior_sys::time().map_or(0, |t| t.saturating_sub(now / TICK_HZ));
            EPOCH.store(e, Ordering::Relaxed);
            e
        }
        e => e,
    }
}

/// Linux's `struct stat` for an inode (or a console or pipe: `ino` 0).
fn stat_bytes(mode: u32, ino: u64, size: u64) -> [u8; 144] {
    let mut s = [0u8; 144];
    let mut put = |at: usize, v: &[u8]| s[at..at + v.len()].copy_from_slice(v);
    put(0, &1u64.to_le_bytes());
    put(8, &ino.to_le_bytes());
    if cfg!(target_arch = "x86_64") {
        put(16, &1u64.to_le_bytes());
        put(24, &mode.to_le_bytes());
        put(56, &4096u64.to_le_bytes());
    } else {
        put(16, &mode.to_le_bytes());
        put(20, &1u32.to_le_bytes());
        put(56, &4096u32.to_le_bytes());
    }
    put(48, &size.to_le_bytes());
    put(64, &size.div_ceil(512).to_le_bytes());
    s
}

const STAT_LEN: usize = if cfg!(target_arch = "x86_64") { 144 } else { 128 };

/// A file's mode. Modes are not kept, so a regular file is executable if
/// it is a program (an ELF image, or a script), as tar would have left it
/// (QEMU loads only a file with an execute bit).
fn node_mode(st: &mut State, ino: u16) -> u32 {
    let kind = st.fs.kind(ino);
    let mut head = [0u8; 4];
    let program = kind == Kind::File && st.fs.read(ino, 0, &mut head) == 4 && (head == *b"ELF" || head[..2] == *b"#!");
    if program { 0o100755 } else { mode_of(kind) }
}

fn mode_of(kind: Kind) -> u32 {
    match kind {
        Kind::Dir => 0o40755,
        Kind::File => 0o100644,
        Kind::Symlink => 0o120777,
        Kind::Image => 0o100755,
        Kind::Null => 0o20666,
        Kind::Tty => 0o20620,
        Kind::Fb => 0o20660,
        Kind::Input => 0o20640,
        Kind::Free => 0,
    }
}

/// Does what Linux would for process `i`'s call.
fn answer(st: &mut State, t: usize, call: Sys, a: [u64; 6]) -> Out {
    use Out::Ret;
    let r = |v: Result<u64, u64>| Ret(v.unwrap_or_else(err));
    let i = st.tasks[t].proc as usize;
    match call {
        Sys::Exit => {
            st.exit(i, ((a[0] & 0xff) << 8) as u32);
            Out::Gone
        }
        Sys::ExitThread => {
            st.exit_thread(t, ((a[0] & 0xff) << 8) as u32);
            Out::Gone
        }
        Sys::Gettid => Ret(st.tasks[t].tid as u64),
        Sys::SetTidAddress => {
            st.tasks[t].clear_tid = a[0];
            Ret(st.tasks[t].tid as u64)
        }
        Sys::Futex => futex(st, t, a),
        // The process's other threads may be running on other CPUs: each
        // CPU in its address space passes a barrier (`REGS_BARRIER`), and
        // for the global kind every process's. The global and private
        // expedited kinds (and registering for the latter) are what it
        // offers.
        Sys::Socket
        | Sys::Bind
        | Sys::Listen
        | Sys::Accept
        | Sys::Connect
        | Sys::Sendto
        | Sys::Recvfrom
        | Sys::Sendmsg
        | Sys::Recvmsg
        | Sys::Shutdown
        | Sys::Getsockname
        | Sys::Getpeername
        | Sys::Setsockopt
        | Sys::Getsockopt
        | Sys::Socketpair => net_call(st, i, call, a),
        Sys::Setitimer => r(setitimer(st, i, a[0], a[1], a[2])),
        Sys::Membarrier => match a[0] {
            0 => Ret(0b1_1001),
            1 => {
                for p in 0..MAX_PROCS {
                    if let Some(u) = st.tasks.iter().position(|u| u.used && u.proc as usize == p) {
                        barrier(st.tasks[u].thread);
                    }
                }
                Ret(0)
            }
            8 => {
                barrier(st.tasks[t].thread);
                Ret(0)
            }
            16 => Ret(0),
            _ => Ret(err(EINVAL)),
        },
        Sys::SchedGetaffinity => {
            // Every CPU online: a process's threads run on any of them.
            if a[1] < 8 {
                return Ret(err(EINVAL));
            }
            let mask = (1u64 << superior_sys::cpus().min(64)).wrapping_sub(1);
            r(st.put(i, a[2], &mask.to_le_bytes()).map(|_| 8))
        }
        Sys::Read => read(st, i, a[0], a[1], a[2]),
        Sys::Write => write(st, i, a[0], a[1], a[2]),
        Sys::Writev => writev(st, i, a[0], a[1], a[2]),
        Sys::Readv => readv(st, i, a[0], a[1], a[2]),
        Sys::Openat => r(openat(st, i, a)),
        Sys::Close => {
            if st.file(i, a[0]).is_none() {
                return Ret(err(EBADF));
            }
            st.close(i, a[0] as usize);
            Ret(0)
        }
        Sys::Fstat => r(fstat(st, i, a[0], a[1])),
        Sys::Fstatat => r(fstatat(st, i, a)),
        Sys::Lseek => r(lseek(st, i, a[0], a[1] as i64, a[2])),
        Sys::Pread => r(pread(st, i, a[0], a[1], a[2], a[3])),
        Sys::Getdents64 => r(getdents(st, i, a[0], a[1], a[2])),
        Sys::Ioctl => r(ioctl(st, i, a[0], a[1], a[2])),
        Sys::Sigaction => r(st.sigaction(i, a[0], a[1], a[2])),
        Sys::Sigprocmask => r(st.sigprocmask(t, a[0], a[1], a[2])),
        // Every process at the one priority there is: nice 0 (the call
        // answers 20 - nice), and asking for another changes nothing.
        Sys::Getpriority => Ret(20),
        Sys::Setpriority => Ret(0),
        Sys::Sigpending => {
            let pending = (st.procs[i].pending | st.tasks[t].pending) & st.tasks[t].mask;
            r(st.put(i, a[0], &pending.to_le_bytes()))
        }
        Sys::Sigsuspend => st.sigsuspend(t, Some(a[0])),
        Sys::Pause => st.sigsuspend(t, None),
        Sys::Sigreturn => match st.sigreturn(t) {
            Some((pc, value)) => Out::Resume { pc, value },
            None => {
                st.exit(i, SIGSEGV);
                Out::Gone
            }
        },
        Sys::Kill => r(st.kill(i, a[0] as i32 as i64, a[1])),
        Sys::Tkill if (a[0] as i32) <= 0 || a[1] > 64 => Ret(err(EINVAL)),
        Sys::Tkill => match st.tasks.iter().position(|k| k.used && k.tid as u64 == a[0]) {
            Some(k) => {
                st.post_task(k, a[1] as u32);
                Ret(0)
            }
            None => Ret(err(ESRCH)),
        },
        Sys::Nanosleep => nanosleep(st, i, a[1], a[2]),
        Sys::EpollCreate => r(epoll_create(st, i, a[0])),
        Sys::EpollCtl => r(epoll_ctl(st, i, a[0], a[1], a[2], a[3])),
        Sys::EpollWait => {
            let until = if a[5] == 0 {
                let ms = a[3] as i32;
                if ms < 0 { u64::MAX } else { superior_sys::ticks() + (ms as u64 * TICK_HZ).div_ceil(1000) }
            } else if a[4] == 0 {
                u64::MAX
            } else {
                match (st.word(i, a[4]), st.word(i, a[4] + 8)) {
                    (Some(sec), Some(ns)) => superior_sys::ticks() + sec * TICK_HZ + (ns * TICK_HZ).div_ceil(1_000_000_000),
                    _ => return Ret(err(EFAULT)),
                }
            };
            epoll_wait(st, i, a[0], a[1], a[2], until)
        }
        Sys::Poll => {
            let ms = a[2] as i32;
            let until = if ms < 0 { u64::MAX } else { superior_sys::ticks() + (ms as u64 * TICK_HZ).div_ceil(1000) };
            poll(st, i, a[0], a[1], until)
        }
        Sys::Ppoll => {
            let until = if a[2] == 0 {
                u64::MAX
            } else {
                match (st.word(i, a[2]), st.word(i, a[2] + 8)) {
                    (Some(sec), Some(ns)) => superior_sys::ticks() + sec * TICK_HZ + (ns * TICK_HZ).div_ceil(1_000_000_000),
                    _ => return Ret(err(EFAULT)),
                }
            };
            poll(st, i, a[0], a[1], until)
        }
        Sys::Getsid => r(group_of(st, i, a[0]).map(|k| st.procs[k].sid as u64)),
        Sys::Setsid => {
            let p = &mut st.procs[i];
            if p.pgid == p.pid {
                return Ret(err(EPERM));
            }
            (p.sid, p.pgid) = (p.pid, p.pid);
            Ret(p.pid as u64)
        }
        Sys::Faccessat => r(st.dir_of(i, a[0]).and_then(|d| {
            let mut path = [0u8; 256];
            let n = st.cstr(i, a[1], &mut path)?;
            st.fs.resolve(d, &path[..n], true).map(|_| 0)
        })),
        Sys::Pipe2 => r(pipe2(st, i, a[0], a[1] as u32)),
        Sys::Dup => r(st.file(i, a[0]).ok_or(EBADF).and_then(|f| {
            st.files[f].refs += 1;
            st.new_fd(i, f, 0, false).inspect_err(|_| st.files[f].refs -= 1)
        })),
        Sys::Dup2 if a[0] == a[1] => r(st.file(i, a[0]).map(|_| a[1]).ok_or(EBADF)),
        Sys::Dup2 | Sys::Dup3 => r(dup3(st, i, a[0], a[1], if call == Sys::Dup3 { a[2] as u32 } else { 0 })),
        Sys::Fcntl => r(fcntl(st, i, a[0], a[1], a[2])),
        Sys::MemfdCreate => r(memfd_create(st, i, a[1])),
        Sys::EventFd => r(eventfd(st, i, a[0], 0)),
        Sys::EventFd2 => r(eventfd(st, i, a[0], a[1])),
        Sys::Fsync => r(st.file(i, a[0]).map(|_| 0).ok_or(EBADF)),
        Sys::Ftruncate => r(st.file(i, a[0]).ok_or(EBADF).and_then(|f| {
            let o = st.files[f];
            if o.kind == FileKind::Shm {
                return st.shm_resize(o.pipe as usize, a[1]).map(|_| 0);
            }
            if o.kind != FileKind::Node || o.flags & O_ACCMODE == 0 {
                return Err(EINVAL);
            }
            st.cache_forget(o.ino);
            st.fs.truncate(o.ino, a[1]).map(|_| 0)
        })),
        // fallocate (mode 0, as posix_fallocate): a memory file or a file
        // made at least `offset + len` long; its blocks are not set aside.
        Sys::Fallocate => r(st.file(i, a[0]).ok_or(EBADF).and_then(|f| {
            let o = st.files[f];
            let end = a[2].checked_add(a[3]).filter(|&e| (e as i64) > 0 && a[3] > 0).ok_or(EINVAL)?;
            if a[1] != 0 {
                return Err(EOPNOTSUPP);
            }
            match o.kind {
                FileKind::Shm if end > st.shm[o.pipe as usize].size => st.shm_resize(o.pipe as usize, end).map(|_| 0),
                FileKind::Shm => Ok(0),
                FileKind::Node if o.flags & O_ACCMODE == 0 => Err(EBADF),
                FileKind::Node if st.fs.kind(o.ino) != Kind::File => Err(ENODEV),
                FileKind::Node if end > st.fs.size(o.ino) => st.fs.truncate(o.ino, end).map(|_| 0),
                FileKind::Node => Ok(0),
                _ => Err(ESPIPE),
            }
        })),
        // getresuid, getresgid: every process's ids are 0.
        Sys::Getresid => r([a[0], a[1], a[2]].iter().try_for_each(|&p| st.put(i, p, &[0u8; 4]).map(drop)).map(|_| 0)),
        Sys::Fork => r(fork(st, t)),
        Sys::Vfork => vfork(st, t, 0),
        Sys::Clone if a[0] & CLONE_THREAD != 0 && a[0] & CLONE_VM != 0 => r(new_thread(st, t, a)),
        Sys::Clone if a[0] & CLONE_THREAD != 0 => Ret(err(ENOSYS)),
        // vfork's kind, as musl's posix_spawn makes one: see [`vfork`].
        Sys::Clone if a[0] & CLONE_VFORK != 0 => vfork(st, t, a[1]),
        // A process sharing its parent's memory without vfork's wait: a
        // copy, on the stack it was given.
        Sys::Clone if a[0] & CLONE_VM != 0 => r(fork_on(st, t, a[1], false)),
        Sys::Clone => r(fork(st, t)),
        Sys::Execve => match execve(st, t, a[0], a[1], a[2]) {
            Ok(()) => Out::Gone,
            Err(e) => Ret(err(e)),
        },
        Sys::Wait4 => wait4(st, i, a[0] as i32 as i64, a[1], a[2]),
        Sys::Waitid => waitid(st, i, a[0], a[1], a[2], a[3]),
        Sys::Getcwd => r(getcwd(st, i, a[0], a[1])),
        Sys::Chdir => r({
            let mut path = [0u8; 256];
            st.cstr(i, a[0], &mut path).and_then(|n| {
                let d = st.fs.resolve(st.procs[i].cwd, &path[..n], true)?;
                if st.fs.kind(d) != Kind::Dir {
                    return Err(ENOTDIR);
                }
                st.procs[i].cwd = d;
                Ok(0)
            })
        }),
        Sys::Fchdir => r(st.dir_of(i, a[0]).map(|d| {
            st.procs[i].cwd = d;
            0
        })),
        Sys::Mkdirat => r(path_op(st, i, a[0], a[1], |fs, dir, name| fs.create(dir, name, Kind::Dir).map(|_| 0))),
        Sys::Unlinkat => r(path_op(st, i, a[0], a[1], |fs, dir, name| {
            let ino = fs.lookup(dir, name).ok_or(ENOENT)?;
            match (fs.kind(ino) == Kind::Dir, a[2] & AT_REMOVEDIR != 0) {
                (true, false) => Err(EISDIR),
                (false, true) => Err(ENOTDIR),
                _ => fs.remove(ino).map(|_| 0),
            }
        })),
        Sys::Symlinkat => r({
            let mut target = [0u8; 256];
            st.cstr(i, a[0], &mut target).and_then(|n| {
                path_op(st, i, a[1], a[2], |fs, dir, name| fs.symlink(dir, name, &target[..n]).map(|_| 0))
            })
        }),
        Sys::Renameat => r(renameat(st, i, a)),
        Sys::Readlinkat => r(readlinkat(st, i, a)),
        // No hard links, as on FAT: fontconfig then locks its cache with
        // a directory instead.
        Sys::Link => Ret(err(EPERM)),
        Sys::Statfs => r({
            let mut p = [0u8; 256];
            st.cstr(i, a[0], &mut p).and_then(|n| st.fs.resolve(st.procs[i].cwd, &p[..n], true)).and_then(|ino| {
                let s = statfs_bytes(st, Some(ino));
                st.put(i, a[1], &s).map(|_| 0)
            })
        }),
        Sys::Fstatfs => r(st.file(i, a[0]).ok_or(EBADF).and_then(|f| {
            let o = st.files[f];
            let s = statfs_bytes(st, (o.kind == FileKind::Node).then_some(o.ino));
            st.put(i, a[1], &s).map(|_| 0)
        })),
        Sys::Umask => Ret(0o22),
        Sys::Getpid => Ret(st.procs[i].pid as u64),
        Sys::Getpgid => r(group_of(st, i, a[0]).map(|k| st.procs[k].pgid as u64)),
        Sys::Getppid => Ret(st.procs[i].ppid as u64),
        Sys::Setpgid => r(setpgid(st, i, a[0], a[1])),
        Sys::Zero => Ret(0),
        Sys::Brk => Ret(brk(st, i, a[0])),
        Sys::Mmap => r(mmap(st, i, a)),
        Sys::Munmap => r(munmap(st, i, a[0], a[1])),
        Sys::Mprotect => r(mprotect(st, i, a[0], a[1], a[2])),
        Sys::Uname => {
            let mut u = [0u8; 6 * 65];
            for (k, f) in ["Linux", "superior", "6.1.0-superior", "#1 Superior", PLATFORM, ""].iter().enumerate() {
                u[k * 65..k * 65 + f.len()].copy_from_slice(f.as_bytes());
            }
            r(st.put(i, a[0], &u))
        }
        Sys::ArchPrctl => {
            const ARCH_SET_FS: u64 = 0x1002;
            const ARCH_GET_FS: u64 = 0x1003;
            let th = st.tasks[t].thread;
            match a[0] {
                ARCH_SET_FS => r(sys(Syscall::ThreadRegisters, th, [REGS_SET_TLS, a[1], 0, 0]).map(|_| 0).map_err(|_| EINVAL)),
                ARCH_GET_FS => {
                    let fs = sys(Syscall::ThreadRegisters, th, [REGS_TLS, 0, 0, 0]).map_or(0, |m| m[0]);
                    r(st.put(i, a[1], &fs.to_le_bytes()))
                }
                _ => Ret(err(EINVAL)),
            }
        }
        Sys::ClockGettime | Sys::Gettimeofday => {
            let t = superior_sys::ticks();
            // The time of day (CLOCK_REALTIME and its kin, and
            // gettimeofday) is the uptime from when it was the RTC's
            // reading; the other clocks are the uptime.
            let real = call == Sys::Gettimeofday || matches!(a[0], 0 | 5 | 8 | 11);
            let (sec, frac) = (t / TICK_HZ + if real { epoch(t) } else { 0 }, t % TICK_HZ);
            let mut ts = [0u8; 16];
            ts[..8].copy_from_slice(&sec.to_le_bytes());
            let sub = if call == Sys::ClockGettime { frac * (1_000_000_000 / TICK_HZ) } else { frac * (1_000_000 / TICK_HZ) };
            ts[8..].copy_from_slice(&sub.to_le_bytes());
            let at = if call == Sys::ClockGettime { a[1] } else { a[0] };
            if at == 0 { Ret(0) } else { r(st.put(i, at, &ts)) }
        }
        // Every clock moves a tick at a time.
        Sys::ClockGetres => {
            let mut ts = [0u8; 16];
            ts[8..].copy_from_slice(&(1_000_000_000 / TICK_HZ).to_le_bytes());
            if a[1] == 0 { Ret(0) } else { r(st.put(i, a[1], &ts)) }
        }
        Sys::Getrandom => {
            let n = a[1].min(256);
            let mut b = [0u8; 256];
            for chunk in b[..n as usize].chunks_mut(32) {
                let r = superior_sys::random().unwrap_or([0x5a; 32]);
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            r(st.put(i, a[0], &b[..n as usize]).map(|_| n))
        }
        Sys::Prlimit | Sys::Getrlimit => {
            let at = if call == Sys::Prlimit { a[3] } else { a[1] };
            let mut l = [0xffu8; 16];
            if a[if call == Sys::Prlimit { 1 } else { 0 }] == 7 {
                // RLIMIT_NOFILE: the descriptors there are.
                l[..8].copy_from_slice(&(MAX_FDS as u64).to_le_bytes());
                l[8..].copy_from_slice(&(MAX_FDS as u64).to_le_bytes());
            }
            if at == 0 { Ret(0) } else { r(st.put(i, at, &l)) }
        }
        Sys::Times => Ret(superior_sys::ticks()),
        // Resources used (as reports its time): none counted, all zero.
        Sys::Getrusage => r(st.put(i, a[1], &[0u8; 144])),
        // The uptime, the memory a process may have (its window, the most
        // of it free), and the processes: what gcc sizes its collector by.
        Sys::Sysinfo => {
            let mut b = [0u8; 112];
            b[0..8].copy_from_slice(&(superior_sys::ticks() / TICK_HZ).to_le_bytes());
            b[32..40].copy_from_slice(&SPAN.to_le_bytes());
            b[40..48].copy_from_slice(&(SPAN / 2).to_le_bytes());
            let procs = st.procs.iter().filter(|p| p.used && !p.zombie).count() as u16;
            b[80..82].copy_from_slice(&procs.to_le_bytes());
            b[104..108].copy_from_slice(&1u32.to_le_bytes());
            r(st.put(i, a[0], &b))
        }
        Sys::Quiet => Ret(err(ENOSYS)),
        Sys::Sendfile => Ret(err(EINVAL)),
        Sys::Unsupported(n) => {
            say!("linux: system call {n} not implemented");
            Ret(err(ENOSYS))
        }
    }
}

/// A path call relative to `dirfd`: `op` on the directory the path's last
/// part is in, and that part.
fn path_op(st: &mut State, i: usize, dirfd: u64, path: u64, op: impl FnOnce(&mut Fs, u16, &[u8]) -> Result<u64, u64>) -> Result<u64, u64> {
    let base = st.dir_of(i, dirfd)?;
    let mut p = [0u8; 256];
    let n = st.cstr(i, path, &mut p)?;
    let (dir, name) = st.fs.parent_of(base, &p[..n])?;
    op(&mut st.fs, dir, name)
}

/// `/proc/self/fd/<fd>` opened with `flags`: a new open file on what
/// descriptor `fd` has, a memfd or a file (anything else is refused).
fn reopen(st: &mut State, i: usize, fd: &[u8], flags: u32) -> Result<u64, u64> {
    let mut n = 0u64;
    for &d in fd {
        if !d.is_ascii_digit() || n > 0xffff {
            return Err(ENOENT);
        }
        n = n * 10 + (d - b'0') as u64;
    }
    let o = st.files[st.file(i, n).ok_or(ENOENT)?];
    let access = flags & O_ACCMODE;
    if access != 0 && o.flags & O_ACCMODE == 0 {
        return Err(EACCES);
    }
    let f = match o.kind {
        FileKind::Shm => {
            let f = st.new_file(FileKind::Shm, 0, o.pipe, access).ok_or(ENFILE)?;
            st.shm[o.pipe as usize].opens += 1;
            f
        }
        FileKind::Node => st.new_file(FileKind::Node, o.ino, 0, access).ok_or(ENFILE)?,
        _ => return Err(ENXIO),
    };
    st.new_fd(i, f, 0, flags & O_CLOEXEC != 0).inspect_err(|_| st.release(f))
}

fn openat(st: &mut State, i: usize, a: [u64; 6]) -> Result<u64, u64> {
    let base = st.dir_of(i, a[0])?;
    let mut p = [0u8; 256];
    let n = st.cstr(i, a[1], &mut p)?;
    let path = &p[..n];
    let flags = a[2] as u32;
    // A descriptor's file opened again, with its own offset and access:
    // Firefox makes a memfd's read-only copy so.
    if let Some(fd) = path.strip_prefix(b"/proc/self/fd/") {
        return reopen(st, i, fd, flags);
    }
    if path == b"/proc/self/maps" {
        return open_maps(st, i, flags);
    }
    let ino = if flags & O_CREAT != 0 {
        let (dir, name) = st.fs.parent_of(base, path)?;
        match st.fs.lookup(dir, name) {
            Some(_) if flags & O_EXCL != 0 => return Err(EEXIST),
            Some(_) => st.fs.resolve(base, path, flags & O_NOFOLLOW == 0)?,
            None => st.fs.create(dir, name, Kind::File)?,
        }
    } else {
        st.fs.resolve(base, path, flags & O_NOFOLLOW == 0)?
    };
    let kind = st.fs.kind(ino);
    let writing = flags & O_ACCMODE != 0;
    if flags & O_DIRECTORY != 0 && kind != Kind::Dir {
        return Err(ENOTDIR);
    }
    if kind == Kind::Dir && writing {
        return Err(EISDIR);
    }
    if writing && kind == Kind::Image {
        return Err(EACCES);
    }
    if flags & O_TRUNC != 0 && writing && kind == Kind::File {
        st.cache_forget(ino);
        st.fs.truncate(ino, 0)?;
    }
    if kind == Kind::Fb {
        st.fb()?;
    }
    // An input device: the window's events from now on.
    if kind == Kind::Input {
        st.fb()?;
        input_events(st);
        let d = st.fs.size(ino) as usize & 1;
        (st.input[d].head, st.input[d].len) = (0, 0);
    }
    let fk = if kind == Kind::Tty { FileKind::Tty } else { FileKind::Node };
    let f = st.new_file(fk, ino, 0, flags).ok_or(ENFILE)?;
    st.new_fd(i, f, 0, flags & O_CLOEXEC != 0).inspect_err(|_| st.files[f].kind = FileKind::Closed)
}

fn fstat(st: &mut State, i: usize, fd: u64, buf: u64) -> Result<u64, u64> {
    let f = st.file(i, fd).ok_or(EBADF)?;
    let o = st.files[f];
    let s = match o.kind {
        FileKind::Node => stat_bytes(node_mode(st, o.ino), st.fs.number(o.ino), st.fs.size(o.ino)),
        FileKind::Console | FileKind::Tty => stat_bytes(0o20620, 0, 0),
        FileKind::Socket | FileKind::Unix => stat_bytes(0o140777, 0, 0),
        FileKind::Shm => stat_bytes(0o100600, 0, st.shm[o.pipe as usize].size),
        FileKind::EventFd => stat_bytes(0o600, 0, 0),
        _ => stat_bytes(0o10600, 0, st.pipes[o.pipe as usize].len as u64),
    };
    st.put(i, buf, &s[..STAT_LEN])
}

fn fstatat(st: &mut State, i: usize, a: [u64; 6]) -> Result<u64, u64> {
    let mut p = [0u8; 256];
    let n = st.cstr(i, a[1], &mut p)?;
    if n == 0 && a[3] & AT_EMPTY_PATH != 0 {
        return fstat(st, i, a[0], a[2]);
    }
    let base = st.dir_of(i, a[0])?;
    let ino = st.fs.resolve(base, &p[..n], a[3] & AT_SYMLINK_NOFOLLOW == 0)?;
    let s = stat_bytes(node_mode(st, ino), st.fs.number(ino), st.fs.size(ino));
    st.put(i, a[2], &s[..STAT_LEN])
}

fn lseek(st: &mut State, i: usize, fd: u64, off: i64, whence: u64) -> Result<u64, u64> {
    let f = st.file(i, fd).ok_or(EBADF)?;
    let o = st.files[f];
    if o.kind != FileKind::Node && o.kind != FileKind::Shm {
        return Err(ESPIPE);
    }
    let size = if o.kind == FileKind::Shm { st.shm[o.pipe as usize].size } else { st.fs.size(o.ino) };
    let base = match whence {
        0 => 0,
        1 => o.off as i64,
        2 => size as i64,
        _ => return Err(EINVAL),
    };
    let to = base.checked_add(off).filter(|&t| t >= 0).ok_or(EINVAL)?;
    st.files[f].off = to as u64;
    Ok(to as u64)
}

/// `pread64`: a file's bytes from `off`, its offset left as it is (up to
/// a page at a time, as `read`).
fn pread(st: &mut State, i: usize, fd: u64, buf: u64, len: u64, off: u64) -> Result<u64, u64> {
    let f = st.file(i, fd).ok_or(EBADF)?;
    let o = st.files[f];
    if o.kind != FileKind::Node {
        return Err(ESPIPE);
    }
    if st.fs.kind(o.ino) == Kind::Dir {
        return Err(EISDIR);
    }
    if o.flags & O_ACCMODE == O_WRONLY {
        return Err(EBADF);
    }
    if (off as i64) < 0 {
        return Err(EINVAL);
    }
    let mut tmp = [0u8; 4096];
    let n = st.fs.read(o.ino, off, &mut tmp[..len.min(4096) as usize]);
    st.put(i, buf, &tmp[..n]).map(|_| n as u64)
}

fn getdents(st: &mut State, i: usize, fd: u64, buf: u64, count: u64) -> Result<u64, u64> {
    let f = st.file(i, fd).ok_or(EBADF)?;
    let o = st.files[f];
    if o.kind != FileKind::Node || st.fs.kind(o.ino) != Kind::Dir {
        return Err(ENOTDIR);
    }
    let (mut pos, mut out) = (o.off, 0u64);
    while let Some(e) = st.fs.entry(o.ino, pos) {
        let (next, ino, name) = (e.next, e.ino, e.name());
        let reclen = (19 + name.len() as u64 + 1).next_multiple_of(8);
        if out + reclen > count {
            if out == 0 {
                return Err(EINVAL);
            }
            break;
        }
        let mut rec = [0u8; 88];
        rec[..8].copy_from_slice(&ino.to_le_bytes());
        rec[8..16].copy_from_slice(&next.to_le_bytes());
        rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        rec[18] = match e.kind {
            Kind::Dir => 4,
            Kind::Symlink => 10,
            Kind::Null | Kind::Fb | Kind::Input => 2,
            _ => 8,
        };
        rec[19..19 + name.len()].copy_from_slice(name);
        st.put(i, buf + out, &rec[..reclen as usize])?;
        out += reclen;
        pos = next;
    }
    st.files[f].off = pos;
    Ok(out)
}

fn pipe2(st: &mut State, i: usize, at: u64, flags: u32) -> Result<u64, u64> {
    let k = (0..MAX_PIPES).find(|&k| st.pipes[k].readers == 0 && st.pipes[k].writers == 0).ok_or(ENFILE)?;
    let pipe = &mut st.pipes[k];
    pipe.take(&mut [0; PIPE_BUF]);
    pipe.readers = 1;
    pipe.writers = 1;
    let cloexec = flags & O_CLOEXEC != 0;
    let r = st.new_file(FileKind::PipeRead, 0, k as u8, 0);
    let w = st.new_file(FileKind::PipeWrite, 0, k as u8, O_WRONLY);
    let (Some(r), Some(w)) = (r, w) else {
        r.map(|r| st.files[r].kind = FileKind::Closed);
        w.map(|w| st.files[w].kind = FileKind::Closed);
        st.pipes[k].readers = 0;
        st.pipes[k].writers = 0;
        return Err(ENFILE);
    };
    let rfd = st.new_fd(i, r, 0, cloexec)?;
    let wfd = st.new_fd(i, w, 0, cloexec)?;
    let mut fds = [0u8; 8];
    fds[..4].copy_from_slice(&(rfd as u32).to_le_bytes());
    fds[4..].copy_from_slice(&(wfd as u32).to_le_bytes());
    st.put(i, at, &fds)
}

fn dup3(st: &mut State, i: usize, old: u64, new: u64, flags: u32) -> Result<u64, u64> {
    let f = st.file(i, old).ok_or(EBADF)?;
    if new as usize >= MAX_FDS {
        return Err(EBADF);
    }
    if old == new {
        return Err(EINVAL);
    }
    st.files[f].refs += 1;
    st.close(i, new as usize);
    st.new_fd(i, f, new, flags & O_CLOEXEC != 0)
}

fn fcntl(st: &mut State, i: usize, fd: u64, cmd: u64, arg: u64) -> Result<u64, u64> {
    let f = st.file(i, fd).ok_or(EBADF)?;
    match cmd {
        0 | 1030 => {
            st.files[f].refs += 1;
            st.new_fd(i, f, arg, cmd == 1030).inspect_err(|_| st.files[f].refs -= 1)
        }
        1 => Ok((st.procs[i].cloexec >> fd & 1) as u64),
        2 => {
            let p = &mut st.procs[i];
            p.cloexec = if arg & 1 != 0 { p.cloexec | 1 << fd } else { p.cloexec & !(1 << fd) };
            Ok(0)
        }
        3 => Ok(st.files[f].flags as u64),
        // F_ADD_SEALS, F_GET_SEALS: a memory file's seals are taken and
        // not kept.
        1033 | 1034 if st.files[f].kind == FileKind::Shm => Ok(0),
        // F_SETLK, F_SETLKW and their open-file forms: a record lock is
        // always had (SQLite, which IndexedDB and Firefox's profile are
        // kept in, gives up without one). Nothing else shares the disk,
        // and the processes here that lock a file mean to have it.
        6 | 7 | 37 | 38 => Ok(0),
        // F_GETLK, F_OFD_GETLK: nobody holds one (l_type F_UNLCK).
        5 | 36 => st.put(i, arg, &2u16.to_le_bytes()).map(|_| 0),
        4 => {
            let keep = O_APPEND | O_NONBLOCK;
            let o = &mut st.files[f];
            o.flags = o.flags & !keep | arg as u32 & keep;
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

fn read(st: &mut State, i: usize, fd: u64, buf: u64, len: u64) -> Out {
    let Some(f) = st.file(i, fd) else { return Out::Ret(err(EBADF)) };
    let o = st.files[f];
    let mut tmp = [0u8; 4096];
    let want = len.min(tmp.len() as u64) as usize;
    let n = match o.kind {
        FileKind::Console => 0,
        // A reader not in the terminal's foreground group: its group is
        // stopped (SIGTTIN), and it reads once continued in the
        // foreground; or, if it ignores or blocks SIGTTIN, EIO.
        FileKind::Tty if st.procs[i].pgid != st.tty.fg => {
            if !st.takes(i, signal::SIGTTIN) {
                return Out::Ret(err(EIO));
            }
            let g = st.procs[i].pgid;
            st.post_group(g, signal::SIGTTIN);
            return Out::Block(Blocked::Read { fd, buf, len });
        }
        FileKind::Tty if !st.tty.readable() => {
            if o.flags & O_NONBLOCK != 0 {
                return Out::Ret(err(EAGAIN));
            }
            return Out::Block(Blocked::Read { fd, buf, len });
        }
        FileKind::Tty => st.tty.read(&mut tmp[..want]),
        FileKind::Node => match st.fs.kind(o.ino) {
            Kind::Dir => return Out::Ret(err(EISDIR)),
            _ if o.flags & O_ACCMODE == O_WRONLY => return Out::Ret(err(EBADF)),
            // Whole events (struct input_event), waiting for one.
            Kind::Input if want < 24 => return Out::Ret(err(EINVAL)),
            Kind::Input => {
                let d = st.fs.size(o.ino) as usize & 1;
                if st.input[d].len == 0 {
                    if o.flags & O_NONBLOCK != 0 {
                        return Out::Ret(err(EAGAIN));
                    }
                    return Out::Block(Blocked::Read { fd, buf, len });
                }
                let mut n = 0;
                while n + 24 <= want {
                    let Some((at, ty, code, value)) = st.input[d].pop() else { break };
                    let e = &mut tmp[n..n + 24];
                    e[..8].copy_from_slice(&(epoch(at) + at / TICK_HZ).to_le_bytes());
                    e[8..16].copy_from_slice(&(at % TICK_HZ * (1_000_000 / TICK_HZ)).to_le_bytes());
                    e[16..18].copy_from_slice(&ty.to_le_bytes());
                    e[18..20].copy_from_slice(&code.to_le_bytes());
                    e[20..24].copy_from_slice(&value.to_le_bytes());
                    n += 24;
                }
                n
            }
            Kind::Fb => {
                let n = want.min((FB_PAGES * PAGE).saturating_sub(o.off) as usize);
                // SAFETY: the framebuffer's pages, mapped here for this
                // server's life; n bytes from o.off lie within them.
                tmp[..n].copy_from_slice(unsafe { core::slice::from_raw_parts((FB_VA + o.off) as *const u8, n) });
                st.files[f].off += n as u64;
                n
            }
            _ => {
                let n = st.fs.read(o.ino, o.off, &mut tmp[..want]);
                st.files[f].off += n as u64;
                n
            }
        },
        FileKind::PipeRead => {
            let pipe = &mut st.pipes[o.pipe as usize];
            if pipe.len == 0 {
                if pipe.writers == 0 {
                    return Out::Ret(0);
                }
                if o.flags & O_NONBLOCK != 0 {
                    return Out::Ret(err(EAGAIN));
                }
                return Out::Block(Blocked::Read { fd, buf, len });
            }
            pipe.take(&mut tmp[..want])
        }
        FileKind::EventFd if len < 8 => return Out::Ret(err(EINVAL)),
        FileKind::EventFd if o.off == 0 => {
            if o.flags & O_NONBLOCK != 0 {
                return Out::Ret(err(EAGAIN));
            }
            return Out::Block(Blocked::Read { fd, buf, len });
        }
        FileKind::EventFd => {
            let v = if o.pipe != 0 { 1 } else { o.off };
            st.files[f].off -= v;
            st.edges[f] = st.edges[f].wrapping_add(1);
            tmp[..8].copy_from_slice(&v.to_ne_bytes());
            8
        }
        FileKind::Shm => {
            let n = st.shm_bytes(o.pipe as usize, o.off, want).len();
            tmp[..n].copy_from_slice(st.shm_bytes(o.pipe as usize, o.off, want));
            st.files[f].off += n as u64;
            n
        }
        FileKind::Unix => {
            let u = &mut st.unix[o.pipe as usize];
            if u.phase != unix::Phase::Connected {
                return Out::Ret(err(ENOTCONN));
            }
            if u.len == 0 {
                if u.eof {
                    return Out::Ret(0);
                }
                if o.flags & O_NONBLOCK != 0 {
                    return Out::Ret(err(EAGAIN));
                }
                return Out::Block(Blocked::Read { fd, buf, len });
            }
            // Descriptors sent with what is read are closed.
            let (n, rights) = u.take(&mut tmp[..want]);
            if let Some(r) = rights {
                for &f in &r.files[..r.n as usize] {
                    st.release(f as usize);
                }
            }
            n
        }
        FileKind::Socket => match sock::recv(o.pipe as usize, &mut tmp[..want], false) {
            Ok(got) => got.n,
            Err(sock::EAGAIN) if o.flags & O_NONBLOCK == 0 => return Out::Block(Blocked::Read { fd, buf, len }),
            Err(e) => return Out::Ret(err(e)),
        },
        _ => return Out::Ret(err(EBADF)),
    };
    Out::Ret(st.put(i, buf, &tmp[..n]).map_or_else(err, |_| n as u64))
}

fn write(st: &mut State, i: usize, fd: u64, buf: u64, len: u64) -> Out {
    let Some(f) = st.file(i, fd) else { return Out::Ret(err(EBADF)) };
    let o = st.files[f];
    let mut tmp = [0u8; 4096];
    let n = match o.kind {
        FileKind::PipeWrite => {
            let pipe = &st.pipes[o.pipe as usize];
            if pipe.readers == 0 {
                st.post(i, SIGPIPE);
                return Out::Ret(err(EPIPE));
            }
            let room = PIPE_BUF - pipe.len as usize;
            if room == 0 {
                if o.flags & O_NONBLOCK != 0 {
                    return Out::Ret(err(EAGAIN));
                }
                return Out::Block(Blocked::Write { fd, buf, len });
            }
            room.min(len as usize)
        }
        FileKind::Node if o.flags & O_ACCMODE == 0 => return Out::Ret(err(EBADF)),
        FileKind::EventFd if len < 8 => return Out::Ret(err(EINVAL)),
        FileKind::EventFd => 8,
        FileKind::Console | FileKind::Tty | FileKind::Node | FileKind::Socket | FileKind::Unix | FileKind::Shm => {
            len.min(tmp.len() as u64) as usize
        }
        _ => return Out::Ret(err(EBADF)),
    };
    if !st.copy_in(i, buf, &mut tmp[..n]) {
        return Out::Ret(err(EFAULT));
    }
    Out::Ret(match o.kind {
        // Added to the counter; at most u64::MAX - 1, waiting for a read
        // to make room.
        FileKind::EventFd => {
            let v = u64::from_ne_bytes([tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5], tmp[6], tmp[7]]);
            let have = st.files[f].off;
            if v == u64::MAX {
                err(EINVAL)
            } else if v > u64::MAX - 1 - have {
                if o.flags & O_NONBLOCK != 0 {
                    err(EAGAIN)
                } else {
                    return Out::Block(Blocked::Write { fd, buf, len });
                }
            } else {
                st.files[f].off = have + v;
                st.edges[f] = st.edges[f].wrapping_add(1);
                8
            }
        }
        // Past its end, it grows.
        FileKind::Shm => {
            let k = o.pipe as usize;
            let end = o.off + n as u64;
            match if end > st.shm[k].size { st.shm_resize(k, end) } else { Ok(()) } {
                Ok(()) => {
                    let at = SHM_VA + st.shm[k].first as u64 * PAGE + o.off;
                    // SAFETY: the file's pages, mapped here for this
                    // server's life; [off, end) lies within its size.
                    unsafe { core::slice::from_raw_parts_mut(at as *mut u8, n) }.copy_from_slice(&tmp[..n]);
                    st.files[f].off = end;
                    n as u64
                }
                Err(e) => err(e),
            }
        }
        FileKind::Unix => match unix_send(st, i, o.pipe as usize, &tmp[..n], None, false) {
            Ok(w) => w as u64,
            Err(EAGAIN) if o.flags & O_NONBLOCK == 0 => return Out::Block(Blocked::Write { fd, buf, len }),
            Err(e) => err(e),
        },
        FileKind::Console => {
            st.output(&tmp[..n]);
            n as u64
        }
        FileKind::Tty => {
            st.tty.write(&tmp[..n]);
            n as u64
        }
        FileKind::PipeWrite => st.pipes[o.pipe as usize].put(&tmp[..n]) as u64,
        FileKind::Socket => match sock::send(o.pipe as usize, &tmp[..n], None) {
            Ok(w) => w as u64,
            Err(sock::EAGAIN) if o.flags & O_NONBLOCK == 0 => return Out::Block(Blocked::Write { fd, buf, len }),
            Err(EPIPE) => {
                st.post(i, SIGPIPE);
                err(EPIPE)
            }
            Err(e) => err(e),
        },
        _ => match st.fs.kind(o.ino) {
            Kind::Null => n as u64,
            Kind::Input => err(EINVAL),
            // As Linux's: up to the framebuffer's end, then ENOSPC.
            Kind::Fb if o.off >= FB_PAGES * PAGE => err(ENOSPC),
            Kind::Fb => {
                let n = n.min((FB_PAGES * PAGE - o.off) as usize);
                // SAFETY: as for reading it.
                unsafe { core::slice::from_raw_parts_mut((FB_VA + o.off) as *mut u8, n) }.copy_from_slice(&tmp[..n]);
                st.files[f].off += n as u64;
                st.fb_show();
                n as u64
            }
            _ => {
                let at = if o.flags & O_APPEND != 0 { st.fs.size(o.ino) } else { o.off };
                st.cache_forget(o.ino);
                match st.fs.write(o.ino, at, &tmp[..n]) {
                    Ok(w) => {
                        st.files[f].off = at + w as u64;
                        w as u64
                    }
                    Err(e) => err(e),
                }
            }
        },
    })
}

fn writev(st: &mut State, i: usize, fd: u64, iov: u64, cnt: u64) -> Out {
    let mut total = 0;
    for k in 0..cnt.min(64) {
        let (Some(base), Some(len)) = (st.word(i, iov + 16 * k), st.word(i, iov + 16 * k + 8)) else {
            return Out::Ret(err(EFAULT));
        };
        let mut done = 0;
        while done < len {
            match write(st, i, fd, base + done, len - done) {
                Out::Ret(v) if (v as i64) < 0 => return Out::Ret(if total > 0 { total } else { v }),
                Out::Ret(v) => {
                    done += v;
                    total += v;
                }
                Out::Block(_) if total == 0 => return Out::Block(Blocked::Writev { fd, iov, cnt }),
                _ => return Out::Ret(total),
            }
        }
    }
    Out::Ret(total)
}

/// `readv`: [`read`] into each buffer in turn, until one is not filled.
/// Waiting, it waits as a `read` into the first.
fn readv(st: &mut State, i: usize, fd: u64, iov: u64, cnt: u64) -> Out {
    let mut total = 0;
    for k in 0..cnt.min(64) {
        let (Some(base), Some(len)) = (st.word(i, iov + 16 * k), st.word(i, iov + 16 * k + 8)) else {
            return Out::Ret(err(EFAULT));
        };
        if len == 0 {
            continue;
        }
        match read(st, i, fd, base, len) {
            Out::Ret(v) if (v as i64) < 0 => return Out::Ret(if total > 0 { total } else { v }),
            Out::Ret(v) => {
                total += v;
                if v < len {
                    break;
                }
            }
            Out::Block(_) if total == 0 => return Out::Block(Blocked::Read { fd, buf: base, len }),
            _ => break,
        }
    }
    Out::Ret(total)
}

impl State {
    /// Inode `ino`'s path from the root, into the start of `out`: its
    /// length (0 if it does not fit).
    fn path_of(&self, ino: u16, out: &mut [u8; EXE_MAX]) -> usize {
        let mut at = out.len();
        let mut d = ino;
        while d != ROOT {
            let name = self.fs.name(d);
            if at < name.len() + 1 {
                return 0;
            }
            at -= name.len();
            out[at..at + name.len()].copy_from_slice(name);
            at -= 1;
            out[at] = b'/';
            d = self.fs.inodes[d as usize].parent;
        }
        let n = out.len() - at;
        out.copy_within(at.., 0);
        n
    }
}

fn getcwd(st: &mut State, i: usize, buf: u64, size: u64) -> Result<u64, u64> {
    // Walk up to the root, writing names backwards.
    let mut path = [0u8; 256];
    let mut at = path.len();
    let mut d = st.procs[i].cwd;
    while d != ROOT {
        let name = st.fs.name(d);
        if at < name.len() + 1 {
            return Err(ERANGE);
        }
        at -= name.len();
        path[at..at + name.len()].copy_from_slice(name);
        at -= 1;
        path[at] = b'/';
        d = st.fs.inodes[d as usize].parent;
    }
    if at == path.len() {
        at -= 1;
        path[at] = b'/';
    }
    let s = &path[at..];
    if s.len() as u64 + 1 > size {
        return Err(ERANGE);
    }
    st.put(i, buf, s)?;
    st.put(i, buf + s.len() as u64, &[0])?;
    Ok(s.len() as u64 + 1)
}

fn renameat(st: &mut State, i: usize, a: [u64; 6]) -> Result<u64, u64> {
    let (b1, b2) = (st.dir_of(i, a[0])?, st.dir_of(i, a[2])?);
    let (mut p1, mut p2) = ([0u8; 256], [0u8; 256]);
    let n1 = st.cstr(i, a[1], &mut p1)?;
    let n2 = st.cstr(i, a[3], &mut p2)?;
    let (d1, name1) = st.fs.parent_of(b1, &p1[..n1])?;
    let ino = st.fs.lookup(d1, name1).ok_or(ENOENT)?;
    let (d2, name2) = st.fs.parent_of(b2, &p2[..n2])?;
    st.fs.rename(ino, d2, name2).map(|_| 0)
}

/// What `statfs` says of the filesystem `ino` is on (none: a pipe's or a
/// socket's): the disk's, its free blocks and inodes from the server
/// (and as many blocks in all), or memory's.
fn statfs_bytes(st: &State, ino: Option<u16>) -> [u8; 120] {
    /// What the disk's type is given as ("SUPR"); memory's is tmpfs's.
    const DISK_MAGIC: u64 = 0x5355_5052;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    let (kind, blocks, files) = match ino {
        Some(ino) if st.fs.is_remote(ino) => {
            let (blocks, files) = remote::statfs().unwrap_or((0, 0));
            (DISK_MAGIC, blocks, files)
        }
        _ => (TMPFS_MAGIC, 0, st.fs.free_inodes() as u64),
    };
    // type, block size, blocks, free, available, inodes, free, the
    // filesystem's id, the longest name, fragment size, flags, spare.
    let words = [kind, PAGE, blocks, blocks, blocks, files, files, 0, fs::NAME_MAX as u64, PAGE, 0, 0, 0, 0, 0];
    let mut b = [0u8; 120];
    for (k, w) in words.iter().enumerate() {
        b[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

fn readlinkat(st: &mut State, i: usize, a: [u64; 6]) -> Result<u64, u64> {
    let base = st.dir_of(i, a[0])?;
    let mut p = [0u8; 256];
    let n = st.cstr(i, a[1], &mut p)?;
    // The one link of /proc there is: the program's path, as programs
    // find their own files by it (Firefox its libxul).
    if &p[..n] == b"/proc/self/exe" {
        let p = &st.procs[i];
        let (exe, m) = (p.exe, (p.exe_len as usize).min(a[3] as usize));
        if m == 0 {
            return Err(ENOENT);
        }
        return st.put(i, a[2], &exe[..m]).map(|_| m as u64);
    }
    let ino = st.fs.resolve(base, &p[..n], false)?;
    if st.fs.kind(ino) != Kind::Symlink {
        return Err(EINVAL);
    }
    let mut t = [0u8; 256];
    let m = st.fs.read(ino, 0, &mut t).min(a[3] as usize);
    st.put(i, a[2], &t[..m]).map(|_| m as u64)
}

fn brk(st: &mut State, i: usize, want: u64) -> u64 {
    let i = st.mem(i);
    let p = &st.procs[i];
    let (start, cur) = (p.brk_start, p.brk);
    if want <= start || want > start + BRK_MAX {
        return cur;
    }
    let mut at = cur.next_multiple_of(PAGE);
    while at < want {
        if st.map_private(i, at).is_err() {
            return st.procs[i].brk;
        }
        at += PAGE;
    }
    st.procs[i].brk = want;
    want
}

fn mmap(st: &mut State, i: usize, a: [u64; 6]) -> Result<u64, u64> {
    const MAP_FIXED: u64 = 0x10;
    const MAP_ANONYMOUS: u64 = 0x20;
    let (addr, len, flags) = (a[0], a[1].next_multiple_of(PAGE), a[3]);
    if len == 0 {
        return Err(EINVAL);
    }
    if flags & MAP_ANONYMOUS == 0 {
        return mmap_file(st, i, addr, len, a[2], flags & MAP_FIXED != 0, a[4], a[5]);
    }
    let i = st.mem(i);
    // Where it is asked to go, as Linux does, if there is room there
    // (QEMU reserves its guest's space so).
    let room = addr % PAGE == 0
        && addr >= CHILD
        && addr.checked_add(len).is_some_and(|end| end <= STACK_TOP - STACK_PAGES * PAGE)
        && (addr..addr + len).step_by(PAGE as usize).all(|va| !st.taken(i, va));
    let at = if flags & MAP_FIXED != 0 || room {
        addr
    } else if len > SPAN {
        // Too big for the window, as a sandbox's heap set aside is: a far
        // segment of its own.
        return far_map(st, i, len).ok_or_else(|| {
            if TRY.is_some() {
                say!("linux: pid {} far: refused {len:#x} bytes", st.procs[i].pid);
            }
            ENOMEM
        });
    } else {
        st.place(i, len)?
    };
    if flags & MAP_FIXED != 0 && at >= FAR_BASE {
        return far_fixed(st, i, at, len, a[2]);
    }
    if at % PAGE != 0 || at < CHILD || at + len > STACK_TOP - STACK_PAGES * PAGE {
        return Err(ENOMEM);
    }
    // Pages made as they are first used; any already there zeroed (or,
    // code, dropped).
    for p in (at..at + len).step_by(PAGE as usize) {
        if st.is_present(i, p) && !st.is_code(i, p) {
            st.copy_out(i, p, &[0; PAGE as usize]);
        } else {
            st.unmap_private(i, p);
            st.set_reserved(i, p, true);
        }
    }
    const PROT_WRITE_EXEC: u64 = 6;
    st.set_jit(i, at, at + len, a[2] & PROT_WRITE_EXEC == PROT_WRITE_EXEC);
    Ok(at)
}

/// An anonymous mapping of `len` bytes too big for process `i`'s window,
/// in a far segment it does not use: its pages that can be made
/// ([`FAR_PAGES`]) reserved. Where, if a segment is free and it fits.
fn far_map(st: &mut State, i: usize, len: u64) -> Option<u64> {
    let m = st.mem(i);
    if len > FAR_STRIDE {
        return None;
    }
    let Some(j) = st.procs[m].far.iter().position(|&e| e == 0) else {
        if TRY.is_some() {
            say!("linux: pid {} far: no segment free for {len:#x} bytes", st.procs[i].pid);
        }
        return None;
    };
    let at = far_base(j);
    st.procs[m].far[j] = at + len;
    if TRY.is_some() {
        say!("linux: pid {} far {j}: reserved {len:#x} bytes at {at:#x}", st.procs[i].pid);
    }
    for va in (at..at + len.min(FAR_PAGES as u64 * PAGE)).step_by(PAGE as usize) {
        st.unmap_private(m, va);
        st.set_reserved(m, va, true);
    }
    Some(at)
}

/// `mmap` with MAP_FIXED at `at` past the window: in a far segment, which
/// it takes if free or grows (a sandbox maps its heap over what it set
/// aside); pages there zeroed or reserved, as in the window.
fn far_fixed(st: &mut State, i: usize, at: u64, len: u64, prot: u64) -> Result<u64, u64> {
    let m = st.mem(i);
    let j = (at - FAR_BASE) / FAR_STRIDE;
    if at % PAGE != 0 || j >= FAR_SEGMENTS as u64 || at + len > far_base(j as usize) + FAR_STRIDE {
        return Err(ENOMEM);
    }
    let far = &mut st.procs[m].far[j as usize];
    *far = (*far).max(at + len);
    if TRY.is_some() {
        say!("linux: pid {} far {j}: mapped {len:#x} bytes at {at:#x}, prot {prot:#x}", st.procs[i].pid);
    }
    for va in (at..at + len).step_by(PAGE as usize) {
        if page_index(va).is_none() {
            break;
        }
        if st.is_present(m, va) && !st.is_code(m, va) {
            st.copy_out(m, va, &[0; PAGE as usize]);
        } else {
            st.unmap_private(m, va);
            st.set_reserved(m, va, true);
        }
    }
    const PROT_WRITE_EXEC: u64 = 6;
    st.set_jit(m, at, at + len, prot & PROT_WRITE_EXEC == PROT_WRITE_EXEC);
    Ok(at)
}

/// `mprotect`: protections are not kept (a page stays as it was made),
/// but a span made both writable and executable is marked so, and one
/// made otherwise no longer is ([`Proc::jit`]).
fn mprotect(st: &mut State, i: usize, addr: u64, len: u64, prot: u64) -> Result<u64, u64> {
    const PROT_WRITE_EXEC: u64 = 6;
    if addr % PAGE != 0 {
        return Err(EINVAL);
    }
    let end = addr.checked_add(len.next_multiple_of(PAGE)).ok_or(ENOMEM)?;
    st.set_jit(i, addr, end, prot & PROT_WRITE_EXEC == PROT_WRITE_EXEC);
    Ok(0)
}

/// `munmap`: process `i`'s own pages in [`addr`, `addr + len`) are
/// unmapped and their frames kept to be used again, and reserved ones
/// dropped; a later access there is a fault. Pages of bundle files (code,
/// read-only data) stay as they are.
fn munmap(st: &mut State, i: usize, addr: u64, len: u64) -> Result<u64, u64> {
    if addr % PAGE != 0 || len == 0 {
        return Err(EINVAL);
    }
    let end = addr.checked_add(len.next_multiple_of(PAGE)).ok_or(EINVAL)?;
    let i = st.mem(i);
    st.set_jit(i, addr, end, false);
    for va in (addr.max(CHILD)..end.min(CHILD_END)).step_by(PAGE as usize) {
        st.set_reserved(i, va, false);
        st.unmap_private(i, va);
    }
    // A far segment's reservation: its pages in the span dropped; the
    // reservation gone if all of it is, cut short if its end is (a
    // sandbox trims what it set aside to what it keeps).
    for j in 0..FAR_SEGMENTS {
        let (base, far) = (far_base(j), st.procs[i].far[j]);
        let (lo, hi) = (addr.max(base), end.min(far));
        if lo >= hi {
            continue;
        }
        for va in (lo..hi.min(base + FAR_PAGES as u64 * PAGE)).step_by(PAGE as usize) {
            st.set_reserved(i, va, false);
            st.unmap_private(i, va);
        }
        if hi == far {
            st.procs[i].far[j] = if lo == base { 0 } else { lo };
        }
        if TRY.is_some() {
            say!("linux: pid {} far {j}: unmapped [{lo:#x}, {hi:#x}), now ends {:#x}", st.procs[i].pid, st.procs[i].far[j]);
        }
    }
    Ok(0)
}

/// Maps `len` bytes of pages that are shared (here at `ptr`, in slots from
/// `slot`) in process `i`, at `addr` if `fixed`: where.
#[allow(clippy::too_many_arguments)]
fn map_run(st: &mut State, i: usize, addr: u64, len: u64, fixed: bool, ptr: u64, slot: u64, flags: u64) -> Result<u64, u64> {
    let i = st.mem(i);
    if st.procs[i].nshared == st.procs[i].shared.len() {
        return Err(ENOMEM);
    }
    let at = if fixed { addr } else { st.place(i, len)? };
    if at % PAGE != 0 || at < CHILD || at + len > STACK_TOP - STACK_PAGES * PAGE {
        return Err(ENOMEM);
    }
    for page in (at..at + len).step_by(PAGE as usize) {
        st.set_reserved(i, page, false);
        st.unmap_private(i, page);
    }
    let p = &mut st.procs[i];
    p.shared[p.nshared] = Shared { start: at, end: at + len, ptr, slot, flags, file: 0, fpage: 0 };
    p.nshared += 1;
    Ok(at)
}

/// `/proc/self/maps` opened: process `i`'s mappings as Linux lists them
/// (start-end, permissions, then no offset, device, inode or name), in
/// a new memory file read from its start. Its own pages and its
/// anonymous mappings' (`rw-p`, code `r-xp`), its shared runs
/// (`r-xp`, `rw-p` or `r--p`), libraries' spans between them (`r--p`),
/// and its far reservations past what can be made (`---p`); what QEMU's
/// user mode reads to find room for its guest. Protections are not kept
/// ([`mprotect`]), so a mapping shows what it can be used for.
fn open_maps(st: &mut State, i: usize, flags: u32) -> Result<u64, u64> {
    const MAX: usize = 1024;
    // SAFETY: this server's one thread; used only here, not held across
    // a call.
    let spans = unsafe { &mut *core::ptr::addr_of_mut!(MAPS) };
    let mut n = 0;
    let mut push = |s: u64, e: u64, rank: u8, perm: u8| {
        if s < e && n < MAX {
            spans[n] = (s, e, rank, perm);
            n += 1;
        }
    };
    let m = st.mem(i);
    let p = &st.procs[m];
    // Its pages: runs of consecutive ones of one kind.
    let mut cur: Option<(u64, u64, u8)> = None;
    let mut w = 0;
    while w < PAGES / 64 {
        let (on, code) = (p.present[w] | p.reserved[w] | p.cow[w], p.present[w] & p.code[w]);
        if on == 0 {
            if let Some((s, e, perm)) = cur.take() {
                push(s, e, 3, perm);
            }
            w += 1;
            continue;
        }
        for b in 0..64 {
            let k = w * 64 + b;
            let va = index_va(k);
            let here = (on >> b & 1 != 0).then_some(if code >> b & 1 != 0 { 2 } else { 1 });
            match (cur, here) {
                (Some((s, e, perm)), Some(q)) if e == va && perm == q => cur = Some((s, va + PAGE, perm)),
                (c, h) => {
                    if let Some((s, e, perm)) = c {
                        push(s, e, 3, perm);
                    }
                    cur = h.map(|q| (va, va + PAGE, q));
                }
            }
        }
        w += 1;
    }
    if let Some((s, e, perm)) = cur {
        push(s, e, 3, perm);
    }
    for r in &p.shared[..p.nshared] {
        let perm = if r.flags & MAP_EXEC != 0 { 2 } else if r.flags & MAP_WRITE != 0 { 1 } else { 3 };
        push(r.start, r.end, 2, perm);
    }
    for &(s, e, _) in &p.libs[..p.nlibs] {
        push(s, e, 1, 3);
    }
    for (j, &end) in p.far.iter().enumerate() {
        push(far_base(j) + FAR_PAGES as u64 * PAGE, end, 3, 0);
    }
    // Painted: each piece between two edges takes the kind of the
    // highest-ranked span over it.
    // SAFETY: as above.
    let edges = unsafe { &mut *core::ptr::addr_of_mut!(MAP_EDGES) };
    let mut ne = 0;
    for &(s, e, _, _) in &spans[..n] {
        edges[ne] = s;
        edges[ne + 1] = e;
        ne += 2;
    }
    edges[..ne].sort_unstable();
    let fd = memfd_create(st, i, if flags & O_CLOEXEC != 0 { 1 } else { 0 })?;
    let f = st.file(i, fd).ok_or(EBADF)?;
    let k = st.files[f].pipe as usize;
    let mut out: Option<(u64, u64, u8)> = None;
    let line = |st: &mut State, (s, e, perm): (u64, u64, u8)| -> Result<(), u64> {
        let mut t = Text { buf: [0; 96], len: 0 };
        let rwx = ["---p", "rw-p", "r-xp", "r--p"][perm as usize];
        let _ = core::fmt::Write::write_fmt(&mut t, format_args!("{s:08x}-{e:08x} {rwx} 00000000 00:00 0\n"));
        let at = st.shm[k].size;
        st.shm_resize(k, at + t.len as u64)?;
        // SAFETY: the file's pages, mapped here for this server's life;
        // [at, at + len) lies within its new size.
        unsafe { core::slice::from_raw_parts_mut((SHM_VA + st.shm[k].first as u64 * PAGE + at) as *mut u8, t.len) }
            .copy_from_slice(&t.buf[..t.len]);
        Ok(())
    };
    for x in 0..ne.saturating_sub(1) {
        let (a, b) = (edges[x], edges[x + 1]);
        if a == b {
            continue;
        }
        let top = spans[..n].iter().filter(|&&(s, e, _, _)| s <= a && b <= e).max_by_key(|&&(_, _, r, _)| r);
        let Some(&(_, _, _, perm)) = top else {
            if let Some(o) = out.take() {
                line(st, o)?;
            }
            continue;
        };
        out = match out {
            Some((s, e, q)) if e == a && q == perm => Some((s, b, q)),
            o => {
                if let Some(o) = o {
                    line(st, o)?;
                }
                Some((a, b, perm))
            }
        };
    }
    if let Some(o) = out {
        line(st, o)?;
    }
    Ok(fd)
}

/// [`open_maps`]'s spans (start, end, rank, permissions) and their edges.
static mut MAPS: [(u64, u64, u8, u8); 1024] = [(0, 0, 0, 0); 1024];
static mut MAP_EDGES: [u64; 2048] = [0; 2048];

/// A line of text made with `write!`.
struct Text {
    buf: [u8; 96],
    len: usize,
}

impl core::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// `memfd_create(name, flags)`: an empty memory file (`MFD_CLOEXEC`
/// honoured; seals allowed, and not kept).
fn memfd_create(st: &mut State, i: usize, flags: u64) -> Result<u64, u64> {
    if !st.shm_pages {
        return Err(ENOMEM);
    }
    st.shm_sweep();
    let k = st.shm.iter().position(|s| !s.used).ok_or(ENFILE)?;
    let f = st.new_file(FileKind::Shm, 0, k as u8, O_RDWR).ok_or(ENFILE)?;
    st.shm[k] = Shm { used: true, opens: 1, first: 0, pages: 0, size: 0 };
    st.new_fd(i, f, 0, flags & 1 != 0).inspect_err(|_| st.release(f))
}

/// `eventfd2(initval, flags)`: a counter that writes add to and a read
/// takes (all of it, or one with `EFD_SEMAPHORE`), blocking at zero.
fn eventfd(st: &mut State, i: usize, initval: u64, flags: u64) -> Result<u64, u64> {
    const EFD_SEMAPHORE: u64 = 1;
    const EFD_CLOEXEC: u64 = 0o2000000;
    if flags & !(EFD_SEMAPHORE | O_NONBLOCK as u64 | EFD_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let sem = (flags & EFD_SEMAPHORE) as u8;
    let f = st.new_file(FileKind::EventFd, 0, sem, O_RDWR | (flags as u32 & O_NONBLOCK)).ok_or(ENFILE)?;
    st.files[f].off = initval & 0xffff_ffff;
    st.new_fd(i, f, 0, flags & EFD_CLOEXEC != 0).inspect_err(|_| st.release(f))
}

/// `mmap` of a file (private: what the process writes stays its own).
/// Unpacks the toolchain's archive (ustar: files, directories, symbolic
/// links) into the tree.
fn unpack(fs: &mut Fs, mut tar: &[u8]) -> Result<(), &'static str> {
    let octal = |f: &[u8]| f.iter().take_while(|&&b| b.is_ascii_digit()).fold(0usize, |v, &b| v * 8 + (b - b'0') as usize);
    fn name(f: &[u8]) -> &[u8] {
        &f[..f.iter().position(|&b| b == 0).unwrap_or(f.len())]
    }
    while tar.len() >= 512 && tar[0] != 0 {
        let (header, rest) = tar.split_at(512);
        let size = octal(&header[124..136]);
        let data = rest.get(..size).ok_or("the toolchain's archive is cut short")?;
        let path = name(&header[..100]);
        let made = match header[156] {
            b'0' | 0 => fs.add(path, data, false),
            b'2' => fs.add(path, name(&header[157..257]), true),
            _ => Ok(()),
        };
        made.map_err(|_| "no room for the toolchain's files")?;
        tar = &rest[size.next_multiple_of(512).min(rest.len())..];
    }
    Ok(())
}

/// What `exec` runs: a bundle file, or a file of the tree (its inode and
/// length, and how much of it is in the buffer).
#[derive(Clone, Copy)]
enum Prog {
    Image(usize),
    File { ino: u16, len: u64, head: usize },
}

/// What [`State::load`] loads: a bundle file (its bytes, mapped here, and
/// its first page's slot), or a file of the tree, its first bytes (`head`)
/// at hand and the rest read as it is loaded.
#[derive(Clone, Copy)]
enum Src {
    Bundle { bytes: &'static [u8], slot: u64 },
    Tree { head: &'static [u8], ino: u16, len: u64 },
}

impl Src {
    fn elf(self) -> Result<Elf<'static>, superior_objects::elf::ElfError> {
        match self {
            Src::Bundle { bytes, .. } => Elf::parse(bytes),
            Src::Tree { head, len, .. } => Elf::parse_head(head, len),
        }
    }
}

/// A bundle file that is an ELF image, mapped from its start where the
/// process chooses not, is a library musl's dynamic linker is loading: it
/// is loaded as the program loader loads one (code and read-only data the
/// file's own pages, shared; data a copy), and the linker's mappings of
/// its segments into that span after are already there. Any other
/// mapping of a bundle file that cannot be written (code, read-only data)
/// is the file's own pages, shared, as glibc's dynamic linker maps a
/// library's code over the span it reserved for it. Anything else is a
/// copy of the file's bytes in pages of the process's own.
#[allow(clippy::too_many_arguments)]
fn mmap_file(st: &mut State, i: usize, addr: u64, len: u64, prot: u64, fixed: bool, fd: u64, off: u64) -> Result<u64, u64> {
    const PROT_WRITE: u64 = 2;
    const PROT_EXEC: u64 = 4;
    let f = st.file(i, fd).ok_or(EBADF)?;
    let o = st.files[f];
    if off % PAGE != 0 {
        return Err(EINVAL);
    }
    // A memory file: its pages, shared (writable if so mapped), as far
    // as it has them.
    if o.kind == FileKind::Shm {
        let s = st.shm[o.pipe as usize];
        if off.checked_add(len).is_none_or(|e| e > s.pages as u64 * PAGE) {
            return Err(ENXIO);
        }
        let flags = if prot & PROT_WRITE != 0 { MAP_WRITE } else { 0 };
        let first = s.first as u64 + off / PAGE;
        return map_run(st, i, addr, len, fixed, SHM_VA + first * PAGE, SHM_SLOTS + first, flags);
    }
    if o.kind != FileKind::Node || st.fs.kind(o.ino) == Kind::Dir {
        return Err(ENODEV);
    }
    // The framebuffer: its own pages, shared.
    if st.fs.kind(o.ino) == Kind::Fb {
        if off.checked_add(len).is_none_or(|e| e > FB_PAGES * PAGE) {
            return Err(EINVAL);
        }
        return map_run(st, i, addr, len, fixed, FB_VA + off, FB_SLOTS + off / PAGE, MAP_WRITE);
    }
    let i = st.mem(i);
    let p = &st.procs[i];
    if fixed && p.libs[..p.nlibs].iter().any(|&(s, e, ino)| ino == o.ino && s <= addr && addr + len <= e) {
        return Ok(addr);
    }
    let reserve = |st: &mut State| st.place(i, len);
    if let (Some(k), false, 0) = (st.fs.image(o.ino), fixed, off) {
        let Img { bytes, slot } = st.images[k];
        if let Ok(elf) = Elf::parse(bytes) {
            let lowest = elf.segments().flatten().map(|s| s.vaddr & !(PAGE - 1)).min().unwrap_or(0);
            let at = reserve(st)?;
            st.load(i, Src::Bundle { bytes, slot }, at - lowest).map_err(|_| ENOMEM)?;
            let p = &mut st.procs[i];
            if p.nlibs < p.libs.len() {
                p.libs[p.nlibs] = (at, at + len, o.ino);
                p.nlibs += 1;
            }
            return Ok(at);
        }
    }
    // So too a library in a file of the tree (gcc's linker plugin, which
    // ld loads): its first page read into the exec buffer for its headers,
    // then loaded as a program in a file is, code into pages of code.
    if let (None, false, 0, Kind::File) = (st.fs.image(o.ino), fixed, off, st.fs.kind(o.ino)) {
        let flen = st.fs.size(o.ino);
        let want = flen.min(EXEC_PAGES * PAGE) as usize;
        // SAFETY: the buffer's EXEC_PAGES pages, mapped writable here for
        // this server's life; used by one exec or mmap at a time.
        let buf = unsafe { core::slice::from_raw_parts_mut(EXEC_VA as *mut u8, want) };
        let mut n = 0;
        while n < want {
            let got = st.fs.read(o.ino, n as u64, &mut buf[n..]);
            if got == 0 {
                break;
            }
            n += got;
        }
        if let Some(elf) = Elf::parse_head(&buf[..n], flen).ok().filter(|e| e.pie && e.machine == MACHINE) {
            let lowest = elf.segments().flatten().map(|s| s.vaddr & !(PAGE - 1)).min().unwrap_or(0);
            let at = reserve(st)?;
            // SAFETY: the n bytes just read into the buffer.
            let head = unsafe { core::slice::from_raw_parts(EXEC_VA as *const u8, n) };
            st.load(i, Src::Tree { head, ino: o.ino, len: flen }, at - lowest).map_err(|_| ENOMEM)?;
            let p = &mut st.procs[i];
            if p.nlibs < p.libs.len() {
                p.libs[p.nlibs] = (at, at + len, o.ino);
                p.nlibs += 1;
            }
            return Ok(at);
        }
    }
    let at = if fixed { addr } else { reserve(st)? };
    if at % PAGE != 0 || at < CHILD || at + len > STACK_TOP - STACK_PAGES * PAGE {
        return Err(ENOMEM);
    }
    // What was there goes (MAP_FIXED): pages of its own, reserved ones.
    for page in (at..at + len).step_by(PAGE as usize) {
        st.set_reserved(i, page, false);
    }
    if let Some(k) = st.fs.image(o.ino).filter(|_| prot & PROT_WRITE == 0) {
        let Img { bytes, slot } = st.images[k];
        // Up to the file's end, as Linux maps it (past it, an access faults).
        let n = len.min((bytes.len() as u64).saturating_sub(off));
        if n > 0 && st.procs[i].nshared < st.procs[i].shared.len() {
            for page in (at..at + len).step_by(PAGE as usize) {
                st.unmap_private(i, page);
            }
            let run = Shared {
                start: at,
                end: at + n,
                ptr: bytes.as_ptr() as u64 + off,
                slot: slot + off / PAGE,
                flags: if prot & PROT_EXEC != 0 { MAP_EXEC } else { 0 },
                file: 0,
                fpage: 0,
            };
            let p = &mut st.procs[i];
            p.shared[p.nshared] = run;
            p.nshared += 1;
            return Ok(at);
        }
    }
    // So too a disk file's: its pages from the page cache.
    let size = st.fs.size(o.ino);
    if let Some(file) = st.fs.handle(o.ino).filter(|_| prot & PROT_WRITE == 0 && off < size) {
        if st.procs[i].nshared + RUN_SPARE < st.procs[i].shared.len() {
            for page in (at..at + len).step_by(PAGE as usize) {
                st.unmap_private(i, page);
            }
            let run = Shared {
                start: at,
                end: at + len.min(size - off),
                ptr: 0,
                slot: 0,
                flags: if prot & PROT_EXEC != 0 { MAP_EXEC } else { 0 },
                file,
                fpage: off / PAGE,
            };
            let p = &mut st.procs[i];
            p.shared[p.nshared] = run;
            p.nshared += 1;
            return Ok(at);
        }
    }
    let mut buf = [0u8; PAGE as usize];
    for page in (at..at + len).step_by(PAGE as usize) {
        st.map_private(i, page)?;
        buf.fill(0);
        st.fs.read(o.ino, off + (page - at), &mut buf);
        st.copy_out(i, page, &buf);
    }
    Ok(at)
}

/// `fork`: a new process with a copy of task `t`'s process's own pages,
/// its descriptors and directory, and one thread, with `t`'s registers (0
/// in the result).
/// `vfork`, or `clone` with `CLONE_VFORK`: a new process (onto stack
/// `sp`, if not 0) with a thread of its own in its parent's memory, which
/// it borrows, as Linux's does: what it writes there before it execs (or
/// ends) its parent sees, and its parent waits until then.
fn vfork(st: &mut State, t: usize, sp: u64) -> Out {
    match fork_on(st, t, sp, true) {
        // The child runs once this server next waits: not yet.
        Ok(pid) => Out::Block(Blocked::Vfork { pid: pid as u32 }),
        Err(e) => Out::Ret(err(e)),
    }
}

fn fork(st: &mut State, t: usize) -> Result<u64, u64> {
    fork_on(st, t, 0, false)
}

/// `fork`, the child's stack pointer `sp` (if not 0); with `borrow`, a
/// `vfork`: the child's thread in the parent's memory, not a copy.
fn fork_on(st: &mut State, t: usize, sp: u64, borrow: bool) -> Result<u64, u64> {
    let i = st.tasks[t].proc as usize;
    // The memory copied, or borrowed: the parent's (itself perhaps a
    // vfork child's, borrowed).
    let m = st.mem(i);
    let c = st.new_proc(st.procs[i].pid).ok_or(EAGAIN)?;
    let Some(ct) = st.new_task(c, Some(st.procs[c].pid)) else {
        st.procs[c].used = false;
        return Err(EAGAIN);
    };
    let fail = |st: &mut State, e| {
        if TRY.is_some() {
            say!("linux: fork into proc {c} failed: {e}");
        }
        st.unmake_space(c);
        st.procs[c].used = false;
        st.tasks[ct].used = false;
        Err(e)
    };
    if borrow {
        // Its thread only, in its own slots (from 1, as a space's would be).
        st.procs[c].mem = m as u8;
        st.procs[c].vfork = true;
        st.procs[c].cursor = 1;
        if st.make_thread(ct).is_err() {
            return fail(st, ENOMEM);
        }
    } else if st.make_space(c, ct).is_err() {
        return fail(st, ENOMEM);
    }
    // Shared until written ([`State::lend`]) if the parent is big (each
    // page shared costs it a remap now and a fault when it writes, more
    // than a small process's copy: a shell's, forking for each command);
    // and not if it borrows itself. A borrower from the start, so that a
    // fork failing midway gives back what it was lent.
    let pages: u32 = st.procs[m].present.iter().map(|w| w.count_ones()).sum();
    let share = !borrow && st.procs[m].lender == 0 && pages >= COW_PAGES;
    if share {
        st.procs[c].lender = m as u8 + 1;
    }
    for k in 0..PAGES {
        if borrow || (st.procs[m].present[k / 64] | st.procs[m].cow[k / 64]) & (1 << (k % 64)) == 0 {
            continue;
        }
        let va = index_va(k);
        // A page the parent borrows is its lender's.
        let from = if st.borrows(m, k) { mirror_va(st.procs[m].lender as usize - 1, k) } else { mirror_va(m, k) };
        if st.is_code(m, va) {
            // SAFETY: a whole page mapped in the mirror.
            let bytes = unsafe { core::slice::from_raw_parts(from as *const u8, PAGE as usize) };
            if st.map_code(c, va, bytes).is_err() {
                return fail(st, ENOMEM);
            }
            continue;
        }
        if share {
            if st.lend(m, c, k).is_err() {
                return fail(st, ENOMEM);
            }
            continue;
        }
        if st.map_private(c, va).is_err() {
            return fail(st, ENOMEM);
        }
        let to = mirror_va(c, k);
        // SAFETY: both are whole pages mapped in the mirrors.
        unsafe { core::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, PAGE as usize) };
    }
    if !borrow {
        st.procs[c].reserved = st.procs[m].reserved;
        st.procs[c].far = st.procs[m].far;
        (st.procs[c].shared, st.procs[c].nshared) = (st.procs[m].shared, st.procs[m].nshared);
        (st.procs[c].libs, st.procs[c].nlibs) = (st.procs[m].libs, st.procs[m].nlibs);
        (st.procs[c].jit, st.procs[c].njit) = (st.procs[m].jit, st.procs[m].njit);
    }
    let (fds, cloexec, cwd) = (st.procs[i].fds, st.procs[i].cloexec, st.procs[i].cwd);
    let (b0, b1) = (st.procs[m].brk_start, st.procs[m].brk);
    for &f in fds.iter().filter(|&&f| f != 0) {
        st.files[f as usize - 1].refs += 1;
    }
    let (pgid, sid, actions) = (st.procs[i].pgid, st.procs[i].sid, st.procs[i].actions);
    let (exe, exe_len) = (st.procs[i].exe, st.procs[i].exe_len);
    let p = &mut st.procs[c];
    (p.fds, p.cloexec, p.cwd, p.brk_start, p.brk) = (fds, cloexec, cwd, b0, b1);
    (p.exe, p.exe_len) = (exe, exe_len);
    (p.pgid, p.sid, p.actions) = (pgid, sid, actions);
    st.tasks[ct].mask = st.tasks[t].mask;
    let started = st.configure(ct, CHILD + PAGE, CHILD + 2 * PAGE, Some(t)).ok().and_then(|_| {
        let th = st.tasks[ct].thread;
        if sp != 0 {
            // Its stack, and the pc the registers' copy already has.
            let r = sys(Syscall::ThreadRegisters, th, [REGS_GET, signal::SP as u64, 0, 0]).ok()?;
            sys(Syscall::ThreadRegisters, th, [REGS_SET, signal::SP as u64, sp, r[1]]).ok()?;
        }
        sys(Syscall::ThreadResume, th, [0; 4]).ok()
    });
    if started.is_none() {
        for fd in 0..MAX_FDS {
            st.close(c, fd);
        }
        return fail(st, ENOMEM);
    }
    Ok(st.procs[c].pid as u64)
}

/// `execve`: the program `path` names replaces task `t`'s process's; its
/// other threads end, and `t` goes on as the process's one thread.
fn execve(st: &mut State, t: usize, path: u64, argv: u64, envp: u64) -> Result<(), u64> {
    let i = st.tasks[t].proc as usize;
    let mut name = [0u8; 256];
    let n = st.cstr(i, path, &mut name)?;
    let ino = st.fs.resolve(st.procs[i].cwd, &name[..n], true)?;
    let image = match (st.fs.image(ino), st.fs.kind(ino)) {
        (Some(k), _) => Prog::Image(k),
        (None, Kind::Dir) => return Err(EACCES),
        // A program in a file of the tree (one a compiler made, say): its
        // first page read into the buffer, for its headers, the rest as it
        // is loaded; else not one to run here (a shell runs a script so
        // refused itself).
        (None, Kind::File) => {
            let len = st.fs.size(ino);
            let want = len.min(EXEC_PAGES * PAGE) as usize;
            // SAFETY: the buffer's EXEC_PAGES pages, mapped writable here
            // for this server's life; only exec uses them.
            let buf = unsafe { core::slice::from_raw_parts_mut(EXEC_VA as *mut u8, want) };
            let mut n = 0;
            while n < want {
                let got = st.fs.read(ino, n as u64, &mut buf[n..]);
                if got == 0 {
                    break;
                }
                n += got;
            }
            // Refused now, while the old program is still there: a file
            // not for this machine, or one cut short of its segments.
            if Elf::parse_head(&buf[..n], len).map_or(true, |e| e.machine != MACHINE || e.segments().any(|s| s.is_err())) {
                return Err(ENOEXEC);
            }
            Prog::File { ino, len, head: n }
        }
        _ => return Err(ENOEXEC),
    };
    st.exec_args.clear();
    st.exec_env.clear();
    for (env, at) in [(false, argv), (true, envp)] {
        if at == 0 {
            continue;
        }
        for k in 0.. {
            let ptr = st.word(i, at + 8 * k).ok_or(EFAULT)?;
            if ptr == 0 {
                break;
            }
            let mut s = [0u8; MAX_STR];
            let len = st.cstr(i, ptr, &mut s).map_err(|_| E2BIG)?;
            let list = if env { &mut st.exec_env } else { &mut st.exec_args };
            if !list.push(&s[..len]) {
                return Err(E2BIG);
            }
        }
    }
    // Past here there is no going back: the old program is gone (and a
    // vfork parent goes on).
    st.procs[i].vfork = false;
    st.procs[i].mem = i as u8;
    st.unmake_space(i);
    for k in 0..MAX_TASKS {
        if k != t && st.tasks[k].used && st.tasks[k].proc as usize == i {
            st.tasks[k].used = false;
        }
    }
    st.tasks[t].tid = st.procs[i].pid;
    let cloexec = st.procs[i].cloexec;
    for fd in 0..MAX_FDS {
        if cloexec & 1 << fd != 0 {
            st.close(i, fd);
        }
    }
    st.reset_handlers(i);
    if let Err(why) = st.exec(t, image, &name[..n]) {
        say!("linux: pid {}: exec failed after the old program was gone: {why}", st.procs[i].pid);
        st.exit(i, 127 << 8);
    }
    Ok(())
}

fn wait4(st: &mut State, i: usize, pid: i64, status: u64, options: u64) -> Out {
    let me = st.procs[i].pid;
    let mine = |p: &Proc| p.used && p.ppid == me && (pid <= 0 || p.pid as i64 == pid);
    if !st.procs.iter().any(|p| mine(p)) {
        return Out::Ret(err(ECHILD));
    }
    // An ended child; or, if asked, one that stopped or continued since
    // its parent last heard (wait status 0x7f with the signal above it,
    // or 0xffff).
    let told = |p: &Proc| {
        p.zombie
            || options & WUNTRACED != 0 && p.stopped && p.report == Report::Stopped
            || options & WCONTINUED != 0 && p.report == Report::Continued
    };
    let Some(c) = st.procs.iter().position(|p| mine(p) && told(p)) else {
        if options & WNOHANG != 0 {
            return Out::Ret(0);
        }
        return Out::Block(Blocked::Wait { pid, status, options });
    };
    let p = &st.procs[c];
    let (cpid, cstatus) = match (p.zombie, p.report) {
        (true, _) => (p.pid, p.status),
        (false, Report::Stopped) => (p.pid, (p.stop_sig as u32) << 8 | 0x7f),
        _ => (p.pid, 0xffff),
    };
    if status != 0 && st.put(i, status, &cstatus.to_le_bytes()).is_err() {
        return Out::Ret(err(EFAULT));
    }
    if st.procs[c].zombie {
        st.procs[c].used = false;
    } else {
        st.procs[c].report = Report::None;
    }
    Out::Ret(cpid as u64)
}

/// `waitid(idtype, id, info, options)`: as [`wait4`], for any child
/// (`P_ALL`) or one (`P_PID`), but an ended one only with `WEXITED`, a
/// stopped one with `WSTOPPED` (`WUNTRACED`'s bit); what happened written
/// as a `siginfo_t` (`SIGCHLD`, its code, pid and status), the child left
/// to be waited for again with `WNOWAIT`. 0, with the pid there 0, if
/// none has and `WNOHANG` is asked.
fn waitid(st: &mut State, i: usize, idtype: u64, id: u64, info: u64, options: u64) -> Out {
    const P_ALL: u64 = 0;
    const P_PID: u64 = 1;
    let pid = match idtype {
        P_ALL => -1,
        P_PID if id as i32 > 0 => id as i32 as i64,
        _ => return Out::Ret(err(EINVAL)),
    };
    if options & (WEXITED | WUNTRACED | WCONTINUED) == 0 {
        return Out::Ret(err(EINVAL));
    }
    waitid_on(st, i, pid, info, options & !WAITID | WAITID)
}

/// [`waitid`] once its arguments are checked (and when tried again).
fn waitid_on(st: &mut State, i: usize, pid: i64, info: u64, options: u64) -> Out {
    const SIGCHLD: u64 = 17;
    const CLD_EXITED: u32 = 1;
    const CLD_KILLED: u32 = 2;
    const CLD_DUMPED: u32 = 3;
    const CLD_STOPPED: u32 = 5;
    const CLD_CONTINUED: u32 = 6;
    let me = st.procs[i].pid;
    let mine = |p: &Proc| p.used && p.ppid == me && (pid <= 0 || p.pid as i64 == pid);
    if !st.procs.iter().any(|p| mine(p)) {
        return Out::Ret(err(ECHILD));
    }
    let told = |p: &Proc| {
        options & WEXITED != 0 && p.zombie
            || options & WUNTRACED != 0 && !p.zombie && p.stopped && p.report == Report::Stopped
            || options & WCONTINUED != 0 && !p.zombie && p.report == Report::Continued
    };
    let mut si = [0u8; 128];
    let Some(c) = st.procs.iter().position(|p| mine(p) && told(p)) else {
        if options & WNOHANG != 0 {
            if info != 0 && st.put(i, info, &si).is_err() {
                return Out::Ret(err(EFAULT));
            }
            return Out::Ret(0);
        }
        return Out::Block(Blocked::Wait { pid, status: info, options });
    };
    let p = &st.procs[c];
    let (code, status) = match (p.zombie, p.report) {
        (true, _) if p.status & 0x7f == 0 => (CLD_EXITED, p.status >> 8 & 0xff),
        (true, _) => (if p.status & 0x80 != 0 { CLD_DUMPED } else { CLD_KILLED }, p.status & 0x7f),
        (false, Report::Stopped) => (CLD_STOPPED, p.stop_sig as u32),
        _ => (CLD_CONTINUED, 18),
    };
    si[0..4].copy_from_slice(&(SIGCHLD as u32).to_le_bytes());
    si[8..12].copy_from_slice(&code.to_le_bytes());
    si[16..20].copy_from_slice(&p.pid.to_le_bytes());
    si[24..28].copy_from_slice(&status.to_le_bytes());
    if info != 0 && st.put(i, info, &si).is_err() {
        return Out::Ret(err(EFAULT));
    }
    if options & WNOWAIT == 0 {
        if st.procs[c].zombie {
            st.procs[c].used = false;
        } else {
            st.procs[c].report = Report::None;
        }
    }
    Out::Ret(0)
}

/// Answers task `t`'s call with `value`, resuming at `pc` (the call
/// just received if `place` is `None`, else the one set aside there),
/// unless a signal it must take comes first: then its process ends, or it
/// starts in the handler with that answer saved for after.
fn finish(st: &mut State, t: usize, pc: u64, value: u64, place: Option<u64>) {
    if !st.tasks[t].used {
        return;
    }
    let i = st.tasks[t].proc as usize;
    // Its process stopped (by a signal it takes now, or another thread
    // took): the answer is kept, and given once it continues.
    let hold = |st: &mut State, t: usize| {
        let place = place.unwrap_or_else(|| syscall(Syscall::ReplySave, 0, [0; 4]).msg[0]);
        let task = &mut st.tasks[t];
        (task.place, task.pc, task.blocked) = (place, pc, Blocked::Stopped { value });
    };
    if st.procs[i].stopped {
        return hold(st, t);
    }
    let (pc, value) = match st.next_signal(t) {
        Next::None => (pc, value),
        Next::Stop(sig) => {
            st.stop(i, sig, Some(t));
            return hold(st, t);
        }
        Next::Kill(sig) => {
            st.exit(i, sig);
            return;
        }
        Next::Handle(sig) => match st.enter_handler(t, sig, pc, Some(value)) {
            Some(at) => at,
            None => {
                st.exit(i, SIGSEGV);
                return;
            }
        },
    };
    let msg = [FaultReply::ResumeAt as u64, pc, value, 0];
    match place {
        None => syscall(Syscall::Reply, 0, msg),
        Some(place) => syscall(Syscall::ReplyTo, place, msg),
    };
}

/// Tries every waiting call again, answering those that can go on, and
/// acts on signals: a thread waiting in a call is interrupted for a
/// handler, and any process a signal ends is ended. Until nothing moves.
fn wake(st: &mut State) {
    // Timers due: SIGALRM.
    let now = superior_sys::ticks();
    // A mapped framebuffer, shown as it is drawn.
    let fb_mapped = st.procs.iter().any(|p| {
        p.used && !p.zombie && p.shared[..p.nshared].iter().any(|s| (FB_SLOTS..FB_SLOTS + FB_PAGES).contains(&s.slot))
    });
    if fb_mapped && now >= st.fb_next {
        st.fb_show();
        st.fb_next = now + FB_PERIOD;
    }
    for i in 0..MAX_PROCS {
        let p = &mut st.procs[i];
        if p.used && !p.zombie && p.alarm != 0 && now >= p.alarm {
            p.alarm = if p.alarm_every != 0 { now + p.alarm_every } else { 0 };
            st.post(i, SIGALRM);
        }
    }
    loop {
        let mut moved = false;
        // Wayland clients' requests, which may answer what others wait for.
        moved |= wl::service(st);
        for t in 0..MAX_TASKS {
            if !st.tasks[t].used {
                continue;
            }
            let i = st.tasks[t].proc as usize;
            // Stopped: nothing goes on but SIGKILL.
            if st.procs[i].stopped {
                if st.killed_while_stopped(i) {
                    st.exit(i, signal::SIGKILL);
                    moved = true;
                }
                continue;
            }
            let blocked = st.tasks[t].blocked;
            let now = superior_sys::ticks();
            let out = match blocked {
                Blocked::None => {
                    // Running: only a signal that ends or stops it acts
                    // now.
                    match st.next_signal(t) {
                        Next::Kill(sig) => {
                            st.exit(i, sig);
                            moved = true;
                        }
                        Next::Stop(sig) => {
                            st.stop(i, sig, None);
                            moved = true;
                        }
                        _ => {}
                    }
                    continue;
                }
                // Continued: the answer it was held with.
                Blocked::Stopped { value } => Out::Ret(value),
                Blocked::Read { fd, buf, len } => read(st, i, fd, buf, len),
                Blocked::Write { fd, buf, len } => write(st, i, fd, buf, len),
                Blocked::Writev { fd, iov, cnt } => writev(st, i, fd, iov, cnt),
                Blocked::Wait { pid, status, options } if options & WAITID != 0 => waitid_on(st, i, pid, status, options),
                Blocked::Wait { pid, status, options } => wait4(st, i, pid, status, options),
                Blocked::Sleep { until } if now >= until => Out::Ret(0),
                Blocked::Poll { fds, n, until } => poll(st, i, fds, n, until),
                Blocked::EpollWait { fd, events, max, until } => epoll_wait(st, i, fd, events, max, until),
                Blocked::Net { call, a } => net_call(st, i, call, a),
                Blocked::Vfork { pid } if st.procs.iter().any(|p| p.used && !p.zombie && p.pid == pid && p.vfork) => Out::Block(blocked),
                Blocked::Vfork { pid } => Out::Ret(pid as u64),
                Blocked::Futex { until, .. } if now >= until => Out::Ret(err(ETIMEDOUT)),
                Blocked::Sleep { .. } | Blocked::Suspend | Blocked::Futex { .. } => Out::Block(blocked),
            };
            if !st.tasks[t].used {
                moved = true;
                continue;
            }
            let (place, pc) = (st.tasks[t].place, st.tasks[t].pc);
            if let Out::Ret(v) = out {
                st.tasks[t].blocked = Blocked::None;
                finish(st, t, pc, v, Some(place));
                moved = true;
                continue;
            }
            // A vfork parent takes signals once its child has exec'd or
            // ended, as Linux's waits (it cannot fail the call: the child
            // is there).
            if let Blocked::Vfork { .. } = blocked {
                continue;
            }
            match st.next_signal(t) {
                Next::None => {}
                Next::Kill(sig) => {
                    st.exit(i, sig);
                    moved = true;
                }
                // Stopped where it waits; the call goes on once it
                // continues.
                Next::Stop(sig) => {
                    st.stop(i, sig, None);
                    moved = true;
                }
                Next::Handle(sig) => {
                    // Interrupted: EINTR after the handler, or with
                    // SA_RESTART the call made again.
                    let restart = st.procs[i].actions[sig as usize - 1].flags & SA_RESTART != 0
                        && matches!(blocked, Blocked::Read { .. } | Blocked::Write { .. } | Blocked::Writev { .. } | Blocked::Wait { .. });
                    st.tasks[t].blocked = Blocked::None;
                    let entered = if restart {
                        st.enter_handler(t, sig, pc - SYSCALL_LEN, None)
                    } else {
                        st.enter_handler(t, sig, pc, Some(err(EINTR)))
                    };
                    match entered {
                        Some((at, v)) => {
                            syscall(Syscall::ReplyTo, place, [FaultReply::ResumeAt as u64, at, v, 0]);
                        }
                        None => st.exit(i, SIGSEGV),
                    }
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
    // The timer for the next sleeper to wake, if any.
    let next = st
        .tasks
        .iter()
        .filter(|t| t.used)
        .filter_map(|t| match t.blocked {
            Blocked::Sleep { until } => Some(until),
            Blocked::Poll { until, .. } | Blocked::EpollWait { until, .. } | Blocked::Futex { until, .. } if until != u64::MAX => Some(until),
            _ => None,
        })
        .chain(st.procs.iter().filter(|p| p.used && !p.zombie && p.alarm != 0).map(|p| p.alarm))
        .chain(fb_mapped.then_some(st.fb_next))
        .min();
    let ticks = next.map_or(0, |until| until.saturating_sub(superior_sys::ticks()).max(1));
    // A call waiting on a socket: tried again every tick (this server
    // waits on its one notification, not the sockets').
    let on_socket = sock::any_open()
        && st.tasks.iter().any(|t| {
            t.used
                && matches!(
                    t.blocked,
                    Blocked::Read { .. }
                        | Blocked::Write { .. }
                        | Blocked::Writev { .. }
                        | Blocked::Poll { .. }
                        | Blocked::EpollWait { .. }
                        | Blocked::Net { .. }
                )
        });
    let ticks = if on_socket { 1 } else { ticks };
    // A try build wakes at least every few seconds, to see a stall
    // ([`stall`]) even when nothing waits on the timer.
    let ticks = if TRY.is_some() && (ticks == 0 || ticks > stall::POLL) { stall::POLL } else { ticks };
    syscall(Syscall::TimerSignal, NTFN_TIMER, [ticks, 0, 0, 0]);
}

/// A memory barrier on every CPU running in thread `th`'s address space.
fn barrier(th: u64) {
    let _ = sys(Syscall::ThreadRegisters, th, [REGS_BARRIER, 0, 0, 0]);
}

/// `clone` for a thread: a new task in task `t`'s process, starting where
/// `t` returns, with 0 as its result, the stack `a[1]` and, as `a[0]`'s
/// flags say, its thread pointer (`a[4]`), its id written for the parent
/// (`a[2]`) or the child (`a[3]`), and the child's id cleared at `a[3]`
/// (and a futex there woken) when it ends. Its id.
fn new_thread(st: &mut State, t: usize, a: [u64; 6]) -> Result<u64, u64> {
    let [flags, stack, ptid, ctid, tls, _] = a;
    let i = st.tasks[t].proc as usize;
    let c = st.new_task(i, None).ok_or(EAGAIN)?;
    let fail = |st: &mut State, e| {
        st.tasks[c].used = false;
        Err(e)
    };
    if st.make_thread(c).is_err() || st.configure(c, CHILD + PAGE, CHILD + 2 * PAGE, Some(t)).is_err() {
        return fail(st, EAGAIN);
    }
    let th = st.tasks[c].thread;
    // Its stack, and the pc the registers' copy already has.
    let sp = signal::SP as u64;
    let Ok(r) = sys(Syscall::ThreadRegisters, th, [REGS_GET, sp, 0, 0]) else { return fail(st, EAGAIN) };
    if sys(Syscall::ThreadRegisters, th, [REGS_SET, sp, stack, r[1]]).is_err() {
        return fail(st, EINVAL);
    }
    if flags & CLONE_SETTLS != 0 && sys(Syscall::ThreadRegisters, th, [REGS_SET_TLS, tls, 0, 0]).is_err() {
        return fail(st, EINVAL);
    }
    let tid = st.tasks[c].tid;
    if flags & CLONE_PARENT_SETTID != 0 && !st.copy_out(i, ptid, &tid.to_le_bytes()) {
        return fail(st, EFAULT);
    }
    if flags & CLONE_CHILD_SETTID != 0 && !st.copy_out(i, ctid, &tid.to_le_bytes()) {
        return fail(st, EFAULT);
    }
    if flags & CLONE_CHILD_CLEARTID != 0 {
        st.tasks[c].clear_tid = ctid;
    }
    st.tasks[c].mask = st.tasks[t].mask;
    if sys(Syscall::ThreadResume, th, [0; 4]).is_err() {
        return fail(st, EAGAIN);
    }
    say!("linux: pid {} started thread {tid}", st.procs[i].pid);
    Ok(tid as u64)
}

/// `futex`: wait while the word at `a[0]` holds `a[2]` (`FUTEX_WAIT`,
/// with a relative timeout; `FUTEX_WAIT_BITSET`, absolute), wake up to
/// `a[2]` waiters (`FUTEX_WAKE`, `FUTEX_WAKE_BITSET`), or wake some and
/// move up to `a[3]` more to the word at `a[4]` (`FUTEX_REQUEUE`;
/// `FUTEX_CMP_REQUEUE` first checks the word holds `a[5]`). Waiters are
/// the process's threads, oldest first; the bitsets are not looked at.
fn futex(st: &mut State, t: usize, a: [u64; 6]) -> Out {
    let i = st.tasks[t].proc as usize;
    let (addr, op, val) = (a[0], a[1] & 0x7f, a[2] as u32);
    let word = |st: &State, at: u64| {
        let mut b = [0u8; 4];
        st.copy_in(i, at, &mut b).then(|| u32::from_le_bytes(b))
    };
    match op {
        0 | 9 => {
            match word(st, addr) {
                None => return Out::Ret(err(EFAULT)),
                Some(v) if v != val => return Out::Ret(err(EAGAIN)),
                _ => {}
            }
            let until = if a[3] == 0 {
                u64::MAX
            } else {
                let (Some(sec), Some(ns)) = (st.word(i, a[3]), st.word(i, a[3] + 8)) else { return Out::Ret(err(EFAULT)) };
                let ticks = sec.saturating_mul(TICK_HZ).saturating_add((ns * TICK_HZ).div_ceil(1_000_000_000));
                if op == 0 { superior_sys::ticks().saturating_add(ticks) } else { ticks }
            };
            st.futex_seq += 1;
            Out::Block(Blocked::Futex { addr, until, seq: st.futex_seq })
        }
        1 | 10 => Out::Ret(futex_wake(st, i, addr, val as u64, None)),
        3 | 4 => {
            if op == 4 && word(st, addr) != Some(a[5] as u32) {
                return Out::Ret(err(EAGAIN));
            }
            let woke = futex_wake(st, i, addr, val as u64, None);
            let moved = futex_wake(st, i, addr, a[3] as u32 as u64, Some(a[4]));
            Out::Ret(woke + moved)
        }
        _ => Out::Ret(err(ENOSYS)),
    }
}

/// Wakes up to `n` of process `i`'s threads waiting on the futex at
/// `addr`, oldest first, answering their waits with 0; or, `to` given,
/// moves them to wait on the futex there instead. How many.
fn futex_wake(st: &mut State, i: usize, addr: u64, n: u64, to: Option<u64>) -> u64 {
    let mut done = 0;
    while done < n {
        let next = (0..MAX_TASKS)
            .filter(|&k| st.tasks[k].used && st.tasks[k].proc as usize == i)
            .filter_map(|k| match st.tasks[k].blocked {
                Blocked::Futex { addr: at, seq, .. } if at == addr => Some((seq, k)),
                _ => None,
            })
            .min();
        let Some((_, k)) = next else { break };
        match to {
            Some(new) => {
                if let Blocked::Futex { until, seq, .. } = st.tasks[k].blocked {
                    st.tasks[k].blocked = Blocked::Futex { addr: new, until, seq };
                }
            }
            None => {
                st.tasks[k].blocked = Blocked::None;
                let (pc, place) = (st.tasks[k].pc, st.tasks[k].place);
                finish(st, k, pc, 0, Some(place));
            }
        }
        done += 1;
    }
    done
}

/// Typed bytes from the UART: into the terminal, signals to its
/// foreground group. The interrupt is cleared before the UART is emptied,
/// not after: a byte arriving in between would otherwise be left there
/// with its interrupt cleared, and (the PL011 raising it only as it stops
/// being empty) none again until something else read it, every byte
/// typed meanwhile lost.
fn uart_input(st: &mut State) {
    tty::uart::clear_interrupt();
    while let Some(b) = tty::uart::try_read() {
        if let Some(sig) = st.tty.input(b) {
            let fg = st.tty.fg;
            st.post_group(fg, sig);
        }
    }
    syscall(Syscall::IrqAck, tty::UART_IRQ, [0; 4]);
}

/// Runs `argv` as a new process (pid 1 in the first run, then counting
/// on) until it and every process it made are gone. Its standard input
/// and output are the console log (output a line at a time, input empty),
/// or, `interactive`, the terminal, with the process leading its session
/// and in the foreground. Its wait status.
fn run(st: &mut State, argv: &[&str], env: &[&str], interactive: bool) -> Result<u32, &'static str> {
    let i = st.new_proc(0).ok_or("no process slot")?;
    let pid = st.procs[i].pid;
    let Some(t) = st.new_task(i, Some(pid)) else {
        st.procs[i].used = false;
        return Err("no thread slot");
    };
    RUN_PID.store(pid, core::sync::atomic::Ordering::Relaxed);
    st.top_status = None;
    let kind = if interactive { FileKind::Tty } else { FileKind::Console };
    let console = st.new_file(kind, 0, 0, O_RDWR).ok_or("no open file")?;
    st.files[console].refs = 3;
    st.procs[i].fds[..3].fill(console as u8 + 1);
    if interactive {
        st.tty.reset(pid);
    }
    st.exec_args.clear();
    st.exec_env.clear();
    argv.iter().for_each(|a| _ = st.exec_args.push(a.as_bytes()));
    env.iter().for_each(|e| _ = st.exec_env.push(e.as_bytes()));
    let execfn = [b"/bin/" as &[u8], argv[0].as_bytes()].concat_into::<64>();
    let image = st.fs.resolve(ROOT, execfn.as_slice(), true).ok().and_then(|ino| st.fs.image(ino));
    let started = match image {
        Some(k) => st.exec(t, Prog::Image(k), execfn.as_slice()),
        None => Err("no such program"),
    };
    if let Err(why) = started {
        st.exit(i, 127 << 8);
        return Err(why);
    }
    let program = st.images[image.unwrap_or(0)].bytes;
    let interp = Elf::parse(program).ok().and_then(|e| e.interpreter()).unwrap_or(b"(none)");
    let interp = core::str::from_utf8(interp).unwrap_or("?");
    say!("linux: running {} (pid {pid}, interpreter {interp})", Joined(argv, usize::MAX));
    while st.procs.iter().any(|p| p.used && !p.zombie) {
        // Remote inodes nothing needs go when inodes run short.
        if st.fs.free_inodes() < 32 {
            let (fs, files, procs) = (&mut st.fs, &st.files, &st.procs);
            fs.evict(|ino| {
                files.iter().any(|f| f.kind == FileKind::Node && f.ino == ino)
                    || procs.iter().any(|p| p.used && !p.zombie && p.cwd == ino)
            });
        }
        let r = syscall(Syscall::Recv, EP, [0; 4]);
        if r.status == Error::Notified as u64 {
            if r.badge & 1 != 0 {
                uart_input(st);
            }
            if r.badge & 4 != 0 {
                input_events(st);
                wl::window_events(st);
            }
            wake(st);
            if TRY.is_some() {
                stall::check(st);
            }
            continue;
        }
        // A receive that failed brings no message: what is in the words
        // and badge is left from before, and must not be taken for a fault.
        if r.status != 0 {
            if TRY.is_some() {
                say!("linux: receive failed: status {}, badge {}", r.status, r.badge);
            }
            continue;
        }
        let [kind, nr, pc, _] = r.msg;
        let Some(t) = (r.badge as usize).checked_sub(1).filter(|&t| t < MAX_TASKS && st.tasks[t].used) else {
            continue;
        };
        if TRY.is_some() {
            static mut SEEN: u64 = 0;
            // SAFETY: this server's one thread.
            let n = unsafe {
                SEEN += 1;
                SEEN
            };
            stall::seen();
            if n % (1 << 18) == 0 {
                say!("linux: busy: {n} handled; pid {} kind {kind} nr {nr:#x} pc {pc:#x}", st.procs[st.tasks[t].proc as usize].pid);
            }
        }
        let i = st.tasks[t].proc as usize;
        // A first touch of an anonymous mapping's page: made, and the
        // access tried again; or another thread made it first.
        let page_fault = r.status == 0 && FaultKind::from_u64(kind) == Some(FaultKind::PageFault);
        // A write to a page shared since a fork: made this process's own.
        if page_fault && st.cow_fault(i, nr, r.msg[3]) {
            syscall(Syscall::Reply, 0, [FaultReply::Retry as u64, 0, 0, 0]);
            continue;
        }
        // A page of a span both written and run, remapped for the access.
        if page_fault && st.flip_jit(i, nr, r.msg[3]) {
            syscall(Syscall::Reply, 0, [FaultReply::Retry as u64, 0, 0, 0]);
            continue;
        }
        // Its own page, mapped for the access since it faulted (another
        // thread made it, or it was being remapped); one not yet made; or
        // a shared run's, mapped on its first touch, if the run allows the
        // access.
        if page_fault && (st.allows(i, nr, r.msg[3]) || st.take_reserved(i, nr) || st.take_shared(i, nr, r.msg[3])) {
            syscall(Syscall::Reply, 0, [FaultReply::Retry as u64, 0, 0, 0]);
            continue;
        }
        if r.status != 0 || FaultKind::from_u64(kind) != Some(FaultKind::ForeignSyscall) {
            st.flush();
            let (what, signal) = match FaultKind::from_u64(kind) {
                Some(FaultKind::PageFault) => ("page fault", 11),
                Some(FaultKind::InvalidOpcode) => ("invalid instruction", 4),
                Some(FaultKind::DivideError) => ("arithmetic fault", 8),
                _ => ("general protection fault", 11),
            };
            // A handler the program set for it, and not blocked: entered,
            // at the faulting instruction (OpenSSL tries instructions so,
            // catching SIGILL, to learn the CPU's features).
            let handler = st.procs[i].actions[signal as usize - 1].handler;
            // A try build says where, as programs that catch faults (as
            // Firefox does) may say nothing useful about them.
            if TRY.is_some() {
                let p = &st.procs[st.mem(i)];
                let run = p.shared[..p.nshared].iter().find(|s| (s.start..s.end).contains(&pc));
                let (rs, re, fp) = run.map_or((0, 0, 0), |s| (s.start, s.end, s.fpage));
                say!("linux: pid {} {what} at pc {pc:#x} (in {rs:#x}..{re:#x}, file page {fp}), address {nr:#x}", st.procs[i].pid);
                // A deliberate crash (Firefox's MOZ_CRASH writes to 0 with
                // its reason in the first argument register): the reason.
                if nr < PAGE {
                    let th = st.tasks[t].thread;
                    let x = sys(Syscall::ThreadRegisters, th, [REGS_SYSCALL, 0, 0, 0]).unwrap_or([0; 4]);
                    let mut why = [0u8; 200];
                    if let Ok(n) = st.cstr(i, x[1], &mut why) {
                        say!("linux: pid {} first argument {:#x}: {}", st.procs[i].pid, x[1], core::str::from_utf8(&why[..n]).unwrap_or("?"));
                    }
                }
            }
            if handler > signal::SIG_IGN && st.tasks[t].mask & signal::bit(signal) == 0 {
                if let Some((at, v)) = st.enter_handler(t, signal, pc, None) {
                    syscall(Syscall::Reply, 0, [FaultReply::ResumeAt as u64, at, v, 0]);
                    continue;
                }
            }
            // A page it may have that could not be made: memory ran out.
            let m = st.mem(i);
            if what == "page fault" && (st.is_reserved(m, nr & !(PAGE - 1)) || page_index(nr).is_some_and(|k| bit(&st.procs[m].cow, k))) {
                let pages: u32 = st.procs[m].present.iter().map(|w| w.count_ones()).sum();
                say!("linux: pid {} killed: out of memory at pc {pc:#x}, address {nr:#x} ({pages} pages its own)", st.procs[i].pid);
            } else {
                say!("linux: pid {} killed: {what} at pc {pc:#x}, address {nr:#x} (task {t}, thread {})", st.procs[i].pid, st.tasks[t].tid);
            }
            st.exit(i, signal);
            wake(st);
            continue;
        }
        let th = st.tasks[t].thread;
        let x = sys(Syscall::ThreadRegisters, th, [REGS_SYSCALL, 0, 0, 0]).unwrap_or([0; 4]);
        let y = sys(Syscall::ThreadRegisters, th, [REGS_SYSCALL_MORE, 0, 0, 0]).unwrap_or([0; 4]);
        let (call, args) = decode(nr, [x[1], x[2], x[3], y[0], y[1], y[2]]);
        match answer(st, t, call, args) {
            // A try build says what failed, but for errors a program
            // looks for: not there, there already, try again, and
            // sendfile's refusal (BusyBox then copies by reading).
            Out::Ret(v)
                if TRY.is_some()
                    && v > -4096i64 as u64
                    && ![ENOENT, EEXIST, EAGAIN].contains(&v.wrapping_neg())
                    && call != Sys::Sendfile =>
            {
                say!("linux: pid {} call {nr} ({:#x}, {:#x}, {:#x}, {:#x}) failed: {}", st.procs[i].pid, args[0], args[1], args[2], args[3], v.wrapping_neg());
                // A file call's paths, as their addresses say little.
                let paths = match call {
                    Sys::Openat | Sys::Fstatat | Sys::Faccessat | Sys::Mkdirat | Sys::Unlinkat | Sys::Readlinkat => [Some(args[1]), None],
                    Sys::Renameat => [Some(args[1]), Some(args[3])],
                    Sys::Symlinkat => [Some(args[0]), Some(args[2])],
                    // x86-64's `link` (86) has no directories; `linkat` has.
                    Sys::Link if nr == 86 && cfg!(target_arch = "x86_64") => [Some(args[0]), Some(args[1])],
                    Sys::Link => [Some(args[1]), Some(args[3])],
                    Sys::Chdir | Sys::Statfs | Sys::Execve => [Some(args[0]), None],
                    _ => [None, None],
                };
                if let [Some(a), b] = paths {
                    let (mut x, mut y) = ([0u8; 120], [0u8; 120]);
                    let a = try_path(st, i, a, &mut x);
                    match b {
                        Some(b) => say!("linux: pid {} call {nr} paths \"{a}\", \"{}\"", st.procs[i].pid, try_path(st, i, b, &mut y)),
                        None => say!("linux: pid {} call {nr} path \"{a}\"", st.procs[i].pid),
                    }
                }
                finish(st, t, pc, v, None)
            }
            // The task may be gone (its process killed meanwhile).
            Out::Ret(v) => finish(st, t, pc, v, None),
            Out::Resume { pc, value } => finish(st, t, pc, value, None),
            Out::Block(_) if !st.tasks[t].used => {}
            Out::Block(b) => {
                let saved = syscall(Syscall::ReplySave, 0, [0; 4]);
                if saved.status != 0 {
                    say!("linux: pid {} blocked, but no room to set its call aside", st.procs[i].pid);
                }
                let task = &mut st.tasks[t];
                task.blocked = b;
                task.place = saved.msg[0];
                task.pc = pc;
            }
            Out::Gone => {}
        }
        wake(st);
    }
    st.flush();
    st.top_status.ok_or("lost track of the first process")
}

/// `poll`: which of the `n` descriptors in the `pollfd`s at `fds` are
/// ready to read (`POLLIN`) or write (`POLLOUT`), or hung up; waits for
/// one until tick `until` (`u64::MAX`: no limit).
/// epoll instances, and what each watches.
const MAX_EPOLLS: usize = 16;
const MAX_WATCHED: usize = 64;
const EPOLLONESHOT: u32 = 1 << 30;
const EPOLL_CLOEXEC: u64 = 0o2000000;
/// The size of a `struct epoll_event`: packed on x86-64 (events, then
/// the data at 4), not on AArch64 (the data at 8).
const EPOLL_EVENT: u64 = if cfg!(target_arch = "x86_64") { 12 } else { 16 };
const EPOLL_DATA: usize = if cfg!(target_arch = "x86_64") { 4 } else { 8 };

/// An epoll instance: the descriptors it watches, each with the open file
/// it named when added (a descriptor closed, or now naming another file,
/// is dropped), the events wanted and the data given back.
#[derive(Clone, Copy)]
struct Epoll {
    used: bool,
    n: usize,
    watched: [Watched; MAX_WATCHED],
}

#[derive(Clone, Copy)]
struct Watched {
    fd: u32,
    file: u8,
    events: u32,
    data: u64,
    /// The file's edges when last reported ([`State::edges`]).
    edge: u32,
}

const EPOLLET: u32 = 1 << 31;

/// Whether open file `f`'s edges are counted, so `EPOLLET` on it is kept:
/// an eventfd's (each write is one). On the rest it is taken as level.
fn edged(st: &State, f: usize) -> bool {
    st.files[f].kind == FileKind::EventFd
}

/// `epoll_create1` (and `epoll_create`, whose size is only checked):
/// a new instance, watching nothing.
fn epoll_create(st: &mut State, i: usize, flags: u64) -> Result<u64, u64> {
    let k = st.epolls.iter().position(|e| !e.used).ok_or(ENFILE)?;
    let f = st.new_file(FileKind::Epoll, 0, k as u8, 0).ok_or(ENFILE)?;
    st.epolls[k].used = true;
    st.epolls[k].n = 0;
    st.new_fd(i, f, 0, flags & EPOLL_CLOEXEC != 0).inspect_err(|_| {
        st.files[f].kind = FileKind::Closed;
        st.epolls[k].used = false;
    })
}

/// The epoll instance descriptor `epfd` names.
fn epoll_of(st: &State, i: usize, epfd: u64) -> Result<usize, u64> {
    let f = st.file(i, epfd).ok_or(EBADF)?;
    match st.files[f] {
        o if o.kind == FileKind::Epoll => Ok(o.pipe as usize),
        _ => Err(EINVAL),
    }
}

/// `epoll_ctl`: `fd` added to (1), removed from (2) or changed in (3)
/// what instance `epfd` watches, with the `struct epoll_event` at `ev`.
fn epoll_ctl(st: &mut State, i: usize, epfd: u64, op: u64, fd: u64, ev: u64) -> Result<u64, u64> {
    const ADD: u64 = 1;
    const DEL: u64 = 2;
    const MOD: u64 = 3;
    let k = epoll_of(st, i, epfd)?;
    let f = st.file(i, fd).ok_or(EBADF)?;
    // A file on the disk is always ready: Linux refuses to watch one.
    if fd == epfd || st.files[f].kind == FileKind::Node {
        return Err(if fd == epfd { EINVAL } else { EPERM });
    }
    let mut e = [0u8; 16];
    if op != DEL && !st.copy_in(i, ev, &mut e[..EPOLL_EVENT as usize]) {
        return Err(EFAULT);
    }
    let events = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
    let data = u64::from_le_bytes(e[EPOLL_DATA..EPOLL_DATA + 8].try_into().unwrap_or([0; 8]));
    let ep = &mut st.epolls[k];
    let at = ep.watched[..ep.n].iter().position(|w| w.fd as u64 == fd && w.file as usize == f);
    match (op, at) {
        (ADD, Some(_)) => Err(EEXIST),
        (ADD, None) if ep.n == MAX_WATCHED => Err(ENOSPC),
        (ADD, None) => {
            // Ready now is reported once, as Linux does.
            let edge = st.edges[f].wrapping_sub(1);
            let ep = &mut st.epolls[k];
            ep.watched[ep.n] = Watched { fd: fd as u32, file: f as u8, events, data, edge };
            ep.n += 1;
            Ok(0)
        }
        (MOD, Some(w)) => {
            let edge = st.edges[f].wrapping_sub(1);
            let ep = &mut st.epolls[k];
            (ep.watched[w].events, ep.watched[w].data, ep.watched[w].edge) = (events, data, edge);
            Ok(0)
        }
        (DEL, Some(w)) => {
            ep.watched[w] = ep.watched[ep.n - 1];
            ep.n -= 1;
            Ok(0)
        }
        (MOD | DEL, None) => Err(ENOENT),
        _ => Err(EINVAL),
    }
}

/// `epoll_wait`: up to `max` of what instance `epfd` watches that is
/// ready, written to `events`; or, if none is, a wait until one is or the
/// tick `until`. Level-triggered, but for `EPOLLET` on a file whose edges
/// are counted ([`edged`]): that is reported only when something came
/// since, as a program that never drains an eventfd waits for. Elsewhere
/// `EPOLLET` is taken as level (a program that reads until `EAGAIN`, as
/// one using it must, sees no difference). `EPOLLONESHOT` turns a
/// descriptor off once reported.
fn epoll_wait(st: &mut State, i: usize, epfd: u64, events: u64, max: u64, until: u64) -> Out {
    if max == 0 || max > MAX_WATCHED as u64 * 4 {
        return Out::Ret(err(EINVAL));
    }
    let k = match epoll_of(st, i, epfd) {
        Ok(k) => k,
        Err(e) => return Out::Ret(err(e)),
    };
    // Descriptors closed, or naming another file now, are dropped.
    let mut w = 0;
    while w < st.epolls[k].n {
        let x = st.epolls[k].watched[w];
        if st.file(i, x.fd as u64) != Some(x.file as usize) {
            let ep = &mut st.epolls[k];
            ep.watched[w] = ep.watched[ep.n - 1];
            ep.n -= 1;
            continue;
        }
        w += 1;
    }
    let mut got = 0;
    for w in 0..st.epolls[k].n {
        if got == max {
            break;
        }
        let x = st.epolls[k].watched[w];
        let ready = readiness(st, x.file as usize) as u32 & (x.events | POLLERR as u32 | POLLHUP as u32);
        let edge = st.edges[x.file as usize];
        // Edge-triggered: only what came since it was last reported.
        if ready == 0 || x.events & EPOLLET != 0 && edged(st, x.file as usize) && x.edge == edge {
            continue;
        }
        st.epolls[k].watched[w].edge = edge;
        let mut e = [0u8; 16];
        e[..4].copy_from_slice(&ready.to_le_bytes());
        e[EPOLL_DATA..EPOLL_DATA + 8].copy_from_slice(&x.data.to_le_bytes());
        if !st.copy_out(i, events + got * EPOLL_EVENT, &e[..EPOLL_EVENT as usize]) {
            return Out::Ret(err(EFAULT));
        }
        if x.events & EPOLLONESHOT != 0 {
            st.epolls[k].watched[w].events = 0;
        }
        got += 1;
    }
    if got > 0 || superior_sys::ticks() >= until {
        return Out::Ret(got);
    }
    Out::Block(Blocked::EpollWait { fd: epfd, events, max, until })
}

/// `poll`'s (and epoll's) readiness bits.
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;
const POLLERR: u16 = 8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;

/// Which of `POLLIN`, `POLLOUT`, `POLLERR` and `POLLHUP` open file `f`
/// is now: what `poll` and `epoll_wait` report (epoll's bits are the
/// same).
fn readiness(st: &State, f: usize) -> u16 {
    let o = st.files[f];
    match o.kind {
        FileKind::Tty => (if st.tty.readable() { POLLIN } else { 0 }) | POLLOUT,
        FileKind::PipeRead => {
            let pipe = &st.pipes[o.pipe as usize];
            (if pipe.len > 0 { POLLIN } else { 0 }) | if pipe.writers == 0 { POLLHUP } else { 0 }
        }
        FileKind::PipeWrite => {
            let pipe = &st.pipes[o.pipe as usize];
            if pipe.readers == 0 {
                POLLERR
            } else if (pipe.len as usize) < PIPE_BUF {
                POLLOUT
            } else {
                0
            }
        }
        FileKind::Socket => {
            let k = o.pipe as usize;
            (if sock::readable(k) { POLLIN } else { 0 })
                | (if sock::writable(k) { POLLOUT } else { 0 })
                | if sock::failed(k) { POLLERR } else { 0 }
        }
        // An epoll instance is readable when something it watches is
        // ready (one instance inside another is not followed further).
        FileKind::Epoll => 0,
        FileKind::EventFd => (if o.off > 0 { POLLIN } else { 0 }) | if o.off < u64::MAX - 1 { POLLOUT } else { 0 },
        FileKind::Unix => {
            let u = &st.unix[o.pipe as usize];
            match u.phase {
                unix::Phase::Listening => if u.nback > 0 { POLLIN } else { 0 },
                unix::Phase::Connected => {
                    let room = u.peer != 0 && st.unix[u.peer as usize - 1].room() > 0;
                    (if u.len > 0 || u.eof { POLLIN } else { 0 })
                        | (if room { POLLOUT } else { 0 })
                        | if u.broken { POLLHUP } else { 0 }
                }
                _ => POLLOUT | POLLHUP,
            }
        }
        FileKind::Node if st.fs.kind(o.ino) == Kind::Input => {
            if st.input[st.fs.size(o.ino) as usize & 1].len > 0 { POLLIN } else { 0 }
        }
        _ => POLLIN | POLLOUT,
    }
}

fn poll(st: &mut State, i: usize, fds: u64, n: u64, until: u64) -> Out {
    if n > 64 {
        return Out::Ret(err(EINVAL));
    }
    let mut ready = 0;
    for k in 0..n {
        let at = fds + 8 * k;
        let mut e = [0u8; 8];
        if !st.copy_in(i, at, &mut e) {
            return Out::Ret(err(EFAULT));
        }
        let fd = i32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let events = u16::from_le_bytes([e[4], e[5]]);
        let revents = if fd < 0 {
            0
        } else {
            match st.file(i, fd as u64) {
                None => POLLNVAL,
                Some(f) => readiness(st, f),
            }
        } & (events | POLLERR | POLLHUP | POLLNVAL);
        ready += (revents != 0) as u64;
        if !st.copy_out(i, at + 6, &revents.to_le_bytes()) {
            return Out::Ret(err(EFAULT));
        }
    }
    if ready > 0 || superior_sys::ticks() >= until {
        return Out::Ret(ready);
    }
    Out::Block(Blocked::Poll { fds, n, until })
}

/// Descriptor `fd`'s socket, and its file's flags.
fn sock_of(st: &State, i: usize, fd: u64) -> Result<(usize, u32), u64> {
    let o = st.files[st.file(i, fd).ok_or(EBADF)?];
    if o.kind != FileKind::Socket {
        return Err(sock::NOT_A_SOCKET);
    }
    Ok((o.pipe as usize, o.flags))
}

/// The address in the `sockaddr_in` or `sockaddr_in6` at `addr`.
fn sockaddr(st: &State, i: usize, addr: u64, len: u64) -> Result<sock::Addr, u64> {
    const EAFNOSUPPORT: u64 = 97;
    let mut b = [0u8; 24];
    let n = (len as usize).min(b.len());
    if n < 2 || !st.copy_in(i, addr, &mut b[..n]) {
        return Err(if n < 2 { EINVAL } else { EFAULT });
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_le_bytes([b[0], b[1]]) as u64 {
        sock::AF_INET if n >= 16 => Ok(sock::Addr::v4([b[4], b[5], b[6], b[7]], port)),
        sock::AF_INET6 if n >= 24 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[8..24]);
            Ok(sock::Addr { ip, port })
        }
        sock::AF_INET | sock::AF_INET6 => Err(EINVAL),
        _ => Err(EAFNOSUPPORT),
    }
}

/// `a` as socket `k`'s family's address at `addr` (if any): a
/// `sockaddr_in`, or a `sockaddr_in6` (an IPv4 address mapped), cut to
/// the length at `lenp`, which then says its whole length.
fn put_sockaddr(st: &mut State, i: usize, k: usize, a: sock::Addr, addr: u64, lenp: u64) -> Result<(), u64> {
    if addr == 0 {
        return Ok(());
    }
    let mut l = [0u8; 4];
    if !st.copy_in(i, lenp, &mut l) {
        return Err(EFAULT);
    }
    let mut b = [0u8; 28];
    let len = match a.ipv4() {
        Some(ip) if sock::get(k).family == sock::AF_INET => {
            b[..2].copy_from_slice(&(sock::AF_INET as u16).to_le_bytes());
            b[4..8].copy_from_slice(&ip);
            16
        }
        _ => {
            b[..2].copy_from_slice(&(sock::AF_INET6 as u16).to_le_bytes());
            b[8..24].copy_from_slice(&a.ip);
            28
        }
    };
    b[2..4].copy_from_slice(&a.port.to_be_bytes());
    let n = (u32::from_le_bytes(l) as usize).min(len);
    st.put(i, addr, &b[..n])?;
    st.put(i, lenp, &(len as u32).to_le_bytes()).map(|_| ())
}

/// A new socket's descriptor in process `i`.
fn new_socket(st: &mut State, i: usize, k: usize, ty: u64) -> Result<u64, u64> {
    let flags = O_RDWR | ty as u32 & O_NONBLOCK;
    let Some(f) = st.new_file(FileKind::Socket, 0, k as u8, flags) else {
        sock::close(k);
        return Err(ENFILE);
    };
    st.new_fd(i, f, 0, ty as u32 & O_CLOEXEC != 0).inspect_err(|_| {
        st.files[f].kind = FileKind::Closed;
        sock::close(k);
    })
}

/// A `msghdr`'s fields: the name and its length's address, the `iovec`s
/// and their count.
struct Msg {
    name: u64,
    namelen: u64,
    iov: u64,
    iovlen: u64,
}

fn msghdr(st: &State, i: usize, at: u64) -> Result<Msg, u64> {
    let w = |o: u64| st.word(i, at + o).ok_or(EFAULT);
    Ok(Msg { name: w(0)?, namelen: at + 8, iov: w(16)?, iovlen: w(24)?.min(64) })
}

/// The `iovec`s' bytes, gathered into `out` (as many as fit).
fn gather(st: &State, i: usize, iov: u64, cnt: u64, out: &mut [u8]) -> Result<usize, u64> {
    let mut n = 0;
    for k in 0..cnt {
        let (base, len) = (st.word(i, iov + 16 * k).ok_or(EFAULT)?, st.word(i, iov + 16 * k + 8).ok_or(EFAULT)?);
        let take = (len as usize).min(out.len() - n);
        if !st.copy_in(i, base, &mut out[n..n + take]) {
            return Err(EFAULT);
        }
        n += take;
    }
    Ok(n)
}

/// `data` scattered into the `iovec`s.
fn scatter(st: &mut State, i: usize, iov: u64, cnt: u64, mut data: &[u8]) -> Result<(), u64> {
    for k in 0..cnt {
        if data.is_empty() {
            break;
        }
        let (base, len) = (st.word(i, iov + 16 * k).ok_or(EFAULT)?, st.word(i, iov + 16 * k + 8).ok_or(EFAULT)?);
        let n = (len as usize).min(data.len());
        st.put(i, base, &data[..n])?;
        data = &data[n..];
    }
    Ok(())
}

/// The socket calls: TCP, UDP and ping sockets over IPv4 and IPv6, the
/// network server's ([`sock`]). One that must wait, on a descriptor
/// without `O_NONBLOCK` (or a send or receive without `MSG_DONTWAIT`),
/// waits.
fn net_call(st: &mut State, i: usize, call: Sys, a: [u64; 6]) -> Out {
    const EPROTONOSUPPORT: u64 = 93;
    const EAFNOSUPPORT: u64 = 97;
    const SOCK_RAW: u64 = 3;
    const MSG_PEEK: u64 = 2;
    const MSG_TRUNC: u64 = 0x20;
    const MSG_DONTWAIT: u64 = 0x40;
    const MSG_NOSIGNAL: u64 = 0x4000;
    let r = |v: Result<u64, u64>| Out::Ret(v.unwrap_or_else(err));
    if call == Sys::Socket && a[0] == unix::AF_UNIX || call == Sys::Socketpair {
        return unix_socket(st, i, call, a);
    }
    if call != Sys::Socket {
        if let Some(f) = st.file(i, a[0]).filter(|&f| st.files[f].kind == FileKind::Unix) {
            return unix_call(st, i, f, call, a);
        }
    }
    if call == Sys::Socket {
        if a[0] != sock::AF_INET && a[0] != sock::AF_INET6 {
            return Out::Ret(err(EAFNOSUPPORT));
        }
        let icmp = if a[0] == sock::AF_INET { 1 } else { 58 };
        let proto = match (a[1] & 0xf, a[2]) {
            (sock::SOCK_STREAM, 0 | 6) => sock::Proto::Tcp,
            (sock::SOCK_DGRAM, 0 | 17) => sock::Proto::Udp,
            // A ping socket, as Linux gives unprivileged programs.
            (sock::SOCK_DGRAM, p) if p == icmp => sock::Proto::Echo,
            // Raw sockets are for the privileged: ping falls back to the
            // kind above.
            (SOCK_RAW, _) => return Out::Ret(err(EPERM)),
            _ => return Out::Ret(err(EPROTONOSUPPORT)),
        };
        return r(sock::socket(a[0], proto).and_then(|k| new_socket(st, i, k, a[1])));
    }
    let (k, flags) = match sock_of(st, i, a[0]) {
        Ok(s) => s,
        Err(e) => return Out::Ret(err(e)),
    };
    let wait = |dontwait: bool, e: u64| e == sock::EAGAIN && flags & O_NONBLOCK == 0 && !dontwait;
    match call {
        Sys::Bind => r(sockaddr(st, i, a[1], a[2]).and_then(|w| sock::bind(k, w.port)).map(|_| 0)),
        Sys::Listen => r(sock::listen(k).map(|_| 0)),
        Sys::Connect => match sockaddr(st, i, a[1], a[2]).and_then(|w| sock::connect(k, w)) {
            Ok(()) => Out::Ret(0),
            Err(sock::EINPROGRESS) if flags & O_NONBLOCK == 0 => Out::Block(Blocked::Net { call, a }),
            Err(e) => Out::Ret(err(e)),
        },
        Sys::Accept => match sock::accept(k) {
            Ok(c) => {
                let peer = sock::get(c).peer.unwrap_or(sock::Addr::NONE);
                match new_socket(st, i, c, a[3]) {
                    Ok(fd) => r(put_sockaddr(st, i, c, peer, a[1], a[2]).map(|_| fd)),
                    Err(e) => Out::Ret(err(e)),
                }
            }
            Err(e) if wait(false, e) => Out::Block(Blocked::Net { call, a }),
            Err(e) => Out::Ret(err(e)),
        },
        // `sendto(fd, buf, len, flags, addr, addrlen)`, or `sendmsg(fd,
        // msg, flags)`.
        Sys::Sendto | Sys::Sendmsg => {
            let mut tmp = [0u8; 4096];
            let (n, name, namelen, mflags) = if call == Sys::Sendto {
                let n = a[2].min(tmp.len() as u64) as usize;
                if !st.copy_in(i, a[1], &mut tmp[..n]) {
                    return Out::Ret(err(EFAULT));
                }
                (n, a[4], a[5], a[3])
            } else {
                let m = match msghdr(st, i, a[1]) {
                    Ok(m) => m,
                    Err(e) => return Out::Ret(err(e)),
                };
                let n = match gather(st, i, m.iov, m.iovlen, &mut tmp) {
                    Ok(n) => n,
                    Err(e) => return Out::Ret(err(e)),
                };
                let len = st.word(i, m.namelen).unwrap_or(0) as u32 as u64;
                (n, m.name, len, a[2])
            };
            let to = if name != 0 && sock::get(k).proto != sock::Proto::Tcp {
                match sockaddr(st, i, name, namelen) {
                    Ok(w) => Some(w),
                    Err(e) => return Out::Ret(err(e)),
                }
            } else {
                None
            };
            match sock::send(k, &tmp[..n], to) {
                Ok(w) => Out::Ret(w as u64),
                Err(e) if wait(mflags & MSG_DONTWAIT != 0, e) => Out::Block(Blocked::Net { call, a }),
                Err(EPIPE) => {
                    if mflags & MSG_NOSIGNAL == 0 {
                        st.post(i, SIGPIPE);
                    }
                    Out::Ret(err(EPIPE))
                }
                Err(e) => Out::Ret(err(e)),
            }
        }
        // `recvfrom(fd, buf, len, flags, addr, addrlen)`, or
        // `recvmsg(fd, msg, flags)`: no control messages.
        Sys::Recvfrom | Sys::Recvmsg => {
            let mut tmp = [0u8; 4096];
            let (want, mflags, msg) = if call == Sys::Recvfrom {
                (a[2], a[3], None)
            } else {
                let m = match msghdr(st, i, a[1]) {
                    Ok(m) => m,
                    Err(e) => return Out::Ret(err(e)),
                };
                let mut total = 0u64;
                for c in 0..m.iovlen {
                    total = total.saturating_add(st.word(i, m.iov + 16 * c + 8).unwrap_or(0));
                }
                (total, a[2], Some(m))
            };
            let n = want.min(tmp.len() as u64) as usize;
            let got = match sock::recv(k, &mut tmp[..n], mflags & MSG_PEEK != 0) {
                Ok(g) => g,
                Err(e) if wait(mflags & MSG_DONTWAIT != 0, e) => return Out::Block(Blocked::Net { call, a }),
                Err(e) => return Out::Ret(err(e)),
            };
            let data = &tmp[..got.n];
            r(match msg {
                None => st.put(i, a[1], data).and_then(|_| put_sockaddr(st, i, k, got.from, a[4], a[5])),
                Some(m) => scatter(st, i, m.iov, m.iovlen, data)
                    .and_then(|_| put_sockaddr(st, i, k, got.from, m.name, m.namelen))
                    .and_then(|_| st.put(i, a[1] + 40, &0u64.to_le_bytes()))
                    .and_then(|_| {
                        let f = if got.full > got.n { MSG_TRUNC as u32 } else { 0 };
                        st.put(i, a[1] + 48, &f.to_le_bytes())
                    })
                    .map(|_| ()),
            }
            .map(|_| got.n as u64))
        }
        Sys::Shutdown => r(sock::shutdown(k, a[1]).map(|_| 0)),
        Sys::Getsockname => {
            let w = sock::name(k);
            r(put_sockaddr(st, i, k, w, a[1], a[2]).map(|_| 0))
        }
        Sys::Getpeername => r(sock::peer(k).and_then(|w| put_sockaddr(st, i, k, w, a[1], a[2])).map(|_| 0)),
        // Options are taken and do nothing.
        Sys::Setsockopt => Out::Ret(0),
        Sys::Getsockopt => {
            const SOL_SOCKET: u64 = 1;
            const SO_TYPE: u64 = 3;
            const SO_ERROR: u64 = 4;
            let v = match (a[1], a[2]) {
                (SOL_SOCKET, SO_ERROR) => sock::take_error(k),
                (SOL_SOCKET, SO_TYPE) => {
                    if sock::get(k).proto == sock::Proto::Tcp { sock::SOCK_STREAM } else { sock::SOCK_DGRAM }
                }
                _ => 0,
            };
            r(st.put(i, a[3], &(v as u32).to_le_bytes()).and_then(|_| st.put(i, a[4], &4u32.to_le_bytes())).map(|_| 0))
        }
        _ => Out::Ret(err(ENOSYS)),
    }
}

/// Unix socket errors.
const ENOTCONN: u64 = 107;
const EISCONN: u64 = 106;
const ECONNREFUSED: u64 = 111;
const EADDRINUSE: u64 = 98;
const EOPNOTSUPP: u64 = 95;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;

/// A `sockaddr_un`'s name: its path (to its first NUL), or, its first
/// byte 0, an abstract name (the rest of the given length).
fn sun_name(st: &State, i: usize, addr: u64, len: u64) -> Result<([u8; unix::NAME_MAX], usize), u64> {
    let mut b = [0u8; 2 + unix::NAME_MAX];
    let n = (len as usize).min(b.len());
    if n < 3 {
        return Err(EINVAL);
    }
    if !st.copy_in(i, addr, &mut b[..n]) {
        return Err(EFAULT);
    }
    if u16::from_le_bytes([b[0], b[1]]) as u64 != unix::AF_UNIX {
        return Err(EINVAL);
    }
    let path = &b[2..n];
    let l = if path[0] == 0 { path.len() } else { path.iter().position(|&c| c == 0).unwrap_or(path.len()) };
    let mut name = [0u8; unix::NAME_MAX];
    name[..l].copy_from_slice(&path[..l]);
    Ok((name, l))
}

/// Unix socket `k`'s name as a `sockaddr_un` at `addr` (if any), cut to
/// the length at `lenp`, which then says its whole length.
fn put_sun(st: &mut State, i: usize, k: Option<usize>, addr: u64, lenp: u64) -> Result<(), u64> {
    if addr == 0 {
        return Ok(());
    }
    let mut l = [0u8; 4];
    if !st.copy_in(i, lenp, &mut l) {
        return Err(EFAULT);
    }
    let mut b = [0u8; 3 + unix::NAME_MAX];
    b[..2].copy_from_slice(&(unix::AF_UNIX as u16).to_le_bytes());
    let mut len = 2;
    if let Some(k) = k {
        let name = st.unix[k].name();
        b[2..2 + name.len()].copy_from_slice(name);
        // A path's NUL counts; an abstract name has none.
        len += name.len() + (name.first().is_some_and(|&c| c != 0)) as usize;
    }
    let n = (u32::from_le_bytes(l) as usize).min(len);
    st.put(i, addr, &b[..n])?;
    st.put(i, lenp, &(len as u32).to_le_bytes()).map(|_| ())
}

/// A free Unix socket, made by process `pid`.
fn unix_new(st: &mut State, pid: u32) -> Result<usize, u64> {
    let k = st.unix.iter().position(|u| u.phase == unix::Phase::Free).ok_or(ENFILE)?;
    st.unix[k].reset(pid);
    Ok(k)
}

/// A descriptor in process `i` for Unix socket `k`, with `ty`'s
/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC`; the socket closed if there is none.
fn unix_fd(st: &mut State, i: usize, k: usize, ty: u64) -> Result<u64, u64> {
    let Some(f) = st.new_file(FileKind::Unix, 0, k as u8, O_RDWR | ty as u32 & O_NONBLOCK) else {
        st.unix_close(k);
        return Err(ENFILE);
    };
    st.new_fd(i, f, 0, ty as u32 & O_CLOEXEC != 0).inspect_err(|_| st.release(f))
}

/// `socket(AF_UNIX, SOCK_STREAM, 0)` and `socketpair`.
fn unix_socket(st: &mut State, i: usize, call: Sys, a: [u64; 6]) -> Out {
    const EAFNOSUPPORT: u64 = 97;
    const ESOCKTNOSUPPORT: u64 = 94;
    if a[0] != unix::AF_UNIX {
        return Out::Ret(err(EAFNOSUPPORT));
    }
    if a[1] & 0xf != sock::SOCK_STREAM {
        return Out::Ret(err(ESOCKTNOSUPPORT));
    }
    let pid = st.procs[i].pid;
    let one = |st: &mut State| unix_new(st, pid).and_then(|k| unix_fd(st, i, k, a[1]).map(|fd| (k, fd)));
    if call == Sys::Socket {
        return Out::Ret(one(st).map_or_else(err, |(_, fd)| fd));
    }
    let (k, fd) = match one(st) {
        Ok(s) => s,
        Err(e) => return Out::Ret(err(e)),
    };
    let (j, fd2) = match one(st) {
        Ok(s) => s,
        Err(e) => {
            st.close(i, fd as usize);
            return Out::Ret(err(e));
        }
    };
    for (x, y) in [(k, j), (j, k)] {
        st.unix[x].phase = unix::Phase::Connected;
        st.unix[x].peer = y as u8 + 1;
        st.unix[x].peer_pid = st.unix[y].pid;
    }
    let mut sv = [0u8; 8];
    sv[..4].copy_from_slice(&(fd as u32).to_le_bytes());
    sv[4..].copy_from_slice(&(fd2 as u32).to_le_bytes());
    Out::Ret(st.put(i, a[3], &sv).map_or_else(err, |_| 0))
}

/// Puts `data` (and the open files `rights`, each then holding a
/// reference) in Unix socket `k`'s peer's buffer: how many bytes, or
/// `EAGAIN` if it is full. Writing to a peer gone is `EPIPE`, and
/// `SIGPIPE` unless `nosignal`.
fn unix_send(st: &mut State, i: usize, k: usize, data: &[u8], rights: Option<(u8, [u8; unix::RIGHTS_FDS])>, nosignal: bool) -> Result<usize, u64> {
    let u = &st.unix[k];
    if u.phase != unix::Phase::Connected {
        return Err(ENOTCONN);
    }
    if u.peer == 0 || u.broken {
        if !nosignal {
            st.post(i, SIGPIPE);
        }
        return Err(EPIPE);
    }
    if data.is_empty() {
        return Ok(0);
    }
    let p = u.peer as usize - 1;
    if st.unix[p].room() == 0 {
        return Err(EAGAIN);
    }
    let n = st.unix[p].put(data, rights).ok_or(EAGAIN)?;
    if let Some((c, files)) = rights {
        for &f in &files[..c as usize] {
            st.files[f as usize].refs += 1;
        }
    }
    Ok(n)
}

/// The open files a `msghdr`'s control messages (`SCM_RIGHTS`) send.
fn rights_of(st: &State, i: usize, msg: u64) -> Result<Option<(u8, [u8; unix::RIGHTS_FDS])>, u64> {
    let (control, len) = (st.word(i, msg + 32).ok_or(EFAULT)?, st.word(i, msg + 40).ok_or(EFAULT)?);
    let mut out = [0u8; unix::RIGHTS_FDS];
    let mut n = 0;
    let mut at = 0;
    while at + 16 <= len {
        let clen = st.word(i, control + at).ok_or(EFAULT)?;
        let kind = st.word(i, control + at + 8).ok_or(EFAULT)?;
        if clen < 16 || at + clen > len {
            return Err(EINVAL);
        }
        // SOL_SOCKET, SCM_RIGHTS.
        if kind == 1 | 1 << 32 {
            for c in 0..(clen - 16) / 4 {
                let mut b = [0u8; 4];
                if !st.copy_in(i, control + at + 16 + 4 * c, &mut b) {
                    return Err(EFAULT);
                }
                let f = st.file(i, u32::from_le_bytes(b) as u64).ok_or(EBADF)?;
                if n == unix::RIGHTS_FDS {
                    return Err(EINVAL);
                }
                out[n] = f as u8;
                n += 1;
            }
        }
        at += (clen + 7) & !7;
    }
    Ok((n > 0).then_some((n as u8, out)))
}

/// Gives the open files that came with a message to process `i` as new
/// descriptors, written as an `SCM_RIGHTS` control message to the
/// `msghdr` at `msg`; those that do not fit are closed (`MSG_CTRUNC`).
/// Its flags.
fn give_rights(st: &mut State, i: usize, msg: u64, r: Option<unix::Rights>, cloexec: bool) -> Result<u32, u64> {
    const MSG_CTRUNC: u32 = 8;
    let (control, len) = (st.word(i, msg + 32).ok_or(EFAULT)?, st.word(i, msg + 40).ok_or(EFAULT)?);
    let Some(r) = r else {
        st.put(i, msg + 40, &0u64.to_le_bytes())?;
        return Ok(0);
    };
    let files = &r.files[..r.n as usize];
    let room = (len.saturating_sub(16) / 4) as usize;
    let mut b = [0u8; 16 + 4 * unix::RIGHTS_FDS];
    let mut n = 0;
    for (c, &f) in files.iter().enumerate() {
        let fd = if c < room { st.new_fd(i, f as usize, 0, cloexec).ok() } else { None };
        match fd {
            Some(fd) => {
                b[16 + 4 * n..20 + 4 * n].copy_from_slice(&(fd as u32).to_le_bytes());
                n += 1;
            }
            None => st.release(f as usize),
        }
    }
    let flags = if n < files.len() { MSG_CTRUNC } else { 0 };
    if n == 0 {
        st.put(i, msg + 40, &0u64.to_le_bytes())?;
        return Ok(flags);
    }
    let clen = 16 + 4 * n as u64;
    b[..8].copy_from_slice(&clen.to_le_bytes());
    b[8..16].copy_from_slice(&(1u64 | 1 << 32).to_le_bytes());
    st.put(i, control, &b[..clen as usize])?;
    st.put(i, msg + 40, &((clen + 7) & !7).to_le_bytes())?;
    Ok(flags)
}

/// The socket calls on Unix socket file `f`.
fn unix_call(st: &mut State, i: usize, f: usize, call: Sys, a: [u64; 6]) -> Out {
    use unix::Phase;
    const MSG_PEEK: u64 = 2;
    const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
    let r = |v: Result<u64, u64>| Out::Ret(v.unwrap_or_else(err));
    let (k, flags) = (st.files[f].pipe as usize, st.files[f].flags);
    let wait = |dontwait: bool| flags & O_NONBLOCK == 0 && !dontwait;
    let phase = st.unix[k].phase;
    match call {
        Sys::Bind => {
            let (name, len) = match sun_name(st, i, a[1], a[2]) {
                Ok(n) => n,
                Err(e) => return Out::Ret(err(e)),
            };
            if phase != Phase::New || st.unix[k].name_len != 0 || len == 0 {
                return Out::Ret(err(EINVAL));
            }
            if st.unix.iter().any(|u| u.phase != Phase::Free && u.name() == &name[..len]) {
                return Out::Ret(err(EADDRINUSE));
            }
            let u = &mut st.unix[k];
            u.name = name;
            u.name_len = len as u8;
            Out::Ret(0)
        }
        Sys::Listen => match phase {
            Phase::New if st.unix[k].name_len != 0 => {
                st.unix[k].phase = Phase::Listening;
                Out::Ret(0)
            }
            Phase::Listening => Out::Ret(0),
            _ => Out::Ret(err(EINVAL)),
        },
        Sys::Connect => {
            match phase {
                Phase::Connected => return Out::Ret(err(EISCONN)),
                Phase::Listening => return Out::Ret(err(EINVAL)),
                _ => {}
            }
            let (name, len) = match sun_name(st, i, a[1], a[2]) {
                Ok(n) => n,
                Err(e) => return Out::Ret(err(e)),
            };
            let Some(l) = st.unix.iter().position(|u| u.phase == Phase::Listening && u.name() == &name[..len]) else {
                return Out::Ret(err(ECONNREFUSED));
            };
            if st.unix[l].nback as usize == unix::BACKLOG {
                return if wait(false) { Out::Block(Blocked::Net { call, a }) } else { Out::Ret(err(EAGAIN)) };
            }
            let s = match unix_new(st, st.unix[l].pid) {
                Ok(s) => s,
                Err(e) => return Out::Ret(err(e)),
            };
            let (lname, lname_len) = (st.unix[l].name, st.unix[l].name_len);
            for (x, y) in [(k, s), (s, k)] {
                st.unix[x].phase = Phase::Connected;
                st.unix[x].peer = y as u8 + 1;
                st.unix[x].peer_pid = st.unix[y].pid;
            }
            st.unix[s].name = lname;
            st.unix[s].name_len = lname_len;
            let ln = &mut st.unix[l];
            ln.backlog[ln.nback as usize] = s as u8 + 1;
            ln.nback += 1;
            Out::Ret(0)
        }
        Sys::Accept => {
            if phase != Phase::Listening {
                return Out::Ret(err(EINVAL));
            }
            let u = &mut st.unix[k];
            if u.nback == 0 {
                return if wait(false) { Out::Block(Blocked::Net { call, a }) } else { Out::Ret(err(EAGAIN)) };
            }
            let s = u.backlog[0] as usize - 1;
            u.backlog.copy_within(1.., 0);
            u.nback -= 1;
            // Its peer, which connected, has most likely no name.
            let peer = st.unix[s].peer;
            let fd = match unix_fd(st, i, s, a[3]) {
                Ok(fd) => fd,
                Err(e) => return Out::Ret(err(e)),
            };
            let named = (peer != 0 && st.unix[peer as usize - 1].name_len != 0).then(|| peer as usize - 1);
            r(put_sun(st, i, named, a[1], a[2]).map(|_| fd))
        }
        Sys::Sendto | Sys::Sendmsg => {
            let mut tmp = [0u8; 4096];
            let (n, rights, mflags) = if call == Sys::Sendto {
                let n = a[2].min(tmp.len() as u64) as usize;
                if !st.copy_in(i, a[1], &mut tmp[..n]) {
                    return Out::Ret(err(EFAULT));
                }
                (n, None, a[3])
            } else {
                let m = match msghdr(st, i, a[1]) {
                    Ok(m) => m,
                    Err(e) => return Out::Ret(err(e)),
                };
                match gather(st, i, m.iov, m.iovlen, &mut tmp).and_then(|n| Ok((n, rights_of(st, i, a[1])?))) {
                    Ok((n, rights)) => (n, rights, a[2]),
                    Err(e) => return Out::Ret(err(e)),
                }
            };
            match unix_send(st, i, k, &tmp[..n], rights, mflags & MSG_NOSIGNAL != 0) {
                Ok(w) => Out::Ret(w as u64),
                Err(EAGAIN) if wait(mflags & MSG_DONTWAIT != 0) => Out::Block(Blocked::Net { call, a }),
                Err(e) => Out::Ret(err(e)),
            }
        }
        Sys::Recvfrom | Sys::Recvmsg => {
            if phase != Phase::Connected {
                return Out::Ret(err(if phase == Phase::Listening { EINVAL } else { ENOTCONN }));
            }
            let mut tmp = [0u8; 4096];
            let (want, mflags, msg) = if call == Sys::Recvfrom {
                (a[2], a[3], None)
            } else {
                let m = match msghdr(st, i, a[1]) {
                    Ok(m) => m,
                    Err(e) => return Out::Ret(err(e)),
                };
                let mut total = 0u64;
                for c in 0..m.iovlen {
                    total = total.saturating_add(st.word(i, m.iov + 16 * c + 8).unwrap_or(0));
                }
                (total, a[2], Some(m))
            };
            let u = &mut st.unix[k];
            if u.len == 0 && !u.eof {
                return if wait(mflags & MSG_DONTWAIT != 0) { Out::Block(Blocked::Net { call, a }) } else { Out::Ret(err(EAGAIN)) };
            }
            let want = want.min(tmp.len() as u64) as usize;
            let (n, rights) = if mflags & MSG_PEEK != 0 { (u.peek(&mut tmp[..want]), None) } else { u.take(&mut tmp[..want]) };
            let data = &tmp[..n];
            r(match msg {
                None => {
                    if let Some(rr) = rights {
                        for &f in &rr.files[..rr.n as usize] {
                            st.release(f as usize);
                        }
                    }
                    st.put(i, a[1], data).and_then(|_| if a[4] != 0 { st.put(i, a[5], &0u32.to_le_bytes()) } else { Ok(0) })
                }
                Some(m) => scatter(st, i, m.iov, m.iovlen, data)
                    .and_then(|_| if m.name != 0 { st.put(i, m.namelen, &0u32.to_le_bytes()) } else { Ok(0) })
                    .and_then(|_| give_rights(st, i, a[1], rights, mflags & MSG_CMSG_CLOEXEC != 0))
                    .and_then(|fl| st.put(i, a[1] + 48, &fl.to_le_bytes())),
            }
            .map(|_| n as u64))
        }
        Sys::Shutdown => {
            if phase != Phase::Connected {
                return Out::Ret(err(ENOTCONN));
            }
            let peer = st.unix[k].peer;
            // SHUT_RD, SHUT_WR, SHUT_RDWR.
            if a[1] != 1 {
                st.unix[k].eof = true;
            }
            if a[1] != 0 && peer != 0 {
                st.unix[peer as usize - 1].eof = true;
            }
            Out::Ret(0)
        }
        Sys::Getsockname => r(put_sun(st, i, Some(k).filter(|&k| st.unix[k].name_len != 0), a[1], a[2]).map(|_| 0)),
        Sys::Getpeername => match st.unix[k].peer {
            0 => Out::Ret(err(ENOTCONN)),
            p => {
                let p = p as usize - 1;
                r(put_sun(st, i, Some(p).filter(|&p| st.unix[p].name_len != 0), a[1], a[2]).map(|_| 0))
            }
        },
        Sys::Setsockopt => Out::Ret(0),
        Sys::Getsockopt => {
            const SOL_SOCKET: u64 = 1;
            const SO_TYPE: u64 = 3;
            const SO_SNDBUF: u64 = 7;
            const SO_RCVBUF: u64 = 8;
            const SO_PEERCRED: u64 = 17;
            const SO_ACCEPTCONN: u64 = 30;
            let mut b = [0u8; 12];
            let len = match (a[1], a[2]) {
                (SOL_SOCKET, SO_PEERCRED) => {
                    b[..4].copy_from_slice(&st.unix[k].peer_pid.to_le_bytes());
                    12
                }
                (SOL_SOCKET, SO_TYPE) => {
                    b[0] = sock::SOCK_STREAM as u8;
                    4
                }
                (SOL_SOCKET, SO_ACCEPTCONN) => {
                    b[0] = (phase == Phase::Listening) as u8;
                    4
                }
                // The buffer's bytes, both ways (Firefox's IPC requires a
                // size, and writes no more than that at a time).
                (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                    b[..4].copy_from_slice(&(unix::BUF as u32).to_le_bytes());
                    4
                }
                _ => 4,
            };
            let mut l = [0u8; 4];
            if !st.copy_in(i, a[4], &mut l) {
                return Out::Ret(err(EFAULT));
            }
            let n = (u32::from_le_bytes(l) as usize).min(len);
            r(st.put(i, a[3], &b[..n]).and_then(|_| st.put(i, a[4], &(len as u32).to_le_bytes())).map(|_| 0))
        }
        _ => Out::Ret(err(EOPNOTSUPP)),
    }
}

/// `setitimer` for the real-time timer (`ITIMER_REAL`): `SIGALRM` after
/// the time in `new` (0: none), then every interval; what was left
/// written to `old`. To the tick.
fn setitimer(st: &mut State, i: usize, which: u64, new: u64, old: u64) -> Result<u64, u64> {
    if which != 0 {
        return Err(EINVAL);
    }
    let now = superior_sys::ticks();
    let to_ticks = |sec: u64, usec: u64| sec.saturating_mul(TICK_HZ).saturating_add((usec * TICK_HZ).div_ceil(1_000_000));
    let timeval = |t: u64| [t / TICK_HZ, t % TICK_HZ * (1_000_000 / TICK_HZ)];
    let p = &st.procs[i];
    let left = if p.alarm != 0 { p.alarm.saturating_sub(now).max(1) } else { 0 };
    let was = [timeval(p.alarm_every), timeval(left)];
    if new != 0 {
        let mut w = [0u64; 4];
        for (k, v) in w.iter_mut().enumerate() {
            *v = st.word(i, new + 8 * k as u64).ok_or(EFAULT)?;
        }
        if w[1] >= 1_000_000 || w[3] >= 1_000_000 {
            return Err(EINVAL);
        }
        let (every, first) = (to_ticks(w[0], w[1]), to_ticks(w[2], w[3]));
        let p = &mut st.procs[i];
        p.alarm = if first != 0 { now + first } else { 0 };
        p.alarm_every = every;
    }
    if old != 0 {
        let mut b = [0u8; 32];
        for (k, v) in was.iter().flatten().enumerate() {
            b[8 * k..8 * k + 8].copy_from_slice(&v.to_le_bytes());
        }
        st.put(i, old, &b)?;
    }
    Ok(0)
}

/// The process `pid` names for `getpgid` and `getsid` (0: the caller).
fn group_of(st: &State, i: usize, pid: u64) -> Result<usize, u64> {
    if pid == 0 {
        return Ok(i);
    }
    st.procs.iter().position(|p| p.used && p.pid as u64 == pid).ok_or(ESRCH)
}

/// `setpgid`: the caller or a child of its into group `pgid` (0: its own
/// pid), within its session.
fn setpgid(st: &mut State, i: usize, pid: u64, pgid: u64) -> Result<u64, u64> {
    let me = st.procs[i].pid;
    let k = if pid == 0 { i } else { group_of(st, i, pid)? };
    let p = &st.procs[k];
    if k != i && p.ppid != me {
        return Err(ESRCH);
    }
    if p.sid != st.procs[i].sid || p.pid == p.sid {
        return Err(EPERM);
    }
    let pgid = if pgid == 0 { p.pid } else { pgid as u32 };
    if pgid != p.pid && !st.procs.iter().any(|q| q.used && q.pgid == pgid && q.sid == p.sid) {
        return Err(EPERM);
    }
    st.procs[k].pgid = pgid;
    Ok(0)
}

/// `clock_nanosleep` (`nanosleep` with clock 0 and no flags): sleeps
/// until the time in `req`, relative or (`TIMER_ABSTIME`) absolute, to
/// the tick.
fn nanosleep(st: &mut State, i: usize, flags: u64, req: u64) -> Out {
    let (Some(sec), Some(nsec)) = (st.word(i, req), st.word(i, req + 8)) else { return Out::Ret(err(EFAULT)) };
    if nsec >= 1_000_000_000 {
        return Out::Ret(err(EINVAL));
    }
    let ticks = sec.saturating_mul(TICK_HZ).saturating_add((nsec * TICK_HZ).div_ceil(1_000_000_000));
    let until = if flags & 1 != 0 { ticks } else { superior_sys::ticks().saturating_add(ticks) };
    if until <= superior_sys::ticks() {
        return Out::Ret(0);
    }
    Out::Block(Blocked::Sleep { until })
}

/// The terminal's `ioctl`s: its settings, window size and foreground
/// group. Anything else is not a terminal.
/// Takes the framebuffer window's events from the compositor, as Linux's
/// input devices give them: a key (the modifier keys first, as their
/// byte changed) to the keys' device; the pointer's place (absolute, in
/// the window), its buttons and the wheel to the pointer's; each change a
/// report (`SYN_REPORT` after it).
fn input_events(st: &mut State) {
    let Some(n) = st.fb_window.checked_sub(1) else { return };
    let now = superior_sys::ticks();
    while let Some(m) = fb_call(window::next(n), None).filter(|m| m[0] == 0) {
        let (a, b) = (m[2], m[3]);
        match m[1] {
            window::KEY => {
                let k = &mut st.input[0];
                let mods = (b >> 8) as u8;
                let changed = mods ^ st.input_mods;
                for bit in 0..8 {
                    if changed & 1 << bit != 0 {
                        k.push(now, EV_KEY, MOD_KEYS[bit], (mods >> bit & 1) as i32);
                    }
                }
                st.input_mods = mods;
                if let Some(&code) = HID_KEYS.get(a as usize).filter(|&&c| c != 0) {
                    k.push(now, EV_KEY, code as u16, match b & 3 { 1 => 1, 3 => 2, _ => 0 });
                }
                k.push(now, EV_SYN, 0, 0);
            }
            window::POINTER => {
                let p = &mut st.input[1];
                let at = (a as u16 as i16 as i32, (a >> 16) as u16 as i16 as i32);
                if at.0 != st.input_at.0 {
                    p.push(now, EV_ABS, 0, at.0);
                }
                if at.1 != st.input_at.1 {
                    p.push(now, EV_ABS, 1, at.1);
                }
                let changed = b as u8 ^ st.input_buttons;
                for bit in 0..3 {
                    if changed & 1 << bit != 0 {
                        p.push(now, EV_KEY, BTN_LEFT + bit, (b >> bit & 1) as i32);
                    }
                }
                (st.input_at, st.input_buttons) = (at, b as u8);
                p.push(now, EV_SYN, 0, 0);
            }
            window::WHEEL => {
                let p = &mut st.input[1];
                let (up, right) = (b as u32 as i32, (b >> 32) as u32 as i32);
                if up != 0 {
                    p.push(now, EV_REL, REL_WHEEL, up);
                }
                if right != 0 {
                    p.push(now, EV_REL, REL_HWHEEL, right);
                }
                p.push(now, EV_SYN, 0, 0);
            }
            _ => {}
        }
    }
}

/// The input devices' ioctls (evdev's), as Linux answers them: the
/// driver's version, the device's id and name, which event types and
/// codes it gives (bit masks), the pointer's axes, and grabbing it (it is
/// this window's alone already). Device 0 is the keys, 1 the pointer.
fn input_ioctl(st: &mut State, i: usize, d: usize, cmd: u64, arg: u64) -> Result<u64, u64> {
    let (size, ty, nr) = ((cmd >> 16 & 0x3fff) as usize, cmd >> 8 & 0xff, cmd & 0xff);
    if ty != b'E' as u64 {
        return Err(ENOTTY);
    }
    let mut out = [0u8; 96];
    let set = |b: &mut [u8; 96], bit: usize| b[bit / 8] |= 1 << (bit % 8);
    let n = match nr {
        // EVIOCGVERSION, EVIOCGID (a virtual bus).
        0x01 => return st.put(i, arg, &0x0001_0001u32.to_le_bytes()),
        0x02 => return st.put(i, arg, &[6, 0, 0, 0, d as u8 + 1, 0, 1, 0]),
        // EVIOCGNAME: as much of it as fits, with its NUL.
        0x06 => {
            let name: &[u8] = if d == 0 { b"Superior keyboard\0" } else { b"Superior pointer\0" };
            let n = name.len().min(size);
            out[..n].copy_from_slice(&name[..n]);
            n
        }
        // EVIOCGBIT for the event types, then for keys, relative and
        // absolute axes.
        0x20 => {
            for t in if d == 0 { &[EV_SYN, EV_KEY][..] } else { &[EV_SYN, EV_KEY, EV_REL, EV_ABS][..] } {
                set(&mut out, *t as usize);
            }
            size.min(4)
        }
        0x21 => {
            if d == 0 {
                HID_KEYS.iter().map(|&k| k as u16).chain(MOD_KEYS).for_each(|k| set(&mut out, k as usize));
            } else {
                (0..3).for_each(|b| set(&mut out, BTN_LEFT as usize + b));
            }
            out[0] &= !1;
            size.min(96)
        }
        0x22 if d == 1 => {
            set(&mut out, REL_WHEEL as usize);
            set(&mut out, REL_HWHEEL as usize);
            size.min(2)
        }
        0x23 if d == 1 => {
            set(&mut out, 0);
            set(&mut out, 1);
            size.min(8)
        }
        // Other types (and these on the keys): none of them. The keys,
        // lights, sounds and switches held, and the properties: none.
        0x09 | 0x18..=0x1b | 0x20..=0x3f => size.min(96),
        // EVIOCGABS for x and y: where the pointer is, in the window.
        0x40 | 0x41 if d == 1 => {
            let (value, max) = if nr == 0x40 { (st.input_at.0, FB_W - 1) } else { (st.input_at.1, FB_H - 1) };
            let mut a = [0u8; 24];
            a[..4].copy_from_slice(&value.to_le_bytes());
            a[8..12].copy_from_slice(&(max as i32).to_le_bytes());
            return st.put(i, arg, &a);
        }
        // EVIOCGRAB: it is.
        0x90 => return Ok(0),
        _ => return Err(EINVAL),
    };
    st.put(i, arg, &out[..n]).map(|_| n as u64)
}

/// A call to the compositor, lending the page in slot `grant`: its answer,
/// or `None` if the call failed (no compositor, or it restarted).
fn fb_call(m: [u64; 4], grant: Option<u64>) -> Option<[u64; 4]> {
    let x = CapTransfer { grant: grant.map(|s| s as u16), accept: None };
    let r = superior_sys::syscall_x(Syscall::Call, WINDOWS, m, x);
    (r.status == 0).then_some(r.msg)
}

/// The framebuffer's ioctls, as Linux's fbdev answers them: its mode
/// (`FBIOGET_VSCREENINFO`; setting one is answered with the one it has),
/// its layout (`FBIOGET_FSCREENINFO`), panning (which shows it) and
/// blanking (nothing to do).
fn fb_ioctl(st: &mut State, i: usize, cmd: u64, arg: u64) -> Result<u64, u64> {
    const FBIOGET_VSCREENINFO: u64 = 0x4600;
    const FBIOPUT_VSCREENINFO: u64 = 0x4601;
    const FBIOGET_FSCREENINFO: u64 = 0x4602;
    const FBIOPAN_DISPLAY: u64 = 0x4606;
    const FBIOBLANK: u64 = 0x4611;
    let word = |b: &mut [u8], at: usize, v: u64| b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
    match cmd {
        FBIOGET_VSCREENINFO | FBIOPUT_VSCREENINFO => {
            // struct fb_var_screeninfo: the visible and virtual sizes, 32
            // bits a pixel, red, green and blue (offset, length) at 16, 8
            // and 0, and the screen's size in millimetres unknown.
            let mut v = [0u8; 160];
            for (at, x) in [(0, FB_W), (4, FB_H), (8, FB_W), (12, FB_H), (24, 32), (32, 16), (36, 8), (44, 8), (48, 8), (60, 8)] {
                word(&mut v, at, x);
            }
            word(&mut v, 88, u32::MAX as u64);
            word(&mut v, 92, u32::MAX as u64);
            st.put(i, arg, &v)
        }
        FBIOGET_FSCREENINFO => {
            // struct fb_fix_screeninfo: its name, length, packed pixels in
            // true colour, and the bytes from one row to the next.
            let mut f = [0u8; 80];
            f[..8].copy_from_slice(b"superior");
            word(&mut f, 24, FB_PAGES * PAGE);
            word(&mut f, 36, 2);
            word(&mut f, 48, FB_W * 4);
            st.put(i, arg, &f)
        }
        FBIOPAN_DISPLAY => {
            st.fb_show();
            Ok(0)
        }
        FBIOBLANK => Ok(0),
        _ => Err(ENOTTY),
    }
}

fn ioctl(st: &mut State, i: usize, fd: u64, cmd: u64, arg: u64) -> Result<u64, u64> {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TIOCSCTTY: u64 = 0x540e;
    const TIOCGPGRP: u64 = 0x540f;
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    const FIONREAD: u64 = 0x541b;
    const TIOCNOTTY: u64 = 0x5422;
    const TIOCGSID: u64 = 0x5429;
    let f = st.file(i, fd).ok_or(EBADF)?;
    if st.files[f].kind == FileKind::Node && st.fs.kind(st.files[f].ino) == Kind::Fb {
        return fb_ioctl(st, i, cmd, arg);
    }
    if st.files[f].kind == FileKind::Node && st.fs.kind(st.files[f].ino) == Kind::Input {
        let d = st.fs.size(st.files[f].ino) as usize & 1;
        return input_ioctl(st, i, d, cmd, arg);
    }
    if st.files[f].kind != FileKind::Tty {
        return Err(ENOTTY);
    }
    match cmd {
        TCGETS => {
            let t = st.tty.termios;
            st.put(i, arg, &t)
        }
        TCSETS | TCSETSW | TCSETSF => {
            let mut t = [0u8; tty::TERMIOS_LEN];
            if !st.copy_in(i, arg, &mut t) {
                return Err(EFAULT);
            }
            st.tty.set(t, cmd == TCSETSF);
            Ok(0)
        }
        TIOCGPGRP => {
            let fg = st.tty.fg;
            st.put(i, arg, &fg.to_le_bytes())
        }
        TIOCSPGRP => {
            let mut b = [0u8; 4];
            if !st.copy_in(i, arg, &mut b) {
                return Err(EFAULT);
            }
            let pgid = u32::from_le_bytes(b);
            if !st.procs.iter().any(|p| p.used && !p.zombie && p.pgid == pgid) {
                return Err(EPERM);
            }
            st.tty.fg = pgid;
            Ok(0)
        }
        TIOCGWINSZ => {
            let mut w = [0u8; 8];
            w[..2].copy_from_slice(&st.tty.rows.to_le_bytes());
            w[2..4].copy_from_slice(&st.tty.cols.to_le_bytes());
            st.put(i, arg, &w)
        }
        TIOCSWINSZ => {
            let mut w = [0u8; 8];
            if !st.copy_in(i, arg, &mut w) {
                return Err(EFAULT);
            }
            st.tty.rows = u16::from_le_bytes([w[0], w[1]]);
            st.tty.cols = u16::from_le_bytes([w[2], w[3]]);
            Ok(0)
        }
        FIONREAD => {
            let n = st.tty.available() as u32;
            st.put(i, arg, &n.to_le_bytes())
        }
        TIOCGSID => {
            let sid = st.procs[i].sid;
            st.put(i, arg, &sid.to_le_bytes())
        }
        TIOCSCTTY | TIOCNOTTY => Ok(0),
        _ => Err(EINVAL),
    }
}

/// Bytes joined into a fixed buffer.
trait ConcatInto {
    fn concat_into<const N: usize>(&self) -> Buf<N>;
}

struct Buf<const N: usize> {
    b: [u8; N],
    n: usize,
}

impl<const N: usize> Buf<N> {
    fn as_slice(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

impl ConcatInto for [&[u8]] {
    fn concat_into<const N: usize>(&self) -> Buf<N> {
        let mut out = Buf { b: [0; N], n: 0 };
        for part in self {
            let m = part.len().min(N - out.n);
            out.b[out.n..out.n + m].copy_from_slice(&part[..m]);
            out.n += m;
        }
        out
    }
}

/// Joins words with spaces, for messages: at most the second field's bytes
/// of them, the last three "..." if there were more.
struct Joined<'a>(&'a [&'a str], usize);

impl core::fmt::Display for Joined<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let mut left = self.1;
        for (i, w) in self.0.iter().enumerate() {
            let w = if i > 0 { [" ", w] } else { ["", w] };
            for part in w {
                if part.len() > left {
                    let mut end = left.saturating_sub(3).min(part.len());
                    while !part.is_char_boundary(end) {
                        end -= 1;
                    }
                    f.write_str(&part[..end])?;
                    return f.write_str("...");
                }
                f.write_str(part)?;
                left -= part.len();
            }
        }
        Ok(())
    }
}

/// A run's outcome, `how` (" exited with status 0"), after its arguments:
/// as many of them as leave room for `how` on the console's line (200
/// bytes with its end), so a long run's outcome is never cut off.
fn ran(argv: &[&str], how: core::fmt::Arguments) {
    struct Tail {
        buf: [u8; 96],
        len: usize,
    }
    impl core::fmt::Write for Tail {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.buf.len() - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
            Ok(())
        }
    }
    let mut t = Tail { buf: [0; 96], len: 0 };
    let _ = core::fmt::Write::write_fmt(&mut t, how);
    let how = core::str::from_utf8(&t.buf[..t.len]).unwrap_or(" ?");
    let room = 199 - "linux: ".len() - how.len();
    say!("linux: {}{how}", Joined(argv, room));
}

/// The applets `/bin` links to BusyBox.
const APPLETS: &[&str] = &[
    "sh", "ash", "echo", "cat", "ls", "wc", "seq", "mkdir", "rmdir", "rm", "touch", "true", "false", "uname", "awk",
    "sort", "head", "tail", "grep", "tr", "env", "pwd", "test", "[", "basename", "dirname", "cp", "mv", "ln", "printf",
    "expr", "cut", "uniq", "sed", "xargs", "find", "stat", "readlink", "sleep", "yes", "tee", "od", "stty",
    "kill", "gzip", "md5sum", "nproc", "wget", "nc", "ping", "ping6", "tar",
];

/// What the test runs, and the exit status each must end with. They share
/// one file tree, so the last sees what the others left.
const RUNS: &[(&[&str], u32)] = &[
    (&["busybox", "echo", "hello from Linux"], 0),
    (&["busybox", "uname", "-sm"], 0),
    (&["busybox", "sh", "-c", "echo $((6 * 7)) from the shell; exit 3"], 3),
    // Floating point: the FPU's registers are the thread's own.
    (&["busybox", "awk", "BEGIN { printf \"pi is %.6f\\n\", atan2(0, -1) }"], 0),
    // Processes: fork, execve and wait4, the exit status passed on.
    (&["sh", "-c", "false; echo false said $?; /bin/true && echo true said $?"], 0),
    // A pipeline: two children joined by a pipe.
    (&["sh", "-c", "seq 1 1000 | wc -l"], 0),
    (&["sh", "-c", "seq 1 5 | sort -r | tr '\\n' ' '; echo"], 0),
    // Files: redirections, directories, renames, removal.
    (&["sh", "-c", "mkdir -p /tmp/notes && echo first line > /tmp/notes/a && echo second line >> /tmp/notes/a && cat /tmp/notes/a"], 0),
    (&["sh", "-c", "cd /tmp/notes && cp a b && mv b c && ls && wc -c < c && rm a && ls"], 0),
    // What the last run left is still there.
    (&["cat", "/tmp/notes/c"], 0),
    (&["sh", "-c", "cat /tmp/missing; echo cat said $?"], 0),
    // Signals: a handler (the shell's trap) run and returned from; a
    // sleeping child ended by one, its status 128 + 15; a writer ended by
    // SIGPIPE when its reader is gone; a timed sleep.
    (&["sh", "-c", "trap 'echo trapped USR1' USR1; kill -USR1 $$; echo after the trap"], 0),
    (&["sh", "-c", "sleep 30 & kill $!; wait $!; echo status after kill $?"], 0),
    (&["sh", "-c", "yes | head -n 3 | wc -l"], 0),
    (&["sh", "-c", "sleep 1 && echo slept"], 0),
    // A handler that changes the floating-point and SIMD registers leaves
    // them as they were for the code it interrupted (they are in the
    // signal frame): a program of our own, no C library.
    (&["sh", "-c", "fptest && echo fptest said $?"], 0),
    // A process's threads on two CPUs at once (smptest, of our own), and
    // as many CPUs as there are online for programs that ask.
    (&["sh", "-c", "smptest && echo smptest said $? && echo cpus $(nproc)"], 0),
    // Memory unmapped is given back and used again: far more mapped,
    // touched and unmapped than a process has (mmaptest, of our own).
    (&["sh", "-c", "mmaptest && echo mmaptest said $?"], 0),
    // A program linked against glibc (Debian's GNU hello): glibc's
    // dynamic linker loads its C library.
    (&["sh", "-c", "hello && echo hello said $?"], 0),
    // A toolchain: make has tcc compile, assemble and link a C program
    // against musl, and the program it made, a file of the tree, runs.
    (
        &[
            "sh",
            "-c",
            r#"mkdir -p /tmp/cc && cd /tmp/cc && printf '#include <stdio.h>\nint main(void) { printf("built by tcc: %%d\\n", 6 * 7); return 0; }\n' > hi.c && printf 'hi: hi.c\n\ttcc -o hi hi.c\n' > Makefile && make && ./hi"#,
        ],
        0,
    ),
    // GNU binutils: as assembles a string (data alone, the same on both
    // ISAs), tcc compiles the C that prints it, and ld links the two
    // against musl, the start files and the dynamic linker given.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf '.section .rodata\n.globl greeting\ngreeting: .asciz "assembled by as, linked by ld"\n' > msg.s && as -o msg.o msg.s && printf '#include <stdio.h>\nextern const char greeting[];\nint main(void) { puts(greeting); return 0; }\n' > main.c && tcc -c -o main.o main.c && ld -o linked -dynamic-linker /lib/ld-musl-$(uname -m).so.1 /usr/lib/crt1.o /usr/lib/crti.o main.o msg.o -L/usr/lib -lc /usr/lib/crtn.o && ./linked"#,
        ],
        0,
    ),
    // gcc: its driver runs cc1 (some 30 MB, fixed-address), as, and
    // collect2, which runs ld, and the program it made runs.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf '#include <stdio.h>\nint main(void) { printf("compiled by gcc: %%d\\n", 6 * 7); return 0; }\n' > g.c && gcc -o g g.c && ./g"#,
        ],
        0,
    ),
    // vfork: the child borrows its parent's memory, so what it writes
    // before it ends (here, on the stack they share) its parent sees.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int vfork(void); void _exit(int);\nint main(void) { volatile int x = 1; if (vfork() == 0) { x = 42; _exit(0); } printf("vfork shared: %%d\\n", x); return 0; }\n' > vf.c && tcc -o vf vf.c && ./vf"#,
        ],
        0,
    ),
    // epoll: a pipe watched, nothing ready at first, then a wait that
    // blocks until a child writes to it, with the data given back.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int pipe(int *); int fork(void); int usleep(unsigned); void _exit(int); long write(int, const void *, unsigned long); int epoll_create1(int); int epoll_ctl(int, int, int, void *); int epoll_wait(int, void *, int, int);\n#ifdef __x86_64__\n#define OFF 4\n#else\n#define OFF 8\n#endif\nint main(void) { int p[2]; unsigned char ev[16] = {1}, out[64]; pipe(p); int e = epoll_create1(0); ev[OFF] = 7; epoll_ctl(e, 1, p[0], ev); int n0 = epoll_wait(e, out, 4, 0); if (fork() == 0) { usleep(200000); write(p[1], "x", 1); _exit(0); } int n1 = epoll_wait(e, out, 4, 5000); printf("epoll: %%d ready, then %%d, data %%d\\n", n0, n1, out[OFF]); return 0; }\n' > ep.c && tcc -o ep ep.c && ./ep"#,
        ],
        0,
    ),
    // fork's pages shared until written: the parent's writes after it,
    // and what the child writes (itself, or by read()), each seen only
    // by the one that wrote.
    // (32 MiB of heap, so that its fork shares rather than copies).
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int fork(void); void _exit(int); int waitpid(int, int *, int); int pipe(int *); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); void *malloc(unsigned long); void *memset(void *, int, unsigned long); int strcmp(const char *, const char *);\nint g = 1; char msg[8] = "old";\nint main(void) { int p[2], st = 0; char *big = malloc(1 << 25); memset(big, 1, 1 << 25); pipe(p); int c = fork(); if (c == 0) { char x; read(p[0], &x, 1); read(p[0], msg, 4); int ok = (g == 1) + 2 * (big[12345] == 1) + 4 * (strcmp(msg, "new") == 0); g = 3; big[12345] = 3; _exit(ok); } g = 2; big[12345] = 2; write(p[1], "x", 1); write(p[1], "new", 4); waitpid(c, &st, 0); printf("cow: parent %%d %%d %%s, child %%d\\n", g, big[12345], msg, st >> 8); return 0; }\n' > cow.c && tcc -o cow cow.c && ./cow"#,
        ],
        0,
    ),
    // waitid: an ended child's code, status and pid, left with WNOWAIT
    // for waitpid to take after.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int fork(void); void _exit(int); int waitid(int, unsigned, void *, int); int waitpid(int, int *, int);\nint main(void) { int si[32] = {0}, st = 0; int c = fork(); if (c == 0) _exit(3); int r = waitid(1, c, si, 4 | 0x1000000); int w = waitpid(c, &st, 0); printf("waitid: %%d %%d %%d %%d, then %%d\\n", r, si[2], si[6], si[4] == c && w == c, st >> 8); return 0; }\n' > wi.c && tcc -o wi wi.c && ./wi"#,
        ],
        0,
    ),
    // Threads writing a page, with no calls between, while another forks:
    // each fork has them fault there, often on a page the other has just
    // had made writable (17 MiB of heap, so that the fork shares).
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int fork(void); void _exit(int); int waitpid(int, int *, int); void *malloc(unsigned long); void *memset(void *, int, unsigned long); int pthread_create(unsigned long *, void *, void *(*)(void *), void *); int pthread_join(unsigned long, void **);\nvolatile long n[3]; volatile int stop;\nvoid *go(void *a) { while (!stop) n[(long)a]++; return 0; }\nint main(void) { unsigned long t[3]; long i; int ok = 0; memset(malloc(17 << 20), 1, 17 << 20); for (i = 0; i < 3; i++) pthread_create(&t[i], 0, go, (void *)i); for (i = 0; i < 30; i++) { int st = 1, c = fork(); if (c == 0) _exit(0); ok += waitpid(c, &st, 0) == c && st == 0; } stop = 1; for (i = 0; i < 3; i++) pthread_join(t[i], 0); printf("forks among writers: %%d, wrote %%d\\n", ok, n[0] > 0 && n[1] > 0 && n[2] > 0); return 0; }\n' > fw.c && tcc -o fw fw.c && ./fw"#,
        ],
        0,
    ),
    // More threads than the 64 there once were room for, all at once.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int pipe(int *); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); int pthread_create(unsigned long *, void *, void *(*)(void *), void *); int pthread_join(unsigned long, void **);\nint p[2];\nvoid *go(void *a) { char c; read(p[0], &c, 1); return a; }\nint main(void) { unsigned long t[80]; int n = 0, i; pipe(p); for (i = 0; i < 80; i++) n += pthread_create(&t[i], 0, go, 0) == 0; write(p[1], "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 80); for (i = 0; i < n; i++) pthread_join(t[i], 0); printf("threads at once: %%d\\n", n); return 0; }\n' > th.c && tcc -o th th.c && ./th"#,
        ],
        0,
    ),
    // Edge-triggered epoll on an eventfd that is never read: a write is
    // reported once, then nothing until the next write.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int eventfd(unsigned, int); long write(int, const void *, unsigned long); int epoll_create1(int); int epoll_ctl(int, int, int, void *); int epoll_wait(int, void *, int, int);\nint main(void) { unsigned long one = 1; unsigned char ev[16] = {1, 0, 0, 0x80}, out[64]; int f = eventfd(0, 0), e = epoll_create1(0); epoll_ctl(e, 1, f, ev); int n0 = epoll_wait(e, out, 4, 0); write(f, &one, 8); int n1 = epoll_wait(e, out, 4, 0); int n2 = epoll_wait(e, out, 4, 0); write(f, &one, 8); int n3 = epoll_wait(e, out, 4, 0); printf("epoll edge: %%d %%d %%d %%d\\n", n0, n1, n2, n3); return 0; }\n' > et.c && tcc -o et et.c && ./et"#,
        ],
        0,
    ),
    // The framebuffer: a program reads its mode and layout, maps it, draws
    // a gradient (red across, green down) and pans it, which shows it.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int open(const char *, int, ...); int ioctl(int, unsigned long, ...); void *mmap(void *, unsigned long, int, int, int, long); int printf(const char *, ...); int fflush(void *); unsigned sleep(unsigned);\nint main(void) { unsigned v[40], f[20]; int fd = open("/dev/fb0", 2); if (fd < 0 || ioctl(fd, 0x4600, v) || ioctl(fd, 0x4602, f)) return 1; unsigned w = v[0], h = v[1], line = f[12]; unsigned *p = mmap(0, f[6], 3, 1, fd, 0); if (p == (void *)-1) return 2; for (unsigned y = 0; y < h; y++) for (unsigned x = 0; x < w; x++) p[y * (line / 4) + x] = x * 255 / (w - 1) << 16 | y * 255 / (h - 1) << 8 | 0x80; ioctl(fd, 0x4606, v); printf("fb0: %%ux%%u, %%u bits, line %%u\\n", w, h, v[6], line); fflush(0); sleep(3); return 0; }\n' > fb.c && tcc -o fb fb.c && ./fb"#,
        ],
        0,
    ),
    // Shown as it is drawn: another picture (red falling across, blue
    // rising down), never panned, the program asleep while the screen is
    // looked at, the framebuffer still mapped.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int open(const char *, int, ...); int ioctl(int, unsigned long, ...); void *mmap(void *, unsigned long, int, int, int, long); long write(int, const void *, unsigned long); unsigned sleep(unsigned);\nint main(void) { unsigned v[40], f[20]; int fd = open("/dev/fb0", 2); if (fd < 0 || ioctl(fd, 0x4600, v) || ioctl(fd, 0x4602, f)) return 1; unsigned w = v[0], h = v[1], line = f[12]; unsigned *p = mmap(0, f[6], 3, 1, fd, 0); if (p == (void *)-1) return 2; for (unsigned y = 0; y < h; y++) for (unsigned x = 0; x < w; x++) p[y * (line / 4) + x] = (w - 1 - x) * 255 / (w - 1) << 16 | 0x40 << 8 | y * 255 / (h - 1); write(1, "fb0: drawn, not panned\\n", 23); sleep(3); return 0; }\n' > live.c && tcc -o live live.c && ./live"#,
        ],
        0,
    ),
    // Input: the pointer's device named, then a click on the window and
    // two keys typed (the host does both once it is ready), read from the
    // pointer's and the keys' devices as Linux's evdev gives them.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int open(const char *, int, ...); int ioctl(int, unsigned long, ...); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); int printf(const char *, ...);\nstruct ev { long s, us; unsigned short type, code; int value; };\nint main(void) { char name[32]; struct ev e; int k = open("/dev/input/event0", 0), p = open("/dev/input/event1", 0), x = -1, y = -1, down = 0, up = 0, keys[4], n = 0; if (k < 0 || p < 0 || ioctl(p, 0x80204506, name) < 0) return 1; write(1, "input: ready\\n", 13); while (!up) { if (read(p, &e, sizeof e) != sizeof e) return 2; if (e.type == 3 && e.code == 0) x = e.value; if (e.type == 3 && e.code == 1) y = e.value; if (e.type == 1 && e.code == 0x110) { if (e.value) down = 1; else if (down) up = 1; } } while (n < 4) { if (read(k, &e, sizeof e) != sizeof e) return 3; if (e.type == 1) keys[n++] = e.code << 1 | e.value; } printf("input: %%s at %%d,%%d, left pressed and let go; keys %%d %%d, %%d %%d, %%d %%d, %%d %%d\\n", name, x, y, keys[0] >> 1, keys[0] & 1, keys[1] >> 1, keys[1] & 1, keys[2] >> 1, keys[2] & 1, keys[3] >> 1, keys[3] & 1); return 0; }\n' > in.c && tcc -o in in.c && ./in"#,
        ],
        0,
    ),
    // Unix domain sockets: a pipe's descriptor passed over a socket pair
    // (SCM_RIGHTS); a named socket, listened on and polled, a child's
    // connection accepted, its sender known (SO_PEERCRED), and the end
    // seen once the child has gone.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int socket(int, int, int); int socketpair(int, int, int, int *); int bind(int, const void *, unsigned); int listen(int, int); int accept(int, void *, unsigned *); int connect(int, const void *, unsigned); long sendmsg(int, const void *, int); long recvmsg(int, void *, int); int pipe(int *); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); int close(int); int fork(void); int poll(void *, unsigned long, int); int getsockopt(int, int, int, void *, unsigned *); int waitpid(int, int *, int); void _exit(int); int printf(const char *, ...);\nstruct iov { void *b; unsigned long n; }; struct msg { void *name; unsigned namelen; struct iov *iov; unsigned long iovlen; void *ctl; unsigned long ctllen; int flags; }; struct ctl { unsigned long len; int level, type, fd, pad; }; struct sun { unsigned short fam; char path[108]; }; struct pfd { int fd; short ev, rev; };\nint main(void) { int sv[2], p[2], s, c, pid, cred[3], st; char b[32]; unsigned l = 12; long n; struct iov v = { b, 1 }; struct ctl k = { 20, 1, 1, 0, 0 }; struct msg m = { 0, 0, &v, 1, &k, 24, 0 }; struct sun a = { 1, "/tmp/sock" }; struct pfd q = { 0, 1, 0 }; if (socketpair(1, 1, 0, sv) || pipe(p)) return 1; write(p[1], "through a pipe", 14); close(p[1]); k.fd = p[0]; b[0] = 120; if (sendmsg(sv[0], &m, 0) != 1) return 2; close(p[0]); k.fd = -1; k.len = 0; if (recvmsg(sv[1], &m, 0) != 1 || k.len != 20 || k.level != 1 || k.type != 1 || m.ctllen != 24) return 3; n = read(k.fd, b, 31); b[n] = 0; printf("unix: a pipe passed over a socket pair, read: %%s\\n", b); s = socket(1, 1, 0); if (bind(s, &a, sizeof a) || listen(s, 4)) return 4; pid = fork(); if (!pid) { c = socket(1, 1, 0); if (connect(c, &a, sizeof a)) _exit(1); write(c, "hello from the child", 20); _exit(0); } q.fd = s; if (poll(&q, 1, 5000) != 1 || !(q.rev & 1)) return 5; c = accept(s, 0, 0); if (c < 0) return 6; if (getsockopt(c, 1, 17, cred, &l) || l != 12 || cred[0] != pid) return 7; n = read(c, b, 31); b[n] = 0; waitpid(pid, &st, 0); printf("unix: %%s, accepted at /tmp/sock, its credentials right; then %%ld\\n", b, read(c, b + 20, 11)); return 0; }\n' > un.c && tcc -o un un.c && ./un; s=$?; rm -f un un.c; exit $s"#,
        ],
        0,
    ),
    // Shared memory, as a Wayland client gives its compositor a buffer: a
    // child makes a memory file, sizes and maps it, draws in it, and
    // passes it over a socket; the parent maps it, reads it, and writes
    // back what the child then sees.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int socketpair(int, int, int, int *); long sendmsg(int, const void *, int); long recvmsg(int, void *, int); int memfd_create(const char *, unsigned); int ftruncate(int, long); void *mmap(void *, unsigned long, int, int, int, long); long lseek(int, long, int); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); int close(int); int fork(void); int waitpid(int, int *, int); void _exit(int); int printf(const char *, ...); char *strcpy(char *, const char *); int fflush(void *);\nstruct iov { void *b; unsigned long n; }; struct msg { void *name; unsigned namelen; struct iov *iov; unsigned long iovlen; void *ctl; unsigned long ctllen; int flags; }; struct ctl { unsigned long len; int level, type, fd, pad; };\nint main(void) { int sv[2], fd, pid, st; char b[4]; char *p; struct iov v = { b, 1 }; struct ctl k = { 20, 1, 1, 0, 0 }; struct msg m = { 0, 0, &v, 1, &k, 24, 0 }; if (socketpair(1, 1, 0, sv)) return 1; pid = fork(); if (!pid) { fd = memfd_create("buffer", 1); if (fd < 0 || ftruncate(fd, 3 * 4096)) _exit(2); p = mmap(0, 3 * 4096, 3, 1, fd, 0); if (p == (char *)-1) _exit(3); strcpy(p + 8192, "drawn by the child"); k.fd = fd; if (sendmsg(sv[0], &m, 0) != 1 || read(sv[0], b, 1) != 1) _exit(4); printf("memfd: the child sees: %%s\\n", p); fflush(0); _exit(0); } k.fd = -1; if (recvmsg(sv[1], &m, 0) != 1 || k.fd < 0) return 5; p = mmap(0, 3 * 4096, 3, 1, k.fd, 0); if (p == (char *)-1) return 6; printf("memfd: %%s, %%ld bytes\\n", p + 8192, lseek(k.fd, 0, 2)); strcpy(p, "written back"); write(sv[1], b, 1); waitpid(pid, &st, 0); return st; }\n' > shm.c && tcc -o shm shm.c 2>&1 && ./shm; s=$?; rm -f shm shm.c; exit $s"#,
        ],
        0,
    ),
    // A Wayland client, speaking the wire protocol itself: it binds the
    // compositor, shm and xdg_wm_base, makes a toplevel, draws into a
    // memory file's pool, and commits a buffer once configured; the
    // personality's server shows it in a window of the compositor's,
    // which the host's screenshot checks while the client sleeps.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int socket(int, int, int); int connect(int, const void *, unsigned); long sendmsg(int, const void *, int); long recvmsg(int, void *, int); long write(int, const void *, unsigned long); int memfd_create(const char *, unsigned); int ftruncate(int, long); void *mmap(void *, unsigned long, int, int, int, long); int printf(const char *, ...); int fflush(void *); unsigned sleep(unsigned); int strcmp(const char *, const char *); unsigned long strlen(const char *); void *memcpy(void *, const void *, unsigned long);\nstruct iov { void *b; unsigned long n; }; struct msg { void *name; unsigned namelen; struct iov *iov; unsigned long iovlen; void *ctl; unsigned long ctllen; int flags; }; struct ctl { unsigned long len; int level, type, fd, pad; }; struct sun { unsigned short fam; char path[108]; };\nunsigned q[128]; int n, s, nfd; char ib[4096]; int ih, it;\nvoid begin(unsigned id, unsigned op) { q[0] = id; q[1] = op; n = 2; } void u(unsigned v) { q[n++] = v; } void str(const char *t) { int l = strlen(t) + 1; q[n++] = l; q[n + (l + 3) / 4 - 1] = 0; memcpy(&q[n], t, l); n += (l + 3) / 4; }\nlong end(int fd) { struct iov v; struct ctl k; struct msg h = { 0 }; q[1] |= n * 4 << 16; if (fd < 0) return write(s, q, n * 4); v.b = q; v.n = n * 4; k.len = 20; k.level = 1; k.type = 1; k.fd = fd; k.pad = 0; h.iov = &v; h.iovlen = 1; h.ctl = &k; h.ctllen = 24; return sendmsg(s, &h, 0); }\nunsigned *ev(void) { unsigned *m; long r; struct iov v; struct msg h; struct ctl k; for (;;) { if (it - ih >= 8) { m = (unsigned *)(ib + ih); if (it - ih >= (int)(m[1] >> 16)) { ih += m[1] >> 16; return m; } } if (ih == it) ih = it = 0; v.b = ib + it; v.n = sizeof ib - it; h.name = 0; h.namelen = 0; h.iov = &v; h.iovlen = 1; h.ctl = &k; h.ctllen = sizeof k; h.flags = 0; r = recvmsg(s, &h, 0); if (r <= 0) return 0; if (h.ctllen) nfd += (k.len - 16) / 4; it += r; } }\nint main(void) { struct sun a = { 1, "/tmp/wayland-0" }; unsigned *m, comp = 0, shm = 0, wm = 0, seat = 0, serial = 0, *px, op, caps = 0, k[4]; int fd, x, y, W = 160, H = 100, done = 0, released = 0, cfg = 0, fmts = 0, px0 = -1, py0 = -1, bx = -1, by = -1, down = 0, up = 0, kin = 0, kfmt = -1, keys = 0; s = socket(1, 1, 0); if (connect(s, &a, sizeof a)) return 1; begin(1, 1); u(2); end(-1); begin(1, 0); u(3); end(-1); while ((m = ev()) && m[0] != 3) if (m[0] == 2 && (m[1] & 0xffff) == 0) { if (!strcmp((char *)&m[4], "wl_compositor")) comp = m[2]; if (!strcmp((char *)&m[4], "wl_shm")) shm = m[2]; if (!strcmp((char *)&m[4], "xdg_wm_base")) wm = m[2]; if (!strcmp((char *)&m[4], "wl_seat")) seat = m[2]; } if (!m || !comp || !shm || !wm || !seat) return 2; begin(2, 0); u(comp); str("wl_compositor"); u(4); u(4); end(-1); begin(2, 0); u(shm); str("wl_shm"); u(1); u(5); end(-1); begin(2, 0); u(wm); str("xdg_wm_base"); u(1); u(6); end(-1); begin(4, 0); u(7); end(-1); fd = memfd_create("wl", 1); if (fd < 0 || ftruncate(fd, W * H * 4)) return 3; px = mmap(0, W * H * 4, 3, 1, fd, 0); if (px == (unsigned *)-1) return 4; for (y = 0; y < H; y++) for (x = 0; x < W; x++) px[y * W + x] = (x * 255 / (W - 1)) << 16 | 0x20 << 8 | y * 255 / (H - 1); begin(5, 0); u(8); u(W * H * 4); if (end(fd) <= 0) return 5; begin(8, 0); u(9); u(0); u(W); u(H); u(W * 4); u(1); end(-1); begin(6, 2); u(10); u(7); end(-1); begin(10, 1); u(11); end(-1); begin(11, 2); str("wayland test"); end(-1); begin(7, 6); end(-1); while ((m = ev())) { if (m[0] == 5) fmts++; if (m[0] == 11 && (m[1] & 0xffff) == 0) cfg = 1; if (m[0] == 10 && (m[1] & 0xffff) == 0) { serial = m[2]; break; } } if (!m) return 6; begin(10, 4); u(serial); end(-1); begin(7, 1); u(9); u(0); u(0); end(-1); begin(7, 2); u(0); u(0); u(W); u(H); end(-1); begin(7, 3); u(12); end(-1); begin(7, 6); end(-1); while (!(done && released) && (m = ev())) { if (m[0] == 12) done = 1; if (m[0] == 9) released = 1; } if (!m) return 7; printf("wayland: %%d formats, configured %%d, a %%dx%%d buffer shown, its frame done and the buffer released\\n", fmts, cfg, W, H); fflush(0); begin(2, 0); u(seat); str("wl_seat"); u(5); u(13); end(-1); begin(13, 0); u(14); end(-1); begin(13, 1); u(15); end(-1); sleep(2); printf("wayland: input ready\\n"); fflush(0); while (keys < 4 || !up) { if (!(m = ev())) return 8; op = m[1] & 0xffff; if (m[0] == 13 && op == 0) caps = m[2]; if (m[0] == 14 && op == 0) { px0 = m[4] >> 8; py0 = m[5] >> 8; } if (m[0] == 14 && op == 2) { px0 = m[3] >> 8; py0 = m[4] >> 8; } if (m[0] == 14 && op == 3 && m[4] == 0x110) { if (m[5]) { down = 1; bx = px0; by = py0; } else if (down) up = 1; } if (m[0] == 15 && op == 0) kfmt = m[2]; if (m[0] == 15 && op == 1) kin = 1; if (m[0] == 15 && op == 3 && keys < 4) k[keys++] = m[4] << 1 | m[5]; } printf("wayland: seat %%d, pointer at %%d,%%d, left pressed and let go; keyboard entered %%d, keymap %%d with %%d fd, keys %%d %%d, %%d %%d, %%d %%d, %%d %%d\\n", caps, bx, by, kin, kfmt, nfd, k[0] >> 1, k[0] & 1, k[1] >> 1, k[1] & 1, k[2] >> 1, k[2] & 1, k[3] >> 1, k[3] & 1); return 0; }\n' > wl.c && tcc -o wl wl.c 2>&1 && ./wl; s=$?; rm -f wl wl.c; exit $s"#,
        ],
        0,
    ),
    // A Wayland client built on libwayland, linked by tcc against it and
    // libxkbcommon: it shows a toplevel, compiles the server's keymap,
    // and makes text of the keys the host types (Shift held for two).
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'typedef struct { const char *name, *sig; const void **types; } M;\ntypedef struct { const char *name; int version, nm; const M *m; int ne; const M *e; } I;\nvoid *wl_display_connect(const char *); int wl_display_roundtrip(void *); int wl_display_dispatch(void *);\nvoid *wl_proxy_marshal_flags(void *, unsigned, const I *, unsigned, unsigned, ...); int wl_proxy_add_listener(void *, void *, void *);\nvoid *xkb_context_new(int); void *xkb_keymap_new_from_string(void *, const char *, int, int); void *xkb_state_new(void *);\nint xkb_state_update_mask(void *, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned); int xkb_state_key_get_utf8(void *, unsigned, char *, unsigned long); const char *xkb_keymap_layout_get_name(void *, unsigned);\nint memfd_create(const char *, unsigned); int ftruncate(int, long); void *mmap(void *, unsigned long, int, int, int, long); int close(int); unsigned sleep(unsigned);\nint printf(const char *, ...); int fflush(void *); int strcmp(const char *, const char *);\nconst void *nul[8];\nM reg_m[] = { { "bind", "usun", nul } }, reg_e[] = { { "global", "usu", nul }, { "global_remove", "u", nul } };\nI reg_i = { "wl_registry", 1, 1, reg_m, 2, reg_e };\nM comp_m[] = { { "create_surface", "n", nul }, { "create_region", "n", nul } };\nI comp_i = { "wl_compositor", 4, 2, comp_m, 0, 0 };\nM shm_m[] = { { "create_pool", "nhi", nul } }, shm_e[] = { { "format", "u", nul } };\nI shm_i = { "wl_shm", 1, 1, shm_m, 1, shm_e };\nM pool_m[] = { { "create_buffer", "niiiiu", nul }, { "destroy", "", nul }, { "resize", "i", nul } };\nI pool_i = { "wl_shm_pool", 1, 3, pool_m, 0, 0 };\nM buf_m[] = { { "destroy", "", nul } }, buf_e[] = { { "release", "", nul } };\nI buf_i = { "wl_buffer", 1, 1, buf_m, 1, buf_e };\nM surf_m[] = { { "destroy", "", nul }, { "attach", "?oii", nul }, { "damage", "iiii", nul }, { "frame", "n", nul }, { "set_opaque_region", "?o", nul }, { "set_input_region", "?o", nul }, { "commit", "", nul } }, surf_e[] = { { "enter", "o", nul }, { "leave", "o", nul } };\nI surf_i = { "wl_surface", 4, 7, surf_m, 2, surf_e };\nM wm_m[] = { { "destroy", "", nul }, { "create_positioner", "n", nul }, { "get_xdg_surface", "no", nul }, { "pong", "u", nul } }, wm_e[] = { { "ping", "u", nul } };\nI wm_i = { "xdg_wm_base", 1, 4, wm_m, 1, wm_e };\nM xs_m[] = { { "destroy", "", nul }, { "get_toplevel", "n", nul }, { "get_popup", "n?oo", nul }, { "set_window_geometry", "iiii", nul }, { "ack_configure", "u", nul } }, xs_e[] = { { "configure", "u", nul } };\nI xs_i = { "xdg_surface", 1, 5, xs_m, 1, xs_e };\nM tl_m[] = { { "destroy", "", nul }, { "set_parent", "?o", nul }, { "set_title", "s", nul } }, tl_e[] = { { "configure", "iia", nul }, { "close", "", nul } };\nI tl_i = { "xdg_toplevel", 1, 3, tl_m, 2, tl_e };\nM seat_m[] = { { "get_pointer", "n", nul }, { "get_keyboard", "n", nul } }, seat_e[] = { { "capabilities", "u", nul }, { "name", "2s", nul } };\nI seat_i = { "wl_seat", 5, 2, seat_m, 2, seat_e };\nM kb_m[] = { { "release", "3", nul } }, kb_e[] = { { "keymap", "uhu", nul }, { "enter", "uoa", nul }, { "leave", "uo", nul }, { "key", "uuuu", nul }, { "modifiers", "uuuuu", nul }, { "repeat_info", "4ii", nul } };\nI kb_i = { "wl_keyboard", 5, 1, kb_m, 6, kb_e };\nvoid *comp, *shm, *wm, *seat, *km, *xst; int configured, kfmt = -1, ksize, n; char text[64];\nvoid global(void *d, void *r, unsigned name, const char *ifc, unsigned v) {\n  if (!strcmp(ifc, "wl_compositor")) comp = wl_proxy_marshal_flags(r, 0, &comp_i, 4, 0, name, ifc, 4, 0);\n  if (!strcmp(ifc, "wl_shm")) shm = wl_proxy_marshal_flags(r, 0, &shm_i, 1, 0, name, ifc, 1, 0);\n  if (!strcmp(ifc, "xdg_wm_base")) wm = wl_proxy_marshal_flags(r, 0, &wm_i, 1, 0, name, ifc, 1, 0);\n  if (!strcmp(ifc, "wl_seat")) seat = wl_proxy_marshal_flags(r, 0, &seat_i, 5, 0, name, ifc, 5, 0);\n}\nvoid none(void) {}\nvoid ping(void *d, void *w, unsigned s) { wl_proxy_marshal_flags(w, 3, 0, 1, 0, s); }\nvoid xconf(void *d, void *x, unsigned s) { wl_proxy_marshal_flags(x, 4, 0, 1, 0, s); configured = 1; }\nvoid kmap(void *d, void *k, unsigned f, int fd, unsigned size) {\n  char *m = mmap(0, size, 1, 2, fd, 0);\n  kfmt = f; ksize = size;\n  void *ctx = xkb_context_new(1);\n  if (ctx && m != (char *)-1) km = xkb_keymap_new_from_string(ctx, m, 1, 0);\n  if (km) xst = xkb_state_new(km);\n  close(fd);\n}\nvoid key(void *d, void *k, unsigned s, unsigned t, unsigned code, unsigned st) { if (st == 1 && xst && n < 60) n += xkb_state_key_get_utf8(xst, code + 8, text + n, 64 - n); }\nvoid mods(void *d, void *k, unsigned s, unsigned dep, unsigned lat, unsigned lock, unsigned grp) { if (xst) xkb_state_update_mask(xst, dep, lat, lock, 0, 0, grp); }\nvoid *reg_l[] = { global, none }, *shm_l[] = { none }, *buf_l[] = { none }, *surf_l[] = { none, none }, *wm_l[] = { ping }, *xs_l[] = { xconf }, *tl_l[] = { none, none }, *seat_l[] = { none, none }, *kb_l[] = { kmap, none, none, key, mods, none };\nint main(void) {\n  void *d = wl_display_connect("/tmp/wayland-0"), *r, *pool, *buf, *surf, *xs, *tl, *kb; unsigned *px; int fd, i, W = 160, H = 100;\n  if (!d) return 1;\n  r = wl_proxy_marshal_flags(d, 1, &reg_i, 1, 0, 0);\n  wl_proxy_add_listener(r, reg_l, 0);\n  wl_display_roundtrip(d);\n  if (!comp || !shm || !wm || !seat) return 2;\n  wl_proxy_add_listener(shm, shm_l, 0); wl_proxy_add_listener(wm, wm_l, 0); wl_proxy_add_listener(seat, seat_l, 0);\n  fd = memfd_create("xkb", 1);\n  if (fd < 0 || ftruncate(fd, W * H * 4)) return 3;\n  px = mmap(0, W * H * 4, 3, 1, fd, 0);\n  if (px == (unsigned *)-1) return 4;\n  for (i = 0; i < W * H; i++) px[i] = 0x305070;\n  pool = wl_proxy_marshal_flags(shm, 0, &pool_i, 1, 0, 0, fd, W * H * 4);\n  buf = wl_proxy_marshal_flags(pool, 0, &buf_i, 1, 0, 0, 0, W, H, W * 4, 1);\n  wl_proxy_add_listener(buf, buf_l, 0);\n  surf = wl_proxy_marshal_flags(comp, 0, &surf_i, 4, 0, 0);\n  wl_proxy_add_listener(surf, surf_l, 0);\n  xs = wl_proxy_marshal_flags(wm, 2, &xs_i, 1, 0, 0, surf);\n  wl_proxy_add_listener(xs, xs_l, 0);\n  tl = wl_proxy_marshal_flags(xs, 1, &tl_i, 1, 0, 0);\n  wl_proxy_add_listener(tl, tl_l, 0);\n  wl_proxy_marshal_flags(tl, 2, 0, 1, 0, "xkb test");\n  wl_proxy_marshal_flags(surf, 6, 0, 4, 0);\n  while (!configured) if (wl_display_dispatch(d) < 0) return 5;\n  wl_proxy_marshal_flags(surf, 1, 0, 4, 0, buf, 0, 0);\n  wl_proxy_marshal_flags(surf, 2, 0, 4, 0, 0, 0, W, H);\n  wl_proxy_marshal_flags(surf, 6, 0, 4, 0);\n  kb = wl_proxy_marshal_flags(seat, 1, &kb_i, 5, 0, 0);\n  wl_proxy_add_listener(kb, kb_l, 0);\n  wl_display_roundtrip(d);\n  if (!xst) return 6;\n  sleep(2);\n  printf("xkb: ready\\n"); fflush(0);\n  while (n < 3) if (wl_display_dispatch(d) < 0) return 7;\n  printf("xkb: keymap %%d of %%d bytes, layout %%s; typed %%s\\n", kfmt, ksize, xkb_keymap_layout_get_name(km, 0), text);\n  return 0;\n}\n' > xkb.c && tcc -o xkb xkb.c -lwayland-client -lxkbcommon 2>&1 && ./xkb; s=$?; rm -f xkb xkb.c; exit $s"#,
        ],
        0,
    ),
    // A program larger than a page many times over, read from its file
    // as it is loaded.
    (
        &[
            "sh",
            "-c",
            r#"mkdir -p /home/big && cd /home/big && printf 'char big[200000] = {1};\nint main(void) { return big[0] == 1 && big[199999] == 0 ? 0 : 1; }\n' > big.c && tcc -o big big.c && [ $(wc -c < big) -gt 200000 ] && ./big && cd / && rm -r /home/big && echo ran a program of more than 200000 bytes"#,
        ],
        0,
    ),
    // A program with a library of its own: pigz, with zlib, which musl's
    // dynamic linker loads. BusyBox's gzip checks what it wrote.
    (&["sh", "-c", "seq 1 10000 > /tmp/n && pigz -p 2 -b 32 -k /tmp/n && ls /tmp && gzip -dc /tmp/n.gz | md5sum && md5sum < /tmp/n"], 0),
    // Files on the filesystem server, for the second boot to find.
    (&["sh", "-c", "mkdir -p /home/docs/old && cd /home/docs && cp /tmp/n.gz . && echo first > note && echo second >> note && ln -s note link && mv old new && ls && pwd && cat link"], 0),
    (&["sh", "-c", "echo boot >> /home/boots; wc -l < /home/boots"], 0),
    (&["sh", "-c", "mkdir -p /etc /data && echo hello from the disk > /etc/motd && echo 42 > /data/answer && ls /"], 0),
    // Sockets, the network server's: a page over HTTP from the host
    // (BusyBox's wget), TCP and UDP echoed by it (nc), and a connection
    // from it, accepted and served.
    (&["sh", "-c", "wget -q -O - http://10.0.3.2:47081/hello"], 0),
    (&["sh", "-c", "echo echoed over TCP | nc 10.0.3.2 47002"], 0),
    (&["sh", "-c", "echo echoed over UDP | nc -u -w 2 10.0.3.2 47001"], 0),
    (&["nc", "-l", "-p", "8080", "-e", "echo", "served from Linux"], 0),
    // Ping sockets (ICMP echo), and IPv6: the host (QEMU's gateway at
    // fd00:3::2) pinged, a page fetched and TCP and UDP echoed over it.
    (&["ping", "-c", "1", "10.0.3.2"], 0),
    (&["ping6", "-c", "1", "fd00:3::2"], 0),
    (&["sh", "-c", "wget -q -O - http://[fd00:3::2]:47081/hello6"], 0),
    // A browser: links fetches a page from the host and renders it.
    (&["sh", "-c", "links -dump http://10.0.3.2:47081/page.html"], 0),
    // The same page over HTTPS: OpenSSL checks the server's certificate
    // against the test's CA (links refuses it otherwise).
    (&["sh", "-c", "SSL_CERT_FILE=/usr/share/ca/superior-test.pem links -ssl.certificates 2 -dump https://10.0.3.2:47443/page.html"], 0),
    // Without the CA, the certificate is refused and no page shown.
    (&["sh", "-c", "links -ssl.certificates 2 -dump https://10.0.3.2:47443/page.html; echo links said $?"], 0),
    (&["sh", "-c", "echo echoed over TCP and IPv6 | nc fd00:3::2 47002"], 0),
    (&["sh", "-c", "echo echoed over UDP and IPv6 | nc -u -w 2 fd00:3::2 47001"], 0),
    // Packages installed onto the disk, as apk would: Alpine's glib, and
    // the libintl and PCRE2 it links to, fetched from the host by wget and
    // unpacked by tar under /opt/alpine, with musl's dynamic linker told
    // to look there.
    (
        &[
            "sh",
            "-c",
            "mkdir -p /opt/alpine /etc && for p in libintl-0.21.1-r7 pcre2-10.42-r1 glib-2.76.6-r0; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; echo /lib:/usr/lib:/opt/alpine/usr/lib > /etc/ld-musl-$(uname -m).path && cd /opt/alpine/usr/lib && ls libglib-2.0.so.0 libpcre2-8.so.0 libintl.so.8",
        ],
        0,
    ),
    // A program tcc links against glib from there: a hash table, a regular
    // expression (PCRE2's), and glib's main loop with a timeout.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'char *g_strdup_printf(const char *, ...); void g_free(void *); const char *glib_check_version(unsigned, unsigned, unsigned);\nvoid *g_hash_table_new(unsigned (*)(const void *), int (*)(const void *, const void *)); unsigned g_str_hash(const void *); int g_str_equal(const void *, const void *);\nint g_hash_table_insert(void *, void *, void *); void *g_hash_table_lookup(void *, const void *);\nint g_regex_match_simple(const char *, const char *, int, int);\nvoid *g_main_loop_new(void *, int); void g_main_loop_run(void *); void g_main_loop_quit(void *); unsigned g_timeout_add(unsigned, int (*)(void *), void *);\nint printf(const char *, ...); int eventfd(unsigned, int); long read(int, void *, unsigned long); long write(int, const void *, unsigned long);\nint ticks;\nint tick(void *loop) { if (++ticks < 3) return 1; g_main_loop_quit(loop); return 0; }\nint main(void) {\n  void *h = g_hash_table_new(g_str_hash, g_str_equal), *loop = g_main_loop_new(0, 0);\n  char *s;\n  g_hash_table_insert(h, "greeting", "hello");\n  g_timeout_add(10, tick, loop);\n  g_main_loop_run(loop);\n  s = g_strdup_printf("glib: version %%s, regex %%d, table says %%s, the main loop ticked %%d times", glib_check_version(2, 76, 0) ? "too old" : "2.76", g_regex_match_simple("^gl[a-z]+$", "glib", 0, 0), (char *)g_hash_table_lookup(h, "greeting"), ticks);\n  printf("%%s\\n", s);\n  g_free(s);\n  {\n    int e = eventfd(2, 1 | 04000); unsigned long v = 0, five = 5; long r[4];\n    r[0] = read(e, &v, 8); r[1] = read(e, &v, 8); r[2] = read(e, &v, 8); write(e, &five, 8); r[3] = read(e, &v, 8);\n    printf("eventfd: reads %%ld %%ld %%ld, after writing 5: %%ld of %%lu\\n", r[0], r[1], r[2], r[3], v);\n  }\n  return 0;\n}\n' > g.c && tcc -o g g.c /opt/alpine/usr/lib/libglib-2.0.so.0 2>&1 && ./g && ./g; s=$?; rm -f g g.c; exit $s"#,
        ],
        0,
    ),
    // A 40 MiB file written to the disk (in /home: /tmp is in memory),
    // then mapped and read by two
    // processes in turn: the second finds every page in the page cache
    // (which holds up to 128 MiB) and reads none from the file.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'void *mmap(void *, unsigned long, int, int, int, long); int open(const char *, int, ...); long write(int, const void *, unsigned long); int close(int); int printf(const char *, ...);\nint main(int argc, char **argv) {\n  unsigned long n = 40UL << 20, i, j, sum = 0; static unsigned char b[4096]; unsigned char *p; int f; long w;\n  if (argc > 1) {\n    if ((f = open("/home/big.dat", 01101, 0644)) < 0) { printf("cache: no file\\n"); return 1; }\n    for (i = 0; i < n; i += 4096) for (b[0] = i >> 12, j = 0; j < 4096; j += w) if ((w = write(f, b + j, 4096 - j)) <= 0) { printf("cache: write failed at %%lu\\n", i + j); return 1; }\n    close(f); return 0;\n  }\n  if ((f = open("/home/big.dat", 0)) < 0 || (p = mmap(0, n, 1, 2, f, 0)) == (void *)-1) { printf("cache: no mapping\\n"); return 1; }\n  for (i = 0; i < n; i += 4096) sum += p[i];\n  printf("cache: %%lu MiB mapped and read, sum %%lu\\n", n >> 20, sum);\n  return 0;\n}\n' > c.c && tcc -o c c.c 2>&1 && ./c w && ./c && ./c; s=$?; rm -f c c.c /home/big.dat; exit $s"#,
        ],
        0,
    ),
    // A thread reading one page of a file, with no calls between, while
    // 144 MiB of another file's pages go through the page cache (four
    // times 36 MiB, forgotten when it is written): the page is evicted
    // and comes back each time it is read, but a write to it is refused.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); int open(const char *, int, ...); long write(int, const void *, unsigned long); int ftruncate(int, long); int unlink(const char *); void *mmap(void *, unsigned long, int, int, int, long); int fork(void); void _exit(int); int waitpid(int, int *, int); int pthread_create(unsigned long *, void *, void *(*)(void *), void *); int pthread_join(unsigned long, void **); void (*signal(int, void (*)(int)))(int);\nvolatile unsigned char *p; volatile long n, bad; volatile int stop;\nvoid *go(void *a) { while (!stop) { if (*p != 120) bad++; n++; } return 0; }\nvoid refused(int s) { _exit(s); }\nint main(void) {\n  unsigned long t, len = 36UL << 20, i, sum; int k, st, c, ok = 0;\n  int f = open("/home/one.dat", 01102, 0644), g = open("/home/many.dat", 01102, 0644);\n  if (f < 0 || g < 0 || write(f, "x", 1) != 1 || ftruncate(g, len)) { printf("evict: no files\\n"); return 1; }\n  p = mmap(0, 4096, 1, 2, f, 0); if (p == (void *)-1) return 2;\n  pthread_create(&t, 0, go, 0); while (!n);\n  for (k = 0; k < 4; k++) {\n    if (write(g, "y", 1) != 1) return 3;\n    if ((c = fork()) == 0) { volatile unsigned char *q = mmap(0, len, 1, 2, g, 0); if (q == (void *)-1) _exit(1); for (sum = i = 0; i < len; i += 4096) sum += q[i]; _exit(sum != 121); }\n    st = 1; ok += waitpid(c, &st, 0) == c && st == 0;\n  }\n  stop = 1; pthread_join(t, 0);\n  if ((c = fork()) == 0) { if (*p != 120) _exit(1); signal(11, refused); *p = 1; _exit(0); }\n  st = 0; waitpid(c, &st, 0); unlink("/home/one.dat"); unlink("/home/many.dat");\n  printf("read while evicted: %%d rounds, %%d wrong, a write refused with %%d\\n", ok, (int)bad, st >> 8); return 0;\n}\n' > ev.c && tcc -o ev ev.c && ./ev"#,
        ],
        0,
    ),
    // GIO's libmount and libblkid (in /lib in their packages, so unpacked
    // into /opt/alpine/usr), and cairo and pango, and what they link to,
    // installed beside glib, with
    // one font (DejaVu Sans) and a fontconfig file naming its directory:
    // a program tcc links against them lays out a line of text in a font
    // fontconfig picks for "Sans", draws it into an image with cairo and
    // writes it as a PNG.
    (
        &[
            "sh",
            "-c",
            r#"mkdir -p /opt/alpine/fonts && for p in libblkid-2.38.1-r8 libmount-2.38.1-r8; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine/usr lib || exit 1; done; for p in libxau-1.0.11-r2 libmd-1.0.4-r2 libbsd-0.11.7-r1 libxdmcp-1.1.4-r2 libxcb-1.15-r1 libx11-1.8.7-r0 libxext-1.3.5-r2 libxrender-0.9.11-r3 libexpat-2.7.0-r0 brotli-libs-1.0.9-r14 libpng-1.6.44-r0 freetype-2.13.0-r5 fontconfig-2.14.2-r3 pixman-0.42.2-r1 cairo-1.17.8-r1 libxft-2.3.8-r1 fribidi-1.0.13-r0 graphite2-1.3.14-r5 harfbuzz-7.3.0-r0 pango-1.50.14-r1; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; wget -q -O - http://10.0.3.2:47081/apk/font-dejavu-2.37-r5.apk | tar -xzf - -C /opt/alpine usr/share/fonts/dejavu/DejaVuSans.ttf || exit 1; printf '<fontconfig><dir>/opt/alpine/usr/share/fonts</dir><cachedir>/tmp/fc</cachedir></fontconfig>
' > /opt/alpine/fonts/fonts.conf; cd /tmp/cc && printf 'void *cairo_image_surface_create(int, int, int); void *cairo_create(void *); void cairo_set_source_rgb(void *, double, double, double); void cairo_paint(void *); void cairo_move_to(void *, double, double);\nvoid cairo_surface_flush(void *); unsigned char *cairo_image_surface_get_data(void *); int cairo_image_surface_get_stride(void *); const char *cairo_version_string(void); int cairo_surface_write_to_png(void *, const char *);\nvoid *pango_cairo_create_layout(void *); void pango_layout_set_text(void *, const char *, int); void *pango_font_description_from_string(const char *); void pango_layout_set_font_description(void *, void *);\nvoid pango_layout_get_pixel_size(void *, int *, int *); void pango_cairo_show_layout(void *, void *); const char *pango_version_string(void);\nvoid *pango_layout_get_context(void *); void *pango_context_load_font(void *, void *); void *pango_font_describe(void *); char *pango_font_description_to_string(void *);\nint printf(const char *, ...);\nint main(void) {\n  int W = 320, H = 64, w, h, x, y, s, n = 0, x0 = 320, x1 = -1, y0 = 64, y1 = -1; unsigned char *p;\n  void *sf = cairo_image_surface_create(0, W, H), *cr = cairo_create(sf), *l, *d, *f;\n  cairo_set_source_rgb(cr, 1, 1, 1); cairo_paint(cr);\n  l = pango_cairo_create_layout(cr); d = pango_font_description_from_string("Sans 24");\n  pango_layout_set_font_description(l, d); pango_layout_set_text(l, "Superior", -1); pango_layout_get_pixel_size(l, &w, &h);\n  cairo_set_source_rgb(cr, 0, 0, 0); cairo_move_to(cr, 8, 8); pango_cairo_show_layout(cr, l); cairo_surface_flush(sf);\n  p = cairo_image_surface_get_data(sf); s = cairo_image_surface_get_stride(sf);\n  for (y = 0; y < H; y++) for (x = 0; x < W; x++) if (p[y * s + x * 4] < 128) { n++; if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }\n  f = pango_context_load_font(pango_layout_get_context(l), d);\n  printf("pango: cairo %%s, pango %%s, font %%s, a line laid out %%dx%%d, %%s\\n", cairo_version_string(), pango_version_string(), f ? pango_font_description_to_string(pango_font_describe(f)) : "none", w, h,\n    n > 200 && x0 >= 8 && x1 < 8 + w && y0 >= 8 && y1 < 8 + h ? "inked inside its box" : "ink missing or outside its box");\n  return cairo_surface_write_to_png(sf, "/tmp/cc/p.png");\n}\n\n' > p.c && tcc -o p p.c /opt/alpine/usr/lib/libcairo.so.2 /opt/alpine/usr/lib/libpango-1.0.so.0 /opt/alpine/usr/lib/libpangocairo-1.0.so.0 2>&1 && FONTCONFIG_FILE=/opt/alpine/fonts/fonts.conf ./p; s=$?; rm -rf p p.c p.png /tmp/fc; exit $s"#,
        ],
        0,
    ),
    // GTK 3 and the rest of what it links to, installed beside them: a
    // program tcc links against it opens a window with a label, an entry
    // and a button on the Wayland server here (GDK's Wayland backend,
    // XKB's data for its first keymap, no accessibility bus, GTK's own
    // input method as there is no other) and, once the label is drawn,
    // says it is ready; the host checks a screenshot, clicks in the
    // entry, types "hi" and clicks the button, which ends it.
    // gdk-pixbuf tells its icons' type (PNG) by GIO's MIME database:
    // shared-mime-info's whole one, built by update-mime-database (a file
    // per type, 851, some with names of 65 bytes). The packages stay for
    // Firefox's run, next.
    (
        &[
            "sh",
            "-c",
            r#"for p in xz-libs-5.4.3-r1 libxml2-2.11.8-r3 libjpeg-turbo-2.1.5.1-r3 libwebp-1.3.2-r0 tiff-4.5.1-r0 gdk-pixbuf-2.42.12-r0 libxcomposite-0.4.6-r3 libxfixes-6.0.1-r2 libxcursor-1.2.1-r2 libxdamage-1.1.6-r2 libxi-1.8.1-r0 libxinerama-1.1.5-r2 libxrandr-1.5.3-r2 libatk-1.0-2.48.4-r0 libxtst-1.2.4-r2 dbus-libs-1.14.8-r0 at-spi2-core-2.48.4-r0 libatk-bridge-2.0-2.48.4-r0 cairo-gobject-1.17.8-r1 avahi-libs-0.8-r13 nettle-3.8.1-r2 libunistring-1.1-r1 libidn2-2.3.4-r1 p11-kit-0.24.1-r2 libtasn1-4.20.0-r0 gnutls-3.8.4-r0 cups-libs-2.4.9-r0 libepoxy-1.5.10-r1 wayland-libs-cursor-1.22.0-r2 wayland-libs-egl-1.22.0-r2 gtk+3.0-3.24.43-r0; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; wget -q -O - http://10.0.3.2:47081/apk/xkeyboard-config-2.38-r0.apk | tar -xzf - -C /opt/alpine usr/share/X11/xkb || exit 1; wget -q -O - http://10.0.3.2:47081/apk/shared-mime-info-2.2-r5.apk | tar -xzf - -C /opt/alpine usr/bin/update-mime-database usr/share/mime/packages || exit 1; /opt/alpine/usr/bin/update-mime-database /opt/alpine/usr/share/mime || exit 1; echo mime: $(find /opt/alpine/usr/share/mime -name '*.xml' ! -path '*/packages/*' | wc -l) types, the longest name $(ls /opt/alpine/usr/share/mime/*/ | awk '{ if (length($0) > n) n = length($0) } END { print n }') bytes, a cache of $(wc -c < /opt/alpine/usr/share/mime/mime.cache) bytes; cd /tmp/cc && printf 'int gtk_init_check(int *, char ***); void *gtk_window_new(int); void gtk_window_set_title(void *, const char *); void gtk_window_set_default_size(void *, int, int);\nvoid *gtk_label_new(const char *); void gtk_container_add(void *, void *); void gtk_widget_show_all(void *); void gtk_main(void); void gtk_main_quit(void); void gtk_window_get_size(void *, int *, int *);\nvoid *gtk_box_new(int, int); void *gtk_entry_new(void); void *gtk_button_new_with_label(const char *); void gtk_widget_grab_focus(void *); void gtk_widget_set_focus_on_click(void *, int); const char *gtk_entry_get_text(void *);\nunsigned gtk_get_major_version(void); unsigned gtk_get_minor_version(void); unsigned gtk_get_micro_version(void);\nunsigned long g_signal_connect_data(void *, const char *, void *, void *, void *, int); unsigned g_timeout_add(unsigned, int (*)(void *), void *);\nvoid *gdk_display_get_default(void); const char *g_type_name(unsigned long); int printf(const char *, ...); int fflush(void *); int strcmp(const char *, const char *);\nint draws, clicks; void *entry;\nint quit(void *d) { gtk_main_quit(); return 0; }\nint ready(void *d) { printf("gtk: ready for input\\n"); fflush(0); return 0; }\nint drawn(void *w, void *cr, void *d) { if (!draws++) g_timeout_add(500, ready, 0); return 0; }\nvoid clicked(void *b, void *d) { clicks++; if (!strcmp(gtk_entry_get_text(entry), "hi")) gtk_main_quit(); }\nint main(void) {\n  void *w, *box, *l, *b, *dpy; int ww = 0, hh = 0;\n  if (!gtk_init_check(0, 0)) { printf("gtk: no display\\n"); return 1; }\n  dpy = gdk_display_get_default();\n  w = gtk_window_new(0); gtk_window_set_title(w, "gtk test"); gtk_window_set_default_size(w, 240, 80);\n  box = gtk_box_new(1, 6); gtk_container_add(w, box);\n  l = gtk_label_new("Hello from GTK on Superior"); gtk_container_add(box, l);\n  entry = gtk_entry_new(); gtk_container_add(box, entry);\n  b = gtk_button_new_with_label("Press"); gtk_widget_set_focus_on_click(b, 0); gtk_container_add(box, b);\n  g_signal_connect_data(l, "draw", drawn, 0, 0, 1);\n  g_signal_connect_data(b, "clicked", clicked, 0, 0, 0);\n  gtk_widget_show_all(w); gtk_widget_grab_focus(entry);\n  g_timeout_add(60000, quit, 0);\n  gtk_main();\n  gtk_window_get_size(w, &ww, &hh);\n  printf("gtk: %%u.%%u.%%u on %%s, a %%dx%%d window, its label %%s, its button clicked %%d, typed [%%s]\\n", gtk_get_major_version(), gtk_get_minor_version(), gtk_get_micro_version(), g_type_name(**(unsigned long **)dpy), ww, hh, draws ? "drawn" : "never drawn", clicks, gtk_entry_get_text(entry));\n  return !(draws && clicks && !strcmp(gtk_entry_get_text(entry), "hi"));\n}\n' > gt.c && tcc -o gt gt.c /opt/alpine/usr/lib/libgtk-3.so.0 /opt/alpine/usr/lib/libgdk-3.so.0 /opt/alpine/usr/lib/libgobject-2.0.so.0 /opt/alpine/usr/lib/libglib-2.0.so.0 2>&1 && GDK_BACKEND=wayland GTK_IM_MODULE=gtk-im-context-simple XKB_CONFIG_ROOT=/opt/alpine/usr/share/X11/xkb XDG_DATA_DIRS=/opt/alpine/usr/share XDG_RUNTIME_DIR=/tmp WAYLAND_DISPLAY=wayland-0 NO_AT_BRIDGE=1 GTK_A11Y=none FONTCONFIG_FILE=/opt/alpine/fonts/fonts.conf ./gt; s=$?; rm -rf gt gt.c /tmp/fc; exit $s"#,
        ],
        0,
    ),
    // Firefox ESR installed beside it, and its version asked for: it
    // prints it from libxul (130 MB), so only once that and everything it
    // links to are loaded. Then the packages are removed, so the second
    // boot sees the disk as before. (A try build draws a page with it
    // instead: [`FIREFOX_TRY`].)
    (&["sh", "-c", if TRY.is_some() { FIREFOX_TRY } else { FIREFOX_TEST }], 0),
    // A big program: 96 MiB of its own, a page at a time, more than a
    // process's block and many spare blocks (4 MiB each) lent to it, and
    // more than the 27904 slots a process once had (some 54 MiB). Then,
    // that freed, 768 MiB set aside as browsers do (no access, nothing
    // made), and its last 16 MiB made usable and touched: past the
    // 256 MiB a process's window once was.
    (
        &[
            "sh",
            "-c",
            r#"cd /tmp/cc && printf 'int printf(const char *, ...); void *malloc(unsigned long); void free(void *);\nvoid *mmap(void *, unsigned long, int, int, int, long); int mprotect(void *, unsigned long, int);\nint fork(void); int pipe(int *); long read(int, void *, unsigned long); long write(int, const void *, unsigned long); int waitpid(int, int *, int); void _exit(int); int close(int); unsigned alarm(unsigned); int fflush(void *); int munmap(void *, unsigned long);\nint main(void) {\n  unsigned long n = 96UL << 20, r = 768UL << 20, m = 16UL << 20, i, sum = 0;\n  unsigned char *p = malloc(n), *q;\n  if (!p) { printf("big: no memory\\n"); return 1; }\n  for (i = 0; i < n; i += 4096) p[i] = i >> 12;\n  for (i = 0; i < n; i += 4096) sum += p[i];\n  printf("big: %%lu MiB touched, sum %%lu\\n", n >> 20, sum);\n  free(p);\n  q = mmap(0, r, 0, 0x22, -1, 0);\n  if (q == (void *)-1) { printf("big: no room for %%lu MiB\\n", r >> 20); return 1; }\n  q += r - m;\n  if (mprotect(q, m, 3)) { printf("big: mprotect failed\\n"); return 1; }\n  for (sum = 0, i = 0; i < m; i += 4096) q[i] = i >> 12;\n  for (i = 0; i < m; i += 4096) sum += q[i];\n  printf("big: %%lu MiB set aside, its last %%lu touched %%s 256 MiB, sum %%lu\\n", r >> 20, m >> 20, (unsigned long)q >= 256UL << 20 ? "past" : "below", sum);\n  {\n    int a[2], b[2], pid, st = -1; char c = 0; unsigned long k = 200UL << 20, mine = 0, its = 0;\n    munmap(q - (r - m), r);\n    fflush(0);\n    if (pipe(a) || pipe(b) || (pid = fork()) < 0) { printf("big: no second process\\n"); return 1; }\n    close(pid ? a[1] : a[0]); close(pid ? b[0] : b[1]);\n    if (pid) { alarm(600); if (read(a[0], &its, 8) != 8) { waitpid(pid, &st, 0); printf("big: the second process ended early, status %%d\\n", st); return 1; } }\n    if (!(p = malloc(k))) { printf("big: no memory for %%lu MiB more\\n", k >> 20); if (!pid) _exit(1); return 1; }\n    for (i = 0; i < k; i += 4096) p[i] = i >> 12;\n    for (i = 0; i < k; i += 4096) mine += p[i];\n    if (!pid) { printf("big: the second process touched %%lu MiB\\n", k >> 20); fflush(0); write(a[1], &mine, 8); read(b[0], &c, 1); _exit(0); }\n    printf("big: two processes held %%lu MiB each at once, sums %%lu and %%lu\\n", k >> 20, its, mine);\n    write(b[1], &c, 1);\n    waitpid(pid, &st, 0);\n    if (st) return 1;\n    if (!(q = malloc(k))) { printf("big: no memory for a second %%lu MiB\\n", k >> 20); return 1; }\n    for (i = 0; i < k; i += 4096) q[i] = i >> 12;\n    for (its = 0, i = 0; i < k; i += 4096) its += q[i];\n    for (mine = 0, i = 0; i < k; i += 4096) mine += p[i];\n    printf("big: one process then held %%lu MiB, sums %%lu and %%lu\\n", 2 * k >> 20, mine, its);\n  }\n  return 0;\n}\n' > big.c && tcc -o big big.c 2>&1 && ./big; s=$?; rm -f big big.c; exit $s"#,
        ],
        0,
    ),
];

/// linux-test's Firefox run (see [`RUNS`]): installed, its version asked
/// for, removed.
const FIREFOX_TEST: &str = r#"for p in alsa-lib-1.2.9-r1 dbus-glib-0.112-r5 libstdc++-12.2.1_git20220924-r10 icu-libs-73.2-r2 nspr-4.35-r2 sqlite-libs-3.41.2-r4 nss-3.94-r0 libvpx-1.13.0-r2; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; wget -q -O - http://10.0.3.2:47081/apk/firefox-esr-115.22.0-r0.apk | tar -xzf - -C /opt/alpine usr/lib/firefox-esr || exit 1; LD_LIBRARY_PATH=/opt/alpine/usr/lib/firefox-esr /opt/alpine/usr/lib/firefox-esr/firefox-esr --version; s=$?; rm -r /opt /etc/ld-musl-$(uname -m).path; exit $s"#;
/// A try build's: Firefox asked to draw a page headless, which it does not
/// yet do here (work in progress, so not in linux-test).
const FIREFOX_TRY: &str = r#"for p in alsa-lib-1.2.9-r1 dbus-glib-0.112-r5 libstdc++-12.2.1_git20220924-r10 icu-libs-73.2-r2 nspr-4.35-r2 sqlite-libs-3.41.2-r4 nss-3.94-r0 libvpx-1.13.0-r2; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; wget -q -O - http://10.0.3.2:47081/apk/firefox-esr-115.22.0-r0.apk | tar -xzf - -C /opt/alpine usr/lib/firefox-esr || exit 1; wget -q -O - http://10.0.3.2:47081/apk/icu-data-en-73.2-r2.apk | tar -xzf - -C /opt/alpine usr/share/icu || exit 1; LD_LIBRARY_PATH=/opt/alpine/usr/lib/firefox-esr /opt/alpine/usr/lib/firefox-esr/firefox-esr --version || exit 1; mkdir -p /home/ff/p && printf 'user_pref("browser.dom.window.dump.enabled", true);\nuser_pref("devtools.console.stdout.chrome", true);\nuser_pref("extensions.enabledScopes", 0);\nuser_pref("extensions.autoDisableScopes", 15);\nuser_pref("extensions.startupScanScopes", 0);\nuser_pref("extensions.installDistroAddons", false);\nuser_pref("extensions.update.enabled", false);\nuser_pref("extensions.systemAddon.update.enabled", false);\nuser_pref("extensions.getAddons.cache.enabled", false);\nuser_pref("extensions.blocklist.enabled", false);\nuser_pref("network.captive-portal-service.enabled", false);\nuser_pref("network.connectivity-service.enabled", false);\nuser_pref("browser.region.network.url", "");\nuser_pref("browser.region.update.enabled", false);\nuser_pref("services.settings.server", "data:,#remote-settings-dummy/v1");\n' > /home/ff/p/user.js && printf '<html><body style="margin:0;background:#3060c0"><h1 style="color:#fff;font:bold 40px DejaVu Sans">Hello from Firefox on Superior</h1></body></html>' > /home/ff/page.html && ff() { cp -r /home/ff/p /home/ff/p-$1; HOME=/home/ff XDG_RUNTIME_DIR=/tmp FONTCONFIG_FILE=/opt/alpine/fonts/fonts.conf MOZ_HEADLESS=1 MOZ_LOG=DocLoader:5,DocumentLoadListener:5,DocumentChannel:5,nsHttp:3 MOZ_LOG_FILE=/home/ff/$1.log JIT_OPTION_disableJitBackend=true ICU_DATA=/opt/alpine/usr/share/icu/73.2 MOZ_DISABLE_CONTENT_SANDBOX=1 MOZ_DISABLE_GMP_SANDBOX=1 MOZ_DISABLE_RDD_SANDBOX=1 MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1 MOZ_CRASHREPORTER_DISABLE=1 LD_LIBRARY_PATH=/opt/alpine/usr/lib/firefox-esr /opt/alpine/usr/lib/firefox-esr/firefox-esr --headless --no-remote --profile /home/ff/p-$1 --window-size 400,200 --screenshot /home/ff/$1.png $2; echo firefox $1: exited $?, screenshot $(wc -c < /home/ff/$1.png) bytes, header $(od -An -tu1 -N24 /home/ff/$1.png); echo PNG-$1; od -An -v -tx1 /home/ff/$1.png; echo END-PNG-$1; for l in /home/ff/$1.log*; do [ -f $l ] && echo "== $l, $(wc -l < $l) lines, the page load's:" && grep -E 'DocLoader|DocumentLoad|DocumentChannel|page\.html|10\.0\.3\.2' $l | head -n 80; done; }; ff http http://10.0.3.2:47081/page.html; ff file file:///home/ff/page.html; [ -s /home/ff/http.png ] || [ -s /home/ff/file.png ]; s=$?; rm -rf /home/ff; exit $s"#;

/// Runs only a try build makes, after the others: work in progress that
/// linux-test does not check yet.
const TRY_RUNS: &[(&[&str], u32)] = &[
    // Chromium beside it, with the libraries it adds (its own, the media
    // ones it links to and two that are x86-64's alone), asked for its
    // version and to draw the same kind of page headless. Then the
    // packages are removed, so the second boot sees the disk as before.
    (
        &[
            "sh",
            "-c",
            r#"x86=""; [ $(uname -m) = x86_64 ] && x86="libpciaccess-0.17-r2 onevpl-libs-2023.2.1-r0"; for p in aom-libs-3.6.1-r0 cjson-1.7.17-r0 ffmpeg-libavcodec-6.0.1-r0 ffmpeg-libavformat-6.0.1-r0 ffmpeg-libavutil-6.0.1-r0 ffmpeg-libswresample-6.0.1-r0 flac-libs-1.4.3-r0 harfbuzz-subset-7.3.0-r0 jsoncpp-1.9.5-r0 lame-libs-3.100-r5 lcms2-2.15-r2 libasyncns-0.8-r1 libatomic-12.2.1_git20220924-r10 libbluray-1.3.4-r0 libdav1d-1.2.1-r0 libdrm-2.4.115-r4 libgcrypt-1.10.2-r1 libgomp-12.2.1_git20220924-r10 libgpg-error-1.47-r1 libhwy-1.0.4-r1 libjxl-0.8.2-r0 libltdl-2.4.7-r2 libogg-1.3.5-r4 libopenmpt-0.7.2-r0 libpulse-16.1-r10 librist-0.2.7-r0 libsndfile-1.2.2-r1 libsodium-1.0.18-r3 libsrt-1.5.2-r0 libssh-0.10.5-r0 libtheora-1.1.1-r17 libva-2.18.0-r1 libvdpau-1.5-r1 libvorbis-1.3.7-r1 libwoff2common-1.0.2-r2 libwoff2enc-1.0.2-r2 libxslt-1.1.38-r1 libzmq-4.3.4-r4 mbedtls-2.28.10-r0 mesa-gbm-23.0.4-r0 minizip-1.2.13-r1 mpg123-libs-1.31.3-r1 numactl-2.0.16-r4 opus-1.4-r0 orc-0.4.39-r0 pipewire-libs-0.3.70-r1 snappy-1.1.10-r1 soxr-0.1.3-r5 speexdsp-1.2.1-r1 svt-av1-libs-1.6.0-r0 tdb-libs-1.4.8-r1 wayland-libs-server-1.22.0-r2 x264-libs-0.164_git20220602-r1 x265-libs-3.5-r4 xvidcore-1.3.7-r1 $x86; do wget -q -O - http://10.0.3.2:47081/apk/$p.apk | tar -xzf - -C /opt/alpine usr/lib || exit 1; done; wget -q -O - http://10.0.3.2:47081/apk/eudev-libs-3.2.11-r8.apk | tar -xzf - -C /opt/alpine/usr lib || exit 1; wget -q -O - http://10.0.3.2:47081/apk/chromium-119.0.6045.159-r0.apk | tar -xzf - -C /opt/alpine usr/lib/chromium || exit 1; /opt/alpine/usr/lib/chromium/chromium --version || exit 1; mkdir -p /home/cr && printf '<html><body style="margin:0;background:#3060c0"><h1 style="color:#fff;font:bold 40px DejaVu Sans">Hello from Chromium on Superior</h1></body></html>' > /home/cr/page.html && HOME=/home/cr XDG_RUNTIME_DIR=/tmp FONTCONFIG_FILE=/opt/alpine/fonts/fonts.conf ICU_DATA=/opt/alpine/usr/share/icu/73.2 /opt/alpine/usr/lib/chromium/chromium --headless=new --no-sandbox --disable-gpu --no-zygote --user-data-dir=/home/cr/p --window-size=400,200 --screenshot=/home/cr/shot.png file:///home/cr/page.html; echo chromium: exited $?, screenshot $(wc -c < /home/cr/shot.png) bytes, header $(od -An -tu1 -N24 /home/cr/shot.png); [ -s /home/cr/shot.png ]; s=$?; rm -rf /home/cr; rm -r /opt /etc/ld-musl-$(uname -m).path; exit $s"#,
        ],
        0,
    ),
];

/// Then, on AArch64, an x86-64 program run through a binary translator:
/// QEMU's (user mode, `qemu-x86_64`, Alpine's, itself an AArch64
/// program), translating Alpine's x86-64 BusyBox, both unmodified and
/// fetched onto the disk as the packages above are; then the dynamically
/// linked BusyBox, with x86-64 musl as its dynamic linker and C library
/// under /opt/x86 (`-L`, where QEMU looks for the guest's files). Its
/// code buffer is written and run ([`Proc::jit`]); QEMU finds room for
/// its guest's space itself, from /proc/self/maps ([`open_maps`]).
/// Then removed, as the packages above are.
#[cfg(target_arch = "aarch64")]
const TRANSLATED_RUNS: &[(&[&str], u32)] = &[(
    &[
        "sh",
        "-c",
        "mkdir -p /opt/x86 && cd /opt/x86 && wget -q -O - http://10.0.3.2:47081/apk/qemu-x86_64-8.0.5-r0.apk | tar -xzf - usr/bin && for p in busybox-static-1.36.1-r7 busybox-1.36.1-r7 musl-1.2.4-r3; do wget -q -O - http://10.0.3.2:47081/apk/x86_64/$p.apk | tar -xzf - bin lib 2>/dev/null; done; ./usr/bin/qemu-x86_64 bin/busybox.static uname -m && ./usr/bin/qemu-x86_64 bin/busybox.static sh -c 'echo x86-64 BusyBox, translated: $((6 * 7))' && ./usr/bin/qemu-x86_64 -L /opt/x86 bin/busybox sh -c 'echo x86-64 BusyBox, dynamically linked, translated: $((6 * 7))'; s=$?; cd / && rm -r /opt; exit $s",
    ],
    0,
)];
#[cfg(not(target_arch = "aarch64"))]
const TRANSLATED_RUNS: &[(&[&str], u32)] = &[];

/// The second boot's runs (`arg 1`, boot/linux-verify.manifest): what the
/// first left under /home, read back, and then removed.
const VERIFY_RUNS: &[(&[&str], u32)] = &[
    (&["sh", "-c", "echo boot >> /home/boots; wc -l < /home/boots"], 0),
    (&["sh", "-c", "cd /home/docs && ls && cat note && readlink link && gzip -dc n.gz | md5sum && cd / && rm -r /home/docs && ls /home"], 0),
    (&["sh", "-c", "cat /etc/motd /data/answer && ls / && rm -r /data /etc && ls /"], 0),
];

/// Then a shell on the terminal, until it exits (the test types into it).
const SESSION: &[&str] = &["sh"];
/// The runs a try build makes (see `_start`), from the build's
/// environment: none set, a normal build.
const TRY: Option<&str> = option_env!("SUPERIOR_LINUX_TRY");

/// A try build's report of a stall: when no thread has made a call or
/// faulted for [`QUIET`] ticks, what each waits on, once for each stall;
/// and every [`EVERY`] ticks, whatever happens (a stall that wakes now
/// and then, a timeout's every second, is not quiet).
mod stall {
    use super::*;

    pub const POLL: u64 = 5 * TICK_HZ;
    const QUIET: u64 = 20 * TICK_HZ;
    const EVERY: u64 = 600 * TICK_HZ;
    static mut LAST: u64 = 0;
    static mut TOLD: bool = false;
    static mut NEXT: u64 = EVERY;

    /// A thread was heard from.
    pub fn seen() {
        // SAFETY: this server's one thread.
        unsafe {
            LAST = superior_sys::ticks();
            TOLD = false;
        }
    }

    pub fn check(st: &State) {
        let now = superior_sys::ticks();
        // SAFETY: this server's one thread.
        let why = unsafe {
            if !TOLD && now.saturating_sub(LAST) >= QUIET {
                TOLD = true;
                "quiet"
            } else if now >= NEXT {
                NEXT = now + EVERY;
                "every"
            } else {
                return;
            }
        };
        say!("linux: stall ({why}) at {}s: last call {}s ago", now / TICK_HZ, now.saturating_sub(unsafe { LAST }) / TICK_HZ);
        for t in st.tasks.iter().filter(|t| t.used) {
            let i = t.proc as usize;
            let (pid, tid) = (st.procs[i].pid, t.tid);
            let left = |until: u64| if until == u64::MAX { -1 } else { (until.saturating_sub(now) / TICK_HZ) as i64 };
            match t.blocked {
                Blocked::None if t.frozen => say!("linux:  {pid}/{tid} frozen"),
                Blocked::None => say!("linux:  {pid}/{tid} running"),
                Blocked::Read { fd, len, .. } => say!("linux:  {pid}/{tid} read fd {fd} ({}), {len} bytes", kind(st, i, fd)),
                Blocked::Write { fd, len, .. } => say!("linux:  {pid}/{tid} write fd {fd} ({}), {len} bytes", kind(st, i, fd)),
                Blocked::Writev { fd, .. } => say!("linux:  {pid}/{tid} writev fd {fd} ({})", kind(st, i, fd)),
                Blocked::Wait { pid: w, .. } => say!("linux:  {pid}/{tid} wait4 {w}"),
                Blocked::Sleep { until } => say!("linux:  {pid}/{tid} sleep {}s", left(until)),
                Blocked::Suspend => say!("linux:  {pid}/{tid} sigsuspend"),
                Blocked::Poll { fds, n, until } => {
                    let mut d = [(-1i64, "-"); 4];
                    for (k, e) in d.iter_mut().enumerate().take(n as usize) {
                        let mut b = [0u8; 4];
                        if st.copy_in(i, fds + 8 * k as u64, &mut b) {
                            let fd = i32::from_le_bytes(b) as i64;
                            *e = (fd, if fd < 0 { "-" } else { kind(st, i, fd as u64) });
                        }
                    }
                    say!(
                        "linux:  {pid}/{tid} poll {n} fds, {}s: {}:{} {}:{} {}:{} {}:{}",
                        left(until), d[0].0, d[0].1, d[1].0, d[1].1, d[2].0, d[2].1, d[3].0, d[3].1
                    )
                }
                Blocked::EpollWait { fd, until, .. } => say!("linux:  {pid}/{tid} epoll_wait fd {fd}, {}s", left(until)),
                Blocked::Vfork { pid: c } => say!("linux:  {pid}/{tid} vfork {c}"),
                Blocked::Futex { addr, until, .. } => {
                    let mut b = [0u8; 4];
                    let v = if st.copy_in(i, addr, &mut b) { u32::from_le_bytes(b) as i64 } else { -1 };
                    say!("linux:  {pid}/{tid} futex {addr:#x} (now {v:#x}), {}s, pc {:#x}", left(until), t.pc)
                }
                Blocked::Stopped { .. } => say!("linux:  {pid}/{tid} stopped"),
                Blocked::Net { a, .. } => say!("linux:  {pid}/{tid} socket call on fd {} ({})", a[0], kind(st, i, a[0])),
            }
        }
    }

    fn kind(st: &State, i: usize, fd: u64) -> &'static str {
        let Some(f) = st.file(i, fd) else { return "closed" };
        match st.files[f].kind {
            FileKind::Closed => "closed",
            FileKind::Console => "console",
            FileKind::Node => "file",
            FileKind::PipeRead => "pipe in",
            FileKind::PipeWrite => "pipe out",
            FileKind::Tty => "tty",
            FileKind::Socket => "socket",
            FileKind::Epoll => "epoll",
            FileKind::Unix => "unix",
            FileKind::Shm => "memfd",
            FileKind::EventFd => "eventfd",
        }
    }
}

/// The string at `va` in process `i` for a try build's report: as much as
/// fits in `buf` (a longer one cut short), "?" if unreadable.
fn try_path<'b>(st: &State, i: usize, va: u64, buf: &'b mut [u8]) -> &'b str {
    let mut n = 0;
    while n < buf.len() {
        let mut b = [0];
        if !st.copy_in(i, va + n as u64, &mut b) {
            return if n == 0 { "?" } else { core::str::from_utf8(&buf[..n]).unwrap_or("?") };
        }
        if b[0] == 0 {
            break;
        }
        buf[n] = b[0];
        n += 1;
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("?")
}

/// A try build's run with the package server's port changed: its server
/// is at 10.0.3.2:47181 (47182 on AArch64), so that it may share the
/// machine with a full test's, at 47081, and with a try run on the other
/// architecture. In a buffer of its own a run at a time (runs are made
/// one after another).
fn try_ports(argv: &'static [&'static str]) -> &'static [&'static str] {
    static mut BYTES: [u8; 32768] = [0; 32768];
    static mut ARGS: [&str; 8] = [""; 8];
    // SAFETY: one run at a time, from `_start`'s loop alone; the last
    // run's arguments are done with before the next is made.
    let (bytes, args) = unsafe { (&mut *core::ptr::addr_of_mut!(BYTES), &mut *core::ptr::addr_of_mut!(ARGS)) };
    let to = if cfg!(target_arch = "aarch64") { b"10.0.3.2:47182" } else { b"10.0.3.2:47181" };
    let from = b"10.0.3.2:47081";
    let mut at = 0;
    let mut spans = [(0, 0); 8];
    for (k, a) in argv.iter().enumerate().take(8) {
        let start = at;
        let a = a.as_bytes();
        let mut j = 0;
        while j < a.len() && at < bytes.len() {
            let hit = a.len() - j >= from.len() && &a[j..j + from.len()] == from;
            let piece: &[u8] = if hit { to } else { &a[j..j + 1] };
            let n = piece.len().min(bytes.len() - at);
            bytes[at..at + n].copy_from_slice(&piece[..n]);
            at += n;
            j += if hit { from.len() } else { 1 };
        }
        spans[k] = (start, at);
    }
    let bytes: &'static [u8] = bytes;
    for (k, &(s, e)) in spans.iter().enumerate().take(argv.len().min(8)) {
        args[k] = core::str::from_utf8(&bytes[s..e]).unwrap_or("");
    }
    &args[..argv.len().min(8)]
}
const SESSION_ENV: &[&str] = &["PATH=/usr/bin:/bin", "HOME=/home", "PS1=linux$ "];

#[unsafe(no_mangle)]
pub extern "C" fn _start(arg: u64) -> ! {
    let failures = setup().map_or_else(
        |why| {
            say!("linux: could not start: {why}");
            1
        },
        |st| {
            let mut failures = 0;
            let (batch, session): (_, &[_]) = if arg == 1 { (VERIFY_RUNS, &[]) } else { (RUNS, &[(SESSION, 0, true)]) };
            let translated = if arg == 1 { &[][..] } else { TRANSLATED_RUNS };
            let try_runs = if arg == 1 || TRY.is_none() { &[][..] } else { TRY_RUNS };
            // A try build (`cargo xtask linux-try`): only the runs with
            // one of the pieces of text named in an argument, and no
            // session.
            let tried = |argv: &[&str]| {
                // A byte search: `str::contains` would bring in libcore's
                // searcher, whose tables need relocations not made here.
                let has = |a: &str, w: &str| a.as_bytes().windows(w.len().max(1)).any(|x| x == w.as_bytes());
                TRY.is_none_or(|t| t.split(',').any(|w| argv.iter().any(|a| has(a, w))))
            };
            let session = if TRY.is_some() { &[] } else { session };
            let runs = batch
                .iter()
                .chain(translated)
                .chain(try_runs)
                .filter(|&&(argv, _)| arg == 1 || tried(argv))
                .map(|&(argv, want)| (if TRY.is_some() { try_ports(argv) } else { argv }, want, false))
                .chain(session.iter().copied());
            for (argv, want, interactive) in runs {
                let env: &[&str] = if interactive { SESSION_ENV } else { &["PATH=/usr/bin:/bin", "HOME=/home"] };
                match run(st, argv, env, interactive) {
                    Ok(status) if status & 0x7f == 0 => {
                        let code = status >> 8;
                        ran(argv, format_args!(" exited with status {code}"));
                        failures += (code != want) as u64;
                    }
                    Ok(status) => {
                        ran(argv, format_args!(" killed by signal {}", status & 0x7f));
                        failures += 1;
                    }
                    Err(why) => {
                        ran(argv, format_args!(" could not run: {why}"));
                        failures += 1;
                    }
                }
            }
            say!("linux: page cache: {} pages read from files, mapped {} times", st.cache.reads, st.cache.maps);
            failures
        },
    );
    syscall(Syscall::Call, CONTROL, [OP_SHUTDOWN, failures, 0, 0]);
    superior_sys::park()
}

/// Cuts the memory into blocks, maps the state and the files' pool, and
/// makes the file tree.
fn setup() -> Result<&'static mut State, &'static str> {
    // From the first blocks of the rest of RAM with room for them: the
    // processes' and the files' blocks,
    let mut from = UNTYPED_SPARE;
    for b in 0..8 {
        while sys(Syscall::Retype, from, [ObjectType::Untyped as u64, BLOCK_BITS, BLOCKS + b, 0]).is_err() {
            from += 1;
            if from == UNTYPED_SPARE + UNTYPED_SPARE_COUNT {
                return Err("no memory");
            }
        }
    }
    // This server's state.
    while sys(Syscall::Retype, from, [ObjectType::Untyped as u64, STATE_BLOCK_BITS, STATE_BLOCK, 0]).is_err() {
        from += 1;
        if from == UNTYPED_SPARE + UNTYPED_SPARE_COUNT {
            return Err("no spare memory");
        }
    }
    // The buffer programs in the tree's files are read into.
    let exec_bits = (EXEC_PAGES * PAGE).trailing_zeros() as u64;
    while sys(Syscall::Retype, from, [ObjectType::Untyped as u64, exec_bits, EXEC_BLOCK, 0]).is_err() {
        from += 1;
        if from == UNTYPED_SPARE + UNTYPED_SPARE_COUNT {
            return Err("no spare memory");
        }
    }
    for p in 0..EXEC_PAGES {
        sys(Syscall::Retype, EXEC_BLOCK, [ObjectType::Frame as u64, 0, EXEC_SLOTS + p, 0]).map_err(|_| "no memory")?;
        sys(Syscall::FrameMap, EXEC_SLOTS + p, [EXEC_VA + p * PAGE, 1, 0, 0]).map_err(|_| "no room")?;
    }
    // The framebuffer's pages, where there is a compositor to show them
    // (none on the second boot).
    let fb_pages = superior_sys::syscall(Syscall::Call, WINDOWS, window::info()).status == 0 && {
        while from < UNTYPED_SPARE + UNTYPED_SPARE_COUNT
            && sys(Syscall::Retype, from, [ObjectType::Untyped as u64, FB_BLOCK_BITS, FB_BLOCK, 0]).is_err()
        {
            from += 1;
        }
        (0..FB_PAGES).all(|p| {
            sys(Syscall::Retype, FB_BLOCK, [ObjectType::Frame as u64, 0, FB_SLOTS + p, 0]).is_ok()
                && sys(Syscall::FrameMap, FB_SLOTS + p, [FB_VA + p * PAGE, 1, 0, 0]).is_ok()
        })
    };
    // The pages memory files share.
    let shm_pages = {
        while from < UNTYPED_SPARE + UNTYPED_SPARE_COUNT
            && sys(Syscall::Retype, from, [ObjectType::Untyped as u64, SHM_BLOCK_BITS, SHM_BLOCK, 0]).is_err()
        {
            from += 1;
        }
        (0..SHM_PAGES).all(|p| {
            sys(Syscall::Retype, SHM_BLOCK, [ObjectType::Frame as u64, 0, SHM_SLOTS + p, 0]).is_ok()
                && sys(Syscall::FrameMap, SHM_SLOTS + p, [SHM_VA + p * PAGE, 1, 0, 0]).is_ok()
        })
    };
    // Then as many spare blocks as the rest has room for (the more, the
    // larger a process can grow), at least one.
    let mut spares = 0;
    while spares < SPARES && from < UNTYPED_SPARE + UNTYPED_SPARE_COUNT {
        if sys(Syscall::Retype, from, [ObjectType::Untyped as u64, SPARE_BITS, SPARE_BLOCKS + spares as u64, 0]).is_ok() {
            spares += 1;
        } else {
            from += 1;
        }
    }
    if spares == 0 {
        return Err("no spare memory");
    }
    sys(Syscall::Retype, FS_BLOCK, [ObjectType::Endpoint as u64, 0, EP, 0]).map_err(|_| "no endpoint")?;
    sys(Syscall::Retype, FS_BLOCK, [ObjectType::Notification as u64, 0, NTFN, 0]).map_err(|_| "no notification")?;
    sys(Syscall::CapMint, NTFN, [NTFN_UART, ALL, 1, 0]).map_err(|_| "no notification")?;
    sys(Syscall::CapMint, NTFN, [NTFN_TIMER, ALL, 2, 0]).map_err(|_| "no notification")?;
    sys(Syscall::CapMint, NTFN, [NTFN_WINDOW, ALL, 4, 0]).map_err(|_| "no notification")?;
    sys(Syscall::NotificationBind, NTFN, [0; 4]).map_err(|_| "could not bind the notification")?;
    if tty::uart::init() != 0 {
        return Err("could not map the UART");
    }
    sys(Syscall::IrqSetNotification, tty::UART_IRQ, [NTFN_UART, 0, 0, 0]).map_err(|_| "no UART interrupt")?;
    for p in 0..STATE_PAGES + fs::POOL_PAGES as u64 {
        let slot = STATE_SLOTS + p;
        let (va, block) = if p < STATE_PAGES { (STATE_VA + p * PAGE, STATE_BLOCK) } else { (POOL_VA + (slot - POOL_SLOTS) * PAGE, FS_BLOCK) };
        sys(Syscall::Retype, block, [ObjectType::Frame as u64, 0, slot, 0]).map_err(|_| "no memory for files")?;
        sys(Syscall::FrameMap, slot, [va, 1, 0, 0]).map_err(|_| "no room for files")?;
    }
    // SAFETY: STATE_PAGES zeroed pages are mapped at STATE_VA, for this
    // server's life; all zero is a valid empty State (every enum's zero
    // is its empty variant), and this is its only reference.
    let st = unsafe { &mut *(STATE_VA as *mut State) };
    // Spare blocks there was no room for: never lent.
    st.spare_owner[spares..].fill(u8::MAX);
    st.fb_pages = fb_pages;
    st.shm_pages = shm_pages;
    wl::start(st);
    let interp = map_file(INTERP_FILE, INTERP_VA, MMAPTEST_FILE - INTERP_FILE);
    let mmaptest = map_file(MMAPTEST_FILE, MMAPTEST_VA, PIGZ_FILE - MMAPTEST_FILE);
    let pigz = map_file(PIGZ_FILE, PIGZ_VA, SMPTEST_FILE - PIGZ_FILE);
    let smptest = map_file(SMPTEST_FILE, SMPTEST_VA, LIBZ_FILE - SMPTEST_FILE);
    let libz = map_file(LIBZ_FILE, LIBZ_VA, FPTEST_FILE - LIBZ_FILE);
    let fptest = map_file(FPTEST_FILE, FPTEST_VA, PROGRAM_FILE - FPTEST_FILE);
    let program = map_file(PROGRAM_FILE, PROGRAM_VA, PROGRAM_END - PROGRAM_FILE);
    let glibc_ld = map_file(GLIBC_LD_FILE, GLIBC_LD_VA, HELLO_FILE - GLIBC_LD_FILE);
    let hello = map_file(HELLO_FILE, HELLO_VA, LIBC_FILE - HELLO_FILE);
    let libc = map_file(LIBC_FILE, LIBC_VA, LIBC_PAGES);
    let tcc = map_file(TCC_FILE, TCC_VA, MAKE_FILE - TCC_FILE);
    let make = map_file(MAKE_FILE, MAKE_VA, LIBTCC_FILE - MAKE_FILE);
    let libtcc = map_file(LIBTCC_FILE, LIBTCC_VA, TOOLS_FILE - LIBTCC_FILE);
    let tools = map_file(TOOLS_FILE, TOOLS_VA, TOOLS_END - TOOLS_FILE);
    let as_ = map_file(AS_FILE, AS_VA, LD_FILE - AS_FILE);
    let ld = map_file(LD_FILE, LD_VA, LIBBFD_FILE - LD_FILE);
    let libbfd = map_file(LIBBFD_FILE, LIBBFD_VA, LIBCTF_FILE - LIBBFD_FILE);
    let libctf = map_file(LIBCTF_FILE, LIBCTF_VA, LIBSFRAME_FILE - LIBCTF_FILE);
    let libsframe = map_file(LIBSFRAME_FILE, LIBSFRAME_VA, LIBZSTD_FILE - LIBSFRAME_FILE);
    let libzstd = map_file(LIBZSTD_FILE, LIBZSTD_VA, LIBOPCODES_FILE - LIBZSTD_FILE);
    let libopcodes = map_file(LIBOPCODES_FILE, LIBOPCODES_VA, CC1_FILE - LIBOPCODES_FILE);
    let cc1 = map_file(CC1_FILE, CC1_VA, GCC_FILE - CC1_FILE);
    let gcc = map_file(GCC_FILE, GCC_VA, COLLECT2_FILE - GCC_FILE);
    let collect2 = map_file(COLLECT2_FILE, COLLECT2_VA, LIBGCC_A_FILE - COLLECT2_FILE);
    let libgcc_a = map_file(LIBGCC_A_FILE, LIBGCC_A_VA, LIBGMP_FILE - LIBGCC_A_FILE);
    let libgmp = map_file(LIBGMP_FILE, LIBGMP_VA, LIBMPFR_FILE - LIBGMP_FILE);
    let libmpfr = map_file(LIBMPFR_FILE, LIBMPFR_VA, LIBMPC_FILE - LIBMPFR_FILE);
    let libmpc = map_file(LIBMPC_FILE, LIBMPC_VA, LIBISL_FILE - LIBMPC_FILE);
    let libisl = map_file(LIBISL_FILE, LIBISL_VA, LIBGCC_S_FILE - LIBISL_FILE);
    let libgcc_s = map_file(LIBGCC_S_FILE, LIBGCC_S_VA, LINKS_FILE - LIBGCC_S_FILE);
    let links = map_file(LINKS_FILE, LINKS_VA, LIBCRYPTO_FILE - LINKS_FILE);
    let libcrypto = map_file(LIBCRYPTO_FILE, LIBCRYPTO_VA, LIBSSL_FILE - LIBCRYPTO_FILE);
    let libssl = map_file(LIBSSL_FILE, LIBSSL_VA, LIBEVENT_FILE - LIBSSL_FILE);
    let libevent = map_file(LIBEVENT_FILE, LIBEVENT_VA, LIBBZ2_FILE - LIBEVENT_FILE);
    let libbz2 = map_file(LIBBZ2_FILE, LIBBZ2_VA, LINKS_END - LIBBZ2_FILE);
    let libwayland = map_file(LIBWAYLAND_FILE, LIBWAYLAND_VA, LIBFFI_FILE - LIBWAYLAND_FILE);
    let libffi = map_file(LIBFFI_FILE, LIBFFI_VA, LIBXKBCOMMON_FILE - LIBFFI_FILE);
    let libxkbcommon = map_file(LIBXKBCOMMON_FILE, LIBXKBCOMMON_VA, WAYLAND_END - LIBXKBCOMMON_FILE);
    // glibc's dynamic linker is where hello says it is.
    let glibc_ld_path = Elf::parse(hello).ok().and_then(|e| e.interpreter()).unwrap_or(b"");
    st.next_pid = 1;
    // The restorer page, executable in every process.
    sys(Syscall::Retype, FS_BLOCK, [ObjectType::Frame as u64, 0, TRAMPOLINE_SLOT, 0]).map_err(|_| "no memory")?;
    sys(Syscall::FrameMap, TRAMPOLINE_SLOT, [TRAMPOLINE_VA, 1, 0, 0]).map_err(|_| "no room")?;
    // SAFETY: the page was just mapped, writable, at TRAMPOLINE_VA.
    unsafe { core::ptr::copy_nonoverlapping(TRAMPOLINE_CODE.as_ptr(), TRAMPOLINE_VA as *mut u8, TRAMPOLINE_CODE.len()) };
    st.trampoline = Shared { start: TRAMPOLINE, end: TRAMPOLINE + PAGE, ptr: TRAMPOLINE_VA, slot: TRAMPOLINE_SLOT, flags: MAP_EXEC, file: 0, fpage: 0 };
    let interp_path = Elf::parse(program).ok().and_then(|e| e.interpreter()).ok_or("BusyBox is not dynamically linked")?;
    // Where each file is: BusyBox first (the runs' programs are its).
    let files: [(&[u8], &'static [u8], u64); MAX_IMAGES] = [
        (b"/bin/busybox", program, PROGRAM_FILE),
        (interp_path, interp, INTERP_FILE),
        (b"/usr/bin/pigz", pigz, PIGZ_FILE),
        (b"/lib/libz.so.1", libz, LIBZ_FILE),
        (b"/usr/bin/fptest", fptest, FPTEST_FILE),
        (b"/usr/bin/smptest", smptest, SMPTEST_FILE),
        (b"/usr/bin/mmaptest", mmaptest, MMAPTEST_FILE),
        (glibc_ld_path, glibc_ld, GLIBC_LD_FILE),
        (LIBC_PATH, libc, LIBC_FILE),
        (b"/usr/bin/hello", hello, HELLO_FILE),
        (b"/usr/bin/tcc", tcc, TCC_FILE),
        (b"/usr/bin/make", make, MAKE_FILE),
        (b"/usr/lib/libtcc.so", libtcc, LIBTCC_FILE),
        (b"/usr/bin/as", as_, AS_FILE),
        (b"/usr/bin/ld", ld, LD_FILE),
        (b"/usr/lib/libbfd-2.40.so", libbfd, LIBBFD_FILE),
        (b"/usr/lib/libctf.so.0", libctf, LIBCTF_FILE),
        (b"/usr/lib/libsframe.so.0", libsframe, LIBSFRAME_FILE),
        (b"/usr/lib/libzstd.so.1", libzstd, LIBZSTD_FILE),
        (b"/usr/lib/libopcodes-2.40.so", libopcodes, LIBOPCODES_FILE),
        (b"/usr/bin/gcc", gcc, GCC_FILE),
        (CC1_PATH, cc1, CC1_FILE),
        (COLLECT2_PATH, collect2, COLLECT2_FILE),
        (LIBGCC_A_PATH, libgcc_a, LIBGCC_A_FILE),
        (b"/usr/lib/libgmp.so.10", libgmp, LIBGMP_FILE),
        (b"/usr/lib/libmpfr.so.6", libmpfr, LIBMPFR_FILE),
        (b"/usr/lib/libmpc.so.3", libmpc, LIBMPC_FILE),
        (b"/usr/lib/libisl.so.23", libisl, LIBISL_FILE),
        (b"/usr/lib/libgcc_s.so.1", libgcc_s, LIBGCC_S_FILE),
        (b"/usr/bin/links", links, LINKS_FILE),
        (b"/lib/libcrypto.so.3", libcrypto, LIBCRYPTO_FILE),
        (b"/lib/libssl.so.3", libssl, LIBSSL_FILE),
        (b"/usr/lib/libevent-2.1.so.7", libevent, LIBEVENT_FILE),
        (b"/usr/lib/libbz2.so.1", libbz2, LIBBZ2_FILE),
        (b"/usr/lib/libwayland-client.so.0", libwayland, LIBWAYLAND_FILE),
        (b"/usr/lib/libffi.so.8", libffi, LIBFFI_FILE),
        (b"/usr/lib/libxkbcommon.so.0", libxkbcommon, LIBXKBCOMMON_FILE),
    ];
    let mut tree = [(&b""[..], &b""[..]); MAX_IMAGES];
    let mut n = 0;
    for (path, bytes, slot) in files {
        if !bytes.is_empty() {
            st.images[n] = Img { bytes, slot };
            tree[n] = (path, bytes);
            n += 1;
        }
    }
    st.fs.init(POOL_VA, &tree[..n], APPLETS);
    unpack(&mut st.fs, tools)?;
    // The root on the filesystem server, through a frame lent with each
    // call.
    sys(Syscall::Retype, FS_BLOCK, [ObjectType::Frame as u64, 0, remote::BUF, 0]).map_err(|_| "no memory for files")?;
    sys(Syscall::FrameMap, remote::BUF, [remote::BUF_VA, 1, 0, 0]).map_err(|_| "no room for files")?;
    // The network server's, likewise.
    sys(Syscall::Retype, FS_BLOCK, [ObjectType::Frame as u64, 0, sock::BUF, 0]).map_err(|_| "no memory for sockets")?;
    sys(Syscall::FrameMap, sock::BUF, [sock::BUF_VA, 1, 0, 0]).map_err(|_| "no room for sockets")?;
    for k in 0..sock::MAX as u64 {
        sys(Syscall::Retype, FS_BLOCK, [ObjectType::Frame as u64, 0, sock::STASH + k, 0]).map_err(|_| "no memory for sockets")?;
        sys(Syscall::FrameMap, sock::STASH + k, [sock::STASH_VA + k * PAGE, 1, 0, 0]).map_err(|_| "no room for sockets")?;
    }
    if st.fs.mount() {
        say!("linux: the root is on the filesystem server, /bin, /usr, /lib, /dev and /tmp in memory over it");
    } else {
        say!("linux: no filesystem server; every file is in memory");
    }
    Ok(st)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    superior_sys::park()
}
