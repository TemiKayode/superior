# Superior

Superior is a capability-secure microkernel desktop operating system.

- **Microkernel:** about 15 kSLOC of Rust with machine-checked invariants and no kernel heap.
- **User-space everything:** drivers, filesystems, network stack, compositor and power management run as isolated, restartable components.
- **No ambient authority:** every right is an explicit, revocable capability; there is no root.
- **Compatibility as guests:** Linux and Windows personalities, Android/Linux/Windows micro-VMs, and x86-64 translation, all sandboxed above the trusted computing base.
- **Advisory AI:** on-device models emit bounded, expiring hints to a deterministic scheduler that works fully without them.
- **Immutable base:** verified and measured boot, A/B system updates, signed content-addressed app packages with rollback.

## Status

Phase 0 (foundations) is complete; Phase 1 (core runtime and drivers) has begun with the
Component Manager. Working today, under QEMU on x86-64 and AArch64 (one kernel:
capabilities, threads, IPC, scheduling and the system calls are shared; `kernel/src/arch`
holds the rest):

- AArch64 on QEMU's `virt` machine: entered at EL1 or EL2 from the kernel ELF (each CPU
  entered at EL2, as firmware and PSCI start them where the CPU has it, sets EL1 up with
  nothing trapped and steps down to it, and PSCI is then called by `smc`, as the device
  tree or ACPI's FADT says), MMU and caches on
  before any Rust runs, an identity map of devices and RAM for EL1 only, 4-level page
  tables for user address spaces at the same user window as x86-64, the device tree read
  for RAM, a GICv3 with an ITS, the generic timer at 100 Hz, EL0/EL1 exception vectors (`svc`, aborts,
  undefined instructions, trapped `wfi`, interrupts, `brk`), and semihosting for the exit
  status. The same user programs (built as static PIE for `aarch64-unknown-none-softfloat`)
  pass the same boot self-tests and shell session; faults are reported in the same terms
  on both, so fault handlers are portable. The shell drives the PL011 through a device
  frame it maps, and `shutdown` uses the same exit-port capability, emulated.

- AArch64 also boots from UEFI firmware, as Arm laptops and servers do: `loader/` is a
  small UEFI application (no crates, `aarch64-unknown-uefi`) with the kernel ELF built
  into it, on an EFI system partition of a GPT disk. It runs at EL1 or EL2 (turning
  off that level's MMU before it jumps), loads the kernel's segments at their link address and hands the kernel a small
  device tree of its own, as QEMU's `-kernel` hands it QEMU's: the RAM the firmware's
  final memory map leaves free once boot services end (none of the firmware's runtime
  code and data, ACPI tables or reserved memory), and under `/chosen` where the
  firmware describes the machine, by its device tree (`superior,device-tree`, copied
  below 4 GiB) or by ACPI (`superior,acpi-rsdp`). Then it leaves boot services, cleans
  the caches to the point of coherency, turns the MMU and caches off and enters the
  kernel with x0 the device tree. Given ACPI, the kernel reads the MADT (the CPUs by
  MPIDR, the GICv3's distributor, redistributors and ITS), GTDT (the timer's
  interrupt), SPCR (the console), MCFG (ECAM), IORT (the SMMUv3 and its interrupt,
  that stream IDs are requester IDs, and its reserved memory ranges, RMR nodes: each
  mapped where it is in the I/O space of a function it names when that is bound, as
  x86-64 does the DMAR's; every IORT listed is read), FADT (PSCI by `hvc` or `smc`) and the DSDT
  (the PCI root bridge's `_CRS`, its memory and I/O port windows, and its `_PRT`,
  read by the same AML reader x86-64 uses), before any RAM is handed out. Either way the kernel
  drives the machine where the firmware says it is, not at QEMU `virt`'s addresses:
  the GICv3's distributor, redistributors (GICv3 or GICv4 frames) and ITS, the
  timer's interrupt, the PL011 console (found before anything is printed), the SMMU,
  and PCI's ECAM, 32-bit memory window and I/O port window, each device's GiB mapped
  into the kernel's identity map as it is found (anywhere in the first 512 GiB). What
  it needs and is not told, it reports on the console and stops. PCI's interrupt pins
  reach the GIC's shared interrupts the PCI host's `interrupt-map` names (looked up
  under its `interrupt-map-mask`), or the root bridge's `_PRT` (QEMU's a variable-size
  package of link devices with extended-interrupt `_CRS`), each a level-triggered,
  active-high line; with neither, PCI devices get MSI only. `cargo xtask uefi-test aarch64` boots it from an
  NVMe disk under QEMU's edk2 for `virt` twice, with the firmware's device tree
  (`acpi=off`) and with its ACPI tables alone: each time the firmware's boot manager,
  the loader and the shell session must show, then the driver framework test with
  the SMMUv3. QEMU's Arm machines take no `-acpitable`, so the loader can carry ACPI
  tables of its own (`SUPERIOR_EXTRA_ACPI` when it is built), installed through the
  firmware's ACPI table protocol when the kernel is to read ACPI: the driver test's
  loader adds a second IORT reserving 0x400_0000 to 0x400_ffff (flash, not RAM) for
  the disk at 00:10.0, mapped on every bind. `cargo xtask el2-test` boots with EL2 (`virtualization=on`): from
  `-kernel` the shell session and the driver test, and from edk2 running at EL2 the
  shell session with its device tree and with its ACPI tables. `cargo xtask
  layout-test` runs the driver test with `highmem=on`, which moves ECAM to
  0x40_1000_0000, from the device tree and from ACPI's MCFG.
- x86-64 boots from a BIOS or, as on current laptops, from UEFI firmware: the same
  kernel on a GPT disk with an EFI system partition and no BIOS boot code. The
  Component Manager's 8 MiB arena is carved before spare RAM is handed out, since
  UEFI leaves RAM in many more pieces. The machine is read from ACPI (from the RSDP
  the bootloader passes), not assumed to be QEMU's: MCFG for PCI Express
  configuration space, which the window PCI BARs are assigned from stays clear of
  (OVMF puts it at 0xe0000000, SeaBIOS at 0xb0000000); MADT for the CPUs, started
  by the APIC IDs it lists enabled (which can have gaps) with a table from CPU number
  to APIC ID, and device interrupts sent to the boot CPU's own APIC ID; DMAR for the
  VT-d units (up to four): each covers the functions its device scopes name, or
  (flagged so) every function no other unit names, as a laptop has one for its
  graphics and one for the rest. Each unit the kernel can drive gets its own root,
  context and interrupt remapping tables and invalidation queue, a function's
  context entry and MSI entries go in its own unit's, and the faults of all are
  drained. A function under no unit, or one the kernel cannot drive, cannot be
  bound: the bus server opens it with no domain and no bus mastering. QEMU emulates
  one unit, so the x86-64 virtio-blk test's second DMAR names a second unit where
  nothing answers, with a virtio entropy source at 00:11.0 under it. The DMAR's reserved memory regions (memory a device
  keeps using whatever it is told: a USB controller's legacy keyboard emulation, a
  GPU's stolen memory) are mapped where they are in a function's I/O space when it
  is bound, except any pages firmware left usable RAM; the x86-64 virtio-blk test
  adds a second DMAR reserving 0xf0000 to 0xfffff for its disk at 00:10.0, which
  QEMU's own cannot say. A region may name a function behind bridges, by its path
  from a bus (a discrete GPU below a root port): the bus server numbers buses after
  boot, so the kernel follows the path through each bridge's secondary bus in
  configuration space when a function is bound. The NVMe test's second DMAR names
  its controller as 00:0c.0/00.0, which the kernel must find at 0a:00.0. Legacy interrupts go through the I/O APIC (from the
  MADT, every entry masked until its line is claimed), not the 8259 PIC: COM1 on
  the GSI the MADT's interrupt source overrides give ISA IRQ 4, and PCI's
  interrupt pins as the root bridge's `_PRT` says. A small AML reader walks the
  DSDT's definitions without running any of them, finds the device named PNP0A08
  or PNP0A03, and reads its `_PRT`: a package, or the packages its method returns,
  keeping the one whose entries all reach the I/O APIC (a GSI written out, or a
  link device whose `_CRS` is a fixed interrupt, as QEMU's are). Where VT-d remaps
  interrupts, each I/O APIC entry is in the remappable format, raisable only by
  the I/O APIC's requester ID from the DMAR. `cargo xtask uefi-test` boots under QEMU's OVMF: the
  shell session on four CPUs with APIC IDs 0, 1, 2 and 4 (the firmware's boot
  manager, the bootloader's UEFI stage and all four CPUs must show), then the
  driver framework test on q35 with VT-d.
- The kernel's log on the screen as well as COM1, for machines with no serial port:
  drawn on the framebuffer the bootloader (a VESA mode) or UEFI firmware (its GOP)
  set up, light grey on black in the toolkit's font, scrolling when full, until
  user space starts (from then the PCI bus server and display driver own the display,
  which may move), so a panic during boot shows too. `cargo xtask console-test`
  takes a screenshot once the shell's prompt shows, from a BIOS (1280x720) and from
  UEFI (1280x800), and the first log lines must have every pixel as the host draws
  them.
- The kernel's log over USB, on both ISAs, through the xHCI Debug Capability (DbC):
  a USB device built into the host controller, which a second machine reads over a
  USB 3 debug cable (it shows as 1d6b:0010, the IDs Linux's own DbC uses, which
  Linux's `usb_debug` driver makes `/dev/ttyUSB0`). The log is kept from the first
  line. At boot the kernel looks for an xHCI on the buses as the firmware numbered
  them, takes it from the firmware's USB legacy support and enables its DbC
  (`crates/xdbc`: its context, strings, event ring and OUT transfer ring in two
  pages of RAM); what was kept goes out once a debug host configures it, and each
  line after as it is printed. It closes before the IOMMU comes on (which would
  block its DMA) and user space takes the controller, sending what is left first,
  and after a panic it sends what it has. QEMU's xHCI has no DbC, so nothing under
  QEMU shows the output: `cargo test` drives `crates/xdbc` against a simulated
  controller (the layout the debug host reads, nothing sent before it configures
  the device, a long log arriving whole and in order round both rings, unplugging,
  a halted endpoint), and `cargo xtask uefi-test` (both ISAs) adds an xHCI the
  firmware sets up, which the kernel must find and report has no DbC. Output itself
  waits for a laptop and a debug cable.
- The shell on a PC's own screen and keyboard, for machines with no serial port
  (`boot/console.manifest`, `cargo xtask console-image` for a USB stick): the
  kernel gives the root task the boot framebuffer as device memory (`UntypedInfo`
  on it also says its geometry) and the PS/2 controller's data and status ports
  as one I/O-port capability each, and the shell, given both, draws what it
  prints on the screen in the boot log's font and reads the keyboard (scancode
  set 1, US layout, Shift and Caps Lock; touchpad bytes dropped), polling it
  every tick. Where COM1 is missing the shell leaves it alone; where it is
  there, it works beside the screen. With the keyboard controller, `reboot`
  restarts the machine. It has run on an Acer laptop from a USB stick.
  `cargo xtask console-shell-test` (part of `cargo xtask test`) types
  `echo Hi PS/2!` on QEMU's PS/2 keyboard and checks every pixel of the
  screen's first six lines, and the serial session beside it.
- Boot, serial console, GDT/TSS, exception handlers; the legacy PIC remapped to vector
  0x20 with every line masked, carrying COM1 only on a machine with no I/O APIC.
- All usable physical memory handed to the root CNode as untyped capabilities; every
  page table and user page is retyped from them. There is no kernel heap.
- Several CPUs (SMP; QEMU runs every test with 2, `SUPERIOR_CPUS` sets up to 8): the
  other CPUs start through an INIT/start-up trampoline that climbs from real mode to long
  mode (x86-64) or PSCI `CPU_ON` (AArch64), each with its own kernel stack, GDT and TSS or
  redistributor, and timer. One kernel lock covers all kernel work, taken in turn (a
  ticket lock, so no CPU waits behind the others for ever); the IPC engine keeps
  a current thread per CPU and ready queues per CPU. A thread queues on the CPU it
  last ran on, and a CPU runs the highest-priority thread ready anywhere, its own
  queue first among equals: the highest-priority threads always run, and a thread
  stays on its CPU (and its cache) unless another CPU would otherwise run something
  lower, or nothing (the engine counts such migrations). When a thread's time slice
  ends or it yields, the turn goes to the thread of its priority that has waited
  longest on any CPU, so equals share every CPU in turn: a driver polling with
  `Yield` hands over at once, and four threads queued on one CPU do not crawl while
  a fifth has another to itself. `ThreadSetAffinity` pins a
  thread to one CPU, which alone may run it, or unpins it; pinning a running thread
  moves it at once, and a pin outlasts suspension. A thread another CPU stops (suspended, destroyed, its
  scheduling context gone) stays with its own CPU until that CPU next enters the kernel
  and saves its registers, and nobody else may run it before then; a system call it was
  making is made again, and every tick, interrupt signal or reschedule on a CPU lets go
  of such a thread first (an interrupt in the idle loop can hand a CPU a thread that
  another stops before the CPU runs it). A thread that crashes owing a reply fails its
  caller with `PeerRestarted` whichever CPU stops or destroys it first. CPUs kick each other with an interrupt when one's work leaves
  another something better to run, and only CPU 0's timer keeps the system's time
  (ticks, budget refills, sleeps). An unmapped page or a destroyed address space is
  flushed or unloaded on every CPU that has the space loaded before the kernel goes on:
  the CPU doing it asks each one by interrupt and waits, and a CPU waiting for the
  kernel lock answers such requests while it waits, so the wait cannot deadlock. Device
  interrupts go to CPU 0; code a CPU loads is made visible to every CPU's instruction
  cache. The boot self-test checks that every CPU ran user threads: a tour thread
  pins itself to each CPU in turn, however many there are; the engine's simulation
  runs every seed on 2 to 8 CPUs too, including interrupts that reach an idle CPU and
  threads pinned and unpinned, and `cargo xtask sim-smp` runs 2,000 seeds of 5,000
  steps on 8; and every QEMU test passes with 1, 2 and 4 CPUs, the boot, file system
  and Component Manager tests with 8. Test logs are checked in
  order per thread, since threads on different CPUs print in either order.
- `syscall`/`sysret` entry on each CPU's kernel stack (found through `swapgs`), with the
  seL4 model of saving user registers in the thread's TCB. System calls and interrupts share one register frame;
  threads that entered by system call leave by `sysret`, preempted threads by `iretq`.
- Local APIC timer, calibrated against the PIT, at 100 Hz; round-robin time slices within
  a priority level, never handing the CPU to a lower priority.
- Retype from user space: a thread holding untyped memory makes endpoints, notifications
  and smaller untyped blocks with `Retype`; each new capability is a child of the untyped
  one, so revoking the untyped destroys every object made from it (waking threads blocked
  on them with an error) and makes its memory reusable. `CapMint` copies a capability
  with fewer rights or a badge. Endpoint and notification state still lives in fixed
  kernel tables (32 of each) claimed at retype, not in the carved memory.
- Frames: retype makes 4 KiB frames, zeroed when made. `FrameMap` maps one into the
  caller's own address space (never executable; writable only with the Write right;
  needs the Map right), and `FrameUnmap` undoes it. Each frame capability maps once;
  mapping copies shares memory. Deleting or revoking a frame capability unmaps it first,
  so memory is never reused while still mapped. Page tables for a boot process's address
  space come from kernel memory; an address-space object pays for its own (below).
- Threads as objects: retype makes a thread; `ThreadConfigure` sets entry, stack,
  argument and priority (no higher than the creator's) to run in the creator's address
  space, inheriting its fault handler and budget; `ThreadCopyCap` fills its CSpace;
  `ThreadResume` and `ThreadSuspend` start and stop it (a blocked call is cancelled with
  `Interrupted`). Deleting the last capability destroys the thread and empties its CSpace.
  Threads live in the kernel's fixed thread table (32).
- CNodes as objects: retype makes a CNode of 16 to 2^20 slots. `CNodeCopy`, `CNodeDelete`
  and `CNodeRevoke` work on its slots, and `ThreadSetSpace` makes it a thread's CSpace.
  The thread holds its own copy of the CNode capability, so the CNode lives while any
  capability or thread refers to it; revoking the untyped it came from destroys it.
  CNode slots come from a pool in the kernel's capability table, which the kernel
  sets aside at boot from its own memory, sized to RAM: a slot for every page plus
  16,384 (148,032 slots, 88 bytes each with the records of where each frame is
  mapped, 16 MiB on the 512 MiB QEMU machines). Each slot links to its first child
  and its siblings and counts its copies, so revoke, delete and retype take time
  in proportion to the capabilities they touch, never to the table; the model
  checker also checks the links agree with the parents in every state it reaches.
  Revoking or deleting only frames and memory skips the pass that frees orphaned
  objects. Small CNodes are taken from the top of the pool, so one as large as its
  RAM-sized part (the Memory Server's) still fits at the bottom.
- Spare RAM: at the first boot the kernel keeps 16 MiB for itself (page tables of
  address spaces it builds, IOMMU and interrupt tables made as devices appear) and
  hands everything else to the Component Manager as up to 32 untyped blocks
  (`root::SPARE`), revoked and handed over again on each fast reboot. The manager
  gives them to the component whose manifest says `untyped spare`, each made over
  whole as a child of its own, so stopping that component takes them all back.
  `UntypedInfo` tells a holder an untyped block's size and how much is uncarved.
- User faults as messages: a thread names a fault endpoint (`SetFaultHandler`); a page
  fault, general-protection fault, invalid opcode or divide error in user mode becomes a
  `Call` to it (kind, address, rip, error code). The handler's reply retries the
  instruction, resumes at a new rip with a value in `rax`, or stops the thread. A thread
  with no handler is stopped and logged; a kernel-mode fault still panics.
- Scheduling contexts (MCS): kernel objects of their own, retyped from untyped memory
  (`SchedContext`) and named by capabilities. A thread runs on the context it is bound
  to (`SchedContextBind`), and threads bound to one share its budget, wherever they run:
  when it runs dry, every one of them stops, on every CPU. A new thread is bound to its
  creator's context, so a component cannot escape its budget by making threads. A new
  context is empty (its threads cannot run) until the holder of sched control, which
  only the Component Manager is given, configures it (`SchedControlConfigure`: a budget
  per period, or unlimited); deleting its last capability leaves its threads with none.
  The manager gives a component with `budget <ticks> <period>` in its manifest a context
  of its own, made from the component's memory, so stopping the component destroys it
  and a restarted one gets a fresh one (the supervision test runs its counter on 5 ticks
  in 10 across crashes); a component without one shares the manager's, unlimited.
  Budgets are charged per tick and replenished as sporadic servers: a tick
  charged when it began at `c` comes back as a refill released at `c + period`, in a
  ring of up to 8 refills per context (a charge that would need a ninth merges into
  the last refill, which only delays it). So no window of one period is charged more
  than the budget, where periodic refills allowed twice that across a boundary; the
  engine simulation checks exactly that for every context in every run. A thread
  that runs dry is throttled until a refill is due. A passive server
  (`SchedPassive`) runs only on its caller's context, lent on `Call` and returned on
  reply, so serving a client is charged to that client. If that lent budget runs out
  mid-request and the server has a timeout handler (`ThreadSetTimeoutHandler`, inherited
  by threads it creates), the server does not sit throttled with its other callers
  queued behind it: it calls the handler with a `Timeout` fault (the context's budget
  and period). `Retry` leaves it to wait for the caller's refill; `Stop` stops it at
  once, and the caller's call fails with `PeerRestarted`. The boot self-test runs a
  passive server that spins on a caller with 1 tick in 10, and its handler stops it;
  the engine simulation checks every timeout fault is raised before it is received,
  received once, and dropped if its sender is stopped first.
- Idle: a CPU with no thread it can run halts until an interrupt (or a kick from another
  CPU) gives it one. The timer signals a notification each tick, so threads sleep by waiting on it.
- IPC engine: `Send`, `Call`, `Recv`, `Reply`, `ReplyRecv`, `Signal`, `Wait`, `Yield`;
  direct switch on call/reply (fast path); 64 fixed priorities. A server may set a
  caller aside (`ReplySave`, up to 16) and answer it later (`ReplyTo`), taking other
  calls meanwhile; if it dies they get `PeerRestarted`, if it is suspended
  `ReplyAbandoned` (the simulator checks every waiting caller is owed by exactly one).
- Bound notifications (as in seL4): `NotificationBind` ties a notification to the
  calling thread, whose `Recv` and `ReplyRecv` then also return when it is signalled
  (status `Notified`, the bits as the badge). Pending bits come before queued callers.
  One server loop waits for calls and for its rings' doorbells at once.
- Timers: `TimerSignal` signals a notification once, a number of ticks from now, with
  the capability's badge (a new deadline replaces the old; 0 cancels; 64 pending
  across the system, cleared when the notification is destroyed). A thread waits
  with a timeout by waiting on a notification it also set a timer on. `Sleep` blocks
  the caller for a number of ticks on a notification of its own that only the kernel
  signals, so no capability is needed; no program polls the clock in a loop (that
  costs a whole CPU on a multiprocessor), and one with nothing left to do parks on a
  sleep instead of yielding for ever.
- Rights-checked capability lookup on every system call; badges delivered to servers.
- Capability transfer in IPC: a sender grants a slot, the receiver names an accept slot,
  and the receiver gets a copy derived from the sender's. Every CSpace is a window onto
  one capability table, so the derivation tree spans CSpaces and `CapRevoke` removes every
  copy handed out. Grant needs the Grant right on the endpoint; a reply may grant if the
  caller's capability had Grant or GrantReply.
- Formal model of capability derivation (`crates/objects/src/model.rs`): an independent
  specification (a derivation forest with ghost provenance for every carve) that the
  real `CNode` must refine. A checker runs every operation (derive with masks and badges,
  retype of sub-blocks, whole blocks and frames, delete, revoke) from every reachable state
  of a 4-slot table until no new state appears: 2,756,509 states and 286,676,936
  transitions. After each step it checks refinement, no rights amplification, badge
  integrity, a well-formed tree, that no byte is handed out twice, and that a block with
  nothing made from it can always be carved again. Planting an allocator bug is caught
  in two steps. It is bounded model checking of an executable model, not a proof.
- Deterministic simulation (`crates/objects/src/sim.rs`): a seeded generator drives the
  IPC and scheduling engine with random system calls and outside events (ticks,
  interrupts, suspends, thread re-creation, budget changes, destroyed objects). After
  every step it checks the engine's structural invariants (queues, one running thread
  at the highest ready priority, budgets, reply links) and message integrity (every
  message received was sent once, with its badge, and never after its sender was
  stopped). Every seed runs twice and must replay identically; a failure prints the seed
  and the last steps (`SIM_SEED`, `SIM_STEPS` replay it). `cargo xtask test` runs
  10,000 seeds of 5,000 steps. It found six engine bugs, all fixed; three have their own regression tests.
- A shell in user space (`user/shell/`), booted by default. It is also its own serial
  driver: the kernel hands it COM1's I/O ports (`IoPortIn`, `IoPortOut` on an I/O-port
  capability) and the UART's interrupt line (`IrqSetNotification`, `IrqAck` on an IRQ
  capability). Each interrupt masks the line and signals a notification; the shell drains
  the UART and acknowledges, which unmasks it. Commands: `help`, `about`, `echo`,
  `sleep` (on the timer notification), `ipc` (times call/reply round trips to an echo
  thread it makes from its own untyped memory) and `shutdown`. `cargo xtask test` types
  a session into it over the serial port, byte by byte, checks every answer, and needs
  `shutdown` to power QEMU off.
- IPC benchmark (`cargo xtask bench`): the shell's `ipc` times call and reply one way
  each, as seL4's sel4bench does, under hardware virtualization (WHPX on Windows, KVM
  elsewhere), five runs of 100,000 round trips after a warm-up. On an i7-1165G7 under
  Hyper-V: median call 504 and reply 496 TSC cycles, against seL4's published MCS figures
  of 771 and 667 on Skylake (0.65x and 0.74x; the gate is 1.5x). The TSC runs at the
  nominal 2.8 GHz while the core may turbo to 4.7 GHz, so in core cycles the ratio could
  be up to 1.68x worse (1.10x and 1.25x), still inside the gate. Not measured on bare metal.
- The same shell on seL4 (`cargo xtask sel4-test`, also the last step of `cargo xtask
  test`): built with the `sel4` feature of `superior-sys`, it becomes seL4's root task
  (seL4 17.0.0, AArch64, QEMU virt), and a small runtime translates each Superior system
  call into seL4 system calls and invocations. Its UART frame, interrupt, notifications
  and untyped memory are made from seL4's boot capabilities; `sleep` waits on the EL1
  physical timer's interrupt; `ipc` calls an echo thread made through `TCB_Configure`
  and friends. The scripted session passes unchanged. seL4 is built in hypervisor mode,
  because rust-sel4's kernel loader enters the kernel at EL2; it and the loader are built
  once in Docker (`sel4/`), against a device tree dumped from the QEMU that boots it.
- Address spaces as objects: retype makes an address space of 16 KiB to 1 MiB; its
  top-level page table and every table under it come from that memory, so it can map
  only as much as it paid for and gives everything back when destroyed. `FrameMapInto`
  maps a frame into an address space the caller holds, writable or executable, never
  both; `ThreadSetVSpace` puts a thread in one (the thread holds its own reference).
  `ThreadSetFaultHandler` names another thread's fault handler, with a badge. `Retype`
  can place the new capability straight into a CNode the caller holds, so a parent can
  give a child original capabilities (untyped memory it can retype in turn).
- The Component Manager (`user/cm/`), the root task: the kernel starts only it, with
  every capability (memory, timer, console UART and interrupt, exit port) and the boot
  bundle mapped read-only. It reads the manifest in the bundle (`boot/*.manifest`,
  parsed by `crates/objects/src/manifest.rs`) and builds each component from its own
  untyped block: an address space, a 64-slot CNode, a thread, the frames it loads the
  executable into (relocated, mapped with each segment's permissions), a stack. Each
  component gets only the capabilities its manifest names: services it provides (the
  receive side) or uses (badged per client), devices, notifications, untyped memory, a
  control endpoint. The manager makes and keeps every service endpoint, and is every
  component's fault handler. A `start lazy` component starts on the first call to its
  service: a watcher thread takes the call, has it started, forwards the call under the
  client's badge and relays the reply. The shell now boots as a component.
  `cargo xtask cm-test` boots `boot/test.manifest` and checks the log: a probe reading
  the manager's memory faults and the manager is told; the lazy `echo` starts only on
  the client's first call, which is answered (forwarded under the client's badge 2);
  `spare`, which nothing calls, never starts.
- Supervision (spec section 4). A component that faults is restarted by its manifest's
  `restart` policy: `one-for-one` (the default) rebuilds just it, `rest-for-one` also
  rebuilds every running component after it, `never` leaves it stopped. The manager
  revokes the instance's untyped block and builds a new instance from the same block,
  attached to the same endpoints, so queued calls wait for it. The kernel fails a call
  the dead instance was serving with `PeerRestarted`; `superior_sys::call_retry`
  repeats such calls, for idempotent requests or ones carrying a request id. More than
  five restarts within sixty seconds (counted with the new `Ticks` call) and the
  manager gives up: a tombstone thread answers the component's services with
  `SERVICE_UNAVAILABLE`. A `state` capability is a page made once and handed to every
  instance, so state outlives instances. `shared <pages> <slot>` (up to 16) is the same
  for memory a component shares with a server: the manager holds the originals, so a
  restart of either side deletes only that side's copies and the other's mappings stay. `cargo xtask supervise-test` boots
  `boot/supervise.manifest`: a `counter` service keeps its value and a per-client
  request journal in its state page, is crashed under a call and finds its value
  again, and is crashed after applying a request but before replying, whose retry is
  answered from the journal instead of applied twice; a component that faults at every
  start is restarted five times, then given up on, and its client is told so; crashing
  a rest-for-one component restarts the one after it.
- Driver framework v1 (spec section 5). Drivers are ordinary components that reach
  exactly one device:
  - Kernel: device-memory capabilities (`DeviceUntyped`), which make only frames,
    never zeroed and never kernel objects; `DeviceFrame` picks the page, or a
    larger power-of-two run of them (up to 1 GiB) as one frame, which maps as its
    pages in a row and unmaps whole. The bus server hands a driver a whole memory
    BAR that way (`pci::BAR_FRAME`), for video memory too big to take a page at a
    time.
  - Kernel: MSI vectors delivered as notification signals, with `IrqMsiMessage`
    saying what the device must write. MSIs are remapped, since an MSI is just a
    DMA write: `IrqMsiMessage` also names the I/O address space of the function
    that may raise the vector, and only that function's requester ID can. On
    x86-64 each vector has a VT-d interrupt remapping table entry that checks the
    requester ID (compatibility-format messages are blocked; invalidation goes
    through VT-d's invalidation queue). On AArch64 the GICv3 ITS keeps a
    translation table per device, so a device's message raises an LPI only if
    that device's table maps it. Unbinding a function's space takes its
    vectors away too.
  - Kernel: the IOMMU. Intel VT-d on x86-64 (QEMU q35 with `intel-iommu`) and Arm
    SMMUv3 on AArch64 (`virt,iommu=smmuv3`) share one I/O page-table walker
    (`kernel/src/iommu.rs`). Once the kernel turns the IOMMU on, no PCI function
    can reach any memory. An I/O address space (`IoSpace`, an IOMMU domain) is
    made from untyped memory like an address space, and bound to one function's
    requester ID with the IOMMU-control capability (`IoSpaceBind`). `IoMap` puts a
    page of RAM (never device memory) into it, and deleting or revoking that frame
    capability takes it out again. Destroying the space unbinds the function first,
    so its DMA stops before anything else happens. Blocked requests are reported:
    the IOMMU's fault interrupt (VT-d's fault event message, or the SMMU's event
    queue interrupt, the wired SPI its device-tree node names) has the kernel drain
    VT-d's fault recording registers or the SMMU's event queue at once (the timer
    tick drains them too), credit each fault to the space bound to its requester
    ID, and signal the notification the space's holder bound with `IoFaultNotify`;
    `IoFaults` tells the space's holder how many there were since it last
    asked, the first one's page and whether it was a write, and how many
    interrupt messages VT-d blocked (the ITS drops them without a report).
  - The root task gets PCI configuration space (ports 0xcf8-0xcff, or ECAM), a BAR
    window and eight MSI vectors, and gives them to the PCI bus server
    (`user/pcibus/`), the only component that touches configuration space. It finds
    the functions on bus 0 and behind bridges, assigns BARs, and serves the versioned `pci` interface
    (`crates/objects/src/interfaces.rs`). A bridge (a PCI Express root port, say)
    is configured, not handed out: the scan gives it the next bus number (first
    clearing the numbers firmware left, so no two bridges answer for one bus),
    and walks the bus behind it. Then each of a bridge's three windows (memory,
    prefetchable memory, I/O ports) is set to exactly what the BARs of that kind
    behind it take, side by side, a bridge's ranges lying inside those of the
    bridge above; a window with nothing behind it stays shut. I/O BARs get ports
    from a range the kernel hands the root task (0xd000 up on q35; on `virt` the
    window of device memory that stands for ports). A driver does not get the
    ports: it reads and writes its I/O BAR through the bus server (`pci::IO_READ`,
    `IO_WRITE`), which keeps every access inside the BAR. `pci::CLOSE` gives a
    function back. Hot-plug: a PCI Express port on bus 0 whose slot takes cards
    while the machine runs is looked at five times a second. A card that appears
    is powered, found and given addresses (the port's windows move to them) and
    is opened like any other; one whose attention button is pressed, or that is
    gone, first loses everything (its functions' domains, BAR pages and
    interrupts are revoked, whoever held them), then the slot is powered off,
    which lets it go. `cargo xtask hotplug-test` plugs a card in through QEMU's
    monitor, takes it out and plugs another in, on both ISAs, each step once
    the guest has acted on the one before: the client opens the first, finds
    its page and domain revoked when it goes, and opens the second. The NVMe test reads an RTL-8139's registers through its I/O
    BAR behind a root port and compares them with its memory BAR, and reaches a
    virtio device's prefetchable BAR through a bridge's prefetchable window. Every bus can be numbered on x86-64 (VT-d's
    context table for a bus is made when a function on it is first bound), and
    the 16 that `virt`'s configuration window holds on AArch64 (the SMMU stream
    table and ITS device table are sized for them, `abi::PCI_BUSES`), so a
    function on any of them gets a domain of its own and its MSIs are checked
    against its own requester ID. Behind a conventional bridge a
    function's DMA carries the bridge's ID instead, so it is opened with no
    domain and refused bus mastering. The NVMe tests put the controller behind the
    tenth root port (bus 10) and a virtio device behind a conventional bridge (bus 11). A driver opens one function and gets only
    its BAR pages and MSI vectors; configuration writes are limited to bus
    mastering, MSI-X and plain MSI (`pci::MSI`: the bus server writes the
    function's vector into its MSI capability, for devices without MSI-X). Each opened function gets a new, empty IOMMU domain with
    the `OPEN` reply; without an IOMMU, bus mastering is refused. Opening resets
    the function: the last owner's domain revoked first (every copy, so its DMA is
    blocked), then decoding and bus mastering off, the last owner's BAR pages and
    vectors revoked, MSI-X and MSI off, then a Function Level Reset where the device has
    one.
  - The Driver SDK (`crates/driver/`): the bus server client, MMIO registers, DMA
    pages mapped into the device's domain, split virtqueues, DMA buffer pools
    (`pool`: equal buffers that never cross a page, taken and given back in
    constant time, a buffer given back twice refused) and an executor (`exec`:
    `async` tasks on the driver's one thread, woken by events, with whatever the
    driver blocks in as the idle step; no allocation). The virtio-net driver is
    written with both: its buffers are two pools, and its loop is an interrupt
    task and a service task. Both are tested on the host as well (12 tests).
  - An IDL compiler (`crates/idl/`): an interface is described once, in a small
    text format (`interfaces/pci.idl`: a version, then each operation's number,
    arguments, results and documentation), and `cargo xtask idl` generates Rust from
    it (`crates/objects/src/idl/`): the operation numbers, a function building each
    call's message (the version filled in where the call carries it) and a reader
    for each reply that gives its results or the status it failed with. The Driver
    SDK makes every call to the bus server through it. `cargo xtask test` first
    checks the generated file matches its description (so neither drifts), tests the
    compiler (malformed descriptions are refused with their line) and checks the
    generated numbers against the hand-written interface the bus server answers.
  - Legacy PCI interrupts, for devices with no MSI: the kernel hands the root task
    an IRQ capability for each interrupt input the firmware routes PCI's pins to,
    up to eight (on x86-64 each I/O APIC GSI the root bridge's `_PRT` names, in
    the order first named: GSIs 20 to 23 for QEMU q35's slots and 16 to 19 for
    its chipset's, while a laptop routes each integrated device its own way; on
    AArch64 each GIC shared interrupt the device tree's `interrupt-map` or
    `_PRT` names: 35 to 38 on `virt`). The bus server follows a
    function's pin up through its bridges (rotating it by device number), asks
    the kernel which line that root-bus device and pin reaches (`IntxLine`), and
    gives that line to its driver (`pci::INTX`), one function a line. The kernel
    masks a level-triggered line as it signals; the driver unmasks it (`IrqAck`)
    once its device has let go.
  - The Linux Driver Environment (`crates/lde/`) hosts an unmodified Linux driver
    in a component. Linux's source file is compiled as it is (clang, in the build
    container) against the environment's own headers, which give it Linux's kernel
    API by name: PCI, `ioremap` and register access, `dma_alloc_coherent` and
    `dma_map_single`, DMA pools, `request_irq`, network devices, NAPI, socket
    buffers, MII, kernel timers, work, `request_firmware` (it finds none) and
    `printk`. `c/lde.c` implements that for one PCI device and one
    network interface, and a Rust host under it holds the component's
    capabilities: it finds the device from the driver's own ID table, gives the
    driver memory from a pool that is all the device's IOMMU domain holds, runs
    the driver's interrupt handler and receive poll from the component's one
    thread (so Linux's locks are empty), and serves the `nic` interface, frame
    rings included: what the driver delivers goes into the receive ring and what
    the server puts in the transmit ring goes to the driver's transmit routine. The
    driver gets no more than a native one does. Two drivers from Linux 6.6 run
    this way: RealTek's `8139cp` (`user/lde-8139cp/`, on QEMU's RTL-8139C+) and
    Intel's `e100` (`user/lde-e100/`, on QEMU's 82557), which brings a watchdog
    timer, a work item, a DMA pool and a firmware request with it. Linux is
    GPL-2.0, so its source is not in this repository; `cargo xtask` fetches each
    file from kernel.org and checks its SHA-256. A driver killed in the middle of
    something leaves its device there (these cards have no reset the bus server
    can give), so the host tries a failed probe once more. `cargo xtask lde-test`
    and `lde-e100-test` run the whole network test over each on both ISAs (pings, datagrams to 65,507 bytes, DNS, TCP,
    IPv6) while the injector kills the Linux driver, the network server and the
    resolver: each restart probes the device again from nothing.
  - Display drivers likewise: `c/lde-drm.c` gives a driver Linux's DRM API as
    simple-display-pipe drivers use it (the device and its registration, mode
    configuration, connectors with EDID read and parsed into modes (detailed,
    established and standard timings, VESA's DMT table) or the standard list
    without one, VRAM GEM objects and framebuffers, atomic commits in Linux's
    order), and the host serves the `display` interface (`interfaces/display.idl`):
    the client lends its surface a page at a time and asks for a mode; the host has
    the driver make two framebuffers in video memory and, at each flush, copies the
    rectangle into the hidden one, has the driver flip to it and catches the other
    up. Linux's `bochs` driver (`user/lde-bochs/`) runs this way, on QEMU's
    bochs-display on AArch64 and its standard VGA on x86 (the same registers).
    `cargo xtask display-test` boots it on both ISAs: the client draws a picture,
    then redraws a patch of it, kills the driver and has a second picture shown by
    its restarted instance; each time QEMU's monitor takes a screenshot and every
    pixel of the 800x600 screen must be the picture's. The network host is
    `src/net.rs`, the display host `src/display.rs`.
  - Sound drivers likewise: the environment declares ALSA's card, control and
    PCM API (`c/lde-snd.c`) and the host (`src/sound.rs`) serves the `audio`
    interface (`interfaces/audio.idl`): the client lends a ring of 16 pages
    (16384 frames of 16-bit stereo) and commits frames to it; the host copies
    them into the driver's DMA buffer ahead of the device, zeroes what has
    played, and counts what played from the driver's pointer and its period
    interrupts. A driver whose registers are I/O ports reaches them through the
    bus server. Linux's ES1370 driver (`user/lde-es1370/`, `sound/pci/ens1370.c`
    with the AK4531 codec it drives) runs this way on QEMU's ENSONIQ AudioPCI;
    the host unmutes the codec's master and PCM outputs through the driver's own
    mixer controls.
  - A virtio-blk driver (`user/virtio-blk/`) serves the versioned `block`
    interface: reads land by DMA straight in a frame the client lends with the call.
    The device reaches that frame only while the read is in flight: the driver maps
    it into the domain, and deleting it before the reply unmaps it.
  - An NVMe driver (`user/nvme/`), the first class driver: it opens the first
    function of class 01:08:02 (`pci::OPEN_CLASS`), whoever made it, and serves the
    same `block` interface. It disables the controller, sets up the admin queues,
    identifies the controller (its write cache) and every active namespace (size and
    block size), and creates two I/O queue pairs (as many as the controller grants,
    up to two), each with its own MSI-X vector and its own thread: the main thread
    serves the first, and a thread the driver makes in its address space, with a
    small CSpace laid out like the main one, serves the second. Both receive on the
    one `block` endpoint, so two requests are in flight at once, one PRP entry each
    (a request is at most a page). Each namespace is a unit of the `block`
    interface: calls name a unit in their last word (0 for the first), and `INFO`
    says how many there are. Every command waits on a timer as well as its
    interrupt, so one that never completes times out.
  - An AHCI (SATA) driver (`user/ahci/`), opening the first function of class
    01:06:01. The bus server cannot reset such a controller (no Function Level
    Reset), so the driver resets the whole controller itself on every start, then
    brings up every port with a link and serves each one that reports an ATA disk
    (its signature arrives only once the port receives FISes) as a unit of `block`,
    in port order, with a command list, received-FIS area and command tables of its
    own. It identifies each disk (48-bit size, write cache, native command queuing).
    Two serving threads, each with a command slot of its own on every port, receive
    on the one endpoint; where the controller and disk do NCQ, reads and writes are
    READ/WRITE FPDMA QUEUED with the slot as the tag, so the disk holds both at once
    (otherwise READ/WRITE DMA EXT, one at a time per port). FLUSH CACHE EXT takes
    the port for itself. With one plain MSI for the whole controller, the main
    thread takes the interrupt, works out from each port's SACT and CI which slots
    finished (a task-file error restarts the port and fails what was on it) and
    wakes their threads; every command also waits on a timer.
  `cargo xtask drivers-test` boots `boot/drivers.manifest` with a test disk:
  - the client reads it and checks every word;
  - the bus server refuses the client the driver's device and its BARs;
  - (virtio-blk) the driver takes a second vector, routed to no device, and points
    its device's MSI-X entry at it: that vector must not be raised, and VT-d must
    report the blocked interrupt (with interrupt remapping turned off, the vector
    is raised and the test fails);
  - the driver points its device at a page of its own outside the domain, and the
    page must stay untouched (it does on both ISAs; with QEMU's virtio IOMMU
    bypass left on, the same test fails), and the IOMMU must report a blocked
    write to exactly that page, through its fault interrupt; virtio-blk's driver
    binds a notification to its domain's faults first and must be signalled;
  - the driver is crashed, restarted, its device reset and reopened, and reads work
    again;
  - two client threads read 40 times each at once, every word right; NVMe must
    report using both of its I/O queues, and AHCI both of its command slots (NCQ
    tags), with two commands in flight at once.
  With NVMe the controller has a second namespace, and with AHCI port 1 a second
  disk, a small disk of its own pattern: the client must see it as unit 1, of its
  own size, read its own data from it, and be refused past its end and for the
  unit after the last (on x86-64 the boot disk, on AHCI port 2, is unit 2).
  `cargo xtask nvme-test` and `cargo xtask ahci-test` run that test and the
  filesystem test with the disk on QEMU's NVMe controller or on an AHCI port (q35's
  own ICH9 controller on x86-64, with the boot disk moved to port 2; one added on
  AArch64), the manifests' `virtio-blk` swapped for the driver; `cargo xtask test`
  runs all three drivers on both ISAs. Through the IOMMU the stray read leaves the
  page untouched (both QEMU controllers then report the command a success); the
  bus server resets the NVMe controller with a Function Level Reset on every
  restart; under the filesystem test's fault injection a controller still writing
  for a killed driver is blocked by the IOMMU.
- The Memory Server (`user/memserver/`). It holds all spare RAM (`untyped spare`,
  435 MiB on the 512 MiB x86-64 machine, 382 MiB on AArch64, plus a block of its
  own) and hands out pages under per-component quotas, which the Component Manager puts in the
  badge of each component's `mem` capability (manifest `quota`), so they cannot be
  forged. It keeps the original of every page it gives, so it can always take one
  back: revoking the original removes every copy and mapping. Pages that come back
  are zeroed and reused.
  - Demand-zero heaps (manifest `heap`): a page fault in a component's heap goes to
    the manager, which asks the Memory Server to map a zeroed page there (lending it
    the component's address space) and resumes the thread. Past the quota, the fault
    is a crash and supervision takes over.
  - `FRAME`, `FREE` and `INFO` for pages a component asks for directly.
  - Stopping or restarting a component gives every page it held back first.
  - Copy-on-write cloning (for `fork`): `SHARE` makes a component's heap pages
    read-only and shared, and `CLONE` maps them, read-only and at the same
    addresses, in another component (manifest `start clone`, the clone of the
    component before it with the same image and heap). Each mapping holds its own
    copy of the page's original capability, so revoking the original still takes
    every one. A write faults to the manager, and `FAULT` gives the writer a copy of
    the page, or the frame itself once no one else maps it; each mapping is charged
    to its holder, so breaking the sharing never needs more quota. The page logic
    (`crates/objects/src/pages.rs`) is host-tested against a model kernel with
    randomized requests (300 seeds of 400 steps each run; 20,000 on demand), checking
    every component's view of every page after each step; it found both bugs planted
    to test it.
  - Its books scale to all of RAM, a CSpace slot for every page (2^17 slots in the
    test, room for 130,008 pages at once): each slot's books live in pages it makes
    from the pool at start (1,024 pages), free and unmade slots are on lists, and a
    hash index finds the slot mapping a component's heap at an address, so a fault,
    grant or free costs the same however many pages there are. The randomized tests
    also check the lists, counts and index against the books after every step, and
    a further test files and removes mappings through many collisions. And, as the
    kernel's capability derivation is model-checked, the books are explored
    exhaustively: every sequence of requests (writes, failed copies, faults, clones,
    releases, grants) from the empty server up to depth 8 on each test run and
    depth 20 on demand (over 100,000 distinct states), on a machine small enough to
    reach every refusal (two clients, six slots, three pages), with every check
    after every step. A page whose
    slot is past what a transfer can name (16 bits) is granted through a copy in a
    low slot, deleted once the grant has gone, so revoking the original still
    reaches the client's copy.
  - Fast reboot (spec section 4): the Component Manager and the Memory Server are
    not restarted in place. If either fails (a fault, a panic, or the manager
    asking with the new `Reboot` call), the kernel revokes the manager's untyped
    memory, which takes every component, page and capability with it, tears the
    manager down and starts it again from the same memory. Its page tables come from
    an arena reset each time, so nothing leaks, and a state store of 16 pages,
    zeroed once at first boot, is handed to each new manager, which gives components
    their state pages from it, so they outlive the reboot. At most five reboots in
    60 s, then the system stops.
  - Components may have larger CSpaces (manifest `cspace`, up to 2^18 slots, or
    in two levels up to 2^32 with CNodes made for 2^18 of them). The
    manager makes a component's CNode first from its block, so a large one, aligned
    to its size, wastes none of it. A component's address space may be larger too
    (manifest `vspace`, up to 2^20 bytes, page tables included), for a driver that
    maps a video card's memory.
  `cargo xtask memory-test` boots `boot/memory.manifest`:
  - a client pages its heap in by touching it, and every page arrives zeroed;
  - it takes frames up to its quota and is refused one more;
  - it frees one, and the capability is gone;
  - a hog touches more heap than its quota and is restarted, with all 8 pages back
    in the pool; its next instance gets those same pages, zeroed;
  - a clone of the client starts sharing its heap pages; each side writes some,
    gets its own copies, and still sees the other's unwritten pages as they were;
  - last, the client calls a big client into being, which pages in a 16 MiB heap
    (4,096 pages, eight times the server's own block and four times the slots it
    once had), every page zeroed and kept, all from spare RAM, and gives them back
    when it exits.
  `cargo xtask reboot-test` boots `boot/reboot.manifest`: a client with a state
  page has the injector kill the Memory Server and then the manager itself; each
  time the system reboots fast, the client starts again, its heap pages zeroed,
  and finds its state page as it left it.
- The filesystem server, v2 (`user/fs/`), over the block interface (which has
  `WRITE` and `FLUSH`; the virtio-blk driver negotiates the device's write cache).
  - No global namespace: each component sees only its own tree, under a root
    picked by the badge on its capability, so the same component finds the same
    files after a restart.
  - POSIX-shaped: `/`-separated, case-sensitive paths (lent in a frame);
    directories; `OPEN` with create, exclusive and truncate flags; `MKDIR`,
    `UNLINK` (files and empty directories), `RENAME` (replacing a target of the
    same kind; a directory cannot move into itself), `READDIR`, `TRUNCATE`,
    `STAT`, `STATFS`. Files to the size of the disk (9 direct blocks, an
    indirect block of 1,024 and a double indirect block of 1,024 more indirect
    ones: a little over 4 GiB, past the 128 MiB a disk may have); a read or write of up to 4 KiB may span two blocks.
    Handles carry a generation, so a handle to a removed file never reaches the
    inode's next owner.
  - Symbolic links: `SYMLINK` and `READLINK`; relative or absolute targets (an
    absolute one starts at the component's own root, and `..` stops there, so no
    target leads out of the tree). Paths follow up to 8 links, then answer
    `TooManyLinks`, as does `OPEN` with `NOFOLLOW` on a link; creating through a
    dangling link makes its target; `UNLINK` and `RENAME` act on the link itself.
    Clients cannot write `..` in a path; targets can.
  - Crash-only, with a write-ahead journal of up to 48 blocks per commit. Changed
    blocks go to the journal, then a flush, then a header with their home
    addresses and a checksum, then a flush: only then is the change acknowledged.
    The blocks go home after the reply. Mount replays a committed transaction an
    instance (or the machine) left unfinished (a torn one fails its checksum and
    was never acknowledged), then checks that every block belongs to exactly one
    inode, every inode to exactly one directory, and the bitmap agrees.
  - Group commit: requests from several clients are served one after another but
    committed together. The server sets each caller aside (new kernel calls
    `ReplySave` and `ReplyTo`; up to 16 per thread, failed with `PeerRestarted` if
    the server dies) and takes the next call already waiting, or ring submission,
    until there is none or the group is full; then one commit (two flushes) answers
    them all. A request sees the uncommitted changes of those before it in its
    group, and a failing one changes nothing (every check comes first; one that may
    change something starts a group of its own when space runs low).
  - Clients retry calls cut off by a restart (a retried `UNLINK` or `RENAME`
    answering `NotFound` had already happened); the server retries block calls
    cut off by a driver restart.
  - Rings (spec section 3, Tier 2): besides calls, a client may submit requests
    through a ring of 16 entries and 15 data pages in its `shared` pages. Set-up
    calls attach the pages and hand the client a completion notification (the
    server's, so a server restart destroys it and wakes the client to set up again)
    and a doorbell (the server's bound notification). Requests are the words of a call
    plus a data offset; completions are posted once the change is durable. The server
    polls while it has work and asks for the doorbell only before it sleeps; the client
    sleeps until half of what it has in flight is done, and the server signals it once
    then, so signals coalesce. A client resubmits what had no completion after a
    restart.
  - Limits: 8,191 files and directories (128 blocks of inodes, those in use
    held in memory), 250-byte names, 16 requests per commit, four rings, disks of up to
    1 GiB (eight bitmap blocks, a group of 128 MiB each). The server is one thread: requests are not served
    in parallel, only committed together.
  - Fault injection: a manifest `fault-injector` component may ask the Component
    Manager to kill another (it is restarted as if it had crashed; such kills do
    not count towards the restart limit, which is there to stop crash loops).
  `cargo xtask fs-test` boots a fresh 1 GiB disk twice. The injector kills the
  filesystem server and the disk driver every 3 to 14 ticks until the power cut
  (about 50 to 90 kills a run):
  - a client appends 400 records and every acknowledged one reads back; then
    a 280,000-byte file written in unaligned pieces, truncated and extended;
    a removed file's blocks come back and its handle is dead; a sparse 9 MB
    file through the double indirect block, its holes read as zeros, cut back
    and removed with every block returned; nested
    directories, renames, refused operations (exclusive create, a path through
    a file, `..`, a directory into itself, removing a non-empty directory);
    600 files in one directory (more than the 511 inodes there once were),
    listed and removed; 9 symbolic links (relative,
    absolute, through a directory, with `..`, chained, climbing past the root, a
    loop, a dangling one created through), read back, renamed and removed;
  - through a ring, 15 in flight: a file opened, 300 1 KiB records written and read
    back, with the ring set up again after each server restart (about 15 a run);
  - one more record and a rename are acknowledged and the machine stops at once
    (a power cut);
  - the second boot finds all 401 records, the rename, the big file, the ring's
    file, the tree and its links (one left dangling by the first boot), and another component's tree does not have them. Every
    mount's check must pass. With no faults, 300 reads through a ring cost about
    40 system calls (a handful of doorbells, the rest sleeps), where calls cost at
    least one each.
- The network server, v3 (`user/net/`), and a virtio-net driver (`user/virtio-net/`).
  - The driver serves the versioned `nic` interface: whole Ethernet frames copied
    between its own receive and transmit buffers (the only memory the device reaches,
    through the IOMMU) and a page the caller lends with each call. Its interrupt is
    bound to its thread, so one `Recv` waits for calls and frames; when frames arrive
    it signals the notification its caller attached. A restarted driver has lost it,
    and says so in every `RECV` reply.
  - Frame rings between the two (`nic::ring`): 13 pages the manifest shares
    (`shared`, kept by the manager, so a restart of either side leaves the other's
    mapped) hold a receive ring of 16 frames and a transmit ring of 8. The driver
    puts received frames in one as its interrupt brings them and sends what the
    server puts in the other, so under load no frame takes a call, and neither side
    signals the other unless the other said it sleeps. Nothing in the shared pages
    is trusted: indices and lengths are bounded, a received frame is copied out
    before it is parsed, and the device never sees the pages. A full transmit ring
    makes the server wait for the driver rather than drop the frame; frames stuck
    behind a full device are the one time the driver asks for transmit interrupts.
    While there is no ring (just after the driver restarted, or none in the
    manifest) each frame takes a call as before, and the server's timer call finds
    a restarted driver and sets the ring up again.
  - The server speaks IPv4 over Ethernet: ARP (answering for itself, resolving next
    hops, holding frames that wait for an answer and asking again), ICMP echo (it
    answers pings) and UDP, with checksums, and IPv4 fragments: a datagram of up to
    65,507 bytes (UDP's largest) too big for one frame goes in 1,480-byte pieces, and
    fragments that arrive are put back together (`crates/inet`, up to four datagrams
    at once, each dropped if not whole within 5 s; malformed, overlapping past the
    end and oversized fragments are refused, which host unit tests check, the
    largest datagram arriving shuffled among them). It serves the `net`
    interface: UDP and ICMP-echo sockets, each owned by the client that bound it, send
    and receive with a lent page; a datagram longer than the page goes in pieces
    (`SEND_PART` stages it a page at a time, and `RECV_PART` fetches what `RECV`
    could not copy). Queued datagrams live in a pool of 160 pages, a page per 4 KiB,
    with at most 48 to a socket, so a flooded socket cannot starve the others;
    the loopback carries a big datagram to this host in fragments too; `STATS` counts datagrams reassembled, sent in
    fragments and dropped half reassembled, kept across restarts in the state page. Each socket comes with a notification of the server's, signalled when
    something arrives: a client waits on it, with a `TimerSignal` on it for a timeout,
    and a server restart deletes it, which wakes the client to bind again. The server's
    own notification, bound to its thread, carries the driver's signal and a 100 ms
    timer; on the timer it drains the driver and attaches again if the driver
    restarted, and resends ARP requests.
  - Its address, netmask, gateway and DNS server come from DHCP: DISCOVER, OFFER,
    REQUEST, ACK, each sent again every second until answered. Until it has a lease
    the server has no address (`INFO` and `SEND` answer `Unreachable`); `LEASE`
    gives the netmask, DNS server and seconds left. The lease is renewed halfway
    through (or every `arg` ticks from the manifest), and dropped, with DISCOVER
    again, if it runs out or the DHCP server refuses it. Everything else the server
    holds is lost on a restart, but the lease is kept in its `state` page, so a
    restarted server goes on with the same address at once.
  - IPv6 routes (`crates/inet/src/routes6.rs`, RFC 4861 and RFC 4191): every
    router that advertises itself is kept with its preference and lifetime, with
    the prefixes advertisements say are on the link and the more specific routes
    they carry. A packet goes to its destination if that is on the link, else to
    the router of the longest matching route, else to the best default router; a
    router that does not answer neighbour discovery is passed over for 30 s while
    another can be used. Managed addresses (`crates/inet/src/dhcp6.rs`, RFC 8415):
    when an advertisement's M flag is set, a DHCPv6 client asks for an address
    (Solicit, Advertise, Request, Reply), puts it through duplicate detection,
    uses it if autoconfiguration gave none, renews it at T1, rebinds at T2 and
    drops it when it runs out. Both are state machines with no I/O, tested on the
    host (23 tests: preferences, expiry, failover, longest match; the four
    messages, retransmission, renewal, rebinding, loss, messages that are not the
    client's).
  - Rings between clients and the network server (`net::ring`, laid out as the
    filesystem's): a client attaches 16 `shared` pages and submits the calls that
    lend a page (`SEND`, `RECV` and their IPv6 and by-parts forms, for datagrams
    and TCP bytes alike) through a submission queue, the page being one of the
    ring's; the server answers through a completion queue. It takes a ring's
    worth from each client before every wait, so calls keep their turn; a client
    rings the doorbell (the server's own notification, badged) only when the
    server said it sleeps, and the server signals a client only when it asked. A
    restarted server has lost the rings with the sockets: the client's completion
    notification is destroyed, and it sets both up again. The network test echoes
    thousands of datagrams this way under fault injection, with no call each.
  - A DNS resolver (`user/dns/`), a component of its own, serves the `dns`
    interface: a client lends a page holding a name and gets its IPv4 address
    (`RESOLVE`, an A record) or its IPv6 address (`RESOLVE6`, an AAAA record,
    written into the page). It answers from its cache while an answer's TTL lasts;
    otherwise it sends a recursive query for that record type to the DNS server the network server got from
    DHCP, through a UDP socket of the network server's, again every second for up
    to four tries, follows CNAMEs in the answer (with compression pointers) to the
    address, and caches what it learns, names that do not exist included (for
    10 s). `RECORDS` gives a name's records of any other type, as text in the
    page: TXT strings, mail exchangers (MX) as `preference host`, services (SRV)
    as `priority weight port target`, reverse names (PTR) and name servers (NS),
    found through CNAMEs the same way, the compressed names inside them expanded,
    and the last few short answers kept for their time to live. An answer the
    server cuts short to fit a datagram (the TC bit) is asked for again over TCP
    (RFC 7766), on a connection of the network server's: up to a page of it. It is crash-only too: a restart loses the cache and fails the call it
    was serving with `PeerRestarted`, and when the network server restarts it binds
    a new socket and asks again.
  - TCP (`crates/inet/src/tcp.rs`, a state machine with no I/O of its own, fed
    segments and the timer by the server): the three-way handshake (active,
    passive and simultaneous), the MSS option, sliding windows both ways, data
    arriving out of order kept (up to four ranges) and handed on in order,
    retransmission on a timeout estimated from round trips (RFC 6298, Karn's rule,
    backing off), fast retransmit after three duplicate ACKs, slow start and
    congestion avoidance, zero-window probes, half-close, `TIME-WAIT`, resets
    checked against blind ones (RFC 5961) and ignored in `TIME-WAIT` (RFC 1337),
    ICMP "unreachable" ending a connection attempt, and giving up after ten
    timeouts. Options, each used only when both SYNs carry it: window scaling
    (RFC 7323; a receive ring of up to 1 GiB offered whole), timestamps (RFC
    7323: every ACK times a round trip, retransmissions included, and old
    duplicates are dropped by PAWS), and SACK (RFC 2018: the receiver reports
    the ranges it holds past a gap, most recent first; the sender in fast
    recovery resends the holes one after another on each further duplicate or
    partial ACK, NewReno-style without SACK, and forgets what was reported on a
    timeout, since a receiver may renege). Host unit tests run two ends over a
    link that loses, reorders and repeats segments (up to 30% lost), with and
    without options on the far end: a 1 MiB window offered and filled, an old
    duplicate dropped by its timestamp, and SACK finishing ten lossy transfers
    in less time than the same transfers without it. The server holds up to
    sixteen connections (and sixteen sockets), each with 8 KiB rings each way; `TCP_CONNECT`, `TCP_LISTEN` (two connections
    held until accepted), `TCP_ACCEPT`, `SEND` and `RECV` (never blocking: `Empty`
    means wait for the connection's notification), `TCP_SHUTDOWN`, `TCP_STATE`,
    and `CLOSE`, after which the server finishes the connection (a FIN, up to
    30 s); `TIME-WAIT` connections give their slot to a new one when none is free.
    The server is crash-only here too: a restart forgets every connection (the
    peer is reset when it next sends; ports and initial sequence numbers differ
    per instance), and the client connects again. Packets to the server's own
    address go round a loopback queue. A port that closing connections still
    use can be listened on again (only another listener stands in the way).
  - IPv6 too, alongside IPv4 (`user/net/src/ip6.rs`; addresses are 128 bits
    throughout the server and `crates/inet`, IPv4 ones held as IPv4-mapped).
    The link-local address comes from the MAC (modified EUI-64) and must pass
    duplicate address detection (a neighbour solicitation from the unspecified
    address, then 1 s with no answer); router solicitations every 4 s until an
    advertisement gives the router and a /64 prefix with the autonomous flag
    (SLAAC), whose address is tried the same way. The DNS server comes from the
    advertisement's RDNSS option or, when it carries none (as QEMU's does not),
    from stateless DHCPv6 (an Information-Request to ff02::1:2). Neighbours are
    found with Neighbor Discovery (solicitations and advertisements, answered
    for its own addresses, on 33:33 multicast MACs), the address lives as long
    as the prefix's valid lifetime, and everything learned, detection's progress
    included, is kept in the state page so a restarted server goes on at once.
    ICMPv6 echo both ways, "unreachable" ending a connection attempt, UDP and
    TCP (MSS 1,440) over IPv6, extension headers skipped, and fragments both
    ways (1,448-byte pieces up to 65,507 bytes, put back together with the IPv4
    reassembler). The `net` interface's `SEND6`, `RECV6`, `TCP_CONNECT6`,
    `TCP_PEER` and `INFO6` take and give 16-byte addresses in the lent page;
    the IPv4 calls go on unchanged.
  `cargo xtask net-test` boots `boot/net.manifest` on QEMU's user-mode network, set
  to 10.0.3.0/24 rather than QEMU's default so nothing can assume an address, while
  xtask echoes UDP on the host. The server must lease 10.0.3.30/24 via 10.0.3.2
  with DNS server 10.0.3.3 exactly once, keep it across every one of its restarts,
  and renew it at least twice (every 2 s here); the client must see that address,
  gateway, netmask and DNS server. For at least 2 s the client pings the gateway, then for
  at least 5 s it sends UDP datagrams of 1 to 4,000 bytes that the host echoes back
  (those over 1,472 bytes go out in fragments, which QEMU puts back together, and
  come back in fragments, which the server must; it must have done both), then for
  at least 2 s datagrams of 4,097 to 65,507 bytes, staged and fetched in pieces;
  meanwhile the injector kills the driver, the server and the resolver in turn
  every 30 to 150 ms. Every ping and every datagram must come back with every byte
  right (the client sends again after 300 ms, or binds again when its socket is
  gone), and the components must have been killed at least 10 times, among the pings
  and among the echoes. Then the client resolves names through the resolver, which
  asks a DNS server xtask runs on the host (at the gateway's port 47053, as QEMU's
  own DNS server would ask the real internet): an A record, a CNAME, AAAA records
  (directly, through the CNAME and from the cache), a name with only an IPv4
  address asked for IPv6 and one with only IPv6 asked for IPv4, a name that
  does not exist and a malformed one; a name with a 300 s TTL 20 times, at least
  15 from the cache (the host must be asked at most 5 times); a name with a 1 s TTL
  twice, 1.5 s apart, the second asked of the host again; and for at least 3 s a
  new name each time, every address right, with the resolver killed at least 10
  times meanwhile. Last, for at least 5 s, TCP connections to an echo on the host
  (port 47002), each sending up to 8,000 bytes, reading them back and closing;
  a connection a restart cuts is made again, no byte may come back wrong, and
  the injector must have killed components at least 10 times meanwhile. A run
  does about 1,000 to 3,000 pings, 2,000 to 3,800 echoes, 1,500 to 2,000 names and
  some 300 TCP connections (about 1.3 MB, some 20 of them cut) through some 30 to
  60 kills of each. Then IPv6, under the same faults: the server must have its
  link-local address, fd00:3::5054:ff:fe12:3456/64 via the router and DNS
  server fd00:3::3, each address passing detection once and kept across every
  restart; pings to the host (fd00:3::2) for at least 2 s; UDP datagrams of 1 to
  1,452 bytes echoed by the host (on ::1); datagrams of 1,453 to 4,000 bytes sent
  to the client's own socket in fragments and put back together, and ones of
  4,097, 30,000 and 65,507 bytes and a 20,000-byte ping of this host (as over
  IPv4: 5,000, 40,000 and 65,507 bytes to itself and a 65,507-byte ping), QEMU
  not fragmenting IPv6; and TCP echoes
  for at least 5 s, every byte right.
  `cargo xtask tcp-test` boots `boot/tcp.manifest`, where the server drops one TCP
  segment in 20 at random each way (a test setting in its `arg`): a connection to
  a closed port of its own is refused (round the loopback: QEMU's user network
  does not answer a refused connection on a Windows host); 100,000 bytes are
  echoed by the host; the host makes three connections to the client's listening
  port through QEMU's forwarding, each sending 30,000 bytes (more than the
  window, which the client lets fill before reading) that the client checks and
  sends back; and two sockets of the client's own exchange 20,000 bytes each way
  through the loopback. Then over IPv6: a closed port of its own refused,
  50,000 bytes echoed by the host, and a pair of its own sockets exchanging
  20,000 bytes each way, the accepted end giving its peer's IPv6 address. (QEMU
  forwards only IPv4 connections in from the host.) Segments must have been sent
  again, dropped and kept out of order.
- Wi-Fi security, the first piece of Wi-Fi (`crates/wifi`, `no_std` and
  allocation-free, host-tested): WPA2-Personal. SHA-1, HMAC-SHA1 and PBKDF2 turn
  the passphrase and SSID into the pairwise master key; 802.11's PRF derives the
  session keys; AES-128, CCM and AES key wrap. The 4-way handshake both ways, the
  station's side and the access point's: nonces exchanged, every frame after the
  first signed and checked, replay counters only rising, the group key delivered
  wrapped in message 3 with the access point's RSN element, which must match the
  one it advertised. CCMP seals and opens data frames under the temporal key,
  the header authenticated with the bits that change in flight masked, and a
  frame taken only if its packet number is above the last. The host tests check
  each primitive against its published vectors (FIPS 180 and 197, RFC 2202, 3394,
  3610 and 6070, IEEE 802.11 Annex J), then a whole handshake, a wrong
  passphrase, forged, replayed and downgraded frames, and CCMP's refusals.
- Wi-Fi joining, on a simulated radio (QEMU emulates no Wi-Fi card). The station
  (`crates/wifi/src/station.rs`) is a state machine with no I/O of its own: it
  probes for its network, takes an access point advertising WPA2 with CCMP and
  PSK, authenticates (open system), associates offering the same RSN element,
  runs the 4-way handshake in EAPOL frames (the only data frames it takes
  unencrypted), and then seals Ethernet frames into data frames and opens the
  ones it receives, under the temporal key or (to a group) the group key, each
  with rising packet numbers. A step with no answer is tried again, then the
  station scans afresh; a message 3 sent again because its message 4 was lost is
  answered without installing its keys again (which would let frames be
  replayed). Its access point counterpart (`crates/wifi/src/ap.rs`) serves one
  station. Host tests join one to the other, also over a channel that loses
  every other frame, with a wrong passphrase and for another SSID. The
  virtio-net driver given `arg 1` treats its device as a radio whose frames are
  802.11's, hosts the station, and still serves `nic` to the network server as
  any card does, dropping frames while the link is down; `nic`'s new `JOIN` (an
  SSID and passphrase in a lent page) and `LINK` (where joining has got to, and
  the BSSID) are how a component tells it which network to join. `cargo xtask
  wifi-test` connects the device over UDP to an access point in xtask with a
  network behind it, on both ISAs: the client has the radio join, the station
  must find the network, authenticate, associate and key, then the network
  server lease an address by DHCP (answers broadcast, so under the group key),
  ping the gateway and have it echo 40 UDP datagrams (some in fragments), and
  the access point must have refused nothing. A laptop's real card, through
  its driver and firmware, comes later.
- WPA3-Personal: SAE (`crates/wifi/src/sae.rs`) on group 19, with P-256
  arithmetic of its own (`p256.rs`: Montgomery multiplication, constants
  derived from the moduli at compile time, Jacobian points), SHA-256's HMAC and
  key derivation, and AES-CMAC. The password element is found by hunting and
  pecking (all 40 tries always made), or by hash-to-element where the network
  says it takes H2E in an RSN extension element: a PT computed once from the
  SSID and password (HKDF, two field elements mapped by simplified SWU), then
  PT times a scalar from the two addresses, commits marked with status 126.
  The station always says it takes H2E when associating, so an access point
  that offers it refuses one that came by hunting and pecking (its RSNXE was
  stripped: a downgrade). An access point can ask for an anti-clogging token
  once enough exchanges are open (status 76): an HMAC of the station's
  address, which the station sends back with its commit (after the group,
  or in a token container element under H2E), so commits forged from many
  addresses cost it an HMAC each rather than a scalar multiplication. Commit and confirm give both sides the
  PMK, which an eavesdropper cannot test passwords against offline. The 4-way
  handshake takes the suite: under SAE its PTK comes from the SHA-256 KDF, its
  MICs are AES-CMAC (key descriptor version 0) and message 3 also delivers
  the integrity group key. Management frames are protected: once keyed, the
  station obeys a deauthentication or disassociation only if it comes sealed
  under the temporal key (CCMP now seals management frames too), and one to
  every station only with a valid BIP-CMAC-128 MMIE under the integrity group
  key and a packet number above the last (the IGTK KDE carries it, so a
  rejoin cannot be replayed into). The station
  prefers SAE where an access point offers both. Host tests check P-256
  against known multiples of the generator, HMAC-SHA256 and CMAC against
  their RFCs, SAE peers agreeing (and refusing another password, a reflected
  commit, a bad group, scalar or element), joins by SAE over a clean and a
  lossy channel, transition mode, by H2E (and a stripped RSNXE caught as a
  downgrade), forged versus sealed deauthentications, and BIP refusing a
  forged, wrong-key or replayed MMIE. In `wifi-test` a second, WPA3-only
  access point, taking H2E and always asking for a token, serves the same
  network: the client joins it by hash-to-element, the token sent back,
  after the WPA2 checks, the harness forges an unprotected
  deauthentication to it and two to every station (no MMIE, then an MMIE
  under a wrong key), and the station ignores all three and pings on.
- Surveying the networks in range: the station's `survey` sends probe
  requests for any SSID (two, 200 ms apart) and for 400 ms records every
  beacon and probe response it hears, linked or not: BSSID, SSID, channel, the
  strongest signal heard, and the security its RSN element offers (open,
  WPA2-PSK, WPA3-SAE, both, Enterprise, or something else such as WEP or TKIP),
  then sorts them strongest first. `nic`'s `SCAN` starts one (`InUse` while
  one runs) and `NETWORKS` writes the list into a lent page, 48 bytes a
  network. The radio reports each frame's signal strength (the test harness
  prefixes it to every datagram). Host tests classify RSN elements and survey
  an access point and two neighbours, idle and while linked with frames
  flowing. In `wifi-test` the harness also beacons an open network and a
  WPA3-only one, fainter and on other channels; the client surveys before
  joining (all three, in order of signal, joining nothing) and again while
  linked (the link stays up).
- Rekeying: once keyed, the access point can renew the pairwise keys (the 4-way
  handshake again, under the keys in use, the station answering with a nonce
  of its own given in advance) and the group key (the group key handshake: one
  signed frame with the new key wrapped, and a signed confirmation). Neither
  side drops frames over the switch: the station sends under a new temporal
  key as soon as it is installed and still opens frames under the old one
  until the access point catches up, which in turn opens the station's frames
  under the pending key; group keys are held by key ID, the old one opening
  frames until it is replaced. A message sent again because its answer was
  lost is answered without installing its keys again. Host tests renew both
  while frames flow both ways (none lost) and over a channel losing every other
  frame. In `wifi-test` the access point renews the pairwise keys and the
  group key in turn every 20 frames from the station, then asks for the
  station's address by a broadcast ARP request under the new group key; the
  client checks it went on without losing a datagram, and `nic`'s `LINK` now
  also says how many times the keys were renewed.
- Random numbers: the `Random` system call gives 32 bytes from the kernel's
  entropy pool (`kernel/src/entropy.rs`), seeded at boot from the CPU's random
  instruction where it has one (RDSEED or RDRAND on x86-64, RNDR on AArch64)
  and the cycle counter's jitter, and fed the counter at every interrupt.
  Each draw hashes it all (SHA-256) into a value that gives both the output
  and the next key and is not kept, so a later state does not give earlier
  output away. The Wi-Fi station's nonces come from it; `wifi-test` runs on a
  CPU with the random instruction (QEMU's `qemu64,+rdrand,+rdseed` and `max`)
  and checks the kernel seeded from it.
- USB: an xHCI host controller driver (`user/xhci/`) and a HID driver for
  keyboards, mice and tablets (`user/hid/`).
  - The xHCI driver opens the first function of class 0c:03:30, resets the controller,
    sets up the command ring, one event ring and the device context array, and on each
    root port with a device resets the port, enables a slot, addresses the device and
    reads its device descriptor. It serves the versioned `usb` interface: any client
    may read a device's descriptors to decide whether to claim it; one that claims it
    makes control transfers (data through a page it lends) and adds interrupt-IN
    endpoints, which the controller polls into the driver's buffers, signalling the
    client when reports arrive. The controller reaches only the driver's DMA pages,
    through the IOMMU domain; its MSI-X vector is bound to the driver's thread.
  - The HID driver finds the first boot-protocol keyboard (interface class 3, 1, 1)
    and up to two pointing devices: HID interfaces whose report descriptor has an
    input report with X and Y in it. The Driver SDK reads report descriptors
    (`crates/driver/src/hid.rs`): where the buttons (up to eight), X and Y
    (relative, as a mouse's, or absolute, as a tablet's), the wheel and the
    horizontal wheel are, and their ranges. It claims the devices, has their
    endpoints polled, selects the boot protocol for the keyboard and the report
    protocol for a mouse that has both, and turns each keyboard report into
    presses and releases and each pointer report into button presses and
    releases, a motion or a new position (scaled to 0..=65535 over the device's
    range, sent when it changes), and the wheels' steps. It serves `input`
    (version 3): subscribers read events from a ring at their own
    pace and are signalled when there are more, on a notification of the driver's
    or, for a server waiting for calls, a badged copy of its own that it lends. A
    100 ms timer drains reports and sets the devices up again after the xHCI driver
    restarts, and every second it looks for a kind of device it has not found.
  `cargo xtask keyboard-test` boots `boot/keyboard.manifest` with QEMU's xHCI
  controller and a USB keyboard, and xtask types "superior" followed by a space, over
  and over, through QEMU's monitor. Meanwhile the injector kills the xHCI and HID
  drivers every 30 to 150 ms, pausing 0.5 s after every eighth kill (a word takes
  about 0.2 s to type, longer than most gaps, and without the pauses AArch64 runs
  sometimes saw fewer than 10 whole words in 90 s). The client must see 10 words
  come through whole, and never a key that was not typed (a word cut by a restart
  counts as broken, not wrong); each driver must have been killed at least 10 times,
  20 of them while words came through. A run sees about 45 kills of each.
- The compositor (`user/compositor/`), the display server. It is the display
  driver's one client and serves `window` (`interfaces/window.idl`) to every
  component that draws. Its screen is a surface of its own pages, lent to the
  driver; a client draws a window into pages of its own and lends them, and each
  commit of a rectangle has the compositor repaint that part of the screen (the
  desktop, then every shown window back to front) and the driver show it. A
  client sees and changes only its own windows (the badge says whose): moving,
  raising, destroying. Crash-only throughout: a restarted compositor knows no
  windows and clients make theirs again (moving a window where it is changes
  nothing, so a client can ask whether its window is still known); a restarted
  driver refuses the next flush, and the compositor lends it the screen again and
  shows all of it (it asks every half second while nothing is drawn); a client
  that goes takes its pages with it (the manager revokes its memory, and with it
  the compositor's copies), and the compositor, which checks a window's first page
  before reading it and every fifth of a second, takes the window off the screen.
  `cargo xtask desktop-test` boots `boot/desktop.manifest` on both ISAs: one
  client shows window A, another shows window B over it, moves it, then kills the
  compositor, the first client (which stays stopped) and the display driver in
  turn. After each of those five steps QEMU's monitor takes a screenshot, and
  every pixel of the 800x600 screen must be the desktop's or the right window's.
- Input in the compositor. It subscribes to the HID driver (`window` version 3),
  draws the pointer over everything once it first moves, and gives the window
  under it pointer events (where it is in the window, the buttons held, and when
  it leaves). A button pressed over a window gives it the keyboard focus, puts it
  in front and holds the pointer to it, wherever it goes, until every button is
  let go; keys go to the window with the focus. A newly shown window takes the
  focus, and when the window with it goes the front window gets it. Each window
  keeps its events until its client reads them (`NEXT`) and signals the
  notification the client lent (`LISTEN`). A restarted compositor starts the
  pointer in the middle again; a restarted HID driver refuses the compositor's
  next read, and it subscribes again (it reads every fifth of a second as well as
  when signalled). `cargo xtask input-test` boots `boot/input.manifest` on both
  ISAs with a USB keyboard, mouse and tablet, and the host drives them through QEMU's
  monitor: it moves the pointer over window A, clicks it (A takes the focus and
  comes in front) and types "abc" to it (A is drawn anew at each key); presses on
  window B, holds the pointer off it and lets go (B gets the pointer outside
  itself, then is told it left) and types "d". The second client kills the
  compositor: both windows are made again, "e" goes to B, which has the focus,
  and the pointer comes to A again. It kills the HID driver: "f" still goes to B,
  and a click gives A the focus. B must have got "def" and no other key. Last, the
  tablet puts the pointer over B (a tablet's position spans the whole screen) and
  the wheel turns two steps up and one down there, which B must get as `WHEEL`
  events (`window` version 3) at that spot. Seven screenshots, the pointer drawn by
  xtask from the same shape, must have every pixel right.
- Window styles in the compositor (`window` version 4, `STYLE`). A translucent
  window's pixels carry how opaque each is in their top byte and are blended
  over what is behind them; a decorated window gets a border and a title bar
  with a close box, drawn by the compositor around its pixels, the focused
  window's title bar in another colour. A button pressed on a title bar gives
  the window the focus, puts it in front and drags it with the pointer, its frame
  kept on the screen, until let go; its client is told where it ended (`MOVED`)
  and gets no pointer events meanwhile. When a window moves, appears or goes
  away under a pointer that stays still, the window now under it is told where
  the pointer is in it, and the one it left gets `LEAVE`, as if the pointer had
  moved. One pressed on the close box asks the
  client to close it (`CLOSE`). Decorations that would reach off the screen, and
  unknown styles, are refused. `cargo xtask windows-test` boots
  `boot/windows.manifest` on both ISAs: window B, translucent and decorated, is
  shown over window A, decorated; the host drags A by its title bar from (100,
  120) to (300, 270), in front of B, and presses B's close box, and B's client
  closes it. Three screenshots must have every pixel right, the blend computed
  by xtask from the same formula. Then A's client moves A under the pointer,
  which has not moved, and is told where the pointer is in it, and moves it
  away again and is told the pointer left.
- The toolkit (`crates/toolkit/`) and the first app on it. A 5x7 bitmap font for
  printable ASCII, drawing into a window's pixels, and widgets laid out in a
  column: labels, buttons (clicked when pressed and let go over them, the face
  showing the pointer over it and a press) and text fields (one pressed takes
  the keyboard while the window has the focus, its cursor in the gap nearest
  the press; letters, digits, space, some punctuation and Shift type at the
  cursor, Backspace and Delete take out the character before or after it, the
  arrows, Home and End move it, Enter reports it; text wider than the field
  scrolls as little as keeps the cursor shown). The app hands it
  the compositor's events and gets back the part of the window to show again
  and the button clicked; no heap. The compositor writes a decorated window's
  title (`SET_TITLE`, `window` version 5) in its title bar with the same font.
  The greeter (`user/greeter/`) asks for a name in a decorated window titled
  "Greeter", greets it when its button is clicked, closes from its close box, and
  makes its window again if the compositor restarts. `cargo xtask toolkit-test`
  boots `boot/toolkit.manifest` on both ISAs: the host clicks the field, types
  "ada", edits it to "anna" with the arrows and Delete, clicks before the text
  and types "jo", presses End, clicks the button and presses the close box;
  five screenshots must have
  every pixel as the toolkit, run on the host after the same events, draws the
  window, in its frame with its title. Key repeat (`window` version 11): a key
  held (not a modifier) is pressed again for the focused window every 50 ms
  once held 500 ms (`KEY` with `b` 3), until let go, another key is pressed or
  the focus moves; `toolkit-test` holds Backspace for 2.5 s at the end of
  the field, and the repeats take all six letters out. Keyboard layouts
  (`window` version 12): the compositor maps each key by its place to the
  character it types under the system's layout (`crates/toolkit/src/keymap.rs`:
  US, UK, Dvorak and French AZERTY) and gives it with the `KEY`
  event; a manager sets the layout (`SET_LAYOUT`), anyone may ask (`LAYOUT`).
  Apps type the character and take shortcuts by the key's place. The
  panel's keyboard button, left of the clock, names the layout and opens a
  menu of them; choosing one sets it, and the panel sets it again if the
  compositor restarts. A manager's newly shown window (such a menu) no longer
  takes the focus from the app that has it. In `panel-test` the host picks
  Dvorak from that menu and types the keys under "rdao" on a US keyboard into
  Hello: its field holds "pear"; two more screenshots check the menu and the
  panel naming Dvorak.
- Characters beyond ASCII: Latin-1. The font draws 0xA0 to 0xFF too (accented
  capitals are their letter five rows tall under the accent; `?` past Latin-1),
  and the layouts type them: French `é è ç à ù`, `² ° £ µ §`, UK `£` and `¬`. A
  `KEY` event's character is the Latin-1 code (dead keys still type nothing).
  The toolkit's text is UTF-8 (`&str` as before): fields, labels, lists, the
  text area and window titles count, scroll, select, move over and take out
  whole characters, never half of one, and cut text before a character that
  would not fit whole (`superior_toolkit::font`'s `count`, `ahead` and
  `back`). `cargo xtask panel-test` then picks French from the panel's
  keyboard menu and types the keys under "2790" on a US keyboard into the
  greeter: its field holds "pearéèçà" (12 bytes, 8 characters), and an
  eleventh screenshot has every pixel of the glyphs as the toolkit draws them.
- A hardware cursor plane, on a native virtio GPU driver (`user/virtio-gpu`,
  virtio 1.x over PCI, 2D). It serves `display` (version 2) with no copying:
  the caller's surface pages, mapped read-only into the device's IOMMU domain,
  back the scanout's host resource, and a flush has the device take the
  rectangle and show it (`TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`). Its cursor
  queue is the plane: `CURSOR` lends a page with a 32x32 ARGB picture (copied
  into the device's 64x64 cursor resource) and `MOVE_CURSOR` moves it or hides
  it, with no flush. A display without a plane (Linux's bochs driver) answers
  `CURSOR` with `Invalid`. The compositor offers the pointer's picture when it
  sets up the display; if taken, it leaves the pointer out of the screen and
  only moves the cursor as the pointer moves. `cargo xtask cursor-test` runs
  the window style test on QEMU's virtio GPU (virtio-vga on x86-64, for the
  bootloader's BIOS; virtio-gpu-pci on AArch64), both ISAs: the driver shows
  the 800x600 scanout from the compositor's 469 pages, the cursor follows the
  pointer to (150, 110), (350, 260) and (610, 210), and three screenshots
  (the scanout alone, which the host draws the cursor over) have every pixel
  right with no pointer in them.
- The desktop shell's panel (`user/panel/`), a strip along the bottom of the
  screen drawn with the toolkit (now with row layouts and selected buttons). It
  has a launcher button for each `start launch` component in the manifest, which
  asks the Component Manager to start it (`launch-control`: `LAUNCHERS` lists
  them, `LAUNCH` starts one that is not running, again after it exits), and a
  button for each other client's window, the focused one selected; pressing one
  puts that window in front with the focus. It manages the compositor: its
  capability is `manages window`, a client capability whose badge the manager
  marks (`MANAGER_BADGE`), so the compositor lets it list, describe and activate
  every window (`window` version 6) and tells its window when they change
  (`WINDOWS`); its window stays in front of every app's and never takes the
  keyboard focus. App packages may not have `manages`, `launch-control` or
  `start launch`. The greeter exits when closed, and with `arg 1` is a second app,
  "Hello". `cargo xtask panel-test` boots `boot/panel.manifest` on both ISAs:
  the host launches both apps from the panel, brings the greeter back in front
  from its task button, closes it and launches it again; five screenshots must
  have every pixel right, the panel laid out by the toolkit on the host.
- The rest of the desktop shell: a launcher menu, minimising and a clock
  (`window` version 8). The panel's "Apps" button opens a menu, a window of the
  panel's own above it, with a button for each `start launch` component;
  pressing one starts it and closes the menu. A decorated window has a minimise
  box left of its close box: pressed, the window stays shown (a manager lists it,
  `LIST` giving the minimised ones too) but is drawn nowhere, and the front
  window takes the focus. `MINIMISE` does the same for a manager (any app's
  window) or a window's own client; `ACTIVATE` (or the client's `RAISE`) draws
  it again. The panel's task button for the focused window minimises it, and for
  any other window, minimised or not, puts it in front with the focus. At the
  panel's right end a clock shows the time of day (UTC, hours and minutes) from
  the new `Time` system call: seconds since 1970 from the machine's real-time
  clock (the CMOS clock on x86-64, read between updates and converted from BCD
  and 12-hour forms; a PL031 on AArch64, found in the device tree). Every QEMU
  boot's clock starts at 2026-11-14 09:41 UTC (`-rtc base=...,clock=vm`), so
  screenshots can be checked. `cargo xtask panel-test` now launches both apps
  from the menu, brings the greeter in front from its task button, minimises it
  by its box and Hello by its task button, restores the greeter, closes it and
  launches it again; six screenshots must have every pixel right (the clock
  showing a minute from 09:41), and the watcher, itself a window manager,
  follows the apps' windows through it.
- Maximising, app icons, a date and time zones (`window` version 9). A
  resizable window has a maximise box between its close and minimise boxes:
  pressed, its client is asked (`RESIZE`) for the size that fills the screen
  above the panel, and the size it sets is taken at the screen's top left (it
  is told, `MOVED`); pressed again, it is asked back to its old size and goes
  back where it was. `DESCRIBE` says whether a window is maximised. A client
  says what its window is with `SET_ICON` (the toolkit's icons, 8 by 8
  pictures: app, person, wave, list, clock), and a manager asks with `ICON`;
  a manifest's `icon NAME` gives a launcher its icon, which the Component
  Manager tells the panel (`launch::OP_ICON`). The toolkit's `icon_button`
  draws one before a button's text: the panel's launcher menu and task
  buttons show them (the greeter a person, Hello a wave, the List app a
  list). A manifest's `icon` may instead name an image file in the bundle (a
  package's own, or the system's or boot bundle's; `xtask` packs
  `boot/icons/`): Netpbm PPM or PAM with alpha, 16 pixels square, read by
  `superior_objects::image`. The Component Manager hands its pixels to the
  panel (`launch::OP_ICON_PIXELS`), which gives them to the toolkit as a
  picture (`Ui::picture`), drawn blended over the button; it shows on the
  launcher and on the task buttons of that app's windows, the compositor's
  `ICON` saying whose a window is (`window` version 13) and the manager
  which launcher that is (`launch::OP_LAUNCHER_OF`). `panel-test`'s launcher
  menu and Hello's task button show Hello's (`boot/icons/hello.pam`). The panel's clock is now a button showing the date and time
  ("Sat 14 Nov 09:41"), from the new `superior_objects::time` (civil dates,
  weekdays, and sixteen zones from Los Angeles to Auckland, some half an
  hour off the hour, with the EU's, the US's, Australia's and New Zealand's
  daylight-saving rules, the southern ones' summer over the new year, tested
  on the host against the tz database's changeovers); pressed, it opens a
  menu of the zones above it, and the chosen zone's time is shown. `cargo xtask resize-test` now maximises the
  greeter (600x400 at the top left, as big as it takes) and puts it back;
  `cargo xtask panel-test` picks Adelaide first (the clock then shows 20:11), and
  its eight screenshots show the icons and the date.
- Resizing windows by their frame (`window` version 7). A window styled
  `RESIZABLE` is resized by dragging any border of its frame (the top one is the
  strip above the title bar) or a corner: the compositor draws an outline of the size asked for
  over every window, at least `MIN_WIDTH` by `MIN_HEIGHT`, on the screen and
  within the pages attached (a client may attach up to `WINDOW_PAGES` to leave
  room to grow). Let go, the client is told (`RESIZE`), draws itself at the size
  it accepts and sets it (`SET_SIZE`). Dragged by its left or top border, it
  grows or shrinks from there: the size it sets keeps its right and bottom edges
  where they were, and it is told where it moved (`MOVED`). The toolkit's column follows the window's
  width, and the greeter takes sizes from 200x124 to 600x400.
  `cargo xtask resize-test` boots `boot/resize.manifest` on both ISAs: the host
  drags the greeter's corner out and then in past its least size, then types a
  name wider than its narrowed field (it scrolls to the cursor, and back with
  Home), then drags its top-left corner out (it grows up and to the left, its
  bottom-right corner staying put); seven screenshots (the outlines, the
  greeter at each size and place it took, and its field scrolled and not) must
  have every pixel right.
- Richer toolkit widgets, and the List app (`user/list/`) to show them. In a
  column, widgets may share a line (`begin_row`/`end_row`): a field or list on
  one, or a label made to (`stretch`), takes the width the others leave and
  follows the window's width. A list shows as many of its items as fit, one
  chosen at most: a press chooses one and gives it the keyboard (the arrows,
  Page Up and Down, Home and End choose another, scrolling to show it), the
  wheel scrolls it (the compositor's `WHEEL` events), and its scroll bar pages
  it or follows its thumb dragged. Text in a field is selected by dragging, by
  Shift with the arrows, Home, End or a press, or all of it with Control-A;
  typing replaces the selection, and Control-C, -X and -V copy, cut and paste,
  between apps too: a copy puts the text in the compositor's clipboard
  (`window` version 10, `CLIP_PUT` and `CLIP_GET`, up to 32 bytes), and an app
  takes it when its window gets the focus. Only the client of the window with
  the focus may put text there or read it, so an app in the background can
  neither read what was copied nor change it. `cargo xtask panel-test` copies
  "pear" in Hello's field and pastes it in the greeter's. The List app keeps a list (ten fruits at first): "Add" (or
  Enter) adds the field's text and chooses it, "Remove" takes the chosen item
  out, a status label tells which is chosen. `cargo xtask widgets-test` boots
  `boot/widgets.manifest` on both ISAs: the host chooses a row, moves down past
  the rows shown, turns the wheel, drags the thumb back up, types into the
  field, selects all of it with Shift and Home and types over it, selects two
  characters, cuts and pastes them, adds the text, removes it and closes the
  window; seven screenshots must have every pixel as the toolkit draws the
  window on the host after the same events.
- Multi-line text: the toolkit's text area (`Ui::area`, `crates/toolkit/src/area.rs`),
  lines of up to 512 bytes in all edited at a cursor. Enter starts a line,
  Backspace and Delete join lines at their ends, the arrows move by
  character and line (Up and Down keep the column as far as the line
  reaches), Home and End to the line's ends, Page Up and Down by the lines
  shown; a press puts the cursor at the nearest gap, the wheel scrolls, and
  the area scrolls down and sideways to keep the cursor shown. With wrapping
  on (`Ui::set_area_wrap`) each line takes as many rows as it needs to fit
  the area's width, broken after the last space that fits (or where a word
  longer than a row fills it), and Up, Down, Home, End and the pages go by
  rows. Text is
  selected across lines as in a field: dragging (scrolling past the lines
  shown), Shift with the keys that move the cursor or with a press, and
  Control-A; typing, Enter, Backspace and Delete replace it, Control-C and
  Control-X copy and cut it (newlines kept) and Control-V pastes. A field
  pastes such text on one line, its newlines left out. The Notes app
  (`user/notes/`) is a text area, its lines wrapped, and a label saying
  where the cursor is; what it copies goes to the compositor's clipboard. `cargo xtask notes-test`
  boots `boot/notes.manifest` on both ISAs: the host types three lines, joins
  two with Backspace and splits them with Enter, types past the lines shown,
  turns the wheel back and presses past the first line's end, then drags
  across two lines, cuts them and pastes them after the last, then types a
  line of words wider than the area (it wraps) and goes up a row within it;
  seven screenshots must have every pixel as the toolkit draws the window on
  the host.
- The mixer (`user/mixer/`), the sound server. It is the sound driver's one
  client and serves the same `audio` interface to every component that plays
  sound: it adds their streams together, sample by sample and saturating, into a
  ring it lends the driver, kept three periods (about half a second) ahead of the
  device, and stops the driver's stream when every stream has played what it was
  given. A stream that runs dry is silent until its client writes more, and none
  of its frames is skipped. Crash-only: a restarted mixer knows no streams and
  refuses its clients' next calls, so they set theirs up again; a restarted driver
  refuses the mixer's next call, and it lends the ring again. `cargo xtask
  audio-test` boots `boot/audio.manifest` on both ISAs with QEMU recording what
  the card plays to a WAV file: the first client plays a sound, then a 2-second one
  in pieces of a ring, over which the second client plays one of its own; the
  second kills the mixer and plays another, then kills the driver and plays a last
  one. Every sample of the recording must be the clients' triangle waves, the
  overlapping two summed, with only silence between the sounds.
- Suspend to idle. The kernel's `Suspend` call (the root task's alone, like
  `Reboot`) stops every CPU's tick and halts them all, running no thread, until
  a one-shot alarm on CPU 0 ends it; time (`Ticks`) stands still meanwhile, and
  interrupts that arrive are kept for after. The Component Manager runs the power
  protocol around it (`power` in `superior_objects::interfaces`): a
  `power-control` component asks it to suspend, and it calls every running
  `power` component's first service, unbadged (a badge no client has), with
  `SUSPEND`, last in the manifest first so consumers quiesce before the drivers
  under them, then `RESUME` in manifest order after. One that refuses calls the
  suspend off; one that fails to resume is restarted. The virtio-blk driver
  resets its disk and turns bus mastering off on `SUSPEND`, answers clients
  `Unreachable` until `RESUME`, and then runs its whole initialization again on
  the same pages. `cargo xtask suspend-test` boots `boot/suspend.manifest` on both
  ISAs: the client reads the disk, suspends the machine twice for 200 ticks,
  each time 2 seconds on the host's clock and almost no ticks on the guest's,
  and reads it right after each resume. The network sleeps with it: the
  network server (`power`, after its driver in the manifest) leaves the driver
  and DHCP alone, the virtio-net driver resets its card, turns bus mastering
  off and answers `Unreachable`; on resume the driver programs its MSI-X entry
  and queues again on the same pages with every buffer free, and the server
  renews its DHCP lease at once (the machine may have woken on another
  network). The test checks both through both suspends, and the renewed lease
  after the second.
- Suspend to RAM (ACPI S3) on x86. The FADT gives the PM1 event and
  control ports and the FACS, the DSDT's `\_S3_` package the sleep type. The
  kernel parks the other CPUs, saves the PIC masks, every I/O APIC entry and
  the chipset registers that place the ACPI registers in I/O space, sets the
  RTC alarm (with PM1's RTC_EN) for when the suspend should end, writes the
  start-up page into the FACS's waking vector, saves its callee-saved
  registers and stack, and writes SLP_TYP with SLP_EN. The firmware resumes
  through the SMP trampoline into `sup_s3_wake`, which returns from the sleep
  as from a call; the kernel then puts back the chipset's ACPI decode,
  control registers, GDT and TSS, IDT, `syscall` set-up, COM1, its local
  APIC, the PIC and I/O APICs and the IOMMU's units, reads what woke it from
  PM1's status (the alarm, or the power button: a key on QEMU), and starts
  the other CPUs again. pcibus is a `power` component too: it keeps each
  function's configuration header on `SUSPEND` and writes it back on
  `RESUME`, since the machine resets every device. In `suspend-test` on x86
  the first suspend is to RAM until the RTC alarm (at least 2 s on the
  host's clock), the second asks for a minute and the harness presses a key
  through QEMU's monitor once QEMU says the machine is asleep; the disk
  reads right after each. (The test's RTC runs on the host's clock, as a
  battery-backed one does: QEMU stops the machine's own clock in S3.)
- Verified boot, first part. The boot bundle is signed: a trailer after it holds
  its version and an Ed25519 signature of the bundle and version
  (`superior_objects::bundle::Signed`). The kernel is built with the public key
  it trusts and the oldest version it accepts, and before it starts the
  Component Manager (at boot and after every fast reboot) it checks both and
  measures the bundle, printing the SHA-256 of all of it. A bundle that is
  unsigned, signed by another key, changed after signing or older than allowed
  runs nothing: the kernel says why and stops the machine. SHA-256, SHA-512 and
  Ed25519 verification are written here (`superior_objects::crypto`), `no_std`,
  and checked against the FIPS and RFC 8032 vectors and against ed25519-dalek on
  the host. `cargo xtask` signs every bundle with a development key it makes from
  the OS's random source in `target/keys` the first time. `cargo xtask
  verified-boot-test` boots a properly signed bundle on both ISAs, checking the
  kernel's measurement against one computed on the host, then the four bad ones,
  each of which must be refused.
- Measured boot and a rollback counter in the TPM (`kernel/src/tpm.rs`). The
  kernel finds a TPM 2.0 on its TIS interface (0xFED40000 on x86, from the
  device tree on AArch64, inside QEMU's platform bus) and talks to it at
  locality 0 with the empty password session: `Startup`, `PCR_Extend` and
  `PCR_Read`, and an NV counter (`NV_DefineSpace`, `NV_Read`,
  `NV_Increment`). A verified bundle's measurement is extended into PCR 9, and
  the counter at NV index 0x01800001 is the machine's rollback floor: a bundle
  older than it is refused like one older than the kernel's own floor, and an
  accepted one raises it to its version. The counter only goes up and lives in
  the TPM, so neither the disk nor an older signed kernel can put it back.
  QEMU's Windows build has no TPM backend, so `cargo xtask tpm-test` boots in a
  Linux container (`tpm/Dockerfile`: QEMU with swtpm) three times on one TPM,
  on both ISAs: version 2 (PCR 9 must equal SHA-256 of zeros and the
  measurement, computed on the host; counter 2), version 3 (counter 3), then
  version 2 again, refused as older than the counter though signed and no
  older than the kernel's floor, with nothing from it run.
- UEFI Secure Boot over the AArch64 loader, which carries the kernel (and with
  it the trusted key and its floor): the firmware checks the loader against its
  `db` before starting it, and the loader says whether Secure Boot is on (the
  `SecureBoot` variable). `cargo xtask secure-boot-test` makes, in the
  container, a development PK, KEK and db (in `target/keys/secure-boot`) and
  another key, signs the loader with db (sbsign) and with the other key, and
  enrolls PK, KEK and db in edk2's variable store (virt-fw-vars); then QEMU
  boots Debian's edk2 with Secure Boot (QEMU's own AArch64 build has none) with
  that store: the db-signed loader boots, says Secure Boot is on and the boot
  test runs; the loader signed with the other key, changed after signing, or
  unsigned, the firmware refuses (Access Denied) and nothing of Superior runs.
  x86-64 is not covered: its UEFI loader is the `bootloader` crate's, which
  loads the kernel from a file Secure Boot does not check.
- A/B system updates (`superior_objects::ab`). With `system <service>` in its
  manifest, the boot bundle (the one the kernel verifies) holds only the drivers
  that reach the system disk, and its `trust.key`. The Component Manager then
  reads the boot record from that disk, chooses slot A or B, checks the signed
  system bundle in it against the key and the record's rollback floor, and starts
  the components its manifest names, after the boot ones (they may use their
  services). An `update-control` component asks the manager which slot is
  running, confirms the system came up, and asks for the free slot to write an
  update into and has it checked, streamed from the disk through the Ed25519
  verifier a page at a time, then staged with one try. The next boot tries it; if
  it confirms, its slot becomes the active one and its version the rollback
  floor; if not, the boot after falls back to the other slot and drops it. `cargo
  xtask ab-test` boots one disk five times on both ISAs: a fresh disk boots
  version 2 from slot A, refuses an update changed after signing and stages
  version 3; version 3 boots and never confirms; slot A again, staging version
  4; version 4 boots and confirms, raising the floor, and version 2 may not be
  staged again; with slot B damaged nothing boots, as slot A is now older than the
  floor.
- The updater (`user/updater`), which downloads the next system. Run in the
  system bundle with `update-control`, it confirms the system came up once the
  network server has an address, then asks an update server (the gateway's port
  its argument names) for `GET /system?have=<version>` over HTTP/1.1
  (`superior_objects::http`, which reads a response's head in place and wants a
  `Content-Length`) inside TLS 1.3 (`superior_objects::tls`: a client with one
  of everything, `TLS_AES_128_GCM_SHA256`, X25519 and Ed25519, on X25519,
  HKDF and AES-128-GCM written in `superior_objects::crypto` and checked
  against RFC 7748, 5869 and 4231 and the GCM specification's vectors; host
  tests run whole connections with rustls). The server must hold the Ed25519
  key the updater is built with: its certificate carries it and it signs the
  handshake. 204 means nothing newer. 200 is the signed system bundle,
  written to the free slot as it arrives and its header sector last, so a
  download cut short never looks like a slot; the manager checks it
  (`OP_UPDATE_READY`) and the updater restarts the machine into it
  (`update::OP_RESTART`, a fast reboot). A download refused, cut short or failed
  is tried again, five times at most. `cargo xtask update-test` runs it on both
  ISAs from a disk whose slot A holds version 2, against a rustls server on the
  host: the first server it reaches holds another key and is refused in the
  handshake, the next answer (changed after signing) is refused by the manager,
  the one after cut off half way, the fourth staged; the machine restarts into
  version 3 from slot B, which confirms and is told nothing is newer.
- Signed app packages (`superior_objects::package`). A package is a bundle
  signed like the system, but with the publisher key (`packages.key` in the
  system or boot bundle), holding its components' manifest and images. With
  `packages <service>` the Component Manager keeps a store of four packages on
  that disk and installs them all at boot; an `install-control` component writes
  one into a free store slot and asks the manager to install it, or to uninstall
  one. A package is admitted only if it verifies and asks for nothing an app may
  not have: no devices, no services of its own, no manager privileges (a control
  capability, state, `install-control` and the like), no heap, no more than 1 MiB
  of memory, 64 KiB untyped blocks or priority 10, and only the services the
  system names with `app-service`. A refused package is cleared from the store.
  A package upgrades in place (`install::OP_UPGRADE`): signed with a higher
  version than the installed package whose components it names (and no other
  package's or the system's), it is checked as an install is, then the old
  package's components are stopped and forgotten, its slot cleared, and the new
  one's started; one no newer is refused. The store is installed at boot the
  same way, so an upgrade cut short between writing the new package and
  clearing the old leaves the newer. `cargo xtask packages-test` boots one disk
  three times on both ISAs: five bad packages refused (another key, changed
  after signing, asking for the disk, a device, the right to install), the app
  installed, running and calling the installer, a second copy refused, version
  2 put in its place (it calls in as version 2), version 1 refused in its place,
  and version 3 written to the store and left; at the next boot version 3
  installed and version 2 refused and cleared, then uninstalled; and nothing
  installed after that. The root task's
  stack is 128 KiB, as the manager's state and manifests outgrew 64 KiB.
- The Linux personality (Phase 3, `user/linux`): unmodified Linux programs run
  as Superior threads. The kernel can mark a thread foreign
  (`ThreadRegisters`, `REGS_FOREIGN`): its `syscall` or `svc` then reaches not
  the kernel's system calls but its fault handler, as a `ForeignSyscall` fault
  with the number and the address after the instruction, and the handler reads
  the arguments with `ThreadRegisters` (Linux's registers: `rdi`, `rsi`, `rdx`,
  `r10`, `r8`, `r9`; `x0`-`x5`) and answers `ResumeAt` with the result. The
  thread comes back with every register as it was but the result, its thread
  pointer kept per thread (the FS base, set for it with `REGS_SET_TLS`, as
  `arch_prctl` asks; `TPIDR_EL0`, which it sets itself), and its FPU and SIMD
  registers its own: a foreign thread's `xsave` area (x87, SSE and AVX; its
  `fxsave` part where the CPU has no AVX; AArch64: Q0-Q31, FPSR
  and FPCR) is saved on every entry and restored on every return, and for every
  other thread the FPU stays off (CR0.TS, CPACR_EL1), since Superior's own code
  uses none. The personality loads a program as Linux does: the
  position-independent executable and the interpreter it names (musl's dynamic
  linker, which is also its C library) in an address space of their own, a
  stack with the arguments, environment and auxiliary vector (`AT_PHDR`,
  `AT_BASE`, `AT_ENTRY`, `AT_RANDOM`, ...), the thread started at the
  interpreter, which relocates both and calls `main`. Every page is mapped in
  the personality too, in a mirror window, so system calls read and write the
  program's memory in place. It answers what BusyBox needs: `write` and
  `writev` (printed a line at a time), `brk` and anonymous `mmap`, `uname`,
  `arch_prctl`, `clock_gettime`, `getrandom`, ids, signal masks as no-ops,
  `ioctl` as not a terminal, files as absent; anything else is `ENOSYS` and
  logged. The programs come from the bundle by a new manifest directive,
  `file <name> <slot>`: the manager copies the file into pages of the
  component's own memory, in consecutive slots. (Deleting a capability now
  makes its copy of an object other than untyped memory the original, so the
  manager can hand the pages over without keeping them, and the untyped block
  stays retypeable.) `cargo xtask linux-test` runs Alpine Linux 3.18's
  BusyBox (dynamically linked, against musl), downloaded from Alpine once and
  checked against pinned hashes, on both ISAs: `echo`, `uname -sm`, the shell
  doing arithmetic and exiting with status 3, and `awk` printing pi from
  `atan2`.
- The Linux personality's processes and files: shell scripts run with pipes and
  redirections. Each process is an address space and a foreign thread of its
  own, made from one of seven blocks of the personality's memory and revoked
  when it exits or execs. `fork` (and `clone` without `CLONE_VM`) copies the
  process's own pages (code and read-only data stay the bundle file's pages,
  shared by all) and its descriptors, and the kernel copies the thread
  (`ThreadRegisters`, `REGS_FORK_FROM`: every register, the thread pointer and
  the FPU state, 0 in the result register); `execve` replaces the address space
  under the same pid, closing close-on-exec descriptors; `exit` leaves a zombie
  for `wait4`, whose status the shell reports as `$?`. A call that must wait
  (`wait4` for a running child, reading an empty pipe, writing a full one) is
  set aside with `ReplySave` and answered with `ReplyTo` when it can go on.
  Descriptors (`dup`, `dup2`, `dup3`, `fcntl`, `pipe2`) point at shared open
  files, with offsets; files are an in-memory tree in the personality
  (`user/linux/src/fs.rs`): `/bin` with BusyBox and a link per applet, the
  interpreter, `/tmp`, `/home`, `/dev/null`, with `openat`, `stat`,
  `getdents64`, `mkdir`, `unlink`, `rename`, `symlink`, `readlink`, `chdir`,
  `getcwd` and `ftruncate`. `linux-test` adds `false; echo $?` and `true &&`,
  `seq 1 1000 | wc -l`, a three-stage pipeline, `>` and `>>` into a new
  directory, `cp`, `mv`, `ls`, `wc -c <` and `rm`, and a later run reading what
  an earlier one left, on both ISAs.
- The Linux personality's signals and terminal: BusyBox's shell runs
  interactively on the serial console. Signals have Linux's actions, masks
  and senders (`kill`, `tgkill`, a pipe with no reader, a child's exit, the
  keyboard); one whose action ends a process ends it at once, wherever it is,
  and one with a handler is taken when the process next comes back from a
  system call, interrupting one it is waiting in (`EINTR`, or made again with
  `SA_RESTART`). Taking it is Linux's: the registers it would have resumed
  with and its mask go in an `rt_sigframe` on its stack, the thread starts in
  the handler, and `rt_sigreturn` takes the frame back. For that the kernel
  reads and writes a foreign thread's every register (`ThreadRegisters`,
  `REGS_GET` and `REGS_SET`, in Linux's `sigcontext` order; a new program
  counter or stack pointer must be in user space and only the arithmetic
  flags are taken). Handlers set without `SA_RESTORER` return through a
  restorer page the personality maps in every process. `sigsuspend`,
  `pause`, process groups and sessions, `nanosleep` (on a timer
  notification) and `poll` are there too. The terminal is the UART, driven
  by the personality: its interrupt and the timer signal one notification
  its thread is bound to, so its `Recv` wakes for a fault, a keystroke or a
  sleeper. Typed bytes go through Linux's line discipline as `termios`
  says (canonical editing, echo, `^D`), `^C`, `^\` and `^Z` signal the
  foreground process group, and the shell's job control (`TIOCSPGRP`) and
  line editor (raw mode, `TIOCGWINSZ`) work. `linux-test` now also runs a
  trap's handler, kills a sleeping child (`143`), ends `yes` with SIGPIPE and
  sleeps, then types into the shell on the terminal: `[ -t 0 ]`, `stty size`,
  a trap, and `^C` interrupting a foreground job, `$?` then 130.
- The Linux personality's threads and shared libraries: Alpine's pigz runs
  with two compressing threads, linked against zlib, which musl's dynamic
  linker loads. A process is now an address space and its tasks, each a
  foreign thread with its own badged fault endpoint, signal mask and
  thread-directed signals. `clone` with `CLONE_THREAD` makes a task whose
  registers are the caller's but for its stack (`REGS_SET`) and thread
  pointer, writing its id where `CLONE_PARENT_SETTID` or
  `CLONE_CHILD_SETTID` say; `futex` waits (with a timeout), wakes oldest
  first and requeues; `exit` ends one thread, clearing its
  `CLONE_CHILD_CLEARTID` word and waking the futex there for
  `pthread_join`, and `exit_group` the process. `gettid`,
  `set_tid_address`, `tkill`, `sched_getaffinity` and `membarrier` are
  answered. Programs are found by path in a table of bundle
  files (BusyBox, musl, pigz, zlib); `mmap` of a library from its start
  loads it as the program loader would (code shared, data a copy), and
  the linker's own fixed mappings of its segments then find them there.
  Memory is made as it is used: anonymous mappings and the stack are
  reserved, and a page fault there (or a system call writing there) makes
  the page, the access then retried. A process that outgrows its 1 MiB
  block is lent one of four spare blocks, from a second untyped capability.
  `linux-test` compresses 48 KiB with `pigz -p 2 -b 32` and checks that
  BusyBox's `gzip -dc` gives back the same MD5, on both ISAs.
- The Linux personality's files on the filesystem server: `/home` is the
  server's tree, the personality's own container there, so what Linux
  programs write under it is on the disk (journalled, each write durable
  before it is answered) and still there at the next boot; `/tmp` and the
  rest stay in the personality's memory, as a `tmpfs` would. A name looked
  up under `/home` becomes an inode in the personality's table, marked as
  the server's and holding its handle and size, its path the names up to
  `/home`; so path walking, symbolic links (followed by the personality,
  with Linux's meaning for an absolute target), the working directory and
  `getcwd` are as for the rest. Opens, reads, writes, `truncate`, `mkdir`,
  `unlink`, `rename` (`EXDEV` across the edge), `symlink` and `readlink`
  go to the server, through one frame lent with each call; directories
  are listed from it 64 entries at a time. The server's tree changes only
  through this one client, so what the personality keeps of it stays true;
  such inodes nothing holds open (or as a working directory) are let go
  when the table runs short. Names may be 250 bytes, the server's
  longest. `linux-test` makes the disk empty, then has the shell make a
  directory under `/home`, copy pigz's output there, write and append a
  file, link to it, rename and list; a second boot of the same disk
  (`boot/linux-verify.manifest`, the personality's `arg 1`) counts a second
  boot, lists the files, reads the note through the link and decompresses
  the copy to the same MD5, then removes them, on both ISAs.
- The Linux personality's root on the filesystem server: `/` is now the
  server's container root, `/home` a directory there, so anything made
  outside what the system starts with (`/etc`, `/data`, ...) is on the
  disk. The personality's own tree is laid over it: `/bin`, `/usr` and
  `/lib` (the bundle's programs and libraries), `/dev`, and `/tmp` as a
  `tmpfs`, which hide a server entry of the same name. Listing `/` gives
  those first, then the server's. Without a filesystem server every file
  is in memory, as before. `linux-test`'s first boot makes `/etc/motd` and
  `/data/answer` and lists `/`; the second reads them back, lists `/` (the
  same eight entries), and removes them.
- The Linux personality's job control: `^Z` stops the foreground job, and
  `fg`, `bg` and `kill -CONT` continue it. A stop signal left to its default
  action (`SIGSTOP`, and `SIGTSTP`, `SIGTTIN`, `SIGTTOU` unless caught) stops
  the whole process. Its threads running in user space are suspended where
  they are (`ThreadSuspend`). A thread whose call is being answered is held,
  and given the answer once the process continues. One waiting in a call goes
  on waiting. While a process is stopped, only `SIGKILL` acts on it.
  `SIGCONT` continues it whatever its action, and drops pending stops; a
  stop drops a pending `SIGCONT`. The parent gets `SIGCHLD` (unless
  `SA_NOCLDSTOP`) and `wait4` reports the change (`WUNTRACED`,
  `WCONTINUED`). A background process that reads the terminal is stopped
  by `SIGTTIN`; if it ignores or blocks that signal, its read fails with
  `EIO`. A thread suspended while its foreign system call waited unanswered
  now makes that call again on resume: the kernel points it back at the
  `syscall` or `svc` instruction. Before, it carried on past the call with no
  answer. `linux-test` types `^Z` at a sleeping job, then lists it with
  `jobs` and brings it back with `fg`. It stops another and lets `bg` and
  `wait` finish it. It starts a background `read`, which `jobs` shows
  stopped for terminal input until `fg` lets it read what is typed. Last, it
  stops a job spinning in user space and ends it with `kill -9`.
- The Linux personality's signal frames hold the floating-point and SIMD
  registers. A handler that uses them now leaves them as they were for the
  code it interrupted. The registers go where Linux puts them. On x86-64
  that is a 64-byte-aligned `fxsave` area above the frame, which
  `uc_mcontext.fpstate` points to. On AArch64 it is an `fpsimd_context`
  record in `__reserved`, ended by an empty one. `rt_sigreturn` loads them
  back from there, so a handler that edits them in the frame changes them
  for the code it returns to. The kernel's `ThreadRegisters` reads and writes
  a stopped thread's saved state in that layout (`REGS_FP_GET`,
  `REGS_FP_SET`). On x86-64 it keeps only the MXCSR bits the CPU has, so
  `fxrstor` cannot fault. `linux-test` now runs fptest (`user/linux-fptest`), a Linux program of
  our own written in assembly, with no C library. It puts a value in
  `xmm0`/`d0` and rounds toward zero, then sends itself `SIGUSR1`; its
  handler clears both. Once the handler returns, the value and the rounding
  mode must be as they were. With the restore taken out, it fails.
- On x86-64 the AVX registers are kept too, in the thread's state and in the
  Linux personality's signal frames. Where the CPU has AVX, the kernel turns
  on XSAVE (CR4.OSXSAVE, XCR0 for x87, SSE and AVX) and saves each foreign
  thread's state with `xsave` and `xrstor`. Elsewhere it uses `fxsave` as
  before. `REGS_FP_GET` and `REGS_FP_SET` now number the whole 832-byte area,
  `fxsave` part, header and the upper halves of `ymm0`-`ymm15`. Setting the
  header keeps only the x87, SSE and AVX bits of `XSTATE_BV` and zeroes the
  rest, so `xrstor` cannot fault. The frame is Linux's: the `xsave` area,
  marked in the `fxsave` part's software bytes (`FP_XSTATE_MAGIC1`, the sizes,
  the features), with `FP_XSTATE_MAGIC2` just after it and `UC_FP_XSTATE` in
  `uc_flags`. `rt_sigreturn` takes AVX from a frame with those marks; from a
  plain `fxsave` frame it loads x87 and SSE and leaves AVX in its initial
  state, as Linux does. The Linux tests boot x86-64 QEMU with `-cpu max`, which
  has AVX. There fptest also puts a value in `ymm0`'s upper half and its
  handler runs `vzeroall`; afterwards the value must be back. With the AVX
  restore taken out, it fails.
- A Linux process's threads run on more than one CPU at once, as any
  threads do on Superior. The kernel's scheduler already ran each one on
  whichever CPU was free; now the personality says so. `sched_getaffinity`
  gives every CPU online, so `nproc` and musl's `sysconf` count them. The
  kernel's `Ticks` gives the count as its second word. `membarrier` no
  longer assumes one CPU: the kernel's new `REGS_BARRIER` makes every CPU
  with the thread's address space loaded answer a shootdown interrupt
  (a barrier after the user code it was running) before it returns. The
  global kind does that for every process. `linux-test` runs smptest
  (`user/linux-smptest`), another Linux program of our own in assembly. It
  starts a second thread, and while that one spins on the other CPU it makes
  the barriers. Then the two hand a word back and forth 2000 times each
  way, spinning without system calls. On one CPU each hand-over waits out a
  20 ms time slice, so that takes over 80 seconds and smptest fails; on two
  it is done at once. The test also checks `nproc` says 2. The terminal
  session now waits a second before `jobs` checks that a background `read`
  stopped, since the job may still be starting on the other CPU.
- `munmap` in the Linux personality gives memory back; before, it did
  nothing. A process's own pages in the range are unmapped from it and from
  the personality's mirror of its memory, and pages reserved but never
  touched are dropped. A later access there is a fault, and a system call
  given an address there gets `EFAULT`. The personality now notes which page
  each frame slot of a process backs. A frame given back is kept and used,
  zeroed, for the next page the process makes, before any new memory or
  slot. `mmap` puts a mapping at the lowest free place in the mapping area,
  with a guard page after it, instead of always past the last one, so freed
  address space is used again too. Pages of bundle files (code, read-only
  data) stay mapped. `linux-test` runs mmaptest (`user/linux-mmaptest`),
  another Linux program of our own in assembly. It maps 64 KiB, checks
  every page reads as zeros, writes every page and unmaps it, 400 times:
  25 MiB, far more than a process's memory. Every map must land at the
  first one's address, and a `write` from there afterwards must fail with
  `EFAULT`. With `munmap` doing nothing again, it fails. A component's
  manifest may now name 16 capabilities, up from 12: the Linux component's
  seven bundle files took it past the old limit.
- Linux programs have sockets: IPv4 TCP and UDP, each a socket of the
  network server's (`user/linux/src/sock.rs`). `socket`, `bind`, `listen`,
  `accept`/`accept4`, `connect`, `sendto`, `recvfrom`, `shutdown`,
  `getsockname`, `getpeername`, `getsockopt` (`SO_ERROR`, `SO_TYPE`) and
  `setsockopt` (taken, doing nothing) are answered, and `read`, `write`,
  `poll` and `fstat` work on sockets as on other files, with `O_NONBLOCK`,
  `MSG_DONTWAIT` and `MSG_PEEK`. Calls go to the server with a frame of
  the personality's lent. The server never blocks, so what has arrived is
  fetched into a page per socket (16 sockets; the pages come from the
  in-memory files' pool, now 200 pages), and `poll` can say a socket is readable
  without losing anything; a listening socket's next connection is
  accepted from the server early for the same reason. The personality
  waits on one notification only, so a call waiting on a socket is tried
  again every tick while any socket is open. `setitimer`'s real-time timer
  (`SIGALRM`, which BusyBox's `wget` sets) is answered too. Not yet: IPv6,
  `sendmsg`/`recvmsg`, raw and ICMP sockets (`ping`), and socket options
  that do anything. `boot/linux.manifest` now has the virtio-net driver
  and the network server, before the personality: its 16 MiB block is
  aligned to its size, and after it the manager's 32 MiB would be full.
  `linux-test` gives the machine a network and runs, against servers in
  xtask, BusyBox's `wget` fetching a page over HTTP, `nc` having a line
  echoed over TCP and over UDP, and `nc -l -e` serving a connection the
  host makes in through QEMU's forwarding, on both ISAs.
- The Linux personality's sockets do IPv6 and ping, and `sendmsg` and
  `recvmsg`. Addresses are kept as IPv6's 16 bytes, an IPv4 one in its
  mapped form, which the network server takes for either family: datagrams
  go out with `SEND6` and come in with `RECV6`, connections are made with
  `TCP_CONNECT6`, and a peer's address comes from `TCP_PEER`. An `AF_INET6`
  socket gives `sockaddr_in6` (IPv4 peers mapped), an `AF_INET` one
  `sockaddr_in`. A ping socket (`SOCK_DGRAM` with `IPPROTO_ICMP` or
  `IPPROTO_ICMPV6`, what Linux gives unprivileged programs; a raw socket is
  `EPERM`, so BusyBox's ping falls back to it) is the server's ICMP echo
  socket. The program's echo request goes to the server as its payload and
  sequence number, and each reply gets an echo reply header made here, with
  the identifier the request had. `sendmsg` gathers the `iovec`s and
  `recvmsg` scatters into them, with the sender's address and `MSG_TRUNC`
  but no control messages (so ping6 shows no hop limit). `linux-test` pings
  QEMU's gateway over IPv4 and IPv6 (ping6 receives with `recvmsg`: without
  it, it fails), fetches a page from `[fd00:3::2]` and has TCP and UDP
  echoed over IPv6, on both ISAs.
- The Linux personality's four spare 1 MiB blocks come from the rest of RAM
  (`untyped spare`, slots 920 on) rather than its own 16 MiB, where its
  image, CNode, address space and bundle files must fit below the 8 MiB
  block of process blocks: on AArch64, with larger files, they no longer
  did. For that, manifest slots may now go up to the component's CSpace
  size (16 bits) instead of stopping at 255.
- The AArch64 kernel runs in the high half. It is linked at
  `0xffff_0000_0000_0000` above its physical address (`link-aarch64.ld`),
  loaded and entered at the physical one, and once its boot code has
  turned the MMU on with the same tables in TTBR0 and TTBR1 it jumps up
  there; physical memory is reached at that offset (`vm::phys_ptr`), as
  on x86-64 at its own. An address space is then all user space: its
  tables no longer carry the kernel's identity map.
- Every address space has a second user window, the low one: the first
  512 GiB but its first 64 KiB (`vm::LOW_BASE`, Linux's `mmap_min_addr`),
  where fixed-address executables are linked. On x86-64 address spaces
  leave out the bootloader's identity maps there (the kernel uses them
  only on its own tables, for a starting CPU). Mapping frames, thread
  entry points and stacks, `ResumeAt`, `REGS_SET` and thread pointers
  take either window (`vm::is_user`).
- The Linux personality runs fixed-address (non-PIE) executables. A
  process's window is now in the low one, from 64 KiB, so a program
  linked at 4 MiB, as Linux's linkers put one, is loaded where it is
  linked, which is where a position-independent one goes; `AT_PHDR` is
  where the segment holding the program headers puts them. `linux-test`'s
  mmaptest is now built as one (xtask checks it is `ET_EXEC`), and first
  checks it runs at its linked address (an absolute one against the
  program counter), on both ISAs.
- The Linux personality runs glibc programs. xtask takes Debian 12's
  glibc 2.36 (its dynamic linker and C library) and GNU hello, linked
  against them alone, from the snapshot archive, pinned by hash, and puts
  them where Debian does (`/lib64/ld-linux-x86-64.so.2` or
  `/lib/ld-linux-aarch64.so.1`, `/lib/<triple>-linux-gnu/libc.so.6`,
  `/usr/bin/hello`), in slots from 8192, past the processes' (the
  personality's CSpace is now 2^14 slots, and a component may be given
  24 capabilities, not 16). glibc's dynamic linker reserves a library's
  span with an anonymous mapping and maps its code over it, fixed, from
  the file: a mapping of a bundle file that cannot be written is now the
  file's own pages, shared (executable if asked), up to the file's end,
  where before it was a copy, never executable. A program now starts with
  its stack pointer at `argc` on a 16-byte boundary on x86-64 too, as
  Linux starts one (`REGS_SET` after the thread is configured, which
  starts it 8 below), which glibc relies on. `pread64` is answered. And a
  page fault on a page the process has, again at the same address, is now
  the access refused (`SIGSEGV`) rather than tried again forever.
  `linux-test` runs hello, printing `Hello, world!`, on both ISAs; without
  the shared mapping it is killed on AArch64, and without the stack's
  alignment on x86-64.
- The Linux personality runs a toolchain: make has tcc compile, assemble
  and link a C program against musl, and the program runs. xtask takes
  Alpine's tcc (3.22, community) and its library, runtime and headers,
  and make and enough of musl-dev (`stdio.h`, the start files) from 3.18,
  pinned by hash. tcc, make and libtcc are bundle files (slots from 8832);
  the rest is `tools`, a ustar archive xtask builds, which the personality
  unpacks into the tree, `/usr/lib/libc.so` a link to musl's dynamic
  linker as Alpine has it. A program in a file of the tree (one tcc made)
  can now be run: `execve` reads it (up to 128 KiB) into a buffer cut from
  the rest of RAM, and each segment's pages are copies, code in pages that
  are executable and never writable (copied as code on `fork`). `clone`
  with `CLONE_VM` (posix_spawn's, as make runs tcc) is a fork onto the
  stack given. `linux-test` runs `make` building `hi.c` and `./hi`
  printing `built by tcc: 42`, on both ISAs; the second boot's CSpace is
  2^14 slots too, for the buffer's.
- The Linux personality runs GNU binutils, and programs of any size from
  the tree. xtask adds Alpine 3.18's `as` and `ld` (2.40) with libbfd,
  libopcodes, libctf, libsframe and zstd's library, pinned by hash
  (AArch64's package keeps the two programs under the target's own
  directory, `/usr/bin` linking to them). `execve` of a file of the tree
  now reads only its first page, for the headers (`Elf::parse_head`
  checks segments against the file's length), and the segments a page at
  a time from the file, so there is no limit but memory; a file cut short
  of its segments is refused before the old program is gone. A segment
  sharing a page with an earlier one (tcc packs them on AArch64) has its
  bytes written into that page rather than lost. `vfork` (and `clone`
  with `CLONE_VFORK`, musl's `posix_spawn`) now has the parent wait until
  the child execs or ends; the child still has a copy of the memory, not
  the parent's own. `getrusage` and `readv` are answered. Files in memory
  (`/tmp`) take more than 16 pages: the inode's last entry names an
  indirect page of up to 2048 more (ld's AArch64 output is aligned to 64
  KiB). For the room: a process's span is 2048 slots from 16384 (4 MiB
  of its own pages, the personality's CSpace 2^15) and there are 16 spare
  1 MiB blocks, from slot 1024; a process may map 24 runs and 8
  libraries; the personality has 32 MiB (its 21 files are copied into its
  memory) and 28 capabilities, so a component may now have 32 MiB
  (`memory 25`) and 32 capabilities, and the manager's untyped memory is
  64 MiB. The kernel sizes the manager's arena by the boot bundle (at
  least 8 MiB, 16 MiB for the Linux test's 11 MiB one). `linux-test`
  assembles a string with `as`, compiles the C printing it with
  `tcc -c`, links the two with `ld` against musl's start files and
  dynamic linker, and runs it (`assembled by as, linked by ld`), and runs
  a 200 KB program tcc built under `/home`, on both ISAs.
- The Linux personality runs gcc: its driver runs cc1, as and collect2
  (which runs ld with gcc's linker plugin), and the program runs. xtask
  adds Alpine 3.18's gcc 12.2.1 (driver, cc1, collect2, libgcc.a, start
  files, a few headers, the plugin), libgcc_s, GMP, MPFR, MPC and isl,
  pinned by hash, and musl-dev's `Scrt1.o` and `libssp_nonshared.a`. A
  process's window is now 256 MiB (cc1 is fixed-address and ends at 38
  MiB; the interpreter is at 96 MiB, mappings after), its address space
  object 2^18. A bundle file's pages are now mapped in a process on their
  first touch (a fault), not when the run is mapped, so a slot is spent
  only on a page it uses (cc1's code is some 7000 pages); a second
  thread faulting on a page another just mapped tries again. A library in
  a file of the tree (the plugin, which ld `dlopen`s) is loaded as a
  program in a file is, its code in pages of code. `execve` takes up to
  256 arguments in 16 KiB (gcc gives collect2 some forty), kept in the
  state rather than on the stack; too many is `E2BIG`. `sysinfo` is
  answered (gcc sizes its collector by it). The tools archive may be 512
  KiB. For the room: the personality's CSpace is 2^16, gcc's files from
  slot 11072 and a 6144-slot span per process from 22528; its state is
  in a block of its own (512 KiB, slot 1100); it takes up to 32 spare
  blocks, as many as there is room for. It has 64 MiB (`memory 26`, the
  most a component may now have) and 37 capabilities (40 now the most).
  The kernel sizes the manager's untyped memory by the bundle (twice it,
  at least 64 MiB: 128 MiB for the Linux test's 52 MB one), gives the
  root task a 256 KiB stack (the manager's manifest parse, with 40
  capabilities a component, outgrew 128 KiB), and keeps only 16 MiB of
  the first block of RAM it would keep rather than the whole block (on
  AArch64 a 256 MiB one, which left no spare RAM). `linux-test` has gcc
  compile and link a C program, which prints `compiled by gcc: 42`, on
  both ISAs.
- The Linux personality's `vfork` shares the parent's memory, as Linux's
  does: the child is a process of its own (descriptors, signals) with a
  thread in its parent's address space, nothing copied, and what it
  writes before it execs or ends, the parent sees. Each process names the
  process whose memory it uses (itself, but for a vfork child), and every
  reach into memory (pages, mappings, the break, faults, loading) goes
  through it. At `execve` the child takes back memory of its own; at
  `_exit` it leaves the parent's as it is. A vfork child whose parent's
  memory goes (the parent killed, or another of its threads exec'ing) is
  killed with it. `clone` with `CLONE_VFORK` (musl's `posix_spawn`, so
  make and gcc running their tools) is the same, and so spawns without
  copying the parent's pages. `linux-test` has tcc build a program whose
  vfork child sets a variable on the stack they share and exits, and the
  parent prints it (`vfork shared: 42`; a copy would print 1), on both
  ISAs.
- The Linux personality runs a browser: links, a text one, fetches a page
  over HTTP and renders it. xtask adds Alpine 3.18's links 2.29 with
  OpenSSL 3.1's libssl and libcrypto, libevent and libbz2, pinned by hash,
  and the test's HTTP server serves a small HTML page (`text/html`). For
  the room: links' files are from slot 21552 and a process's span is 5888
  slots from 23552; a process may map 48 runs and 16 libraries (links and
  its libraries have some 24 runs); and the personality's eight 1 MiB
  blocks (its processes' and its files') are cut from the rest of RAM, so
  the 64 MiB of its own holds its thirty-five files (the manifests' 8 MiB
  `untyped` is gone). `linux-test` runs `links -dump` on the page, which
  prints its heading centered, its paragraph and its list bulleted, on
  both ISAs.
- The Linux personality has epoll, and delivers the signals of faults.
  `epoll_create` and `epoll_create1` make an instance (an open file of
  its own kind, up to 16, each watching up to 64 descriptors);
  `epoll_ctl` adds, changes and removes descriptors (a file on the disk
  refused, as Linux refuses it); `epoll_wait`, `epoll_pwait` and
  `epoll_pwait2` report what is ready, with each descriptor's data, or
  wait until something is or the timeout (tried again as `poll` is).
  `poll` and epoll share one account of what a file is ready for. A
  descriptor closed, or naming another file now, is dropped; it is
  level-triggered (`EPOLLET` taken as level), and `EPOLLONESHOT` turns a
  descriptor off once reported; `struct epoll_event` is packed on x86-64
  only, as Linux has it. links' libevent now uses it. A fault (an invalid
  instruction, a page fault, an arithmetic one) now enters the handler a
  program set for its signal, if it is not blocked, at the faulting
  instruction, rather than ending the process: OpenSSL on AArch64 tries
  reading the cycle counter with a handler for `SIGILL` set, which ended
  links before. `linux-test` has a program find nothing ready on a pipe,
  then wait until a child writes to it (`epoll: 0 ready, then 1, data
  7`), on both ISAs.
- links fetches over HTTPS, and the Linux personality keeps the time of
  day. `CLOCK_REALTIME` (and `_COARSE`, `_ALARM` and `CLOCK_TAI`) and
  `gettimeofday` are the uptime from the kernel's real-time clock reading
  (read once), where they were the uptime alone (1970, before any
  certificate is valid); the other clocks stay the uptime. xtask makes the
  test a CA and a certificate it signs for the gateway's address,
  10.0.3.2, both from fixed Ed25519 seeds, so every bundle has the same
  CA; the CA is in the tools archive at `/usr/share/ca/superior-test.pem`
  (not `/etc`, which is the disk's), and the test's server serves the page
  over TLS 1.3 on port 47443. `linux-test` runs `links -ssl.certificates 2
  -dump` on the page with `SSL_CERT_FILE` naming the CA, which renders it
  as over HTTP, then without it, which OpenSSL refuses (`Invalid
  certificate`, links' status 1), on both ISAs.
- The Linux personality draws on the screen: `/dev/fb0`, Linux's
  framebuffer, is a 320x240 window of the compositor's (`uses window`).
  Its 75 pages (XRGB8888) are cut from the rest of RAM, if there is a
  compositor, and lent to it when a program first opens the device. A
  program reads the mode and layout with `FBIOGET_VSCREENINFO` and
  `FBIOGET_FSCREENINFO` (setting a mode is answered with the one it has),
  and maps the pages, shared, or reads and writes them. The window is
  shown when the program pans (`FBIOPAN_DISPLAY`), writes or closes the
  device, and made again if the compositor restarted. `boot/linux.manifest`
  now has Linux's bochs driver and the compositor, after the personality.
  For the room, the Component Manager now makes the boot components'
  memory blocks first, the largest first. Blocks are aligned to their
  size, so in manifest order the personality's 64 MiB block left no room
  after it in the manager's 128 MiB. `linux-test` compiles a program with
  tcc that draws a gradient into the mapped framebuffer and pans it. QEMU's
  screenshot must then have every pixel right: the desktop, and the window
  at (240, 180). It passes on both ISAs.
- The framebuffer is shown as it is drawn, as a screen shows its memory.
  While a process has `/dev/fb0` mapped, the personality shows the window
  25 times a second, waking for it as it does for sleepers. A program no
  longer has to pan, write or close the device. `linux-test` has a second
  program draw another picture and sleep with the framebuffer still
  mapped, never panning it; the screenshot taken while it sleeps must have
  every pixel right, on both ISAs.
- The framebuffer takes input: `/dev/input/event0` (the keys) and
  `/dev/input/event1` (the pointer) are its window's events, as Linux's
  evdev gives them. The personality lends the compositor a notification of
  its own (`LISTEN`). When it is signalled, the personality takes the
  window's events and turns them into `struct input_event`s:
  - a key as `EV_KEY` with Linux's key code for its USB usage, the
    modifier keys as their byte changes;
  - the pointer's place in the window as `EV_ABS`, its buttons as
    `BTN_LEFT`, `BTN_RIGHT` and `BTN_MIDDLE`, the wheel as `EV_REL`;
  - each change followed by `SYN_REPORT`.

  Reads wait for whole events (or answer `EAGAIN` when non-blocking), and
  `poll` and epoll see them. A device opened starts empty. evdev's
  ioctls answer the version, id and name, the event types and codes each
  device has, the pointer's axes, and grabbing. `boot/linux.manifest`
  gains the xHCI and HID drivers, and the kernel's notification table
  grows from 32 to 64 (the added components filled it). `linux-test` has
  a program open both devices and name the pointer's; the host then
  clicks on its window through QEMU's USB tablet and types two keys. The
  program prints the pointer's place, the button pressed and let go, and
  the keys' codes, on both ISAs.
- Unix domain sockets (`AF_UNIX`, `SOCK_STREAM`), the first thing a
  Wayland or X11 client needs. The personality keeps them itself
  (`user/linux/src/unix.rs`), since they join its own processes:
  - `socketpair`, and a socket named by a path or an abstract name with
    `bind`, `listen`, `connect` and `accept`;
  - bytes through a 2 KiB buffer per socket;
  - open files passed with them as `SCM_RIGHTS`, which `recvmsg` gives as
    new descriptors (`MSG_CTRUNC` if they do not fit, `MSG_CMSG_CLOEXEC`
    honoured), and which are closed if read with plain `read` or never
    read;
  - `SO_PEERCRED`, `shutdown`, `getsockname`, `getpeername`;
  - `EPIPE` and `SIGPIPE` once the peer has gone, end of file after what
    it sent;
  - `poll` and epoll readiness.

  A file's last reference may now be a message's in flight, so closing a
  descriptor drops one reference (`release`). `linux-test` has a program
  pass a pipe's read end over a socket pair and read through it. It then
  forks a child that connects to a named socket it polls and accepts,
  checks the child's credentials, and sees the end once the child has
  gone, on both ISAs.
- Shared memory: `memfd_create`, the other half of how a Wayland client
  hands its compositor a buffer. At boot the personality cuts a 2 MiB
  block of the rest of RAM into pages, kept in the slots after the
  processes'. A memory file holds a run of those pages:
  - `ftruncate` sizes it, growing in place, or moving while nothing maps
    it;
  - `read`, `write`, `lseek` and `fstat` work as on a file, and seals
    are taken;
  - `mmap` maps its pages into the process, shared, as `/dev/fb0`'s are,
    so a forked child and any process the descriptor is passed to see the
    same bytes.

  Its pages are given back once it is closed and no live process maps
  it. A `munmap` does not yet drop the mapping (as for `/dev/fb0`), so
  that waits for the process to exec or exit. `linux-test` has a child
  make, size and map a memory file, draw in it, and pass it over a
  socket pair. The parent maps it, reads what was drawn and its size, and
  writes back what the child then reads, on both ISAs.
- A Wayland display server in the personality (`user/linux/src/wl.rs`),
  showing Wayland clients on Superior's compositor. It listens on
  `/tmp/wayland-0` (`XDG_RUNTIME_DIR=/tmp`) and speaks the wire protocol:
  - the core: `wl_display`, `wl_registry`, `wl_callback`;
  - `wl_compositor` with surfaces and regions;
  - `wl_shm` with pools (a memory file passed with the request) and
    buffers in ARGB8888 or XRGB8888;
  - `xdg_wm_base` with `xdg_surface` and `xdg_toplevel`, configured at
    once.

  Each toplevel is an undecorated compositor window (a Wayland client
  draws its own decorations), made the size of the first buffer committed
  and remade if that changes. A window's pages are lent once, so each
  commit copies the buffer into the window's own shared pages, then
  releases the buffer and finishes the frame callbacks. The close box
  sends `xdg_toplevel.close`. The server's tables live in shared pages
  kept for them, and a client's windows go when it disconnects. Input
  (`wl_seat`) and popups come later. `linux-test` runs a client that
  speaks the protocol itself: it binds the globals, makes a toplevel,
  draws a gradient into a pool, and waits for its frame and the
  buffer's release. The host's screenshot then checks the window pixel
  by pixel, on both ISAs.
- Wayland input: the server offers `wl_seat` (version 5) with a pointer
  and a keyboard, fed by each toplevel's window's events:
  - the pointer as `enter`, `motion` and `leave` in the surface's pixels;
  - its buttons as `BTN_LEFT`, `BTN_RIGHT` and `BTN_MIDDLE`;
  - the wheel as axis events, ending each change with `frame`;
  - the window with the compositor's keyboard focus has the keyboard's
    (`enter`, `leave`);
  - keys as Linux's codes (the modifier keys too), with the modifiers
    as an XKB keymap's masks (Shift, Control, Mod1, Mod4);
  - `repeat_info` from the compositor's repeat timing, so clients repeat
    held keys themselves.

  The keymap is sent as a descriptor: a US keyboard as XKB's text
  format, version 1 (`user/linux/src/keymap.xkb`). Sending descriptors from the server goes through the same
  path as `SCM_RIGHTS` between processes. `linux-test`'s client binds the
  seat and gets a pointer and a keyboard; the host clicks on its window
  and types two keys. The client prints where the pointer was, the
  button pressed and let go, the keyboard's focus, the keymap and its
  descriptor, and the keys, on both ISAs.
- libwayland and libxkbcommon: the bundle carries Alpine's
  `libwayland-client`, the `libffi` it calls through, and `libxkbcommon`,
  the libraries a Wayland program links against. They are mapped into the
  tree under `/usr/lib` like the other bundle files, in slots at the end
  of the personality's CNode. `linux-test` builds a client with tcc against
  both: it opens a toplevel through libwayland, compiles the server's
  keymap with libxkbcommon, and turns the keys the host types (Shift+H, I,
  Shift+1) into text with it, "Hi!", on both ISAs. The exec buffer and the
  framebuffer's slots moved there too, so the toolchain's archive now has
  room for 1.5 MiB.
- Packages installed onto the disk: the guest fetches Alpine's packages from
  the host over HTTP with BusyBox's `wget` and unpacks them with its `tar`
  under `/opt/alpine`, on the filesystem server's disk (64 MiB in
  `linux-test`), and writes `/etc/ld-musl-<arch>.path` so musl's dynamic
  linker looks there. This is the way big libraries (GTK, then the
  browsers) reach the personality, past the bundle's 64 MiB. The host
  serves the pinned packages byte for byte; the guest unpacks only `usr/lib`
  (the apk's signature files are left out).
  `linux-test` installs glib with the libintl and PCRE2 it links to, and a
  program tcc links against it uses a hash table, a regular expression and
  glib's main loop, on both ISAs; then the packages are removed.
- The terminal's typed bytes are not lost on a slow guest: the UART's
  interrupt is cleared before it is emptied, not after (a byte arriving in
  between was left with no interrupt to come). `linux-test` types a byte
  at a time and waits for each to be echoed, since QEMU's console on
  Windows drops bytes the guest cannot take yet; and polls for a
  background job to be stopped, not a fixed second. The file pool (`/tmp`,
  `/usr`'s unpacked files) is 224 pages, 896 KiB, up from 768 KiB.
- `eventfd` and `eventfd2`: a counter that writes add to and reads take
  (all of it, or one with `EFD_SEMAPHORE`), blocking at zero, with
  `EFD_NONBLOCK` and `EFD_CLOEXEC`, and readable in `poll` and `epoll`
  while above zero. glib's main loop wakes through one.
- Room for big programs: the Linux personality's CNode is 2^18 slots (8 MiB),
  past the 2^16 a manifest names, so each of its seven processes has a
  27,904-slot span, some 54 MiB of its own pages, up from 11.5 MiB; it is
  lent memory 4 MiB at a time, up to 64 blocks (256 MiB), up from 32 of
  1 MiB. Its own memory is 128 MiB (`memory 27`, now allowed when the
  bundle is large enough: the kernel gives the manager four times the
  bundle, up from twice, so 256 MiB for its 59 MiB one), its
  state and the file pool move to slot 23,552 (the state holds every
  process's frame table, 256 pages), and its test machines have 1 GiB.
  The kernel's CNode pool has 16,384 slots past the RAM-sized part, up
  from 8,192, so the big CNode fits on a 1 GiB machine beside the others.
  `linux-test` has a program touch 48 MiB on both ISAs.
- cairo and pango, the first of GTK 3's libraries: `linux-test` installs
  them onto the disk beside glib with what they link to, 22 packages
  (fontconfig, FreeType, HarfBuzz, FriBidi, pixman, libpng, the X libraries
  cairo is built with, and util-linux's libmount and libblkid, which glib's
  GIO links to), and one font, DejaVu Sans, with a fontconfig file naming
  its directory. A program tcc links against them lays out a line in the
  font fontconfig picks for "Sans", draws it into an image with cairo and
  writes it as a PNG, on both ISAs. On the way:
  - A directory's entries keep their positions while others are removed.
    The personality counted a disk directory's entries from its first, so
    `rm -r`, which lists a directory as it empties it, skipped entries and
    left it full once it had more than a batch. `READDIR` can now return
    each entry's slot (stable: a removed entry's slot stays empty), and
    those are the positions `getdents` gives.
  - A disk file's inode number is the server's. The personality gave its
    own, from a slot let go of once nothing has the file open and then
    reused, so musl's dynamic linker, which takes a library with the
    number of one it has loaded for that one, linked GIO against the
    wrong library.
  - `statfs` and `fstatfs` (the disk's free blocks and inodes, from the
    server), and `link` and `linkat`, refused with `EPERM`, as on FAT:
    fontconfig then locks its cache with a directory.
- GTK 3: `linux-test` installs it and the rest of what it links to, 31
  more packages (gdk-pixbuf and its image libraries, ATK and its bridge,
  D-Bus's, CUPS's with GnuTLS, epoxy, the X libraries GDK's X backend is
  built with), and XKB's data, which GDK makes its first keymap from. A
  program tcc links against it opens a window with a label through GDK's
  Wayland backend, on the personality's Wayland server, and sees the
  label drawn, on both ISAs (since typed into, below). On the way:
  - The Wayland server offers `wl_data_device_manager`, whose sources and
    devices are made and nothing more (GTK 3 binds a seat only once there
    is one; without a seat it took a keymap from nowhere and crashed),
    and `wl_output`, the 800x600 screen.
  - `fallocate` (mode 0: a memory file or a file made at least that long;
    GTK sets aside its buffers' memory so), and `getresuid` and
    `getresgid` (every id 0).
  - A process killed for a page it may have that could not be made says
    it ran out of memory, and how many pages it had.
  - gdk-pixbuf tells GTK's icons' type (PNG) by GIO's MIME database. The
    test wrote one of PNG alone, in the text files GIO reads when there
    is no cache (since the whole one, below).
- Memory bounded by RAM, not slots: the Linux personality's CSpace is in
  two levels (`cspace 20 10 16`: 2^20 slots, a root of 2^10 CNodes of
  2^10), the manager making the CNodes for the 2^16 slots its manifest
  names and leaving the rest empty. `cnode 65534` gives it a copy of its
  root, and it makes the others as a process needs them, from that
  process's memory, so they go with it. Each process has fixed slots, two
  for every page of its 256 MiB window (its frame, or a file's page, and
  the mirror's copy), and 4,096 for its address space and threads; a
  frame `munmap` gave back stays in the mirror and is moved to the next
  page made. The CNodes take some 2 MiB of the personality's memory, not
  8. `linux-test` has a program touch 96 MiB on both ISAs; one asking for
  128 MiB on the 1 GiB test machine now gets some 114 MiB before the
  RAM lent to the personality runs out. The manifest's `cspace` takes a
  third number, the bits of slots the manager makes CNodes for (up to
  18), and a two-level CSpace may be up to 32 bits.
- GTK on the screen and typed into: the GTK window now has a label, an
  entry and a button. Once it is drawn, `linux-test` checks a screenshot:
  the desktop around it, GTK's own shadow (black: the compositor copies,
  it does not blend), Adwaita's background, text in the title bar, label
  and button, and the entry white. Then the host clicks in the entry,
  types "hi" and clicks the button, and the program sees both, on both
  ISAs. On the way:
  - The Wayland server configures a toplevel again as `activated` when
    its window gets the keyboard focus, and without it when the focus
    goes, so GTK draws it as the active window.
  - GTK uses its own simple input method (`GTK_IM_MODULE`); left to pick
    one, its entry took the keys and inserted nothing.
- Longer file names on the disk: a directory entry is now 256 bytes (16 to
  a block), so a name may be 250 bytes, near Linux's 255 (it was 58; the
  superblock's magic is `SUPFS005`, and an older disk is formatted
  afresh). The 600-file directory of `fs-test` now takes 38 blocks of
  entries, through its indirect block. With it the GTK run builds
  shared-mime-info's whole database with its own `update-mime-database`
  in place of the PNG-only one: 851 types, a file each, names up to 65
  bytes, and a 147,932-byte cache GIO maps. On the way the personality
  answers `fsync` and `fdatasync` (nothing to do: a write to the disk is
  durable when the server answers it), and the session's first prompt may
  take 900 seconds, as unpacking, building and removing those files adds
  some 1,700 disk operations.
- A 1 GiB window per process, up from 256 MiB: room for a program to set
  aside large spans of address space, as browsers do, what it touches
  still costing a page and two slots each. The personality's CSpace is
  2^22 slots (`cspace 22 10 16`: a root of 2^12 CNodes of 2^10), each
  process's page slots 2^19; a process's address space has room for 127
  page tables (some 250 MiB touched), up from 63; and the personality's
  state, which holds every process's page bitmaps, is 2 MiB. `linux-test`
  has its big program, once its 96 MiB are freed, set aside 768 MiB
  with no access and touch the last 16 MiB of it, past 256 MiB, on both
  ISAs.
- Disks of up to 1 GiB, up from 128 MiB: the block bitmap is eight
  blocks, each covering a group of 32,768 blocks (format `SUPFS006`; an
  older disk is formatted afresh). A file's blocks come from the group its
  inode number picks, the lowest free first, and from the next group when
  that one is full, so a file's blocks lie together and files spread over
  the disk; a request may change every bitmap block (a big file removed),
  and the journal's room for one request grows to match. `fs-test` now
  runs on a 1 GiB disk under the same fault injection, and after the
  power cut blocks are in use in all eight groups, on both ISAs. This is
  for the browsers: Firefox's libxul alone is some 140 MB.
- A page cache for the disk's files: a library's code and read-only data,
  and a read-only `mmap` of a file (fonts, GIO's MIME cache), are shared
  pages read from the file once, on the first touch by any process, and
  mapped into every process that touches them after, instead of each
  process reading the whole library into pages of its own when it loads
  it. The cache's frames come from spare blocks it takes (up to eight, 32
  MiB); when it is full, or a process wants a spare block and none is
  free, its oldest block is given back whole and the processes' copies go
  with it, to be read again on their next touch. A write to a file, or
  truncating it, drops its pages from the cache. A process may map 384
  runs of shared pages, up from 48, and 96 libraries. In `linux-test` the
  glib program runs twice, and the run reads 2,577 pages into the cache
  and maps them 3,780 times on AArch64 (2,432 and 3,623 on x86-64).
- Linux processes may hold more than 256 MiB between them: the
  personality takes up to 192 spare blocks of 4 MiB (768 MiB, as far as
  RAM goes; some 560 MiB on the 1 GiB test machine), up from 64, in slots
  after the framebuffer's, and its address space has 4 MiB for page
  tables (`vspace 22`; an address space may now take up to 2^22 bytes,
  up from 2^20), enough to mirror them all. `linux-test`'s big program
  gives its 768 MiB back, forks, and has each process touch 144 MiB of
  its own while the other holds its 144: 288 MiB at once, on both ISAs.
  Past some 330 MiB the kernel's capability table runs out: it has a
  slot for each page of RAM, and each page of a Linux process takes two
  (its frame and the personality's copy).
- The kernel's capability table fills the block it is carved from: it is
  sized as before (a slot for each page of RAM, and 16,384 more) to pick
  the smallest power-of-two block that holds it, and then given as many
  slots as that block has room for, at 88 bytes each. On the 1 GiB test
  machine that is 380,208 slots in the same 32 MiB, up from 279,104 (and
  190,096 in 16 MiB on the 512 MiB ones, up from 139,840), with no more
  memory taken (self-test builds keep their small pool, which
  the self-test fills). `linux-test`'s two processes now hold 200 MiB
  each at once, 400 MiB in all, on both ISAs.
- A Linux process may touch nearly all of its 1 GiB window: its address
  space object, which pays up front for its page tables, is 2 MiB (511
  tables, each mapping 2 MiB), up from 512 KiB (127 tables, some 250 MiB).
  It comes from a spare block, as a process's own block is 1 MiB. In
  `linux-test`, once the big program's second process has exited, the
  first touches 200 MiB more and holds 400 MiB on its own, on both ISAs.
- The page cache holds up to 128 MiB (32 spare blocks), up from 32 MiB:
  room for what a browser's libraries are read for. It still gives its
  oldest block back whenever a process wants memory and none is free. In
  `linux-test` a program writes a 40 MiB file to the disk (in `/home`;
  `/tmp` is in memory) and two processes in turn map it and read every
  page; the second reads none from the file, so the run maps at least
  10,240 pages more than it reads (12,817 read and 24,260 mapped on
  AArch64, 12,671 and 24,102 on x86-64; with 32 MiB the second process
  would read every page again).
- Firefox runs: `linux-test` installs Firefox ESR 115 from Alpine's
  packages, with the eight libraries it adds to GTK's (NSS, NSPR, ICU,
  SQLite, libvpx, libstdc++, ALSA and dbus-glib), some 210 MB unpacked
  onto the disk, and runs `firefox-esr --version`, which loads libxul and
  prints `Mozilla Firefox 115.22.0esr`, on both ISAs. What it asked of the
  personality: `clock_getres` (every clock moves a tick at a time),
  `readahead` (a hint, taken as done) and `/proc/self/exe`, the program's
  path from the root, which `exec` records and Firefox finds its files
  by. Its libraries sit beside it, found through `LD_LIBRARY_PATH`.
- The filesystem holds 8,191 files and directories, up from 2,047: 128
  inode blocks, of which the superblock counts those that may hold inodes.
  Only those are read at mount, given buffers and walked by lookups; a
  new block is counted, on the disk, before the first inode goes into it.
  A disk with few files mounts as fast as before (a tick or two), so
  restarts under fault injection stay quick. Its memory is now 2 MiB
  (`memory 21`) for the buffers. The Linux test's disk is 1 GiB, the most
  the filesystem takes, made by setting the file's length. The test
  client tries a call up to 200 times while the server restarts, up from
  50, which a few of 600 creates ran out of in one x86-64 run of some
  2,400 kills.
- x86-64 programs on AArch64, through a binary translator: QEMU's user-mode
  emulator (Alpine's `qemu-x86_64`, a static AArch64 program) runs on the
  personality unmodified and translates x86-64 Linux programs as it goes.
  Its code buffer is written and run, which the kernel never allows of one
  page at once (it maps no page both writable and executable). So a span a
  program maps or `mprotect`s with `PROT_WRITE | PROT_EXEC` is marked, and
  each of its pages is writable until code in it is run, then executable
  until it is written again: a fault each way, the frame remapped. The
  program keeps the instruction cache in step, as it must on Linux. `mmap`
  now puts a mapping where it is asked to if there is room, as Linux does:
  QEMU reserves its guest's space that way. A regular file now reports an
  execute bit if it is an ELF image or a script, as tar would have left it
  (modes are not kept, and QEMU loads only a file with one). On AArch64
  `linux-test` fetches QEMU and Alpine's x86-64 static BusyBox onto the disk.
  QEMU then runs BusyBox's `uname -m`, which says `x86_64`, and its shell
  doing arithmetic. The guest's space starts at 16 MiB (`-B`): with no
  `/proc/self/maps`, QEMU cannot find a place for it itself. Proven under
  QEMU's AArch64 machine; the Arm laptop comes later.
- `exec` copies a program's arguments and environment to its stack a piece
  at a time. Before, one longer than 4 KiB (a long `sh -c` script) ran
  past the copy buffer and stopped the personality.
- Virtual machines, first step (Phase 3, `kernel/src/arch/aarch64/hyp.rs`,
  `user/vmm`): on AArch64 entered at EL2, the kernel keeps EL2 for guests
  and runs them at EL1 under stage-2 translation. Each CPU leaves EL2's
  vectors, a small stack and an identity map of the kernel's RAM (EL2's MMU
  on) before stepping down; the kernel itself stays at EL1. A guest space
  (`ObjectType::GuestSpace`) is stage-2 tables for 39-bit guest-physical
  addresses, built from the space's own memory like an address space's
  (`superior_objects::stage2`, tested on the host); frames mapped into it
  are the guest's RAM, writable and executable at once, cleaned to the point
  of coherency since the guest starts with its MMU off. A thread put in one
  is a vCPU: `ThreadConfigure` starts it at EL1 from reset, its general
  registers are its frame and its EL1 system registers are kept beside it.
  The scheduler runs a vCPU from the common exception exit by `hvc` to EL2,
  which swaps every EL1 register with the host's, turns stage 2 on with a
  VMID of the space's own and enters the guest; `hvc`, `smc`, `wfi`, an
  access to an unmapped address and any physical interrupt bring it back.
  An interrupt only takes the CPU away; anything else is a
  `FaultKind::GuestExit` call to the vCPU's fault handler, the VMM, with the
  syndrome and the guest-physical address, and its reply resumes the guest
  (`FaultReply::Emulate` steps past an emulated load with its value). The
  guest has the virtual timer; the host's deadline moves to EL2's timer
  while a guest runs, so a guest that never exits is still preempted. A
  vCPU's floating-point registers are kept like a foreign thread's. Entered
  at EL1, the kernel has no EL2 to give, and a guest space cannot be made.
- Virtual machines, a Linux guest (Phase 3, `kernel/src/arch/aarch64/hyp.rs`,
  `user/vmm`, `superior_objects::vdev`, `superior_objects::fdt`): the VMM
  boots Alpine's linux-virt kernel (6.1, pinned in xtask by its SHA-256,
  its gzipped Image inflated once on the host) in a guest of 128 MiB, to an
  initramfs whose init says hello and turns the machine off. Interrupts
  reach a guest through the GICv3's virtual CPU interface: a vCPU's four
  list registers, VMCR and active priorities are swapped with it, and at
  each entry the interrupts pended for it go into free list registers; its
  VMM pends one with `ThreadRegisters` `REGS_IRQ`, waking a vCPU asleep in
  `wfi` or kicking one running on another CPU. The guest's own virtual
  timer, its counter offset to start at 0 (`CNTVOFF_EL2`), is the kernel's
  to deliver: when it is due its PPI goes into a list register tied to the
  physical interrupt, which is kept active while the guest runs, so it does
  not fire again until the guest's EOI deactivates it, and the guest's view
  of its timer is never touched. A guest's `wfi` no longer reaches the VMM:
  the kernel puts the vCPU to sleep until its timer is due (to the next
  tick) or an interrupt is pended. A vCPU's MPIDR is its own (CPU 0 of its
  machine). The VMM maps the Component Manager's pages of two bundle files
  (`file` directives) straight into the guest, the Image where its header
  says, the initramfs near the end of RAM, writes a device tree (one CPU,
  PSCI over `hvc`, a GICv3, the architected timer, a PL011 and its clock)
  and fills the rest of RAM from spare memory. It emulates the
  distributor and redistributor (read back as written, enables tracked),
  the PL011 (transmitting at once; its transmit interrupt pended when its
  line rises, so the console's tty works, not only Linux's polled
  console), SGIs a guest sends itself (trapped `ICC_SGI1R_EL1`) and PSCI
  1.0. `cargo xtask vmm-test aarch64` checks Linux prints its version,
  finds the redistributor and its timer, starts at EL1, unpacks the
  initramfs and runs `/init`, whose `echo` comes out through the tty, then
  powers off (some 27,000 exits, five seconds of guest time), and that
  entered at EL1 the VMM is refused its guest space.
- Virtual machines, two vCPUs, virtio, and an Android guest (Phase 3,
  `user/vmm`, `superior_objects::vdev`, `boot/vmm-android.manifest`): a
  guest now has two vCPUs. The second is started by the guest with PSCI
  `CPU_ON`: the VMM makes another thread in the guest space, numbers it
  (`ThreadRegisters` `REGS_VCPU_ID`, its MPIDR's affinity 0) and gives it
  its own badged copy of the exit endpoint, so each exit says which vCPU
  it is from. All of a machine's vCPUs share one counter offset, taken
  when its guest space is made (with an offset per vCPU, Linux's two CPUs
  disagreed about the time by hours and its timers never came due). The
  emulated GIC has a redistributor per CPU, and an SGI written to
  `ICC_SGI1R_EL1` is pended on each vCPU in its target list (or all but
  the sender). Every guest page is also mapped into the VMM, for two
  virtio-mmio devices (version 2, split virtqueues, `vdev::VirtioMmio`): a
  block device on a third bundle file, `rootfs`, mapped writable into the
  VMM, and a console. A one-page `guest` file tells the VMM which guest it
  runs. `cargo xtask vmm-test aarch64` now boots Linux on both CPUs, to an
  initramfs that loads Alpine's virtio-mmio, virtio-blk and romfs modules,
  writes a sector past the root filesystem and reads it back (the VMM then
  finds it on its disk), mounts the romfs xtask writes on `/dev/vda` and
  switches to it, whose init speaks on `hvc0` and turns the machine off
  (some 32,000 exits, 800 SGIs, 1,000 disk requests). Then it boots
  Android 14's GKI kernel (6.1) with Android's generic ramdisk, both from
  AOSP's arm64 emulator system image on Google's SDK repository: xtask
  reads that zip's central directory by HTTP range and fetches only those
  two members (14 MB of 705 MB), each pinned by its SHA-256. On two vCPUs,
  Android's first-stage init starts, loads the image's virtio modules
  (virtio-mmio finds the VMM's devices), reads an fstab xtask puts before
  the ramdisk, mounts the system partition on `/dev/vda` (a small EROFS
  image xtask writes), makes it the root and runs its `/system/bin/init`,
  a BusyBox script standing in for Android's second stage, which says so
  and reboots, ending the run. Not yet: Android's own second stage (its
  system image is hundreds of megabytes, far more than the VMM's 128 MiB
  and its bundled disk hold, and wants dm-verity and SELinux), input to the
  guest's consoles, a network device, more than one vCPU on the console's
  interrupts (SPIs all go to vCPU 0), and VT-x on x86-64.
- Interrupt and exception entries clear the direction flag. User code may be
  interrupted mid-way through a backward copy, with the flag set; the kernel's own
  copies need it clear, and without the `cld` they ran backwards, wrecking saved
  registers. The Component Manager test checks it: the client and a spinner at the
  same priority both hold the flag set for 20 timer ticks, so every tick switches
  between them and each resumes from the registers the kernel saved.
- Static-pie user programs loaded into their own address spaces and relocated.
- Boot self-test: a server and a client in separate address spaces do 20,000
  call/reply round trips, and the kernel refuses four kinds of rights violations. A
  spinner at the client's priority, queued ahead of it, never makes a system call, so the
  client finishes only because the timer preempts it. The client also receives a
  capability in a reply, uses it, watches the server revoke it, and checks that ungranted
  or out-of-range transfers are refused. The client then sleeps on the timer
  notification with every other thread blocked, so the CPU idles and the timer wakes it.
  Self-test builds fail after 60 seconds instead of hanging. A hog at the top priority
  spins forever on a budget of 2 ticks in 10; without the budget nothing else runs and the
  test times out. The IPC server is passive, and the kernel checks that ticks were charged
  to its callers. The client gets 64 KiB of untyped memory and makes, uses, revokes and
  re-makes objects from it, down to filling the notification table. It maps frames,
  shares one through a read-only copy, and checks that revoking unmaps them and that
  reused memory comes back zeroed. The server doubles as the client's fault handler and
  emulates a faulting load, a store to a read-only page, `hlt` and `ud2`; the spinner
  ends by faulting with no handler and is stopped. The client creates a worker thread in
  its own address space, checks it ran with its copied capabilities and inherited fault
  handler, suspends and resumes it, then destroys it and refills the thread table. It makes a
  CNode, fills it with badged copies, runs a thread with it as its CSpace, and checks the
  CNode outlives the client's capability but not its last thread. It makes an address
  space, checks the refusals (writable and executable, a read-only copy mapped writable),
  runs its page-table pool dry, and revokes its memory under a thread using it, which
  then cannot run. Self-test kernels keep small tables (8 threads, endpoints and
  notifications, a 256-slot CNode pool) so filling them stays quick; normal kernels have
  32 of each, 32 address spaces and a 4096-slot pool.

Not yet: in the desktop shell zones beyond its built-in table; in the toolkit a clipboard larger than 32 bytes; a cursor plane on real GPUs, keyboard
layouts beyond US, UK, Dvorak and French, characters beyond Latin-1, dead keys and AltGr, a key
repeat rate apps can set, and surviving a client
that dies at the very moment its window is read (the compositor then faults and
is restarted, which its clients survive); in the mixer resampling (every stream
plays at the driver's rate), volume, formats other than 16-bit stereo and
recording; in the Linux Driver Environment drivers of a class other than network,
simple display and simple PCI sound (GPUs with command submission, so Mesa's Vulkan drivers, which
also need a POSIX environment; HDA, with its codec bus, and USB audio), sound capture,
MIDI and the AC'97 codecs, cursor planes and dirty-rectangle damage,
ethtool and the MII ioctls, firmware files, more than one interrupt or one
device per component (QEMU's later 8255x models append stale bytes to some of
e100's frames, so its test uses the 82557); legacy
interrupt lines shared by two functions, and their routing on machines other
than QEMU's q35 and `virt`; more than 16 PCI buses on AArch64, port ranges handed to drivers themselves (an I/O BAR access is a call to the bus server), hot-plug of bridges or behind bridges below bus 0, a hot-plug interrupt (the slots are polled) and word of it to drivers (one whose card went finds its calls refused), and
DMA for devices behind conventional bridges (they share a requester ID); Function
Level Reset is exercised only by the NVMe controller (QEMU's virtio devices on
these buses have none); more than one command per queue in the NVMe driver,
more than two commands in flight per disk in the AHCI driver, ATAPI
and port multipliers; in the xHCI driver isochronous and bulk endpoints, USB 3 streams,
hubs and more than one interrupter, and HID devices other than boot keyboards and pointing devices
(keyboards in the report protocol, game controllers, touch screens with several contacts,
devices with several interfaces of one kind); in the network server
a second IPv6 router or a DHCPv6 server to test against (QEMU's network has one router and hands out no addresses, so the IPv6 route table and the DHCPv6 address client are proved by host tests alone), DNSSEC, DNS answers over TCP of more than a page, IPv4 routes beyond one gateway; in suspend and resume, a sleep state on AArch64 (QEMU's `virt` machine has
no equivalent of S3, so it suspends to idle), wake sources beyond the RTC
alarm and the power button or a key (the network), S3 on real chipsets whose
firmware's resume path the kernel has not met, power
handling in the drivers and servers beyond storage and the network (the
display, input, audio), and a
timeout on a component that never answers `SUSPEND`; in verified boot the
firmware's part on x86-64 (a loader of its own that Secure Boot covers with the
kernel) and on real firmware, attestation (a quote over PCR 9 for a server to
check),
the boot bundle itself in A/B slots (it is built into the kernel image), a
system bundle's rollback floor in the TPM too (the boot bundle's is; the
system's is on the system disk), a boot record written atomically (two
copies), certificate chains and revocation for the update server (the updater
pins one key), apps that provide services, a package store on a
filesystem rather than fixed disk slots,
and a handled signal reaching a process
that spins without system calls (it is taken at the next one), and
fixed-address (non-PIE) Linux executables, which are linked at 4 MiB, where
the AArch64 kernel's identity map lives (the kernel needs moving to the high
half first), an app's right to the control
capability (today any component holding one may shut the machine down), and release keys kept off the build machine; the IDL describing interfaces other than the bus server's; escalating a component
given up on to a supervisor above it (today the
manager is the only one), memory budgets from a policy service (Phase 3), sizing the Memory Server's CSpace
from the RAM it gets (its manifest names the size, 2^17 slots on the test machines), page tables for boot processes paid for from user memory,
multi-level CSpaces, the first call's capability forwarded by a lazy-start watcher, per-CPU kernel locks (one lock covers all kernel work
today), device interrupts spread over CPUs, an IPC benchmark on bare
metal.

The architectural specification lives in the Superior OS Architectural Specification doc:
https://claude.ai/artifact/QKJS8qH5Dfbjzn58RStq1j

## Layout

| Path | What it is |
| --- | --- |
| `kernel/` | The microkernel (`no_std`, targets `x86_64-unknown-none` and `aarch64-unknown-none-softfloat`) |
| `kernel/src/arch/` | Per-ISA code: boot, starting the other CPUs, exceptions and system call entry, page tables, interrupts, timer, console (`x86_64/`, `aarch64/`) |
| `kernel/src/smp.rs` | What CPUs share outside the kernel lock: kicks and address-space shootdowns |
| `crates/sys/` | User-side system call wrappers for both ISAs (one ABI by register position), and the seL4 runtime (`src/sel4.rs`) |
| `crates/inet/` | Protocol pieces of the network server, unit-tested on the host: IP fragment reassembly, checksums over both families, and TCP |
| `crates/objects/` | Pure kernel logic, unit-tested on the host: capabilities and CNodes, untyped memory, the IPC and scheduling state machine, the syscall ABI, an ELF reader, the boot bundle and manifest formats |
| `user/pingpong/` | Boot self-test program (IPC server, client and spinner) |
| `user/cm/` | The Component Manager: the root task, which starts every component from the boot manifest |
| `user/shell/` | The boot shell and COM1 driver, started as a component |
| `crates/driver/` | The Driver SDK: PCI access through the bus server, MMIO, DMA pages, virtqueues, DMA buffer pools, an executor |
| `crates/idl/` | The IDL compiler: interface descriptions to Rust |
| `interfaces/` | Interface descriptions (`pci.idl`, the PCI bus server's; `display.idl`; `window.idl`; `audio.idl`) |
| `crates/lde/` | The Linux Driver Environment: Linux's kernel API for hosted drivers (`include/`, `c/lde.c`, `c/lde-net.c`, `c/lde-drm.c`, `c/lde-snd.c`) and its host (`src/lib.rs`, `src/net.rs`, `src/display.rs`, `src/sound.rs`) |
| `user/lde-8139cp/` | Linux's 8139cp network driver, unmodified, in the Linux Driver Environment |
| `user/lde-e100/` | Linux's e100 network driver, likewise |
| `user/lde-bochs/` | Linux's bochs DRM display driver, likewise |
| `user/lde-es1370/` | Linux's ES1370 sound driver, likewise |
| `user/compositor/` | The display server: windows from every client over the desktop |
| `crates/toolkit/` | The UI toolkit: a bitmap font, drawing, labels, buttons, text fields (with selection) and scrolling lists, in a column of lines or a row |
| `user/greeter/` | The first toolkit app: asks for a name and greets it |
| `user/list/` | A toolkit app that keeps a list: lines, a scrolling list and text selection |
| `user/notes/` | A toolkit app for notes: lines of text in a text area |
| `user/panel/` | The desktop shell's panel: launchers and a button for each window |
| `user/mixer/` | The sound server: every client's stream mixed through the sound driver |
| `user/pcibus/` | The PCI bus server |
| `user/memserver/` | The Memory Server |
| `user/fs/` | The filesystem server |
| `user/virtio-blk/` | The virtio block driver |
| `user/virtio-gpu/` | The virtio GPU driver (2D, with a cursor plane) |
| `user/nvme/` | The NVMe class driver |
| `user/ahci/` | The AHCI (SATA) class driver |
| `user/virtio-net/` | The virtio network driver |
| `user/net/` | The network server |
| `user/dns/` | The DNS resolver |
| `user/xhci/` | The xHCI (USB) host controller driver |
| `user/hid/` | The USB HID keyboard, mouse and tablet driver |
| `user/linux/` | The Linux personality: runs unmodified Linux programs |
| `user/echo/`, `user/counter/`, `user/testclient/` | Test components for the Component Manager, supervision and drivers |
| `boot/` | Component manifests: `shell.manifest` (normal boot), `test.manifest` (`cm-test`), `supervise.manifest` (`supervise-test`) , `drivers.manifest` (`drivers-test`) , `memory.manifest` (`memory-test`), `reboot.manifest` (`reboot-test`), `fs.manifest` and `fs-verify.manifest` (`fs-test`), `net.manifest` (`net-test`), `tcp.manifest` (`tcp-test`), `keyboard.manifest` (`keyboard-test`), `display.manifest` (`display-test`), `desktop.manifest` (`desktop-test`), `input.manifest` (`input-test`), `windows.manifest` (`windows-test`), `toolkit.manifest` (`toolkit-test`), `panel.manifest` (`panel-test`), `resize.manifest` (`resize-test`), `widgets.manifest` (`widgets-test`), `notes.manifest` (`notes-test`), `audio.manifest` (`audio-test`), `suspend.manifest` (`suspend-test`), `linux.manifest` and `linux-verify.manifest` (`linux-test`) |
| `sel4/` | Docker build of seL4 and rust-sel4's kernel loader, for running the shell on seL4 |
| `tpm/` | Docker image with QEMU, swtpm and Secure Boot tools, for the TPM and Secure Boot tests |
| `xtask/` | Build driver: user program, kernel, disk image, QEMU boot |

## Building

Needs Rust (the pinned nightly in `rust-toolchain.toml` installs itself) and QEMU.

```bash
cargo xtask test           # host tests, model check, simulation; on both ISAs the boot self-tests, the Component Manager, supervision, driver, Memory Server and filesystem tests (the disk tests on all three disk drivers), the network, display, desktop, input, TCP and USB keyboard tests and a shell session; then the shell on seL4
cargo xtask cm-test        # just the Component Manager test (add aarch64 for that ISA)
cargo xtask supervise-test # just the supervision test (add aarch64 for that ISA)
cargo xtask drivers-test   # just the driver framework test (add aarch64 for that ISA)
cargo xtask memory-test    # just the Memory Server test (add aarch64 for that ISA)
cargo xtask reboot-test    # just the fast reboot test (add aarch64 for that ISA)
cargo xtask fs-test        # just the filesystem test, two boots (add aarch64 for that ISA)
cargo xtask nvme-test      # the driver and filesystem tests on an NVMe disk (add aarch64 for that ISA)
cargo xtask ahci-test      # the same on a SATA disk behind AHCI (add aarch64 for that ISA)
cargo xtask net-test       # just the network test (add aarch64 for that ISA)
cargo xtask lde-test       # the network test over Linux's 8139cp driver (needs Docker; fetches the driver from kernel.org the first time)
cargo xtask lde-e100-test  # the same over Linux's e100 driver
cargo xtask display-test   # Linux's bochs display driver: two pictures, checked pixel by pixel from QEMU screenshots
cargo xtask desktop-test   # the compositor: two clients' windows through restarts, five screenshots checked pixel by pixel
cargo xtask panel-test     # the desktop shell: apps launched from its menu, activated, minimised and restored, closed and launched again, its clock, its keyboard layout menu, ten screenshots checked
cargo xtask resize-test    # a resizable window: its frame dragged out and in past its least size, a long name scrolled in its field, its top-left corner dragged out, seven screenshots checked
cargo xtask widgets-test   # the List app: a list chosen in, scrolled by keys, wheel and scroll bar, text selected, cut and pasted, seven screenshots checked
cargo xtask notes-test     # the Notes app: lines typed, joined, split and scrolled in a text area, two cut and pasted, a line wrapped, seven screenshots checked
cargo xtask toolkit-test   # the greeter on the toolkit: a field typed in and edited at its cursor, a button clicked, closed, five screenshots checked against the toolkit drawn on the host
cargo xtask windows-test   # translucent and decorated windows: a blend, a drag by the title bar, a close box, three screenshots checked, a window moved under a still pointer
cargo xtask input-test     # the compositor's pointer, focus, keys and wheel from a USB mouse, tablet and keyboard, seven screenshots checked
cargo xtask audio-test     # Linux's ES1370 driver and the mixer: two clients' sounds through restarts, every recorded sample checked
cargo xtask tcp-test       # just the TCP test (add aarch64 for that ISA)
cargo xtask keyboard-test  # just the USB keyboard test (add aarch64 for that ISA)
cargo xtask hotplug-test   # just the PCI hot-plug test (add aarch64 for that ISA)
cargo xtask suspend-test   # suspend to RAM (S3) twice around the virtio-blk driver, woken by the RTC alarm then a key, reading the disk after each (aarch64: to idle)
cargo xtask verified-boot-test  # a signed boot bundle verified and measured; changed, foreign-key, unsigned and old ones refused
cargo xtask tpm-test       # in Docker (QEMU + swtpm): PCR 9 measured, the TPM's rollback counter raised, then an older bundle refused
cargo xtask secure-boot-test aarch64  # in Docker and QEMU: the db-signed loader boots under Secure Boot; foreign, changed, unsigned ones refused
cargo xtask ab-test        # A/B system slots: an update staged, tried, fallen back from, confirmed; rollbacks refused
cargo xtask packages-test  # signed app packages: bad ones refused, the app installed, kept across boots, uninstalled
cargo xtask linux-test     # the Linux personality runs Alpine's BusyBox and pigz, unmodified: the shell, signals, threads, /home on disk
cargo xtask run            # boot the shell in QEMU (x86-64), its console on this terminal
cargo xtask run aarch64    # the same on QEMU's AArch64 virt machine
cargo xtask console-test   # the kernel's log on the boot framebuffer, from a BIOS and from UEFI, checked by screenshot
cargo xtask console-image  # a USB-stick image whose shell is a console on the screen and the PS/2 keyboard
cargo xtask console-shell-test  # type on QEMU's PS/2 keyboard; the screen console checked pixel by pixel
cargo xtask uefi-test      # x86-64 booted by UEFI firmware (OVMF): the shell session and the driver test
cargo xtask uefi-test aarch64  # AArch64 booted by UEFI firmware (edk2) through loader/, from its device tree and from ACPI: the shell session and the driver test
cargo xtask el2-test       # AArch64 entered at EL2, from -kernel and from UEFI firmware: the shell session (and the driver test)
cargo xtask assist-test       # the assistant stages a copy of a lent folder, changing nothing of the lender's, who previews it and takes or leaves it
cargo xtask card-test         # the assistant's card: the host allows the lending, keeps, undoes and discards, by clicking; every pixel checked
cargo xtask record-test       # a window on Sentinel's record: pages turned by clicking; every pixel checked
cargo xtask cow-test          # files cloned from a lent folder share blocks until written (copy on write), across a server restart, leaking none
cargo xtask sched-test        # the Scheduler Policy Service changes a governed component's CPU share, within the manager's limits
cargo xtask hello-test        # the example of docs/sdk.md: a service and its client
cargo xtask lease-test        # one component lends a folder to another: read-only, until a time, ended at will; nothing else of the filesystem is reachable through it
cargo xtask vmm-test aarch64  # Linux on 2 vCPUs in a guest under the kernel's EL2, its root filesystem on a virtio disk; then Android's GKI kernel through its first-stage init to a stand-in system partition's init (fetches Alpine's linux-virt and two members of AOSP's emulator image the first time); at EL1 no guest space
cargo xtask layout-test    # AArch64 with ECAM moved above 256 GiB (highmem=on): the driver test from the device tree and from ACPI
cargo xtask idl    # generate Rust from the interface descriptions in interfaces/
cargo xtask image  # just build target/superior.img
cargo xtask bench  # IPC timing under WHPX or KVM, checked against seL4's figures
cargo xtask sel4-test      # the shell session on seL4 (needs Docker the first time)
```

QEMU is found via `$QEMU` (or `$QEMU_AARCH64`), then `C:\Program Files\qemu`, then `PATH`.

## Roadmap

| Phase | Months | Focus |
| --- | --- | --- |
| P0 | 0 to 6 | Foundations: bootloader, kernel core, QEMU bring-up |
| P1 | 5 to 15 | Core runtime, supervision, driver framework, class drivers |
| P2 | 12 to 24 | Graphics, UX, audio, Wi-Fi, verified boot, A/B updates |
| P3 | 18 to 30 | Compatibility: Linux and Windows personalities, micro-VMs, translation |
| P4 | 24 to 34 | Scheduling intelligence, Sentinel, proofs, hardening |
| P5 | 30 to 36 | Developer Preview readiness |
