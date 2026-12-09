# Acer Aspire 4830TG: hardware certification entry

Status: **partly certified (console)**. This is the first entry of the
hardware certification list. The machine is the x86 reference laptop, and
it is also the Windows build PC.

## Machine

| Part | What it is | Driver in Superior |
|---|---|---|
| CPU | Intel Core i5-2450M (Sandy Bridge): 2 cores, 4 threads | kernel (SMP, 4 CPUs online) |
| Chipset | Intel HM65 | — |
| IOMMU | none: HM65 has no VT-d, and there is no DMAR table | no DMA drivers, except in the `insecure-dma` images |
| Firmware | legacy BIOS (no UEFI Secure Boot) | BIOS boot image |
| TPM | none | — |
| Keyboard | PS/2 (built in) | shell, on ISA IRQ 1 (I/O APIC GSI 1) |
| Screen | Intel HD 3000, plus an NVIDIA GT 540M (Optimus) | boot framebuffer only |
| Storage | Intel AHCI 8086:1c03, with **Windows on the disk** | not run here: see below |
| Ethernet | Atheros AR8151 1969:1083 (Linux `atl1c`) | none yet: needs DMA |
| Wi-Fi | Broadcom BCM4313 14e4:4358 (Linux `brcmsmac`) | none yet: needs DMA |
| USB 3 | Renesas µPD720200 | `xhci`, in the `insecure-usb` image only |
| USB debug | the xHCI has no DbC | — |
| RNG | no RDRAND | entropy comes from cycle-counter jitter |
| Battery | none detected | — |

## Results

| What | Result | How to check |
|---|---|---|
| Boots from USB (BIOS) | yes | `cargo xtask console-image`, written with Rufus |
| ACPI tables | read: MADT lists 8 CPUs and 4 are enabled; `_PRT` gives 36 routes | `log ACPI` |
| Keyboard interrupt | yes: IRQ 1 → GSI 1; the shell sleeps until a key is pressed | `log PS/2` |
| IPC round trip | median 1,656 cycles at first (2,080 before the fast path); 2026-11-20: median 1,792, p99 1,808, max 4,308, min 1,760 | `ipc 100000` |
| Timer wake-up jitter | 2026-11-20, 1,000 ticks: p50 0.0 µs, p99 0.1 µs, max 2,209 µs (one wake 2.2 ms early, none late by more than 0.1 µs); the cycle counter runs at 2,493 MHz | `latency 1000` |
| S3 sleep | `\_S3_` found (SLP_TYP 5, PM1a control at 0x404, FACS at 0x96f6d000). **Open: sleeps, never wakes.** The laptop sleeps. On wake the BIOS jumps back to Superior's wake entry, which beeps, but nothing after it is seen: the screen stays dark and the keyboard does nothing. `_PTS` was decoded and is not the cause. See [docs/issues/acer-s3-wake.md](../issues/acer-s3-wake.md) | `suspend 10`, then `log power` |
| Reboot / power off | yes | `reboot`, `shutdown` |
| DMA without an IOMMU | not tried yet | the `insecure-usb` image, below |

## Not run on this machine, and why

- **Storage, filesystem, A/B, update and package images.** These format the
  first disk they find. On this laptop that disk is the Windows drive with
  the code on it. Run them only with a spare disk in place of that drive.
- **Verified boot with a TPM or Secure Boot.** The laptop has neither.
- **Battery life.** No battery is detected.
- **The x86-64 translator.** It needs an Arm machine.

## Development-only: the insecure-DMA images

Superior refuses bus mastering to any device that no IOMMU confines. On
this laptop that rules out every DMA driver. `cargo xtask insecure-usb-image`
builds a kernel with the `insecure-dma` feature. On a machine with no VT-d,
that kernel lets the PCI bus server enable bus mastering without
translation, so a driver's device can read and write **all** memory. The
kernel logs `!!! INSECURE DMA` three times, and the shell repeats the
warning after it clears the screen, on every boot. The image is named
`superior-insecure-usb-INSECURE-DMA.img`. The feature is never on in any
other image.

That image adds the PCI bus server and the xHCI driver, and no disk
driver. `cargo xtask insecure-usb-test` checks it under QEMU with no
IOMMU. On the laptop, put a USB device in the blue USB 3 port, then run
`log xhci`. Next on this path: the Atheros Ethernet (`atl1c`, through the
Linux Driver Environment), then the Broadcom Wi-Fi.
