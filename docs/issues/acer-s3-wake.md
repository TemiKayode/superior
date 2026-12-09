# Acer Aspire 4830TG: S3 sleeps but never wakes

Status: open. To be filed on GitHub.

On the Acer Aspire 4830TG (Intel HM65, legacy BIOS, see `docs/hardware/acer-aspire-4830tg.md`), `suspend 10` puts the laptop to sleep, but it never comes back: the power light returns, the screen stays dark and the keyboard does nothing. QEMU's `cargo xtask suspend-test` passes throughout, on both the RTC alarm and a key.

Branch: `acer-s3-wake-insecure-usb` (latest `896b81e`).

## What the firmware gives

- `\_S3_`: SLP_TYP 5; PM1a control at port 0x404; FACS at 0x96f6d000.
- `_PTS`, decoded from `log _PTS` (120 bytes): for S3 it only writes debug codes (`P8XH`, `Store(0xD5, P80H)`), waits 15 ms (`Sleep(0x0F)`), and calls `\_SB.PCI0.GFX0.GLID(3)`. Only the S4 branch calls the BIOS (`OSMI(0x81)`). So skipping `_PTS` is not why the wake fails.

## What is known, from beeps (the screen is dark)

- **Going down:** the kernel reaches the sleep command (its beep sounds), then the screen and keyboard go dead and the laptop sleeps.
- **Waking:** when the power light comes back, the beep at the start of the wake code sounds. That beep (220 Hz) uses no memory and no stack, and runs the same as 16- or 32-bit code. So the BIOS does resume and jumps to the FACS waking vector.
- **After that,** nothing has been seen: no Caps Lock light, no later beep that could be told apart, no screen.

## Tried so far

1. The chipset is switched into ACPI mode (SMI_CMD / ACPI_ENABLE) before sleeping (`9fb8dbd`).
2. Beeps and keyboard lights as wake checkpoints (`ac25ed5`, `8b7853a`, `7cfcff9`, `79394a9`).
3. The start-up page moved from 0x1000 (inside the low 64 KiB that BIOSes clobber on resume) to the highest usable page below the EBDA (`d2fd873`).
4. The wake has its own entry point:
   - a beep before any memory access;
   - then, as Linux's `wakeup_asm.S` does, it detects 16- vs 32-bit decoding, loads a small GDT, goes through 16-bit protected mode so every segment cache is reloaded, and returns to real mode on the page's own segment;
   - ESP is set whole.

   (`48646f7`, `5fff226`, `8ad1a0b`.)
5. Beeps can now be counted, each after a pause (`896b81e`). On wake: 1 = wake entry, 2 = segments repaired, 3 = video BIOS back, 4 = back in the kernel. The result reported was "still the same"; the count has not been confirmed in a quiet room.

## Next ideas

- **Breadcrumbs that outlive a forced power-off:** write each wake step to a spare CMOS byte, and print it at the next boot. Ears and a noisy phone video are not reliable.
- Compare the rest of the path with Linux's resume:
  - `wakeup_asm.S`: EFLAGS, CR4, MTRR and PAT state before paging is turned on;
  - Linux's own S3 resume: microcode, and the order in which the IDT and GDT are reloaded.
- Check what a BIOS wake leaves in the PIC, PIT and LAPIC before the kernel turns interrupts back on.
