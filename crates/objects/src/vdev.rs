//! The devices a VMM emulates for its guest, as pure state machines: each
//! guest access that stage 2 does not map arrives as an exit, which the VMM
//! hands to a model here by its offset in the device. What the models
//! give back (a byte to print, an interrupt line's level) the VMM acts on.
//!
//! - [`Pl011`]: an Arm PL011 UART, as QEMU `virt` has one, for the guest's
//!   console. It transmits at once (the transmit FIFO is always empty, so
//!   its transmit interrupt is raised whenever unmasked) and never
//!   receives.
//! - [`Gic`]: a GICv3's distributor and one redistributor: the registers
//!   Linux's driver reads and writes as it starts, and which interrupts
//!   the guest has enabled. The CPU interface is the hardware's own,
//!   virtualised by the kernel (list registers), so no model of it here.
//! - [`psci`]: PSCI 1.0's answers over `hvc`, for one CPU.

/// A PL011's registers, by offset.
pub mod pl011 {
    pub const SIZE: u64 = 0x1000;
    pub const DR: u64 = 0x00;
    pub const FR: u64 = 0x18;
    pub const IMSC: u64 = 0x38;
    pub const RIS: u64 = 0x3c;
    pub const MIS: u64 = 0x40;
    pub const ICR: u64 = 0x44;
    /// Flags: receive FIFO empty, transmit FIFO empty (never full, never
    /// busy).
    pub const FR_IDLE: u32 = 1 << 4 | 1 << 7;
    /// The transmit interrupt.
    pub const TX: u32 = 1 << 5;
    /// PrimeCell identification (`0xfe0`-`0xffc`): part 0x011, Arm,
    /// revision 3; and the PrimeCell ID 0xb105f00d.
    pub const ID: [u32; 8] = [0x11, 0x10, 0x34, 0x00, 0x0d, 0xf0, 0x05, 0xb1];
}

/// The UART: what the guest last wrote to each of its control registers,
/// read back as written.
pub struct Pl011 {
    regs: [u32; 0x50 / 4],
}

impl Default for Pl011 {
    fn default() -> Self {
        Pl011 { regs: [0; 0x50 / 4] }
    }
}

impl Pl011 {
    /// The raw interrupt status: transmit (its FIFO is always empty).
    fn ris(&self) -> u32 {
        pl011::TX
    }

    pub fn read(&self, off: u64) -> u32 {
        match off {
            pl011::DR => 0,
            pl011::FR => pl011::FR_IDLE,
            pl011::RIS => self.ris(),
            pl011::MIS => self.ris() & self.regs[(pl011::IMSC / 4) as usize],
            0xfe0..=0xffc => pl011::ID[((off - 0xfe0) / 4) as usize],
            o if o < 0x50 => self.regs[(o / 4) as usize],
            _ => 0,
        }
    }

    /// A write: the byte transmitted, if it was one.
    pub fn write(&mut self, off: u64, v: u32) -> Option<u8> {
        match off {
            pl011::DR => return Some(v as u8),
            pl011::FR | pl011::RIS | pl011::MIS | pl011::ICR => {}
            o if o < 0x50 => self.regs[(o / 4) as usize] = v,
            _ => {}
        }
        None
    }

    /// Whether its interrupt line is high: an unmasked interrupt raised.
    pub fn irq(&self) -> bool {
        self.read(pl011::MIS) != 0
    }
}

/// The distributor's and redistributor's registers, by offset.
pub mod gic {
    pub const DIST_SIZE: u64 = 0x1_0000;
    /// One redistributor: its RD frame, then its SGI frame.
    pub const REDIST_SIZE: u64 = 0x2_0000;
    pub const SGI_FRAME: u64 = 0x1_0000;
    pub const CTLR: u64 = 0x0;
    pub const TYPER: u64 = 0x4;
    pub const IIDR: u64 = 0x8;
    pub const ISENABLER: u64 = 0x100;
    pub const ICENABLER: u64 = 0x180;
    pub const ISPENDR: u64 = 0x200;
    pub const ICACTIVER_END: u64 = 0x400;
    pub const PIDR2: u64 = 0xffe8;
    pub const GICR_TYPER: u64 = 0x8;
    pub const GICR_WAKER: u64 = 0x14;
    /// GICD_CTLR: register write pending (never), and security disabled
    /// (one security state, as QEMU `virt` without `secure=on`).
    pub const CTLR_RWP: u32 = 1 << 31;
    pub const CTLR_DS: u32 = 1 << 6;
    /// Interrupt IDs: SGIs and PPIs, then 32 SPIs (GICD_TYPER's
    /// ITLinesNumber 1), with 10 ID bits.
    pub const IDS: u32 = 64;
    pub const TYPER_VALUE: u32 = 9 << 19 | (IDS / 32 - 1);
    /// GICR_TYPER: the last redistributor, of the CPU with affinity 0.
    pub const GICR_TYPER_LAST: u64 = 1 << 4;
    /// The architecture revision in PIDR2: GICv3.
    pub const PIDR2_V3: u32 = 0x30;
}

/// The GIC as the guest sees it, past its CPU interface: register files
/// for the distributor's and the SGI frame's first 4 KiB (read back as
/// written: groups, priorities, configurations), and which interrupts are
/// enabled.
pub struct Gic {
    dist: [u32; 1024],
    sgi: [u32; 1024],
    enabled: u64,
}

impl Default for Gic {
    fn default() -> Self {
        Gic { dist: [0; 1024], sgi: [0; 1024], enabled: 0 }
    }
}

impl Gic {
    /// Whether the guest has enabled interrupt `id`.
    pub fn enabled(&self, id: u32) -> bool {
        id < gic::IDS && self.enabled & 1 << id != 0
    }

    /// Enables (`ISENABLER`) or disables (`ICENABLER`) the 32 interrupts
    /// from `base` that `bits` names.
    fn enable(&mut self, base: u32, bits: u32, on: bool) {
        if base >= gic::IDS {
            return;
        }
        let mask = (bits as u64) << base;
        if on {
            self.enabled |= mask;
        } else {
            self.enabled &= !mask;
        }
    }

    /// A 32-bit distributor register.
    fn dist_read32(&self, off: u64) -> u32 {
        match off {
            gic::CTLR => (self.dist[0] & !gic::CTLR_RWP) | gic::CTLR_DS,
            gic::TYPER => gic::TYPER_VALUE,
            gic::IIDR => 0,
            gic::PIDR2 => gic::PIDR2_V3,
            0x100..0x200 => {
                let base = ((off & 0x7f) / 4 * 32) as u32;
                if base < gic::IDS { (self.enabled >> base) as u32 } else { 0 }
            }
            0x200..gic::ICACTIVER_END => 0,
            o if o < 0x1000 => self.dist[(o / 4) as usize],
            _ => 0,
        }
    }

    fn dist_write32(&mut self, off: u64, v: u32) {
        match off {
            gic::ISENABLER..gic::ICENABLER => self.enable(((off - gic::ISENABLER) / 4 * 32) as u32, v, true),
            gic::ICENABLER..gic::ISPENDR => self.enable(((off - gic::ICENABLER) / 4 * 32) as u32, v, false),
            gic::TYPER | gic::IIDR | gic::ISPENDR..gic::ICACTIVER_END => {}
            o if o < 0x1000 => self.dist[(o / 4) as usize] = v,
            _ => {}
        }
    }

    /// A 32-bit redistributor register (RD frame, then SGI frame).
    fn redist_read32(&self, off: u64) -> u32 {
        match off {
            gic::GICR_TYPER => gic::GICR_TYPER_LAST as u32,
            0xc => 0,
            gic::GICR_WAKER => 0,
            gic::PIDR2 => gic::PIDR2_V3,
            o if o >= gic::SGI_FRAME => match o - gic::SGI_FRAME {
                0x100 | 0x180 => self.enabled as u32,
                0x200..gic::ICACTIVER_END => 0,
                s if s < 0x1000 => self.sgi[(s / 4) as usize],
                _ => 0,
            },
            gic::PIDR2.. => 0,
            _ => 0,
        }
    }

    fn redist_write32(&mut self, off: u64, v: u32) {
        if off < gic::SGI_FRAME {
            return;
        }
        match off - gic::SGI_FRAME {
            0x100 => self.enable(0, v, true),
            0x180 => self.enable(0, v, false),
            0x200..gic::ICACTIVER_END => {}
            s if s < 0x1000 => self.sgi[(s / 4) as usize] = v,
            _ => {}
        }
    }

    /// An access of `size` bytes (4, or 8 as two 4-byte halves) at `off`
    /// in the distributor.
    pub fn dist_read(&self, off: u64, size: u8) -> u64 {
        wide_read(off, size, |o| self.dist_read32(o))
    }

    pub fn dist_write(&mut self, off: u64, size: u8, v: u64) {
        self.dist_write32(off & !3, v as u32);
        if size == 8 {
            self.dist_write32((off & !3) + 4, (v >> 32) as u32);
        }
    }

    pub fn redist_read(&self, off: u64, size: u8) -> u64 {
        wide_read(off, size, |o| self.redist_read32(o))
    }

    pub fn redist_write(&mut self, off: u64, size: u8, v: u64) {
        self.redist_write32(off & !3, v as u32);
        if size == 8 {
            self.redist_write32((off & !3) + 4, (v >> 32) as u32);
        }
    }
}

/// A read of `size` bytes at `off` from 32-bit registers: the bytes of the
/// word it falls in, or two words for 8.
fn wide_read(off: u64, size: u8, read32: impl Fn(u64) -> u32) -> u64 {
    let lo = read32(off & !3) as u64;
    match size {
        8 => lo | (read32((off & !3) + 4) as u64) << 32,
        4 => lo,
        n => (lo >> (8 * (off & 3))) & ((1u64 << (8 * n as u64)) - 1),
    }
}

/// PSCI over `hvc` (SMC calling convention, function ID in `w0`).
pub mod psci {
    pub const VERSION: u32 = 0x8400_0000;
    pub const CPU_OFF: u32 = 0x8400_0002;
    pub const MIGRATE_INFO_TYPE: u32 = 0x8400_0006;
    pub const SYSTEM_OFF: u32 = 0x8400_0008;
    pub const SYSTEM_RESET: u32 = 0x8400_0009;
    pub const FEATURES: u32 = 0x8400_000a;
    /// Version 1.0.
    pub const V1_0: u64 = 0x1_0000;
    pub const NOT_SUPPORTED: u64 = -1i64 as u64;
    /// MIGRATE_INFO_TYPE: no Trusted OS to migrate.
    pub const NO_TRUSTED_OS: u64 = 2;

    /// What the guest's call asks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Call {
        /// Return this in `x0` and go on.
        Answer(u64),
        /// Turn the machine off.
        Off,
        /// Reset it.
        Reset,
        /// Stop this CPU (its last: the same as off).
        CpuOff,
    }

    /// The answer to function `fid` with argument `x1`.
    pub fn call(fid: u64, x1: u64) -> Call {
        match fid as u32 {
            VERSION => Call::Answer(V1_0),
            MIGRATE_INFO_TYPE => Call::Answer(NO_TRUSTED_OS),
            SYSTEM_OFF => Call::Off,
            SYSTEM_RESET => Call::Reset,
            CPU_OFF => Call::CpuOff,
            FEATURES => Call::Answer(match x1 as u32 {
                VERSION | CPU_OFF | MIGRATE_INFO_TYPE | SYSTEM_OFF | SYSTEM_RESET | FEATURES => 0,
                _ => NOT_SUPPORTED,
            }),
            _ => Call::Answer(NOT_SUPPORTED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uart_transmits_and_raises_tx_when_unmasked() {
        let mut u = Pl011::default();
        assert_eq!(u.read(pl011::FR), pl011::FR_IDLE);
        assert_eq!(u.write(pl011::DR, b'L' as u32), Some(b'L'));
        assert!(!u.irq());
        assert_eq!(u.write(pl011::IMSC, pl011::TX | 1 << 4), None);
        assert!(u.irq());
        assert_eq!(u.read(pl011::IMSC), pl011::TX | 1 << 4);
        assert_eq!(u.read(pl011::MIS), pl011::TX);
        u.write(pl011::IMSC, 1 << 4);
        assert!(!u.irq());
        // Control registers read back; the identification is a PL011's.
        u.write(0x30, 0x301);
        assert_eq!(u.read(0x30), 0x301);
        assert_eq!(u.read(0xfe0), 0x11);
        assert_eq!(u.read(0xffc), 0xb1);
    }

    #[test]
    fn the_gic_says_v3_and_tracks_enables() {
        let mut g = Gic::default();
        assert_eq!(g.dist_read(gic::PIDR2, 4) as u32 & 0xf0, 0x30);
        assert_eq!(g.redist_read(gic::PIDR2, 4) as u32 & 0xf0, 0x30);
        assert_eq!((g.dist_read(gic::TYPER, 4) as u32 & 0x1f) + 1, 2);
        // GICR_TYPER read whole: last, affinity 0.
        assert_eq!(g.redist_read(gic::GICR_TYPER, 8), gic::GICR_TYPER_LAST);
        // An SPI enabled at the distributor, a PPI at the SGI frame.
        g.dist_write(gic::ISENABLER + 4, 4, 1 << 1);
        assert!(g.enabled(33));
        g.redist_write(gic::SGI_FRAME + 0x100, 4, 1 << 27);
        assert!(g.enabled(27) && g.enabled(33));
        assert_eq!(g.dist_read(gic::ICENABLER + 4, 4), 1 << 1);
        g.dist_write(gic::ICENABLER + 4, 4, 1 << 1);
        assert!(!g.enabled(33) && g.enabled(27));
        // CTLR reads back, never write-pending, security disabled.
        g.dist_write(gic::CTLR, 4, 0x12 | gic::CTLR_RWP as u64);
        assert_eq!(g.dist_read(gic::CTLR, 4) as u32, 0x12 | gic::CTLR_DS);
        // Configurations read back (Linux checks), a byte at a time too.
        g.dist_write(0xc08, 4, 0x8);
        assert_eq!(g.dist_read(0xc08, 4), 0x8);
        g.dist_write(0x420, 4, 0xa0a0_a0a0);
        assert_eq!(g.dist_read(0x421, 1), 0xa0);
        // Pending and active state is not modelled.
        g.dist_write(0x200, 4, 1);
        assert_eq!(g.dist_read(0x200, 4), 0);
    }

    #[test]
    fn psci_answers() {
        use psci::*;
        assert_eq!(call(VERSION as u64, 0), Call::Answer(V1_0));
        assert_eq!(call(FEATURES as u64, SYSTEM_OFF as u64), Call::Answer(0));
        assert_eq!(call(FEATURES as u64, 0x8000_0000), Call::Answer(NOT_SUPPORTED));
        assert_eq!(call(0xffff_ffff_8400_0008, 0), Call::Off);
        assert_eq!(call(SYSTEM_RESET as u64, 0), Call::Reset);
        assert_eq!(call(0xc400_0003, 0), Call::Answer(NOT_SUPPORTED));
    }
}
