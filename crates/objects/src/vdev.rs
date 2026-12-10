//! The devices a VMM emulates for its guest, as pure state machines: each
//! guest access that stage 2 does not map arrives as an exit, which the VMM
//! hands to a model here by its offset in the device. What the models
//! give back (a byte to print, an interrupt line's level, a queue to
//! serve) the VMM acts on.
//!
//! - [`Pl011`]: an Arm PL011 UART, as QEMU `virt` has one, for the guest's
//!   console. It transmits at once (the transmit FIFO is always empty, so
//!   its transmit interrupt is raised whenever unmasked) and never
//!   receives.
//! - [`Gic`]: a GICv3's distributor and a redistributor per CPU: the
//!   registers Linux's driver reads and writes as it starts, and which
//!   interrupts the guest has enabled. The CPU interface is the hardware's
//!   own, virtualised by the kernel (list registers), so no model of it.
//! - [`psci`]: PSCI 1.0's answers over `hvc`.
//! - [`VirtioMmio`]: a virtio device's MMIO transport (version 2) and its
//!   split virtqueues, read and written in guest memory through
//!   [`GuestMemory`]; [`block_request`] serves a virtio-blk request from a
//!   disk image in memory.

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

/// The distributor's and redistributors' registers, by offset.
pub mod gic {
    pub const DIST_SIZE: u64 = 0x1_0000;
    /// One redistributor: its RD frame, then its SGI frame. CPU `n`'s is
    /// `n` of these from the first.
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
    /// GICR_TYPER: the last redistributor.
    pub const GICR_TYPER_LAST: u64 = 1 << 4;
    /// The architecture revision in PIDR2: GICv3.
    pub const PIDR2_V3: u32 = 0x30;
    /// The most CPUs a [`Gic`](super::Gic) has redistributors for.
    pub const MAX_CPUS: usize = 4;
}

/// The GIC as the guest sees it, past its CPU interface: register files
/// for the distributor's and each SGI frame's first 4 KiB (read back as
/// written: groups, priorities, configurations), and which interrupts are
/// enabled (SGIs and PPIs each CPU's own).
pub struct Gic {
    cpus: usize,
    dist: [u32; 1024],
    sgi: [[u32; 1024]; gic::MAX_CPUS],
    private: [u32; gic::MAX_CPUS],
    spis: u32,
}

impl Gic {
    /// A GIC with redistributors for `cpus` CPUs (at most
    /// [`gic::MAX_CPUS`]).
    pub fn new(cpus: usize) -> Gic {
        Gic {
            cpus: cpus.clamp(1, gic::MAX_CPUS),
            dist: [0; 1024],
            sgi: [[0; 1024]; gic::MAX_CPUS],
            private: [0; gic::MAX_CPUS],
            spis: 0,
        }
    }

    /// Whether the guest has enabled SPI `id` (32 on).
    pub fn enabled(&self, id: u32) -> bool {
        (32..gic::IDS).contains(&id) && self.spis & 1 << (id - 32) != 0
    }

    /// Whether CPU `cpu` has enabled its SGI or PPI `id` (below 32).
    pub fn enabled_on(&self, cpu: usize, id: u32) -> bool {
        cpu < self.cpus && id < 32 && self.private[cpu] & 1 << id != 0
    }

    /// A 32-bit distributor register.
    fn dist_read32(&self, off: u64) -> u32 {
        match off {
            gic::CTLR => (self.dist[0] & !gic::CTLR_RWP) | gic::CTLR_DS,
            gic::TYPER => gic::TYPER_VALUE,
            gic::IIDR => 0,
            gic::PIDR2 => gic::PIDR2_V3,
            // SGIs and PPIs are the redistributors'; the 32 SPIs.
            0x104 | 0x184 => self.spis,
            0x100..0x200 => 0,
            0x200..gic::ICACTIVER_END => 0,
            o if o < 0x1000 => self.dist[(o / 4) as usize],
            _ => 0,
        }
    }

    fn dist_write32(&mut self, off: u64, v: u32) {
        match off {
            0x104 => self.spis |= v,
            0x184 => self.spis &= !v,
            gic::TYPER | gic::IIDR | gic::ISENABLER..gic::ICACTIVER_END => {}
            o if o < 0x1000 => self.dist[(o / 4) as usize] = v,
            _ => {}
        }
    }

    /// A 32-bit redistributor register: CPU `off / REDIST_SIZE`'s, RD frame
    /// then SGI frame.
    fn redist_read32(&self, off: u64) -> u32 {
        let (cpu, off) = ((off / gic::REDIST_SIZE) as usize, off % gic::REDIST_SIZE);
        if cpu >= self.cpus {
            return 0;
        }
        match off {
            gic::GICR_TYPER => {
                let last = if cpu + 1 == self.cpus { gic::GICR_TYPER_LAST as u32 } else { 0 };
                last | (cpu as u32) << 8
            }
            // Its affinity: CPU `cpu`'s Aff0.
            0xc => cpu as u32,
            gic::GICR_WAKER => 0,
            gic::PIDR2 => gic::PIDR2_V3,
            o if o >= gic::SGI_FRAME => match o - gic::SGI_FRAME {
                0x100 | 0x180 => self.private[cpu],
                0x200..gic::ICACTIVER_END => 0,
                s if s < 0x1000 => self.sgi[cpu][(s / 4) as usize],
                _ => 0,
            },
            _ => 0,
        }
    }

    fn redist_write32(&mut self, off: u64, v: u32) {
        let (cpu, off) = ((off / gic::REDIST_SIZE) as usize, off % gic::REDIST_SIZE);
        if cpu >= self.cpus || off < gic::SGI_FRAME {
            return;
        }
        match off - gic::SGI_FRAME {
            0x100 => self.private[cpu] |= v,
            0x180 => self.private[cpu] &= !v,
            0x200..gic::ICACTIVER_END => {}
            s if s < 0x1000 => self.sgi[cpu][(s / 4) as usize] = v,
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

/// The CPUs an `ICC_SGI1R_EL1` value sends its SGI to, as a mask of CPU
/// numbers (Aff0), for a machine whose CPUs all have Aff1-3 0: those in its
/// target list, or with IRM every CPU but `from`. The SGI's ID is bits
/// 27:24.
pub fn sgi_targets(v: u64, from: usize, cpus: usize) -> u32 {
    let all = (1u32 << cpus.min(16)) - 1;
    if v & 1 << 40 != 0 {
        return all & !(1 << from);
    }
    // Aff1 (23:16), Aff2 (39:32), Aff3 (55:48): any other cluster has none.
    if v & (0xff << 16 | 0xff << 32 | 0xff << 48) != 0 {
        return 0;
    }
    (v & 0xffff) as u32 & all
}

/// PSCI over `hvc` (SMC calling convention, function ID in `w0`).
pub mod psci {
    pub const VERSION: u32 = 0x8400_0000;
    pub const CPU_OFF: u32 = 0x8400_0002;
    pub const CPU_ON_32: u32 = 0x8400_0003;
    pub const CPU_ON: u32 = 0xc400_0003;
    pub const AFFINITY_INFO_32: u32 = 0x8400_0004;
    pub const AFFINITY_INFO: u32 = 0xc400_0004;
    pub const MIGRATE_INFO_TYPE: u32 = 0x8400_0006;
    pub const SYSTEM_OFF: u32 = 0x8400_0008;
    pub const SYSTEM_RESET: u32 = 0x8400_0009;
    pub const FEATURES: u32 = 0x8400_000a;
    /// Version 1.0.
    pub const V1_0: u64 = 0x1_0000;
    pub const SUCCESS: u64 = 0;
    pub const NOT_SUPPORTED: u64 = -1i64 as u64;
    pub const INVALID_PARAMETERS: u64 = -2i64 as u64;
    pub const ALREADY_ON: u64 = -4i64 as u64;
    /// AFFINITY_INFO: the CPU is on, or off.
    pub const ON: u64 = 0;
    pub const OFF: u64 = 1;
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
        /// Stop the calling CPU.
        CpuOff,
        /// Start CPU `target` (MPIDR) at `entry`, with `context` in `x0`.
        CpuOn { target: u64, entry: u64, context: u64 },
        /// Whether CPU `target` (MPIDR) is on.
        AffinityInfo { target: u64 },
    }

    /// The call `fid` with arguments `x1` to `x3`.
    pub fn call(fid: u64, x1: u64, x2: u64, x3: u64) -> Call {
        match fid as u32 {
            VERSION => Call::Answer(V1_0),
            MIGRATE_INFO_TYPE => Call::Answer(NO_TRUSTED_OS),
            SYSTEM_OFF => Call::Off,
            SYSTEM_RESET => Call::Reset,
            CPU_OFF => Call::CpuOff,
            CPU_ON | CPU_ON_32 => Call::CpuOn { target: x1, entry: x2, context: x3 },
            AFFINITY_INFO | AFFINITY_INFO_32 => Call::AffinityInfo { target: x1 },
            FEATURES => Call::Answer(match x1 as u32 {
                VERSION | CPU_OFF | CPU_ON | CPU_ON_32 | AFFINITY_INFO | AFFINITY_INFO_32 | MIGRATE_INFO_TYPE
                | SYSTEM_OFF | SYSTEM_RESET | FEATURES => 0,
                _ => NOT_SUPPORTED,
            }),
            _ => Call::Answer(NOT_SUPPORTED),
        }
    }
}

/// Guest-physical memory, as the VMM sees it.
pub trait GuestMemory {
    /// Copies `buf.len()` bytes from guest-physical `gpa`: false if any is
    /// not RAM.
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool;
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool;
}

fn read_u16(m: &dyn GuestMemory, gpa: u64) -> Option<u16> {
    let mut b = [0; 2];
    m.read(gpa, &mut b).then(|| u16::from_le_bytes(b))
}

fn read_u32(m: &dyn GuestMemory, gpa: u64) -> Option<u32> {
    let mut b = [0; 4];
    m.read(gpa, &mut b).then(|| u32::from_le_bytes(b))
}

fn read_u64(m: &dyn GuestMemory, gpa: u64) -> Option<u64> {
    let mut b = [0; 8];
    m.read(gpa, &mut b).then(|| u64::from_le_bytes(b))
}

/// virtio-mmio's registers (version 2), device types, feature bits and
/// statuses.
pub mod virtio {
    pub const SIZE: u64 = 0x200;
    pub const MAGIC: u32 = 0x7472_6976;
    pub const VENDOR: u32 = 0x5355_5052; // "SUPR"
    pub const DEVICE_BLOCK: u32 = 2;
    pub const DEVICE_CONSOLE: u32 = 3;
    pub const F_VERSION_1: u64 = 1 << 32;
    pub const BLK_F_SEG_MAX: u64 = 1 << 2;
    pub const STATUS_FEATURES_OK: u32 = 8;
    pub const DESC_NEXT: u16 = 1;
    pub const DESC_WRITE: u16 = 2;
    /// Each queue's most descriptors.
    pub const QUEUE_MAX: u32 = 128;
    pub const QUEUES: usize = 2;
    /// The interrupt status: a used buffer.
    pub const INT_USED: u32 = 1;
    pub const BLK_T_IN: u32 = 0;
    pub const BLK_T_OUT: u32 = 1;
    pub const BLK_T_FLUSH: u32 = 4;
    pub const BLK_T_GET_ID: u32 = 8;
    pub const BLK_S_OK: u8 = 0;
    pub const BLK_S_IOERR: u8 = 1;
    pub const BLK_S_UNSUPP: u8 = 2;
    pub const SECTOR: u64 = 512;
}

/// A split virtqueue, as the driver set it up.
#[derive(Clone, Copy, Default)]
pub struct Queue {
    pub num: u32,
    pub ready: bool,
    pub desc: u64,
    pub driver: u64,
    pub device: u64,
    /// The next entry of the available ring to take.
    next: u16,
}

/// One buffer of a descriptor chain: where, how long, and whether the
/// device writes it (else reads it).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Buffer {
    pub addr: u64,
    pub len: u32,
    pub write: bool,
}

/// The most buffers in a chain [`VirtioMmio::pop`] takes.
pub const MAX_CHAIN: usize = virtio::QUEUE_MAX as usize;

/// A descriptor chain: its head (for the used ring) and buffers.
pub struct Chain {
    pub head: u16,
    pub len: usize,
    pub bufs: [Buffer; MAX_CHAIN],
}

/// A virtio device's MMIO transport: its features, status, queues and
/// interrupt status. What the device does with a chain is the VMM's.
pub struct VirtioMmio {
    device: u32,
    features: u64,
    features_sel: u32,
    driver_features: u64,
    driver_sel: u32,
    queue_sel: u32,
    pub queues: [Queue; virtio::QUEUES],
    status: u32,
    isr: u32,
}

impl VirtioMmio {
    /// Device type `device` offering `features` (VERSION_1 always).
    pub fn new(device: u32, features: u64) -> VirtioMmio {
        VirtioMmio {
            device,
            features: features | virtio::F_VERSION_1,
            features_sel: 0,
            driver_features: 0,
            driver_sel: 0,
            queue_sel: 0,
            queues: [Queue::default(); virtio::QUEUES],
            status: 0,
            isr: 0,
        }
    }

    fn queue(&self) -> Option<&Queue> {
        self.queues.get(self.queue_sel as usize)
    }

    /// A read of `size` bytes at `off`; `config` is the device's
    /// configuration space (from 0x100).
    pub fn read(&self, off: u64, size: u8, config: &[u8]) -> u64 {
        if off >= 0x100 {
            let at = (off - 0x100) as usize;
            let mut v = 0u64;
            for i in 0..(size as usize).min(8) {
                v |= (*config.get(at + i).unwrap_or(&0) as u64) << (8 * i);
            }
            return v;
        }
        let q = self.queue();
        let v: u32 = match off {
            0x000 => virtio::MAGIC,
            0x004 => 2,
            0x008 => self.device,
            0x00c => virtio::VENDOR,
            0x010 => match self.features_sel {
                0 => self.features as u32,
                1 => (self.features >> 32) as u32,
                _ => 0,
            },
            0x034 => q.map_or(0, |_| virtio::QUEUE_MAX),
            0x038 => q.map_or(0, |q| q.num),
            0x044 => q.is_some_and(|q| q.ready) as u32,
            0x060 => self.isr,
            0x070 => self.status,
            0x080 => q.map_or(0, |q| q.desc as u32),
            0x084 => q.map_or(0, |q| (q.desc >> 32) as u32),
            0x090 => q.map_or(0, |q| q.driver as u32),
            0x094 => q.map_or(0, |q| (q.driver >> 32) as u32),
            0x0a0 => q.map_or(0, |q| q.device as u32),
            0x0a4 => q.map_or(0, |q| (q.device >> 32) as u32),
            0x0fc => 0,
            _ => 0,
        };
        v as u64
    }

    /// A write at `off`: the queue notified, if it was a notification.
    pub fn write(&mut self, off: u64, v: u32) -> Option<u32> {
        let sel = self.queue_sel as usize;
        let lo = |x: u64| (x & !0xffff_ffff) | v as u64;
        let hi = |x: u64| (x & 0xffff_ffff) | (v as u64) << 32;
        match off {
            0x014 => self.features_sel = v,
            0x020 => match self.driver_sel {
                0 => self.driver_features = lo(self.driver_features),
                1 => self.driver_features = hi(self.driver_features),
                _ => {}
            },
            0x024 => self.driver_sel = v,
            0x030 => self.queue_sel = v,
            0x050 => return Some(v),
            0x064 => self.isr &= !v,
            0x070 => {
                if v == 0 {
                    *self = VirtioMmio::new(self.device, self.features);
                } else if v & virtio::STATUS_FEATURES_OK != 0
                    && (self.driver_features & !self.features != 0 || self.driver_features & virtio::F_VERSION_1 == 0)
                {
                    // Features it was not offered, or not version 1: no.
                    self.status = v & !virtio::STATUS_FEATURES_OK;
                } else {
                    self.status = v;
                }
            }
            _ => {
                if let Some(q) = self.queues.get_mut(sel) {
                    match off {
                        0x038 => q.num = v.min(virtio::QUEUE_MAX),
                        0x044 => q.ready = v & 1 != 0,
                        0x080 => q.desc = lo(q.desc),
                        0x084 => q.desc = hi(q.desc),
                        0x090 => q.driver = lo(q.driver),
                        0x094 => q.driver = hi(q.driver),
                        0x0a0 => q.device = lo(q.device),
                        0x0a4 => q.device = hi(q.device),
                        _ => {}
                    }
                }
            }
        }
        None
    }

    /// The next chain the driver made available on queue `q`, if any.
    pub fn pop(&mut self, q: usize, mem: &dyn GuestMemory) -> Option<Chain> {
        let queue = self.queues.get_mut(q)?;
        if !queue.ready || queue.num == 0 {
            return None;
        }
        let avail = read_u16(mem, queue.driver + 2)?;
        if avail == queue.next {
            return None;
        }
        let slot = queue.next as u64 % queue.num as u64;
        let head = read_u16(mem, queue.driver + 4 + 2 * slot)?;
        queue.next = queue.next.wrapping_add(1);
        let mut chain = Chain { head, len: 0, bufs: [Buffer::default(); MAX_CHAIN] };
        let mut i = head;
        while chain.len < MAX_CHAIN && (i as u32) < queue.num {
            let d = queue.desc + 16 * i as u64;
            let flags = read_u16(mem, d + 12)?;
            chain.bufs[chain.len] =
                Buffer { addr: read_u64(mem, d)?, len: read_u32(mem, d + 8)?, write: flags & virtio::DESC_WRITE != 0 };
            chain.len += 1;
            if flags & virtio::DESC_NEXT == 0 {
                break;
            }
            i = read_u16(mem, d + 14)?;
        }
        Some(chain)
    }

    /// Hands chain `head` back on queue `q`, the device having written
    /// `len` bytes into it, and raises the used-buffer interrupt.
    pub fn push(&mut self, q: usize, mem: &mut dyn GuestMemory, head: u16, len: u32) -> bool {
        let Some(queue) = self.queues.get(q) else { return false };
        if queue.num == 0 {
            return false;
        }
        let Some(idx) = read_u16(mem, queue.device + 2) else { return false };
        let at = queue.device + 4 + 8 * (idx as u64 % queue.num as u64);
        let mut e = [0u8; 8];
        e[..4].copy_from_slice(&(head as u32).to_le_bytes());
        e[4..].copy_from_slice(&len.to_le_bytes());
        if !mem.write(at, &e) {
            return false;
        }
        // The entry before the index that publishes it.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.isr |= virtio::INT_USED;
        mem.write(queue.device + 2, &idx.wrapping_add(1).to_le_bytes())
    }

    /// Whether its interrupt is raised (until the driver acknowledges it).
    pub fn irq(&self) -> bool {
        self.isr != 0
    }
}

/// Serves a virtio-blk request (a header, data buffers, a status byte)
/// from `disk`: the bytes written into the chain's device-writable buffers.
pub fn block_request(chain: &Chain, mem: &mut dyn GuestMemory, disk: &mut [u8]) -> u32 {
    let bufs = &chain.bufs[..chain.len];
    let (Some(head), Some(status)) = (bufs.first(), bufs.last()) else { return 0 };
    if bufs.len() < 2 || head.len < 16 || !status.write || status.len < 1 {
        return 0;
    }
    let (Some(kind), Some(sector)) = (read_u32(mem, head.addr), read_u64(mem, head.addr + 8)) else { return 0 };
    let data = &bufs[1..bufs.len() - 1];
    let mut written = 0u32;
    let mut at = sector.saturating_mul(virtio::SECTOR) as usize;
    let result = match kind {
        virtio::BLK_T_IN | virtio::BLK_T_OUT => {
            let mut ok = true;
            for b in data {
                let end = at.saturating_add(b.len as usize);
                if end > disk.len() || b.write != (kind == virtio::BLK_T_IN) {
                    ok = false;
                    break;
                }
                ok = if kind == virtio::BLK_T_IN {
                    mem.write(b.addr, &disk[at..end])
                } else {
                    mem.read(b.addr, &mut disk[at..end])
                };
                if !ok {
                    break;
                }
                if b.write {
                    written += b.len;
                }
                at = end;
            }
            if ok { virtio::BLK_S_OK } else { virtio::BLK_S_IOERR }
        }
        virtio::BLK_T_FLUSH => virtio::BLK_S_OK,
        virtio::BLK_T_GET_ID => match data.first() {
            Some(b) if b.write => {
                let id = b"superior-vmm-disk\0";
                let n = id.len().min(b.len as usize);
                if mem.write(b.addr, &id[..n]) {
                    written += n as u32;
                    virtio::BLK_S_OK
                } else {
                    virtio::BLK_S_IOERR
                }
            }
            _ => virtio::BLK_S_IOERR,
        },
        _ => virtio::BLK_S_UNSUPP,
    };
    if !mem.write(status.addr, &[result]) {
        return written;
    }
    written + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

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
        let mut g = Gic::new(2);
        assert_eq!(g.dist_read(gic::PIDR2, 4) as u32 & 0xf0, 0x30);
        assert_eq!(g.redist_read(gic::PIDR2, 4) as u32 & 0xf0, 0x30);
        assert_eq!((g.dist_read(gic::TYPER, 4) as u32 & 0x1f) + 1, 2);
        // GICR_TYPER read whole: CPU 0's not last; CPU 1's last, Aff0 1.
        assert_eq!(g.redist_read(gic::GICR_TYPER, 8), 0);
        assert_eq!(g.redist_read(gic::REDIST_SIZE + gic::GICR_TYPER, 8), 1 << 32 | 1 << 8 | gic::GICR_TYPER_LAST);
        assert_eq!(g.redist_read(gic::REDIST_SIZE + gic::PIDR2, 4) as u32, 0x30);
        // Beyond the last, nothing.
        assert_eq!(g.redist_read(2 * gic::REDIST_SIZE + gic::PIDR2, 4), 0);
        // An SPI enabled at the distributor, a PPI at CPU 1's SGI frame.
        g.dist_write(gic::ISENABLER + 4, 4, 1 << 1);
        assert!(g.enabled(33));
        g.redist_write(gic::REDIST_SIZE + gic::SGI_FRAME + 0x100, 4, 1 << 27);
        assert!(g.enabled_on(1, 27) && !g.enabled_on(0, 27));
        assert_eq!(g.dist_read(gic::ICENABLER + 4, 4), 1 << 1);
        g.dist_write(gic::ICENABLER + 4, 4, 1 << 1);
        assert!(!g.enabled(33));
        // CTLR reads back, never write-pending, security disabled.
        g.dist_write(gic::CTLR, 4, 0x12 | gic::CTLR_RWP as u64);
        assert_eq!(g.dist_read(gic::CTLR, 4) as u32, 0x12 | gic::CTLR_DS);
        // Configurations read back (Linux checks), a byte at a time too.
        g.dist_write(0xc08, 4, 0x8);
        assert_eq!(g.dist_read(0xc08, 4), 0x8);
        g.dist_write(0x420, 4, 0xa0a0_a0a0);
        assert_eq!(g.dist_read(0x421, 1), 0xa0);
        g.redist_write(gic::SGI_FRAME + 0xc04, 4, 0x55);
        assert_eq!(g.redist_read(gic::SGI_FRAME + 0xc04, 4), 0x55);
        assert_eq!(g.redist_read(gic::REDIST_SIZE + gic::SGI_FRAME + 0xc04, 4), 0);
        // Pending and active state is not modelled.
        g.dist_write(0x200, 4, 1);
        assert_eq!(g.dist_read(0x200, 4), 0);
    }

    #[test]
    fn sgis_reach_their_targets() {
        // SGI 3 to CPU 1; to CPUs 0 and 1; every other CPU (IRM).
        assert_eq!(sgi_targets(3 << 24 | 0b10, 0, 2), 0b10);
        assert_eq!(sgi_targets(3 << 24 | 0b11, 0, 2), 0b11);
        assert_eq!(sgi_targets(1 << 40, 1, 2), 0b01);
        // A CPU the machine lacks, or another cluster: none.
        assert_eq!(sgi_targets(0b100, 0, 2), 0);
        assert_eq!(sgi_targets(1 << 16 | 1, 0, 2), 0);
    }

    #[test]
    fn psci_answers() {
        use psci::*;
        assert_eq!(call(VERSION as u64, 0, 0, 0), Call::Answer(V1_0));
        assert_eq!(call(FEATURES as u64, SYSTEM_OFF as u64, 0, 0), Call::Answer(0));
        assert_eq!(call(FEATURES as u64, CPU_ON as u64, 0, 0), Call::Answer(0));
        assert_eq!(call(FEATURES as u64, 0x8000_0000, 0, 0), Call::Answer(NOT_SUPPORTED));
        assert_eq!(call(0xffff_ffff_8400_0008, 0, 0, 0), Call::Off);
        assert_eq!(call(SYSTEM_RESET as u64, 0, 0, 0), Call::Reset);
        assert_eq!(call(CPU_ON as u64, 1, 0x4000_1000, 7), Call::CpuOn { target: 1, entry: 0x4000_1000, context: 7 });
        assert_eq!(call(AFFINITY_INFO as u64, 1, 0, 0), Call::AffinityInfo { target: 1 });
        assert_eq!(call(0xc400_0001, 0, 0, 0), Call::Answer(NOT_SUPPORTED));
    }

    /// Guest RAM at 0x4000_0000.
    struct Ram(Vec<u8>);
    const BASE: u64 = 0x4000_0000;
    impl GuestMemory for Ram {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            let Some(at) = gpa.checked_sub(BASE).map(|a| a as usize) else { return false };
            let Some(src) = self.0.get(at..at + buf.len()) else { return false };
            buf.copy_from_slice(src);
            true
        }
        fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
            let Some(at) = gpa.checked_sub(BASE).map(|a| a as usize) else { return false };
            let Some(dst) = self.0.get_mut(at..at + data.len()) else { return false };
            dst.copy_from_slice(data);
            true
        }
    }

    const DESC: u64 = BASE;
    const AVAIL: u64 = BASE + 0x1000;
    const USED: u64 = BASE + 0x2000;

    /// A device with queue 0 set up as Linux sets it: 8 entries.
    fn device(ram: &mut Ram) -> VirtioMmio {
        let mut d = VirtioMmio::new(virtio::DEVICE_BLOCK, virtio::BLK_F_SEG_MAX);
        assert_eq!(d.read(0, 4, &[]), virtio::MAGIC as u64);
        assert_eq!(d.read(4, 4, &[]), 2);
        assert_eq!(d.read(8, 4, &[]), 2);
        d.write(0x14, 1);
        assert_eq!(d.read(0x10, 4, &[]), 1);
        d.write(0x24, 1);
        d.write(0x20, 1);
        d.write(0x24, 0);
        d.write(0x20, 1 << 2);
        d.write(0x70, 1 | 2 | virtio::STATUS_FEATURES_OK);
        assert_eq!(d.read(0x70, 4, &[]) as u32 & virtio::STATUS_FEATURES_OK, virtio::STATUS_FEATURES_OK);
        d.write(0x30, 0);
        assert_eq!(d.read(0x34, 4, &[]), virtio::QUEUE_MAX as u64);
        d.write(0x38, 8);
        for (off, v) in [(0x80, DESC), (0x90, AVAIL), (0xa0, USED)] {
            d.write(off, v as u32);
            d.write(off + 4, (v >> 32) as u32);
        }
        d.write(0x44, 1);
        assert_eq!(d.read(0xa0, 4, &[]), USED & 0xffff_ffff);
        ram.0[0x3000..0x4000].fill(0);
        d
    }

    fn desc(ram: &mut Ram, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let at = (DESC - BASE + 16 * i) as usize;
        ram.0[at..at + 8].copy_from_slice(&addr.to_le_bytes());
        ram.0[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
        ram.0[at + 12..at + 14].copy_from_slice(&flags.to_le_bytes());
        ram.0[at + 14..at + 16].copy_from_slice(&next.to_le_bytes());
    }

    /// Makes chain `head` available as the driver's `n`th.
    fn offer(ram: &mut Ram, n: u16, head: u16) {
        let at = (AVAIL - BASE) as usize;
        ram.0[at + 4 + 2 * (n as usize % 8)..][..2].copy_from_slice(&head.to_le_bytes());
        ram.0[at + 2..at + 4].copy_from_slice(&(n + 1).to_le_bytes());
    }

    #[test]
    fn a_block_read_and_write_go_through_the_queue() {
        let mut ram = Ram(vec![0; 0x10000]);
        let mut d = device(&mut ram);
        let mut disk = vec![0u8; 4096];
        disk[512..1024].fill(0xab);
        // Read sector 1: header, 512 bytes, status.
        let (hdr, data, status) = (BASE + 0x3000, BASE + 0x4000, BASE + 0x3100);
        ram.0[0x3000..0x3010].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        desc(&mut ram, 0, hdr, 16, virtio::DESC_NEXT, 1);
        desc(&mut ram, 1, data, 512, virtio::DESC_NEXT | virtio::DESC_WRITE, 2);
        desc(&mut ram, 2, status, 1, virtio::DESC_WRITE, 0);
        offer(&mut ram, 0, 0);
        assert_eq!(d.write(0x50, 0), Some(0));
        let chain = d.pop(0, &ram).unwrap();
        assert_eq!((chain.head, chain.len), (0, 3));
        assert!(d.pop(0, &ram).is_none());
        let n = block_request(&chain, &mut ram, &mut disk);
        assert_eq!(n, 513);
        assert!(d.push(0, &mut ram, chain.head, n));
        assert!(d.irq());
        assert_eq!(ram.0[0x4000..0x4200], [0xab; 512]);
        assert_eq!(ram.0[0x3100], virtio::BLK_S_OK);
        // The used ring: entry 0 = (head 0, 513), index 1.
        assert_eq!(ram.0[0x2002..0x2004], [1, 0]);
        assert_eq!(ram.0[0x2008..0x200c], 513u32.to_le_bytes());
        d.write(0x64, virtio::INT_USED);
        assert!(!d.irq());

        // Write sector 3 from the guest; then one past the disk's end.
        ram.0[0x4000..0x4200].fill(0x5a);
        ram.0[0x3000] = virtio::BLK_T_OUT as u8;
        ram.0[0x3008] = 3;
        desc(&mut ram, 1, data, 512, virtio::DESC_NEXT, 2);
        offer(&mut ram, 1, 0);
        let chain = d.pop(0, &ram).unwrap();
        assert_eq!(block_request(&chain, &mut ram, &mut disk), 1);
        assert_eq!(disk[1536..2048], [0x5a; 512]);
        ram.0[0x3008] = 8;
        offer(&mut ram, 2, 0);
        let chain = d.pop(0, &ram).unwrap();
        block_request(&chain, &mut ram, &mut disk);
        assert_eq!(ram.0[0x3100], virtio::BLK_S_IOERR);
    }

    #[test]
    fn unoffered_features_are_refused_and_reset_clears() {
        let mut ram = Ram(vec![0; 0x10000]);
        let mut d = device(&mut ram);
        d.write(0x24, 0);
        d.write(0x20, 1 << 9);
        d.write(0x70, virtio::STATUS_FEATURES_OK);
        assert_eq!(d.read(0x70, 4, &[]) as u32 & virtio::STATUS_FEATURES_OK, 0);
        d.write(0x70, 0);
        assert_eq!(d.read(0x44, 4, &[]), 0);
        assert_eq!(d.read(0x70, 4, &[]), 0);
        // Configuration space, a byte or a word at a time.
        let config = 8192u64.to_le_bytes();
        assert_eq!(d.read(0x100, 4, &config), 8192);
        assert_eq!(d.read(0x101, 1, &config), 0x20);
    }
}
