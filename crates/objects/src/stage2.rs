//! Guests on AArch64: the stage-2 translation tables that make a virtual
//! machine's guest-physical address space (its IPA space), and decoding
//! what a guest exit says, kept here so both are tested on the host.
//!
//! The kernel builds a guest space's tables from the space's own memory
//! ([`map`], [`unmap`]) and hands the VMM each guest exit as a fault: the
//! exception syndrome (`ESR_EL2`) and, for an abort, the IPA it hit
//! ([`fault_ipa`]). The VMM decodes the syndrome ([`ec`], [`mmio`]) to
//! emulate the access, as KVM's user space does with `KVM_EXIT_MMIO`.
//!
//! The IPA space is [`IPA_BITS`] bits with 4 KiB granules, walked from
//! level 1 (`VTCR_EL2.SL0` = 1): one 512-entry table at the top, as the
//! user address spaces' tables below their own top level.

/// Bits of guest-physical address: 512 GiB, a top-level table of 512
/// GiB-sized entries.
pub const IPA_BITS: u32 = 39;
pub const IPA_END: u64 = 1 << IPA_BITS;
pub const PAGE: u64 = 4096;

/// `VTCR_EL2`: T0SZ for [`IPA_BITS`], walks from level 1, inner and outer
/// write-back table walks, inner shareable, 4 KiB granules, 40-bit
/// physical addresses (what the kernel's own tables use), and its RES1 bit.
pub const VTCR: u64 = (64 - IPA_BITS as u64) | 1 << 6 | 1 << 8 | 1 << 10 | 3 << 12 | 2 << 16 | 1 << 31;

const VALID: u64 = 1 << 0;
/// A table at levels 1 and 2; a page at level 3.
const TABLE: u64 = 1 << 1;
/// MemAttr\[3:0\]: Normal, inner and outer write-back.
const NORMAL: u64 = 0b1111 << 2;
/// MemAttr\[3:0\]: Device-nGnRE.
const DEVICE: u64 = 0b0001 << 2;
/// S2AP: the guest may read, may write.
const S2AP_READ: u64 = 1 << 6;
const S2AP_WRITE: u64 = 1 << 7;
const SH_INNER: u64 = 3 << 8;
const AF: u64 = 1 << 10;
/// XN\[1\]: the guest may not execute (at EL1 or EL0).
const XN: u64 = 1 << 54;
const ADDR: u64 = 0x0000_ffff_ffff_f000;

/// A level-3 descriptor mapping the page at `pa`: always readable,
/// writable if `write`, executable if `exec`; device memory if `device`
/// (never executable), else normal write-back memory.
pub const fn page(pa: u64, device: bool, write: bool, exec: bool) -> u64 {
    let mut d = (pa & ADDR) | VALID | TABLE | AF | S2AP_READ;
    d |= if device { DEVICE | XN } else { NORMAL | SH_INNER };
    if write {
        d |= S2AP_WRITE;
    }
    if !exec {
        d |= XN;
    }
    d
}

/// A level-1 or level-2 descriptor pointing at the table at `pa`.
pub const fn table(pa: u64) -> u64 {
    (pa & ADDR) | VALID | TABLE
}

/// `VTTBR_EL2` for the tables at `root`, tagged with `vmid` (so guests'
/// TLB entries never answer for each other or for the host, VMID 0).
pub const fn vttbr(root: u64, vmid: u8) -> u64 {
    (root & ADDR) | (vmid as u64) << 48
}

/// The page a valid descriptor maps (or the table it points at).
pub const fn output(desc: u64) -> Option<u64> {
    if desc & VALID == 0 { None } else { Some(desc & ADDR) }
}

/// Whether a valid level-3 descriptor lets the guest write, and execute.
pub const fn permissions(desc: u64) -> (bool, bool) {
    (desc & S2AP_WRITE != 0, desc & XN == 0)
}

/// The table index at levels 1, 2 and 3 for `ipa`; `None` past the space.
pub const fn indices(ipa: u64) -> Option<[usize; 3]> {
    if ipa >= IPA_END {
        return None;
    }
    Some([(ipa >> 30 & 511) as usize, (ipa >> 21 & 511) as usize, (ipa >> 12 & 511) as usize])
}

/// The memory a guest space's tables are in, by physical address.
pub trait Tables {
    /// Entry `i` of the table at `table`.
    fn read(&self, table: u64, i: usize) -> u64;
    fn write(&mut self, table: u64, i: usize, v: u64);
    /// A zeroed page for a new table; `None` when the space's pool is
    /// spent.
    fn alloc(&mut self) -> Option<u64>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The IPA is not page-aligned.
    Unaligned,
    /// The IPA is past [`IPA_END`].
    OutOfRange,
    /// Something is already mapped there.
    InUse,
    /// No memory for an intermediate table.
    OutOfMemory,
}

/// The level-3 table covering `ipa`, making the tables on the way from
/// `t`'s pool if `make`; `None` if one is missing and not made.
fn leaf<T: Tables>(t: &mut T, root: u64, ipa: u64, make: bool) -> Result<Option<(u64, usize)>, MapError> {
    let [i1, i2, i3] = indices(ipa).ok_or(MapError::OutOfRange)?;
    let mut at = root;
    for i in [i1, i2] {
        let e = t.read(at, i);
        at = match output(e) {
            Some(next) => next,
            None if make => {
                let new = t.alloc().ok_or(MapError::OutOfMemory)?;
                t.write(at, i, table(new));
                new
            }
            None => return Ok(None),
        };
    }
    Ok(Some((at, i3)))
}

/// Maps `ipa` with level-3 descriptor `desc` ([`page`]) in the space whose
/// top-level table is at `root`.
pub fn map<T: Tables>(t: &mut T, root: u64, ipa: u64, desc: u64) -> Result<(), MapError> {
    if ipa % PAGE != 0 {
        return Err(MapError::Unaligned);
    }
    let (at, i) = leaf(t, root, ipa, true)?.ok_or(MapError::OutOfMemory)?;
    if output(t.read(at, i)).is_some() {
        return Err(MapError::InUse);
    }
    t.write(at, i, desc);
    Ok(())
}

/// The level-3 descriptor mapping the page holding `ipa`, if any.
pub fn lookup<T: Tables>(t: &mut T, root: u64, ipa: u64) -> Option<u64> {
    let (at, i) = leaf(t, root, ipa & !(PAGE - 1), false).ok()??;
    let d = t.read(at, i);
    output(d).map(|_| d)
}

/// Removes the mapping of the page at `ipa`, returning its descriptor.
/// The caller then drops it from every TLB (the tables stay).
pub fn unmap<T: Tables>(t: &mut T, root: u64, ipa: u64) -> Option<u64> {
    let (at, i) = leaf(t, root, ipa & !(PAGE - 1), false).ok()??;
    let d = t.read(at, i);
    output(d)?;
    t.write(at, i, 0);
    Some(d)
}

// Exception classes (`ESR_EL2.EC`) of guest exits.
pub const EC_WFX: u64 = 0x01;
pub const EC_HVC64: u64 = 0x16;
pub const EC_SMC64: u64 = 0x17;
pub const EC_SYSREG: u64 = 0x18;
pub const EC_IABT_LOWER: u64 = 0x20;
pub const EC_DABT_LOWER: u64 = 0x24;

/// The exception class of syndrome `esr`.
pub const fn ec(esr: u64) -> u64 {
    esr >> 26 & 0x3f
}

/// An `hvc` or `smc`'s immediate.
pub const fn imm16(esr: u64) -> u16 {
    esr as u16
}

/// The IPA a stage-2 abort hit: the page from `HPFAR_EL2` (its FIPA
/// field, IPA bits 51:12 in bits 43:4), the offset from `FAR_EL2`.
pub const fn fault_ipa(hpfar: u64, far: u64) -> u64 {
    (hpfar >> 4 & ((1 << 40) - 1)) << 12 | far & (PAGE - 1)
}

/// One load or store the guest made to an IPA with nothing mapped (a
/// device the VMM emulates), as the data abort's syndrome describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mmio {
    pub write: bool,
    /// Bytes: 1, 2, 4 or 8.
    pub size: u8,
    /// The register loaded or stored (`x0` to `x30`; 31 is the zero
    /// register).
    pub reg: u8,
    /// A load sign-extends the value.
    pub sign_extend: bool,
    /// A load fills the whole 64-bit register (else its low 32 bits,
    /// clearing the top half).
    pub wide: bool,
}

/// What a guest's data abort was, if it was a single load or store the
/// syndrome describes in full (ISV set): pair loads, writeback and the
/// like (ISV clear) are not, and neither is any other exit.
pub const fn mmio(esr: u64) -> Option<Mmio> {
    if ec(esr) != EC_DABT_LOWER || esr & 1 << 24 == 0 {
        return None;
    }
    Some(Mmio {
        write: esr & 1 << 6 != 0,
        size: 1 << (esr >> 22 & 3),
        reg: (esr >> 16 & 31) as u8,
        sign_extend: esr & 1 << 21 != 0,
        wide: esr & 1 << 15 != 0,
    })
}

impl Mmio {
    /// The bytes a store writes, from its register's value.
    pub const fn stored(&self, reg_value: u64) -> u64 {
        if self.reg == 31 { 0 } else { truncate(reg_value, self.size) }
    }

    /// What a load leaves in its register when the device answered `raw`.
    pub const fn loaded(&self, raw: u64) -> u64 {
        let v = truncate(raw, self.size);
        let v = if self.sign_extend && self.size < 8 {
            let shift = 64 - 8 * self.size as u32;
            ((v << shift) as i64 >> shift) as u64
        } else {
            v
        };
        if self.wide { v } else { v & 0xffff_ffff }
    }
}

const fn truncate(v: u64, size: u8) -> u64 {
    if size >= 8 { v } else { v & ((1 << (8 * size as u32)) - 1) }
}

/// A system register by its encoding, packed as in an `msr`/`mrs`
/// instruction (op0, op1, CRn, CRm, op2).
pub const fn sysreg_id(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
}

/// The GIC's SGI generation register, which EL1 writes to send an SGI
/// and which traps to EL2 while it virtualises interrupts.
pub const ICC_SGI1R_EL1: u32 = sysreg_id(3, 0, 12, 11, 5);

/// A trapped system register access (EC [`EC_SYSREG`]): which register
/// ([`sysreg_id`]), the general register (`Rt`; 31 the zero register), and
/// whether it was read (`mrs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysReg {
    pub id: u32,
    pub rt: u8,
    pub read: bool,
}

pub fn sysreg(esr: u64) -> SysReg {
    let iss = esr as u32 & 0x1ff_ffff;
    let f = |shift: u32, bits: u32| (iss >> shift) & ((1 << bits) - 1);
    SysReg {
        id: sysreg_id(f(20, 2), f(14, 3), f(10, 4), f(1, 4), f(17, 3)),
        rt: f(5, 5) as u8,
        read: iss & 1 != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trapped_sgi_write_decodes() {
        // msr ICC_SGI1R_EL1, x3: op0 3, op2 5, op1 0, CRn 12, Rt 3, CRm 11, write.
        let iss = 3 << 20 | 5 << 17 | 12 << 10 | 3 << 5 | 11 << 1;
        let esr = EC_SYSREG << 26 | 1 << 25 | iss;
        assert_eq!(ec(esr), EC_SYSREG);
        assert_eq!(sysreg(esr), SysReg { id: ICC_SGI1R_EL1, rt: 3, read: false });
        assert!(sysreg(esr | 1).read);
    }
    use std::collections::HashMap;
    use std::vec::Vec;

    /// Tables in a map from physical address to 512 entries, with pages
    /// for new tables handed out from `next` up to `end`.
    struct Memory {
        pages: HashMap<u64, Vec<u64>>,
        next: u64,
        end: u64,
    }

    impl Memory {
        fn new(root: u64, pool_pages: u64) -> Memory {
            let mut pages = HashMap::new();
            pages.insert(root, std::vec![0; 512]);
            Memory { pages, next: root + PAGE, end: root + PAGE * (1 + pool_pages) }
        }
    }

    impl Tables for Memory {
        fn read(&self, table: u64, i: usize) -> u64 {
            self.pages[&table][i]
        }
        fn write(&mut self, table: u64, i: usize, v: u64) {
            self.pages.get_mut(&table).expect("a table page")[i] = v;
        }
        fn alloc(&mut self) -> Option<u64> {
            if self.next >= self.end {
                return None;
            }
            let pa = self.next;
            self.next += PAGE;
            self.pages.insert(pa, std::vec![0; 512]);
            Some(pa)
        }
    }

    const ROOT: u64 = 0x4800_0000;

    #[test]
    fn vtcr_fields() {
        assert_eq!(VTCR & 0x3f, 25, "T0SZ: 39-bit IPAs");
        assert_eq!(VTCR >> 6 & 3, 1, "SL0: start at level 1");
        assert_eq!(VTCR >> 14 & 3, 0, "TG0: 4 KiB");
        assert_eq!(VTCR >> 16 & 7, 2, "PS: 40 bits");
        assert_eq!(VTCR >> 31, 1, "RES1");
    }

    #[test]
    fn descriptors() {
        let ram = page(0x4123_4000, false, true, true);
        assert_eq!(output(ram), Some(0x4123_4000));
        assert_eq!(ram & 3, 3, "a valid page");
        assert_eq!(ram >> 2 & 0xf, 0b1111, "normal write-back");
        assert_eq!(ram >> 6 & 3, 0b11, "read and write");
        assert_eq!(ram >> 8 & 3, 3, "inner shareable");
        assert_ne!(ram & AF, 0, "access flag set: no access-flag faults");
        assert_eq!(permissions(ram), (true, true));
        let ro = page(0x4123_4000, false, false, false);
        assert_eq!(ro >> 6 & 3, 0b01, "read only");
        assert_eq!(permissions(ro), (false, false));
        let dev = page(0x0900_0000, true, true, true);
        assert_eq!(dev >> 2 & 0xf, 0b0001, "Device-nGnRE");
        assert_eq!(permissions(dev), (true, false), "devices never executable");
        assert_eq!(table(0x4800_1000), 0x4800_1003);
        assert_eq!(vttbr(0x4800_0000, 3), 0x0003_0000_4800_0000);
        assert_eq!(output(0), None);
    }

    #[test]
    fn indices_split_the_ipa() {
        assert_eq!(indices(0), Some([0, 0, 0]));
        assert_eq!(indices(0x4000_0000), Some([1, 0, 0]));
        assert_eq!(indices(0x4020_3000), Some([1, 1, 3]));
        assert_eq!(indices(IPA_END - PAGE), Some([511, 511, 511]));
        assert_eq!(indices(IPA_END), None);
    }

    #[test]
    fn map_walk_unmap() {
        let mut m = Memory::new(ROOT, 8);
        let ipa = 0x4000_0000;
        map(&mut m, ROOT, ipa, page(0x4555_0000, false, true, true)).unwrap();
        // Two tables made: level 2 and level 3.
        assert_eq!(m.next, ROOT + 3 * PAGE);
        let l2 = output(m.read(ROOT, 1)).unwrap();
        let l3 = output(m.read(l2, 0)).unwrap();
        assert_eq!(output(m.read(l3, 0)), Some(0x4555_0000));
        // A neighbour in the same 2 MiB shares the level-3 table.
        map(&mut m, ROOT, ipa + PAGE, page(0x4555_1000, false, false, false)).unwrap();
        assert_eq!(m.next, ROOT + 3 * PAGE);
        assert_eq!(output(lookup(&mut m, ROOT, ipa + PAGE + 0x123).unwrap()), Some(0x4555_1000));
        assert_eq!(map(&mut m, ROOT, ipa, page(0x4666_0000, false, true, false)), Err(MapError::InUse));
        // Nothing at a device's IPA: a guest access there exits.
        assert_eq!(lookup(&mut m, ROOT, 0x0900_0000), None);
        assert_eq!(output(unmap(&mut m, ROOT, ipa).unwrap()), Some(0x4555_0000));
        assert_eq!(lookup(&mut m, ROOT, ipa), None);
        assert_eq!(unmap(&mut m, ROOT, ipa), None);
        // Mapped again once free.
        map(&mut m, ROOT, ipa, page(0x4666_0000, false, true, false)).unwrap();
    }

    #[test]
    fn refused_maps() {
        let mut m = Memory::new(ROOT, 2);
        assert_eq!(map(&mut m, ROOT, 0x4000_0800, page(0, false, true, false)), Err(MapError::Unaligned));
        assert_eq!(map(&mut m, ROOT, IPA_END, page(0, false, true, false)), Err(MapError::OutOfRange));
        // Two tables per new 2 MiB region, and the pool has two pages.
        map(&mut m, ROOT, 0, page(0x4000_0000, false, true, false)).unwrap();
        assert_eq!(
            map(&mut m, ROOT, 0x4000_0000, page(0x4000_1000, false, true, false)),
            Err(MapError::OutOfMemory)
        );
    }

    #[test]
    fn the_whole_space_is_reachable() {
        let mut m = Memory::new(ROOT, 64);
        let ipas = [0, PAGE, 0x20_0000, 0x4000_0000, 0x7f_ffff_f000, 0x12_3456_7000];
        for (n, &ipa) in ipas.iter().enumerate() {
            map(&mut m, ROOT, ipa, page(0x4000_0000 + n as u64 * PAGE, false, true, false)).unwrap();
        }
        for (n, &ipa) in ipas.iter().enumerate() {
            assert_eq!(output(lookup(&mut m, ROOT, ipa).unwrap()), Some(0x4000_0000 + n as u64 * PAGE));
        }
    }

    /// A data abort's syndrome: EC, IL, ISV, SAS, SSE, SRT, SF, WnR, and
    /// DFSC a level-3 translation fault.
    fn dabt(size_log2: u64, sign: bool, reg: u64, wide: bool, write: bool) -> u64 {
        EC_DABT_LOWER << 26
            | 1 << 25
            | 1 << 24
            | size_log2 << 22
            | (sign as u64) << 21
            | reg << 16
            | (wide as u64) << 15
            | (write as u64) << 6
            | 0b000111
    }

    #[test]
    fn decodes_stores_and_loads() {
        // `str w3, [x1]`: a word from w3.
        let s = mmio(dabt(2, false, 3, false, true)).unwrap();
        assert_eq!(s, Mmio { write: true, size: 4, reg: 3, sign_extend: false, wide: false });
        assert_eq!(s.stored(0xdead_beef_0000_0041), 0x41);
        // `strb wzr, [x1]`.
        assert_eq!(mmio(dabt(0, false, 31, false, true)).unwrap().stored(0x55), 0);
        // `ldr w4, [x1, #0x18]`: the top half cleared.
        let l = mmio(dabt(2, false, 4, false, false)).unwrap();
        assert!(!l.write);
        assert_eq!(l.loaded(0xffff_ffff_8000_0090), 0x8000_0090);
        // `ldrsb x5, [x1]`: sign-extended to 64 bits.
        let l = mmio(dabt(0, true, 5, true, false)).unwrap();
        assert_eq!(l.loaded(0x80), 0xffff_ffff_ffff_ff80);
        // `ldrsh w6, [x1]`: to 32 bits.
        assert_eq!(mmio(dabt(1, true, 6, false, false)).unwrap().loaded(0x8001), 0xffff_8001);
        // `ldr x7, [x1]`.
        assert_eq!(mmio(dabt(3, false, 7, true, false)).unwrap().loaded(u64::MAX), u64::MAX);
    }

    #[test]
    fn other_exits_are_not_mmio() {
        assert_eq!(mmio(dabt(2, false, 3, false, true) & !(1 << 24)), None, "no ISV");
        assert_eq!(mmio(EC_HVC64 << 26 | 1 << 25), None);
        assert_eq!(ec(EC_HVC64 << 26 | 1 << 25 | 0x1234), EC_HVC64);
        assert_eq!(imm16(EC_HVC64 << 26 | 1 << 25 | 0x1234), 0x1234);
    }

    #[test]
    fn fault_ipa_from_hpfar_and_far() {
        // HPFAR holds IPA 0x9000000's page in bits 43:4.
        let hpfar = (0x0900_0000u64 >> 12) << 4;
        assert_eq!(fault_ipa(hpfar, 0xffff_0000_0000_0018), 0x0900_0018);
        assert_eq!(fault_ipa((0x7f_ffff_f000u64 >> 12) << 4, 0xffc), 0x7f_ffff_fffc);
    }
}
