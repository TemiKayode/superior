//! The bootloader's memory map, handed to [`crate::memory`].

use crate::memory::{add_region, Summary};
use bootloader_api::info::{MemoryRegionKind, MemoryRegions};

/// Leave the first 1 MiB alone: on BIOS machines it holds firmware
/// structures that "usable" does not always protect.
const LOW_MEMORY_END: u64 = 0x10_0000;

/// A usable page below 1 MiB, where other CPUs start in real mode and an
/// S3 wake resumes: the highest one, and above the first 64 KiB, which
/// BIOSes are known to overwrite on the way back from S3 (as Linux's
/// `X86_RESERVE_LOW` says). Only if there is none, the lowest above the
/// real-mode interrupt table.
pub fn startup_page(regions: &MemoryRegions) -> Option<u64> {
    let usable = || regions.iter().filter(|r| r.kind == MemoryRegionKind::Usable);
    let high = usable()
        .filter_map(|r| {
            let start = r.start.max(0x1_0000).next_multiple_of(0x1000);
            let page = (r.end.min(0x9_f000) & !0xfff).checked_sub(0x1000)?;
            (page >= start).then_some(page)
        })
        .max();
    high.or_else(|| {
        usable().find_map(|r| {
            let start = r.start.max(0x1000).next_multiple_of(0x1000);
            (start + 0x1000 <= r.end.min(0x9_f000)).then_some(start)
        })
    })
}

/// Whether the bootloader came from a BIOS: its map then has the E820
/// kinds it does not know (as `UnknownBios`), and none of UEFI's.
pub fn from_bios(regions: &MemoryRegions) -> bool {
    let bios = regions.iter().any(|r| matches!(r.kind, MemoryRegionKind::UnknownBios(_)));
    let uefi = regions.iter().any(|r| matches!(r.kind, MemoryRegionKind::UnknownUefi(_)));
    bios && !uefi
}

pub fn init(regions: &MemoryRegions) -> Summary {
    let mut s = Summary::default();
    for r in regions
        .iter()
        .filter(|r| r.kind == MemoryRegionKind::Usable)
    {
        add_region(&mut s, r.start.max(LOW_MEMORY_END), r.end);
    }
    s
}
