//! Guests on x86-64: not yet (VT-x is a later step). Guest spaces cannot
//! be made here ([`available`] is false), so nothing below is ever
//! reached; it is the interface the AArch64 kernel's `hyp` has.

use super::UserFrame;
use crate::memory::{MapError, TablePool};

#[derive(Clone, Copy)]
pub struct VcpuState;

pub fn epoch() -> u64 {
    0
}

impl VcpuState {
    pub fn reset(_sp: u64, _epoch: u64) -> VcpuState {
        VcpuState
    }

    pub fn pend(&mut self, _id: u64) -> bool {
        false
    }

    pub fn taken(&mut self) {}

    pub fn set_id(&mut self, _id: u64) -> bool {
        false
    }
}

#[allow(dead_code)]
pub fn wfi_wait(_state: &VcpuState) -> Option<u64> {
    None
}

#[allow(dead_code)]
pub fn counter_hz() -> u64 {
    1
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub enum Exit {
    Interrupt,
    Trap { esr: u64, ipa: u64 },
}

pub fn available() -> bool {
    false
}

pub fn load(_state: &VcpuState, _root: u64, _vmid: u8) {}

pub fn unload() {}

pub fn save(_state: &mut VcpuState) {}

#[allow(dead_code)]
pub fn take_interrupt() {}

pub fn flush_guest_tlbs() {}

pub fn guest_map(_root: u64, _ipa: u64, _pa: u64, _write: bool, _exec: bool, _pool: &mut TablePool) -> Result<(), MapError> {
    Err(MapError::InUse)
}

pub fn guest_unmap(_root: u64, _ipa: u64) {}

pub fn entry_frame(_entry: u64, _arg: u64) -> UserFrame {
    UserFrame::ZERO
}

pub fn emulate(_frame: &mut UserFrame, _reg: u64, _value: u64) {}
