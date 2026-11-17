//! The kernel's log, kept in memory: everything printed, from the first
//! line, until [`SIZE`] bytes are kept (the rest is not). A machine with
//! no serial port shows the log on its screen only until user space
//! takes the screen; from then on a component reads it back here
//! ([`Syscall::KernelLog`], the shell's `log` command).
//!
//! [`Syscall::KernelLog`]: superior_objects::abi::Syscall::KernelLog

use core::fmt;
use spin::Mutex;

/// How much is kept: the boot log, with room to spare.
pub const SIZE: usize = 32 * 1024;

struct Log {
    buf: [u8; SIZE],
    len: usize,
}

static LOG: Mutex<Log> = Mutex::new(Log { buf: [0; SIZE], len: 0 });

impl fmt::Write for Log {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(SIZE - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Keeps `args`, as far as there is room. Called with interrupts off
/// (the consoles' `_print`), so it never waits on a lock its own CPU holds.
pub fn print(args: fmt::Arguments) {
    let _ = fmt::Write::write_fmt(&mut *LOG.lock(), args);
}

/// How many bytes are kept, and the 24 from `offset` (zeros past the
/// end), as three little-endian words.
pub fn read(offset: u64) -> [u64; 4] {
    let log = LOG.lock();
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(log.len);
    let n = (log.len - start).min(24);
    let mut bytes = [0u8; 24];
    bytes[..n].copy_from_slice(&log.buf[start..start + n]);
    let word = |i: usize| {
        let mut w = [0u8; 8];
        w.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
        u64::from_le_bytes(w)
    };
    [log.len as u64, word(0), word(1), word(2)]
}
