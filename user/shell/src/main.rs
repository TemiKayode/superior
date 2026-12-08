//! The Superior boot shell.
//!
//! One user process that is also its own serial driver: the kernel gives it
//! the UART and its interrupt line as capabilities, and nothing about the
//! console lives in the kernel. Each UART interrupt arrives as a signal on
//! a notification; the shell drains the UART's receive buffer, then
//! acknowledges the interrupt so the kernel unmasks the line.
//!
//! Its capabilities (slots), from the kernel at boot:
//!
//! | Slot | Capability |
//! | --- | --- |
//! | 0 | the UART: I/O ports 0x3f8-0x3ff (COM1) on x86-64; on AArch64 the PL011's register page, a device frame the shell maps |
//! | 1 | the UART's interrupt line |
//! | 2 | a notification the interrupt signals |
//! | 3 | the timer notification (one signal per 10 ms tick) |
//! | 4 | 64 KiB of untyped memory |
//! | 5 | I/O port 0xf4, QEMU's exit device (emulated on AArch64) |
//! | 10, 11 | (`console.manifest`) the PS/2 controller's data and status ports |
//! | 12 | (`console.manifest`) the boot framebuffer, as device memory |
//! | 14 | (`console.manifest`) the PS/2 keyboard's interrupt line |
//! | 15 | (`console.manifest`) the Component Manager's control endpoint (`suspend`) |
//!
//! Given the PS/2 controller and the framebuffer, the shell is also a
//! console on the machine's own screen and keyboard ([`screen`], [`ps2`]),
//! for PCs with no serial port: what it prints goes to both, and it reads
//! from both. Where COM1 is missing (its status port reads as all ones),
//! the shell leaves it alone. The screen has a look of its own (a status
//! bar, a quiet prompt, inks; `superior_console`), while COM1 keeps the
//! plain transcript the tests read. Both edit the line the same way: the
//! arrows, Home, End and Delete, a history on Up and Down, Tab completion
//! of the command, and a suggestion for a mistyped one.

#![no_std]
#![no_main]

mod ps2;
mod screen;

use core::fmt::{self, Write};
use superior_console::editor::{Action, Editor, Key, LINE_MAX, suggest};
use superior_console::{DOT, DOWN, Ink, OUTPUT_COL, PROMPT_COL, UP};
use superior_objects::abi::{ObjectType, Syscall};
use superior_sys::{USER_BASE, cycles, syscall};

const UART: u64 = 0;
const UART_IRQ: u64 = 1;
const UART_NTFN: u64 = 2;
const TIMER: u64 = 3;
const UNTYPED: u64 = 4;
const EXIT_PORT: u64 = 5;
// Slots for the IPC demo's objects.
const ECHO_EP: u64 = 7;
const ECHO_TCB: u64 = 8;
const ECHO_STACK: u64 = 9;
// The screen console's devices, when the manifest gives them, and the
// framebuffer's frame, made here.
const PS2_DATA: u64 = 10;
const PS2_STATUS: u64 = 11;
const FB_MEMORY: u64 = 12;
const FB_FRAME: u64 = 13;
const PS2_IRQ: u64 = 14;
/// (`console.manifest`) the Component Manager's control endpoint, through
/// which a `power-control` component asks for a suspend.
const CONTROL: u64 = 15;
/// The echo thread's endpoint, in its own CSpace.
const ECHO_SLOT: u64 = 0;

const ECHO_STACK_VA: u64 = USER_BASE + 0x4000_0000;
const RIGHT_READ: u64 = 1 << 0;
const RIGHT_WRITE: u64 = 1 << 1;

const PROMPT: &str = "superior> ";

/// What Tab completes and what a typo is matched against.
const COMMANDS: &[&str] = &["help", "about", "echo", "sleep", "ipc", "latency", "clear", "log", "suspend", "reboot", "shutdown"];

// ---- the serial driver -------------------------------------------------

/// COM1, a 16550, through I/O-port system calls.
#[cfg(target_arch = "x86_64")]
mod uart {
    use super::*;

    const PORT_DATA: u64 = 0x3f8;
    const PORT_LSR: u64 = 0x3fd;
    const LSR_DATA_READY: u64 = 1 << 0;
    const LSR_THR_EMPTY: u64 = 1 << 5;

    fn port_in(port: u64) -> u64 {
        syscall(Syscall::IoPortIn, UART, [port, 1, 0, 0]).msg[0]
    }

    fn port_out(port: u64, value: u64) {
        syscall(Syscall::IoPortOut, UART, [port, 1, value, 0]);
    }

    /// The kernel already enabled the receive interrupt for its console.
    pub fn init() -> u64 {
        0
    }

    /// Whether there is a UART at COM1: with nothing there, its line
    /// status reads as all ones (which would look like a byte always
    /// waiting).
    pub fn present() -> bool {
        port_in(PORT_LSR) & 0xff != 0xff
    }

    pub fn try_read() -> Option<u8> {
        (port_in(PORT_LSR) & LSR_DATA_READY != 0).then(|| port_in(PORT_DATA) as u8)
    }

    pub fn write(b: u8) {
        while port_in(PORT_LSR) & LSR_THR_EMPTY == 0 {
            core::hint::spin_loop();
        }
        port_out(PORT_DATA, b as u64);
    }

    /// Reading the data register cleared the interrupt.
    pub fn clear_interrupt() {}
}

/// A PL011, through its register page mapped into this address space.
#[cfg(target_arch = "aarch64")]
mod uart {
    use super::*;

    const UART_VA: u64 = USER_BASE + 0x3000_0000;
    const DR: u64 = 0x00;
    const FR: u64 = 0x18;
    const IMSC: u64 = 0x38;
    const ICR: u64 = 0x44;
    const FR_RXFE: u32 = 1 << 4;
    const FR_TXFF: u32 = 1 << 5;
    /// Receive and receive-timeout interrupts.
    const RX_INTERRUPTS: u32 = (1 << 4) | (1 << 6);

    fn reg(off: u64) -> *mut u32 {
        (UART_VA + off) as *mut u32
    }

    fn read_reg(off: u64) -> u32 {
        // SAFETY: the register page is mapped at UART_VA by `init`.
        unsafe { core::ptr::read_volatile(reg(off)) }
    }

    fn write_reg(off: u64, v: u32) {
        // SAFETY: as in `read_reg`.
        unsafe { core::ptr::write_volatile(reg(off), v) }
    }

    /// Maps the register page and enables the receive interrupts.
    pub fn init() -> u64 {
        let status = syscall(Syscall::FrameMap, UART, [UART_VA, 1, 0, 0]).status;
        if status == 0 {
            write_reg(IMSC, read_reg(IMSC) | RX_INTERRUPTS);
        }
        status
    }

    /// The PL011 is always there on the machines the shell runs on.
    pub fn present() -> bool {
        true
    }

    pub fn try_read() -> Option<u8> {
        (read_reg(FR) & FR_RXFE == 0).then(|| read_reg(DR) as u8)
    }

    pub fn write(b: u8) {
        while read_reg(FR) & FR_TXFF != 0 {
            core::hint::spin_loop();
        }
        write_reg(DR, b as u32);
    }

    pub fn clear_interrupt() {
        write_reg(ICR, RX_INTERRUPTS);
    }
}

/// What the shell talks through: the UART if there is one, and the
/// screen and the PS/2 keyboard if it was given them.
struct Devices {
    uart: bool,
    keyboard: Option<ps2::Keyboard>,
    /// How far into a terminal's escape sequence (an arrow, Home, ...)
    /// the UART is, and the number in it so far.
    escape: u8,
    number: u8,
}

static mut DEVICES: Devices = Devices {
    uart: true,
    keyboard: None,
    escape: 0,
    number: 0,
};

fn devices() -> &'static mut Devices {
    // SAFETY: only the shell's main thread touches it (the echo thread
    // never prints), and nothing holds it past a call.
    unsafe { &mut *core::ptr::addr_of_mut!(DEVICES) }
}

fn put_byte(b: u8) {
    if devices().uart {
        uart::write(b);
    }
    screen::write(&[b]);
}

/// The console: output goes to the UART, and to the screen if there is one.
struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                put_byte(b'\r');
            }
            put_byte(b);
        }
        Ok(())
    }
}

/// The serial console alone: what the screen shows its own way.
struct Serial;

impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        serial_bytes(s.as_bytes());
        Ok(())
    }
}

fn serial_bytes(text: &[u8]) {
    if !devices().uart {
        return;
    }
    for &b in text {
        if b == b'\n' {
            uart::write(b'\r');
        }
        uart::write(b);
    }
}

/// `s` as the screen's bytes: ASCII as it is, and the console's own
/// characters (`DOT`, `UP`, ... written as `char`s, U+0080 to U+0083) as
/// their single bytes.
fn glyphs(s: &str, mut f: impl FnMut(u8)) {
    for c in s.chars() {
        let c = c as u32;
        f(if c <= u32::from(DOWN) { c as u8 } else { b'?' });
    }
}

/// The screen alone, in ink `0`.
struct Screen(Ink);

impl Write for Screen {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        screen::ink(self.0);
        glyphs(s, |b| screen::write(&[b]));
        screen::ink(Ink::Text);
        Ok(())
    }
}

macro_rules! outln {
    ($($arg:tt)*) => {{ let _ = writeln!(Console, $($arg)*); }};
}
macro_rules! out {
    ($($arg:tt)*) => {{ let _ = write!(Console, $($arg)*); }};
}
/// To the serial console only.
macro_rules! sout {
    ($($arg:tt)*) => {{ let _ = write!(Serial, $($arg)*); }};
}
/// To the screen only, in an ink.
macro_rules! scr {
    ($ink:expr, $($arg:tt)*) => {{ let _ = write!(Screen($ink), $($arg)*); }};
}

/// What byte `b` from a serial terminal presses, following its escape
/// sequences for the arrows, Home, End and Delete.
fn serial_key(b: u8) -> Option<Key> {
    let d = devices();
    match d.escape {
        1 => {
            d.escape = if b == b'[' || b == b'O' { 2 } else { 0 };
            d.number = 0;
            None
        }
        2 => {
            if b.is_ascii_digit() {
                d.number = d.number.saturating_mul(10).saturating_add(b - b'0');
                return None;
            }
            d.escape = 0;
            match b {
                b'A' => Some(Key::Up),
                b'B' => Some(Key::Down),
                b'C' => Some(Key::Right),
                b'D' => Some(Key::Left),
                b'H' => Some(Key::Home),
                b'F' => Some(Key::End),
                b'~' => match d.number {
                    1 | 7 => Some(Key::Home),
                    4 | 8 => Some(Key::End),
                    3 => Some(Key::Delete),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => match b {
            0x1b => {
                d.escape = 1;
                None
            }
            b'\r' | b'\n' => Some(Key::Enter),
            0x08 | 0x7f => Some(Key::Backspace),
            b'\t' => Some(Key::Tab),
            0x0c => Some(Key::Clear),
            0x03 => Some(Key::Cancel),
            0x15 => Some(Key::KillLine),
            0x01 => Some(Key::Home),
            0x05 => Some(Key::End),
            0x20..=0x7e => Some(Key::Char(b)),
            _ => None,
        },
    }
}

/// Next key pressed: whatever the UART or the keyboard holds, else sleep
/// until the UART's interrupt, or with a keyboard or a screen until the
/// next tick at the latest (the keyboard is polled, the cursor blinks and
/// the bar's clock moves), on the same notification.
fn get_key() -> Key {
    loop {
        if devices().uart {
            while let Some(b) = uart::try_read() {
                if let Some(k) = serial_key(b) {
                    return k;
                }
            }
        }
        if let Some(k) = devices().keyboard.as_mut().and_then(|k| k.poll()) {
            return k;
        }
        let ticking = devices().keyboard.is_some() || screen::present();
        if ticking {
            syscall(Syscall::TimerSignal, UART_NTFN, [1, 0, 0, 0]);
        }
        syscall(Syscall::Wait, UART_NTFN, [0; 4]);
        if devices().uart {
            uart::clear_interrupt();
            syscall(Syscall::IrqAck, UART_IRQ, [0; 4]);
        }
        if let Some(k) = devices().keyboard.as_ref() {
            k.ack();
        }
        if ticking {
            status::tick();
        }
    }
}

/// Waits for a character, for the log pager's single-key prompt.
fn get_byte() -> u8 {
    loop {
        match get_key() {
            Key::Char(b) => return b,
            Key::Enter => return b'\n',
            Key::Backspace => return 0x08,
            Key::Cancel => return 0x03,
            _ => {}
        }
    }
}

static mut EDITOR: Editor = Editor::new();

fn editor() -> &'static mut Editor {
    // SAFETY: only the shell's main thread edits, and nothing holds it
    // past a call.
    unsafe { &mut *core::ptr::addr_of_mut!(EDITOR) }
}

/// What the serial terminal shows of the line, to update it with as few
/// bytes as can be: typing and Backspace at the end of the line send what
/// they always did, anything else redraws the line.
struct Shown {
    line: [u8; LINE_MAX],
    len: usize,
    cursor: usize,
}

impl Shown {
    const fn new() -> Shown {
        Shown { line: [0; LINE_MAX], len: 0, cursor: 0 }
    }

    fn update(&mut self, line: &[u8], cursor: usize) {
        let (len, old) = (line.len(), &self.line[..self.len]);
        let at_end = self.cursor == self.len && cursor == len;
        if at_end && len == old.len() + 1 && line.starts_with(old) {
            serial_bytes(&line[len - 1..]);
        } else if at_end && len + 1 == old.len() && old.starts_with(line) {
            serial_bytes(b"\x08 \x08");
        } else if line != old || cursor != self.cursor {
            serial_bytes(b"\r");
            serial_bytes(PROMPT.as_bytes());
            serial_bytes(line);
            let extra = old.len().saturating_sub(len);
            for _ in 0..extra {
                serial_bytes(b" ");
            }
            for _ in 0..extra + len - cursor {
                serial_bytes(b"\x08");
            }
        }
        self.line[..len].copy_from_slice(line);
        self.len = len;
        self.cursor = cursor;
    }
}

/// Shows a new prompt on both consoles.
fn prompt() {
    sout!("{PROMPT}");
    screen::prompt();
}

/// Reads a line into the editor, showing it as it is edited. False if it
/// was dropped (Control-C).
fn read_line() -> bool {
    let e = editor();
    let mut shown = Shown::new();
    loop {
        match e.key(get_key(), COMMANDS) {
            Action::Nothing => {}
            Action::Edited => {
                shown.update(e.line(), e.cursor());
                screen::edit(e.line(), e.cursor());
            }
            Action::Submit => {
                sout!("\n");
                screen::submit();
                return true;
            }
            Action::Cancel => {
                sout!("^C\n");
                screen::submit();
                return false;
            }
            Action::Clear => {
                sout!("\x1b[2J\x1b[H");
                screen::clear();
                prompt();
                shown = Shown::new();
                shown.update(e.line(), e.cursor());
                screen::edit(e.line(), e.cursor());
            }
            Action::Candidates => {
                sout!("\n");
                screen::submit();
                for (i, c) in e.candidates(COMMANDS).enumerate() {
                    let gap = if i == 0 { "" } else { "  " };
                    sout!("{gap}{c}");
                    scr!(Ink::Muted, "{gap}{c}");
                }
                sout!("\n");
                scr!(Ink::Muted, "\n");
                prompt();
                shown = Shown::new();
                shown.update(e.line(), e.cursor());
                screen::edit(e.line(), e.cursor());
            }
        }
    }
}

// ---- the status bar ----------------------------------------------------

/// A line built without a heap.
struct Buf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Buf<N> {
    const fn new() -> Self {
        Buf { bytes: [0; N], len: 0 }
    }

    fn push(&mut self, b: &[u8]) {
        let n = b.len().min(N - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> Write for Buf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        glyphs(s, |b| self.push(&[b]));
        Ok(())
    }
}

/// The bar along the top of the screen: the machine on the left (what the
/// boot log said of it), how long it has been up and the time on the
/// right, once a second.
mod status {
    use super::*;

    struct Status {
        machine: Buf<64>,
        /// The real-time clock at boot, if there is one.
        boot: Option<u64>,
        ticks: u64,
        right: Buf<32>,
    }

    static mut STATUS: Status = Status {
        machine: Buf::new(),
        boot: None,
        ticks: 0,
        right: Buf::new(),
    };

    fn status() -> &'static mut Status {
        // SAFETY: only the shell's main thread draws.
        unsafe { &mut *core::ptr::addr_of_mut!(STATUS) }
    }

    fn time() -> Option<u64> {
        let r = syscall(Syscall::Time, 0, [0; 4]);
        (r.status == 0).then_some(r.msg[0])
    }

    /// The number just after `[ok] ` on the boot log's line with `needle`.
    fn from_log(needle: &[u8]) -> Option<u64> {
        let line = screen::log_line_with(needle)?;
        let rest = line.strip_prefix(b"[ok] ")?;
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        core::str::from_utf8(&rest[..digits]).ok()?.parse().ok()
    }

    pub fn init() {
        let s = status();
        s.boot = time();
        for b in superior_sys::ARCH.bytes() {
            s.machine.push(&[if b == b'_' { b'-' } else { b }]);
        }
        if let Some(n) = from_log(b" CPUs online") {
            let _ = write!(s.machine, " {} {n} CPU{}", DOT as char, if n == 1 { "" } else { "s" });
        }
        if let Some(n) = from_log(b" MiB of spare RAM") {
            let _ = write!(s.machine, " {} {n} MiB free", DOT as char);
        }
        draw();
    }

    fn draw() {
        let s = status();
        let up = match (s.boot, time()) {
            (Some(boot), Some(now)) => now.saturating_sub(boot),
            _ => s.ticks / 100,
        };
        let mut right = Buf::<32>::new();
        let _ = write!(right, "up {}:{:02}:{:02}", up / 3600, up / 60 % 60, up % 60);
        let clock = time().map(|t| t % 86_400);
        if right.as_bytes() == s.right.as_bytes() && s.ticks > 0 {
            return;
        }
        s.right = right;
        let mut hm = Buf::<8>::new();
        if let Some(t) = clock {
            let _ = write!(hm, "   {:02}:{:02}", t / 3600, t / 60 % 60);
        }
        screen::bar(
            &[(b"SUPERIOR", Ink::Accent), (b"   ", Ink::Muted), (s.machine.as_bytes(), Ink::Muted)],
            &[(s.right.as_bytes(), Ink::Muted), (hm.as_bytes(), Ink::Text)],
        );
    }

    /// One tick (about): the cursor blinks, and each second the bar.
    pub fn tick() {
        let s = status();
        s.ticks += 1;
        screen::tick();
        if s.ticks.is_multiple_of(100) {
            draw();
        }
    }
}

// ---- commands ----------------------------------------------------------

/// The commands: their line in the serial `help` (the screen shows its
/// first 16 characters as the usage), and the screen's shorter line.
const HELP: &[(&str, &str)] = &[
    ("help            this list", "this list"),
    ("about           what is running", "what is running"),
    ("echo <text>     print <text>", "print the text"),
    ("sleep <ticks>   sleep on the timer notification (100 ticks a second)", "wait, in ticks of 10 ms"),
    ("ipc [rounds]    time call/reply round trips to a thread this shell starts", "time IPC round trips"),
    ("latency [ticks] timer wake-up jitter over <ticks> ticks (500 by default)", "timer wake-up jitter"),
    ("clear           clear the screen (Control-L)", "clear the screen (Ctrl-L)"),
    ("log [text]      the kernel's boot log (only lines with <text>)", "the kernel's boot log"),
    ("suspend [secs]  sleep the machine (to RAM where it can), 10 s by default", "suspend the machine"),
    ("shutdown        power off (exits QEMU)", "power off"),
    ("reboot          restart the machine (through the keyboard controller)", "restart the machine"),
];

fn help() {
    sout!("commands:\n");
    for &(line, short) in HELP {
        if line.starts_with("reboot") && devices().keyboard.is_none() {
            continue;
        }
        sout!("  {line}\n");
        // `get`, not `[..16]`: a slice of a `str` panics through code that
        // does not link position-independent on AArch64.
        let usage = line.get(..16).unwrap_or(line).trim_end();
        scr!(Ink::Strong, "{usage:<16}");
        scr!(Ink::Muted, "{short}\n");
    }
    scr!(Ink::Muted, "\nTab completes {} {}{} history {} Ctrl-U clears the line\n", DOT as char, UP as char, DOWN as char, DOT as char);
}

fn about() {
    outln!(
        "Superior {} on {}",
        env!("CARGO_PKG_VERSION"),
        superior_sys::ARCH
    );
    outln!("This shell is a user process and its own serial driver: the kernel");
    outln!("gave it the UART and its interrupt line as capabilities.");
    if devices().keyboard.is_some() {
        outln!("It also reads the PS/2 keyboard and draws on the boot framebuffer,");
        outln!("given to it as an I/O-port capability and as device memory.");
    }
}

/// A command that is not one: say so, and suggest the likeliest.
fn unknown(word: &str) {
    match suggest(word, COMMANDS) {
        Some(s) => {
            sout!("unknown command: {word} (did you mean '{s}'?)\n");
            scr!(Ink::Error, "no command '{word}'.");
            scr!(Ink::Muted, " did you mean ");
            scr!(Ink::Strong, "{s}");
            scr!(Ink::Muted, "?\n");
        }
        None => {
            sout!("unknown command: {word} (try 'help')\n");
            scr!(Ink::Error, "no command '{word}'.");
            scr!(Ink::Muted, " type 'help' to see them all.\n");
        }
    }
}

fn reboot() {
    if devices().keyboard.is_none() {
        outln!("reboot needs the keyboard controller (boot the console image)");
        return;
    }
    outln!("restarting");
    if let Some(k) = devices().keyboard.as_ref() {
        k.reset_machine();
    }
    // The reset takes a moment; if it never comes, say so.
    for _ in 0..100 {
        syscall(Syscall::Wait, TIMER, [0; 4]);
    }
    outln!("the machine did not restart");
}

fn sleep(arg: &str) {
    let Ok(ticks) = arg.trim().parse::<u32>() else {
        outln!("usage: sleep <ticks>");
        return;
    };
    for _ in 0..ticks {
        syscall(Syscall::Wait, TIMER, [0; 4]);
    }
    outln!("slept {ticks} ticks");
}

/// Answers each call with its first word plus one, and with two
/// timestamps: when the call arrived and when the reply started. With the
/// caller's own timestamps these split a round trip into its call and
/// reply halves, measured one way each as seL4's sel4bench does (both
/// threads share a core, so they share the time-stamp counter).
extern "C" fn echo_server(_: u64) -> ! {
    let mut r = syscall(Syscall::Recv, ECHO_SLOT, [0; 4]);
    loop {
        let arrived = cycles();
        let n = r.msg[0] + 1;
        let replying = cycles();
        r = syscall(Syscall::ReplyRecv, ECHO_SLOT, [n, arrived, replying, 0]);
    }
}

/// Starts the echo thread on first use: an endpoint, a thread and its
/// stack, all made from this shell's untyped memory.
fn start_echo() -> Result<(), u64> {
    let check = |status: u64| if status == 0 { Ok(()) } else { Err(status) };
    let retype =
        |ty: ObjectType, dst: u64| syscall(Syscall::Retype, UNTYPED, [ty as u64, 0, dst, 0]).status;
    check(retype(ObjectType::Endpoint, ECHO_EP))?;
    check(retype(ObjectType::Thread, ECHO_TCB))?;
    check(retype(ObjectType::Frame, ECHO_STACK))?;
    check(syscall(Syscall::FrameMap, ECHO_STACK, [ECHO_STACK_VA, 1, 0, 0]).status)?;
    let tcb = |op: Syscall, args: [u64; 4]| syscall(op, ECHO_TCB, args).status;
    check(tcb(
        Syscall::ThreadCopyCap,
        [ECHO_EP, ECHO_SLOT, RIGHT_READ | RIGHT_WRITE, 0],
    ))?;
    let entry = echo_server as *const () as u64;
    check(tcb(
        Syscall::ThreadConfigure,
        [entry, ECHO_STACK_VA + 0x1000, 0, 10],
    ))?;
    check(tcb(Syscall::ThreadResume, [0; 4]))
}

/// Histograms of timings in 8-cycle buckets, for medians: under a
/// hypervisor a few rounds are stretched by host interrupts, which move the
/// mean but not the median.
const BUCKETS: usize = 1024;
const BUCKET_CYCLES: u64 = 8;

struct Histogram([u32; BUCKETS]);

impl Histogram {
    fn add(&mut self, cycles: u64) {
        let b = ((cycles / BUCKET_CYCLES) as usize).min(BUCKETS - 1);
        self.0[b] += 1;
    }

    /// The value below which `pct` percent of samples fall.
    fn percentile(&self, pct: u64) -> u64 {
        let total: u64 = self.0.iter().map(|&n| n as u64).sum();
        let want = (total * pct).div_ceil(100).max(1);
        let mut seen = 0;
        for (b, &n) in self.0.iter().enumerate() {
            seen += n as u64;
            if seen >= want {
                return b as u64 * BUCKET_CYCLES;
            }
        }
        BUCKETS as u64 * BUCKET_CYCLES
    }
}

/// A percentile, written with a `+` when it is the histogram's last
/// bucket: the timings ran past what the histogram holds, so the true
/// value is that or more.
struct Cycles(u64);

impl fmt::Display for Cycles {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.0 >= (BUCKETS as u64 - 1) * BUCKET_CYCLES {
            write!(f, "{}+", self.0)
        } else {
            write!(f, "{}", self.0)
        }
    }
}

static mut HISTOGRAMS: [Histogram; 3] = [
    Histogram([0; BUCKETS]),
    Histogram([0; BUCKETS]),
    Histogram([0; BUCKETS]),
];

fn ipc(arg: &str, started: &mut bool) {
    let rounds = match arg.trim() {
        "" => 10_000,
        a => match a.parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => {
                outln!("usage: ipc [rounds]");
                return;
            }
        },
    };
    if !*started {
        if let Err(e) = start_echo() {
            outln!("could not start the echo thread: error {e}");
            return;
        }
        *started = true;
    }
    // Warm caches and TLBs first; these rounds are not counted.
    for i in 0..rounds.min(1000) {
        syscall(Syscall::Call, ECHO_EP, [i, 0, 0, 0]);
    }
    // SAFETY: the shell is the only thread touching these, and only here.
    let [round, call, reply] = unsafe { &mut *core::ptr::addr_of_mut!(HISTOGRAMS) };
    for h in [&mut *round, &mut *call, &mut *reply] {
        h.0 = [0; BUCKETS];
    }
    let (mut min, mut max, mut total) = (u64::MAX, 0u64, 0u64);
    let (mut call_total, mut reply_total) = (0u64, 0u64);
    for i in 0..rounds {
        let t0 = cycles();
        let r = syscall(Syscall::Call, ECHO_EP, [i, 0, 0, 0]);
        let t1 = cycles();
        if r.status != 0 || r.msg[0] != i + 1 {
            outln!("round {i} failed: status {} reply {}", r.status, r.msg[0]);
            return;
        }
        let dt = t1.wrapping_sub(t0);
        min = min.min(dt);
        max = max.max(dt);
        total += dt;
        let (c, rp) = (r.msg[1].wrapping_sub(t0), t1.wrapping_sub(r.msg[2]));
        call_total += c;
        reply_total += rp;
        round.add(dt);
        call.add(c);
        reply.add(rp);
    }
    outln!(
        "{rounds} round trips to another thread: min {min} cycles, mean {} cycles",
        total / rounds
    );
    outln!(
        "one way: call {} cycles, reply {} cycles (mean)",
        call_total / rounds,
        reply_total / rounds
    );
    outln!(
        "one way: call {} cycles, reply {} cycles (median); round trip median {}, 90th percentile {}",
        Cycles(call.percentile(50)),
        Cycles(reply.percentile(50)),
        Cycles(round.percentile(50)),
        Cycles(round.percentile(90))
    );
    outln!(
        "round trip p50 {} / p99 {} / max {max} cycles",
        Cycles(round.percentile(50)),
        Cycles(round.percentile(99))
    );
}

/// Timer wake-ups timed on the cycle counter, as many as fit here.
const MAX_WAKES: usize = 2000;
static mut WAKES: [u64; MAX_WAKES] = [0; MAX_WAKES];

/// How late the shell wakes on the timer: `arg` ticks (500 by default)
/// waited one at a time, each interval timed on the cycle counter. The
/// median interval is a tick (10 ms), which also gives the counter's
/// rate; each wake's jitter is how far its interval is from that, in
/// microseconds. Interrupt latency, scheduling and the kernel's timer path
/// all show up in it.
fn latency(arg: &str) {
    let n = match arg.trim() {
        "" => 500,
        a => match a.parse::<usize>() {
            Ok(n) if (10..=MAX_WAKES).contains(&n) => n,
            _ => {
                outln!("usage: latency [ticks, 10 to {MAX_WAKES}]");
                return;
            }
        },
    };
    outln!("timing {n} timer wake-ups ({} s)...", n / 100);
    // SAFETY: the shell's main thread is the only one touching it, and
    // only here.
    let dts = unsafe { &mut *core::ptr::addr_of_mut!(WAKES) };
    // Line up with a tick first.
    syscall(Syscall::Wait, TIMER, [0; 4]);
    let mut last = cycles();
    for dt in dts.iter_mut().take(n) {
        syscall(Syscall::Wait, TIMER, [0; 4]);
        let now = cycles();
        *dt = now.wrapping_sub(last);
        last = now;
    }
    let dts = &mut dts[..n];
    dts.sort_unstable();
    let tick = dts[n / 2].max(1);
    // Deviations from a tick, in nanoseconds (a tick is 10^7 ns).
    let mut worst_late = 0u64;
    let mut worst_early = 0u64;
    for &dt in dts.iter() {
        if dt > tick {
            worst_late = worst_late.max(dt - tick);
        } else {
            worst_early = worst_early.max(tick - dt);
        }
    }
    for dt in dts.iter_mut() {
        *dt = dt.abs_diff(tick);
    }
    dts.sort_unstable();
    let ns = |c: u64| c as u128 * 10_000_000 / tick as u128;
    let us = |c: u64| {
        let n = ns(c);
        Micros(n)
    };
    outln!("tick: {tick} cycles (the counter runs at {} MHz)", tick / 10_000);
    outln!(
        "wake-up jitter: p50 {} / p99 {} / max {} us (latest {} us late, earliest {} us early)",
        us(dts[n / 2]),
        us(dts[(n * 99).div_ceil(100) - 1]),
        us(dts[n - 1]),
        us(worst_late),
        us(worst_early)
    );
}

/// Nanoseconds, written as microseconds with one decimal.
struct Micros(u128);

impl fmt::Display for Micros {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}", self.0 / 1000, self.0 % 1000 / 100)
    }
}

/// Asks the Component Manager to suspend the machine for `arg` seconds
/// (10 by default): to RAM (ACPI S3) where the firmware allows, else to
/// idle. The kernel's own log says which, and how it woke (`log power`).
fn suspend(arg: &str) {
    let secs = match arg.trim() {
        "" => 10,
        a => match a.parse::<u64>() {
            Ok(n) if (1..=3600).contains(&n) => n,
            _ => {
                outln!("usage: suspend [seconds, 1 to 3600]");
                return;
            }
        },
    };
    outln!("suspending for up to {secs} s (the power button or a key may wake it sooner)");
    let r = syscall(Syscall::Call, CONTROL, [superior_objects::interfaces::power::OP_SUSPEND, secs * 100, 0, 0]);
    // A suspend to RAM resets the PS/2 controller (its configuration, the
    // keyboard's interrupt with it): set it up again.
    if devices().keyboard.is_some() {
        devices().keyboard = ps2::Keyboard::new(PS2_DATA, PS2_STATUS, PS2_IRQ, UART_NTFN);
        // Flash the keyboard's lights three times: seen even if the
        // screen did not come back, so a wake can be told from a hang.
        if let Some(k) = devices().keyboard.as_ref() {
            for _ in 0..3 {
                k.leds(7);
                for _ in 0..25 {
                    syscall(Syscall::Wait, TIMER, [0; 4]);
                }
                k.leds(0);
                for _ in 0..25 {
                    syscall(Syscall::Wait, TIMER, [0; 4]);
                }
            }
        }
    }
    match (r.status, r.msg[0]) {
        (0, 0) => outln!("resumed (see 'log power')"),
        (0, s) => outln!("the Component Manager refused: status {s}"),
        (e, _) => outln!("no suspend here (error {e}): boot the console image"),
    }
}

/// Clears the screen, and a serial terminal (ANSI: erase all, cursor home).
fn clear() {
    if devices().uart {
        for &b in b"\x1b[2J\x1b[H" {
            uart::write(b);
        }
    }
    screen::clear();
}

/// The kernel's log as read back, kept here (static, not on the shell's
/// small stack): as much as the kernel keeps.
const LOG_MAX: usize = 32 * 1024;
static mut LOG: [u8; LOG_MAX] = [0; LOG_MAX];
const MORE: &str = "-- more: any key, q to stop --";

/// The kernel's log, read back (`KernelLog`) into [`LOG`], or the
/// call's error.
fn kernel_log() -> Result<&'static [u8], u64> {
    let first = syscall(Syscall::KernelLog, 0, [0; 4]);
    if first.status != 0 {
        return Err(first.status);
    }
    // SAFETY: the shell's main thread is the only one touching it, and
    // only here; callers are done with the last read before the next.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(LOG) };
    let total = (first.msg[0] as usize).min(LOG_MAX);
    let mut at = 0;
    while at < total {
        let r = syscall(Syscall::KernelLog, at as u64, [0; 4]);
        if r.status != 0 {
            break;
        }
        for (i, b) in r.msg[1..4].iter().flat_map(|w| w.to_le_bytes()).enumerate() {
            if at + i < total {
                buf[at + i] = b;
            }
        }
        at += 24;
    }
    Ok(&buf[..at.min(total)])
}

/// The line the kernel logs when built with `insecure-dma`.
const INSECURE_DMA: &[u8] = b"INSECURE DMA";

/// Repeats the kernel's insecure-DMA warning after the screen is cleared,
/// so it is seen on every boot of such an image.
fn warn_insecure_dma() {
    let Ok(text) = kernel_log() else { return };
    if text.windows(INSECURE_DMA.len()).any(|w| w == INSECURE_DMA) {
        sout!(
            "\n!!! INSECURE DMA image: no IOMMU protection. Any device driver can read or\n\
             !!! write all memory. For development on this machine only; never ship it.\n"
        );
    }
}

/// Prints the kernel's log (`KernelLog`), or only its lines that contain
/// `filter`. The screen showed the boot log only until user space took
/// it; this shows it again. With the screen as the only console, a
/// screenful at a time.
fn log(filter: &str) {
    let text = match kernel_log() {
        Ok(text) => text,
        Err(status) => {
            outln!("the kernel does not keep its log here (error {status})");
            return;
        }
    };
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let filter = filter.trim().as_bytes();
    // A page is the screen less a row for the "more" line.
    let page = match screen::cells() {
        Some((columns, rows)) if !devices().uart => Some((columns, rows.saturating_sub(1).max(1))),
        _ => None,
    };
    let mut used = 0;
    let mut shown = 0;
    for line in text.split(|&b| b == b'\n') {
        if !filter.is_empty() && !line.windows(filter.len()).any(|w| w == filter) {
            continue;
        }
        if let Some((columns, rows)) = page {
            let height = line.len().div_ceil(columns).max(1);
            if used > 0 && used + height > rows {
                if !more() {
                    return;
                }
                used = 0;
            }
            used += height;
        }
        for &b in line {
            put_byte(match b {
                0x20..=0x7e => b,
                b'\t' => b' ',
                b'\r' => continue,
                _ => b'?',
            });
        }
        out!("\n");
        shown += 1;
    }
    if shown == 0 {
        outln!("no lines with {:?}", core::str::from_utf8(filter).unwrap_or(""));
    }
}

/// Asks to go on; false if the answer is q. The question is rubbed out.
fn more() -> bool {
    out!("{MORE}");
    let b = get_byte();
    for _ in 0..MORE.len() {
        out!("\x08 \x08");
    }
    !matches!(b, b'q' | b'Q')
}

fn shutdown() -> ! {
    outln!("powering off");
    syscall(Syscall::IoPortOut, EXIT_PORT, [0xf4, 4, 0x10, 0]);
    // Not under QEMU: stop here.
    loop {
        syscall(Syscall::Wait, UART_NTFN, [0; 4]);
    }
}

// On seL4 the runtime in superior-sys owns `_start` and calls this.
#[cfg_attr(not(feature = "sel4"), unsafe(no_mangle))]
#[cfg_attr(feature = "sel4", unsafe(export_name = "superior_main"))]
pub extern "C" fn _start(_: u64) -> ! {
    let mapped = uart::init();
    let bound = syscall(Syscall::IrqSetNotification, UART_IRQ, [UART_NTFN, 0, 0, 0]);
    devices().uart = uart::present();
    let screen = screen::init(FB_MEMORY, FB_FRAME);
    devices().keyboard = ps2::Keyboard::new(PS2_DATA, PS2_STATUS, PS2_IRQ, UART_NTFN);
    sout!("\nSuperior shell. Type 'help' for commands.\n");
    warn_insecure_dma();
    if devices().uart && (mapped != 0 || bound.status != 0) {
        sout!(
            "(serial interrupt not set up: map {mapped}, bind {})\n",
            bound.status
        );
    }
    if let Some((w, h)) = screen {
        let keyboard = match devices().keyboard.as_ref() {
            Some(k) if k.interrupts() => "the PS/2 keyboard on IRQ 1",
            Some(_) => "the PS/2 keyboard",
            None => "no keyboard",
        };
        let serial = if devices().uart { "and COM1" } else { "no serial port" };
        sout!("Console on the screen ({w}x{h}), {keyboard}, {serial}.\n");
        status::init();
        screen::style(Ink::Text, PROMPT_COL);
        screen::write(superior_console::WELCOME);
        screen::ink(Ink::Muted);
        screen::write(superior_console::HINT);
        screen::style(Ink::Text, OUTPUT_COL);
    }
    let mut echo_started = false;
    loop {
        prompt();
        if !read_line() {
            editor().finish();
            continue;
        }
        let mut buf = [0u8; LINE_MAX];
        let len = editor().line().len();
        buf[..len].copy_from_slice(editor().line());
        editor().finish();
        let line = core::str::from_utf8(&buf[..len]).unwrap_or("").trim();
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        match cmd {
            "" => {}
            "help" => help(),
            "about" => about(),
            "echo" => outln!("{arg}"),
            "sleep" => sleep(arg),
            "ipc" => ipc(arg, &mut echo_started),
            "latency" => latency(arg),
            "log" => log(arg),
            "clear" => clear(),
            "suspend" => suspend(arg),
            "shutdown" | "exit" => shutdown(),
            "reboot" => reboot(),
            other => unknown(other),
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    outln!("shell panic");
    loop {
        syscall(Syscall::Wait, UART_NTFN, [0; 4]);
    }
}
