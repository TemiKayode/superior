//! The record window: what Sentinel holds (`record` in the interfaces),
//! newest first, a page at a time: who lent to whom, what was opened or
//! cloned through each lease, and when it ended. It can only read. The
//! names are the Component Manager's (`record::OP_NAME`).
//!
//! It looks again a few times a second, so what happens shows as it does.
//! It shows no times yet, and after a reboot the record is empty.
//!
//! `cargo xtask record-test` (`boot/record.manifest`) lays out the same
//! window to check screenshots.
//!
//! Slots: 0 the compositor's `window`, 1 memory, 2 the notification the
//! compositor signals (made here), 3 the Component Manager, 4 Sentinel's
//! record, 8 on the window's pages.

#![no_std]
#![no_main]

use core::fmt::Write;
use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_objects::idl::window;
use superior_objects::interfaces::{Status, record};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};
use superior_toolkit::{Event, Id, MAX_TEXT, Rect, Surface, Ui};

const WINDOWS: u64 = 0;
const MEMORY: u64 = 1;
const NTFN: u64 = 2;
const MANAGER: u64 = 3;
const RECORD: u64 = 4;
/// `[OP_EXIT, failures]` to the Component Manager: stop for good.
const OP_EXIT: u64 = 5;
const PAGE_SLOTS: u64 = 8;
const VA: u64 = USER_BASE + 0x4000_0000;
const SIZE: (u32, u32) = (400, 200);
const AT: (u64, u64) = (240, 150);
const ROWS: usize = 5;
/// Component numbers that can be in an entry: 1 to this.
const NUMBERS: usize = 16;

macro_rules! say {
    ($($t:tt)*) => { print_line(format_args!("record: {}", format_args!($($t)*))) };
}

fn pages() -> u64 {
    (SIZE.0 as u64 * SIZE.1 as u64 * 4).div_ceil(4096)
}

fn ask_window(m: [u64; 4], grant: Option<u64>) -> Option<[u64; 4]> {
    let x = CapTransfer { grant: grant.map(|s| s as u16), accept: None };
    let r = syscall_x(Syscall::Call, WINDOWS, m, x);
    (r.status == 0).then_some(r.msg)
}

fn ok(m: Option<[u64; 4]>) -> bool {
    m.is_some_and(|m| m[0] == 0)
}

/// A line of the list, cut at what the toolkit holds.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Line {
    b: [u8; MAX_TEXT],
    len: usize,
}

const BLANK: Line = Line { b: [0; MAX_TEXT], len: 0 };

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for c in s.chars() {
            let n = c.len_utf8();
            if self.len + n > MAX_TEXT {
                break;
            }
            c.encode_utf8(&mut self.b[self.len..self.len + n]);
            self.len += n;
        }
        Ok(())
    }
}

impl Line {
    fn text(&self) -> &str {
        core::str::from_utf8(&self.b[..self.len]).unwrap_or("?")
    }
}

/// The names asked for so far, by component number.
struct Names {
    b: [[u8; 24]; NUMBERS + 1],
}

impl Names {
    fn get(&mut self, k: u64) -> &str {
        let k = k as usize;
        if k == 0 || k > NUMBERS {
            return "?";
        }
        if self.b[k][0] == 0 {
            let r = syscall(Syscall::Call, MANAGER, [record::OP_NAME, k as u64, 0, 0]);
            if r.status == 0 && r.msg[0] == Status::Ok as u64 {
                for (w, out) in r.msg[1..].iter().zip(self.b[k].chunks_mut(8)) {
                    out.copy_from_slice(&w.to_le_bytes());
                }
            }
        }
        let len = self.b[k].iter().position(|&c| c == 0).unwrap_or(24);
        match core::str::from_utf8(&self.b[k][..len]) {
            Ok(s) if !s.is_empty() => s,
            _ => "?",
        }
    }
}

/// One entry said in words.
fn describe(names: &mut Names, what: u64) -> Line {
    let (kind, times) = (what & 0xffff, what >> 48);
    let (lender, borrower) = (what >> 16 & 0xffff, what >> 32 & 0xffff);
    let mut who = Line { ..BLANK };
    let _ = who.write_str(names.get(lender));
    let mut to = Line { ..BLANK };
    let _ = to.write_str(if borrower == 0 { "?" } else { names.get(borrower) });
    let (who, to) = (who.text(), to.text());
    let mut l = BLANK;
    let _ = match kind {
        record::LENT if borrower == 0 => write!(l, "{who} lent a folder"),
        record::LENT => write!(l, "{who} lent to {to}"),
        record::OPENED => write!(l, "{to} opened {who}'s"),
        record::CLONED => write!(l, "{to} cloned {who}'s"),
        record::ENDED if borrower == 0 => write!(l, "{who}'s loan ended"),
        record::ENDED => write!(l, "{who}'s loan to {to} ended"),
        _ => write!(l, "{who}: something else"),
    };
    if times > 1 {
        let _ = write!(l, ", {times}x");
    }
    l
}

/// What a page shows.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Page {
    lines: [Line; ROWS],
    n: usize,
    /// Whether older entries follow.
    more: bool,
    /// Entries ever made.
    made: u64,
}

fn read_page(names: &mut Names, page: usize) -> Page {
    let mut p = Page { lines: [BLANK; ROWS], n: 0, more: false, made: 0 };
    let r = syscall(Syscall::Call, RECORD, [record::COUNT, 0, 0, 0]);
    if r.status != 0 || r.msg[0] != Status::Ok as u64 {
        return p;
    }
    p.made = r.msg[1];
    let mut next = p.made.checked_sub(1);
    let mut skip = page * ROWS;
    // No more than the record holds, however it changes meanwhile.
    for _ in 0..record::KEPT {
        let Some(from) = next else { break };
        let r = syscall(Syscall::Call, RECORD, [record::BEFORE, from, 0, 0]);
        if r.status != 0 || r.msg[0] != Status::Ok as u64 {
            break;
        }
        next = r.msg[3].checked_sub(1);
        if skip > 0 {
            skip -= 1;
        } else if p.n < ROWS {
            p.lines[p.n] = describe(names, r.msg[1]);
            p.n += 1;
        } else {
            p.more = true;
            break;
        }
    }
    p
}

struct Widgets {
    title: Id,
    list: Id,
    newer: Id,
    older: Id,
}

fn layout(ui: &mut Ui) -> Widgets {
    let title = ui.label("");
    let list = ui.list(ROWS as u32);
    ui.begin_row();
    let newer = ui.button("Newer");
    let older = ui.button("Older");
    ui.end_row();
    Widgets { title, list, newer, older }
}

struct Viewer {
    ui: Ui,
    w: Widgets,
    names: Names,
    page: usize,
    shown: Option<(usize, Page)>,
    window: u64,
}

impl Viewer {
    fn surface(&self) -> Surface<'static> {
        let (w, h) = (self.ui.w, self.ui.h);
        // SAFETY: the window's pages are mapped, writable, in a row from
        // `VA`, and hold `w` by `h` pixels; only one surface is used at a
        // time.
        let px = unsafe { core::slice::from_raw_parts_mut(VA as *mut u32, (w * h) as usize) };
        Surface { px, w, h }
    }

    fn commit(&self, r: Rect) {
        let r = r.x as u64 | (r.y as u64) << 16 | (r.w as u64) << 32 | (r.h as u64) << 48;
        let _ = ask_window(window::commit(self.window, r), None);
    }

    /// Reads the page again, and shows it if it says something else.
    fn refresh(&mut self) {
        let mut p = read_page(&mut self.names, self.page);
        // The page emptied since: go back to the newest.
        if p.n == 0 && self.page > 0 {
            self.page = 0;
            p = read_page(&mut self.names, 0);
        }
        if self.shown == Some((self.page, p)) {
            return;
        }
        while self.ui.items(self.w.list) > 0 {
            self.ui.remove_item(self.w.list, 0);
        }
        for line in &p.lines[..p.n] {
            self.ui.push_item(self.w.list, line.text());
        }
        let mut title = BLANK;
        let _ = write!(title, "Newest first, page {}", self.page + 1);
        self.ui.set_text(self.w.title, title.text());
        self.shown = Some((self.page, p));
        self.ui.draw(&mut self.surface());
        self.commit(Rect { x: 0, y: 0, w: self.ui.w, h: self.ui.h });
        for line in &p.lines[..p.n] {
            say!("shows {}", line.text());
        }
        say!("page {}, {} entries made", self.page + 1, p.made);
    }

    /// One event from the compositor; false once the window is closed.
    fn event(&mut self, kind: u64, a: u64, b: u64) -> bool {
        let (x, y) = (a as u16 as i16 as i32, (a >> 16) as u16 as i16 as i32);
        let e = match kind {
            window::POINTER => Event::Pointer { x, y, buttons: b },
            window::WHEEL => Event::Wheel { x, y, up: b as u32 as i32 },
            window::KEY => Event::from_key(a, b),
            window::FOCUS => Event::Focus(a == 1),
            window::LEAVE => Event::Leave,
            window::CLOSE => {
                let _ = ask_window(window::destroy(self.window), None);
                say!("closed");
                syscall(Syscall::Call, MANAGER, [OP_EXIT, 0, 0, 0]);
                return false;
            }
            _ => return true,
        };
        let r = self.ui.event(e);
        let turn = match r.clicked {
            Some(id) if id == self.w.older && self.shown.is_some_and(|(_, p)| p.more) => Some(self.page + 1),
            Some(id) if id == self.w.newer && self.page > 0 => Some(self.page - 1),
            _ => None,
        };
        if !r.damage.empty() || r.clicked.is_some() {
            self.ui.draw(&mut self.surface());
            self.commit(Rect { x: 0, y: 0, w: self.ui.w, h: self.ui.h });
        }
        if let Some(page) = turn {
            self.page = page;
            self.refresh();
        }
        true
    }
}

/// Makes the window, decorated and titled, and lends it its pages.
fn open() -> Option<u64> {
    for _ in 0..50 {
        let size = SIZE.0 as u64 | (SIZE.1 as u64) << 16;
        let Some(r) = ask_window(window::create(size, AT.0 | AT.1 << 16), None) else {
            superior_sys::sleep(5);
            continue;
        };
        if r[0] != 0 {
            return None;
        }
        let n = r[1];
        let made = (0..pages()).all(|p| ok(ask_window(window::attach(n, p), Some(PAGE_SLOTS + p))))
            && ok(ask_window(window::style(n, window::DECORATED), None))
            && ok(ask_window(window::set_title(n, u64::from_le_bytes(*b"Record\0\0"), 0), None))
            && ok(ask_window(window::listen(n), Some(NTFN)));
        if made {
            return Some(n);
        }
    }
    None
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(_: u64) -> ! {
    let mut made = syscall(Syscall::Retype, MEMORY, [ObjectType::Notification as u64, 0, NTFN, 0]).status == 0;
    for p in 0..pages() {
        made &= syscall(Syscall::Retype, MEMORY, [ObjectType::Frame as u64, 0, PAGE_SLOTS + p, 0]).status == 0
            && syscall(Syscall::FrameMap, PAGE_SLOTS + p, [VA + p * 4096, 1, 0, 0]).status == 0;
    }
    if !made {
        say!("[fail] no memory");
        superior_sys::park()
    }
    let mut ui = Ui::new(SIZE.0, SIZE.1);
    let w = layout(&mut ui);
    let Some(window) = open() else {
        say!("[fail] the compositor would not show the window");
        superior_sys::park()
    };
    let mut v = Viewer { ui, w, names: Names { b: [[0; 24]; NUMBERS + 1] }, page: 0, shown: None, window };
    v.refresh();
    say!("ready");
    loop {
        syscall(Syscall::TimerSignal, NTFN, [5, 0, 0, 0]);
        syscall(Syscall::Wait, NTFN, [0; 4]);
        while let Some(m) = ask_window(window::next(v.window), None).filter(|m| m[0] == 0) {
            if !v.event(m[1], m[2], m[3]) {
                superior_sys::park()
            }
        }
        v.refresh();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print_line(format_args!("record: panic: {info}"));
    superior_sys::park()
}
