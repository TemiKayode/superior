//! The assistant's card: the window where the owner of some files says
//! what the assistant may borrow, sees what it made of them, and keeps or
//! discards it.
//!
//! Nothing is lent until "Allow": the card first says what it would lend.
//! Then it lends its `photos` folder to the assistant (`user/assistant`), pulls
//! the staged copy into its own container, out of the assistant's reach,
//! ends both leases, and only then lists the copy: what is on the card is
//! what "Keep" moves into `album`. "Discard" removes it, "Undo" takes the
//! last thing kept back out of the album and onto the card, and "Again"
//! starts over. The close box closes it, and it exits.
//!
//! With argument 1 it first makes the photos, so that there is something
//! to show (`boot/card.manifest`, `cargo xtask card-test`, which lays out
//! the same window to check screenshots).
//!
//! Unlike the other window apps it does not make its window again if the
//! compositor restarts.
//!
//! Slots: 0 the compositor's `window`, 1 memory, 2 the notification the
//! compositor signals (made here), 3 the Component Manager (to exit), 4
//! the filesystem server, 5 the assistant, 6 the filesystem to lend through, 8 on the window's pages.

#![no_std]
#![no_main]

use superior_objects::abi::{CapTransfer, ObjectType, Syscall};
use superior_objects::idl::window;
use superior_objects::interfaces::{Status, assist, fs};
use superior_sys::tree::{self, Buf, Frames, Path, call, named};
use superior_sys::{USER_BASE, print_line, syscall, syscall_x};
use superior_toolkit::{Event, Id, Rect, Surface, Ui};

const WINDOWS: u64 = 0;
const MEMORY: u64 = 1;
const NTFN: u64 = 2;
const MANAGER: u64 = 3;
const FS: u64 = 4;
const ASSISTANT: u64 = 5;
/// The filesystem, badged by the manager to lend to the assistant.
const LENDER: u64 = 6;
/// `[OP_EXIT, failures]` to the Component Manager: stop for good.
const OP_EXIT: u64 = 5;
const PAGE_SLOTS: u64 = 8;
/// The frames for the filesystem (list, data, queue), and the two leases.
const FRAME_SLOTS: u64 = 80;
const SOURCE: u64 = 83;
const STAGE: u64 = 84;
const VA: u64 = USER_BASE + 0x4000_0000;
/// Where the filesystem's frames are mapped: past the window's pages.
const FRAMES_VA: u64 = VA + 64 * 4096;
/// The window's size and where it goes; how many files the list shows.
const SIZE: (u32, u32) = (320, 200);
const AT: (u64, u64) = (240, 150);
const ROWS: u32 = 3;
/// Entries at the top of a proposal that "Keep" can move, so that "Undo"
/// can move them back, and the longest of their names.
const MAX_KEPT: usize = 8;
const MAX_NAME: usize = 64;
const QUESTION_LEND: &str = "Lend photos, read only?";
/// How long the assistant has to stage the copy: a minute.
const LEND_TICKS: u64 = 60 * superior_objects::abi::TICK_HZ;

macro_rules! say {
    ($($t:tt)*) => { print_line(format_args!("card: {}", format_args!($($t)*))) };
}

const _: () = assert!((SIZE.0 as u64 * SIZE.1 as u64 * 4).div_ceil(4096) <= 64);

fn pages() -> u64 {
    (SIZE.0 as u64 * SIZE.1 as u64 * 4).div_ceil(4096)
}

/// A call to the compositor, lending window page `page` or the
/// notification: `None` if it failed.
fn ask_window(m: [u64; 4], grant: Option<u64>) -> Option<[u64; 4]> {
    let x = CapTransfer { grant: grant.map(|s| s as u16), accept: None };
    let r = syscall_x(Syscall::Call, WINDOWS, m, x);
    (r.status == 0).then_some(r.msg)
}

fn ok(m: Option<[u64; 4]>) -> bool {
    m.is_some_and(|m| m[0] == 0)
}

fn rect_word(r: Rect) -> u64 {
    r.x as u64 | (r.y as u64) << 16 | (r.w as u64) << 32 | (r.h as u64) << 48
}

/// The card's widgets.
struct Widgets {
    question: Id,
    files: Id,
    allow: Id,
    again: Id,
    keep: Id,
    discard: Id,
    undo: Id,
}

/// The question, the files it is about, and two rows of buttons.
fn layout(ui: &mut Ui) -> Widgets {
    let question = ui.label("");
    let files = ui.list(ROWS);
    ui.begin_row();
    let allow = ui.button("Allow");
    let again = ui.button("Again");
    ui.end_row();
    ui.begin_row();
    let keep = ui.button("Keep");
    let discard = ui.button("Discard");
    let undo = ui.button("Undo");
    ui.end_row();
    Widgets { question, files, allow, again, keep, discard, undo }
}

fn demo_photos(f: &Frames) -> Result<(), Status> {
    for dir in ["photos", "photos/trip", "album"] {
        named(FS, f.data, fs::MKDIR, dir.as_bytes(), 0)?;
    }
    for (path, text) in [("photos/a.txt", "alpha"), ("photos/trip/b.txt", "bravo")] {
        let h = named(FS, f.data, fs::OPEN, path.as_bytes(), fs::CREATE | fs::TRUNC)?[1];
        f.data.bytes()[..text.len()].copy_from_slice(text.as_bytes());
        call(FS, f.data, [fs::WRITE, h, 0, text.len() as u64])?;
    }
    Ok(())
}

/// Has the assistant copy `photos`, and leaves what it staged in `pulled`.
fn propose(f: &Frames) -> Result<(), Status> {
    f.remove(FS, b"pulled")?;
    syscall(Syscall::CapDelete, SOURCE, [0; 4]);
    syscall(Syscall::CapDelete, STAGE, [0; 4]);
    f.data.bytes()[..6].copy_from_slice(b"photos");
    let x = CapTransfer {
        grant: Some(f.data.slot as u16),
        accept: Some(SOURCE as u16),
    };
    let lent = syscall_x(Syscall::Call, LENDER, [fs::LEASE, 6, LEND_TICKS, 0], x);
    if lent.status != 0 || lent.msg[0] != Status::Ok as u64 {
        return Err(Status::Denied);
    }
    let x = CapTransfer {
        grant: Some(SOURCE as u16),
        accept: Some(STAGE as u16),
    };
    let r = syscall_x(Syscall::Call, ASSISTANT, [assist::COPY, assist::VERSION, 0, 0], x);
    let pulled = if r.status != 0 || r.msg[0] != Status::Ok as u64 {
        Err(Status::DeviceError)
    } else {
        f.copy(STAGE, b"", FS, b"pulled").map(|_| ())
    };
    // The task is over however it went.
    syscall(Syscall::Call, ASSISTANT, [assist::DONE, 0, 0, 0]);
    let _ = call(FS, f.data, [fs::END_LEASE, lent.msg[1], 0, 0]);
    pulled
}

/// Calls `each` with the name of everything at the top of `pulled`.
fn each_pulled(f: &Frames, mut each: impl FnMut(&[u8]) -> Result<(), Status>) -> Result<(), Status> {
    let h = named(FS, f.data, fs::OPEN, b"pulled", fs::DIRECTORY)?[1];
    let mut cookie = 0;
    loop {
        let r = call(FS, f.list, [fs::READDIR, h, cookie, 0])?;
        if r[1] == 0 {
            return Ok(());
        }
        cookie = r[2];
        for entry in f.list.bytes().chunks(fs::ENTRY).take(r[1] as usize) {
            each(fs::Entry(entry).name())?;
        }
    }
}

/// The names of what was kept, for "Undo".
#[derive(Clone, Copy)]
struct Kept {
    names: [[u8; MAX_NAME]; MAX_KEPT],
    lens: [usize; MAX_KEPT],
    n: usize,
}

const NOTHING: Kept = Kept { names: [[0; MAX_NAME]; MAX_KEPT], lens: [0; MAX_KEPT], n: 0 };

/// Renames `name` in folder `from` to the same in folder `to`.
fn move_between(f: &Frames, from: &[u8], to: &[u8], name: &[u8]) -> Result<(), Status> {
    let (from, to) = (Path::join(from, name)?, Path::join(to, name)?);
    let (a, b) = (from.as_bytes(), to.as_bytes());
    f.data.bytes()[..a.len()].copy_from_slice(a);
    f.data.bytes()[a.len()..a.len() + b.len()].copy_from_slice(b);
    call(FS, f.data, [fs::RENAME, a.len() as u64, b.len() as u64, 0])?;
    Ok(())
}

fn free_name(f: &Frames, folder: &[u8], name: &[u8]) -> Result<(), Status> {
    let path = Path::join(folder, name)?;
    match named(FS, f.data, fs::OPEN, path.as_bytes(), fs::NOFOLLOW) {
        Err(Status::NotFound) => Ok(()),
        _ => Err(Status::Exists),
    }
}

/// Moves what was pulled into `album`; nothing, if a name there is taken
/// or there is more than "Undo" could take back.
fn keep(f: &Frames) -> Result<Kept, Status> {
    let mut kept = NOTHING;
    each_pulled(f, |name| {
        if kept.n == MAX_KEPT || name.len() > MAX_NAME {
            return Err(Status::NoSpace);
        }
        kept.names[kept.n][..name.len()].copy_from_slice(name);
        kept.lens[kept.n] = name.len();
        kept.n += 1;
        Ok(())
    })?;
    for k in 0..kept.n {
        free_name(f, b"album", &kept.names[k][..kept.lens[k]])?;
    }
    for k in 0..kept.n {
        move_between(f, b"pulled", b"album", &kept.names[k][..kept.lens[k]])?;
    }
    f.remove(FS, b"pulled")?;
    Ok(kept)
}

/// Moves what was kept back out of `album`, into `pulled`.
fn undo(f: &Frames, kept: &Kept) -> Result<(), Status> {
    named(FS, f.data, fs::MKDIR, b"pulled", 0)?;
    for k in 0..kept.n {
        move_between(f, b"album", b"pulled", &kept.names[k][..kept.lens[k]])?;
    }
    Ok(())
}

/// How many files `album` holds.
fn album(f: &Frames) -> u64 {
    let mut n = 0;
    let _ = f.walk(FS, b"album", |_, kind| {
        n += (kind == fs::KIND_FILE) as u64;
        Ok(())
    });
    n
}

struct Card {
    ui: Ui,
    w: Widgets,
    f: Frames,
    state: State,
    window: u64,
}

/// Where the task stands.
#[derive(Clone, Copy)]
enum State {
    /// The card says what it would lend; nothing is lent.
    Asking,
    /// The assistant's work is on the card.
    Proposed,
    Kept(Kept),
    /// Discarded, or the assistant could not do it.
    Over,
}

impl Card {
    fn surface(&self) -> Surface<'static> {
        let (w, h) = (self.ui.w, self.ui.h);
        // SAFETY: the window's pages are mapped, writable, in a row from
        // `VA`, and hold `w` by `h` pixels; only one surface is used at a
        // time.
        let px = unsafe { core::slice::from_raw_parts_mut(VA as *mut u32, (w * h) as usize) };
        Surface { px, w, h }
    }

    fn commit_window(&self, r: Rect) {
        let _ = ask_window(window::commit(self.window, rect_word(r)), None);
    }

    fn show_all(&mut self) {
        self.ui.draw(&mut self.surface());
        self.commit_window(Rect { x: 0, y: 0, w: self.ui.w, h: self.ui.h });
    }

    fn clear_files(&mut self) {
        while self.ui.items(self.w.files) > 0 {
            self.ui.remove_item(self.w.files, 0);
        }
    }

    /// Says what would be lent, and waits for "Allow".
    fn ask(&mut self) {
        self.clear_files();
        let _ = self.f.remove(FS, b"pulled");
        self.ui.push_item(self.w.files, "photos (read only)");
        self.ui.set_text(self.w.question, QUESTION_LEND);
        self.state = State::Asking;
        say!("asks to borrow photos");
    }

    /// Lists what is in `pulled`.
    fn list_pulled(&mut self) -> Result<u64, Status> {
        let mut files = 0;
        let (ui, list) = (&mut self.ui, self.w.files);
        self.f.walk(FS, b"pulled", |path, kind| {
            if kind == fs::KIND_FILE {
                let name = core::str::from_utf8(path.as_bytes()).unwrap_or("?");
                ui.push_item(list, name);
                files += 1;
                say!("proposes {name}");
            }
            Ok(())
        })?;
        Ok(files)
    }

    /// Lends the photos and puts what the assistant made on the card.
    fn allow(&mut self) {
        self.clear_files();
        let listed = propose(&self.f).and_then(|()| self.list_pulled());
        self.state = if listed.is_ok() { State::Proposed } else { State::Over };
        let question = match listed {
            // `album`'s question for the number of files the demo makes.
            Ok(2) => "Copy 2 files to album?",
            Ok(_) => "Copy these files to album?",
            Err(_) => "The assistant could not copy",
        };
        self.ui.set_text(self.w.question, question);
        say!("asks: {question}");
    }

    fn clicked(&mut self, id: Id) {
        let said = match self.state {
            _ if id == self.w.again => {
                self.ask();
                return;
            }
            State::Asking if id == self.w.allow => {
                self.allow();
                return;
            }
            State::Proposed if id == self.w.keep => match keep(&self.f) {
                Ok(kept) => {
                    self.state = State::Kept(kept);
                    self.clear_files();
                    "Kept in album"
                }
                // What was not moved is still there to discard.
                Err(Status::Exists) => "Name taken: nothing kept",
                Err(_) => "Could not keep them",
            },
            State::Proposed if id == self.w.discard => match self.f.remove(FS, b"pulled") {
                Ok(()) => {
                    self.state = State::Over;
                    self.clear_files();
                    "Discarded"
                }
                Err(_) => "Could not discard them",
            },
            State::Kept(kept) if id == self.w.undo => match undo(&self.f, &kept) {
                Ok(()) => {
                    self.clear_files();
                    let _ = self.list_pulled();
                    self.state = State::Proposed;
                    "Undone: back on the card"
                }
                Err(_) => "Could not undo",
            },
            _ => return,
        };
        self.ui.set_text(self.w.question, said);
        say!("{said}; the album holds {} files", album(&self.f));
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
        if let Some(id) = r.clicked {
            self.clicked(id);
            self.show_all();
        } else if !r.damage.empty() {
            let drawn = self.ui.draw_part(&mut self.surface(), r.damage);
            self.commit_window(drawn);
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
            && ok(ask_window(window::set_title(n, u64::from_le_bytes(*b"Review\0\0"), 0), None))
            && ok(ask_window(window::listen(n), Some(NTFN)));
        if made {
            return Some(n);
        }
    }
    None
}

fn frame(slot: u64, va: u64) -> bool {
    syscall(Syscall::Retype, MEMORY, [ObjectType::Frame as u64, 0, slot, 0]).status == 0
        && syscall(Syscall::FrameMap, slot, [va, 1, 0, 0]).status == 0
}

#[unsafe(no_mangle)]
pub extern "C" fn _start(arg: u64) -> ! {
    let mut made = syscall(Syscall::Retype, MEMORY, [ObjectType::Notification as u64, 0, NTFN, 0]).status == 0;
    for p in 0..pages() {
        made &= frame(PAGE_SLOTS + p, VA + p * 4096);
    }
    for p in 0..3 {
        made &= frame(FRAME_SLOTS + p, FRAMES_VA + p * 4096);
    }
    if !made {
        say!("[fail] no memory");
        superior_sys::park()
    }
    let f = Frames {
        list: Buf { slot: FRAME_SLOTS, va: FRAMES_VA },
        data: Buf {
            slot: FRAME_SLOTS + 1,
            va: FRAMES_VA + 4096,
        },
        queue: FRAMES_VA + 2 * 4096,
        dirs: 4096 / tree::SLOT,
    };
    if arg == 1 && demo_photos(&f).is_err() {
        say!("[fail] the photos could not be made");
        superior_sys::park()
    }
    let mut ui = Ui::new(SIZE.0, SIZE.1);
    let w = layout(&mut ui);
    let Some(window) = open() else {
        say!("[fail] the compositor would not show the window");
        superior_sys::park()
    };
    let mut card = Card { ui, w, f, state: State::Asking, window };
    card.ask();
    card.show_all();
    say!("ready");
    loop {
        syscall(Syscall::TimerSignal, NTFN, [5, 0, 0, 0]);
        syscall(Syscall::Wait, NTFN, [0; 4]);
        while let Some(m) = ask_window(window::next(card.window), None).filter(|m| m[0] == 0) {
            if !card.event(m[1], m[2], m[3]) {
                superior_sys::park()
            }
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print_line(format_args!("card: panic: {info}"));
    superior_sys::park()
}
