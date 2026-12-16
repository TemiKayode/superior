//! Copying and removing whole folders through filesystem capabilities, a
//! component's own or one lent to it (`fs::LEASE`). Nothing here recurses
//! or allocates: the folders still to be listed wait in a queue in the
//! caller's memory, so a tree with more folders than the queue holds is
//! refused (`NoSpace`) rather than done in part.

use superior_objects::abi::{CapTransfer, Error, Syscall};
use superior_objects::interfaces::{Status, fs};

use crate::syscall_x;

/// A frame mapped at `va`, lent to the server with each call that needs one.
#[derive(Clone, Copy)]
pub struct Buf {
    pub slot: u64,
    pub va: u64,
}

impl Buf {
    #[allow(clippy::mut_from_ref)]
    pub fn bytes(&self) -> &mut [u8] {
        // SAFETY: the caller of this module mapped a writable 4 KiB frame
        // at `va`, and nothing holds the slice across a call that fills it.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, 4096) }
    }
}

/// The memory the walk uses.
#[derive(Clone, Copy)]
pub struct Frames {
    /// Directory listings.
    pub list: Buf,
    /// Paths and file data.
    pub data: Buf,
    /// Room for `dirs` paths of [`SLOT`] bytes, mapped and writable.
    pub queue: u64,
    pub dirs: usize,
}

/// A queued path: its length, then at most 255 bytes.
pub const SLOT: usize = 256;

/// What [`copy`] did.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Copied {
    pub files: u64,
    pub folders: u64,
    /// Symbolic links, which are not copied.
    pub skipped: u64,
    /// Of `files`, those cloned: they share their blocks with the source
    /// until either is written.
    pub shared: u64,
}

/// A path being built.
#[derive(Clone, Copy)]
pub struct Path {
    bytes: [u8; SLOT - 1],
    len: usize,
}

impl Path {
    /// `a/b`, either of which may be empty; `NoSpace` if it is too long.
    pub fn join(a: &[u8], b: &[u8]) -> Result<Path, Status> {
        let slash = (!a.is_empty() && !b.is_empty()) as usize;
        let len = a.len() + slash + b.len();
        let mut p = Path {
            bytes: [b'/'; SLOT - 1],
            len,
        };
        if len > p.bytes.len() {
            return Err(Status::NoSpace);
        }
        p.bytes[..a.len()].copy_from_slice(a);
        p.bytes[a.len() + slash..len].copy_from_slice(b);
        Ok(p)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A call to the server through `cap`, lending `buf`. A capability that
/// was taken back answers `Denied`.
pub fn call(cap: u64, buf: Buf, m: [u64; 4]) -> Result<[u64; 4], Status> {
    let x = CapTransfer {
        grant: Some(buf.slot as u16),
        accept: None,
    };
    let r = syscall_x(Syscall::Call, cap, m, x);
    if r.status == Error::InvalidCapability.code() {
        Err(Status::Denied)
    } else if r.status != 0 {
        Err(Status::DeviceError)
    } else if r.msg[0] != Status::Ok as u64 {
        Err(Status::from_u64(r.msg[0]))
    } else {
        Ok(r.msg)
    }
}

/// A call naming one path.
pub fn named(cap: u64, buf: Buf, op: u64, path: &[u8], extra: u64) -> Result<[u64; 4], Status> {
    buf.bytes()[..path.len()].copy_from_slice(path);
    call(cap, buf, [op, path.len() as u64, extra, 0])
}

impl Frames {
    fn slot(&self, at: usize) -> &mut [u8] {
        // SAFETY: `queue` has room for `dirs` slots, and `at` is below it.
        unsafe { core::slice::from_raw_parts_mut((self.queue as usize + at * SLOT) as *mut u8, SLOT) }
    }

    fn put(&self, at: usize, p: &Path) -> Result<(), Status> {
        if at >= self.dirs {
            return Err(Status::NoSpace);
        }
        let s = self.slot(at);
        s[0] = p.len as u8;
        s[1..1 + p.len].copy_from_slice(p.as_bytes());
        Ok(())
    }

    fn get(&self, at: usize) -> Result<Path, Status> {
        let s = self.slot(at);
        Path::join(&s[1..1 + s[0] as usize], b"")
    }

    /// Visits everything under `top`, each by its path from there, a
    /// folder before what it holds. Returns how many folders are queued
    /// (`top` first).
    pub fn walk(
        &self,
        cap: u64,
        top: &[u8],
        mut visit: impl FnMut(&Path, u64) -> Result<(), Status>,
    ) -> Result<usize, Status> {
        self.put(0, &Path::join(b"", b"")?)?;
        let (mut at, mut n) = (0, 1);
        while at < n {
            let dir = self.get(at)?;
            let full = Path::join(top, dir.as_bytes())?;
            let h = named(cap, self.data, fs::OPEN, full.as_bytes(), fs::DIRECTORY | fs::NOFOLLOW)?[1];
            let mut cookie = 0;
            loop {
                let r = call(cap, self.list, [fs::READDIR, h, cookie, 0])?;
                if r[1] == 0 {
                    break;
                }
                cookie = r[2];
                for entry in self.list.bytes().chunks(fs::ENTRY).take(r[1] as usize) {
                    let e = fs::Entry(entry);
                    let path = Path::join(dir.as_bytes(), e.name())?;
                    if e.kind() == fs::KIND_DIR {
                        self.put(n, &path)?;
                        n += 1;
                    }
                    visit(&path, e.kind())?;
                }
            }
            at += 1;
        }
        Ok(n)
    }

    /// Copies the file at `from_path` to `to_path`, over what is there.
    fn file(&self, from: u64, from_path: &Path, to: u64, to_path: &Path) -> Result<(), Status> {
        let src = named(from, self.data, fs::OPEN, from_path.as_bytes(), fs::NOFOLLOW)?[1];
        let dst = named(to, self.data, fs::OPEN, to_path.as_bytes(), fs::CREATE | fs::TRUNC)?[1];
        let mut at = 0;
        loop {
            let n = call(from, self.data, [fs::READ, src, at, fs::BLOCK])?[1];
            if n == 0 {
                return Ok(());
            }
            call(to, self.data, [fs::WRITE, dst, at, n])?;
            at += n;
        }
    }

    /// Clones the lent file at `from_path` to `to_path` of the caller's
    /// own container (`fs::CLONE`): whether it could be.
    fn clone_file(&self, lease: u64, from_path: &Path, to_path: &Path) -> Result<bool, Status> {
        let (a, b) = (from_path.as_bytes(), to_path.as_bytes());
        self.data.bytes()[..a.len()].copy_from_slice(a);
        self.data.bytes()[a.len()..a.len() + b.len()].copy_from_slice(b);
        match call(lease, self.data, [fs::CLONE, a.len() as u64, b.len() as u64, 0]) {
            Ok(_) => Ok(true),
            // No borrower named, or too large to share: copied instead.
            Err(Status::Denied | Status::NoSpace) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Copies what is under `from_top` into the folder `to_top`, which is
    /// made if it is not there.
    pub fn copy(&self, from: u64, from_top: &[u8], to: u64, to_top: &[u8]) -> Result<Copied, Status> {
        self.copy_as(false, from, from_top, to, to_top)
    }

    /// [`Frames::copy`] from a lent folder into the caller's own container,
    /// cloning the files rather than copying them where the lease allows.
    pub fn fork(&self, lease: u64, to: u64, to_top: &[u8]) -> Result<Copied, Status> {
        self.copy_as(true, lease, b"", to, to_top)
    }

    fn copy_as(&self, clone: bool, from: u64, from_top: &[u8], to: u64, to_top: &[u8]) -> Result<Copied, Status> {
        named(to, self.data, fs::MKDIR, to_top, 0)?;
        let mut done = Copied::default();
        self.walk(from, from_top, |path, kind| {
            let to_path = Path::join(to_top, path.as_bytes())?;
            match kind {
                fs::KIND_DIR => {
                    named(to, self.data, fs::MKDIR, to_path.as_bytes(), 0)?;
                    done.folders += 1;
                }
                fs::KIND_FILE => {
                    let from_path = Path::join(from_top, path.as_bytes())?;
                    if clone && self.clone_file(from, &from_path, &to_path)? {
                        done.shared += 1;
                    } else {
                        self.file(from, &from_path, to, &to_path)?;
                    }
                    done.files += 1;
                }
                _ => done.skipped += 1,
            }
            Ok(())
        })?;
        Ok(done)
    }

    /// Removes the folder `top` and all it holds; `Ok` if there is none.
    pub fn remove(&self, cap: u64, top: &[u8]) -> Result<(), Status> {
        match named(cap, self.data, fs::OPEN, top, fs::DIRECTORY | fs::NOFOLLOW) {
            Err(Status::NotFound) => return Ok(()),
            r => r?,
        };
        let n = self.walk(cap, top, |path, kind| {
            if kind != fs::KIND_DIR {
                named(cap, self.data, fs::UNLINK, Path::join(top, path.as_bytes())?.as_bytes(), 0)?;
            }
            Ok(())
        })?;
        for at in (0..n).rev() {
            let path = Path::join(top, self.get(at)?.as_bytes())?;
            named(cap, self.data, fs::UNLINK, path.as_bytes(), 0)?;
        }
        Ok(())
    }
}
