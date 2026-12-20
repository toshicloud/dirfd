//! File-kind classification, portable metadata snapshots, `fstat`/`fstatat`, and component
//! validation.

use std::ffi::{CStr, CString, OsStr};
use std::io::{self, Error, ErrorKind};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// File entry classification derived from POSIX `st_mode & S_IFMT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Pure-Rust metadata snapshot populated from `fstat` or `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub kind: FileKind,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
}

impl FileStat {
    /// Convert a raw `libc::stat` into a portable [`FileStat`].
    #[allow(clippy::unnecessary_cast)]
    pub fn from_raw(raw: &libc::stat) -> Self {
        let mode = raw.st_mode as u32;
        let fmt = raw.st_mode & libc::S_IFMT;
        let kind = match fmt {
            libc::S_IFREG => FileKind::File,
            libc::S_IFDIR => FileKind::Dir,
            libc::S_IFLNK => FileKind::Symlink,
            _ => FileKind::Other,
        };
        let size = u64::try_from(raw.st_size).unwrap_or(0);
        let mtime_secs = raw.st_mtime as i64;
        let mtime_nanos = u32::try_from(raw.st_mtime_nsec).unwrap_or(0);
        let dev = raw.st_dev as u64;
        let ino = raw.st_ino as u64;
        Self {
            kind,
            size,
            mtime_secs,
            mtime_nanos,
            dev,
            ino,
            mode,
        }
    }

    /// Whether this entry is a regular file.
    pub fn is_regular(&self) -> bool {
        self.kind == FileKind::File
    }

    /// Modification time as [`SystemTime`] (timestamps before the Unix epoch clamp to `UNIX_EPOCH`).
    pub fn mtime(&self) -> SystemTime {
        if self.mtime_secs < 0 {
            UNIX_EPOCH
        } else {
            UNIX_EPOCH + Duration::new(self.mtime_secs as u64, self.mtime_nanos)
        }
    }
}

/// Convert a path-like [`OsStr`] into a [`CString`], rejecting empty inputs and embedded NUL bytes.
pub(crate) fn to_cstr(path: &OsStr) -> io::Result<CString> {
    let bytes = path.as_encoded_bytes();
    if bytes.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput, "empty path"));
    }
    CString::new(bytes).map_err(|_| Error::new(ErrorKind::InvalidInput, "path contains NUL byte"))
}

/// Convert a single path component [`OsStr`] into a [`CString`].
///
/// Rejects empty names, embedded NUL bytes, path separators (`/`), `.`, and `..`.
pub fn cstr_name(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid single path component",
        ));
    }
    CString::new(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "component contains NUL byte"))
}

/// Validate that a [`CStr`] represents a single safe path component (non-empty, no `/`, not `.` or
/// `..`).
pub(crate) fn validate_cstr_name(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid single path component",
        ));
    }
    Ok(())
}

/// Retrieve metadata for open descriptor `fd` via `fstat`.
pub fn fstat<F: AsFd>(fd: &F) -> io::Result<FileStat> {
    let raw = fd.as_fd().as_raw_fd();
    stat_into(|st| {
        #[allow(unsafe_code)]
        // SAFETY: `raw` remains open through the borrowed `fd` for the duration of the call, and
        // `st` points to writable `libc::stat` storage.
        unsafe {
            libc::fstat(raw, st)
        }
    })
}

/// Retrieve metadata for child `name` below directory descriptor `at` without following symlinks.
pub fn fstatat_nofollow(at: RawFd, name: &OsStr) -> io::Result<FileStat> {
    let c_name = cstr_name(name)?;
    fstatat_cstr_nofollow(at, &c_name)
}

/// Retrieve metadata for NUL-terminated child `name` below `at` without following symlinks.
pub fn fstatat_cstr_nofollow(at: RawFd, name: &CStr) -> io::Result<FileStat> {
    stat_into(|st| {
        #[allow(unsafe_code)]
        // SAFETY: `at` is an open directory fd (or `AT_FDCWD`), `name` is a valid NUL-terminated
        // C string outliving the call, and `st` points to writable `libc::stat` storage.
        unsafe {
            libc::fstatat(at, name.as_ptr(), st, libc::AT_SYMLINK_NOFOLLOW)
        }
    })
}

fn stat_into(call: impl FnOnce(*mut libc::stat) -> libc::c_int) -> io::Result<FileStat> {
    let mut raw = MaybeUninit::<libc::stat>::uninit();
    if call(raw.as_mut_ptr()) != 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `fstat` / `fstatat` returned 0 and fully initialized `raw`.
    let stat = unsafe { raw.assume_init() };
    Ok(FileStat::from_raw(&stat))
}

/// Return the [`FileKind`] of `stat`.
pub fn file_kind(stat: &FileStat) -> FileKind {
    stat.kind
}

/// Return whether `stat` describes a regular file.
pub fn is_regular(stat: &FileStat) -> bool {
    stat.is_regular()
}

/// Return the byte size recorded in `stat`.
pub fn size_of(stat: &FileStat) -> u64 {
    stat.size
}

/// Return the modification time recorded in `stat`.
pub fn mtime_of(stat: &FileStat) -> SystemTime {
    stat.mtime()
}
