//! Capped symlink-safe reads and crash-safe atomic writes anchored to a [`DirFd`].

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Error, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::dir::{DirFd, openat_create_excl_cstr_nofollow, rename_cstr_at, unlink_cstr};
use crate::stat::{self, FileStat, cstr_name, validate_cstr_name};
use crate::{FILE_MODE, TMP_PREFIX};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Read regular file `name` inside `dir` up to `max_bytes`.
///
/// Opens with [`crate::READ_FLAGS`] (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`), verifies via `fstat`
/// on the opened descriptor that it is a regular file (refusing FIFOs, sockets, devices, and
/// directories), and enforces `max_bytes` both upfront and while reading.
pub fn read_to_vec_capped(dir: &DirFd, name: &OsStr, max_bytes: u64) -> io::Result<Vec<u8>> {
    let fd = dir.open_file_nofollow(name)?;
    read_owned_fd_capped(fd, max_bytes)
}

/// Read regular file at relative path `rel` beneath `dir` up to `max_bytes`.
///
/// Uses [`DirFd::open_file_beneath`] (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux,
/// strict component-by-component `O_NOFOLLOW` walk elsewhere).
pub fn read_file_capped(dir: &DirFd, rel: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let fd = dir.open_file_beneath(rel)?;
    read_owned_fd_capped(fd, max_bytes)
}

fn read_owned_fd_capped(fd: OwnedFd, max_bytes: u64) -> io::Result<Vec<u8>> {
    let st = stat::fstat(&fd)?;
    if !st.is_regular() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    if st.size > max_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("file size {} exceeds cap {max_bytes}", st.size),
        ));
    }
    let limit = max_bytes.saturating_add(1);
    let mut file = File::from(fd);
    let mut out = Vec::with_capacity(usize::try_from(st.size.min(64 * 1024)).unwrap_or(0));
    Read::by_ref(&mut file).take(limit).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("file grew past cap {max_bytes} while reading"),
        ));
    }
    Ok(out)
}

/// Atomically write `bytes` to `name` in `dir` with [`FILE_MODE`] (`0o600`).
pub fn write_atomic(dir: &DirFd, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
    write_atomic_capped(dir, name, bytes, u64::MAX)
}

/// Atomically write `bytes` to `name` in `dir` with [`FILE_MODE`] if `bytes.len() <= max_bytes`.
pub fn write_atomic_capped(
    dir: &DirFd,
    name: &OsStr,
    bytes: &[u8],
    max_bytes: u64,
) -> io::Result<()> {
    let c_name = cstr_name(name)?;
    write_atomic_cstr_with_mode(dir, &c_name, bytes, FILE_MODE, max_bytes).map(|_| ())
}

/// Atomically write `bytes` to NUL-terminated single component `name` in `dir` if
/// `bytes.len() <= max_bytes`.
pub fn write_atomic_cstr_capped(
    dir: &DirFd,
    name: &CStr,
    bytes: &[u8],
    max_bytes: u64,
) -> io::Result<()> {
    validate_cstr_name(name)?;
    write_atomic_cstr_with_mode(dir, name, bytes, FILE_MODE, max_bytes).map(|_| ())
}

/// Atomically write `bytes` to `name` in `dir` with explicit POSIX `mode` bits and return the
/// committed file's [`FileStat`].
pub fn write_atomic_with_mode(
    dir: &DirFd,
    name: &OsStr,
    bytes: &[u8],
    mode: u32,
    max_bytes: u64,
) -> io::Result<FileStat> {
    let c_name = cstr_name(name)?;
    write_atomic_cstr_with_mode(dir, &c_name, bytes, mode as libc::c_uint, max_bytes)
}

fn write_atomic_cstr_with_mode(
    dir: &DirFd,
    dest: &CStr,
    bytes: &[u8],
    mode: libc::c_uint,
    max_bytes: u64,
) -> io::Result<FileStat> {
    if bytes.len() as u64 > max_bytes {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("payload size {} exceeds cap {max_bytes}", bytes.len()),
        ));
    }

    let tmp = next_temp_name()?;
    let fd = openat_create_excl_cstr_nofollow(dir.as_raw_fd(), &tmp, FILE_MODE)?;
    let mut file = File::from(fd);

    let res = (|| -> io::Result<FileStat> {
        file.write_all(bytes)?;
        #[allow(unsafe_code)]
        // SAFETY: `file` is a valid open descriptor created by this function; masking to `0o7777`
        // preserves standard POSIX permission bits without relying on process umask.
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o7777) as libc::mode_t) };
        if rc != 0 {
            return Err(Error::last_os_error());
        }
        file.sync_all()?;
        let committed_stat = stat::fstat(&file)?;
        drop(file);

        match stat::fstatat_cstr_nofollow(dir.as_raw_fd(), dest) {
            Ok(existing) if existing.is_regular() => {}
            Ok(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "destination is not a regular file",
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        rename_cstr_at(dir, &tmp, dir, dest)?;
        Ok(committed_stat)
    })();

    if res.is_err() {
        let _ = unlink_cstr(dir, &tmp);
    }
    res
}

fn next_temp_name() -> io::Result<CString> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    CString::new(format!("{TMP_PREFIX}{}.{seq}", std::process::id()))
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid temporary filename"))
}
