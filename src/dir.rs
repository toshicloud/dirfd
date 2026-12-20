//! Owned directory file descriptor (`DirFd`), `openat2(RESOLVE_BENEATH)` + `O_NOFOLLOW` traversal,
//! RAII directory iteration, and symlink-safe directory mutations.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Error, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::stat::{self, FileStat, cstr_name, to_cstr};
use crate::{CREATE_EXCL_FLAGS, DIR_FLAGS, DIR_MODE, READ_FLAGS, ROOT_DIR_FLAGS};

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Owned directory file descriptor anchored against symlink swaps and path-traversal escapes.
#[derive(Debug)]
pub struct DirFd(OwnedFd);

impl DirFd {
    /// Open the filesystem root `/` as a directory descriptor.
    pub fn open_root() -> io::Result<Self> {
        open_root()
    }

    /// Open `root` as a starting directory descriptor (follows symlinks on `root` itself, unlike
    /// [`Self::open_nofollow`] and [`Self::open_path_nofollow`]).
    pub fn open_root_at(root: &Path) -> io::Result<Self> {
        open_root_at(root)
    }

    /// Open `path` with [`DIR_FLAGS`] relative to `AT_FDCWD`.
    ///
    /// Parent components of `path` are resolved normally by the kernel; use
    /// [`Self::open_path_nofollow`] when every component from `/` downward must reject symlinks.
    pub fn open_nofollow(path: &Path) -> io::Result<Self> {
        open_nofollow(path)
    }

    /// Open an absolute `path` from `/` downward, opening every normal component with [`DIR_FLAGS`].
    ///
    /// Relative paths and paths containing `.` or `..` components return [`ErrorKind::InvalidInput`].
    pub fn open_path_nofollow(path: &Path) -> io::Result<Self> {
        open_path_nofollow(path)
    }

    /// Open relative directory `rel` beneath `self`, refusing symlinks and `..`/root escapes.
    ///
    /// On Linux when `create_missing` is `false`, this first attempts
    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and falls back to component-by-component
    /// `openat(DIR_FLAGS)` when `openat2` returns `ENOSYS`, `EPERM`, or `EINVAL`.
    /// When `create_missing` is `true`, missing intermediate directories are created with
    /// `mkdirat` (`0o700`) and immediately re-opened with [`DIR_FLAGS`].
    pub fn open_beneath(&self, rel: &Path, create_missing: bool) -> io::Result<Self> {
        open_beneath(self, rel, create_missing)
    }

    /// Open relative file `rel` beneath `self` with [`READ_FLAGS`], refusing symlinks and
    /// `..`/root escapes.
    ///
    /// On Linux, uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` when supported and falls
    /// back to component-by-component `openat(DIR_FLAGS)` + final `openat(READ_FLAGS)`.
    pub fn open_file_beneath(&self, rel: &Path) -> io::Result<OwnedFd> {
        open_file_beneath(self, rel)
    }

    /// Wrap an already-open directory descriptor.
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self(fd)
    }

    /// Consume this wrapper and return the underlying [`OwnedFd`].
    pub fn into_owned_fd(self) -> OwnedFd {
        self.0
    }

    /// Duplicate this directory descriptor with `FD_CLOEXEC`.
    pub fn try_clone(&self) -> io::Result<Self> {
        #[allow(unsafe_code)]
        // SAFETY: `self.0` is a valid open descriptor; `F_DUPFD_CLOEXEC` returns a fresh descriptor
        // or `-1` on error.
        let dup = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(Error::last_os_error());
        }
        #[allow(unsafe_code)]
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` succeeded and transferred ownership of `dup`.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(dup) }))
    }

    /// Open direct child directory `name` beneath `self` with [`DIR_FLAGS`].
    pub fn open_dir_nofollow(&self, name: &OsStr) -> io::Result<Self> {
        openat_dir_nofollow(self.0.as_raw_fd(), name)
    }

    /// Open direct child file `name` beneath `self` with [`READ_FLAGS`].
    pub fn open_file_nofollow(&self, name: &OsStr) -> io::Result<OwnedFd> {
        openat_file_nofollow(self.0.as_raw_fd(), name)
    }

    /// Exclusively create direct child file `name` beneath `self` with [`CREATE_EXCL_FLAGS`].
    pub fn create_excl_nofollow(&self, name: &OsStr, mode: libc::c_uint) -> io::Result<OwnedFd> {
        openat_create_excl_nofollow(self.0.as_raw_fd(), name, mode)
    }

    /// Open direct child directory `name` beneath `self` without following symlinks, creating it
    /// with [`DIR_MODE`] first when `create` is `true` and it does not yet exist.
    pub fn sub_dir(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        sub_dir(self, name, create)
    }

    /// Iterate non-dot entry names inside this directory via a duplicated descriptor.
    pub fn read_dir(&self) -> io::Result<ReadDir> {
        read_dir(self)
    }

    /// Collect all non-dot entry names inside this directory.
    pub fn list_dir(&self) -> io::Result<Vec<CString>> {
        list_dir(self)
    }

    /// Stat this open directory descriptor via `fstat`.
    pub fn fstat(&self) -> io::Result<FileStat> {
        stat::fstat(self)
    }

    /// Stat direct child `name` beneath `self` without following symlinks.
    pub fn fstatat_nofollow(&self, name: &OsStr) -> io::Result<FileStat> {
        stat::fstatat_nofollow(self.0.as_raw_fd(), name)
    }

    /// Stat NUL-terminated child `name` beneath `self` without following symlinks.
    pub fn fstatat_cstr_nofollow(&self, name: &CStr) -> io::Result<FileStat> {
        stat::fstatat_cstr_nofollow(self.0.as_raw_fd(), name)
    }

    /// Unlink non-directory child `name` beneath `self`.
    pub fn unlink_file(&self, name: &OsStr) -> io::Result<()> {
        unlink_file(self, name)
    }

    /// Remove empty child directory `name` beneath `self`.
    pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        remove_dir(self, name)
    }

    /// Atomically rename child `from` beneath `self` to child `to` beneath `to_dir`.
    pub fn rename_at(&self, from: &OsStr, to_dir: &DirFd, to: &OsStr) -> io::Result<()> {
        rename_at(self, from, to_dir, to)
    }

    /// Read the target of symlink child `name` beneath `self`.
    pub fn readlink_at(&self, name: &OsStr) -> io::Result<PathBuf> {
        readlink_at(self, name)
    }

    /// Create symlink child `link_name` beneath `self` pointing to `target`.
    pub fn symlink_at(&self, target: &OsStr, link_name: &OsStr) -> io::Result<()> {
        symlink_at(self, target, link_name)
    }

    /// Flush directory metadata changes (`fsync`) for this directory descriptor.
    pub fn fsync(&self) -> io::Result<()> {
        #[allow(unsafe_code)]
        // SAFETY: `self.0` is a valid open directory descriptor.
        if unsafe { libc::fsync(self.0.as_raw_fd()) } != 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    /// Read direct child regular file `name` up to `max_bytes`, rejecting symlinks and non-regular
    /// files (such as FIFOs or directories).
    pub fn read_to_vec_capped(&self, name: &OsStr, max_bytes: u64) -> io::Result<Vec<u8>> {
        crate::io_ops::read_to_vec_capped(self, name, max_bytes)
    }

    /// Read regular file at relative path `rel` beneath `self` up to `max_bytes`.
    pub fn read_file_capped(&self, rel: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
        crate::io_ops::read_file_capped(self, rel, max_bytes)
    }

    /// Atomically write `bytes` to child `name` beneath `self` with [`crate::FILE_MODE`].
    pub fn write_atomic(&self, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        crate::io_ops::write_atomic(self, name, bytes)
    }

    /// Atomically write `bytes` to child `name` beneath `self` if `bytes.len() <= max_bytes`.
    pub fn write_atomic_capped(
        &self,
        name: &OsStr,
        bytes: &[u8],
        max_bytes: u64,
    ) -> io::Result<()> {
        crate::io_ops::write_atomic_capped(self, name, bytes, max_bytes)
    }

    /// Atomically write `bytes` to child `name` beneath `self` with explicit POSIX `mode` and
    /// return the resulting [`FileStat`].
    pub fn write_atomic_with_mode(
        &self,
        name: &OsStr,
        bytes: &[u8],
        mode: u32,
        max_bytes: u64,
    ) -> io::Result<FileStat> {
        crate::io_ops::write_atomic_with_mode(self, name, bytes, mode, max_bytes)
    }
}

impl AsFd for DirFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for DirFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl From<DirFd> for OwnedFd {
    fn from(dir: DirFd) -> Self {
        dir.0
    }
}

impl From<DirFd> for File {
    fn from(dir: DirFd) -> Self {
        File::from(dir.0)
    }
}

/// Open `/` as a [`DirFd`].
pub fn open_root() -> io::Result<DirFd> {
    #[allow(unsafe_code)]
    // SAFETY: `AT_FDCWD` accepts a NUL-terminated path literal and opens `/` read-only as a dir.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c"/".as_ptr(), ROOT_DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned directory descriptor.
    Ok(DirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Open `root` as a starting [`DirFd`] (may follow symlinks on `root` itself).
pub fn open_root_at(root: &Path) -> io::Result<DirFd> {
    let c_root = to_cstr(root.as_os_str())?;
    #[allow(unsafe_code)]
    // SAFETY: `c_root` is a valid NUL-terminated C string outliving the call.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c_root.as_ptr(), ROOT_DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned directory descriptor.
    Ok(DirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Open `path` relative to `AT_FDCWD` with [`DIR_FLAGS`].
pub fn open_nofollow(path: &Path) -> io::Result<DirFd> {
    let c_path = to_cstr(path.as_os_str())?;
    #[allow(unsafe_code)]
    // SAFETY: `c_path` is a valid NUL-terminated C string outliving the call.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c_path.as_ptr(), DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned directory descriptor.
    Ok(DirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Open an absolute `path` from `/` downward, opening every normal component with [`DIR_FLAGS`].
pub fn open_path_nofollow(path: &Path) -> io::Result<DirFd> {
    if !path.is_absolute() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "path must be absolute for open_path_nofollow",
        ));
    }
    // Check raw byte segments because `Path::components` elides interior `.` entries.
    if path
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "path must not contain '.' or '..' components",
        ));
    }
    let mut cur = open_root()?;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => cur = cur.open_dir_nofollow(seg)?,
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "path must not contain '.' or '..' components",
                ));
            }
        }
    }
    Ok(cur)
}

/// Validate a relative path contains only normal (and optional `.`) segments.
fn collect_relative_segments(rel: &Path) -> io::Result<Vec<&OsStr>> {
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => segments.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "path is not a safe relative path beneath root",
                ));
            }
        }
    }
    Ok(segments)
}

/// Attempt a single Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` call.
///
/// Returns `Ok(None)` when the kernel does not offer `openat2` or blocks it via seccomp
/// (`ENOSYS`, `EPERM`, `EINVAL`) so callers fall back to component-by-component `O_NOFOLLOW`.
#[cfg(target_os = "linux")]
fn try_openat2(root: &DirFd, rel: &Path, flags: libc::c_int) -> io::Result<Option<OwnedFd>> {
    let c_rel = to_cstr(rel.as_os_str())?;
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    #[allow(unsafe_code)]
    // SAFETY: `root` is a valid open directory fd, `c_rel` is NUL-terminated, and `how` points to
    // a properly initialized `OpenHow` struct whose size matches the fourth argument.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        #[allow(unsafe_code)]
        // SAFETY: `openat2` succeeded and transferred ownership of the returned descriptor.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }));
    }
    let err = Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS | libc::EPERM | libc::EINVAL) => Ok(None),
        _ => Err(err),
    }
}

/// Open relative directory `rel` beneath `root`, refusing symlinks and escapes.
pub fn open_beneath(root: &DirFd, rel: &Path, create_missing: bool) -> io::Result<DirFd> {
    let segments = collect_relative_segments(rel)?;
    if segments.is_empty() {
        return root.try_clone();
    }

    #[cfg(target_os = "linux")]
    if !create_missing && let Some(fd) = try_openat2(root, rel, DIR_FLAGS)? {
        return Ok(DirFd(fd));
    }

    let mut cur = root.try_clone()?;
    for seg in segments {
        cur = sub_dir(&cur, seg, create_missing)?;
    }
    Ok(cur)
}

/// Open relative file `rel` beneath `root` with [`READ_FLAGS`], refusing symlinks and escapes.
pub fn open_file_beneath(root: &DirFd, rel: &Path) -> io::Result<OwnedFd> {
    let segments = collect_relative_segments(rel)?;
    let Some((file_name, parent_segments)) = segments.split_last() else {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "relative file path must name a file",
        ));
    };

    #[cfg(target_os = "linux")]
    if let Some(fd) = try_openat2(root, rel, READ_FLAGS)? {
        return Ok(fd);
    }

    let mut cur = root.try_clone()?;
    for seg in parent_segments {
        cur = cur.open_dir_nofollow(seg)?;
    }
    cur.open_file_nofollow(file_name)
}

/// Open direct child directory `name` at directory descriptor `at` with [`DIR_FLAGS`].
pub fn openat_dir_nofollow(at: RawFd, name: &OsStr) -> io::Result<DirFd> {
    let c_name = cstr_name(name)?;
    #[allow(unsafe_code)]
    // SAFETY: `at` is a valid open directory fd (or `AT_FDCWD`) and `c_name` outlives the call.
    let fd = unsafe { libc::openat(at, c_name.as_ptr(), DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned directory descriptor.
    Ok(DirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Open direct child file `name` at directory descriptor `at` with [`READ_FLAGS`].
pub fn openat_file_nofollow(at: RawFd, name: &OsStr) -> io::Result<OwnedFd> {
    let c_name = cstr_name(name)?;
    #[allow(unsafe_code)]
    // SAFETY: `at` is a valid open directory fd (or `AT_FDCWD`) and `c_name` outlives the call.
    let fd = unsafe { libc::openat(at, c_name.as_ptr(), READ_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Exclusively create direct child file `name` at directory descriptor `at` with
/// [`CREATE_EXCL_FLAGS`] and `mode`.
pub fn openat_create_excl_nofollow(
    at: RawFd,
    name: &OsStr,
    mode: libc::c_uint,
) -> io::Result<OwnedFd> {
    let c_name = cstr_name(name)?;
    openat_create_excl_cstr_nofollow(at, &c_name, mode)
}

pub(crate) fn openat_create_excl_cstr_nofollow(
    at: RawFd,
    c_name: &CStr,
    mode: libc::c_uint,
) -> io::Result<OwnedFd> {
    #[allow(unsafe_code)]
    // SAFETY: `at` is a valid open directory fd, `c_name` is NUL-terminated, and `O_CREAT` is
    // paired with `mode` promoted as `c_uint` (required for macOS varargs ABI where `mode_t` is `u16`).
    let fd = unsafe { libc::openat(at, c_name.as_ptr(), CREATE_EXCL_FLAGS, mode) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open child directory `name` in `at` without following symlinks, creating it with [`DIR_MODE`]
/// first when `create` is `true` and it does not yet exist.
pub fn sub_dir(at: &DirFd, name: &OsStr, create: bool) -> io::Result<DirFd> {
    let c_name = cstr_name(name)?;
    match openat_dir_cstr_nofollow(at.as_raw_fd(), &c_name) {
        Ok(dir) => return Ok(dir),
        Err(err) if create && err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    #[allow(unsafe_code)]
    // SAFETY: `at` is a valid open directory fd and `c_name` is NUL-terminated.
    let rc = unsafe { libc::mkdirat(at.as_raw_fd(), c_name.as_ptr(), DIR_MODE) };
    if rc != 0 {
        let err = Error::last_os_error();
        if err.kind() != ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    // Always re-open with `O_DIRECTORY | O_NOFOLLOW` so a racing symlink swap fails closed.
    openat_dir_cstr_nofollow(at.as_raw_fd(), &c_name)
}

fn openat_dir_cstr_nofollow(at: RawFd, c_name: &CStr) -> io::Result<DirFd> {
    #[allow(unsafe_code)]
    // SAFETY: `at` is a valid open directory fd and `c_name` is NUL-terminated.
    let fd = unsafe { libc::openat(at, c_name.as_ptr(), DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: `openat` returned a fresh owned directory descriptor.
    Ok(DirFd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Unlink non-directory child `name` beneath `dir`.
pub fn unlink_file(dir: &DirFd, name: &OsStr) -> io::Result<()> {
    let c_name = cstr_name(name)?;
    unlink_cstr(dir, &c_name)
}

pub(crate) fn unlink_cstr(dir: &DirFd, c_name: &CStr) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: `dir` is a valid open directory fd and `c_name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Remove empty child directory `name` beneath `dir`.
pub fn remove_dir(dir: &DirFd, name: &OsStr) -> io::Result<()> {
    let c_name = cstr_name(name)?;
    #[allow(unsafe_code)]
    // SAFETY: `dir` is a valid open directory fd and `c_name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Atomically rename child `from` beneath `from_dir` to child `to` beneath `to_dir`.
pub fn rename_at(from_dir: &DirFd, from: &OsStr, to_dir: &DirFd, to: &OsStr) -> io::Result<()> {
    let c_from = cstr_name(from)?;
    let c_to = cstr_name(to)?;
    rename_cstr_at(from_dir, &c_from, to_dir, &c_to)
}

pub(crate) fn rename_cstr_at(
    from_dir: &DirFd,
    from: &CStr,
    to_dir: &DirFd,
    to: &CStr,
) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: both descriptors are open directory fds and both names are NUL-terminated C strings.
    if unsafe {
        libc::renameat(
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
        )
    } != 0
    {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Read the raw target of symlink child `name` beneath `dir`.
pub fn readlink_at(dir: &DirFd, name: &OsStr) -> io::Result<PathBuf> {
    let c_name = cstr_name(name)?;
    const MAX_LINK_BYTES: usize = 1024 * 1024;
    let mut buf = vec![0u8; 256];
    loop {
        #[allow(unsafe_code)]
        // SAFETY: `dir` is open, `c_name` is NUL-terminated, and `buf` is writable for `buf.len()`
        // bytes.
        let n = unsafe {
            libc::readlinkat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        let len = n as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsStr::from_bytes(&buf)));
        }
        if buf.len() >= MAX_LINK_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "symlink target exceeds maximum supported length",
            ));
        }
        buf.resize((buf.len() * 2).min(MAX_LINK_BYTES), 0);
    }
}

/// Create symlink child `link_name` beneath `dir` pointing to `target`.
pub fn symlink_at(dir: &DirFd, target: &OsStr, link_name: &OsStr) -> io::Result<()> {
    let c_target = to_cstr(target)?;
    let c_link = cstr_name(link_name)?;
    #[allow(unsafe_code)]
    // SAFETY: `dir` is a valid open directory fd and both C strings are NUL-terminated.
    if unsafe { libc::symlinkat(c_target.as_ptr(), dir.as_raw_fd(), c_link.as_ptr()) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Open an RAII directory-entry iterator over `dir` through a duplicated descriptor, leaving `dir`
/// open and its stream position independent.
pub fn read_dir<F: AsFd>(dir: &F) -> io::Result<ReadDir> {
    ReadDir::from_dir(dir)
}

/// Collect all non-dot entry names inside `dir`.
pub fn list_dir<F: AsFd>(dir: &F) -> io::Result<Vec<CString>> {
    read_dir(dir)?.collect()
}

/// RAII iterator over non-dot entry names in an open directory (`*mut libc::DIR`).
pub struct ReadDir {
    stream: *mut libc::DIR,
    done: bool,
}

impl ReadDir {
    fn from_dir<F: AsFd>(dir: &F) -> io::Result<Self> {
        let dup = dir.as_fd().try_clone_to_owned()?.into_raw_fd();
        #[allow(unsafe_code)]
        // SAFETY: `dup` is an owned open directory descriptor with no other owner; on success
        // `fdopendir` takes ownership.
        let stream = unsafe { libc::fdopendir(dup) };
        if stream.is_null() {
            let err = Error::last_os_error();
            #[allow(unsafe_code)]
            // SAFETY: `fdopendir` failed and did not assume ownership of `dup`, so we close it.
            unsafe {
                libc::close(dup)
            };
            return Err(err);
        }
        // Reset offset because a duplicated fd shares its open file description offset with `dir`.
        #[allow(unsafe_code)]
        // SAFETY: `stream` is live and freshly returned by `fdopendir`.
        unsafe {
            libc::rewinddir(stream)
        };
        Ok(Self {
            stream,
            done: false,
        })
    }
}

impl Drop for ReadDir {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: `self.stream` is a live `DIR*` from `fdopendir`, closed exactly once on drop.
        unsafe {
            libc::closedir(self.stream)
        };
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<CString>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let cleared = errno_cleared();
            #[allow(unsafe_code)]
            // SAFETY: `self.stream` remains open for the lifetime of `ReadDir`, and we copy
            // `d_name` bytes before returning or calling `readdir` again.
            let entry = unsafe { libc::readdir(self.stream) };
            if entry.is_null() {
                self.done = true;
                if cleared {
                    let err = Error::last_os_error();
                    if err.raw_os_error().is_some_and(|code| code != 0) {
                        return Some(Err(err));
                    }
                }
                return None;
            }
            #[allow(unsafe_code)]
            // SAFETY: `entry` is non-null from `readdir`, and `&raw const` avoids forming a slice
            // reference across a variable-length `dirent::d_name` field.
            let name = unsafe { CStr::from_ptr((&raw const (*entry).d_name).cast()) };
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            return Some(Ok(name.to_owned()));
        }
    }
}

/// Reset thread-local `errno` to 0 so a NULL return from `readdir` distinguishes EOF from error.
fn errno_cleared() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[allow(unsafe_code)]
        // SAFETY: `__errno_location` returns a valid pointer to this thread's `errno`.
        unsafe {
            *libc::__errno_location() = 0
        };
        true
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        #[allow(unsafe_code)]
        // SAFETY: `__error` returns a valid pointer to this thread's `errno`.
        unsafe {
            *libc::__error() = 0
        };
        true
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        false
    }
}
