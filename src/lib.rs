//! `toshi-dirfd`: symlink-safe Unix directory-descriptor primitives.
//!
//! Anchors relative opens, stats, listings, renames, unlinks, and atomic writes to an open
//! [`DirFd`] using `openat(..., O_NOFOLLOW | O_CLOEXEC)` and `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
//! On Linux, [`DirFd::open_beneath`] and [`DirFd::open_file_beneath`] attempt a single
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` syscall and fall back transparently to strict
//! component-by-component `O_NOFOLLOW` traversal when `openat2` is unavailable (`ENOSYS`, `EPERM`,
//! or `EINVAL`). On macOS and other Unix platforms, strict component-by-component `O_NOFOLLOW`
//! traversal is used directly.
//!
//! Crate root enforces `#![deny(unsafe_code)]`; targeted `#[allow(unsafe_code)]` blocks wrap only
//! direct `libc` syscalls, each paired with a `// SAFETY:` invariant comment.

#![deny(unsafe_code)]

mod dir;
mod io_ops;
mod stat;

/// Open flags for a directory descriptor that never follows symlinks.
pub const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Open flags for a starting root directory descriptor (may traverse symlinks on the root path).
pub const ROOT_DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// Open flags for a non-directory file descriptor that never follows symlinks, blocks on FIFOs,
/// or acquires a controlling terminal.
pub const READ_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;

/// Open flags for exclusively creating a new file without following symlinks.
pub const CREATE_EXCL_FLAGS: libc::c_int =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Default permissions mode for atomically written private files.
pub const FILE_MODE: libc::c_uint = 0o600;

/// Default permissions mode for newly created private directories.
pub const DIR_MODE: libc::mode_t = 0o700;

/// Prefix used for temporary staging files created by atomic writes.
pub const TMP_PREFIX: &str = ".tmp.";

pub use dir::{
    DirFd, ReadDir, list_dir, open_beneath, open_file_beneath, open_nofollow, open_path_nofollow,
    open_root, open_root_at, openat_create_excl_nofollow, openat_dir_nofollow,
    openat_file_nofollow, read_dir, readlink_at, remove_dir, rename_at, sub_dir, symlink_at,
    unlink_file,
};
pub use io_ops::{
    read_file_capped, read_to_vec_capped, write_atomic, write_atomic_capped,
    write_atomic_cstr_capped, write_atomic_with_mode,
};
pub use stat::{
    FileKind, FileStat, cstr_name, file_kind, fstat, fstatat_cstr_nofollow, fstatat_nofollow,
    is_regular, mtime_of, size_of,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
