//! Security and functional integration tests for `toshi-dirfd`.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use toshi_dirfd::{
    DIR_MODE, DirFd, FILE_MODE, FileKind, TMP_PREFIX, cstr_name, file_kind, fstat,
    fstatat_cstr_nofollow, fstatat_nofollow, is_regular, list_dir, mtime_of,
    openat_create_excl_nofollow, openat_dir_nofollow, openat_file_nofollow, read_dir,
    read_file_capped, read_to_vec_capped, size_of, sub_dir, write_atomic, write_atomic_capped,
    write_atomic_cstr_capped,
};

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "toshi-dirfd-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn canonical_path(&self) -> PathBuf {
        fs::canonicalize(&self.path).expect("canonicalize scratch dir")
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[allow(clippy::unnecessary_cast)]
const fn expected_dir_mode() -> u32 {
    DIR_MODE as u32
}

fn is_symlink_refusal(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
}

#[test]
fn cstr_name_rejects_empty_dots_slash_and_nul() {
    for bad in [
        OsStr::new(""),
        OsStr::new("."),
        OsStr::new(".."),
        OsStr::new("a/b"),
        OsStr::new("/abs"),
        OsStr::new("dir/"),
        OsStr::from_bytes(b"bad\0name"),
    ] {
        let err = cstr_name(bad).expect_err("invalid component must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "input: {bad:?}");
    }
    let ok = cstr_name(OsStr::new("safe-file_1.txt")).expect("valid component");
    assert_eq!(ok.to_bytes(), b"safe-file_1.txt");
}

#[test]
fn open_nofollow_and_openat_reject_symlinks() {
    let scratch = ScratchDir::new("nofollow");
    let root = scratch.path();
    fs::create_dir_all(root.join("real_dir")).expect("create real_dir");
    fs::write(root.join("real_dir/data.txt"), b"hello").expect("write data.txt");
    symlink(root.join("real_dir"), root.join("link_dir")).expect("symlink dir");
    symlink(
        root.join("real_dir/data.txt"),
        root.join("real_dir/link_file"),
    )
    .expect("symlink file");

    let err_dir = DirFd::open_nofollow(&root.join("link_dir")).expect_err("link_dir refused");
    assert!(
        is_symlink_refusal(&err_dir),
        "unexpected error: {err_dir:?}"
    );

    let dir = DirFd::open_nofollow(&root.join("real_dir")).expect("real_dir opens");
    let err_file = dir
        .open_file_nofollow(OsStr::new("link_file"))
        .expect_err("link_file refused");
    assert_eq!(err_file.raw_os_error(), Some(libc::ELOOP));

    let err_free_dir =
        openat_dir_nofollow(dir.as_raw_fd(), OsStr::new("link_file")).expect_err("not a dir");
    assert!(is_symlink_refusal(&err_free_dir));

    let fd = openat_file_nofollow(dir.as_raw_fd(), OsStr::new("data.txt")).expect("open data.txt");
    let st = fstat(&fd).expect("fstat");
    assert_eq!(file_kind(&st), FileKind::File);
    assert!(is_regular(&st));
    assert_eq!(size_of(&st), 5);
    assert!(mtime_of(&st) >= UNIX_EPOCH);

    let mut content = Vec::new();
    std::fs::File::from(fd)
        .read_to_end(&mut content)
        .expect("read data.txt");
    assert_eq!(content, b"hello");
}

#[test]
fn open_path_nofollow_rejects_symlink_parents_relative_and_dotdot() {
    let scratch = ScratchDir::new("path-nofollow");
    let real_root = scratch.canonical_path();
    fs::create_dir_all(real_root.join("a/b")).expect("create a/b");
    symlink(real_root.join("a"), real_root.join("sym_a")).expect("symlink parent");

    let opened = DirFd::open_path_nofollow(&real_root.join("a/b")).expect("real path opens");
    assert_eq!(opened.fstat().expect("fstat").kind, FileKind::Dir);

    let sym_err =
        DirFd::open_path_nofollow(&real_root.join("sym_a/b")).expect_err("symlink parent refused");
    assert!(
        is_symlink_refusal(&sym_err),
        "unexpected error: {sym_err:?}"
    );

    assert_eq!(
        DirFd::open_path_nofollow(Path::new("relative/dir"))
            .expect_err("relative refused")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        DirFd::open_path_nofollow(&real_root.join("a/../a/b"))
            .expect_err("dotdot refused")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        DirFd::open_path_nofollow(&real_root.join("a/./b"))
            .expect_err("curdir refused")
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn open_beneath_and_open_file_beneath_refuse_traversal_and_symlink_escapes() {
    let scratch = ScratchDir::new("beneath");
    let outside = ScratchDir::new("outside");
    let root = scratch.canonical_path();
    let outside_dir = outside.canonical_path();

    fs::create_dir_all(root.join("nested/inner")).expect("create nested/inner");
    fs::write(root.join("nested/inner/ok.txt"), b"inside").expect("write ok.txt");
    fs::write(outside_dir.join("secret.txt"), b"outside").expect("write secret.txt");

    // Symlink intermediate directory and leaf file pointing outside root.
    symlink(&outside_dir, root.join("nested/escape_dir")).expect("symlink escape_dir");
    symlink(
        outside_dir.join("secret.txt"),
        root.join("nested/escape_file"),
    )
    .expect("symlink escape_file");
    // Internal symlink must also be refused by RESOLVE_NO_SYMLINKS / O_NOFOLLOW.
    symlink(
        root.join("nested/inner"),
        root.join("nested/internal_sym_dir"),
    )
    .expect("internal dir symlink");
    symlink(
        root.join("nested/inner/ok.txt"),
        root.join("nested/internal_sym_file"),
    )
    .expect("internal file symlink");

    let root_fd = DirFd::open_root_at(&root).expect("open root");

    // Valid directory & file opens beneath root.
    let same = root_fd
        .open_beneath(Path::new("."), false)
        .expect("dot clones root");
    assert_eq!(
        same.fstat().expect("stat").ino,
        root_fd.fstat().expect("stat").ino
    );

    let inner = root_fd
        .open_beneath(Path::new("nested/inner"), false)
        .expect("open nested/inner");
    assert_eq!(inner.fstat().expect("stat").kind, FileKind::Dir);

    let bytes = read_file_capped(&root_fd, Path::new("nested/inner/ok.txt"), 64)
        .expect("read ok.txt beneath");
    assert_eq!(bytes, b"inside");

    // Missing subdirectory created via open_beneath(..., true).
    let created = root_fd
        .open_beneath(Path::new("created/deep"), true)
        .expect("create nested dir");
    assert_eq!(
        created.fstat().expect("stat").mode & 0o777,
        expected_dir_mode()
    );

    // Traversal and absolute paths refused.
    for bad in [
        Path::new(".."),
        Path::new("nested/../nested"),
        Path::new("/etc/passwd"),
    ] {
        assert_eq!(
            root_fd
                .open_beneath(bad, false)
                .expect_err("bad dir")
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            root_fd.open_file_beneath(bad).expect_err("bad file").kind(),
            ErrorKind::InvalidInput
        );
    }

    // Empty file path refused.
    assert_eq!(
        root_fd
            .open_file_beneath(Path::new("."))
            .expect_err("dot is not a file")
            .kind(),
        ErrorKind::InvalidInput
    );

    // Escaping and internal symlinks refused (enforced by openat2 on Linux and O_NOFOLLOW elsewhere).
    for sym_dir in ["nested/escape_dir", "nested/internal_sym_dir"] {
        let err = root_fd
            .open_beneath(Path::new(sym_dir), false)
            .expect_err("symlink dir refused");
        assert!(
            matches!(
                err.raw_os_error(),
                Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR)
            ),
            "unexpected error for {sym_dir}: {err:?}"
        );
    }
    let err_through = root_fd
        .open_file_beneath(Path::new("nested/escape_dir/secret.txt"))
        .expect_err("escape through symlink dir refused");
    assert!(
        matches!(
            err_through.raw_os_error(),
            Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR)
        ),
        "unexpected error: {err_through:?}"
    );
    for sym_file in ["nested/escape_file", "nested/internal_sym_file"] {
        let err = root_fd
            .open_file_beneath(Path::new(sym_file))
            .expect_err("symlink file refused");
        assert!(
            matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EXDEV)),
            "unexpected error for {sym_file}: {err:?}"
        );
    }
}

#[test]
fn fifo_open_never_blocks_and_read_capped_refuses_non_regular() {
    let scratch = ScratchDir::new("fifo");
    let fifo_path = scratch.path().join("pipe");
    let c_fifo = CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("c_fifo");
    // SAFETY: `c_fifo` is a valid NUL-terminated path in our private scratch directory.
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let dir = DirFd::open_root_at(scratch.path()).expect("open scratch");
    let st = dir
        .fstatat_nofollow(OsStr::new("pipe"))
        .expect("fstatat fifo");
    assert_eq!(st.kind, FileKind::Other);
    assert!(!st.is_regular());

    // Must return immediately without blocking on a FIFO with no writer.
    let err = read_to_vec_capped(&dir, OsStr::new("pipe"), 1024).expect_err("fifo must be refused");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn read_capped_enforces_exact_byte_limit() {
    let scratch = ScratchDir::new("read-cap");
    let dir = DirFd::open_root_at(scratch.path()).expect("open scratch");
    write_atomic(&dir, OsStr::new("msg.txt"), b"0123456789").expect("write");

    assert_eq!(
        read_to_vec_capped(&dir, OsStr::new("msg.txt"), 10).expect("exact cap"),
        b"0123456789"
    );
    assert_eq!(
        read_to_vec_capped(&dir, OsStr::new("msg.txt"), 9)
            .expect_err("over cap")
            .kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        dir.read_to_vec_capped(OsStr::new("msg.txt"), 10)
            .expect("method exact cap"),
        b"0123456789"
    );
}

#[test]
fn atomic_write_sets_mode_overwrites_regular_cleans_temps_and_refuses_symlinks() {
    let scratch = ScratchDir::new("atomic");
    let dir = DirFd::open_root_at(scratch.path()).expect("open scratch");

    // Initial write uses FILE_MODE (0o600).
    write_atomic(&dir, OsStr::new("state.bin"), b"v1").expect("initial atomic write");
    let st = fstatat_nofollow(dir.as_raw_fd(), OsStr::new("state.bin")).expect("stat");
    assert_eq!(st.kind, FileKind::File);
    assert_eq!(st.mode & 0o777, FILE_MODE);
    assert_eq!(
        fs::read(scratch.path().join("state.bin")).expect("read v1"),
        b"v1"
    );

    // Overwrite regular file via write_atomic_capped and write_atomic_cstr_capped.
    write_atomic_capped(&dir, OsStr::new("state.bin"), b"v2-ok", 5).expect("overwrite capped");
    assert_eq!(
        fs::read(scratch.path().join("state.bin")).expect("read v2"),
        b"v2-ok"
    );
    write_atomic_cstr_capped(&dir, c"state.bin", b"v3", 10).expect("cstr overwrite");
    assert_eq!(
        fs::read(scratch.path().join("state.bin")).expect("read v3"),
        b"v3"
    );

    // Explicit mode preserved regardless of umask.
    let written_stat = dir
        .write_atomic_with_mode(OsStr::new("exec.sh"), b"#!/bin/sh\n", 0o755, 64)
        .expect("write with mode");
    assert_eq!(written_stat.mode & 0o777, 0o755);
    assert_eq!(
        fs::metadata(scratch.path().join("exec.sh"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    // Payload exceeding cap rejected with no leftover temp file.
    assert_eq!(
        write_atomic_capped(&dir, OsStr::new("too-big.bin"), b"abcdef", 5)
            .expect_err("cap exceeded")
            .kind(),
        ErrorKind::InvalidInput
    );

    // Symlink and directory destinations rejected and temp file cleaned up.
    symlink(
        scratch.path().join("state.bin"),
        scratch.path().join("link_dest"),
    )
    .expect("symlink dest");
    fs::create_dir(scratch.path().join("dir_dest")).expect("dir dest");
    assert_eq!(
        write_atomic(&dir, OsStr::new("link_dest"), b"nope")
            .expect_err("symlink dest refused")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        write_atomic(&dir, OsStr::new("dir_dest"), b"nope")
            .expect_err("dir dest refused")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read(scratch.path().join("state.bin")).expect("target untouched"),
        b"v3"
    );

    // Confirm zero leftover `.tmp.*` files.
    let names: Vec<String> = list_dir(&dir)
        .expect("list_dir")
        .into_iter()
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|n| !n.starts_with(TMP_PREFIX)),
        "leftover temp file found: {names:?}"
    );
}

#[test]
fn sub_dir_creates_private_dir_and_refuses_symlinks_and_bad_names() {
    let scratch = ScratchDir::new("subdir");
    let dir = DirFd::open_root_at(scratch.path()).expect("open scratch");

    assert_eq!(
        sub_dir(&dir, OsStr::new("missing"), false)
            .expect_err("missing without create")
            .kind(),
        ErrorKind::NotFound
    );
    let created = sub_dir(&dir, OsStr::new("child"), true).expect("create child");
    assert_eq!(
        created.fstat().expect("stat").mode & 0o777,
        expected_dir_mode()
    );
    let reopened = dir
        .sub_dir(OsStr::new("child"), true)
        .expect("reopen child");
    assert_eq!(
        created.fstat().expect("stat").ino,
        reopened.fstat().expect("stat").ino
    );

    symlink(
        scratch.path().join("child"),
        scratch.path().join("child_sym"),
    )
    .expect("symlink");
    let sym_err = sub_dir(&dir, OsStr::new("child_sym"), true).expect_err("symlink refused");
    assert!(is_symlink_refusal(&sym_err));

    assert_eq!(
        sub_dir(&dir, OsStr::new("a/b"), true)
            .expect_err("slash refused")
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn create_excl_rename_symlink_readlink_unlink_rmdir_and_read_dir() {
    let scratch = ScratchDir::new("ops");
    let dir = DirFd::open_root_at(scratch.path()).expect("open scratch");
    let sub = dir.sub_dir(OsStr::new("sub"), true).expect("sub");

    let mut f = std::fs::File::from(
        openat_create_excl_nofollow(dir.as_raw_fd(), OsStr::new("once.txt"), FILE_MODE)
            .expect("create excl"),
    );
    f.write_all(b"abc").expect("write");
    drop(f);
    assert_eq!(
        dir.create_excl_nofollow(OsStr::new("once.txt"), FILE_MODE)
            .expect_err("second excl must fail")
            .kind(),
        ErrorKind::AlreadyExists
    );

    dir.rename_at(OsStr::new("once.txt"), &sub, OsStr::new("moved.txt"))
        .expect("rename across dirfds");
    dir.symlink_at(OsStr::new("sub/moved.txt"), OsStr::new("ptr"))
        .expect("symlink_at");
    assert_eq!(
        dir.readlink_at(OsStr::new("ptr")).expect("readlink_at"),
        PathBuf::from("sub/moved.txt")
    );
    assert_eq!(
        fstatat_cstr_nofollow(dir.as_raw_fd(), c"ptr")
            .expect("fstatat cstr")
            .kind,
        FileKind::Symlink
    );

    // read_dir returns non-dot entries through an independent stream and leaves dir reusable.
    let first: BTreeSet<String> = read_dir(&dir)
        .expect("read_dir 1")
        .map(|e| e.expect("entry").to_string_lossy().into_owned())
        .collect();
    let second: BTreeSet<String> = dir
        .list_dir()
        .expect("list_dir 2")
        .into_iter()
        .map(|e| e.to_string_lossy().into_owned())
        .collect();
    let expected: BTreeSet<String> = ["ptr", "sub"].into_iter().map(str::to_owned).collect();
    assert_eq!(first, expected);
    assert_eq!(second, expected);

    let cloned = dir.try_clone().expect("try_clone");
    cloned.fsync().expect("fsync");

    dir.unlink_file(OsStr::new("ptr")).expect("unlink symlink");
    sub.unlink_file(OsStr::new("moved.txt"))
        .expect("unlink moved file");
    dir.remove_dir(OsStr::new("sub")).expect("remove empty dir");
    assert!(dir.list_dir().expect("empty dir").is_empty());
}
