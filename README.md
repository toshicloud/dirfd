# toshi-dirfd

Symlink-safe Unix directory-descriptor primitives with Linux
`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, component-by-component
`openat(O_NOFOLLOW)` fallback, capped non-blocking reads, and crash-safe atomic
writes.

## Threat Model

- **Path traversal & symlink swaps:** Every relative open, stat, listing,
  rename, unlink, and atomic write is anchored to an open `DirFd` using
  `O_NOFOLLOW | O_CLOEXEC` and `AT_SYMLINK_NOFOLLOW`. On Linux,
  `DirFd::open_beneath` and `DirFd::open_file_beneath` attempt a single
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` syscall and fall back
  transparently to strict component-by-component `O_NOFOLLOW` traversal when
  `openat2` returns `ENOSYS`, `EPERM`, or `EINVAL`. On macOS and other Unix
  platforms, component-by-component `openat(O_NOFOLLOW)` is used directly.
- **FIFO / device blocking:** File reads open with
  `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`, verify via
  `fstat` on the opened descriptor that it is a regular file, and cap read
  length both upfront and while streaming (`max_bytes + 1`).
- **Component injection:** Single-entry operations validate components via
  `cstr_name`, rejecting empty names, `.`, `..`, `/`, and embedded NUL bytes.
- **Atomic writes:** `write_atomic*` creates a private (`0o600`) temporary file
  in the target directory with `O_CREAT | O_EXCL | O_NOFOLLOW`, writes, applies
  permissions via `fchmod`, calls `sync_all()`, verifies the destination is
  missing or a regular file via `fstatat(AT_SYMLINK_NOFOLLOW)`, commits with
  `renameat`, and unlinks the temporary file on any error.
- **Minimal unsafe surface:** Crate root enforces `#![deny(unsafe_code)]`;
  targeted `#[allow(unsafe_code)]` blocks wrap only direct `libc` syscalls,
  each documented with a `// SAFETY:` invariant comment.
- **Zero internal dependencies:** Runtime dependency is `libc = "0.2"` only.

## Usage

Add `toshi-dirfd` to `Cargo.toml`:

```toml
[dependencies]
toshi-dirfd = "0.1.0"
```

```rust
use std::ffi::OsStr;
use std::path::Path;
use toshi_dirfd::{DirFd, FileKind, read_file_capped, write_atomic_capped};

let tmp = std::env::temp_dir().join(format!("toshi-dirfd-doc-{}", std::process::id()));
std::fs::create_dir_all(&tmp).unwrap();

let root = DirFd::open_root_at(&tmp).unwrap();
let sub = root.sub_dir(OsStr::new("store"), true).unwrap();
write_atomic_capped(&sub, OsStr::new("item.txt"), b"hello", 1024).unwrap();

let stat = sub.fstatat_nofollow(OsStr::new("item.txt")).unwrap();
assert_eq!(stat.kind, FileKind::File);
assert_eq!(
    read_file_capped(&root, Path::new("store/item.txt"), 1024).unwrap(),
    b"hello"
);

let _ = std::fs::remove_dir_all(&tmp);
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
