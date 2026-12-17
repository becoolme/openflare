//! Shared filesystem hardening for the workers-runtime components.
//!
//! Extracted from `of-provider` (T3) so both the provider and `of-host`
//! (T5) enforce the same rules without copy-paste:
//!
//! - [`segment_encode`]/[`segment_decode`]: injective `%XX` escaping for
//!   embedding identifiers into `:`/`/` separated keys and file names.
//! - [`validate_secure_dir`]/[`ensure_secure_dir`]: private-directory
//!   checks (real dir, owned by our euid, mode `0700`), walked with
//!   `openat(2)`/`O_NOFOLLOW` so a planted symlink is never followed.
//! - [`read_private_file_nofollow`]: one-open reads of owner-only secret
//!   files, with `fstat(2)` validation of the opened object rather than a
//!   separate path lookup.
//! - [`socket_path`]: `<dir>/<enc(segment)>.sock` helper shared by the
//!   provider listener layout and of-host's per-tenant socket naming.
//! - [`UidRegistry`]: persistent, collision-free tenant -> uid allocation
//!   for per-tenant process isolation.
//! - [`atomic_write`]: write-temp-fsync-rename file updates used by the
//!   bundle cache and config materialization.

pub mod limits;
pub mod secret;
pub mod uid_registry;
pub use secret::{
    load_service_secret, parse_service_secret, SecretError, SecretPurpose, ServiceSecret,
};
pub use uid_registry::{UidAllocation, UidRegistry};
pub use zeroize::Zeroizing;

use std::ffi::CStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Encode one identifier segment for inclusion in a `:`-separated key, a
/// `/`-separated path, or a file name: `[A-Za-z0-9_-]` literal, anything
/// else `%XX` (uppercase hex). Injective — two distinct raw strings never
/// map to the same encoded segment.
pub fn segment_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Decode one segment produced by [`segment_encode`]. Returns `None` on
/// any malformed escape (odd `%XX`, non-hex digits, non-UTF-8 result).
pub fn segment_decode(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Fixed-width cap for socket file names. Unix socket paths are bounded
/// hard (`SUN_LEN` — 108 bytes on Linux, less elsewhere), and the sockets
/// this helpers lays out live under `<root>/<tenant>/gen-<n>/sock/`, so a
/// long composite segment (worker ids are `<team>:<name>` and aux sockets
/// add `-qconsumer`/`-wfops`/`-cron`/`-images`) overflows the whole path —
/// workerd answers with a crash loop on `parseAddress`. Segments whose
/// encoded form fits the budget keep the legible `%XX` shape; anything
/// longer renders as `h<sha256-hex32>.sock`, fixed-width for any input.
///
/// `of-config::socket_file` mirrors this exact algorithm byte-for-byte
/// (the crates cannot depend on each other) — the capnp render and the
/// host's dial side MUST agree on the file name or ingress breaks. Changing
/// one without the other is a silent outage; changing both keeps every
/// consumer consistent because all composition goes through these two
/// twins. Socket files are per-generation ephemera, so no migration
/// concern: the next generation simply opens the new shape end to end.
pub const SOCKET_FILE_BUDGET: usize = 48;

/// `<dir>/<file(segment)>.sock` — unambiguous, filesystem-safe, length-
/// bounded socket path; see [`SOCKET_FILE_BUDGET`] for the shape contract.
pub fn socket_path(dir: &Path, segment: &str) -> PathBuf {
    dir.join(socket_file_name(segment))
}

/// The file-name half of [`socket_path`] — same `%XX`-or-hash contract.
pub fn socket_file_name(segment: &str) -> String {
    let encoded = segment_encode(segment);
    if encoded.len() + 5 <= SOCKET_FILE_BUDGET {
        return format!("{encoded}.sock");
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(segment.as_bytes());
    let mut hashed = String::with_capacity(38);
    hashed.push('h');
    for byte in &digest[..16] {
        hashed.push_str(&format!("{byte:02x}"));
    }
    hashed.push_str(".sock");
    hashed
}

/// Preferred per-tenant uid inside `[base, base + span)` (FNV-1a of the
/// tenant id, stable across processes and versions). This is NOT the
/// uid a tenant runs as: distinct tenant ids can map to the same value.
/// The authoritative assignment is [`UidRegistry`], which hands out
/// this value when no other registered tenant holds it (so tenants
/// that never collided keep the uid they had before the registry
/// existed) and otherwise probes to a free uid.
pub fn tenant_uid(base: u32, span: u32, tenant: &str) -> u32 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in tenant.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    base + (h % span as u64) as u32
}

/// Validate that `dir` is a real directory owned by our euid with mode
/// `0700`. Anything else fails closed: a loose directory would let
/// another local principal drop a same-named socket/file and impersonate
/// a tenant endpoint.
///
/// The path is walked one component at a time with `openat(2)` and
/// `O_NOFOLLOW`, so a symlink planted at the leaf or at an existing
/// ancestor is refused instead of resolved. The checks run against the
/// directory `fstat(2)` reports for the opened descriptor, never against a
/// path lookup that a racing rename could redirect.
pub fn validate_secure_dir(dir: &Path) -> io::Result<()> {
    validate_dir_mode(dir, 0o700)
}

/// `validate_secure_dir` parametrized on the required mode — see
/// [`ensure_socket_dir`] for the one consumer of a non-0700 mode.
fn validate_dir_mode(dir: &Path, mode: libc::mode_t) -> io::Result<()> {
    let fd = open_private_dir_chain(dir, None)?;
    let meta = fd.meta()?;
    if meta.uid != euid() {
        return Err(denied("directory is owned by another uid"));
    }
    if meta.mode & 0o777 != mode {
        return Err(denied("directory has wrong mode"));
    }
    Ok(())
}

/// T34f: shared short-root helper for tests that spawn real binaries
/// whose unix-socket paths derive from a temp root. macOS
/// `std::env::temp_dir()` is ~50B and `CARGO_TARGET_TMPDIR` inside a
/// worktree ~150B — neither leaves enough of the ~104B `sun_path`
/// budget once `work/<t>/gen-N/sock/<n>.sock` or
/// `provider/listeners/<t>.sock` is appended. `/tmp/<prefix>-<pid>-<seq>`
/// stays under ~35B.
///
/// Creates the dir and returns it; `Err` propagates the io error
/// verbatim — callers map `PermissionDenied` (EPERM/EACCES in
/// restricted sandboxes) to their `SKIP:` contract; every other
/// error must fail loudly (T34e discipline).
#[doc(hidden)]
pub fn test_short_root(prefix: &str) -> io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(format!("/tmp/{prefix}-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// T35: `test_short_root` + Drop guard — the root is removed on normal
/// test exit; on panic it is KEPT (and announced) so the failure has
/// artifacts to inspect. `Deref<Path>` keeps call sites source-clean.
#[doc(hidden)]
pub struct ShortRoot(PathBuf);

impl ShortRoot {
    pub fn new(prefix: &str) -> io::Result<Self> {
        Ok(Self(test_short_root(prefix)?))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for ShortRoot {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for ShortRoot {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for ShortRoot {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("test failed — keeping short root {}", self.0.display());
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Conservative AF_UNIX `sun_path` budget: macOS/BSD allow 104 bytes,
/// Linux 108 — 100 keeps the check portable and leaves headroom.
/// Callers fail closed BEFORE `bind`, because a bare ENAMETOOLONG at
/// bind time surfaces with no hint which path caused it (T34d/T34e —
/// a 190-byte worktree path produced exactly that dead end).
pub const SOCKET_PATH_MAX: usize = 100;

/// Fail closed when `path` exceeds [`SOCKET_PATH_MAX`]. The error
/// message carries the measured byte length — the detail the bare
/// `bind` error never gave (T34e).
pub fn check_socket_path_len(path: &Path) -> io::Result<()> {
    let n = path.as_os_str().len();
    if n > SOCKET_PATH_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path is {n} bytes (max {SOCKET_PATH_MAX}): {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Ancestor check: `dir` and every existing parent dir must not be
/// replaceable by another local principal — refuse group/world-writable
/// directories unless they are sticky (a sticky world-writable dir like
/// `/tmp` still cannot have its entries renamed by non-owners). The strict
/// 0700+owner rule applies only to the leaf in [`validate_secure_dir`].
///
/// The chain is walked with the same `openat(2)`/`O_NOFOLLOW` rules as
/// [`validate_secure_dir`], so a symlink planted in the chain is refused
/// rather than resolved. Public for callers that manage an existing private
/// leaf (for example `of-local`'s runtime-pack cache) and must check its
/// parent chain before trusting it.
pub fn validate_ancestors(dir: &Path) -> io::Result<()> {
    let fd = open_dir_chain(dir, None)?;
    ensure_safe_ancestor(&fd)
}

/// Failure of [`read_private_file_nofollow`]. I/O errors are kept as
/// errors; validation failures are fixed variants and never include file
/// contents.
#[derive(Debug)]
pub enum PrivateFileError {
    /// Path lookup or `open(2)` failed. A symlink leaf is rejected here by
    /// `O_NOFOLLOW` with the platform's open error (usually `ELOOP`).
    Open(io::Error),
    /// `fstat(2)` on the opened handle failed.
    Stat(io::Error),
    /// The opened object is not a regular file.
    NotRegularFile,
    /// Permission or special bits are not exactly `0600` (the payload is
    /// the observed `st_mode & 0o7777`).
    BadMode(u32),
    /// The opened file belongs to a uid other than the effective uid.
    BadOwner,
    /// The file exceeded the caller's byte limit, either at `fstat(2)` or
    /// because it grew while being read.
    TooLarge,
    /// Reading the already validated handle failed.
    Read(io::Error),
}

impl std::fmt::Display for PrivateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrivateFileError::Open(error) => write!(f, "open private file: {error}"),
            PrivateFileError::Stat(error) => write!(f, "stat private file: {error}"),
            PrivateFileError::NotRegularFile => f.write_str("private file is not a regular file"),
            PrivateFileError::BadMode(mode) => {
                write!(f, "private file must be mode 0600 (got {mode:03o})")
            }
            PrivateFileError::BadOwner => {
                f.write_str("private file is owned by a uid other than the effective uid")
            }
            PrivateFileError::TooLarge => f.write_str("private file exceeds the byte limit"),
            PrivateFileError::Read(error) => write!(f, "read private file: {error}"),
        }
    }
}

impl std::error::Error for PrivateFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PrivateFileError::Open(error)
            | PrivateFileError::Stat(error)
            | PrivateFileError::Read(error) => Some(error),
            _ => None,
        }
    }
}

fn check_private_file_meta(
    is_file: bool,
    uid: u32,
    mode: u32,
    expected_uid: u32,
) -> Result<(), PrivateFileError> {
    if !is_file {
        return Err(PrivateFileError::NotRegularFile);
    }
    if uid != expected_uid {
        return Err(PrivateFileError::BadOwner);
    }
    if mode != 0o600 {
        return Err(PrivateFileError::BadMode(mode));
    }
    Ok(())
}

/// Read an owner-only `0600` regular file through one opened handle.
///
/// The leaf is opened with `O_NOFOLLOW`, so a symlink at `path` is
/// rejected. `O_NONBLOCK` makes the same true for a FIFO: it is `fstat`ed
/// and rejected instead of blocking in `open(2)` waiting for a writer.
/// Type, owner and mode all come from `fstat(2)` on the returned handle,
/// and the bytes are read from that same handle. This removes the
/// metadata-check/read reopen race of path-based `metadata` + `read`.
///
/// Ancestor symlinks are still resolved by the operating system. That is
/// deliberate: platform temporary roots such as macOS `/var` are symlinks,
/// while the security boundary for these owner-only files is the leaf
/// object and its owner/mode. The read is bounded to `max_bytes` even when
/// the file grows after `fstat(2)`.
pub fn read_private_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, PrivateFileError> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let read_limit = max_bytes.checked_add(1).unwrap_or(u64::MAX);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(PrivateFileError::Open)?;
    let meta = file.metadata().map_err(PrivateFileError::Stat)?;
    check_private_file_meta(meta.is_file(), meta.uid(), meta.mode() & 0o7777, euid())?;
    if meta.len() > max_bytes {
        return Err(PrivateFileError::TooLarge);
    }
    let mut raw = Vec::with_capacity(meta.len().min(4096) as usize);
    file.take(read_limit)
        .read_to_end(&mut raw)
        .map_err(PrivateFileError::Read)?;
    if raw.len() as u64 > max_bytes {
        return Err(PrivateFileError::TooLarge);
    }
    Ok(raw)
}

fn euid() -> u32 {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Directory metadata read through an open descriptor (or an `lstat`
/// equivalent). Every check and chmod runs against this snapshot and the
/// same descriptor, so a rename or symlink swap on the path cannot redirect
/// them to another inode.
struct NodeMeta {
    uid: u32,
    /// Permission and special bits (`st_mode & 0o7777`).
    mode: libc::mode_t,
    /// `st_mode & S_IFMT`.
    kind: libc::mode_t,
}

fn kind_of(mode: libc::mode_t) -> libc::mode_t {
    mode & libc::S_IFMT
}

fn is_symlink_kind(meta: &NodeMeta) -> bool {
    meta.kind == libc::S_IFLNK
}

/// Owning wrapper around an open directory descriptor used by the
/// component-by-component walk below.
struct DirFd(libc::c_int);

impl DirFd {
    /// Open the walk root: `/` for an absolute path, the current directory
    /// for a relative one. The current directory is itself an ancestor of a
    /// relative path, so the caller validates it like every other ancestor.
    fn open_base(absolute: bool) -> io::Result<Self> {
        let name: &[u8] = if absolute { b"/\0" } else { b".\0" };
        // SAFETY: `name` is NUL-terminated, the flags are valid for open(2),
        // and the call shares no memory with this process.
        let fd = unsafe {
            libc::open(
                name.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    fn open_nofollow(&self, name: &CStr) -> io::Result<Self> {
        self.open_with(
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    }

    /// Follow the last component. Only used for a root-owned platform root
    /// link that [`open_component`] has already vetted.
    fn open_follow(&self, name: &CStr) -> io::Result<Self> {
        self.open_with(name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    }

    fn open_with(&self, name: &CStr, flags: libc::c_int) -> io::Result<Self> {
        loop {
            // SAFETY: `self.0` is an open directory descriptor owned by this
            // call and `name` is NUL-terminated; openat(2) reads only those.
            let fd = unsafe { libc::openat(self.0, name.as_ptr(), flags) };
            if fd >= 0 {
                return Ok(Self(fd));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn mkdir(&self, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
        loop {
            // SAFETY: as in `open_with`; `mode` is a valid mode_t.
            let rc = unsafe { libc::mkdirat(self.0, name.as_ptr(), mode) };
            if rc == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                // Another process won the create race. The caller re-opens
                // and validates the entry that won instead of trusting it.
                io::ErrorKind::AlreadyExists => return Ok(()),
                _ => return Err(error),
            }
        }
    }

    fn meta(&self) -> io::Result<NodeMeta> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        loop {
            // SAFETY: `self.0` is open and `stat` points at writable memory
            // sized for the platform `struct stat`.
            let rc = unsafe { libc::fstat(self.0, stat.as_mut_ptr()) };
            if rc == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // SAFETY: fstat succeeded, so the kernel initialized the struct.
        let stat = unsafe { stat.assume_init() };
        Ok(NodeMeta {
            uid: stat.st_uid,
            mode: stat.st_mode & 0o7777,
            kind: kind_of(stat.st_mode),
        })
    }

    fn chmod(&self, mode: libc::mode_t) -> io::Result<()> {
        loop {
            // SAFETY: `self.0` is open and `mode` is a valid mode_t;
            // fchmod(2) has no other preconditions.
            let rc = unsafe { libc::fchmod(self.0, mode) };
            if rc == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

impl Drop for DirFd {
    fn drop(&mut self) {
        // SAFETY: this is the only owner of the descriptor, it is not used
        // after this point, and close(2) has no other preconditions.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// `lstat` equivalent inside `parent`: metadata of `name` itself, without
/// following it when it is a symlink.
fn symlink_meta(parent: &DirFd, name: &CStr) -> io::Result<NodeMeta> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    loop {
        // SAFETY: `parent.0` is open, `name` is NUL-terminated, and `stat`
        // points at writable memory sized for `struct stat`.
        let rc = unsafe {
            libc::fstatat(
                parent.0,
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    // SAFETY: fstatat succeeded, so the kernel initialized the struct.
    let stat = unsafe { stat.assume_init() };
    Ok(NodeMeta {
        uid: stat.st_uid,
        mode: stat.st_mode & 0o7777,
        kind: kind_of(stat.st_mode),
    })
}

/// Require `dir` to be safe as an ancestor of a private directory. Another
/// principal must not be able to rename or replace entries in it, so it must
/// be ours or root's and must not be writable by group/world unless it is
/// sticky (`/tmp`): in a sticky directory only the entry owner (or the
/// directory owner/root) can remove it, and a foreign pre-created entry is
/// rejected when we re-open and validate it. Root (`/`, `/var`) is outside
/// the threat model; a directory owned by another local principal can be
/// renamed by its owner even when its mode looks narrow.
fn ensure_safe_ancestor(dir: &DirFd) -> io::Result<()> {
    match check_ancestor(dir)? {
        AncestorCheck::Safe => Ok(()),
        AncestorCheck::Writable(message) => Err(denied(message)),
    }
}

/// Result of [`check_ancestor`]: a foreign owner is always an error, while a
/// group/world-writable, non-sticky directory is reported so the caller can
/// apply its [`AncestorPolicy`].
#[derive(Clone, Copy)]
enum AncestorCheck {
    Safe,
    Writable(&'static str),
}

fn check_ancestor(dir: &DirFd) -> io::Result<AncestorCheck> {
    let meta = dir.meta()?;
    if meta.uid != euid() && meta.uid != 0 {
        return Err(denied("ancestor directory is owned by another uid"));
    }
    if meta.mode & 0o022 != 0 && meta.mode & 0o1000 == 0 {
        return Ok(AncestorCheck::Writable(if meta.mode & 0o002 != 0 {
            "ancestor directory is world-writable"
        } else {
            "ancestor directory is group-writable"
        }));
    }
    Ok(AncestorCheck::Safe)
}

/// How the walk treats an existing group/world-writable, non-sticky
/// directory in the chain.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AncestorPolicy {
    /// Refuse it anywhere in the chain ([`validate_ancestors`], the uid
    /// registry).
    Strict,
    /// Tolerate it only as the parent of an EXISTING, non-symlink directory
    /// owned by us or root that is itself not group/world-writable. Nothing
    /// is ever created in such a directory and no link is followed out of
    /// it (both still use [`ensure_safe_ancestor`]), so another principal
    /// cannot plant the next component; the residual risk is that a writer
    /// of the ancestor can rename the validated entry aside AFTER the walk.
    ///
    /// This is the private-directory helpers' contract for platform mount
    /// roots that cannot be narrowed without root: a Kubernetes `emptyDir`
    /// (`root:fsGroup 02777`) or an fsGroup / local-path PV root (`02770`),
    /// below which an init step pre-creates the 0700 leaves.
    PinnedByOwnedChild,
}

/// The entry opened below a writable ancestor under
/// [`AncestorPolicy::PinnedByOwnedChild`] must be ours or root's and not
/// writable by group/world; otherwise report the ancestor's own problem.
fn ensure_pinned_child(child: &DirFd, ancestor_problem: &'static str) -> io::Result<()> {
    let meta = child.meta()?;
    if (meta.uid != euid() && meta.uid != 0) || meta.mode & 0o022 != 0 {
        return Err(denied(ancestor_problem));
    }
    Ok(())
}

/// Open the next path component without following a link at the final
/// position. The only links ever followed are root-owned platform roots such
/// as macOS `/tmp -> /private/tmp` and `/var -> /private/var`: another local
/// principal cannot create or replace a root-owned entry in a parent that is
/// itself not group/world-writable, so those links cannot redirect the walk
/// to an attacker-chosen directory.
fn open_component(parent: &DirFd, name: &CStr, leaf: bool) -> io::Result<DirFd> {
    match parent.open_nofollow(name) {
        Ok(fd) => Ok(fd),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) =>
        {
            let meta = match symlink_meta(parent, name) {
                Ok(meta) => meta,
                Err(_) => return Err(not_a_directory(leaf)),
            };
            if !is_symlink_kind(&meta) {
                return Err(not_a_directory(leaf));
            }
            // The leaf is never a link, not even a root-owned one: adopting
            // a link as our private root silently shares another directory
            // (a cross-tenant leak).
            if leaf {
                return Err(denied("path is a symlink, which is never followed"));
            }
            if meta.uid != 0 {
                return Err(denied("path component is a symlink owned by another uid"));
            }
            ensure_safe_ancestor(parent)?;
            parent.open_follow(name)
        }
        Err(error) => Err(error),
    }
}

fn not_a_directory(leaf: bool) -> io::Error {
    invalid_input(if leaf {
        "path is not a directory"
    } else {
        "path component is not a directory"
    })
}

/// Walk `path` from its root, one component at a time, refusing every
/// symlink except the root-owned platform roots described on
/// [`open_component`]. Any `..` component is rejected as invalid input
/// before a directory is opened or created. With `create_mode`, missing
/// components are created with that exact mode through `mkdirat(2)` in the
/// already-validated parent descriptor and then re-opened and re-validated,
/// so an `EEXIST` race never adopts a foreign directory or follows a raced
/// symlink.
fn open_dir_chain(path: &Path, create_mode: Option<libc::mode_t>) -> io::Result<DirFd> {
    open_dir_chain_with(path, create_mode, AncestorPolicy::Strict)
}

/// [`open_dir_chain`] for the private-directory helpers, which accept a
/// pre-created leaf below a platform mount root that is group/world-writable
/// (see [`AncestorPolicy::PinnedByOwnedChild`]).
fn open_private_dir_chain(path: &Path, create_mode: Option<libc::mode_t>) -> io::Result<DirFd> {
    open_dir_chain_with(path, create_mode, AncestorPolicy::PinnedByOwnedChild)
}

fn reject_parent_dir(path: &Path) -> io::Result<()> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(invalid_input("path contains a parent-directory component"));
    }
    Ok(())
}

fn open_dir_chain_with(
    path: &Path,
    create_mode: Option<libc::mode_t>,
    policy: AncestorPolicy,
) -> io::Result<DirFd> {
    if path.as_os_str().is_empty() {
        return Err(invalid_input("path is empty"));
    }
    reject_parent_dir(path)?;
    let fd = DirFd::open_base(path.is_absolute())?;
    open_dir_chain_from(fd, path, create_mode, policy)
}

/// [`open_dir_chain`] from an already opened base directory. Splitting the
/// base out keeps the walk testable without changing the process cwd; the
/// base is the first ancestor of a relative path and must satisfy the same
/// replacement rules as every component below it.
fn open_dir_chain_from(
    mut fd: DirFd,
    path: &Path,
    create_mode: Option<libc::mode_t>,
    policy: AncestorPolicy,
) -> io::Result<DirFd> {
    reject_parent_dir(path)?;
    let check = |dir: &DirFd| -> io::Result<AncestorCheck> {
        match (check_ancestor(dir)?, policy) {
            (AncestorCheck::Writable(message), AncestorPolicy::Strict) => Err(denied(message)),
            (result, _) => Ok(result),
        }
    };
    let mut parent_check = check(&fd)?;
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                return Err(invalid_input("path contains a parent-directory component"))
            }
            Component::Normal(name) => names.push(name.to_os_string()),
        }
    }
    let last = names.len().saturating_sub(1);
    for (index, name) in names.iter().enumerate() {
        let leaf = index == last;
        let name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| invalid_input("path component contains a NUL byte"))?;
        // A missing component is created and a root-owned platform link is
        // followed only below a safe parent: both re-check the parent with
        // `ensure_safe_ancestor`, whatever the policy.
        let child = match fd.open_nofollow(&name) {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => match create_mode {
                Some(mode) => create_component(&fd, &name, leaf, mode)?,
                None => return Err(error),
            },
            Err(_) => open_component(&fd, &name, leaf)?,
        };
        if let AncestorCheck::Writable(message) = parent_check {
            ensure_pinned_child(&child, message)?;
        }
        fd = child;
        parent_check = if leaf {
            AncestorCheck::Safe
        } else {
            check(&fd)?
        };
    }
    Ok(fd)
}

/// Create one component in the validated parent and re-validate the entry
/// that ends up at the name — ours, a real directory, with the exact mode.
/// `mkdirat` reports `EEXIST` when another process won the race; that entry
/// is then opened without following links and its owner is checked before
/// any chmod, never assumed to be ours.
fn create_component(
    parent: &DirFd,
    name: &CStr,
    leaf: bool,
    mode: libc::mode_t,
) -> io::Result<DirFd> {
    ensure_safe_ancestor(parent)?;
    parent.mkdir(name, mode)?;
    let child = open_component(parent, name, leaf)?;
    let meta = child.meta()?;
    if meta.uid != euid() {
        return Err(denied("path component is owned by another uid"));
    }
    child.chmod(mode)?;
    Ok(child)
}

/// Validate `dir` via [`validate_secure_dir`]; when missing, create it
/// (and missing parents) with mode `0700` after checking every existing
/// ancestor cannot be replaced or written by another principal (a
/// pre-created leaf below a writable platform mount root is accepted as
/// described on [`AncestorPolicy::PinnedByOwnedChild`]). Refuses to
/// create anything but a directory (an existing non-dir path errors).
pub fn ensure_secure_dir(dir: &Path) -> io::Result<()> {
    ensure_dir_mode(dir, 0o700, true)
}

/// Per-tenant unix-socket listener root. `traversable=false` requires
/// `0700` (only the owner reaches the sockets — the classic model where
/// tenant workerd and provider share the pod uid). `traversable=true`
/// requires `0711` — under per-tenant uid isolation (T13/M2) a tenant
/// workerd runs as its own uid and must be able to *traverse* the dir
/// to reach `<dir>/<seg(tenant)>.sock`, but must never *list* it (other
/// tenants' socket names stay unenumerable). Write stays owner-only in
/// both modes: nobody else can drop, rename or unlink a socket.
pub fn ensure_socket_dir(dir: &Path, traversable: bool) -> io::Result<()> {
    ensure_dir_mode(dir, if traversable { 0o711 } else { 0o700 }, true)
}

/// [`ensure_socket_dir`] without the 0700 <-> 0711 upgrade self-heal: an
/// existing leaf is accepted only when its permission bits already match the
/// requested mode. Use this for services whose documented restart contract is
/// exactly one layout (for example a permanently traversable per-tenant socket
/// root). Inherited special bits are still cleared after ownership is proven,
/// which only tightens the directory.
pub fn ensure_socket_dir_exact(dir: &Path, traversable: bool) -> io::Result<()> {
    ensure_dir_mode(dir, if traversable { 0o711 } else { 0o700 }, false)
}

fn ensure_dir_mode(dir: &Path, mode: libc::mode_t, heal_socket_mode: bool) -> io::Result<()> {
    let fd = open_private_dir_chain(dir, Some(mode))?;
    let mut meta = fd.meta()?;
    if meta.uid != euid() {
        return Err(denied("directory is owned by another uid"));
    }
    // Self-heal between the two sanctioned socket-dir layouts: an existing
    // dir owned by us at the OTHER sanctioned mode is chmod'd to the
    // requested one (0700 <-> 0711 when a deployment toggles uid
    // isolation). Any other mode — world-listable/writable — still fails
    // closed.
    if heal_socket_mode && meta.mode & 0o777 != mode {
        let current = meta.mode & 0o777;
        if (current == 0o700 || current == 0o711) && (mode == 0o700 || mode == 0o711) {
            fd.chmod(mode)?;
            meta = fd.meta()?;
        }
    }
    if meta.mode & 0o777 != mode {
        return Err(denied("directory has wrong mode"));
    }
    // setgid/setuid/sticky are NOT part of the 0777 comparison above. A dir
    // inherits setgid from a setgid parent (k8s emptyDir / fsGroup /
    // local-path roots) and GNU `chmod 0700` keeps it on directories. We own
    // this dir (uid checked) and its permission bits already match exactly,
    // so clearing the special bits tightens it back to the exact requested
    // mode — never a relaxation.
    if meta.mode & 0o7000 != 0 {
        fd.chmod(mode)?;
    }
    Ok(())
}

/// [`ensure_secure_dir`] for host-owned DATA directories: create `dir`
/// 0700, or NARROW an existing euid-owned dir to 0700.
///
/// [`ensure_secure_dir`] fails closed when an existing dir's mode
/// differs — correct for socket dirs, where a wider mode means another
/// principal may already have planted entries. Tenant data dirs need
/// the opposite trade-off across upgrades: an older release created
/// them with `create_dir_all`, so a 0755 dir surviving an upgrade must
/// be tightened, not rejected (rejecting would make every append fail
/// after a rollout). Ownership is still enforced and the mode only ever
/// moves TOWARD 0700 — never away. Special bits (setgid inherited from
/// a k8s volume root) are cleared the same way. As with
/// [`validate_secure_dir`], the path is walked without following symlinks
/// and ownership is checked through the opened descriptor before any chmod.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let fd = open_private_dir_chain(dir, Some(0o700))?;
    let meta = fd.meta()?;
    if meta.uid != euid() {
        return Err(denied("directory is owned by another uid"));
    }
    if meta.mode & 0o7777 != 0o700 {
        fd.chmod(0o700)?;
        // Re-read the descriptor: a chmod the filesystem did not apply must
        // fail closed instead of reporting a private directory we do not
        // actually have.
        if fd.meta()?.mode & 0o7777 != 0o700 {
            return Err(denied("directory has wrong mode"));
        }
    }
    Ok(())
}

/// Process-wide temp-name counter for [`atomic_write`]. Combined with
/// the pid and per-call entropy this makes every temp name unique
/// inside a process — before T29/R1 the name was `.{name}.tmp-{pid}`,
/// so two concurrent writers to the same path shared ONE temp file:
/// `File::create` truncates, the writes interleaved, and the second
/// `rename` failed with ENOENT (or worse, renamed a torn mix).
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Non-guessable temp-name entropy: RandomState keys come from OS
/// entropy (fresh per call via a per-thread seed), so a stale/malicious
/// pre-created `.{name}.tmp-*` file cannot be predicted to block or
/// intercept a write.
fn tmp_entropy(seq: u64) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(seq);
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

/// Atomically write `bytes` to `path` with `mode` permissions: write a
/// UNIQUE temp file in the same directory, fsync it, rename over
/// `path`, then fsync the parent directory. A crash can leave a temp
/// file but never a truncated target. `path` must be a plain file name
/// inside `dir` — callers validate identifiers before calling.
///
/// Concurrency contract (R1): the temp name is
/// `.{name}.tmp-{pid}-{seq}-{entropy}` opened with `create_new`
/// (O_EXCL), so concurrent writers never share or truncate each
/// other's temp file; a rename race resolves last-writer-wins with a
/// COMPLETE body from one writer. On failure only the temp file this
/// call created is removed — never another writer's.
///
/// This is NOT a read-modify-write guard: callers that fold "read old
/// value → write new value" must serialize that fold elsewhere
/// (of-local uses its `StateLock` flock; `FileTriggerLog` is `&mut
/// self`; `write_status_file` runs in one task). Writers racing on the
/// same path still see last-writer-wins ordering — correct for
/// content-addressed and last-write-wins data, wrong for counters.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_replace(path, bytes, mode, true)
}

/// [`atomic_write`] without the two fsyncs: same unique `O_EXCL` temp,
/// owner-only-from-birth permissions and rename-over, so readers still
/// never observe a partial file — but nothing is forced to stable
/// storage. Only for ephemeral, regenerable outputs whose loss on power
/// failure is harmless (of-host generation dirs: launch inputs rebuilt
/// from the verified desired + content-addressed cache by every
/// assemble, never read back after a restart). On macOS each fsync is
/// an `F_FULLFSYNC` (~5–10 ms); a generation writes ~80 module files,
/// so durable writes there cost >1 s per deploy.
pub fn atomic_write_ephemeral(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_replace(path, bytes, mode, false)
}

/// [`atomic_write`] that skips the rewrite when the destination is
/// already a regular file with exactly `bytes` and `mode`.
///
/// Reconcile loops that re-derive the same content on every tick
/// (container tenant descriptors, registry credential files) would
/// otherwise pay two fsyncs per file per tick for bytes nobody
/// changed. The comparison is bounded by the length check first: a
/// size mismatch never reads the file, and a matching read is capped
/// at `bytes.len() + 1`. A symlink, directory, wrong mode, changed
/// content, or unreadable file all fall through to [`atomic_write`],
/// so a tampered or drifted destination is always repaired. Like
/// `atomic_write`, this is not a read-modify-write guard against a
/// concurrent writer racing the same path.
pub fn atomic_write_if_changed(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        // Compare the full permission set (setuid/setgid/sticky
        // included): a mode-0o777-only match must not skip a repair
        // `atomic_write` would have made.
        if meta.is_file()
            && meta.len() as usize == bytes.len()
            && meta.permissions().mode() & 0o7777 == mode & 0o7777
        {
            // Open without following a symlink swapped in after the
            // metadata check, and verify the opened handle is the
            // same file (device+inode) that was measured — a
            // replacement raced in between must fall through to the
            // durable rewrite, never be trusted by content alone.
            let unchanged = (|| -> io::Result<bool> {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)?;
                let opened = file.metadata()?;
                if opened.dev() != meta.dev() || opened.ino() != meta.ino() || !opened.is_file() {
                    return Ok(false);
                }
                let mut existing = Vec::with_capacity(bytes.len());
                file.take(bytes.len() as u64 + 1)
                    .read_to_end(&mut existing)?;
                Ok(existing.as_slice() == bytes)
            })()
            .unwrap_or(false);
            if unchanged {
                return Ok(());
            }
        }
    }
    atomic_write(path, bytes, mode)
}

/// Create the unique `O_EXCL` temp file [`write_replace`] and
/// [`stage_write`] share: `.{name}.tmp-{pid}-{seq}-{entropy}` in `dir`,
/// born owner-only (0600). A name collision retries with a fresh seq
/// instead of truncating someone else's in-flight temp.
fn create_tmp_file(
    dir: &Path,
    file_name: &std::ffi::OsStr,
) -> io::Result<(PathBuf, std::fs::File)> {
    let pid = std::process::id();
    let mut attempts = 0u8;
    loop {
        attempts += 1;
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{}.tmp-{pid}-{seq}-{:016x}",
            file_name.to_string_lossy(),
            tmp_entropy(seq)
        ));
        // RV-R67 (verified 2026-11-15): create owner-only (0600) so the temp is
        // never readable by others under a permissive umask while the
        // payload is written; the final `mode` is applied by chmod in the
        // caller before rename.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 8 => continue,
            Err(e) => return Err(e),
        }
    }
}

/// A fully written, fsynced temp file staged by [`stage_write`], waiting
/// for its atomic rename into place. Dropping it without [`commit`]
/// removes the temp file and leaves the target untouched, so a caller
/// staging several files can prepare ALL of them first and rename only
/// once every stage succeeded — a stage failure never leaves a mixed
/// generation behind.
pub struct StagedWrite {
    tmp: PathBuf,
    target: PathBuf,
    committed: bool,
}

impl StagedWrite {
    /// Rename the staged temp over the target and fsync the parent
    /// directory (the same durability tail as [`atomic_write`]). On a
    /// rename error the temp file is removed by the drop.
    pub fn commit(mut self) -> io::Result<()> {
        std::fs::rename(&self.tmp, &self.target)?;
        self.committed = true;
        let dir = self.target.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
        })?;
        std::fs::File::open(dir)?.sync_all()
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Write `bytes` to a unique fsynced temp file beside `path` at `mode`
/// permissions WITHOUT renaming it into place — see [`StagedWrite`].
/// Every fallible step except the rename happens here, so a caller
/// staging a set of files learns about disk-full / permission failures
/// before replacing any of them.
pub fn stage_write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<StagedWrite> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
    })?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let (tmp, mut file) = create_tmp_file(dir, file_name)?;
    let finish = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
    })();
    if let Err(e) = finish {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(StagedWrite {
        tmp,
        target: path.to_path_buf(),
        committed: false,
    })
}

fn write_replace(path: &Path, bytes: &[u8], mode: u32, durable: bool) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
    })?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let (tmp, mut file) = create_tmp_file(dir, file_name)?;
    let write_result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result?;
    if !durable {
        return Ok(());
    }
    let dir_file = std::fs::File::open(dir)?;
    dir_file.sync_all()
}

/// F1: bind a unix listener whose socket file is `mode` **from birth** —
/// no window where the final path exists with looser permissions. The
/// socket is created inside a private 0700 staging dir under the same
/// parent (unreachable even to same-uid observers), chmod'd there, then
/// atomically `rename(2)`d into place. This is strictly stronger than
/// bind-then-chmod and avoids `umask(2)` games (per-process state — a
/// racing thread's file creation would silently inherit the tightened
/// mask).
///
/// Caller contract: `path`'s parent must exist and be owned by us (the
/// callers already run their own secure-dir/stale-socket policy); the
/// rename replaces whatever raced back into `path` — same semantics as
/// the remove-then-bind flow it replaces, minus the mode window. The
/// staging path differs from `path` by ~a dozen bytes, so a caller whose
/// `sun_path` budget is already tight gets a plain `ENAMETOOLONG` bind
/// error (fail closed), never a silent degrade.
pub fn bind_unix_private(path: &Path, mode: u32) -> io::Result<std::os::unix::net::UnixListener> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stage = parent.join(format!(".b-{}-{seq}", std::process::id()));
    // libc mkdir(0700) — born private, no umask-000 gap where the staging
    // dir briefly exists world-writable before a chmod lands.
    let cstage = std::ffi::CString::new(stage.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path nul"))?;
    // SAFETY: the path is a valid NUL-terminated CString and mode 0o700 is a valid mode_t.
    if unsafe { libc::mkdir(cstage.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(stage.clone());
    let staged = stage.join("s");
    let listener = std::os::unix::net::UnixListener::bind(&staged)?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&staged, path)?;
    Ok(listener)
}

/// A pre-existing path is a stale socket that may be unlinked; a regular
/// file or directory is a hard error (someone else owns the name).
/// `symlink_metadata` never follows links: ANY symlink — even a dangling
/// one — is a non-socket dirent and errors (a symlink's target is never
/// unlinked, and a dangling link still blocks the next `bind`). Same
/// no-follow rule `clean_stale_sockets` uses via `DirEntry::metadata`.
pub fn remove_stale_socket(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "socket path exists and is not a socket",
                ))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_injection_safety() {
        for raw in [
            "team-a",
            "a.b:c",
            "..",
            "a/b",
            "a%2Fb",
            "\u{79df}\u{6237}",
            "x y",
            "\0nul",
            "of:kv:other:key",
        ] {
            let encoded = segment_encode(raw);
            assert!(!encoded.contains(':'));
            assert!(!encoded.contains('/'));
            assert_eq!(segment_decode(&encoded).as_deref(), Some(raw));
        }
        assert_eq!(segment_decode("a%2"), None);
        assert_eq!(segment_decode("a%zz"), None);
    }

    #[test]
    fn validate_secure_dir_rejects_loose_modes() {
        let dir = unique_test_dir("secure-dir");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        validate_secure_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_secure_dir(&dir).is_err());
        let file = dir.join("f");
        std::fs::write(&file, b"x").unwrap();
        assert!(validate_secure_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct PrivateFileTestDir(PathBuf);

    impl Drop for PrivateFileTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn private_file_dir(name: &str) -> PrivateFileTestDir {
        let dir = unique_test_dir(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        PrivateFileTestDir(dir)
    }

    #[test]
    fn read_private_file_nofollow_reads_valid_file_and_rejects_bad_mode() {
        let dir = private_file_dir("private-file-valid");
        let path = dir.0.join("token");
        atomic_write(&path, b"secret-bytes", 0o600).unwrap();
        assert_eq!(
            read_private_file_nofollow(&path, 4096).unwrap(),
            b"secret-bytes"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_private_file_nofollow(&path, 4096),
            Err(PrivateFileError::BadMode(0o644))
        ));
    }

    #[test]
    fn read_private_file_nofollow_rejects_symlink_directory_and_oversize() {
        let dir = private_file_dir("private-file-types");
        let target = dir.0.join("target");
        atomic_write(&target, b"secret-bytes", 0o600).unwrap();
        let link = dir.0.join("token-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            read_private_file_nofollow(&link, 4096),
            Err(PrivateFileError::Open(_))
        ));
        assert!(matches!(
            read_private_file_nofollow(&dir.0, 4096),
            Err(PrivateFileError::NotRegularFile)
        ));
        assert!(matches!(
            read_private_file_nofollow(&target, 4),
            Err(PrivateFileError::TooLarge)
        ));
    }

    #[test]
    fn read_private_file_nofollow_rejects_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = private_file_dir("private-file-fifo");
        let fifo = dir.0.join("token-fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path string and 0o600
        // is a valid mode for mkfifo(2); no memory is shared.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());

        let (tx, rx) = mpsc::channel();
        let fifo_in_thread = fifo.clone();
        let worker = std::thread::spawn(move || {
            let result = read_private_file_nofollow(&fifo_in_thread, 4096);
            let _ = tx.send(matches!(result, Err(PrivateFileError::NotRegularFile)));
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(rejected) => assert!(rejected, "FIFO must be rejected as non-regular"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // A regression to a blocking open is unblocked by adding a
                // writer, so the test can report instead of hanging forever.
                // O_NONBLOCK keeps this recovery open itself non-blocking
                // when no reader is waiting.
                let _writer = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo);
                let _ = rx.recv_timeout(Duration::from_secs(2));
                let _ = worker.join();
                panic!("FIFO open blocked until a writer arrived");
            }
            Err(e) => panic!("FIFO worker channel: {e}"),
        }
        worker.join().unwrap();
    }

    #[test]
    fn private_file_rules_reject_foreign_owner_and_special_bits() {
        assert!(matches!(
            check_private_file_meta(true, 1001, 0o600, 1000),
            Err(PrivateFileError::BadOwner)
        ));
        assert!(matches!(
            check_private_file_meta(true, 1000, 0o4600, 1000),
            Err(PrivateFileError::BadMode(0o4600))
        ));
        assert!(matches!(
            check_private_file_meta(false, 1000, 0o600, 1000),
            Err(PrivateFileError::NotRegularFile)
        ));
    }

    #[test]
    fn read_private_file_nofollow_rejects_foreign_owner_when_chown_is_available() {
        use std::os::unix::ffi::OsStrExt;

        let dir = private_file_dir("private-file-owner");
        let path = dir.0.join("token");
        atomic_write(&path, b"secret-bytes", 0o600).unwrap();
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: getegid(2) has no preconditions and cannot fail.
        let gid = unsafe { libc::getegid() };
        // SAFETY: `c_path` is a valid NUL-terminated path string; chown(2)
        // only changes file metadata and shares no memory.
        let rc = unsafe { libc::chown(c_path.as_ptr(), euid() + 1, gid) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("SKIP: chown to another uid is not permitted ({error})");
                return;
            }
            panic!("chown to another uid: {error}");
        }
        match read_private_file_nofollow(&path, 4096) {
            Err(PrivateFileError::BadOwner) => {}
            Err(PrivateFileError::Open(error))
                if error.kind() == io::ErrorKind::PermissionDenied => {}
            other => panic!("foreign-owned file must be rejected: {other:?}"),
        }
    }

    /// A foreign-owned but world-readable system file exercises the owner
    /// check even for an unprivileged test user that cannot chown(2). The
    /// file is only opened, never read beyond the validation failure. When
    /// the test itself runs as that owner (for example as root), there is
    /// nothing foreign to test and the case is skipped.
    #[test]
    fn read_private_file_nofollow_rejects_foreign_owned_system_file() {
        use std::os::unix::fs::MetadataExt;

        let path = Path::new("/etc/passwd");
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            eprintln!("SKIP: /etc/passwd is unavailable");
            return;
        };
        if !meta.is_file() {
            eprintln!("SKIP: /etc/passwd is not a regular file");
            return;
        }
        if meta.uid() == euid() {
            eprintln!("SKIP: /etc/passwd is owned by the test user");
            return;
        }
        assert!(matches!(
            read_private_file_nofollow(path, 4096),
            Err(PrivateFileError::BadOwner)
        ));
    }

    /// Parent carries setgid (k8s emptyDir / local-path roots): children
    /// created by `ensure_secure_dir` must end at exactly 0700 with the
    /// special bits cleared and pass validation; a pre-existing 0700 dir
    /// that inherited setgid is healed; a loose group-writable dir
    /// (0770+setgid) is still refused (the check is NOT relaxed).
    #[test]
    fn ensure_secure_dir_under_setgid_parent() {
        let root = unique_test_dir("setgid");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let child = root.join("work");
        ensure_secure_dir(&child).unwrap();
        let mode = std::fs::metadata(&child).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700, "created child must not keep setgid");
        validate_secure_dir(&child).unwrap();

        let pre = root.join("cache");
        std::fs::create_dir(&pre).unwrap();
        std::fs::set_permissions(&pre, std::fs::Permissions::from_mode(0o2700)).unwrap();
        ensure_secure_dir(&pre).unwrap();
        assert_eq!(
            std::fs::metadata(&pre).unwrap().permissions().mode() & 0o7777,
            0o700
        );

        let loose = root.join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o2770)).unwrap();
        let err = ensure_secure_dir(&loose).unwrap_err();
        assert!(err.to_string().contains("wrong mode"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A group/world-writable, non-sticky ancestor (a Kubernetes emptyDir
    /// root is `02777`, an fsGroup / local-path PV root `02770`) is never
    /// a parent we create in. The private-directory helpers accept it only
    /// above a pre-created leaf that is ours and not group/world-writable —
    /// the layout of-init establishes — while the public ancestor validator
    /// stays strict.
    #[test]
    fn secure_dir_helpers_accept_only_pinned_leaf_under_writable_ancestor() {
        for (tag, ancestor_mode, message) in [
            ("ww", 0o2777, "world-writable"),
            ("gw", 0o2770, "group-writable"),
        ] {
            let root = unique_test_dir(&format!("writable-anc-{tag}"));
            std::fs::create_dir_all(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(ancestor_mode))
                .unwrap();
            let leaf = root.join("listeners");
            for result in [
                ensure_secure_dir(&leaf),
                ensure_private_dir(&leaf),
                ensure_socket_dir(&leaf, false),
            ] {
                let err = result.unwrap_err();
                assert!(err.to_string().contains(message), "{tag}: {err}");
            }
            assert!(!leaf.exists(), "{tag}: created below a writable ancestor");

            // What of-init does: mkdir + chmod 0700 + chmod g-s.
            std::fs::create_dir(&leaf).unwrap();
            std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
            ensure_secure_dir(&leaf).unwrap();
            ensure_private_dir(&leaf).unwrap();
            ensure_socket_dir(&leaf, false).unwrap();
            validate_secure_dir(&leaf).unwrap();
            // The pinned leaf is a safe parent for the per-tenant entries
            // the binaries create below it.
            ensure_socket_dir(&leaf.join("tenant"), false).unwrap();
            assert_eq!(mode_of(&leaf.join("tenant")), 0o700);
            // The public validator keeps refusing any writable ancestor.
            let err = validate_ancestors(&leaf).unwrap_err();
            assert!(err.to_string().contains(message), "{tag}: {err}");

            // A pre-created entry that others can write does not pin the
            // writable ancestor, not even for the narrowing helper.
            std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o770)).unwrap();
            for result in [
                ensure_private_dir(&leaf),
                validate_secure_dir(&leaf),
                ensure_secure_dir(&leaf.join("tenant")),
            ] {
                let err = result.unwrap_err();
                assert!(err.to_string().contains(message), "{tag}: {err}");
            }
            assert_eq!(mode_of(&leaf), 0o770, "{tag}: must not chmod");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// A pinned child must be ours or root's: an entry owned by another uid
    /// below a writable ancestor is exactly the planted-directory race.
    #[test]
    fn writable_ancestor_is_not_pinned_by_foreign_child() {
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP: needs root to create a foreign-owned entry");
            return;
        }
        let root = unique_test_dir("writable-anc-foreign");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o2777)).unwrap();
        let leaf = root.join("listeners");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::chown(&leaf, Some(65534), Some(65534)).unwrap();
        let err = ensure_secure_dir(&leaf.join("tenant")).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A relative path starts inside the process cwd, so that directory is
    /// part of the ancestor chain even though it is not one of the path's
    /// lexical components. Exercise the walk from an explicit base fd rather
    /// than changing the process-wide cwd in a parallel test process.
    #[test]
    fn relative_walk_validates_starting_directory() {
        fn open_base(path: &Path) -> DirFd {
            let path = path_cstring(path);
            // SAFETY: `path` is a valid NUL-terminated path and the flags are
            // valid for open(2); the result is checked before use.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(fd >= 0, "open test base: {}", io::Error::last_os_error());
            DirFd(fd)
        }

        let root = unique_test_dir("relative-base");
        let base = root.join("base");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o2777)).unwrap();
        let err = match open_dir_chain_from(
            open_base(&base),
            Path::new("leaf"),
            Some(0o700),
            AncestorPolicy::PinnedByOwnedChild,
        ) {
            Ok(_) => panic!("a writable non-sticky base accepted a relative path"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("world-writable"), "{err}");
        assert!(!base.join("leaf").exists(), "created below an unsafe base");

        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fd = match open_dir_chain_from(
            open_base(&base),
            Path::new("leaf"),
            Some(0o700),
            AncestorPolicy::PinnedByOwnedChild,
        ) {
            Ok(fd) => fd,
            Err(err) => panic!("safe relative base rejected: {err}"),
        };
        drop(fd);
        assert_eq!(mode_of(&base.join("leaf")), 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The sticky exception is deliberate: a sticky world-writable ancestor
    /// such as `/tmp` lets others create their own entries but not rename or
    /// remove ours, so an owned 0700 leaf below it is still safe.
    #[test]
    fn secure_dir_helpers_accept_leaf_under_sticky_world_writable_ancestor() {
        let root = unique_test_dir("sticky-anc");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let leaf = root.join("listeners");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        ensure_secure_dir(&leaf).unwrap();
        ensure_socket_dir(&leaf, false).unwrap();
        validate_secure_dir(&leaf).unwrap();
        ensure_private_dir(&leaf).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The strict socket-root variant must preserve services that document
    /// exactly one layout: an owned 0700 leaf is not silently healed to
    /// 0711, while the regular helper still performs the sanctioned layout
    /// migration.
    #[test]
    fn ensure_socket_dir_exact_refuses_alternate_owned_layout() {
        let root = unique_test_dir("exact-socket");
        let leaf = root.join("listeners");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();

        let err = ensure_socket_dir_exact(&leaf, true).unwrap_err();
        assert!(err.to_string().contains("wrong mode"), "{err}");
        assert_eq!(mode_of(&leaf), 0o700, "strict validation must not chmod");
        ensure_socket_dir_exact(&leaf, false).unwrap();
        ensure_socket_dir(&leaf, true).unwrap();
        assert_eq!(mode_of(&leaf), 0o711);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `validate_ancestors` fails closed on a group/world-writable,
    /// non-sticky directory anywhere above the path, and accepts the
    /// usual owner-controlled chain.
    #[test]
    fn validate_ancestors_refuses_writable_nonsticky() {
        let root = unique_test_dir("anc-check");
        let child = root.join("a/b");
        std::fs::create_dir_all(&child).unwrap();
        // Other tests in this process temporarily set umask 000, so pin
        // the modes instead of relying on the process umask.
        for p in [&root, &root.join("a"), &child] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        validate_ancestors(&child).unwrap();
        for (mode, message) in [(0o777, "world-writable"), (0o770, "group-writable")] {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = validate_ancestors(&child).unwrap_err();
            assert!(err.to_string().contains(message), "{mode:04o}: {err}");
        }
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The public ancestor validator must use the same no-follow walk as the
    /// secure-dir helpers: a symlinked component is not resolved even when
    /// every directory behind it would pass the owner and mode checks.
    #[test]
    fn validate_ancestors_refuses_symlinked_component() {
        let root = unique_test_dir("anc-symlink");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside = root.join("outside");
        let target_leaf = outside.join("leaf");
        std::fs::create_dir_all(&target_leaf).unwrap();
        for p in [&outside, &target_leaf] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let link = root.join("link");
        if !plant_foreign_symlink(&outside, &link) {
            eprintln!("SKIP: cannot re-own the planted symlink on this host");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let err = validate_ancestors(&link.join("leaf")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_secure_dir_creates_private_dirs() {
        let dir = unique_test_dir("ensure");
        let nested = dir.join("a/b/c");
        ensure_secure_dir(&nested).unwrap();
        validate_secure_dir(&nested).unwrap();
        ensure_secure_dir(&nested).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_secure_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secure_dir_helpers_reject_parent_dir_components_without_creating() {
        let root = unique_test_dir("parent-dir");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        for path in [
            root.join("x/.."),
            root.join("x/../y"),
            root.join("a/b/../c"),
        ] {
            for result in [
                ensure_secure_dir(&path),
                ensure_private_dir(&path),
                ensure_socket_dir(&path, false),
                ensure_socket_dir_exact(&path, false),
                validate_secure_dir(&path),
                validate_ancestors(&path),
            ] {
                let err = result.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{path:?}: {err}");
            }
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn open_dir_chain_from_rejects_parent_dir_before_walking() {
        fn open_base(path: &Path) -> DirFd {
            let path = path_cstring(path);
            // SAFETY: `path` is a valid NUL-terminated path and the flags are
            // valid for open(2); the result is checked before use.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(fd >= 0, "open test base: {}", io::Error::last_os_error());
            DirFd(fd)
        }

        let root = unique_test_dir("parent-dir-from");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        for relative in ["..", "x/..", "x/../y"] {
            let err = match open_dir_chain_from(
                open_base(&root),
                Path::new(relative),
                Some(0o700),
                AncestorPolicy::PinnedByOwnedChild,
            ) {
                Ok(_) => panic!("{relative} accepted by open_dir_chain_from"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{relative}: {err}");
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `ensure_private_dir` (host-owned data dirs) narrows an existing
    /// wider dir instead of failing — the upgrade path from a release
    /// that created data dirs with `create_dir_all` (0755 under the
    /// common umask). Ownership/type checks stay identical, the mode
    /// only ever moves toward 0700, and missing parents are created
    /// 0700.
    #[test]
    fn ensure_private_dir_narrows_existing_data_dirs() {
        let dir = unique_test_dir("private");
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("spool/t1");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&old).unwrap();
        assert_eq!(
            std::fs::metadata(&old).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Missing tail (and parents) created private.
        let nested = dir.join("out/t1/weather/dt=2026-11-21");
        ensure_private_dir(&nested).unwrap();
        for p in [
            "out",
            "out/t1",
            "out/t1/weather",
            "out/t1/weather/dt=2026-11-21",
        ] {
            assert_eq!(
                std::fs::metadata(dir.join(p)).unwrap().permissions().mode() & 0o777,
                0o700,
                "{p}"
            );
        }
        // Idempotent, and a non-dir still refuses.
        ensure_private_dir(&nested).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_private_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_replaces_and_keeps_mode() {
        let dir = unique_test_dir("atomic");
        ensure_secure_dir(&dir).unwrap();
        let target = dir.join("doc");
        atomic_write(&target, b"one", 0o600).unwrap();
        atomic_write(&target, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RV-R67 (verified 2026-11-15): the target ends with the requested mode even
    /// when it is wider than 0600 (temp is created 0600, then chmod).
    #[test]
    fn atomic_write_applies_requested_mode_over_0600_temp() {
        let dir = unique_test_dir("atomic-mode");
        ensure_secure_dir(&dir).unwrap();
        let target = dir.join("doc");
        atomic_write(&target, b"x", 0o640).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T29/R1: N threads hammer the SAME path with DISTINCT payloads.
    /// Every write must succeed and the final content must be exactly
    /// one complete payload (last-writer-wins) — never a torn mix and
    /// never an ENOENT from a stolen temp file. A barrier makes the
    /// writers actually overlap; leftover .tmp files are checked too.
    #[test]
    fn atomic_write_concurrent_same_path_is_atomic() {
        let dir = unique_test_dir("atomic-race");
        ensure_secure_dir(&dir).unwrap();
        let target = dir.join("doc");
        const WRITERS: usize = 8;
        const ROUNDS: usize = 16;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
        let dir = std::sync::Arc::new(dir);
        let mut handles = Vec::new();
        for w in 0..WRITERS {
            let barrier = barrier.clone();
            let target = target.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for r in 0..ROUNDS {
                    let payload = format!("writer-{w}-round-{r}-{:0>64}", "x");
                    atomic_write(&target, payload.as_bytes(), 0o600)
                        .unwrap_or_else(|e| panic!("writer {w} round {r}: {e}"));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_bytes = std::fs::read(&*target).unwrap();
        let final_text = String::from_utf8(final_bytes).unwrap();
        // Exactly one writer's complete payload must survive — the
        // round number varies, but the shape is fixed and no payload
        // may be spliced with another's.
        // Shape: "writer-<w>-round-<r>-<64 x-pad>" — exactly one
        // writer's payload, never a splice of two writers' halves.
        let body = final_text
            .strip_prefix("writer-")
            .and_then(|t| t.split_once("-round-"))
            .unwrap_or_else(|| panic!("torn payload: {final_text:?}"));
        let writer: usize = body.0.parse().expect("writer id mangled");
        let (round, pad) = body
            .1
            .split_once('-')
            .unwrap_or_else(|| panic!("torn payload: {final_text:?}"));
        let round: usize = round.parse().expect("round id mangled");
        assert!(writer < WRITERS && round < ROUNDS);
        assert_eq!(pad, "0".repeat(63) + "x");
        // No temp files may linger after successful writes.
        let leftovers: Vec<_> = std::fs::read_dir(&*dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&*dir);
    }

    /// T29/R1: when the write fails, only the temp file THIS call
    /// created may be removed — a same-pattern stale file (another
    /// writer's in-flight temp, or a crash leftover) must survive.
    #[test]
    fn atomic_write_failure_removes_only_own_temp() {
        let dir = unique_test_dir("atomic-fail");
        ensure_secure_dir(&dir).unwrap();
        // The target exists as a DIRECTORY → rename of our temp fails.
        let target = dir.join("busy");
        std::fs::create_dir(&target).unwrap();
        // A stale temp that belongs to "someone else" — must not be
        // touched by our cleanup.
        let foreign = dir.join(".busy.tmp-99999-0-0123456789abcdef");
        std::fs::write(&foreign, b"not mine").unwrap();
        assert!(atomic_write(&target, b"data", 0o600).is_err());
        assert!(foreign.exists(), "foreign temp file was removed");
        // Our own temp file must be gone.
        let ours: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.contains(".tmp-") && e.path() != foreign
            })
            .collect();
        assert!(ours.is_empty(), "own temp file leaked: {ours:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two temp names for the same path are always distinct within a
    /// process — the counter guarantees it even at identical clocks.
    #[test]
    fn atomic_write_temp_names_unique() {
        let dir = unique_test_dir("atomic-uniq");
        ensure_secure_dir(&dir).unwrap();
        let target = dir.join("doc");
        atomic_write(&target, b"a", 0o600).unwrap();
        atomic_write(&target, b"b", 0o600).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"b");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `atomic_write_if_changed`: identical bytes+mode keep the same
    /// inode (no rename, hence no fsync pair); changed bytes or a
    /// drifted mode rewrite through the durable path.
    #[test]
    fn atomic_write_if_changed_skips_identical_rewrites() {
        use std::os::unix::fs::MetadataExt;
        let dir = unique_test_dir("atomic-if-changed");
        ensure_secure_dir(&dir).unwrap();
        let target = dir.join("doc");
        atomic_write_if_changed(&target, b"one", 0o600).unwrap();
        let ino = std::fs::metadata(&target).unwrap().ino();
        atomic_write_if_changed(&target, b"one", 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().ino(),
            ino,
            "identical rewrite must not replace the file"
        );
        // Changed bytes rewrite.
        atomic_write_if_changed(&target, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        assert_ne!(std::fs::metadata(&target).unwrap().ino(), ino);
        // Mode drift rewrites and restores the requested mode.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write_if_changed(&target, b"two", 0o600).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        // A symlink whose target happens to hold the wanted bytes is
        // not the wanted file: it is replaced by a regular file and
        // the target is left untouched.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, b"two").unwrap();
        std::fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &target).unwrap();
        atomic_write_if_changed(&target, b"two", 0o600).unwrap();
        let meta = std::fs::symlink_metadata(&target).unwrap();
        assert!(meta.is_file(), "symlink must be replaced by a regular file");
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"two");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_write_commits_and_drop_discards() {
        let dir = unique_test_dir("stage");
        ensure_secure_dir(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        atomic_write(&a, b"old-a", 0o600).unwrap();
        atomic_write(&b, b"old-b", 0o600).unwrap();
        // Discarding a staged write leaves the target untouched and
        // removes its temp file.
        let staged = stage_write(&a, b"new-a", 0o640).unwrap();
        drop(staged);
        assert_eq!(std::fs::read(&a).unwrap(), b"old-a");
        // Staging both, then committing in order, replaces both at their
        // requested modes.
        let staged_a = stage_write(&a, b"new-a", 0o640).unwrap();
        let staged_b = stage_write(&b, b"new-b", 0o600).unwrap();
        staged_a.commit().unwrap();
        staged_b.commit().unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), b"new-a");
        assert_eq!(std::fs::read(&b).unwrap(), b"new-b");
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_path_encodes_segments() {
        let dir = Path::new("/sock");
        assert_eq!(
            socket_path(dir, "a.b:c"),
            PathBuf::from("/sock/a%2Eb%3Ac.sock")
        );
        assert_eq!(
            socket_path(dir, "../escape"),
            PathBuf::from("/sock/%2E%2E%2Fescape.sock")
        );
    }

    #[test]
    fn socket_path_is_bounded_and_matches_render_twin() {
        // The byte-exact twin of of-config::socket_file — a composite
        // worker id of realistic length must hash, deterministically.
        let long = "team-1796242958194-160767:assets-1796242958194-160767";
        let name = socket_file_name(long);
        assert!(name.len() <= SOCKET_FILE_BUDGET);
        assert!(name.starts_with('h') && name.ends_with(".sock"));
        assert_eq!(name, socket_file_name(long));
        assert_eq!(socket_file_name("w1"), "w1.sock");
        // percent-encoding still applies within the legible shape
        assert_eq!(socket_file_name("a.b:c"), "a%2Eb%3Ac.sock");
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// Plant a symlink that models another local principal pre-creating a
    /// path. When the test runs as root the link is re-owned to an unused uid
    /// so it is not a root-owned platform link (the single exception the walk
    /// allows). Returns false when that ownership change is not possible.
    fn plant_foreign_symlink(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).unwrap();
        if super::euid() != 0 {
            // An unprivileged euid already makes the link foreign to root.
            return true;
        }
        // SAFETY: `path` is a valid NUL-terminated path; lchown(2) only
        // reads it and the result is checked.
        let rc = unsafe { libc::lchown(path_cstring(link).as_ptr(), 65_534, 65_534) };
        rc == 0
    }

    fn path_cstring(path: &Path) -> std::ffi::CString {
        std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    /// #557: the leaf is never a link. `ensure_private_dir` used to follow a
    /// planted link and chmod the target to 0700; `validate_secure_dir`
    /// accepted a link to a private directory; both silently adopted another
    /// directory as the tenant root.
    #[test]
    fn secure_dir_helpers_refuse_symlinked_leaf() {
        let root = unique_test_dir("symlink-leaf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.join("tenant");
        if !plant_foreign_symlink(&outside, &link) {
            eprintln!("SKIP: cannot re-own the planted symlink on this host");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }

        let err = ensure_private_dir(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(mode_of(&outside), 0o755, "link target must not be chmod'ed");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link must not be replaced"
        );

        let err = ensure_secure_dir(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let err = ensure_socket_dir(&link, true).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(mode_of(&outside), 0o755, "link target must not be chmod'ed");

        // A link to a directory that would pass every mode/owner check is
        // still refused by the read-only validator.
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = validate_secure_dir(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        // A path *below* the planted link must not create anything in the
        // target either.
        let err = ensure_private_dir(&link.join("spool")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!outside.join("spool").exists(), "wrote through the link");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #557: a planted link in an ancestor component is refused just like a
    /// leaf link, and creation never lands in the link target.
    #[test]
    fn secure_dir_helpers_refuse_symlinked_ancestor() {
        let root = unique_test_dir("symlink-anc");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.join("work");
        if !plant_foreign_symlink(&outside, &link) {
            eprintln!("SKIP: cannot re-own the planted symlink on this host");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }

        let err = ensure_secure_dir(&link.join("tenant")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let err = ensure_private_dir(&link.join("tenant")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!outside.join("tenant").exists(), "wrote through the link");
        assert_eq!(mode_of(&outside), 0o755);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #557: a directory that wins the create race but belongs to another uid
    /// is refused and never chmod'ed into our private root. Needs root to make
    /// the raced directory foreign-owned; skips otherwise.
    #[test]
    fn secure_dir_helpers_refuse_foreign_owned_raced_leaf() {
        if super::euid() != 0 {
            eprintln!("SKIP: needs root to create a foreign-owned directory");
            return;
        }
        let root = unique_test_dir("foreign-leaf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let raced = root.join("tenant");
        std::fs::create_dir(&raced).unwrap();
        std::fs::set_permissions(&raced, std::fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: `path` is a valid NUL-terminated path; chown(2) only reads
        // it and the result is checked.
        let rc = unsafe { libc::chown(path_cstring(&raced).as_ptr(), 65_534, 65_534) };
        if rc != 0 {
            eprintln!("SKIP: cannot create a foreign-owned directory here");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let err = ensure_secure_dir(&raced).unwrap_err();
        assert!(err.to_string().contains("another uid"), "{err}");
        let err = ensure_private_dir(&raced).unwrap_err();
        assert!(err.to_string().contains("another uid"), "{err}");
        assert_eq!(mode_of(&raced), 0o700, "foreign dir must not be chmod'ed");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #557: an existing ancestor owned by another principal is refused even
    /// when the leaf is a valid 0700 directory of ours: its owner can rename
    /// the leaf and point the path at their own directory after validation.
    /// Needs root to create a foreign-owned directory; skips otherwise.
    #[test]
    fn secure_dir_helpers_refuse_foreign_owned_ancestor() {
        if super::euid() != 0 {
            eprintln!("SKIP: needs root to create a foreign-owned directory");
            return;
        }
        let root = unique_test_dir("foreign-anc");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let foreign = root.join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: `path` is a valid NUL-terminated path; chown(2) only reads
        // it and the result is checked.
        let rc = unsafe { libc::chown(path_cstring(&foreign).as_ptr(), 65_534, 65_534) };
        if rc != 0 {
            eprintln!("SKIP: cannot create a foreign-owned directory here");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        // The leaf itself is a real 0700 directory of ours (root can create
        // below the foreign ancestor), so only the ancestor check can refuse
        // the path.
        let leaf = foreign.join("tenant");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        for result in [
            ensure_secure_dir(&leaf),
            ensure_private_dir(&leaf),
            validate_secure_dir(&leaf),
        ] {
            let err = result.unwrap_err();
            assert!(
                err.to_string()
                    .contains("ancestor directory is owned by another uid"),
                "{err}"
            );
        }
        // A missing tail under the foreign ancestor is not created.
        let err = ensure_private_dir(&foreign.join("tail/tenant")).unwrap_err();
        assert!(
            err.to_string()
                .contains("ancestor directory is owned by another uid"),
            "{err}"
        );
        assert!(!foreign.join("tail").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #557 validation: two dummy tenants under one root. Another principal
    /// pre-creates every one of tenant B's resource roots as a link into
    /// tenant A's matching 0700 root. The securefs helpers must refuse each
    /// link, so B's setup cannot adopt A's credential, image, queue, file or
    /// process directory, and A's data and modes stay untouched.
    #[test]
    fn planted_symlinks_do_not_share_one_tenants_resources_with_another() {
        const RESOURCES: [&str; 5] = ["credential", "image", "queue", "file", "process"];
        let root = unique_test_dir("tenant-isolation");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let tenant_a = root.join("tenant-a");
        ensure_private_dir(&tenant_a).unwrap();
        for resource in RESOURCES {
            let dir = tenant_a.join(resource);
            ensure_private_dir(&dir).unwrap();
            atomic_write(&dir.join("payload"), resource.as_bytes(), 0o600).unwrap();
        }

        let tenant_b = root.join("tenant-b");
        std::fs::create_dir(&tenant_b).unwrap();
        std::fs::set_permissions(&tenant_b, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut planted = true;
        for resource in RESOURCES {
            let link = tenant_b.join(resource);
            planted &= plant_foreign_symlink(&tenant_a.join(resource), &link);
        }
        if !planted {
            eprintln!("SKIP: cannot re-own the planted symlinks on this host");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }

        for resource in RESOURCES {
            let link = tenant_b.join(resource);
            for result in [
                ensure_private_dir(&link),
                ensure_secure_dir(&link),
                ensure_socket_dir(&link, false),
            ] {
                let err = result.unwrap_err();
                assert!(err.to_string().contains("symlink"), "{resource}: {err}");
            }
            // A deeper path through the link must not create tenant B's
            // generation directory inside tenant A.
            let err = ensure_private_dir(&link.join("gen-1")).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{resource}: {err}");
            assert!(
                !tenant_a.join(resource).join("gen-1").exists(),
                "{resource}: B's directory was created inside A"
            );
            // A's payload is intact and still owner-only.
            let dir = tenant_a.join(resource);
            assert_eq!(
                std::fs::read(dir.join("payload")).unwrap(),
                resource.as_bytes()
            );
            assert_eq!(mode_of(&dir), 0o700, "{resource}");
            assert_eq!(mode_of(&dir.join("payload")), 0o600, "{resource}");
        }

        // The same via one link at the tenant root: every resource depth is
        // refused before anything is created on A's side.
        let tenant_b_link = root.join("tenant-b-link");
        if plant_foreign_symlink(&tenant_a, &tenant_b_link) {
            for resource in RESOURCES {
                let err = ensure_private_dir(&tenant_b_link.join(resource)).unwrap_err();
                assert!(err.to_string().contains("symlink"), "{resource}: {err}");
                assert_eq!(mode_of(&tenant_a.join(resource)), 0o700, "{resource}");
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The one link the walk follows is a root-owned platform root (macOS
    /// `/tmp` and `/var`). Creating below it keeps working, so the stricter
    /// walk does not break hosts whose temporary tree lives behind those
    /// system links. Non-symlink `/tmp` platforms have nothing to exercise.
    #[test]
    fn root_owned_platform_ancestor_link_is_followed() {
        let is_link = std::fs::symlink_metadata("/tmp")
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if !is_link {
            eprintln!("SKIP: /tmp is not a symlink on this platform");
            return;
        }
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = PathBuf::from(format!(
            "/tmp/ofsymanc-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        match ensure_secure_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("SKIP: /tmp not writable ({error}) — sandboxed run");
                return;
            }
            Err(error) => panic!("ensure_secure_dir under /tmp link: {error}"),
        }
        assert_eq!(mode_of(&dir), 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn unique_test_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target/of-securefs-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }
}

#[cfg(test)]
mod test_short_root_tests {
    use super::*;

    #[test]
    fn short_root_shape_and_budget() {
        match test_short_root("ofp") {
            Ok(dir) => {
                let s = dir.to_str().unwrap();
                assert!(s.starts_with("/tmp/ofp-"), "{s}");
                // Root + typical socket tail must fit the AF_UNIX budget.
                let sock = dir.join("provider/listeners/local.sock");
                assert!(sock.as_os_str().len() <= SOCKET_PATH_MAX, "{sock:?}");
                let _ = std::fs::remove_dir_all(&dir);
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("SKIP: /tmp not writable ({e}) — sandboxed run");
            }
            Err(e) => panic!("test_short_root: {e}"),
        }
    }
}

#[cfg(test)]
mod socket_path_tests {
    use super::*;

    #[test]
    fn socket_path_len_preflight() {
        let short = Path::new("/tmp/x").join("t.sock");
        check_socket_path_len(&short).unwrap();
        let long = PathBuf::from("/".repeat(SOCKET_PATH_MAX + 1));
        let err = check_socket_path_len(&long).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("bytes"), "{msg}");
        assert!(msg.contains(&(SOCKET_PATH_MAX + 1).to_string()), "{msg}");
        // Boundary: exactly the cap is allowed.
        let at_cap = PathBuf::from("a".repeat(SOCKET_PATH_MAX));
        check_socket_path_len(&at_cap).unwrap();
    }
}

#[cfg(test)]
mod short_root_guard_tests {
    use super::ShortRoot;

    /// Normal drop removes the root; panic keeps it (T35 leftover fix).
    /// Sandboxed runs that cannot create /tmp dirs SKIP by contract.
    #[test]
    fn short_root_removed_on_normal_drop() {
        let path = match ShortRoot::new("ofg") {
            Ok(g) => {
                let p = g.path().to_path_buf();
                drop(g);
                p
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("SKIP: short root not writable ({e}) — sandboxed run");
                return;
            }
            Err(e) => panic!("short root: {e}"),
        };
        assert!(!path.exists(), "guard must remove {}", path.display());
    }

    #[test]
    fn short_root_kept_on_panic() {
        let mut kept = std::path::PathBuf::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match ShortRoot::new("ofgp") {
                Ok(g) => {
                    kept = g.path().to_path_buf();
                    panic!("boom");
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    eprintln!("SKIP: short root not writable ({e}) — sandboxed run");
                }
                Err(e) => panic!("short root: {e}"),
            }
        }));
        if kept.as_os_str().is_empty() {
            return; // sandboxed SKIP — no dir was ever created
        }
        assert!(res.is_err(), "the closure must have panicked");
        assert!(kept.exists(), "panicked guard must KEEP {}", kept.display());
        std::fs::remove_dir_all(&kept).unwrap();
    }
}

#[cfg(test)]
mod f1_bind_private_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// F1: `bind_unix_private` — the socket is `mode` the instant it
    /// appears at its final path (no bind-then-chmod window), the
    /// staging dir is cleaned, and the listener actually accepts.
    /// `temp_dir()` stays under ~85B here — fits the `sun_path` budget
    /// (`/tmp` creation is denied in some sandbox profiles, so probe
    /// skip covers creation too).
    fn f1_root(tag: &str) -> Option<std::path::PathBuf> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        match std::fs::create_dir_all(&dir) {
            Ok(()) => Some(dir),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("SKIP: temp dir not writable ({e})");
                None
            }
            Err(e) => panic!("temp dir: {e}"),
        }
    }

    /// Probe: some sandbox profiles deny unix bind() in-process
    /// (workerd child processes get a different profile — see the
    /// cache_smoke unix tests). Skip rather than fail there; real CI
    /// runs the assertions. The probe binds inside its OWN `.probe`
    /// subdir and removes it before returning, so the caller's
    /// dir-listing assertions stay exact (F1-r2: an earlier version
    /// bound `probe.sock` directly in `dir` and silently broke the
    /// "only api.sock remains" check anywhere bind() actually worked).
    fn bind_probe(dir: &std::path::Path) -> bool {
        let pdir = dir.join(".probe");
        std::fs::create_dir(&pdir).unwrap();
        let allowed = match bind_unix_private(&pdir.join("probe.sock"), 0o600) {
            Ok(_listener) => true,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("SKIP: unix bind denied in this sandbox ({e})");
                false
            }
            Err(e) => panic!("probe bind: {e}"),
        };
        // Listener (if any) is dropped above; the dir must be empty
        // again regardless of the outcome.
        std::fs::remove_dir_all(&pdir).unwrap();
        allowed
    }

    #[test]
    fn bind_unix_private_mode_from_birth() {
        let Some(dir) = f1_root("ofbind") else {
            return;
        };
        if !bind_probe(&dir) {
            return;
        }
        let sock = dir.join("api.sock");
        // Tighten the process umask AROUND the bind to prove the mode
        // does NOT come from the caller's mask — the staged path is
        // what gets renamed into place. (Changing umask is process-
        // global; this test holds no concurrent file work, but restore
        // immediately anyway.)
        let prev = unsafe { libc::umask(0o000) };
        let listener = bind_unix_private(&sock, 0o600).unwrap();
        unsafe { libc::umask(prev) };
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600,
            "socket mode must be 0600 at birth even under umask 0000"
        );
        assert_eq!(
            std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from("api.sock")],
            "staging dir must be cleaned — only the socket remains"
        );
        // Listener is functional: connect + accept both succeed.
        let _stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        listener.accept().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// F1: a second bind over the same path replaces the stale socket
    /// (rename semantics — same as the remove-then-bind flow callers
    /// already run) and yields a fresh working listener.
    #[test]
    fn bind_unix_private_replaces_stale_socket() {
        let Some(dir) = f1_root("ofbind2") else {
            return;
        };
        if !bind_probe(&dir) {
            return;
        }
        let sock = dir.join("api.sock");
        let _l1 = bind_unix_private(&sock, 0o600).unwrap();
        drop(_l1);
        let l2 = bind_unix_private(&sock, 0o600).unwrap();
        let _stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        l2.accept().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
