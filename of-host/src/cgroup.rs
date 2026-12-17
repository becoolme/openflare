//! cgroup v2 placement for tenant workerd generations.
//!
//! The operator points `[limits.cgroup].root` at an empty delegated
//! cgroup. Startup enables exactly the configured controllers beneath
//! that root; every tenant generation then gets its own leaf with
//! `memory.max`/`pids.max`/`cpu.max` written before spawn. If the host
//! did not delegate the subtree, launcher construction degrades to
//! uncgrouped launches with a warning (the feature is explicitly
//! optional). Once initialization succeeded, a per-launch leaf or
//! attach failure fails that launch instead of silently dropping the
//! configured isolation.

use crate::spec::TenantCgroupLimits;
#[cfg(any(target_os = "linux", test))]
use sha2::Digest;
#[cfg(any(target_os = "linux", test))]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// cgroup setup/placement failures. Details are operator-owned paths
/// and kernel errors only - never tenant data.
#[derive(Debug, thiserror::Error)]
pub enum CgroupError {
    /// The configured root is not on a cgroup v2 mount.
    #[error("configured root is not cgroup v2")]
    NotCgroupV2,
    /// A configured controller is not delegated into the root.
    #[error("cgroup controller {0} is not delegated")]
    Controller(&'static str),
    /// No controller limit was supplied.
    #[error("cgroup requires at least one controller limit")]
    NoControllers,
    /// cgroup v2 is not available on this platform.
    #[error("cgroup v2 is available only on Linux")]
    Unsupported,
    /// Kernel/cgroup filesystem I/O failed.
    #[error("cgroup {op} {}: {source}", .path.display())]
    Io {
        /// Operation being performed (`read`, `write`, or `remove`).
        op: &'static str,
        /// cgroup control file or leaf directory involved.
        path: PathBuf,
        /// Kernel/filesystem error.
        source: io::Error,
    },
}

#[cfg(any(target_os = "linux", test))]
fn io_error(op: &'static str, path: &Path, source: io::Error) -> CgroupError {
    CgroupError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(target_os = "linux")]
fn read_cgroup_file(path: &Path) -> Result<String, CgroupError> {
    std::fs::read_to_string(path).map_err(|source| io_error("read", path, source))
}

#[cfg(target_os = "linux")]
fn write_cgroup_file(path: &Path, value: &str) -> Result<(), CgroupError> {
    std::fs::write(path, value).map_err(|source| io_error("write", path, source))
}

/// Stable operator-visible leaf prefix. The tenant id itself is not
/// used verbatim: ids can be long or contain characters operators do
/// not want in cgroup paths, while the digest still correlates all
/// generations of one tenant.
#[cfg(any(target_os = "linux", test))]
fn cgroup_leaf_base(tenant: &str, generation: u64) -> String {
    let digest = hex::encode(sha2::Sha256::digest(tenant.as_bytes()));
    format!("of-{}-g{}", &digest[..16], generation)
}

#[cfg(any(target_os = "linux", test))]
fn required_controllers(limits: TenantCgroupLimits) -> Vec<&'static str> {
    let mut required = Vec::new();
    if limits.memory_max_bytes.is_some() {
        required.push("memory");
    }
    if limits.pids_max.is_some() {
        required.push("pids");
    }
    if limits.cpu_quota_us.is_some() {
        required.push("cpu");
    }
    required
}

/// Validate controller availability and enable the required controllers
/// below `root`. The file operations are injectable so the delegation
/// matrix is testable without a host that happens to have a writable
/// cgroup v2 delegation.
#[cfg(any(target_os = "linux", test))]
fn validate_delegation(
    root: &Path,
    limits: TenantCgroupLimits,
    mut read: impl FnMut(&Path) -> Result<String, CgroupError>,
    mut write: impl FnMut(&Path, &str) -> Result<(), CgroupError>,
) -> Result<(), CgroupError> {
    let available_body = read(&root.join("cgroup.controllers"))?;
    let available: BTreeSet<&str> = available_body.split_whitespace().collect();
    let enabled_body = read(&root.join("cgroup.subtree_control"))?;
    let enabled: BTreeSet<&str> = enabled_body.split_whitespace().collect();
    let required = required_controllers(limits);
    // Validate the whole controller set before writing anything: a
    // partially delegated root must not be left with a misleading
    // partial enablement merely because iteration reached a missing
    // controller later.
    for controller in &required {
        if !available.contains(controller) {
            return Err(CgroupError::Controller(controller));
        }
    }
    let mut newly_enabled: Vec<&'static str> = Vec::new();
    for controller in required {
        if enabled.contains(controller) {
            continue;
        }
        if let Err(error) = write(
            &root.join("cgroup.subtree_control"),
            &format!("+{controller}"),
        ) {
            // Initialization degrades the whole feature on this error.
            // Roll back controllers this initialization enabled so the
            // host is not left with a misleading partial delegation.
            for rollback in newly_enabled.iter().rev() {
                let _ = write(
                    &root.join("cgroup.subtree_control"),
                    &format!("-{rollback}"),
                );
            }
            return Err(error);
        }
        newly_enabled.push(controller);
    }
    Ok(())
}

/// Write one leaf's configured controller values. Files are written in
/// the documented order; a failure removes the leaf at the caller.
#[cfg(any(target_os = "linux", test))]
fn write_leaf_limits(
    path: &Path,
    limits: TenantCgroupLimits,
    mut write: impl FnMut(&Path, &str) -> Result<(), CgroupError>,
) -> Result<(), CgroupError> {
    if let Some(bytes) = limits.memory_max_bytes {
        write(&path.join("memory.max"), &bytes.to_string())?;
    }
    if let Some(pids) = limits.pids_max {
        write(&path.join("pids.max"), &pids.to_string())?;
    }
    if let Some(quota) = limits.cpu_quota_us {
        write(
            &path.join("cpu.max"),
            &format!("{quota} {}", limits.cpu_period_us),
        )?;
    }
    Ok(())
}

/// Remove a leaf only when the kernel reports it empty. `Ok(false)` is
/// not an error: a still-running tenant process legitimately keeps its
/// accounting boundary, so the caller must retain the leaf in the retry
/// registry. Removal itself can race a fork or migration; `EBUSY` is
/// likewise a retryable non-empty result.
#[cfg(any(target_os = "linux", test))]
fn remove_leaf_if_empty(path: &Path) -> Result<bool, CgroupError> {
    remove_leaf_if_empty_with(
        path,
        |path| std::fs::read_to_string(path),
        |path| std::fs::remove_dir(path),
    )
}

#[cfg(any(target_os = "linux", test))]
fn remove_leaf_if_empty_with(
    path: &Path,
    read: impl FnOnce(&Path) -> io::Result<String>,
    remove: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<bool, CgroupError> {
    let procs_path = path.join("cgroup.procs");
    let procs = match read(&procs_path) {
        Ok(procs) => procs,
        // On cgroupfs a live leaf always has `cgroup.procs`; a missing
        // file therefore means the leaf itself is already gone.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(io_error("read", &procs_path, error)),
    };
    if procs.split_whitespace().next().is_some() {
        return Ok(false);
    }
    match remove(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        // The cgroup can have acquired a process between the read and
        // removal. Keep it registered so the cleaner retries.
        Err(error) if error.kind() == io::ErrorKind::ResourceBusy => Ok(false),
        Err(error) => Err(io_error("remove", path, error)),
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::sync::Mutex;

    /// Shared cgroup root plus the leaf registry. The cleaner is one
    /// task per host, not one per generation: it removes leaves only
    /// after their `cgroup.procs` is empty, so a still-running or
    /// escaped tenant process keeps its accounting boundary.
    pub struct CgroupRuntime {
        root: PathBuf,
        limits: TenantCgroupLimits,
        leaves: Mutex<BTreeSet<PathBuf>>,
        cleaner_started: Mutex<bool>,
    }

    impl std::fmt::Debug for CgroupRuntime {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CgroupRuntime")
                .field("root", &self.root)
                .field("limits", &self.limits)
                .finish_non_exhaustive()
        }
    }

    impl CgroupRuntime {
        /// Validate the delegated root and enable the configured
        /// controllers beneath it. The root itself must already exist:
        /// creating arbitrary cgroup directories is the deployer's
        /// provisioning decision, not something the runtime guesses.
        pub fn initialize(
            root: &Path,
            limits: TenantCgroupLimits,
        ) -> Result<Arc<Self>, CgroupError> {
            if required_controllers(limits).is_empty() {
                return Err(CgroupError::NoControllers);
            }
            ensure_cgroup_v2(root)?;
            validate_delegation(root, limits, read_cgroup_file, write_cgroup_file)?;
            let runtime = Arc::new(Self {
                root: root.to_path_buf(),
                limits,
                leaves: Mutex::new(BTreeSet::new()),
                cleaner_started: Mutex::new(false),
            });
            runtime.reap_stale_leaves();
            Ok(runtime)
        }

        /// Best-effort startup cleanup of leaves from a previous host
        /// lifetime. The root is documented as dedicated to this host,
        /// so every `of-*` child directory here is one of our generation
        /// leaves. Empty ones are removed now; still-populated ones (a
        /// tenant process that escaped its generation's lifetime) enter
        /// the same retry registry used once the next generation launches.
        fn reap_stale_leaves(self: &Arc<Self>) {
            let Ok(entries) = std::fs::read_dir(&self.root) else {
                return;
            };
            for path in entries.flatten().map(|entry| entry.path()) {
                let is_leaf = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("of-"));
                if !is_leaf || !path.is_dir() {
                    continue;
                }
                match remove_leaf_if_empty(&path) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.register_leaf(path);
                    }
                    Err(error) => {
                        tracing::debug!(
                            error = %error,
                            path = %path.display(),
                            "stale tenant cgroup leaf cleanup retrying"
                        );
                        self.register_leaf(path);
                    }
                }
            }
        }

        /// Root path, exposed for diagnostics and tests.
        pub fn root(&self) -> &Path {
            &self.root
        }

        /// Create a generation leaf and write its controller limits.
        /// Leaf names carry a tenant digest and generation for operator
        /// correlation plus a random suffix so a stale directory from a
        /// previous host lifetime can never be reused accidentally.
        pub fn prepare_leaf(
            self: &Arc<Self>,
            tenant: &str,
            generation: u64,
        ) -> Result<CgroupLeaf, CgroupError> {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let path = self.root.join(format!(
                "{}-{}",
                cgroup_leaf_base(tenant, generation),
                &nonce[..8]
            ));
            let procs_path = path.join("cgroup.procs");
            let procs_path =
                CString::new(procs_path.as_os_str().as_encoded_bytes()).map_err(|_| {
                    io_error(
                        "write",
                        &procs_path,
                        io::Error::new(io::ErrorKind::InvalidInput, "cgroup path contains NUL"),
                    )
                })?;
            std::fs::create_dir(&path).map_err(|source| io_error("write", &path, source))?;
            if let Err(error) = write_leaf_limits(&path, self.limits, write_cgroup_file) {
                if std::fs::remove_dir(&path).is_err() {
                    // Removal is normally immediate because no process
                    // has attached. If the kernel reports a transient
                    // busy/error anyway, keep the leaf in the same retry
                    // lifecycle rather than leaking it.
                    self.register_leaf(path.clone());
                }
                return Err(error);
            }
            // Registration happens only after spawn succeeds. Until
            // then the leaf is intentionally empty and must not look
            // like a finished generation to the cleaner.
            Ok(CgroupLeaf { path, procs_path })
        }

        /// Register a leaf whose process was spawned successfully.
        /// Delaying registration until this point is part of the
        /// lifecycle contract: a prepared-but-not-yet-attached leaf is
        /// empty, and the cleaner must never mistake that transient
        /// state for a finished generation.
        pub fn track_leaf(self: &Arc<Self>, leaf: &CgroupLeaf) {
            self.register_leaf(leaf.path.clone());
        }

        /// Best-effort immediate removal after a spawn failure.
        /// If the leaf is not removable yet it stays registered and the
        /// background cleaner retries instead of leaking the directory.
        pub fn remove_leaf_now(self: &Arc<Self>, leaf: &CgroupLeaf) {
            if matches!(remove_leaf_if_empty(&leaf.path), Ok(true)) {
                self.unregister_leaf(&leaf.path);
            } else {
                // A failing pre-exec child can still be in the exit
                // path when spawn reports failure. Keep the leaf in
                // the retry registry rather than leaking its kernel
                // object merely because the first removal raced it.
                self.register_leaf(leaf.path.clone());
            }
        }

        fn register_leaf(self: &Arc<Self>, path: PathBuf) {
            self.leaves
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(path);
            self.start_cleaner();
        }

        fn start_cleaner(self: &Arc<Self>) {
            let mut started = self
                .cleaner_started
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if *started {
                return;
            }
            // A launch future may be dropped outside the runtime (or
            // while it is shutting down). Keep the leaf registered for
            // the next runtime-backed registration instead of
            // panicking in `Drop`.
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return;
            };
            *started = true;
            drop(started);
            let runtime = Arc::clone(self);
            handle.spawn(cleaner_loop(runtime));
        }

        fn unregister_leaf(&self, path: &Path) {
            self.leaves
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(path);
        }
    }

    /// Attach the forked child to its leaf before credentials are
    /// dropped and before exec. This uses raw libc operations because
    /// the hook runs in the fragile post-fork/pre-exec window; in
    /// particular `std::fs::write` may allocate or take locks and is
    /// not async-signal-safe there.
    pub fn attach_pre_exec(cmd: &mut std::process::Command, leaf: &CgroupLeaf) {
        use std::os::unix::process::CommandExt;
        let procs_path = leaf.procs_path.clone();
        // SAFETY: the hook performs only libc open/write/close/getpid
        // on a captured NUL-terminated path and a small stack buffer.
        // It allocates nothing and returns any failure so exec aborts.
        unsafe {
            cmd.pre_exec(move || write_own_pid_to_cgroup(&procs_path));
        }
    }

    fn write_own_pid_to_cgroup(path: &CString) -> io::Result<()> {
        // cgroup.procs accepts the decimal thread-group id without a
        // newline. Convert it manually: formatting machinery is not on
        // the async-signal-safe side of the pre-exec boundary.
        let mut digits = [0u8; 10];
        let mut value = unsafe_pid() as u32;
        let mut pos = digits.len();
        loop {
            pos -= 1;
            digits[pos] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let digits = &digits[pos..];

        // SAFETY: `path` is a valid NUL-terminated CString. No mode is
        // needed because O_CREAT is absent.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut offset = 0usize;
        let mut result = Ok(());
        while offset < digits.len() {
            // SAFETY: fd is open and `digits` is valid stack memory for
            // the duration of the write; the byte count is exact.
            let written = unsafe {
                libc::write(
                    fd,
                    digits.as_ptr().add(offset) as *const libc::c_void,
                    digits.len() - offset,
                )
            };
            if written < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                result = Err(error);
                break;
            }
            if written == 0 {
                result = Err(io::Error::from_raw_os_error(libc::EIO));
                break;
            }
            offset += written as usize;
        }
        // SAFETY: fd is a valid descriptor owned by this child. Close
        // errors do not change whether the cgroup write succeeded.
        unsafe {
            libc::close(fd);
        }
        result
    }

    fn unsafe_pid() -> libc::pid_t {
        // SAFETY: getpid(2) has no preconditions and cannot fail.
        unsafe { libc::getpid() }
    }

    fn ensure_cgroup_v2(root: &Path) -> Result<(), CgroupError> {
        #[cfg(target_os = "linux")]
        use std::ffi::CString;
        let path = CString::new(root.as_os_str().as_encoded_bytes())
            .map_err(|_| CgroupError::NotCgroupV2)?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `path` is a valid NUL-terminated CString and `stat`
        // points at writable memory sized for libc::statfs; the result
        // is checked before the structure is read.
        let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
        if rc != 0 {
            return Err(io_error("read", root, io::Error::last_os_error()));
        }
        // SAFETY: statfs succeeded, so the kernel initialized the struct.
        let stat = unsafe { stat.assume_init() };
        if stat.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64 || !root.is_dir() {
            return Err(CgroupError::NotCgroupV2);
        }
        Ok(())
    }

    async fn cleaner_loop(runtime: Arc<CgroupRuntime>) {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let paths: Vec<PathBuf> = runtime
                .leaves
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned()
                .collect();
            for path in paths {
                match remove_leaf_if_empty(&path) {
                    Ok(true) => runtime.unregister_leaf(&path),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::debug!(
                            error = %error,
                            path = %path.display(),
                            "tenant cgroup leaf cleanup retrying"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    /// Non-Linux stub: initialization always reports unsupported, so a
    /// configured cgroup section degrades with the documented warning.
    pub struct CgroupRuntime;

    impl std::fmt::Debug for CgroupRuntime {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CgroupRuntime").finish_non_exhaustive()
        }
    }

    impl CgroupRuntime {
        pub fn initialize(
            _root: &Path,
            _limits: TenantCgroupLimits,
        ) -> Result<Arc<Self>, CgroupError> {
            Err(CgroupError::Unsupported)
        }

        pub fn root(&self) -> &Path {
            Path::new("")
        }

        pub fn prepare_leaf(
            self: &Arc<Self>,
            _tenant: &str,
            _generation: u64,
        ) -> Result<CgroupLeaf, CgroupError> {
            Err(CgroupError::Unsupported)
        }

        pub fn track_leaf(self: &Arc<Self>, _leaf: &CgroupLeaf) {}

        pub fn remove_leaf_now(self: &Arc<Self>, _leaf: &CgroupLeaf) {}
    }

    pub fn attach_pre_exec(_cmd: &mut std::process::Command, _leaf: &CgroupLeaf) {}
}

pub(crate) use imp::attach_pre_exec;
pub use imp::CgroupRuntime;

/// One prepared generation leaf.
#[derive(Clone, Debug)]
pub struct CgroupLeaf {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    procs_path: CString,
}

impl CgroupLeaf {
    /// Absolute path inside the container's cgroup namespace.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> TenantCgroupLimits {
        TenantCgroupLimits {
            memory_max_bytes: Some(64 * 1024 * 1024),
            pids_max: Some(64),
            cpu_quota_us: Some(50_000),
            cpu_period_us: 100_000,
        }
    }

    #[test]
    fn leaf_name_is_stable_safe_and_generation_scoped() {
        let a = cgroup_leaf_base("tenant-a", 7);
        assert_eq!(a, cgroup_leaf_base("tenant-a", 7));
        assert_ne!(a, cgroup_leaf_base("tenant-b", 7));
        assert_ne!(a, cgroup_leaf_base("tenant-a", 8));
        assert!(a.starts_with("of-"), "{a}");
        assert!(a.len() < 32, "{a}");
        assert!(
            a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "{a}"
        );
    }

    #[test]
    fn delegation_requires_configured_controllers_and_enables_missing_ones() {
        let root = Path::new("/cg");
        let mut writes = Vec::new();
        validate_delegation(
            root,
            limits(),
            |path| {
                if path.ends_with("cgroup.controllers") {
                    Ok("cpu memory pids io\n".to_string())
                } else if path.ends_with("cgroup.subtree_control") {
                    Ok("cpu\n".to_string())
                } else {
                    panic!("unexpected read {}", path.display())
                }
            },
            |path, value| {
                writes.push((path.to_path_buf(), value.to_string()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            writes,
            vec![
                (root.join("cgroup.subtree_control"), "+memory".to_string()),
                (root.join("cgroup.subtree_control"), "+pids".to_string()),
            ]
        );
    }

    #[test]
    fn delegation_rejects_an_undelegated_controller_without_writes() {
        let err = validate_delegation(
            Path::new("/cg"),
            limits(),
            |path| {
                if path.ends_with("cgroup.controllers") {
                    Ok("cpu memory\n".to_string())
                } else {
                    Ok(String::new())
                }
            },
            |_, _| panic!("missing controllers must not be enabled"),
        )
        .unwrap_err();
        assert!(matches!(err, CgroupError::Controller("pids")), "{err}");
    }

    #[test]
    fn delegation_enable_failure_rolls_back_new_enablement() {
        let mut writes = Vec::new();
        let err = validate_delegation(
            Path::new("/cg"),
            limits(),
            |path| {
                if path.ends_with("cgroup.controllers") {
                    Ok("cpu memory pids\n".to_string())
                } else {
                    Ok(String::new())
                }
            },
            |_, value| {
                writes.push(value.to_string());
                if value == "+pids" {
                    Err(CgroupError::Controller("pids"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(matches!(err, CgroupError::Controller("pids")), "{err}");
        assert_eq!(
            writes,
            vec!["+memory", "+pids", "-memory"],
            "partial enablement must be rolled back"
        );
    }

    #[test]
    fn leaf_limit_files_use_kernel_formats() {
        let mut writes = Vec::new();
        write_leaf_limits(Path::new("/cg/leaf"), limits(), |path, value| {
            writes.push((path.to_path_buf(), value.to_string()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            writes,
            vec![
                (Path::new("/cg/leaf").join("memory.max"), "67108864".into()),
                (Path::new("/cg/leaf").join("pids.max"), "64".into()),
                (Path::new("/cg/leaf").join("cpu.max"), "50000 100000".into()),
            ]
        );
    }

    #[test]
    fn leaf_limit_write_failure_stops_at_first_error() {
        let mut writes = 0;
        let err = write_leaf_limits(Path::new("/cg/leaf"), limits(), |_, _| {
            writes += 1;
            Err(CgroupError::Controller("memory"))
        })
        .unwrap_err();
        assert!(matches!(err, CgroupError::Controller("memory")), "{err}");
        assert_eq!(writes, 1);
    }

    #[test]
    fn cleanup_removes_only_empty_leaves_and_treats_missing_as_gone() {
        let leaf = Path::new("/cg/leaf");
        assert_eq!(
            remove_leaf_if_empty_with(
                leaf,
                |_| Ok("123\n".to_string()),
                |_| panic!("populated leaves must not be removed"),
            )
            .unwrap(),
            false
        );

        let mut removed = false;
        assert_eq!(
            remove_leaf_if_empty_with(
                leaf,
                |_| Ok(String::new()),
                |path| {
                    assert_eq!(path, leaf);
                    removed = true;
                    Ok(())
                },
            )
            .unwrap(),
            true
        );
        assert!(removed, "empty leaf must be removed");

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert_eq!(remove_leaf_if_empty(&missing).unwrap(), true);
    }
}
