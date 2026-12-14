//! Per container×port unix sockets (`<runtime_dir>/<tenantId>/<containerId>/<portName>.sock`).
//!
//! of-host (route target) and workerd (`containerService` binding) connect
//! here; each accepted connection is a plain byte pipe to one ready
//! replica, chosen round-robin. The runner never parses the stream.
//!
//! Directory `0750` (owner runner, group = of-host group), socket `0660`.
//! Containers publish no host ports, so these sockets are the only
//! supported way into a container from outside its network.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io;
use std::net::SocketAddrV4;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::{TcpStream, UnixListener};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::model::{valid_dns_label, valid_identifier};

pub const DIR_MODE: u32 = 0o750;
pub const SOCKET_MODE: u32 = 0o660;
const MAX_CONNECTIONS_PER_PORT: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_RETRY_MIN: Duration = Duration::from_millis(50);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(5);

fn accept_retry_delay(failures: u64) -> Duration {
    let shift = failures.saturating_sub(1).min(7) as u32;
    ACCEPT_RETRY_MIN
        .saturating_mul(1u32 << shift)
        .min(ACCEPT_RETRY_MAX)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortKey {
    pub tenant_id: String,
    pub container_id: String,
    pub port_name: String,
}

#[derive(Default)]
struct Backends {
    addrs: RwLock<Vec<SocketAddrV4>>,
    next: AtomicUsize,
}

impl Backends {
    /// Round-robin order starting at the next index.
    fn rotation(&self) -> Vec<SocketAddrV4> {
        let addrs = self.addrs.read().expect("backends lock").clone();
        if addrs.is_empty() {
            return addrs;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % addrs.len();
        addrs[start..]
            .iter()
            .chain(&addrs[..start])
            .copied()
            .collect()
    }
}

struct PortProxy {
    path: PathBuf,
    backends: Arc<Backends>,
    task: JoinHandle<()>,
}

pub struct ProxyRegistry {
    runtime_dir: PathBuf,
    gid: Option<u32>,
    proxies: BTreeMap<PortKey, PortProxy>,
}

fn chown_gid(path: &Path, gid: u32) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: valid NUL-terminated path; uid -1 leaves the owner unchanged.
    if unsafe { libc::lchown(cpath.as_ptr(), u32::MAX, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create (or verify) a runner-owned, non-symlink directory with `mode` and
/// the of-host group. The parent chain must satisfy the shared securefs
/// replacement rules; otherwise a correct-looking leaf can still be swapped
/// out from below a writable ancestor.
pub fn ensure_group_dir(path: &Path, mode: u32, gid: Option<u32>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        // Rust represents the parent of a one-component relative path as
        // the empty path; that parent is the process working directory.
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        of_securefs::validate_ancestors(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a directory", path.display()),
                ));
            }
            // SAFETY: geteuid has no preconditions.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not owned by the runner", path.display()),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let cpath = CString::new(path.as_os_str().as_encoded_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
            // SAFETY: valid NUL-terminated path; born 0700, widened below
            // only after the group is set.
            if unsafe { libc::mkdir(cpath.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
                return ensure_group_dir(path, mode, gid);
            }
        }
        Err(error) => return Err(error),
    }
    if let Some(gid) = gid {
        chown_gid(path, gid)?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

impl ProxyRegistry {
    pub fn new(runtime_dir: PathBuf, gid: Option<u32>) -> Self {
        Self {
            runtime_dir,
            gid,
            proxies: BTreeMap::new(),
        }
    }

    pub fn socket_path(&self, key: &PortKey) -> PathBuf {
        self.runtime_dir
            .join(&key.tenant_id)
            .join(&key.container_id)
            .join(format!("{}.sock", key.port_name))
    }

    pub fn keys(&self) -> impl Iterator<Item = &PortKey> {
        self.proxies.keys()
    }

    /// Ensure a listening socket exists for `key`.
    pub fn ensure(&mut self, key: &PortKey) -> io::Result<()> {
        if self.proxies.contains_key(key) {
            return Ok(());
        }
        if !valid_identifier(&key.tenant_id)
            || !valid_identifier(&key.container_id)
            || !valid_dns_label(&key.port_name)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "container socket key outside the identifier contract",
            ));
        }
        let path = self.socket_path(key);
        of_securefs::check_socket_path_len(&path)?;
        ensure_group_dir(&self.runtime_dir, DIR_MODE, self.gid)?;
        let tenant_dir = self.runtime_dir.join(&key.tenant_id);
        ensure_group_dir(&tenant_dir, DIR_MODE, self.gid)?;
        ensure_group_dir(&tenant_dir.join(&key.container_id), DIR_MODE, self.gid)?;
        of_securefs::remove_stale_socket(&path)?;
        let std_listener = of_securefs::bind_unix_private(&path, SOCKET_MODE)?;
        if let Some(gid) = self.gid {
            if let Err(error) = chown_gid(&path, gid) {
                let _ = std::fs::remove_file(&path);
                return Err(error);
            }
        }
        std_listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_listener)?;
        let backends = Arc::new(Backends::default());
        let task = tokio::spawn(accept_loop(listener, backends.clone()));
        self.proxies.insert(
            key.clone(),
            PortProxy {
                path,
                backends,
                task,
            },
        );
        Ok(())
    }

    pub fn set_backends(&self, key: &PortKey, addrs: Vec<SocketAddrV4>) {
        if let Some(proxy) = self.proxies.get(key) {
            let mut current = proxy.backends.addrs.write().expect("backends lock");
            if *current != addrs {
                *current = addrs;
            }
        }
    }

    pub fn backends(&self, key: &PortKey) -> Vec<SocketAddrV4> {
        self.proxies
            .get(key)
            .map(|proxy| proxy.backends.addrs.read().expect("backends lock").clone())
            .unwrap_or_default()
    }

    /// A handle that reads the live backend count for `key`, for tests that
    /// must observe the serving set in the middle of a reconcile pass.
    #[cfg(test)]
    pub(crate) fn backend_count_probe(
        &self,
        key: &PortKey,
    ) -> Option<impl Fn() -> usize + Send + 'static> {
        let backends = self.proxies.get(key)?.backends.clone();
        Some(move || backends.addrs.read().expect("backends lock").len())
    }

    pub fn remove(&mut self, key: &PortKey) {
        if let Some(proxy) = self.proxies.remove(key) {
            proxy.task.abort();
            let _ = of_securefs::remove_stale_socket(&proxy.path);
        }
    }

    /// Drop every socket of a container not in `keep`, and the container
    /// directory once it is empty.
    pub fn retain_container(
        &mut self,
        tenant_id: &str,
        container_id: &str,
        keep: &BTreeSet<String>,
    ) {
        let doomed: Vec<PortKey> = self
            .proxies
            .keys()
            .filter(|key| {
                key.tenant_id == tenant_id
                    && key.container_id == container_id
                    && !keep.contains(&key.port_name)
            })
            .cloned()
            .collect();
        for key in doomed {
            self.remove(&key);
        }
        if keep.is_empty() {
            let dir = self.runtime_dir.join(tenant_id).join(container_id);
            let _ = std::fs::remove_dir(&dir);
            let _ = std::fs::remove_dir(self.runtime_dir.join(tenant_id));
        }
    }
}

impl Drop for ProxyRegistry {
    fn drop(&mut self) {
        let keys: Vec<PortKey> = self.proxies.keys().cloned().collect();
        for key in keys {
            self.remove(&key);
        }
    }
}

async fn accept_loop(listener: UnixListener, backends: Arc<Backends>) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_PORT));
    let mut accept_failures = 0u64;
    loop {
        let (client, _) = match listener.accept().await {
            Ok(accepted) => {
                accept_failures = 0;
                accepted
            }
            Err(error) => {
                accept_failures = accept_failures.saturating_add(1);
                let delay = accept_retry_delay(accept_failures);
                if accept_failures == 1 || delay == ACCEPT_RETRY_MAX {
                    tracing::warn!(
                        %error,
                        accept_failures,
                        retry_ms = delay.as_millis() as u64,
                        "container port accept failed; retrying with backoff"
                    );
                }
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            drop(client);
            continue;
        };
        let backends = backends.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut client = client;
            for addr in backends.rotation() {
                if let Ok(Ok(mut upstream)) =
                    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    return;
                }
            }
            // No ready replica: closing the stream is the only signal a raw
            // byte pipe can give; of-host maps it to 502/503.
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixStream};

    async fn tagged_server(tag: &'static [u8]) -> SocketAddrV4 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(tag).await.unwrap();
            }
        });
        addr
    }

    async fn read_one(path: &Path) -> Vec<u8> {
        let mut stream = UnixStream::connect(path).await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        out
    }

    #[test]
    fn accept_retry_delay_doubles_and_caps() {
        assert_eq!(accept_retry_delay(1), Duration::from_millis(50));
        assert_eq!(accept_retry_delay(2), Duration::from_millis(100));
        assert_eq!(accept_retry_delay(7), Duration::from_millis(3200));
        assert_eq!(accept_retry_delay(8), Duration::from_secs(5));
        assert_eq!(accept_retry_delay(u64::MAX), Duration::from_secs(5));
    }

    #[test]
    fn ensure_rejects_path_component_keys_before_binding() {
        let root = of_securefs::ShortRoot::new("ofrp").unwrap();
        for (tenant, container) in [(".", "c1"), ("..", "c1"), ("t1", "."), ("t1", "..")] {
            let mut registry = ProxyRegistry::new(root.join("rt"), None);
            let key = PortKey {
                tenant_id: tenant.into(),
                container_id: container.into(),
                port_name: "http".into(),
            };
            let err = registry.ensure(&key).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// A valid socket directory below a writable non-sticky ancestor can
    /// still be renamed aside and replaced, so the runner-owned leaf checks
    /// must not be the whole boundary.
    #[test]
    fn group_dir_rejects_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let root = of_securefs::ShortRoot::new("ofrp").unwrap();
        let shared = root.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = shared.join("rt");
        ensure_group_dir(&runtime, DIR_MODE, None).unwrap();
        assert_eq!(
            std::fs::metadata(&runtime).unwrap().mode() & 0o777,
            DIR_MODE
        );

        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o2777)).unwrap();
        let err = ensure_group_dir(&runtime, DIR_MODE, None).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");
    }

    #[tokio::test]
    async fn socket_modes_and_round_robin() {
        let root = of_securefs::ShortRoot::new("ofrp").unwrap();
        let mut registry = ProxyRegistry::new(root.join("rt"), None);
        let key = PortKey {
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            port_name: "http".into(),
        };
        registry.ensure(&key).unwrap();
        let path = registry.socket_path(&key);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, SOCKET_MODE);
        let dir_meta = std::fs::metadata(path.parent().unwrap()).unwrap();
        assert_eq!(dir_meta.mode() & 0o777, DIR_MODE);

        // No backend: connection is closed without data.
        assert!(read_one(&path).await.is_empty());

        let a = tagged_server(b"A").await;
        let b = tagged_server(b"B").await;
        registry.set_backends(&key, vec![a, b]);
        let mut seen = BTreeSet::new();
        for _ in 0..4 {
            seen.insert(read_one(&path).await);
        }
        assert_eq!(seen.len(), 2, "round robin should hit both replicas");

        registry.retain_container("t1", "c1", &BTreeSet::new());
        assert!(std::fs::symlink_metadata(&path).is_err());
    }
}
