//! DO placement-lease verification for container reclamation.
//!
//! The watcher reads the same object-store key surface as of-host:
//! `do/<uniqueKey>/placement`. It does not write leases and never participates
//! in placement consensus; it only answers whether this host may still run the
//! container group derived from a lease-owning DO class.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use of_objstore::{FsStore, ObjectStore, S3Store, S3StoreConfig};
use serde::Deserialize;

#[derive(Clone, Debug)]
pub enum LeaseStoreConfig {
    /// Filesystem object-store root used by of-host `[placement.fs]`.
    Fs { root: PathBuf },
    /// S3-compatible shared object store used by of-host `[placement.s3]`.
    /// Credentials stay in owner-only files and are loaded only when the
    /// watcher is constructed; they are never copied into descriptors or logs.
    S3(S3LeaseConfig),
}

#[derive(Clone, Debug)]
pub struct S3LeaseConfig {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_file: PathBuf,
    pub secret_key_file: PathBuf,
    pub timeout: Duration,
    pub conditional_writes: bool,
    pub retries: u32,
    pub prefix: String,
}

impl S3LeaseConfig {
    fn validate(&self) -> Result<(), String> {
        if self.endpoint.is_empty() || self.region.is_empty() || self.bucket.is_empty() {
            return Err("lease s3 endpoint/region/bucket must not be empty".to_string());
        }
        of_objstore::endpoint::validate_object_store_endpoint(&self.endpoint, false)
            .map_err(|error| format!("lease s3 endpoint: {error}"))?;
        if !self.access_key_file.is_absolute() || !self.secret_key_file.is_absolute() {
            return Err("lease s3 credential files must be absolute".to_string());
        }
        if self.timeout < Duration::from_millis(100) || self.timeout > Duration::from_secs(30) {
            return Err("lease s3 timeout must be in 100ms..=30s".to_string());
        }
        if self.retries == 0 || self.retries > 8 {
            return Err("lease s3 retries must be in 1..=8".to_string());
        }
        let prefix = self.prefix.trim_matches('/');
        if !prefix.is_empty() && of_objstore::validate_key(prefix).is_err() {
            return Err("lease s3 prefix is not a valid object key prefix".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct LeaseWatchConfig {
    /// Read-only placement object-store projection. The watcher only lists and
    /// reads `do/*/placement`; it never writes or participates in consensus.
    pub store: LeaseStoreConfig,
    /// This host/cell's placement holder identity for static tests/dev wiring.
    /// Production normally uses `holder_id_file` because of-host mints a
    /// unique process holder on every startup.
    pub holder_id: String,
    /// Optional owner-only file containing the current holder identity. The
    /// file is re-read on every sweep so a of-host restart cannot leave the
    /// agent pinned to a dead holder generation.
    pub holder_id_file: Option<PathBuf>,
    /// Same clock-skew margin semantics as of-host placement.
    pub clock_skew_margin_ms: u64,
}

impl LeaseWatchConfig {
    pub fn validate(&self) -> Result<(), String> {
        match &self.store {
            LeaseStoreConfig::Fs { root } => {
                if !root.is_absolute() {
                    return Err("lease fs root must be absolute".to_string());
                }
            }
            LeaseStoreConfig::S3(config) => config.validate()?,
        }
        match (&self.holder_id_file, self.holder_id.is_empty()) {
            (Some(path), true) => {
                if !path.is_absolute() {
                    return Err("lease holder id file must be absolute".to_string());
                }
            }
            (None, false) => validate_holder_id(&self.holder_id)
                .map_err(|error| format!("lease holder id {error}"))?,
            _ => {
                return Err(
                    "exactly one of lease holder id or lease holder id file is required"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Resolve the current local holder identity. File-backed identities are
    /// read every sweep; a missing/loose/malformed file is an error so lease
    /// evaluation fails closed rather than treating every record as foreign or
    /// local by guesswork.
    pub fn holder_identity(&self) -> io::Result<String> {
        let Some(path) = &self.holder_id_file else {
            return Ok(self.holder_id.clone());
        };
        // symlink_metadata rejects symlink substitution rather than following a
        // same-owner target; this file is an integrity input, not merely data.
        let meta = std::fs::symlink_metadata(path)?;
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid || meta.permissions().mode() & 0o777 != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lease holder id file must be an owner-only 0600 regular file",
            ));
        }
        let bytes = std::fs::read(path)?;
        if bytes.is_empty() || bytes.len() > 258 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lease holder id file length is invalid",
            ));
        }
        let mut text = std::str::from_utf8(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "lease holder id must be utf-8")
        })?;
        if let Some(stripped) = text.strip_suffix('\n') {
            text = stripped;
        }
        validate_holder_id(text).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("lease holder id file {error}"),
            )
        })?;
        Ok(text.to_string())
    }
}

fn validate_holder_id(holder_id: &str) -> Result<(), &'static str> {
    if holder_id.is_empty() || holder_id.len() > 255 {
        return Err("must be 1..=255 bytes");
    }
    if holder_id
        .bytes()
        .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':')))
    {
        return Err("contains forbidden characters");
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRecordState {
    pub holder: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LeaseSnapshot {
    /// Raw (not URI-encoded) class uniqueKey -> placement record.
    pub records: BTreeMap<String, LeaseRecordState>,
}

impl LeaseSnapshot {
    /// Whether `container_base` (the app container name without `-proxy`) is
    /// backed by a live lease held by this host. Matching deliberately uses
    /// the known uniqueKey set as longest prefixes: uniqueKey itself may contain
    /// `-`, so splitting the container name at hyphens would be ambiguous.
    pub fn allows_container(
        &self,
        container_base: &str,
        session_id: &str,
        holder_id: &str,
        now_ms: u64,
        margin_ms: u64,
    ) -> bool {
        let prefix = format!("workerd-{session_id}-");
        let Some(rest) = container_base.strip_prefix(&prefix) else {
            return false;
        };
        let mut classes = self.records.keys().collect::<Vec<_>>();
        classes.sort_by_key(|key| std::cmp::Reverse(key.len()));
        for class_key in classes {
            let encoded = encode_uri_component(class_key);
            let Some(actor_id) = rest.strip_prefix(&format!("{encoded}-")) else {
                continue;
            };
            if !valid_actor_id(actor_id) {
                continue;
            }
            let Some(record) = self.records.get(class_key) else {
                continue;
            };
            return record.holder == holder_id
                && record
                    .expires_at_ms
                    .saturating_add(margin_ms)
                    .saturating_sub(now_ms)
                    > 0;
        }
        false
    }
}

#[async_trait::async_trait]
pub trait LeaseWatcher: Send {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot>;
}

/// Read-only watcher over any typed object-store backend. Keeping the store
/// behind the existing `ObjectStore` interface means fs and S3 use exactly the
/// same lease projection, validation, truncation, and fail-closed semantics.
pub struct ObjectLeaseWatcher {
    store: Arc<dyn ObjectStore>,
}

impl ObjectLeaseWatcher {
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self { store }
    }
}

pub struct FsLeaseWatcher {
    inner: ObjectLeaseWatcher,
}

impl FsLeaseWatcher {
    pub fn new(root: PathBuf) -> io::Result<Self> {
        Ok(Self {
            inner: ObjectLeaseWatcher::new(Arc::new(FsStore::new(root)?)),
        })
    }
}

pub struct S3LeaseWatcher {
    inner: ObjectLeaseWatcher,
}

impl S3LeaseWatcher {
    pub fn new(config: &S3LeaseConfig) -> io::Result<Self> {
        config.validate().map_err(io::Error::other)?;
        let access = of_securefs::load_service_secret(
            &config.access_key_file,
            of_securefs::SecretPurpose::Credential,
        )?;
        let secret = of_securefs::load_service_secret(
            &config.secret_key_file,
            of_securefs::SecretPurpose::Credential,
        )?;
        let store = S3Store::new(S3StoreConfig {
            endpoint: config.endpoint.clone(),
            region: config.region.clone(),
            bucket: config.bucket.clone(),
            access_key: String::from_utf8_lossy(access.as_bytes()).into_owned(),
            secret_key: of_objstore::sigv4::SecretString::new(
                String::from_utf8_lossy(secret.as_bytes()).into_owned(),
            ),
            timeout: config.timeout,
            conditional_writes: config.conditional_writes,
            retries: config.retries,
            prefix: config.prefix.clone(),
        })
        .map_err(store_io)?;
        Ok(Self {
            inner: ObjectLeaseWatcher::new(Arc::new(store)),
        })
    }
}

pub fn build_lease_watcher(config: &LeaseWatchConfig) -> io::Result<Box<dyn LeaseWatcher>> {
    config.validate().map_err(io::Error::other)?;
    match &config.store {
        LeaseStoreConfig::Fs { root } => Ok(Box::new(FsLeaseWatcher::new(root.clone())?)),
        LeaseStoreConfig::S3(s3) => Ok(Box::new(S3LeaseWatcher::new(s3)?)),
    }
}

/// Shared CLI inputs for selecting exactly one placement backend. Keeping this
/// parsing in the library prevents the single-agent and supervisor binaries
/// from drifting on required-field, mutual-exclusion, or holder semantics.
#[derive(Clone, Debug, Default)]
pub struct LeaseStoreArgs {
    pub fs_root: Option<PathBuf>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_access_key_file: Option<PathBuf>,
    pub s3_secret_key_file: Option<PathBuf>,
    pub s3_timeout_ms: u64,
    pub s3_retries: u32,
    pub s3_prefix: String,
    saw_s3: bool,
}

impl LeaseStoreArgs {
    pub fn new() -> Self {
        Self {
            s3_timeout_ms: 5_000,
            s3_retries: 2,
            ..Self::default()
        }
    }

    /// Consume one lease-store flag. `next` is the caller's existing flag-value
    /// reader, so missing values retain the caller's exact error behavior.
    pub fn consume(
        &mut self,
        flag: &str,
        mut next: impl FnMut(&str) -> Result<String, String>,
    ) -> Result<bool, String> {
        match flag {
            "--lease-store-fs-root" => self.fs_root = Some(PathBuf::from(next(flag)?)),
            "--lease-store-s3-endpoint" => {
                self.saw_s3 = true;
                self.s3_endpoint = Some(next(flag)?);
            }
            "--lease-store-s3-region" => {
                self.saw_s3 = true;
                self.s3_region = Some(next(flag)?);
            }
            "--lease-store-s3-bucket" => {
                self.saw_s3 = true;
                self.s3_bucket = Some(next(flag)?);
            }
            "--lease-store-s3-access-key-file" => {
                self.saw_s3 = true;
                self.s3_access_key_file = Some(PathBuf::from(next(flag)?));
            }
            "--lease-store-s3-secret-key-file" => {
                self.saw_s3 = true;
                self.s3_secret_key_file = Some(PathBuf::from(next(flag)?));
            }
            "--lease-store-s3-timeout-ms" => {
                self.saw_s3 = true;
                self.s3_timeout_ms = next(flag)?.parse().map_err(|_| {
                    "--lease-store-s3-timeout-ms must be a positive integer".to_string()
                })?;
            }
            "--lease-store-s3-retries" => {
                self.saw_s3 = true;
                self.s3_retries = next(flag)?.parse().map_err(|_| {
                    "--lease-store-s3-retries must be a positive integer".to_string()
                })?;
            }
            "--lease-store-s3-prefix" => {
                self.saw_s3 = true;
                self.s3_prefix = next(flag)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn build_config(
        self,
        holder_id: Option<String>,
        holder_id_file: Option<PathBuf>,
        clock_skew_margin_ms: u64,
    ) -> Result<Option<LeaseWatchConfig>, String> {
        if self.fs_root.is_some() && self.saw_s3 {
            return Err(
                "choose exactly one of --lease-store-fs-root or --lease-store-s3-*".to_string(),
            );
        }
        let store = if let Some(root) = self.fs_root {
            Some(LeaseStoreConfig::Fs { root })
        } else if self.saw_s3 {
            let missing =
                |name: &str| format!("--lease-store-s3-{name} is required for the s3 lease store");
            Some(LeaseStoreConfig::S3(S3LeaseConfig {
                endpoint: self.s3_endpoint.ok_or_else(|| missing("endpoint"))?,
                region: self.s3_region.ok_or_else(|| missing("region"))?,
                bucket: self.s3_bucket.ok_or_else(|| missing("bucket"))?,
                access_key_file: self
                    .s3_access_key_file
                    .ok_or_else(|| missing("access-key-file"))?,
                secret_key_file: self
                    .s3_secret_key_file
                    .ok_or_else(|| missing("secret-key-file"))?,
                timeout: Duration::from_millis(self.s3_timeout_ms),
                conditional_writes: true,
                retries: self.s3_retries,
                prefix: self.s3_prefix,
            }))
        } else {
            None
        };
        let Some(store) = store else {
            if holder_id.is_some() || holder_id_file.is_some() {
                return Err("lease holder identity requires a lease store backend".to_string());
            }
            return Ok(None);
        };
        let (holder_id, holder_id_file) = match (holder_id, holder_id_file) {
            (Some(holder), None) => (holder, None),
            (None, Some(path)) => (String::new(), Some(path)),
            _ => {
                return Err(
                    "lease store plus exactly one of --lease-holder-id or --lease-holder-id-file is required"
                        .to_string(),
                );
            }
        };
        let config = LeaseWatchConfig {
            store,
            holder_id,
            holder_id_file,
            clock_skew_margin_ms,
        };
        config.validate()?;
        Ok(Some(config))
    }
}

/// Upper bound on DO classes in one lease view. Past it the snapshot is an
/// error (the reaper then skips the pass), never a truncated view.
const MAX_LEASE_CLASSES: usize = 100_000;

#[derive(Debug, Deserialize)]
struct PlacementRecordWire {
    holder: String,
    expires_at_ms: u64,
}

#[async_trait::async_trait]
impl LeaseWatcher for ObjectLeaseWatcher {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
        // Enumerate classes by their first-level `do/<class>/` prefix rather
        // than listing every object below `do/`: snapshot and WAL objects
        // live under the same prefix and grow with usage, while the class
        // count is what the lease view actually needs. The listing is
        // complete or an error -- the caller treats a missing class as a lost
        // lease, so a partial list must never be returned as a snapshot.
        let page = self
            .store
            .list_children_complete("do/", "/", MAX_LEASE_CLASSES)
            .await
            .map_err(store_io)?;
        let mut records = BTreeMap::new();
        for class_prefix in page.common_prefixes {
            let Some(class_key) = class_prefix
                .strip_prefix("do/")
                .and_then(|rest| rest.strip_suffix('/'))
            else {
                continue;
            };
            // Delimiter folding guarantees no `/` inside the class key. A key
            // the store would reject cannot hold a placement record written
            // through the same store, so it is not a class.
            if class_key.is_empty() || class_key.contains('/') {
                continue;
            }
            let placement_key = format!("do/{class_key}/placement");
            if of_objstore::validate_key(&placement_key).is_err() {
                continue;
            }
            let object = self.store.get(&placement_key).await.map_err(store_io)?;
            // A delete between list and get means the class is not locally
            // leased. Omit it; allows_container treats omission as fail closed.
            let Some(object) = object else {
                continue;
            };
            let wire: PlacementRecordWire = serde_json::from_slice(&object.body).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "placement lease record was invalid",
                )
            })?;
            records.insert(
                class_key.to_string(),
                LeaseRecordState {
                    holder: wire.holder,
                    expires_at_ms: wire.expires_at_ms,
                },
            );
        }
        Ok(LeaseSnapshot { records })
    }
}

#[async_trait::async_trait]
impl LeaseWatcher for FsLeaseWatcher {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
        self.inner.snapshot().await
    }
}

#[async_trait::async_trait]
impl LeaseWatcher for S3LeaseWatcher {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
        self.inner.snapshot().await
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn store_io(error: of_objstore::StoreError) -> io::Error {
    io::Error::other(format!("placement object store: {error}"))
}

/// JavaScript `encodeURIComponent` alphabet, matching workerd's
/// `kj::encodeUriComponent` use for container object names.
pub fn encode_uri_component(input: &str) -> String {
    let mut out = String::new();
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn valid_actor_id(input: &str) -> bool {
    input.len() == 64 && input.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(entries: &[(&str, &str, u64)]) -> LeaseSnapshot {
        LeaseSnapshot {
            records: entries
                .iter()
                .map(|(class, holder, expires)| {
                    (
                        class.to_string(),
                        LeaseRecordState {
                            holder: holder.to_string(),
                            expires_at_ms: *expires,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn longest_unique_key_prefix_avoids_hyphen_ambiguity() {
        let snap = snapshot(&[
            ("class", "other", u64::MAX / 2),
            ("class-sub", "local", u64::MAX / 2),
        ]);
        let actor = "a".repeat(64);
        assert!(snap.allows_container(
            &format!("workerd-sess-class-sub-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
    }

    #[test]
    fn foreign_missing_expired_and_malformed_names_fail_closed() {
        let actor = "a".repeat(64);
        let snap = snapshot(&[
            ("foreign", "other", u64::MAX / 2),
            ("expired", "local", 1_000),
        ]);
        assert!(!snap.allows_container(
            &format!("workerd-sess-foreign-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
        assert!(!snap.allows_container(
            &format!("workerd-sess-missing-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
        assert!(!snap.allows_container(
            &format!("workerd-sess-expired-{actor}"),
            "sess",
            "local",
            1_101,
            100,
        ));
        assert!(!snap.allows_container(
            "workerd-sess-expired-not-an-actor",
            "sess",
            "local",
            1_000,
            100,
        ));
    }

    #[test]
    fn holder_identity_file_accepts_process_generation_shape_and_rereads() {
        let root = of_securefs::ShortRoot::new("of-holder-file").unwrap();
        let path = root.path().join("lease-holder");
        of_securefs::atomic_write(&path, b"cell-a:pod-0:12:abc\n", 0o600).unwrap();
        let config = LeaseWatchConfig {
            store: LeaseStoreConfig::Fs {
                root: root.path().join("leases"),
            },
            holder_id: String::new(),
            holder_id_file: Some(path.clone()),
            clock_skew_margin_ms: 5_000,
        };
        config.validate().unwrap();
        assert_eq!(config.holder_identity().unwrap(), "cell-a:pod-0:12:abc");

        of_securefs::atomic_write(&path, b"cell-a:pod-0:13:def", 0o600).unwrap();
        assert_eq!(config.holder_identity().unwrap(), "cell-a:pod-0:13:def");
    }

    #[test]
    fn holder_identity_file_rejects_loose_mode_and_malformed_identity() {
        let root = of_securefs::ShortRoot::new("of-holder-loose").unwrap();
        let path = root.path().join("lease-holder");
        of_securefs::atomic_write(&path, b"cell-a:pod-0:12:abc", 0o644).unwrap();
        let config = LeaseWatchConfig {
            store: LeaseStoreConfig::Fs {
                root: root.path().join("leases"),
            },
            holder_id: String::new(),
            holder_id_file: Some(path.clone()),
            clock_skew_margin_ms: 5_000,
        };
        assert!(config.holder_identity().is_err());

        of_securefs::atomic_write(&path, b"cell a", 0o600).unwrap();
        assert!(config.holder_identity().is_err());
    }

    #[tokio::test]
    async fn object_store_projection_reads_placement_records() {
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        of_objstore::ObjectStore::put(
            store.as_ref(),
            "do/worker-class/placement",
            br#"{"holder":"cell-a","expires_at_ms":1000}"#,
        )
        .await
        .unwrap();
        // Snapshot/WAL objects below the class must not be interpreted as leases.
        of_objstore::ObjectStore::put(store.as_ref(), "do/worker-class/7/1.seg", b"x")
            .await
            .unwrap();
        // A class with only data objects (lease record gone) and non-class
        // keys directly below do/ are not leases.
        of_objstore::ObjectStore::put(store.as_ref(), "do/gone-class/3/snap-1.json", b"x")
            .await
            .unwrap();
        of_objstore::ObjectStore::put(store.as_ref(), "do/stray", b"x")
            .await
            .unwrap();
        let mut watcher = ObjectLeaseWatcher::new(store);
        let snapshot = watcher.snapshot().await.unwrap();
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(
            snapshot.records.get("worker-class"),
            Some(&LeaseRecordState {
                holder: "cell-a".to_string(),
                expires_at_ms: 1000,
            })
        );
    }

    /// The lease view enumerates `do/` by first-level class and must not read
    /// the snapshot/WAL objects below each class: a tenant grows those without
    /// bound, and walking them is what the fs listing now refuses to do.
    #[cfg(unix)]
    #[tokio::test]
    async fn fs_lease_projection_does_not_descend_into_class_subtrees() {
        let root = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(FsStore::new(root.path().to_path_buf()).unwrap());
        ObjectStore::put(
            store.as_ref(),
            "do/worker-class/placement",
            br#"{"holder":"cell-a","expires_at_ms":1000}"#,
        )
        .await
        .unwrap();
        ObjectStore::put(store.as_ref(), "do/worker-class/wal/stem/1/1/1.seg", b"x")
            .await
            .unwrap();
        ObjectStore::put(store.as_ref(), "do/worker-class/3/snap-1.json", b"x")
            .await
            .unwrap();
        // The class subtree is unreadable: a walk that descends into it fails,
        // the delimiter listing never touches it.
        let nested = root.path().join("do/worker-class/wal");
        let restore = std::fs::metadata(&nested).unwrap().permissions();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut watcher = ObjectLeaseWatcher::new(store);
        let snapshot = watcher.snapshot().await;
        std::fs::set_permissions(&nested, restore).unwrap();
        let snapshot = snapshot.expect("lease view must not read WAL subtrees");
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(
            snapshot
                .records
                .get("worker-class")
                .map(|r| r.holder.as_str()),
            Some("cell-a")
        );
    }

    #[tokio::test]
    async fn object_store_projection_errors_instead_of_partial_view() {
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        of_objstore::ObjectStore::put(
            store.as_ref(),
            "do/worker-class/placement",
            br#"{"holder":"cell-a","expires_at_ms":1000}"#,
        )
        .await
        .unwrap();
        store.inject_list_failures(vec![of_objstore::StoreError::unavailable(
            true,
            "injected list failure",
        )]);
        let mut watcher = ObjectLeaseWatcher::new(store.clone());
        assert!(watcher.snapshot().await.is_err());

        store.inject_get_failures(vec![of_objstore::StoreError::unavailable(
            true,
            "injected get failure",
        )]);
        assert!(watcher.snapshot().await.is_err());

        assert_eq!(watcher.snapshot().await.unwrap().records.len(), 1);
    }

    #[test]
    fn s3_lease_config_validates_endpoint_files_prefix_and_bounds() {
        let root = of_securefs::ShortRoot::new("of-s3-lease-cfg").unwrap();
        let access = root.path().join("access");
        let secret = root.path().join("secret");
        of_securefs::atomic_write(&access, b"ak", 0o600).unwrap();
        of_securefs::atomic_write(&secret, b"sk", 0o600).unwrap();
        let valid = S3LeaseConfig {
            endpoint: "http://127.0.0.1:9000".to_string(),
            region: "auto".to_string(),
            bucket: "placement".to_string(),
            access_key_file: access,
            secret_key_file: secret,
            timeout: Duration::from_secs(2),
            conditional_writes: true,
            retries: 2,
            prefix: "prod/placement".to_string(),
        };
        valid.validate().unwrap();

        let mut bad = valid.clone();
        bad.endpoint = "http://object-store.example.com".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.prefix = "bad//prefix".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.timeout = Duration::from_millis(10);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn lease_store_args_enforce_backend_and_holder_shape() {
        let mut args = LeaseStoreArgs::new();
        assert!(args
            .consume("--lease-store-fs-root", |_| Ok("/tmp/leases".to_string()))
            .unwrap());
        assert!(args
            .consume("--lease-store-s3-endpoint", |_| Ok(
                "https://s3.example.com".to_string(),
            ))
            .unwrap());
        assert!(args
            .build_config(Some("cell-a".to_string()), None, 5_000)
            .is_err());

        let mut args = LeaseStoreArgs::new();
        args.consume("--lease-store-s3-endpoint", |_| {
            Ok("https://s3.example.com".to_string())
        })
        .unwrap();
        assert!(args
            .build_config(Some("cell-a".to_string()), None, 5_000)
            .is_err());

        let mut args = LeaseStoreArgs::new();
        args.consume("--lease-store-fs-root", |_| Ok("/tmp/leases".to_string()))
            .unwrap();
        assert!(args.build_config(None, None, 5_000).is_err());
        assert!(LeaseStoreArgs::new()
            .build_config(Some("cell-a".to_string()), None, 5_000)
            .is_err());
    }

    #[tokio::test]
    async fn s3_lease_watcher_projects_shared_placement_records() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        fn respond(stream: &mut impl Write, body: &[u8]) {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut content_length = 0usize;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    let header = header.trim();
                    if header.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).unwrap();
                if line.contains("list-type=2") {
                    // Classes are enumerated by delimiter, not by a flat
                    // listing of every object below do/.
                    assert!(line.contains("delimiter=%2F"), "{line}");
                    respond(
                        &mut stream,
                        br#"<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>do/worker-class/</Prefix></CommonPrefixes></ListBucketResult>"#,
                    );
                } else {
                    assert!(line.contains("/b/do/worker-class/placement"), "{line}");
                    respond(&mut stream, br#"{"holder":"cell-a","expires_at_ms":1000}"#);
                }
            }
        });

        let root = of_securefs::ShortRoot::new("of-s3-lease-wire").unwrap();
        let access = root.path().join("access");
        let secret = root.path().join("secret");
        of_securefs::atomic_write(&access, b"ak", 0o600).unwrap();
        of_securefs::atomic_write(&secret, b"sk", 0o600).unwrap();
        let config = S3LeaseConfig {
            endpoint: format!("http://{addr}"),
            region: "auto".to_string(),
            bucket: "b".to_string(),
            access_key_file: access,
            secret_key_file: secret,
            timeout: Duration::from_secs(2),
            conditional_writes: true,
            retries: 1,
            prefix: String::new(),
        };
        let mut watcher = S3LeaseWatcher::new(&config).unwrap();
        let snapshot = watcher.snapshot().await.unwrap();
        assert_eq!(
            snapshot.records.get("worker-class"),
            Some(&LeaseRecordState {
                holder: "cell-a".to_string(),
                expires_at_ms: 1000,
            })
        );
    }

    #[test]
    fn uri_encoding_matches_component_alphabet() {
        let snap = snapshot(&[("class/key x", "local", u64::MAX / 2)]);
        let actor = "a".repeat(64);
        assert!(snap.allows_container(
            &format!("workerd-sess-class%2Fkey%20x-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
    }
}
