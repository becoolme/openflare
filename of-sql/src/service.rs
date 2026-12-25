//! of-sql service layer (T34): service-to-service auth, config, bounded concurrency and metrics.
//!
//! Auth model: only the provider may call of-sql. Both sides share a 0600 secret file;
//! the client does
//!   `"{ts}|{method}|{path}?{query}|{sha256hex(body)}|{epoch}|{seq}"`
//! HMAC-SHA256 and puts it in `x-of-sql-auth: v1:<ts>:<mac-hex>`.
//! Covering epoch/seq/query keeps a man-in-the-middle from rewriting resultsFormat and
//! dedup semantics; the ts window is +-30s (tolerating clock drift), out-of-window requests are rejected, constant-time comparison.
//! A transfer tenant attribution is appended as a final signed field only when
//! `x-of-d1-tenant` is present, so the quota key cannot be rewritten either.
//! `x-of-epoch`/`x-of-seq` are never read before the signature verifies -- these two values are only
//! trusted after authentication (wire.rs `trusted_ctx_from_headers`).
//!
//! Replay: writes replayed with the same signature inside the window are caught by `_of_dedup`(epoch,seq).
//! Read-only batches are not recorded in the ledger at all (the engine
//! skips the ledger row, the commit and the persist for them), so a read
//! replay simply re-executes against current data. Body length is checked
//! before reading, and oversize is rejected outright -- guards against
//! unauthenticated large bodies eating memory; auth failures count as `outcome="unauthorized"`.

use axum::http::{HeaderMap, Method};
use hmac::{Hmac, KeyInit, Mac};
use of_objstore::ObjectStore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Auth request header.
pub const AUTH_HEADER: &str = "x-of-sql-auth";
/// Auth clock tolerance (seconds) -- +-30s.
pub const AUTH_SKEW_SECS: i64 = 30;

type HmacSha256 = Hmac<Sha256>;

/// Service config (JSON/TOML, deny_unknown_fields).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceConfig {
    /// Database root directory (0700; sha256 shards are derived inside).
    pub db_root: PathBuf,
    /// unix socket: `{unixDir}/of-sql.sock`.
    #[serde(default)]
    pub unix_dir: Option<PathBuf>,
    /// TCP listen `ip:port` (internal network). Exactly one of unixDir and listenTcp must be set.
    #[serde(default)]
    pub listen_tcp: Option<String>,
    /// bookmark HMAC key file (0600, <=4KiB).
    pub bookmark_secret_file: PathBuf,
    /// Service-to-service auth secret file (0600, <=4KiB; the provider holds the same copy).
    pub auth_secret_file: PathBuf,
    /// Internal metrics TCP listen; not public.
    #[serde(default)]
    pub metrics_listen: Option<String>,
    /// Global in-flight concurrency cap (try_acquire, 429 when exceeded).
    #[serde(default = "default_global_concurrency")]
    pub global_concurrency: usize,
    /// Per-request transaction budget (ms).
    #[serde(default = "default_operation_timeout_ms")]
    pub operation_timeout_ms: u64,
    /// Graceful-shutdown drain cap (ms).
    #[serde(default = "default_drain_ms")]
    pub drain_timeout_ms: u64,
    /// Request body cap (bytes) -- checked before reading the body.
    #[serde(default = "default_body_max")]
    pub body_max_bytes: usize,
    /// Wall-clock deadline for reading one request body (ms). A peer that
    /// sends headers and then stalls or drips the body is cut off; the
    /// deadline also bounds pre-auth requests before any writer permit or
    /// database work is taken.
    #[serde(default = "default_body_read_timeout_ms")]
    pub body_read_timeout_ms: u64,
    /// D1 transfer (EXPORT/IMPORT) job deadline (ms). Deliberately generous:
    /// an import executes the whole script in ONE transaction and the SQL
    /// length limit is per-STATEMENT not per-script, so a 200 MiB script of
    /// large INSERT rows legitimately takes minutes. Default 15 min.
    #[serde(default = "default_transfer_deadline_ms")]
    pub transfer_deadline_ms: u64,
    /// D1 transfer byte cap both directions (default 256 MiB, fail closed).
    /// Export generation stops at the cap; import ingress is bounded by it.
    /// Import memory is the script size bounded by this cap -- the documented
    /// trade-off for single-transaction atomicity.
    #[serde(default = "default_transfer_max_bytes")]
    pub transfer_max_bytes: usize,
    /// Spool directory for transfer artifacts. Default: the `transfer-spool`
    /// sibling of dbRoot (same derivation rule as queues/k2 roots). Job state
    /// is memory-only, so the directory is swept at startup.
    #[serde(default)]
    pub transfer_spool_dir: Option<PathBuf>,
    /// T36 section 4: object-store persistence. **Required** (fail closed: missing -> startup
    /// failure). `backend="none"` is allowed only when `allowDevBackend=true` (RV-R72).
    pub persistence: PersistenceConfig,
}

fn default_transfer_deadline_ms() -> u64 {
    15 * 60 * 1000
}

fn default_transfer_max_bytes() -> usize {
    256 * 1024 * 1024
}

/// T36 `[persistence]` (section 4). Key names are camelCase, consistent with ServiceConfig.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistenceConfig {
    /// `fs` (standalone default) | `s3` | `none` (test/dev, WARN).
    pub backend: String,
    /// RV-R72: explicit dev switch. `backend="none"` (no replication, D1 writes only do local
    /// fsync) and non-loopback `http://` s3 endpoints are allowed only when this is true.
    /// Production overlays must not contain this key (checked by `of-k8s-check`).
    #[serde(default)]
    pub allow_dev_backend: bool,
    /// RV-R66: when the `backend="fs"` persistence root and the local `dbRoot` sit on the same
    /// device (same `st_dev`), the "persistence layer" lives and dies with the local db -- D1/Queue
    /// effectively have a single copy. Default false -> startup fails closed
    /// ([`check_fs_durability_distinct`]); only dev/internal-test should explicitly set it to
    /// true to acknowledge "no disaster recovery". Production overlays must not contain it (`of-k8s-check`).
    #[serde(default)]
    pub allow_same_device_durability: bool,
    /// Required for `backend="fs"`.
    #[serde(default)]
    pub fs: Option<FsPersistence>,
    /// Required for `backend="s3"`.
    #[serde(default)]
    pub s3: Option<S3Persistence>,
    /// Lease duration (ms).
    #[serde(default = "default_lease_ms")]
    pub lease_ms: u64,
    /// Clock-skew safety margin (ms): the lease is considered usable only while `expiry-margin > now`
    /// (the same read/write gate, section 4.3).
    #[serde(default = "default_margin_ms")]
    pub clock_skew_margin_ms: u64,
    /// Writer holder identifier; defaults to `hostname:pid:start_nanos`.
    #[serde(default)]
    pub holder: Option<String>,
    /// Run a checkpoint/snapshot every N persisted commits (0 = disabled).
    #[serde(default = "default_ckpt_commits")]
    pub checkpoint_every_commits: u64,
    /// Tombstone/segment retention window (ms); GC runs lazily.
    #[serde(default = "default_retention_ms")]
    pub retention_ms: u64,
    /// Snapshot byte cap (T36b): databases over it recover via the segment chain (cost grows linearly with chain length).
    /// Defaults to the D1 per-database ceiling (10 GiB, `maxPageCount` at 4096-byte pages), so a database
    /// that is legal for D1 can always checkpoint. Both backends stream the upload (fs copy, S3 multipart)
    /// and the S3 download is bounded per read plus by a size-scaled overall deadline rather than one
    /// per-request timeout, so the cap bounds stored bytes and throughput, not process memory.
    #[serde(default = "default_snapshot_max_bytes")]
    pub snapshot_max_bytes: u64,
    /// Per-database byte budget for retained baseline snapshots (Time Travel
    /// included). GC drops the oldest eligible baselines first; 0 = unlimited.
    /// Defaults to 4 GiB; the current manifest baseline is never dropped.
    #[serde(default = "default_retained_snapshot_max_bytes")]
    pub retained_snapshot_max_bytes: u64,
    /// MIG-9: total startup self-check retry budget (ms). A transiently not-ready peer (R2/DNS/
    /// slow network start) backs off exponentially within the budget; if it still fails when the budget is spent -> the process exits non-zero.
    /// Auth-class/non-retryable errors are not governed by the budget and fail closed immediately.
    /// Must be < the K8s startupProbe periodSeconds x failureThreshold.
    #[serde(default = "default_self_check_budget_ms")]
    pub self_check_budget_ms: u64,
    /// MIG-9: first backoff (ms).
    #[serde(default = "default_self_check_initial_backoff_ms")]
    pub self_check_initial_backoff_ms: u64,
    /// MIG-9: backoff cap (ms); grows x2 up to this ceiling.
    #[serde(default = "default_self_check_max_backoff_ms")]
    pub self_check_max_backoff_ms: u64,
    /// Time Travel retention window (ms): snapshots/segments inside the window are kept and the
    /// commit timeline resolves restore targets. 0 = disabled (bounded two-snapshot GC only).
    #[serde(default)]
    pub time_travel_retention_ms: u64,
}

impl PersistenceConfig {
    /// Fail-closed persistence validation, shared by the writer (`serve`) and the read-only
    /// follower (`follower`) so both reject the same misconfiguration.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self.backend.as_str() {
            "none" => {
                if !self.allow_dev_backend {
                    return Err(
                        "persistence.backend=none requires persistence.allowDevBackend=true (dev only)",
                    );
                }
            }
            "fs" => {
                if self.fs.is_none() {
                    return Err("persistence.fs.root required");
                }
            }
            "s3" => {
                let Some(s3) = &self.s3 else {
                    return Err("persistence.s3 required");
                };
                if s3.endpoint.is_empty() || s3.bucket.is_empty() || s3.region.is_empty() {
                    return Err("persistence.s3 endpoint/bucket/region");
                }
                // RV-R72: endpoint parse validation (https; http only for loopback/dev).
                if of_objstore::endpoint::validate_object_store_endpoint(
                    &s3.endpoint,
                    self.allow_dev_backend,
                )
                .is_err()
                {
                    return Err("persistence.s3.endpoint must be https (http only loopback, <svc>.<ns>.svc:port, or allowDevBackend)");
                }
                // T36b: S3 uploads stream through multipart with bounded memory
                // (see of-objstore), so there is no backend-specific byte cap here;
                // `snapshotMaxBytes` alone bounds what is checkpointed.
            }
            _ => return Err("persistence.backend must be fs|s3|none"),
        }
        if self.lease_ms <= self.clock_skew_margin_ms * 4 {
            // margin must be much smaller than lease (default 500ms vs 15s).
            return Err("persistence.leaseMs too small vs clockSkewMarginMs");
        }
        // MIG-9: self-check retry parameter bounds -- budget/backoff must be positive and self-consistent;
        // the budget is capped at 10 minutes (anything longer should rely on the pod restart policy, not
        // a single startup self-check).
        if self.self_check_initial_backoff_ms == 0 || self.self_check_max_backoff_ms == 0 {
            return Err("persistence.selfCheck* backoff must be > 0");
        }
        if self.self_check_max_backoff_ms < self.self_check_initial_backoff_ms {
            return Err("persistence.selfCheckMaxBackoffMs < selfCheckInitialBackoffMs");
        }
        if self.self_check_budget_ms == 0 || self.self_check_budget_ms > 600_000 {
            return Err("persistence.selfCheckBudgetMs out of range (0, 600000]");
        }
        if self.time_travel_retention_ms > 366 * 24 * 60 * 60 * 1000 {
            return Err("persistence.timeTravelRetentionMs out of range (<= 366 days)");
        }
        Ok(())
    }

    /// Build the persister config shared by `serve`. `holder` defaults to `host:pid:start_nanos`.
    pub fn persist_config(&self) -> crate::persist::PersistConfig {
        let holder = self.holder.clone().unwrap_or_else(|| {
            let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "of-sql".into());
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!("{host}:{}:{nanos}", std::process::id())
        });
        crate::persist::PersistConfig {
            lease_ms: self.lease_ms,
            clock_skew_margin_ms: self.clock_skew_margin_ms,
            holder,
            checkpoint_every_commits: self.checkpoint_every_commits,
            retention_ms: self.retention_ms,
            snapshot_max_bytes: self.snapshot_max_bytes,
        }
    }
}

/// Fingerprint the shared D1 persistence location for cell capability reporting.
///
/// Only S3 persistence can be shared between independent cells. The hash input
/// is the normalized endpoint, bucket and prefix - never credential files,
/// signing regions or URL userinfo - so two writers pointing at the same object
/// store report the same opaque value while `fs`/`none` report none.
pub fn persistence_store_fingerprint(p: &PersistenceConfig) -> Option<String> {
    if p.backend != "s3" {
        return None;
    }
    let s3 = p.s3.as_ref()?;
    of_objstore::store_fingerprint::s3_store_fingerprint(&s3.endpoint, &s3.bucket, &s3.prefix)
}

/// Open the object store described by `[persistence]`.
///
/// `backend="none"` -> `Ok(None)` (local-only test/dev; the caller decides whether to warn).
/// Credentials are loaded from 0600 files and never logged.
pub fn open_object_store(p: &PersistenceConfig) -> Result<Option<Arc<dyn ObjectStore>>, String> {
    Ok(Some(match p.backend.as_str() {
        "none" => return Ok(None),
        "fs" => {
            let fs = p.fs.as_ref().ok_or("persistence.fs missing")?;
            let root = fs.root.clone();
            match of_objstore::FsStore::new(root.clone()) {
                Ok(s) => {
                    tracing::info!(root = %root.display(), "persistence backend = fs");
                    Arc::new(s)
                }
                Err(e) => return Err(format!("fs store init: {e}")),
            }
        }
        "s3" => {
            let s3 = p.s3.as_ref().ok_or("persistence.s3 missing")?;
            let access =
                load_secret_0600(&s3.access_key_file, of_securefs::SecretPurpose::Credential)
                    .map_err(|e| format!("s3 access key file: {e}"))?;
            let secret =
                load_secret_0600(&s3.secret_key_file, of_securefs::SecretPurpose::Credential)
                    .map_err(|e| format!("s3 secret key file: {e}"))?;
            let cfg = of_objstore::S3StoreConfig {
                endpoint: s3.endpoint.clone(),
                region: s3.region.clone(),
                bucket: s3.bucket.clone(),
                access_key: String::from_utf8_lossy(&access).trim().to_string(),
                secret_key: of_objstore::sigv4::SecretString::new(
                    String::from_utf8_lossy(&secret).trim().to_string(),
                ),
                timeout: std::time::Duration::from_millis(s3.timeout_ms),
                conditional_writes: s3.conditional_writes,
                retries: 2,
                prefix: s3.prefix.clone(),
            };
            match of_objstore::S3Store::new(cfg) {
                Ok(s) => {
                    tracing::info!(endpoint = %s3.endpoint, bucket = %s3.bucket, "persistence backend = s3");
                    Arc::new(s)
                }
                Err(e) => return Err(format!("s3 store init: {e}")),
            }
        }
        other => return Err(format!("persistence.backend {other}")),
    }))
}

/// RV-R66: typed startup error for a same-device persistence layer (fail closed).
#[derive(Debug, PartialEq, Eq)]
pub enum DurabilityError {
    /// persistence root and dbRoot are on the same `st_dev`: no independent copy.
    SameDevice {
        db_root: PathBuf,
        persist_root: PathBuf,
    },
    /// Cannot determine the device of the two paths (stat failed) -- refuse, since independence cannot be proven.
    Unverifiable(String),
}

impl std::fmt::Display for DurabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SameDevice {
                db_root,
                persist_root,
            } => write!(
                f,
                "OF_SQL_DURABILITY_SAME_DEVICE: persistence fs root {} shares a device with dbRoot {} \
                 (single copy; use backend=\"s3\", or set persistence.allowSameDeviceDurability=true for dev only)",
                persist_root.display(),
                db_root.display()
            ),
            Self::Unverifiable(m) => write!(f, "OF_SQL_DURABILITY_UNVERIFIABLE: {m}"),
        }
    }
}

impl std::error::Error for DurabilityError {}

/// Nearest existing ancestor (including itself) -- the root directory may not have been created yet.
fn nearest_existing(p: &std::path::Path) -> Option<PathBuf> {
    let mut cur = Some(p);
    while let Some(c) = cur {
        if c.exists() {
            return Some(c.to_path_buf());
        }
        cur = c.parent();
    }
    None
}

/// RV-R66: the `fs` persistence layer must be on a different device from the local db, unless an explicit dev exemption applies.
/// When the exemption applies, returns `Ok(true)` (the caller must warn "no disaster recovery"); for an independent device
/// `Ok(false)`. If the device cannot be determined -> `Err` (fail closed, not treated as independent).
#[cfg(unix)]
pub fn check_fs_durability_distinct(
    db_root: &std::path::Path,
    persist_root: &std::path::Path,
    allow_same_device: bool,
) -> Result<bool, DurabilityError> {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &std::path::Path| -> Result<u64, DurabilityError> {
        let anc = nearest_existing(p)
            .ok_or_else(|| DurabilityError::Unverifiable("no existing ancestor".into()))?;
        std::fs::metadata(&anc)
            .map(|m| m.dev())
            .map_err(|e| DurabilityError::Unverifiable(format!("stat: {e}")))
    };
    let (a, b) = (dev(db_root)?, dev(persist_root)?);
    if a != b {
        return Ok(false);
    }
    if allow_same_device {
        return Ok(true);
    }
    Err(DurabilityError::SameDevice {
        db_root: db_root.to_path_buf(),
        persist_root: persist_root.to_path_buf(),
    })
}

/// `[persistence.fs]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FsPersistence {
    /// Object root directory (a separate volume is recommended).
    pub root: PathBuf,
}

/// `[persistence.s3]`. Credentials come from 0600 files (secrets are never inlined).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct S3Persistence {
    /// Base endpoint `https://host[:port]` (path-style).
    pub endpoint: String,
    /// Signing region.
    pub region: String,
    /// Physical bucket.
    pub bucket: String,
    /// access key file (0600).
    pub access_key_file: PathBuf,
    /// secret key file (0600).
    pub secret_key_file: PathBuf,
    /// Whether the backend supports S3 conditional writes (If-Match/If-None-Match). false -> CAS
    /// fails closed (section 12 unconfirmed item: R2/MinIO compatibility must be verified on real hardware).
    #[serde(default = "default_conditional_writes")]
    pub conditional_writes: bool,
    /// Request timeout (ms). Streaming snapshot downloads apply it per read
    /// (an idle timeout) and use a size-scaled overall deadline, so a large
    /// restore may take longer overall; multipart completion uses a longer
    /// multiple of it to finalize large objects.
    #[serde(default = "default_s3_timeout_ms")]
    pub timeout_ms: u64,
    /// Object key prefix (isolation when multiple deployments share a bucket).
    #[serde(default)]
    pub prefix: String,
}

fn default_lease_ms() -> u64 {
    15_000
}
fn default_margin_ms() -> u64 {
    500
}
/// T36b snapshot cap default: the D1 per-database ceiling (10 GiB at 4096-byte
/// pages). Both backends stream snapshot uploads, so the cap is a policy limit
/// rather than a memory bound; a cap below a database's real size would silently
/// stop it from ever checkpointing.
fn default_snapshot_max_bytes() -> u64 {
    10 * 1024 * 1024 * 1024
}
fn default_retained_snapshot_max_bytes() -> u64 {
    crate::persist::DEFAULT_RETAINED_SNAPSHOT_MAX_BYTES
}
fn default_ckpt_commits() -> u64 {
    64
}
fn default_retention_ms() -> u64 {
    86_400_000
}
fn default_conditional_writes() -> bool {
    true
}
fn default_s3_timeout_ms() -> u64 {
    10_000
}
fn default_self_check_budget_ms() -> u64 {
    60_000
}
fn default_self_check_initial_backoff_ms() -> u64 {
    500
}
fn default_self_check_max_backoff_ms() -> u64 {
    8_000
}

fn default_global_concurrency() -> usize {
    64
}
fn default_operation_timeout_ms() -> u64 {
    5_000
}
fn default_drain_ms() -> u64 {
    30_000
}
fn default_body_max() -> usize {
    // Covers the largest legal wire body across all resource surfaces:
    // K2 produce = hex(5MB batch) + headers + envelope ~10.5MB (D1 SQL text is
    // separately bounded by SQLITE_LIMIT_SQL_LENGTH, queue by QUEUE_BODY_MAX).
    12 * 1024 * 1024
}
fn default_body_read_timeout_ms() -> u64 {
    crate::wire::DEFAULT_BODY_READ_TIMEOUT.as_millis() as u64
}

impl ServiceConfig {
    /// fail-closed validation.
    pub fn validate(&self) -> Result<(), &'static str> {
        match (self.unix_dir.is_some(), self.listen_tcp.is_some()) {
            (true, false) | (false, true) => {}
            _ => return Err("unixDir|listenTcp: exactly one required"),
        }
        if self.global_concurrency == 0 || self.operation_timeout_ms == 0 {
            return Err("concurrency|timeout");
        }
        if self.body_max_bytes == 0 || self.body_max_bytes > 64 * 1024 * 1024 {
            return Err("bodyMaxBytes");
        }
        if self.body_read_timeout_ms < 100 || self.body_read_timeout_ms > 300_000 {
            return Err("bodyReadTimeoutMs");
        }
        if !(10_000..=3_600_000).contains(&self.transfer_deadline_ms) {
            return Err("transferDeadlineMs");
        }
        if self.transfer_max_bytes < 1024 * 1024 || self.transfer_max_bytes > 1024 * 1024 * 1024 {
            return Err("transferMaxBytes");
        }
        if let Some(addr) = &self.listen_tcp {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                return Err("listenTcp");
            }
        }
        if let Some(addr) = &self.metrics_listen {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                return Err("metricsListen");
            }
        }
        // T36 persistence validation (fail closed).
        self.persistence.validate()
    }
}

/// Load a 0600 secret file (RV-R72: delegates to `of_securefs::load_service_secret`,
/// shared by all three binaries with the same normalization: strip only one trailing newline, reject internal whitespace, minimum length,
/// reject placeholder values). Never prints the content.
pub fn load_secret_0600(
    path: &std::path::Path,
    purpose: of_securefs::SecretPurpose,
) -> io::Result<of_securefs::Zeroizing<Vec<u8>>> {
    Ok(of_securefs::load_service_secret(path, purpose)?.into_bytes())
}

/// Signed token, shared both ways: the provider calls [`ServiceAuth::sign`], of-sql
/// calls [`ServiceAuth::verify`].
#[derive(Clone)]
pub struct ServiceAuth {
    secret: of_securefs::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ServiceAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAuth").finish_non_exhaustive()
    }
}

fn mac(secret: &[u8], msg: &str) -> [u8; 32] {
    let mut h = <HmacSha256 as KeyInit>::new_from_slice(secret).expect("hmac any len");
    h.update(msg.as_bytes());
    h.finalize().into_bytes().into()
}

fn body_sha_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

impl ServiceAuth {
    pub fn new(secret: impl Into<of_securefs::Zeroizing<Vec<u8>>>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    /// The signed message (epoch/seq default to `-`). A tenant attribution
    /// is appended only when the caller actually sends that header, keeping
    /// the legacy signed surface byte-compatible for every non-transfer route.
    fn message(
        ts: i64,
        method: &str,
        path_query: &str,
        body_sha256_hex: &str,
        epoch: &str,
        seq: &str,
        tenant: Option<&str>,
    ) -> String {
        let base = format!("{ts}|{method}|{path_query}|{body_sha256_hex}|{epoch}|{seq}");
        match tenant {
            Some(t) => format!("{base}|{t}"),
            None => base,
        }
    }

    /// Client signing: `v1:<ts>:<mac64>`. `epoch`/`seq` are the header values about to be sent
    /// (or None) and must match what is actually sent -- the signature covers them.
    pub fn sign(
        &self,
        method: &str,
        path_query: &str,
        body: &[u8],
        epoch: Option<u64>,
        seq: Option<u64>,
    ) -> String {
        self.sign_with_tenant(method, path_query, body, epoch, seq, None)
    }

    /// Client signing with a tenant attribution header. The tenant is part
    /// of the MAC, so a proxy cannot retarget a transfer job to another
    /// tenant's quota without invalidating the request.
    pub fn sign_with_tenant(
        &self,
        method: &str,
        path_query: &str,
        body: &[u8],
        epoch: Option<u64>,
        seq: Option<u64>,
        tenant: Option<&str>,
    ) -> String {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let e = epoch.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let s = seq.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let m = mac(
            &self.secret,
            &Self::message(ts, method, path_query, &body_sha_hex(body), &e, &s, tenant),
        );
        format!("v1:{ts}:{}", hex::encode(m))
    }

    /// Server-side verification: any mismatch in format/clock/HMAC -> false (fail closed).
    /// `epoch`/`seq` take the raw header values (missing -> "-"); the caller parses them after the signature.
    pub fn verify(
        &self,
        headers: &HeaderMap,
        method: &Method,
        path_query: &str,
        body: &[u8],
    ) -> bool {
        self.verify_body_sha256_hex(headers, method, path_query, &body_sha_hex(body))
    }

    /// Verification for callers that streamed the body to disk instead of
    /// buffering it: identical to [`Self::verify`] but keyed on the
    /// pre-computed lowercase hex SHA-256 of the body
    /// (`hex::encode(sha256(body))`), so the full body is never held in memory.
    pub fn verify_body_sha256_hex(
        &self,
        headers: &HeaderMap,
        method: &Method,
        path_query: &str,
        body_sha256_hex: &str,
    ) -> bool {
        let Some(v) = headers.get(AUTH_HEADER).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let mut it = v.splitn(3, ':');
        let (Some("v1"), Some(ts_s), Some(mac_hex)) = (it.next(), it.next(), it.next()) else {
            return false;
        };
        let Ok(ts) = ts_s.parse::<i64>() else {
            return false;
        };
        let Ok(expected) = hex::decode(mac_hex) else {
            return false;
        };
        if expected.len() != 32 {
            return false;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if (now - ts).abs() > AUTH_SKEW_SECS {
            return false;
        }
        let epoch = headers
            .get(crate::wire::EPOCH_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-");
        let seq = headers
            .get(crate::wire::SEQ_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-");
        let tenant = headers
            .get(crate::wire::TRANSFER_TENANT_HEADER)
            .and_then(|v| v.to_str().ok());
        let actual = mac(
            &self.secret,
            &Self::message(
                ts,
                method.as_str(),
                path_query,
                body_sha256_hex,
                epoch,
                seq,
                tenant,
            ),
        );
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

/// Bounded databaseId -> metrics label: <=256 active ids, the rest are folded into
/// `_overflow` (workers-runtime-metrics.md cardinality rule; invalid values become `_unknown`).
#[derive(Default)]
pub struct DbLabels {
    seen: Mutex<std::collections::HashSet<String>>,
}

impl DbLabels {
    const CAP: usize = 256;

    pub fn label(&self, database_id: &str) -> String {
        let valid = database_id.len() == 26
            && database_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !valid {
            return "_unknown".to_string();
        }
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.contains(database_id) || seen.len() < Self::CAP {
            seen.insert(database_id.to_string());
            return database_id.to_string();
        }
        "_overflow".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3_config(extra: &str) -> PersistenceConfig {
        serde_json::from_str(&format!(
            r#"{{
                "backend": "s3",
                "s3": {{
                    "endpoint": "https://s3.example.com",
                    "region": "auto",
                    "bucket": "of",
                    "accessKeyFile": "/etc/of/ak",
                    "secretKeyFile": "/etc/of/sk"
                }}{extra}
            }}"#
        ))
        .unwrap()
    }

    #[test]
    fn persistence_store_fingerprint_matches_shared_s3_locations() {
        let mut a = s3_config("");
        a.s3.as_mut().unwrap().prefix = "/team/".into();
        a.s3.as_mut().unwrap().endpoint = "https://user:secret@S3.internal:443/team/".into();
        let mut b = s3_config("");
        b.s3.as_mut().unwrap().prefix = "team".into();
        b.s3.as_mut().unwrap().endpoint = "https://s3.internal/team?x=secret#frag".into();
        b.s3.as_mut().unwrap().access_key_file = "/rotated/access-key".into();
        b.s3.as_mut().unwrap().secret_key_file = "/rotated/secret-key".into();
        b.s3.as_mut().unwrap().region = "rotated-signing-region".into();

        let fa = persistence_store_fingerprint(&a).expect("s3 fingerprint");
        let fb = persistence_store_fingerprint(&b).expect("s3 fingerprint");
        assert_eq!(fa, fb);
        assert_eq!(fa.len(), 64);
        assert!(fa
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn persistence_store_fingerprint_changes_with_bucket_or_prefix() {
        let mut base = s3_config("");
        base.s3.as_mut().unwrap().prefix = "team-a".into();
        let mut other_bucket = base.clone();
        other_bucket.s3.as_mut().unwrap().bucket = "of-other".into();
        let mut other_prefix = base.clone();
        other_prefix.s3.as_mut().unwrap().prefix = "team-b".into();

        let base = persistence_store_fingerprint(&base).expect("base fingerprint");
        assert_ne!(
            base,
            persistence_store_fingerprint(&other_bucket).expect("bucket fingerprint")
        );
        assert_ne!(
            base,
            persistence_store_fingerprint(&other_prefix).expect("prefix fingerprint")
        );
    }

    #[test]
    fn persistence_store_fingerprint_is_absent_for_fs_or_none() {
        let fs: PersistenceConfig = serde_json::from_value(serde_json::json!({
            "backend": "fs",
            "fs": {"root": "/tmp/persistence"}
        }))
        .unwrap();
        let none: PersistenceConfig = serde_json::from_value(serde_json::json!({
            "backend": "none",
            "allowDevBackend": true
        }))
        .unwrap();
        assert_eq!(persistence_store_fingerprint(&fs), None);
        assert_eq!(persistence_store_fingerprint(&none), None);
    }

    /// The S3 snapshot path streams through multipart, so the cap is no longer
    /// bound to the old 256 MiB in-memory limit: the default covers the whole
    /// 10 GiB D1 database ceiling and larger explicit caps are accepted.
    #[test]
    fn s3_snapshot_cap_is_not_memory_bound() {
        let default_cfg = s3_config("");
        assert_eq!(default_cfg.snapshot_max_bytes, 10 * 1024 * 1024 * 1024);
        assert!(default_cfg.validate().is_ok());

        let larger = s3_config(r#", "snapshotMaxBytes": 21474836480"#);
        assert_eq!(larger.snapshot_max_bytes, 20 * 1024 * 1024 * 1024);
        assert!(
            larger.validate().is_ok(),
            "caps above the old 256 MiB ceiling must validate"
        );
    }
}
