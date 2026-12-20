//! RV-R70: `STORAGE_PURGE` cell-op executor — bounded provider-side
//! KV (kvrocks / fs) and R2 (S3 / fs) prefix cleanup.
//!
//! Design: the executor holds DIRECT backend handles built from
//! `[storage_purge]` — the same `[kvrocks]`/`[s3]`/`[kv]`/`[r2]`
//! config shapes the provider binary uses (fields reused verbatim
//! from `of_provider::config`). The alternative (an HTTP hop through
//! the provider's internal binding API) would add an auth+route
//! surface for a purely local cleanup; direct backend access keeps
//! the trust boundary identical to the provider's.
//!
//! Safety invariants:
//! - **identity, never a prefix**: the op payload carries
//!   `{storage, storageId, tenantId}`; the physical prefix is derived
//!   inside the provider backend (`of:kv:{t}:{ns}:*`,
//!   `of/{t}/{bucket}/*`) — a forged payload can never name an
//!   arbitrary prefix. `of_provider::purge::valid_*` rejects empty /
//!   metachar / wrong-kind ids before any command runs.
//! - **bounded passes**: one op = one bounded pass
//!   (`max_items_per_op`, default 2000). `complete:false` tells the
//!   control plane to dispatch the next-generation op — THAT is the
//!   continuation; the executor never runs an unbounded job per op.
//!   `complete:true` is returned only when the backend's own final
//!   pass confirmed zero remaining targets.
//! - **fail closed**: malformed payload, unknown storage kind,
//!   unconfigured backend, or backend error → FAILED with a bounded
//!   fixed-phrase error (never a fake DONE, never a panic).
//! - **dispatch deadline**: an op whose `expires_at` has passed acks
//!   EXPIRED and deletes nothing -- a stale purge must never land on a
//!   resource recreated under the same storageId after the deadline.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::execset::{CellOp, CellOpAck};
use of_provider::error::ProviderError;
use of_provider::kv::kvrocks::KvrocksKvProvider;
use of_provider::purge::PurgeOutcome;
use of_provider::r2::s3::{S3Config, S3R2Provider, SecretString};

/// `[storage_purge]` — executor wiring. Absent ⇒ `storagePurge`
/// capability false and purge ops are never pulled to this cell.
/// Each backend mirrors the provider's own section so an operator
/// configures one source of truth per site.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoragePurgeConfig {
    /// Kvrocks backend (`[storage_purge.kvrocks]`) — same fields as
    /// the provider's `[kvrocks]` (url/urlEnv, timeouts).
    #[serde(default)]
    pub kvrocks: Option<of_provider::config::KvrocksConfig>,
    /// S3 backend (`[storage_purge.s3]`) — same fields as the
    /// provider's `[s3]` (creds via env vars only).
    #[serde(default)]
    pub s3: Option<of_provider::config::S3Config>,
    /// Filesystem KV backend (`[storage_purge.kv]`) — the provider's
    /// standalone data root (`dir` shared with `[kv]`).
    #[serde(default)]
    pub kv: Option<of_provider::config::FsKvConfig>,
    /// Filesystem R2 backend (`[storage_purge.r2]`) — the provider's
    /// standalone data root (`dir` shared with `[r2]`).
    #[serde(default)]
    pub r2: Option<of_provider::config::FsR2Config>,
    /// Filesystem Vectorize backend (`[storage_purge.vectorize]`) — the
    /// provider's index store root (`dir` shared with `[vectorize]`).
    #[serde(default)]
    pub vectorize: Option<of_provider::config::FsVectorizeConfig>,
    /// Entries/objects bound per purge pass (default 2000, ≤10_000).
    /// Continuation is control-plane redispatch, not an in-op loop.
    #[serde(default = "default_max_items_per_op")]
    pub max_items_per_op: usize,
    /// Per-backend-call timeout seconds (default 15).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_max_items_per_op() -> usize {
    2_000
}
fn default_timeout_secs() -> u64 {
    15
}
/// Hard cap on the per-op bound — a config typo must not turn one op
/// into an unbounded keyspace walk.
const MAX_ITEMS_CEILING: usize = 10_000;

/// Strict op payload — the server-side `purgePayloadSchema` mirrored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PurgePayload {
    storage: String,
    storage_id: String,
    tenant_id: String,
}

#[derive(Debug)]
pub enum KvBackend {
    Kvrocks(KvrocksKvProvider),
    Fs(of_provider::kv::fs::FsKvProvider),
}

/// KV1: both KV backends expose the namespace-scoped data-plane
/// surface (provider `KvDataBackend`); the cell ops executor shares
/// this via Arc — one connection, purge + data ops.
#[async_trait::async_trait]
impl of_provider::kv::KvDataBackend for KvBackend {
    async fn data_get(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<Option<of_provider::kv::KvEntry>, of_provider::error::ProviderError> {
        match self {
            KvBackend::Kvrocks(p) => p.data_get(tenant_id, namespace_id, key).await,
            KvBackend::Fs(p) => p.data_get(tenant_id, namespace_id, key).await,
        }
    }
    async fn data_put(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
        value: &[u8],
        options: &of_provider::kv::KvPutOptions,
    ) -> Result<(), of_provider::error::ProviderError> {
        match self {
            KvBackend::Kvrocks(p) => {
                p.data_put(tenant_id, namespace_id, key, value, options)
                    .await
            }
            KvBackend::Fs(p) => {
                p.data_put(tenant_id, namespace_id, key, value, options)
                    .await
            }
        }
    }
    async fn data_delete(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<(), of_provider::error::ProviderError> {
        match self {
            KvBackend::Kvrocks(p) => p.data_delete(tenant_id, namespace_id, key).await,
            KvBackend::Fs(p) => p.data_delete(tenant_id, namespace_id, key).await,
        }
    }
    async fn data_list(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
    ) -> Result<of_provider::kv::KvListPage, of_provider::error::ProviderError> {
        match self {
            KvBackend::Kvrocks(p) => {
                p.data_list(tenant_id, namespace_id, prefix, after, limit)
                    .await
            }
            KvBackend::Fs(p) => {
                p.data_list(tenant_id, namespace_id, prefix, after, limit)
                    .await
            }
        }
    }
}
#[derive(Debug)]
pub enum R2Backend {
    S3(std::sync::Arc<S3R2Provider>),
    Fs(std::sync::Arc<of_provider::r2::fs::FsR2Provider>),
}

impl R2Backend {
    pub fn routed(&self) -> of_provider::r2::mounted::MountedR2 {
        let (backend, max_object_bytes): (std::sync::Arc<dyn of_provider::r2::R2Provider>, u64) =
            match self {
                Self::S3(p) => (p.clone(), p.max_object_bytes()),
                Self::Fs(p) => (p.clone(), p.max_object_bytes()),
            };
        of_provider::r2::mounted::MountedR2::new(backend).with_max_object_bytes(max_object_bytes)
    }
}

/// R2 data ops share this backend (one client, purge + data ops);
/// every method delegates to the provider's validated `R2DataBackend`.
#[async_trait::async_trait]
impl of_provider::r2::R2DataBackend for R2Backend {
    async fn data_head(
        &self,
        tenant_id: &str,
        bucket_id: &str,
        key: &str,
        budget: Duration,
    ) -> Result<Option<of_provider::r2::R2ObjectMetadata>, ProviderError> {
        match self {
            R2Backend::S3(p) => p.data_head(tenant_id, bucket_id, key, budget).await,
            R2Backend::Fs(p) => p.data_head(tenant_id, bucket_id, key, budget).await,
        }
    }
    async fn data_get(
        &self,
        tenant_id: &str,
        bucket_id: &str,
        key: &str,
        max_bytes: u64,
        budget: Duration,
    ) -> Result<of_provider::r2::R2GetResult, ProviderError> {
        match self {
            R2Backend::S3(p) => {
                p.data_get(tenant_id, bucket_id, key, max_bytes, budget)
                    .await
            }
            R2Backend::Fs(p) => {
                p.data_get(tenant_id, bucket_id, key, max_bytes, budget)
                    .await
            }
        }
    }
    async fn data_put(
        &self,
        tenant_id: &str,
        bucket_id: &str,
        key: &str,
        body: &[u8],
        options: &of_provider::r2::R2PutOptions,
        budget: Duration,
    ) -> Result<Option<of_provider::r2::R2ObjectMetadata>, ProviderError> {
        match self {
            R2Backend::S3(p) => {
                p.data_put(tenant_id, bucket_id, key, body, options, budget)
                    .await
            }
            R2Backend::Fs(p) => {
                p.data_put(tenant_id, bucket_id, key, body, options, budget)
                    .await
            }
        }
    }
    async fn data_delete(
        &self,
        tenant_id: &str,
        bucket_id: &str,
        keys: &[String],
        budget: Duration,
    ) -> Result<(), ProviderError> {
        match self {
            R2Backend::S3(p) => p.data_delete(tenant_id, bucket_id, keys, budget).await,
            R2Backend::Fs(p) => p.data_delete(tenant_id, bucket_id, keys, budget).await,
        }
    }
    async fn data_list(
        &self,
        tenant_id: &str,
        bucket_id: &str,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        limit: u16,
        budget: Duration,
    ) -> Result<of_provider::r2::R2ListPage, ProviderError> {
        match self {
            R2Backend::S3(p) => {
                p.data_list(
                    tenant_id, bucket_id, prefix, delimiter, after, limit, budget,
                )
                .await
            }
            R2Backend::Fs(p) => {
                p.data_list(
                    tenant_id, bucket_id, prefix, delimiter, after, limit, budget,
                )
                .await
            }
        }
    }
}

/// Wired backends; `None` fields mean that kind fails closed.
pub struct StoragePurgeExecutor {
    kv: Option<std::sync::Arc<KvBackend>>,
    r2: Option<std::sync::Arc<R2Backend>>,
    vectorize: Option<PathBuf>,
    max_items: usize,
    timeout: Duration,
}

impl StoragePurgeExecutor {
    /// Build all configured backends. Returns Err when the section is
    /// present but nothing usable was configured — the caller logs
    /// the failure and reports `storagePurge:false` (fail closed:
    /// the capability bit must mean "an executor is actually wired",
    /// never "a config section exists").
    pub async fn connect(cfg: &StoragePurgeConfig) -> Result<Self, String> {
        let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
        let mut kv: Option<std::sync::Arc<KvBackend>> = None;
        if let Some(kvc) = &cfg.kvrocks {
            let url = kvc
                .url_env
                .as_deref()
                .and_then(|name| std::env::var(name).ok())
                .or_else(|| kvc.url.clone())
                .ok_or_else(|| "storage_purge.kvrocks url missing (url or urlEnv)".to_string())?;
            let conn_timeout = Duration::from_millis(kvc.connect_timeout_ms.max(1));
            let cmd_timeout = Duration::from_millis(kvc.timeout_ms.max(1));
            let provider = KvrocksKvProvider::connect(&url, conn_timeout, cmd_timeout)
                .await
                .map_err(|e| format!("storage_purge.kvrocks connect failed: {}", e.code()))?;
            kv = Some(std::sync::Arc::new(KvBackend::Kvrocks(provider)));
        } else if let Some(fsc) = &cfg.kv {
            let provider = of_provider::kv::fs::FsKvProvider::new(fsc.dir.clone())
                .map_err(|_| "storage_purge.kv dir is not a usable 0700 directory".to_string())?;
            kv = Some(std::sync::Arc::new(KvBackend::Fs(provider)));
        }
        let mut r2: Option<std::sync::Arc<R2Backend>> = None;
        if let Some(s3c) = &cfg.s3 {
            let access_key = std::env::var(&s3c.access_key_env)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "storage_purge.s3 access key env missing".to_string())?;
            let secret_key = std::env::var(&s3c.secret_key_env)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "storage_purge.s3 secret key env missing".to_string())?;
            let provider = S3R2Provider::new(S3Config {
                endpoint: s3c.endpoint.clone(),
                region: s3c.region.clone(),
                bucket: s3c.bucket.clone(),
                access_key,
                secret_key: SecretString::new(secret_key),
                timeout,
                max_object_bytes: s3c.max_object_bytes,
                conditional_writes: s3c.conditional_writes,
                multipart_ttl_ms: s3c.multipart_ttl_ms,
            })
            .map_err(|_| "storage_purge.s3 client build failed".to_string())?;
            r2 = Some(std::sync::Arc::new(R2Backend::S3(provider.into())));
        } else if let Some(fsc) = &cfg.r2 {
            let provider =
                of_provider::r2::fs::FsR2Provider::new(fsc.dir.clone(), fsc.max_object_bytes)
                    .map_err(|_| {
                        "storage_purge.r2 dir is not a usable 0700 directory".to_string()
                    })?;
            r2 = Some(std::sync::Arc::new(R2Backend::Fs(provider.into())));
        }
        let vectorize = match &cfg.vectorize {
            Some(v) => {
                // Shared with the provider's `[vectorize] dir`, which holds
                // every tenant's `<tenant>/<indexId>.vec.db` including ids,
                // metadata and embeddings. Create it `0700` and verify
                // ownership/type through the same no-follow helper the
                // provider uses; a legacy `0755` root left by an older
                // release is narrowed to `0700`, and a root we cannot make
                // owner-only fails the backend (fail closed) instead of
                // exposing tenant index data to other local principals.
                of_securefs::ensure_private_dir(&v.dir).map_err(|_| {
                    "storage_purge.vectorize dir is not a usable 0700 directory".to_string()
                })?;
                Some(v.dir.clone())
            }
            None => None,
        };
        if kv.is_none() && r2.is_none() && vectorize.is_none() {
            return Err("storage_purge configured with no usable backend".to_string());
        }
        Ok(Self {
            kv,
            r2,
            vectorize,
            max_items: cfg.max_items_per_op.clamp(1, MAX_ITEMS_CEILING),
            timeout,
        })
    }

    /// True when a KV backend (kvrocks or fs) was built — the cell's
    /// `kv` capability claim derives from this (never from config
    /// presence alone).
    pub fn has_kv(&self) -> bool {
        self.kv.is_some()
    }

    /// True when an R2 backend (S3 or fs) was built — the `r2`
    /// capability claim derives from this.
    pub fn has_r2(&self) -> bool {
        self.r2.is_some()
    }

    /// True when a Vectorize index store was wired for purge.
    pub fn has_vectorize(&self) -> bool {
        self.vectorize.is_some()
    }

    /// Shared R2 backend for the data cell-ops executor (`None` → kinds
    /// stay unrouted and expire PENDING; fail closed).
    pub fn r2_backend(&self) -> Option<std::sync::Arc<R2Backend>> {
        self.r2.clone()
    }

    /// KV1: the shared KV backend for the data cell-ops executor —
    /// `None` when no KV backend wired (op kinds stay unrouted, the
    /// ops expire PENDING server-side; fail closed, never faked).
    pub fn kv_backend(&self) -> Option<std::sync::Arc<KvBackend>> {
        self.kv.clone()
    }

    /// Execute one bounded purge pass. DONE with `{complete:false}`
    /// means "deleted up to the bound, more may remain" — the control
    /// plane redispatches; `{complete:true}` is the backend's own
    /// drained-verified verdict. FAILURES never fake completion.
    /// An op past its `expires_at` deadline acks EXPIRED before any
    /// payload or backend work, so a late delivery can never delete a
    /// resource recreated under the same storageId.
    pub async fn execute(&self, op: &CellOp) -> CellOpAck {
        if let Some(deadline) = op.expires_at {
            if crate::execset::now_secs() >= deadline {
                return CellOpAck {
                    bookmark: None,
                    seq: op.seq,
                    status: "EXPIRED",
                    result: None,
                    error: Some("dispatch deadline passed".into()),
                };
            }
        }
        let payload: PurgePayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(_) => return failed(op, "malformed storage purge payload"),
        };
        let outcome = match payload.storage.as_str() {
            "kv" => {
                if !of_provider::purge::valid_kv_purge_id(&payload.storage_id) {
                    return failed(op, "invalid kv storageId");
                }
                match self.kv.as_deref() {
                    Some(KvBackend::Kvrocks(p)) => {
                        p.purge_namespace(&payload.tenant_id, &payload.storage_id, self.max_items)
                            .await
                    }
                    Some(KvBackend::Fs(p)) => {
                        p.purge_namespace(&payload.tenant_id, &payload.storage_id, self.max_items)
                            .await
                    }
                    None => return failed(op, "kv purge backend unconfigured"),
                }
            }
            "r2" => {
                if !of_provider::purge::valid_r2_purge_id(&payload.storage_id) {
                    return failed(op, "invalid r2 storageId");
                }
                match self.r2.as_deref() {
                    Some(R2Backend::S3(p)) => {
                        p.purge_prefix(
                            &payload.tenant_id,
                            &payload.storage_id,
                            self.max_items,
                            self.timeout,
                        )
                        .await
                    }
                    Some(R2Backend::Fs(p)) => {
                        p.purge_prefix(
                            &payload.tenant_id,
                            &payload.storage_id,
                            self.max_items,
                            self.timeout,
                        )
                        .await
                    }
                    None => return failed(op, "r2 purge backend unconfigured"),
                }
            }
            "vectorize" => {
                if !of_provider::purge::valid_purge_tenant(&payload.tenant_id)
                    || !of_provider::purge::valid_purge_target_id(&payload.storage_id)
                {
                    return failed(op, "invalid vectorize identity");
                }
                match self.vectorize.as_deref() {
                    Some(root) => of_provider::vectorize::purge_index_files(
                        root,
                        &payload.tenant_id,
                        &payload.storage_id,
                        self.max_items,
                    ),
                    None => return failed(op, "vectorize purge backend unconfigured"),
                }
            }
            _ => return failed(op, "unknown storage kind"),
        };
        match outcome {
            Ok(PurgeOutcome { deleted, complete }) => CellOpAck {
                bookmark: None,
                seq: op.seq,
                status: "DONE",
                result: Some(serde_json::json!({
                    "complete": complete,
                    "deletedKeys": deleted,
                })),
                error: None,
            },
            Err(e) => failed(op, &format!("purge backend error: {}", e.op_error_text())),
        }
    }
}

fn failed(op: &CellOp, error: &str) -> CellOpAck {
    // Bounded errors — the server persists them on the registry row.
    // Provider errors render as their stable code plus sanitized
    // upstream detail (`ProviderError::op_error_text`); raw backend
    // output never crosses into this string.
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(crate::execset::truncate_utf16(error, 512).0),
    }
}

/// Shareable handle for the ops loop.
pub type SharedStoragePurgeExecutor = Arc<StoragePurgeExecutor>;

#[cfg(test)]
mod tests {
    use super::*;

    fn op(payload: serde_json::Value) -> CellOp {
        CellOp {
            id: "o1".into(),
            seq: 7,
            kind: "STORAGE_PURGE".into(),
            worker_id: String::new(),
            resource_key: "ofkv_t_ns".into(),
            payload,
            tenant_id: None,
            expires_at: None,
        }
    }

    fn fs_executor(root: &std::path::Path) -> StoragePurgeExecutor {
        StoragePurgeExecutor {
            kv: Some(std::sync::Arc::new(KvBackend::Fs(
                of_provider::kv::fs::FsKvProvider::new(root.join("kv")).unwrap(),
            ))),
            r2: Some(std::sync::Arc::new(R2Backend::Fs(
                of_provider::r2::fs::FsR2Provider::new(root.join("r2"), 1024)
                    .unwrap()
                    .into(),
            ))),
            vectorize: Some(root.join("vectorize")),
            max_items: 3,
            timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn malformed_and_unvalidated_payloads_fail_not_execute() {
        let dir = std::env::temp_dir().join(format!("sp-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let exec = fs_executor(&dir);
        // Unknown fields are rejected (deny_unknown_fields).
        let ack = exec
            .execute(&op(serde_json::json!({
                "storage": "kv", "storageId": "ofkv_t_ns", "tenantId": "t", "x": 1
            })))
            .await;
        assert_eq!(ack.status, "FAILED");
        // Empty / metachar / wrong-kind ids all reject before any I/O.
        for id in ["", "ofkv_t_ns:*", "ofkv_", "of-abc", "ofkv_a/b"] {
            let ack = exec
                .execute(&op(serde_json::json!({
                    "storage": "kv", "storageId": id, "tenantId": "t"
                })))
                .await;
            assert_eq!(ack.status, "FAILED", "id {id:?} accepted");
        }
        // Unknown storage kind fails closed.
        let ack = exec
            .execute(&op(serde_json::json!({
                "storage": "s3", "storageId": "ofkv_x", "tenantId": "t"
            })))
            .await;
        assert_eq!(ack.status, "FAILED");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_vectorize_purge_is_scoped_and_complete() {
        let dir = std::env::temp_dir().join(format!("sp-vx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let exec = fs_executor(&dir);
        let indexes = dir.join("vectorize").join("t1");
        of_securefs::ensure_secure_dir(&indexes).unwrap();
        let id = "abcdefghijklmnopqrstuvwxyz";
        for suffix in [".vec.db", ".vec.db-wal", ".vec.db-shm"] {
            std::fs::write(indexes.join(format!("{id}{suffix}")), b"x").unwrap();
        }
        let keep = indexes.join("keep.vec.db");
        std::fs::write(&keep, b"x").unwrap();

        let ack = exec
            .execute(&op(serde_json::json!({
                "storage": "vectorize", "storageId": id, "tenantId": "t1"
            })))
            .await;
        assert_eq!(ack.status, "DONE");
        assert_eq!(ack.result.as_ref().unwrap()["complete"], true);
        assert_eq!(ack.result.as_ref().unwrap()["deletedKeys"], 3);
        assert!(keep.exists());

        let ack = exec
            .execute(&op(serde_json::json!({
                "storage": "vectorize", "storageId": "../x", "tenantId": "t1"
            })))
            .await;
        assert_eq!(ack.status, "FAILED");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #854: an expired purge op must ack EXPIRED and delete
    /// nothing, for every storage kind -- otherwise a late delivery
    /// lands on a resource recreated under the same storageId after
    /// the deadline and deletes the new resource's data as DONE.
    #[tokio::test]
    async fn expired_op_acks_expired_and_deletes_nothing() {
        let dir = std::env::temp_dir().join(format!("sp-expired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let exec = fs_executor(&dir);

        let ns_dir = dir.join("kv").join("t").join("ofkv_t_ns");
        std::fs::create_dir_all(&ns_dir).unwrap();
        let kv_file = ns_dir.join("k0");
        std::fs::write(&kv_file, b"v").unwrap();

        let bucket = dir.join("r2").join("t").join("of-bkt1");
        std::fs::create_dir_all(&bucket).unwrap();
        let r2_object = bucket.join("o0");
        std::fs::write(&r2_object, b"v").unwrap();

        let indexes = dir.join("vectorize").join("t1");
        of_securefs::ensure_secure_dir(&indexes).unwrap();
        let vx_id = "abcdefghijklmnopqrstuvwxyz";
        let vx_file = indexes.join(format!("{vx_id}.vec.db"));
        std::fs::write(&vx_file, b"x").unwrap();

        let expired = |payload: serde_json::Value| {
            let mut o = op(payload);
            o.expires_at = Some(1);
            o
        };
        for payload in [
            serde_json::json!({"storage": "kv", "storageId": "ofkv_t_ns", "tenantId": "t"}),
            serde_json::json!({"storage": "r2", "storageId": "of-bkt1", "tenantId": "t"}),
            serde_json::json!({"storage": "vectorize", "storageId": vx_id, "tenantId": "t1"}),
        ] {
            let ack = exec.execute(&expired(payload)).await;
            assert_eq!(ack.status, "EXPIRED");
            assert_eq!(ack.seq, 7);
            assert_eq!(ack.result, None);
            assert_eq!(ack.error.as_deref(), Some("dispatch deadline passed"));
        }
        assert!(kv_file.exists(), "expired kv purge deleted data");
        assert!(r2_object.exists(), "expired r2 purge deleted data");
        assert!(vx_file.exists(), "expired vectorize purge deleted data");

        // The deadline is checked before payload parsing (same order
        // as the KV/R2/queue executors): an expired op acks EXPIRED
        // even when its payload would not have validated.
        let ack = exec
            .execute(&expired(serde_json::json!({"storage": "kv"})))
            .await;
        assert_eq!(ack.status, "EXPIRED");
        assert!(kv_file.exists(), "expired malformed purge deleted data");

        // A deadline in the future does not block the purge.
        let mut live = op(serde_json::json!({
            "storage": "kv", "storageId": "ofkv_t_ns", "tenantId": "t"
        }));
        live.expires_at = Some(crate::execset::now_secs() + 3600);
        let ack = exec.execute(&live).await;
        assert_eq!(ack.status, "DONE");
        assert!(!kv_file.exists(), "live kv purge did not delete");
        assert!(r2_object.exists(), "kv purge touched the r2 bucket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_kv_purge_is_bounded_then_completes() {
        let dir = std::env::temp_dir().join(format!("sp-kv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let exec = fs_executor(&dir);
        let ns_dir = dir.join("kv").join("t").join("ofkv_t_ns");
        std::fs::create_dir_all(&ns_dir).unwrap();
        for i in 0..5 {
            std::fs::write(ns_dir.join(format!("k{i}")), b"v").unwrap();
        }
        // Sibling namespace `ofkv_t_nsab` must survive — boundary is
        // the segment-encoded directory level.
        let sibling = dir.join("kv").join("t").join("ofkv_t_nsab");
        std::fs::create_dir_all(&sibling).unwrap();
        let keep = sibling.join("k0");
        std::fs::write(&keep, b"v").unwrap();

        let good = serde_json::json!({
            "storage": "kv", "storageId": "ofkv_t_ns", "tenantId": "t"
        });
        // max_items=3 < 5 files — first pass incomplete.
        let ack = exec.execute(&op(good.clone())).await;
        assert_eq!(ack.status, "DONE");
        assert_eq!(ack.result.as_ref().unwrap()["complete"], false);
        assert_eq!(ack.result.as_ref().unwrap()["deletedKeys"], 3);
        // Second pass drains the rest + removes the dir → complete.
        let ack = exec.execute(&op(good)).await;
        assert_eq!(ack.status, "DONE");
        assert_eq!(ack.result.as_ref().unwrap()["complete"], true);
        assert_eq!(ack.result.as_ref().unwrap()["deletedKeys"], 2);
        assert!(!ns_dir.exists());
        assert!(keep.exists(), "sibling prefix was touched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_r2_purge_removes_objects_and_staging() {
        let dir = std::env::temp_dir().join(format!("sp-r2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let exec = fs_executor(&dir);
        let bucket = dir.join("r2").join("t").join("of-bkt1");
        std::fs::create_dir_all(bucket.join(".multipart").join("u1")).unwrap();
        for i in 0..4 {
            std::fs::write(bucket.join(format!("o{i}")), b"v").unwrap();
        }
        // 4 objects + `.multipart` = 5 entries > max_items(3) — the
        // first pass must report incomplete, the second completes.
        let payload = serde_json::json!({
            "storage": "r2", "storageId": "of-bkt1", "tenantId": "t"
        });
        let ack = exec.execute(&op(payload.clone())).await;
        assert_eq!(ack.status, "DONE");
        assert_eq!(ack.result.as_ref().unwrap()["complete"], false);
        let ack = exec.execute(&op(payload)).await;
        assert_eq!(ack.status, "DONE");
        assert_eq!(ack.result.as_ref().unwrap()["complete"], true);
        assert!(!bucket.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vectorize_config(dir: PathBuf) -> StoragePurgeConfig {
        StoragePurgeConfig {
            kvrocks: None,
            s3: None,
            kv: None,
            r2: None,
            vectorize: Some(of_provider::config::FsVectorizeConfig {
                dir,
                max_vectors_per_index: 100,
                max_bytes_per_index: 1024,
            }),
            max_items_per_op: 3,
            timeout_secs: 5,
        }
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// #690: the vectorize root is shared with the provider and holds
    /// every tenant's `<tenant>/<indexId>.vec.db` (ids, metadata and
    /// embeddings). `connect` must create it `0700` instead of inheriting
    /// the process umask, and narrow a legacy `0755` root, so a local
    /// principal cannot traverse to tenant index files.
    #[tokio::test]
    async fn connect_makes_vectorize_root_private_before_use() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("vectorize");
        let exec = StoragePurgeExecutor::connect(&vectorize_config(root.clone()))
            .await
            .unwrap();
        assert!(exec.has_vectorize());
        assert_eq!(mode(&root), 0o700, "new root must be owner-only");
        of_securefs::validate_secure_dir(&root).unwrap();
        drop(exec);

        // A dummy tenant index laid out like an older release's data: the
        // root (and tenant dir) were world-traversable.
        let tenant = root.join("tenant-a");
        std::fs::create_dir(&tenant).unwrap();
        let index = tenant.join("abcdefghijklmnopqrstuvwxyz.vec.db");
        std::fs::write(&index, b"dummy tenant index data").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&tenant, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let exec = StoragePurgeExecutor::connect(&vectorize_config(root.clone()))
            .await
            .unwrap();
        assert!(exec.has_vectorize());
        assert_eq!(mode(&root), 0o700, "legacy loose root must be narrowed");
        of_securefs::validate_secure_dir(&root).unwrap();
        assert_eq!(
            std::fs::read(&index).unwrap(),
            b"dummy tenant index data",
            "connect must not touch tenant data"
        );
    }

    /// #690: a root we cannot make owner-only (a regular file or a
    /// symlink) fails closed before any purge reads or deletes tenant
    /// index files; the configured backend is never claimed.
    #[tokio::test]
    async fn connect_refuses_unusable_vectorize_root() {
        let base = tempfile::tempdir().unwrap();
        let file = base.path().join("vectorize");
        std::fs::write(&file, b"not a directory").unwrap();
        assert!(
            StoragePurgeExecutor::connect(&vectorize_config(file))
                .await
                .is_err(),
            "a non-directory root must fail connect"
        );

        let target = base.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let link = base.path().join("linked");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            StoragePurgeExecutor::connect(&vectorize_config(link))
                .await
                .is_err(),
            "a symlinked root must fail connect"
        );
        assert_eq!(
            mode(&target),
            0o755,
            "connect must not chmod a symlink target"
        );
    }

    /// KV1/Task A5: a kvrocks backend that cannot be dialed makes
    /// `connect` Err — the caller (cell-controller.rs) logs a structured
    /// error and builds NO executor, so `kv`/`storagePurge` capability
    /// is never ACKed. Fail closed, never "configured ⇒ capable".
    #[tokio::test]
    async fn connect_fails_closed_on_unreachable_kvrocks() {
        let cfg = StoragePurgeConfig {
            kvrocks: Some(of_provider::config::KvrocksConfig {
                url: Some("redis://127.0.0.1:1/0".to_string()),
                url_env: None,
                timeout_ms: 100,
                connect_timeout_ms: 100,
                disable_read_retry: false,
                sweep_interval_ms: 0,
                sweep_batch: 1024,
            }),
            s3: None,
            kv: None,
            r2: None,
            vectorize: None,
            max_items_per_op: 100,
            timeout_secs: 1,
        };
        match StoragePurgeExecutor::connect(&cfg).await {
            Err(msg) => assert!(msg.contains("kvrocks"), "error names the backend"),
            Ok(_) => panic!("unreachable kvrocks must fail connect"),
        }
    }
}
