//! `CONTAINER_VOLUME_BACKUP` cell ops — controller half.
//!
//! The control plane mints one op per backup (`resourceKey = volumeId`).
//! The controller never touches Docker or the volume: it hands the request
//! to the co-located `of-container-runner` through
//! `<standalone.dir>/volume-backups/` and uploads what the runner produced.
//!
//! Per op, driven from the generic cell-ops loop (`wfops_tick`) and never
//! blocking it:
//!
//! 1. validate the payload and write `<opId>.request.json` (0600, atomic,
//!    once) with a runner deadline that leaves time for the upload;
//! 2. `Defer` until the runner writes `<opId>.result.json`;
//! 3. `FAILED` result → `FAILED` ack (`"<code>: <message>"`);
//!    `DONE` result → spawn the upload and `Defer` until it finishes:
//!    re-hash the spool file (must match the runner's bytes/sha256),
//!    `start` a multipart upload on the plane, `PUT` each part to the
//!    short-lived presigned URL the plane returns for it, `complete` with
//!    the ETags, `abort` on any failure;
//! 4. return the terminal ack; the loop journals it in the executed set
//!    before posting, then the op's files are removed. The outcome itself
//!    stays available for redelivery until the ack lands or the op expires.
//!
//! S3 credentials never reach the cell: the plane signs one part URL at a
//! time. Presigned URLs are bearer secrets — they never appear in logs or
//! error strings ([`redact`], `reqwest::Error::without_url`).
//!
//! A controller restart loses an in-flight upload; the op is re-pulled and
//! the upload restarts from `start` (the plane replaces the earlier
//! multipart upload for the op).

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::execset::{truncate_utf16, CellOp, CellOpAck};

pub const VOLUME_BACKUP_KIND: &str = "CONTAINER_VOLUME_BACKUP";

/// Shared with `of-container-runner` (`standalone::volume_backup`).
pub const DIR: &str = "volume-backups";
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const SPOOL_SUFFIX: &str = ".tar.zst.age";

pub const E_INVALID: &str = "E_VOLUME_BACKUP_INVALID";
pub const E_UPLOAD: &str = "E_VOLUME_BACKUP_UPLOAD";
pub const E_INTEGRITY: &str = "E_VOLUME_BACKUP_INTEGRITY";
pub const E_RUNNER: &str = "E_VOLUME_BACKUP_RUNNER";

/// S3 minimum part size (every part but the last).
pub const MIN_PART_BYTES: u64 = 5 * 1024 * 1024;
/// Parts are read into memory before the `PUT` (a fixed Content-Length is
/// what presigned S3 PUTs accept), so they stay bounded.
pub const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;
/// S3 part-number ceiling.
pub const MAX_PARTS: u64 = 10_000;
/// Concurrent uploads per cell.
pub const MAX_UPLOADS: usize = 2;
/// Attempts per part (each with a freshly presigned URL).
const PART_ATTEMPTS: u32 = 3;
const MAX_ERROR_CHARS: usize = 2 * 1024;
/// Runner result files are small JSON proofs; cap the read before
/// parsing so a buggy runner generation writing an oversized
/// `<opId>.result.json` (its message field is unbounded) cannot turn
/// op polling into unbounded memory use — mirrors
/// `volume_restore.rs`.
const MAX_RESULT_BYTES: u64 = 64 * 1024;

pub fn is_volume_backup_kind(kind: &str) -> bool {
    kind == VOLUME_BACKUP_KIND
}

/// Op payload as minted by the control plane. No credentials, no URLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupPayload {
    pub backup_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub mount_path: String,
    pub stop_container: bool,
    pub recipients: Vec<String>,
    pub compression: String,
    pub part_size_bytes: u64,
}

/// `<opId>.request.json` — the runner's input (`BackupRequest` there).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerRequest {
    pub op_id: String,
    pub backup_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub mount_path: String,
    pub stop_container: bool,
    pub recipients: Vec<String>,
    pub compression: String,
    pub deadline_unix_ms: u64,
}

/// `<opId>.result.json` — the runner's output (`BackupResult` there).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerResult {
    pub op_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub stopped_container: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// `[A-Za-z0-9_.-]{1,128}` without a leading dot (same rule as the runner).
pub fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BackupPayload {
    pub fn validate(&self, op: &CellOp) -> Result<(), String> {
        if !safe_id(&op.id) {
            return Err("invalid op id".into());
        }
        for (label, value) in [
            ("backupId", &self.backup_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
            ("volumeId", &self.volume_id),
        ] {
            if !safe_id(value) {
                return Err(format!("invalid {label}"));
            }
        }
        if op.resource_key != self.volume_id {
            return Err("resourceKey does not match volumeId".into());
        }
        if !self.mount_path.starts_with('/')
            || self.mount_path.len() > 4096
            || self.mount_path.contains('\0')
            || self.mount_path.split('/').any(|p| p == "..")
        {
            return Err("invalid mountPath".into());
        }
        if self.compression != "zstd" {
            return Err("unsupported compression".into());
        }
        // Full x25519 parsing happens in the runner; refuse the obvious
        // here so a bad op fails fast.
        if self.recipients.is_empty()
            || self.recipients.len() > 32
            || self
                .recipients
                .iter()
                .any(|r| !r.starts_with("age1") || r.len() > 128)
        {
            return Err("recipients must be age x25519 recipients".into());
        }
        if !(MIN_PART_BYTES..=MAX_PART_BYTES).contains(&self.part_size_bytes) {
            return Err(format!(
                "partSizeBytes must be within {MIN_PART_BYTES}..={MAX_PART_BYTES}"
            ));
        }
        Ok(())
    }
}

/// Runner deadline for an op expiring at `expires_ms`: a quarter of the
/// remaining time (at most one hour) is kept for the upload.
pub fn runner_deadline_ms(now_ms: u64, expires_ms: u64) -> u64 {
    let left = expires_ms.saturating_sub(now_ms);
    let reserve = (left / 4).min(3600 * 1000);
    expires_ms - reserve
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Strip query and fragment (where presigned signatures live) for display.
pub fn redact(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            parsed.set_query(None);
            parsed.set_fragment(None);
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.to_string()
        }
        Err(_) => "<invalid url>".into(),
    }
}

/// A presigned part URL. `Debug`/`Display` never show the signature.
#[derive(Clone)]
pub struct PresignedUrl(reqwest::Url);

impl std::fmt::Debug for PresignedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PresignedUrl({})", redact(self.0.as_str()))
    }
}

impl std::fmt::Display for PresignedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&redact(self.0.as_str()))
    }
}

/// Transport error text without the request URL.
fn transport(context: &str, error: reqwest::Error) -> String {
    format!("{context}: {}", error.without_url())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CompletedPart {
    pub n: u32,
    pub etag: String,
}

/// Control-plane side of the upload: cell-token authenticated, op-scoped.
pub struct BackupPlane {
    base: String,
    token: SharedTokenProvider,
    http: reqwest::Client,
    s3: reqwest::Client,
}

impl BackupPlane {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
        part_timeout: Duration,
    ) -> Result<Self, String> {
        let base = reqwest::Url::parse(base_url).map_err(|e| format!("backup plane base: {e}"))?;
        if !safe_id(cell_id) {
            return Err("backup plane cell id is invalid".into());
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("backup plane http client: {e}"))?;
        let s3 = reqwest::Client::builder()
            .timeout(part_timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("backup s3 http client: {e}"))?;
        Ok(Self {
            base: format!(
                "{}/api/internal/clusters/{cell_id}/of/volume-backups",
                base.as_str().trim_end_matches('/')
            ),
            token: token.into_token_provider(),
            http,
            s3,
        })
    }

    async fn post(
        &self,
        op_id: &str,
        action: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let resp = self
            .http
            .post(format!("{}/{op_id}/{action}", self.base))
            .bearer_auth(self.token.token())
            .json(&body)
            .send()
            .await
            .map_err(|e| transport(action, e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("{action} rejected: HTTP {}", status.as_u16()));
        }
        let bytes = resp.bytes().await.map_err(|e| transport(action, e))?;
        if bytes.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| format!("{action}: non-JSON response"))?;
        // `{data: {...}}` envelope, or a bare object.
        Ok(match value.get("data") {
            Some(data) if data.is_object() => data.clone(),
            _ => value,
        })
    }

    pub async fn start(
        &self,
        op_id: &str,
        bytes: u64,
        sha256: &str,
        parts: u32,
    ) -> Result<String, String> {
        let data = self
            .post(op_id, "start", start_body(bytes, sha256, parts))
            .await?;
        data.get("objectKey")
            .and_then(|v| v.as_str())
            .filter(|k| !k.is_empty())
            .map(str::to_string)
            .ok_or_else(|| "start: response has no objectKey".into())
    }

    pub async fn part_url(&self, op_id: &str, n: u32) -> Result<PresignedUrl, String> {
        let data = self
            .post(op_id, &format!("parts/{n}"), serde_json::json!({}))
            .await?;
        let raw = data
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or("part: response has no url")?;
        let url = reqwest::Url::parse(raw).map_err(|_| "part: invalid url".to_string())?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err("part: url must be http(s)".into());
        }
        Ok(PresignedUrl(url))
    }

    /// `PUT` one part to its presigned URL; returns the ETag (quotes kept,
    /// as S3 expects them back). The body is a `Bytes`: a retry passes a
    /// cheap refcount clone, never a second full copy of a ≤256 MiB part.
    pub async fn put_part(&self, url: &PresignedUrl, body: bytes::Bytes) -> Result<String, String> {
        let resp = self
            .s3
            .put(url.0.clone())
            .body(body)
            .send()
            .await
            .map_err(|e| transport("part upload", e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("part upload rejected: HTTP {}", status.as_u16()));
        }
        resp.headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .map(str::to_string)
            .ok_or_else(|| "part upload: response has no ETag".into())
    }

    pub async fn complete(
        &self,
        op_id: &str,
        parts: &[CompletedPart],
        bytes: u64,
        sha256: &str,
    ) -> Result<(), String> {
        self.post(op_id, "complete", complete_body(parts, bytes, sha256))
            .await
            .map(|_| ())
    }

    pub async fn abort(&self, op_id: &str) -> Result<(), String> {
        self.post(op_id, "abort", serde_json::json!({}))
            .await
            .map(|_| ())
    }
}

/// Outcome of one executor call.
#[derive(Debug, PartialEq)]
pub enum VolumeBackupExecution {
    Terminal(CellOpAck),
    /// Runner or upload still working; re-pulled until `expiresAt`.
    Defer,
}

/// `FAILED` ack: `error = "<code>: <message>"` (bounded).
pub fn failed_ack(seq: i64, code: &str, message: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq,
        status: "FAILED",
        result: None,
        error: Some(truncate_utf16(&format!("{code}: {message}"), MAX_ERROR_CHARS).0),
    }
}

/// `DONE` ack. `bytes`/`sha256` are the encrypted object's and equal what
/// `complete` reported.
pub fn done_ack(
    seq: i64,
    bytes: u64,
    sha256: &str,
    stopped_container: bool,
    duration_ms: u64,
) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq,
        status: "DONE",
        result: Some(serde_json::json!({
            "bytes": bytes,
            "sha256": sha256,
            "stoppedContainer": stopped_container,
            "durationMs": duration_ms,
        })),
        error: None,
    }
}

/// `POST …/start` body.
pub fn start_body(bytes: u64, sha256: &str, parts: u32) -> serde_json::Value {
    serde_json::json!({ "bytes": bytes, "sha256": sha256, "parts": parts })
}

/// `POST …/complete` body.
pub fn complete_body(parts: &[CompletedPart], bytes: u64, sha256: &str) -> serde_json::Value {
    serde_json::json!({ "parts": parts, "bytes": bytes, "sha256": sha256 })
}

fn failed(op: &CellOp, code: &str, message: &str) -> CellOpAck {
    failed_ack(op.seq, code, message)
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("volume backup deadline passed".into()),
    }
}

/// Sha256 + length of a file, off the async runtime.
async fn hash_file(path: PathBuf) -> std::io::Result<(u64, String)> {
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        let mut total = 0u64;
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            total += read as u64;
        }
        Ok((total, hex::encode(hasher.finalize())))
    })
    .await
    .map_err(std::io::Error::other)?
}

async fn read_part(path: &Path, offset: u64, len: usize) -> std::io::Result<bytes::Bytes> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut body = vec![0u8; len];
    file.read_exact(&mut body).await?;
    // `Bytes::from(Vec)` wraps without copying; every PUT attempt then
    // clones the refcounted handle instead of the whole part body.
    Ok(bytes::Bytes::from(body))
}

/// What the upload task needs from the op.
struct UploadJob {
    op_id: String,
    seq: i64,
    spool: PathBuf,
    bytes: u64,
    sha256: String,
    part_size: u64,
    stopped_container: bool,
    duration_ms: u64,
}

/// Upload one spool file; never panics, always yields an ack.
async fn upload(plane: Arc<BackupPlane>, job: UploadJob) -> CellOpAck {
    let fail = |code: &str, message: String| failed_ack(job.seq, code, &message);
    // The spool must be exactly what the runner reported.
    match hash_file(job.spool.clone()).await {
        Ok((bytes, sha256)) if bytes == job.bytes && sha256 == job.sha256 => {}
        Ok(_) => {
            return fail(
                E_INTEGRITY,
                "spool file does not match the runner's bytes/sha256".into(),
            )
        }
        Err(error) => return fail(E_UPLOAD, format!("spool read: {error}")),
    }
    let parts = job.bytes.div_ceil(job.part_size).max(1);
    if parts > MAX_PARTS {
        return fail(
            E_UPLOAD,
            format!("{parts} parts exceed the {MAX_PARTS} part limit"),
        );
    }
    let parts = parts as u32;
    let result = async {
        plane
            .start(&job.op_id, job.bytes, &job.sha256, parts)
            .await?;
        let mut completed = Vec::with_capacity(parts as usize);
        for n in 1..=parts {
            let offset = u64::from(n - 1) * job.part_size;
            let len = job.part_size.min(job.bytes - offset) as usize;
            let body = read_part(&job.spool, offset, len)
                .await
                .map_err(|e| format!("spool read: {e}"))?;
            let mut last = String::new();
            let mut etag = None;
            for attempt in 0..PART_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                }
                let put = match plane.part_url(&job.op_id, n).await {
                    Ok(url) => plane.put_part(&url, body.clone()).await,
                    Err(error) => Err(error),
                };
                match put {
                    Ok(tag) => {
                        etag = Some(tag);
                        break;
                    }
                    Err(error) => {
                        tracing::warn!(op_id = %job.op_id, part = n, attempt, %error, "volume backup part failed");
                        last = error;
                    }
                }
            }
            let etag = etag.ok_or_else(|| format!("part {n}: {last}"))?;
            completed.push(CompletedPart { n, etag });
        }
        plane
            .complete(&job.op_id, &completed, job.bytes, &job.sha256)
            .await
    }
    .await;
    match result {
        Ok(()) => done_ack(
            job.seq,
            job.bytes,
            &job.sha256,
            job.stopped_container,
            job.duration_ms,
        ),
        Err(error) => {
            if let Err(abort) = plane.abort(&job.op_id).await {
                tracing::warn!(op_id = %job.op_id, error = %abort, "volume backup abort failed");
            }
            fail(E_UPLOAD, error)
        }
    }
}

struct RunningUpload {
    handle: tokio::task::JoinHandle<()>,
    /// Written inside the upload task before it exits. Keeping the outcome
    /// here (instead of only in the join handle) means maintenance never has
    /// to move the handle out of the state machine to collect a result.
    outcome: Arc<Mutex<Option<CellOpAck>>>,
}

enum UploadState {
    Running(RunningUpload),
    /// The upload outcome is complete and waits for the op to be pulled
    /// again so the generic cell-ops loop can journal and ack it.
    Finished(CellOpAck),
    /// The deadline passed while the task was still running. Cancellation
    /// and the plane-side abort have been issued; the entry stays until
    /// the task really exits because its semaphore permit lives that long.
    Aborted(tokio::task::JoinHandle<()>),
}

struct Upload {
    state: UploadState,
    started: Instant,
    expires_ms: u64,
    seq: i64,
}

/// Executor for `CONTAINER_VOLUME_BACKUP`.
pub struct VolumeBackupExecutor {
    dir: PathBuf,
    plane: Arc<BackupPlane>,
    uploads: Mutex<BTreeMap<String, Upload>>,
    /// One permit per live upload task. Finished tasks release their
    /// permit immediately, even while their outcome waits for redelivery.
    permits: Arc<Semaphore>,
}

impl VolumeBackupExecutor {
    /// `standalone_dir` is `[standalone].dir`; the runner shares it.
    pub fn new(standalone_dir: &Path, plane: Arc<BackupPlane>) -> Result<Self, String> {
        let dir = standalone_dir.join(DIR);
        std::fs::create_dir_all(&dir).map_err(|e| format!("volume backup dir: {e}"))?;
        Ok(Self {
            dir,
            plane,
            uploads: Mutex::new(BTreeMap::new()),
            permits: Arc::new(Semaphore::new(MAX_UPLOADS)),
        })
    }

    /// The runner advertises support by writing its marker at start.
    pub fn runner_ready(&self) -> bool {
        self.dir.join(RUNNER_MARKER).is_file()
    }

    fn file(&self, op_id: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{op_id}{suffix}"))
    }

    /// Remove every file of the op (request, result, spool, partial).
    fn cleanup(&self, op_id: &str) {
        for suffix in [
            REQUEST_SUFFIX,
            RESULT_SUFFIX,
            SPOOL_SUFFIX,
            ".tar.zst.age.part",
        ] {
            let path = self.file(op_id, suffix);
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(%error, op_id, "volume backup cleanup failed");
                }
            }
        }
    }

    fn terminal(&self, op_id: &str, ack: CellOpAck) -> VolumeBackupExecution {
        self.cleanup(op_id);
        VolumeBackupExecution::Terminal(ack)
    }

    /// Publish the upload-slot gauges. Ages cover live tasks only; finished
    /// outcomes are reported through the awaiting-ack gauge instead.
    fn publish_metrics(&self) {
        let uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
        let mut oldest_slot_age = 0.0f64;
        let mut awaiting_ack = 0usize;
        for upload in uploads.values() {
            match &upload.state {
                UploadState::Running(running) if !running.handle.is_finished() => {
                    oldest_slot_age = oldest_slot_age.max(upload.started.elapsed().as_secs_f64());
                }
                UploadState::Aborted(handle) if !handle.is_finished() => {
                    oldest_slot_age = oldest_slot_age.max(upload.started.elapsed().as_secs_f64());
                }
                UploadState::Finished(_) => awaiting_ack += 1,
                _ => {}
            }
        }
        let running = MAX_UPLOADS.saturating_sub(self.permits.available_permits());
        crate::metrics::volume_backup_slots(oldest_slot_age, running, awaiting_ack);
    }

    /// Maintain uploads independently of op redelivery.
    ///
    /// The control plane stops delivering an op when its deadline passes, so
    /// expiry cannot be handled only from `execute`. The cell-ops loop calls
    /// this once per tick (including empty pages); `execute` also calls it so
    /// direct users of the executor get the same state machine. The upload
    /// mutex is never held across an await.
    pub async fn reap(&self) {
        enum Action {
            Keep,
            Abort,
            Remove,
            Finish,
        }

        let now = now_ms();
        let mut aborting = Vec::new();
        let mut removed = Vec::new();
        let mut finished = Vec::new();
        {
            let mut uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = uploads.keys().cloned().collect();
            for id in ids {
                let action = {
                    let Some(entry) = uploads.get(&id) else {
                        continue;
                    };
                    if now >= entry.expires_ms {
                        match &entry.state {
                            UploadState::Running(running) if !running.handle.is_finished() => {
                                Action::Abort
                            }
                            UploadState::Aborted(handle) if !handle.is_finished() => Action::Keep,
                            _ => Action::Remove,
                        }
                    } else {
                        match &entry.state {
                            UploadState::Running(running) if running.handle.is_finished() => {
                                Action::Finish
                            }
                            UploadState::Aborted(handle) if handle.is_finished() => Action::Remove,
                            _ => Action::Keep,
                        }
                    }
                };
                match action {
                    Action::Keep => {}
                    Action::Remove => {
                        if uploads.remove(&id).is_some() {
                            removed.push(id.clone());
                        }
                    }
                    Action::Abort => {
                        if let Some(entry) = uploads.get_mut(&id) {
                            let state = std::mem::replace(
                                &mut entry.state,
                                UploadState::Finished(failed_ack(
                                    entry.seq,
                                    E_UPLOAD,
                                    "upload state missing",
                                )),
                            );
                            if let UploadState::Running(running) = state {
                                running.handle.abort();
                                entry.state = UploadState::Aborted(running.handle);
                                aborting.push(id.clone());
                            } else {
                                entry.state = state;
                            }
                        }
                    }
                    Action::Finish => {
                        if let Some(entry) = uploads.get_mut(&id) {
                            let outcome = match &entry.state {
                                UploadState::Running(running) => running.outcome.clone(),
                                _ => continue,
                            };
                            let seq = entry.seq;
                            let ack = outcome
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                                .unwrap_or_else(|| {
                                    failed_ack(seq, E_UPLOAD, "upload task ended without outcome")
                                });
                            let status = ack.status;
                            let upload_secs = entry.started.elapsed().as_secs();
                            entry.state = UploadState::Finished(ack);
                            finished.push((id.clone(), status, upload_secs));
                        }
                    }
                }
            }
        }

        for op_id in aborting {
            // The task itself was cancelled above. Abort the multipart upload
            // plane-side as well; the task can no longer do it after a failure.
            // Keep this best-effort network call off the serial cell-ops tick:
            // a slow plane must not stall unrelated ops behind expiry cleanup.
            let plane = self.plane.clone();
            let abort_op_id = op_id.clone();
            tokio::spawn(async move {
                if let Err(error) = plane.abort(&abort_op_id).await {
                    tracing::warn!(op_id = %abort_op_id, %error, "volume backup abort failed");
                }
            });
            self.cleanup(&op_id);
            tracing::info!(op_id = %op_id, "volume backup upload expired");
        }
        for op_id in removed {
            self.cleanup(&op_id);
        }
        for (op_id, status, upload_secs) in finished {
            tracing::info!(
                op_id = %op_id,
                status,
                upload_secs,
                "volume backup upload finished"
            );
        }
        self.publish_metrics();
    }

    /// Mark the journal boundary for a finished upload outcome. The outcome
    /// itself stays in memory until [`Self::receipt_acked`] or expiry, but
    /// the runner files are no longer needed once the receipt is durable.
    ///
    /// Cleanup is unconditional: after a restart there is no in-memory
    /// `Finished` entry left, while the redelivered journal replay is still
    /// the first point at which orphaned files are known to be backed by a
    /// durable receipt.
    pub fn receipt_persisted(&self, op_id: &str) {
        self.cleanup(op_id);
    }

    /// Drop a finished upload outcome after its terminal ack has been
    /// accepted by the control plane. Entries that never reach this point
    /// are still bounded by the op deadline and reaped on expiry.
    pub fn receipt_acked(&self, op_id: &str) {
        let remove = {
            let mut uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                uploads.get(op_id).map(|upload| &upload.state),
                Some(UploadState::Finished(_))
            ) {
                uploads.remove(op_id).is_some()
            } else {
                false
            }
        };
        if remove {
            self.cleanup(op_id);
            self.publish_metrics();
        }
    }

    pub async fn execute(&self, op: &CellOp) -> VolumeBackupExecution {
        self.reap().await;
        let payload: BackupPayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(error) => {
                return VolumeBackupExecution::Terminal(failed(
                    op,
                    E_INVALID,
                    &format!("payload: {error}"),
                ))
            }
        };
        if let Err(error) = payload.validate(op) {
            return VolumeBackupExecution::Terminal(failed(op, E_INVALID, &error));
        }
        let Some(expires_at) = op.expires_at else {
            return VolumeBackupExecution::Terminal(failed(op, E_INVALID, "missing expiresAt"));
        };
        let expires_ms = u64::try_from(expires_at).unwrap_or(0).saturating_mul(1000);
        let now = now_ms();
        if now >= expires_ms {
            return self.terminal(&op.id, expired(op));
        }

        enum Existing {
            None,
            Busy,
            Finished(CellOpAck),
        }
        // A finished outcome is only cloned here. It is removed by
        // `receipt_acked` after the control plane accepts the terminal ack;
        // until then a redelivery returns the same outcome and can never fall
        // through into a duplicate upload. The lock is never held across an
        // await.
        let existing = {
            let uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
            match uploads.get(&op.id).map(|upload| &upload.state) {
                None => Existing::None,
                Some(UploadState::Finished(ack)) => Existing::Finished(ack.clone()),
                Some(_) => Existing::Busy,
            }
        };
        match existing {
            Existing::Busy => return VolumeBackupExecution::Defer,
            Existing::Finished(mut ack) => {
                ack.seq = op.seq;
                return VolumeBackupExecution::Terminal(ack);
            }
            Existing::None => {}
        }

        let result_path = self.file(&op.id, RESULT_SUFFIX);
        if result_path.exists() {
            return self.on_result(op, &payload, &result_path, expires_ms);
        }
        let request_path = self.file(&op.id, REQUEST_SUFFIX);
        if request_path.exists() {
            return VolumeBackupExecution::Defer;
        }
        if !self.runner_ready() {
            // Runner not (yet) running this generation: leave the op
            // PENDING; it expires plane-side if the runner never comes.
            tracing::debug!(op_id = %op.id, "volume backup runner marker missing");
            return VolumeBackupExecution::Defer;
        }
        let request = RunnerRequest {
            op_id: op.id.clone(),
            backup_id: payload.backup_id.clone(),
            tenant: payload.tenant.clone(),
            container_id: payload.container_id.clone(),
            volume_id: payload.volume_id.clone(),
            mount_path: payload.mount_path.clone(),
            stop_container: payload.stop_container,
            recipients: payload.recipients.clone(),
            compression: payload.compression.clone(),
            deadline_unix_ms: runner_deadline_ms(now, expires_ms),
        };
        let written = serde_json::to_vec(&request)
            .map_err(std::io::Error::other)
            .and_then(|bytes| of_securefs::atomic_write(&request_path, &bytes, 0o600));
        match written {
            Ok(()) => {
                tracing::info!(
                    op_id = %op.id,
                    tenant = %payload.tenant,
                    container = %payload.container_id,
                    volume = %payload.volume_id,
                    stop = payload.stop_container,
                    "volume backup handed to runner"
                );
                VolumeBackupExecution::Defer
            }
            Err(error) => {
                // Transient (disk): retry on the next pull.
                tracing::warn!(op_id = %op.id, %error, "volume backup request write failed");
                VolumeBackupExecution::Defer
            }
        }
    }

    fn on_result(
        &self,
        op: &CellOp,
        payload: &BackupPayload,
        path: &Path,
        expires_ms: u64,
    ) -> VolumeBackupExecution {
        let parsed = std::fs::File::open(path)
            .map_err(|e| e.to_string())
            .and_then(|file| {
                use std::io::Read;
                let mut bytes = Vec::new();
                file.take(MAX_RESULT_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| e.to_string())?;
                if bytes.len() as u64 > MAX_RESULT_BYTES {
                    return Err("runner result exceeds the 64 KiB bound".to_string());
                }
                serde_json::from_slice::<RunnerResult>(&bytes).map_err(|e| e.to_string())
            });
        let result = match parsed {
            Ok(r) => r,
            Err(error) => {
                return self.terminal(
                    &op.id,
                    failed(op, E_RUNNER, &format!("unreadable runner result: {error}")),
                )
            }
        };
        if result.op_id != op.id {
            return self.terminal(&op.id, failed(op, E_RUNNER, "runner result opId mismatch"));
        }
        match result.status.as_str() {
            "FAILED" => {
                let code = result
                    .code
                    .as_deref()
                    .filter(|c| c.starts_with("E_VOLUME_BACKUP_") && c.len() <= 64)
                    .unwrap_or(E_RUNNER);
                let message = result.message.as_deref().unwrap_or("runner failed");
                self.terminal(&op.id, failed(op, code, message))
            }
            "DONE" => {
                let expected = format!("{}{SPOOL_SUFFIX}", op.id);
                let (Some(spool), Some(bytes), Some(sha256)) =
                    (&result.spool_file, result.bytes, &result.sha256)
                else {
                    return self.terminal(
                        &op.id,
                        failed(op, E_RUNNER, "DONE result missing spool/bytes/sha256"),
                    );
                };
                if spool != &expected || !is_sha256_hex(sha256) {
                    return self.terminal(&op.id, failed(op, E_RUNNER, "invalid DONE result"));
                }
                let mut uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
                if uploads.contains_key(&op.id) {
                    return VolumeBackupExecution::Defer;
                }
                // The permit is owned by the task itself. It is released when
                // the task ends even if the outcome then waits for redelivery.
                let permit = match self.permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => return VolumeBackupExecution::Defer,
                };
                let job = UploadJob {
                    op_id: op.id.clone(),
                    seq: op.seq,
                    spool: self.dir.join(&expected),
                    bytes,
                    sha256: sha256.clone(),
                    part_size: payload.part_size_bytes,
                    stopped_container: result.stopped_container,
                    duration_ms: result.duration_ms,
                };
                tracing::info!(op_id = %op.id, bytes, "volume backup upload started");
                let plane = self.plane.clone();
                let outcome = Arc::new(Mutex::new(None));
                let task_outcome = outcome.clone();
                let handle = tokio::spawn(async move {
                    let _permit = permit;
                    let ack = upload(plane, job).await;
                    *task_outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(ack);
                });
                uploads.insert(
                    op.id.clone(),
                    Upload {
                        state: UploadState::Running(RunningUpload { handle, outcome }),
                        started: Instant::now(),
                        expires_ms,
                        seq: op.seq,
                    },
                );
                drop(uploads);
                self.publish_metrics();
                VolumeBackupExecution::Defer
            }
            _ => self.terminal(&op.id, failed(op, E_RUNNER, "unknown runner result status")),
        }
    }
}

#[cfg(test)]
mod tests;
