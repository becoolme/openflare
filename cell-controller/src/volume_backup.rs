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
//! 4. remove the op's files and return the terminal ack (the loop journals
//!    it in the executed set before posting, so it is never re-executed).
//!
//! S3 credentials never reach the cell: the plane signs one part URL at a
//! time. Presigned URLs are bearer secrets — they never appear in logs or
//! error strings ([`redact`], `reqwest::Error::without_url`).
//!
//! A controller restart loses an in-flight upload; the op is re-pulled and
//! the upload restarts from `start` (the plane replaces the earlier
//! multipart upload for the op).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    token: String,
    http: reqwest::Client,
    s3: reqwest::Client,
}

impl BackupPlane {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: String,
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
            token,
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
            .bearer_auth(&self.token)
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
    /// as S3 expects them back).
    pub async fn put_part(&self, url: &PresignedUrl, body: Vec<u8>) -> Result<String, String> {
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

async fn read_part(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut body = vec![0u8; len];
    file.read_exact(&mut body).await?;
    Ok(body)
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

enum Slot {
    Running,
    Expired(Upload),
    Finished(Upload),
}

struct Upload {
    handle: tokio::task::JoinHandle<CellOpAck>,
    started: Instant,
}

/// Executor for `CONTAINER_VOLUME_BACKUP`.
pub struct VolumeBackupExecutor {
    dir: PathBuf,
    plane: Arc<BackupPlane>,
    uploads: Mutex<BTreeMap<String, Upload>>,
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

    pub async fn execute(&self, op: &CellOp) -> VolumeBackupExecution {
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

        // An upload in flight or finished. The lock is never held across
        // an await.
        let slot = {
            let mut uploads = self.uploads.lock().unwrap_or_else(|e| e.into_inner());
            match uploads.get(&op.id).map(|u| u.handle.is_finished()) {
                Some(true) => uploads.remove(&op.id).map(Slot::Finished),
                Some(false) if now >= expires_ms => uploads.remove(&op.id).map(Slot::Expired),
                Some(false) => Some(Slot::Running),
                None => None,
            }
        };
        match slot {
            Some(Slot::Running) => return VolumeBackupExecution::Defer,
            Some(Slot::Expired(upload)) => {
                upload.handle.abort();
                if let Err(error) = self.plane.abort(&op.id).await {
                    tracing::warn!(op_id = %op.id, %error, "volume backup abort failed");
                }
                return self.terminal(&op.id, expired(op));
            }
            Some(Slot::Finished(upload)) => {
                let ack = match upload.handle.await {
                    Ok(mut ack) => {
                        ack.seq = op.seq;
                        ack
                    }
                    Err(error) => failed(op, E_UPLOAD, &format!("upload task: {error}")),
                };
                tracing::info!(
                    op_id = %op.id,
                    status = ack.status,
                    upload_secs = upload.started.elapsed().as_secs(),
                    "volume backup upload finished"
                );
                return self.terminal(&op.id, ack);
            }
            None => {}
        }
        if now >= expires_ms {
            return self.terminal(&op.id, expired(op));
        }

        let result_path = self.file(&op.id, RESULT_SUFFIX);
        if result_path.exists() {
            return self.on_result(op, &payload, &result_path);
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
    ) -> VolumeBackupExecution {
        let parsed = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<RunnerResult>(&b).map_err(|e| e.to_string()));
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
                if uploads.len() >= MAX_UPLOADS {
                    return VolumeBackupExecution::Defer;
                }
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
                uploads.insert(
                    op.id.clone(),
                    Upload {
                        handle: tokio::spawn(upload(self.plane.clone(), job)),
                        started: Instant::now(),
                    },
                );
                VolumeBackupExecution::Defer
            }
            _ => self.terminal(&op.id, failed(op, E_RUNNER, "unknown runner result status")),
        }
    }
}

#[cfg(test)]
mod tests;
