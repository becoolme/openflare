//! `CONTAINER_VOLUME_RESTORE` protocol — controller/runner wire types.
//!
//! This module is the controller side of the restore executor. The
//! control plane mints two separate ops for one restore:
//!
//! 1. `phase = "prepare"` is non-destructive. The controller authenticates
//!    to the plane's op-scoped download-url endpoint, downloads the exact
//!    object to `<standalone.dir>/volume-restores/<opId>.tar.zst.age` while
//!    enforcing the plane-supplied byte count, verifies its sha256 before
//!    any decryption, and only then writes `<opId>.request.json` for the
//!    co-located runner. The runner decrypts, extracts and validates the
//!    payload into a new staging Docker volume. It never writes the target
//!    volume in this phase.
//! 2. `phase = "apply"` exists only after the operator confirms the exact
//!    `stageId` through the control plane. The runner re-checks stage and
//!    target ownership, requires that no writer is running, creates a
//!    labelled pre-restore copy, swaps the staged bytes into the target and
//!    rolls the target back if the swap copy fails.
//!
//! Docker-volume ownership is part of the protocol. A prepare stage must be
//! a newly created volume labelled `openflare.restore.id=<restoreId>` and
//! `openflare.restore.of=<targetVolumeId>`; an apply may use only the stage
//! whose labels exactly match its op. The pre-restore copy is labelled
//! `openflare.prerestore.of=<targetVolumeId>` and
//! `openflare.prerestore.expires=<RFC3339>`. An unlabelled, foreign or
//! ambiguous volume is a conflict, never something the runner may clean up.
//!
//! The op payload carries object identity and validation metadata only. The
//! age identity is never in the payload: `recipientPublicKey` selects the
//! recipient the runner must already possess out-of-band (for a migration
//! this can be its ephemeral key; for a backup restore it is the backup
//! identity provisioned by the operator). Presigned download URLs are
//! requested at execution time and are never persisted in op payloads or
//! runner request files.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use crate::execset::{CellOp, CellOpAck, truncate_utf16};

pub const VOLUME_RESTORE_KIND: &str = "CONTAINER_VOLUME_RESTORE";

/// Shared with `of-container-runner` (`standalone::volume_restore`).
pub const DIR: &str = "volume-restores";
pub const RUNNER_MARKER: &str = "restore-runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const SPOOL_SUFFIX: &str = ".tar.zst.age";
pub const PARTIAL_SUFFIX: &str = ".tar.zst.age.part";
/// Runner-internal plaintext tar spool suffixes. The controller never reads
/// them, but expiry cleanup removes them so plaintext cannot accumulate.
pub const TAR_SUFFIX: &str = ".tar";
pub const TAR_PARTIAL_SUFFIX: &str = ".tar.part";

pub const E_INVALID: &str = "E_VOLUME_RESTORE_INVALID";
pub const E_DOWNLOAD: &str = "E_VOLUME_RESTORE_DOWNLOAD";
pub const E_INTEGRITY: &str = "E_VOLUME_RESTORE_INTEGRITY";
pub const E_CONFLICT: &str = "E_VOLUME_RESTORE_CONFLICT";
pub const E_RUNNER: &str = "E_VOLUME_RESTORE_RUNNER";
pub const E_APPLY: &str = "E_VOLUME_RESTORE_APPLY";

const MAX_ERROR_CHARS: usize = 2 * 1024;
// JavaScript consumers use Number; keep the wire inside the exact-integer range.
const MAX_ARCHIVE_BYTES: u64 = 9_007_199_254_740_991;

pub fn is_volume_restore_kind(kind: &str) -> bool {
    kind == VOLUME_RESTORE_KIND
}

/// `[A-Za-z0-9_.-]{1,128}` without a leading dot (same rule as volumes and
/// the backup runner). Slashes are deliberately impossible.
pub fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_restore_id(value: &str) -> bool {
    // The control plane mints `vres_` plus lowercase alphanumeric; keeping the
    // exact shape here prevents a stage identity from depending on a looser
    // controller-side parser than the management API.
    value.len() >= 6
        && value.len() <= 69
        && value.starts_with("vres_")
        && value[5..]
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_age_recipient(value: &str) -> bool {
    // `age1` plus the 58-character lowercase bech32 payload. Full checksum
    // validation belongs to the age implementation in the runner; this is
    // the wire-shape check every controller can perform before writing files.
    value.len() == 62
        && value.starts_with("age1")
        && value[4..].bytes().all(|b| {
            matches!(b, b'0'..=b'9' | b'a'..=b'z') && !matches!(b, b'1' | b'b' | b'i' | b'o')
        })
}

/// Restore op payload minted by the control plane. No credentials or URLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestorePayload {
    pub phase: String,
    pub restore_id: String,
    pub backup_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub bytes: u64,
    pub sha256: String,
    pub payload_kind: String,
    pub validation: String,
    pub recipient_public_key: String,
    pub apply_mode: String,
    pub pre_restore_grace_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
}

impl RestorePayload {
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
        if !is_restore_id(&self.restore_id) {
            return Err("invalid restoreId".into());
        }
        if op.resource_key != self.volume_id {
            return Err("resourceKey does not match volumeId".into());
        }
        match self.phase.as_str() {
            "prepare" if self.stage_id.is_none() => {}
            "apply" if self.stage_id.as_deref().is_some_and(safe_id) => {}
            "prepare" => return Err("prepare must not carry stageId".into()),
            "apply" => return Err("apply requires a safe stageId".into()),
            _ => return Err("phase must be prepare or apply".into()),
        }
        if self.bytes == 0 || self.bytes > MAX_ARCHIVE_BYTES {
            return Err("bytes is outside the archive bound".into());
        }
        if !is_sha256_hex(&self.sha256) {
            return Err("sha256 must be lowercase hex".into());
        }
        // Only raw volume archives are executable in this protocol generation.
        // The other backup payload kinds remain reserved by the control-plane
        // facts table until their logical-import protocol exists.
        if self.payload_kind != "volume-tar" {
            return Err("unsupported payloadKind".into());
        }
        if self.validation != "volume-shape" {
            return Err("unsupported validation".into());
        }
        if !is_age_recipient(&self.recipient_public_key) {
            return Err("recipientPublicKey must be an age x25519 recipient".into());
        }
        if !matches!(self.apply_mode.as_str(), "swap-existing" | "require-empty") {
            return Err("applyMode must be swap-existing or require-empty".into());
        }
        if !(1..=30).contains(&self.pre_restore_grace_days) {
            return Err("preRestoreGraceDays must be within 1..=30".into());
        }
        Ok(())
    }
}

/// Plane response to the controller's op-scoped download-url request. The
/// URL itself is a bearer secret and therefore has no independent Debug/
/// Display wrapper here: implementations must treat the whole response as
/// sensitive and never log or persist it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DownloadUrlResponse {
    pub url: String,
    pub method: String,
    pub expires_at: String,
    pub bytes: u64,
    pub sha256: String,
}

impl std::fmt::Debug for DownloadUrlResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadUrlResponse")
            .field("url", &crate::volume_backup::redact(&self.url))
            .field("method", &self.method)
            .field("expires_at", &self.expires_at)
            .field("bytes", &self.bytes)
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// `<opId>.request.json` — the runner's input. `spoolFile` is present only
/// for prepare; apply refers to the already validated stage by `stageId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerRequest {
    pub op_id: String,
    pub phase: String,
    pub restore_id: String,
    pub backup_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub bytes: u64,
    pub sha256: String,
    pub payload_kind: String,
    pub validation: String,
    pub recipient_public_key: String,
    pub apply_mode: String,
    pub pre_restore_grace_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_file: Option<String>,
    pub deadline_unix_ms: u64,
}

impl RunnerRequest {
    pub fn from_payload(
        payload: &RestorePayload,
        op: &CellOp,
        spool_file: Option<String>,
        deadline_unix_ms: u64,
    ) -> Result<Self, String> {
        payload.validate(op)?;
        match (payload.phase.as_str(), spool_file.as_deref()) {
            ("prepare", Some(file)) if safe_id(file) && file.ends_with(SPOOL_SUFFIX) => {}
            ("prepare", _) => return Err("prepare requires a safe archive spool file".into()),
            ("apply", None) => {}
            ("apply", _) => return Err("apply must not carry an archive spool file".into()),
            _ => return Err("phase must be prepare or apply".into()),
        }
        Ok(Self {
            op_id: op.id.clone(),
            phase: payload.phase.clone(),
            restore_id: payload.restore_id.clone(),
            backup_id: payload.backup_id.clone(),
            tenant: payload.tenant.clone(),
            container_id: payload.container_id.clone(),
            volume_id: payload.volume_id.clone(),
            bytes: payload.bytes,
            sha256: payload.sha256.clone(),
            payload_kind: payload.payload_kind.clone(),
            validation: payload.validation.clone(),
            recipient_public_key: payload.recipient_public_key.clone(),
            apply_mode: payload.apply_mode.clone(),
            pre_restore_grace_days: payload.pre_restore_grace_days,
            stage_id: payload.stage_id.clone(),
            spool_file,
            deadline_unix_ms,
        })
    }
}

/// `<opId>.result.json` — the runner's output. DONE rows carry the staged /
/// applied measurements and identities the control plane verifies; FAILED
/// rows carry `code` and `message`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerResult {
    pub op_id: String,
    pub status: String,
    pub phase: String,
    pub restore_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_restore_volume: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// DONE result as the control plane validates it. For prepare `bytes` is the
/// extracted staged byte count; for apply it is the byte count copied into
/// the target. Neither is the encrypted archive's byte count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreDoneResult {
    pub phase: String,
    pub restore_id: String,
    pub stage_id: String,
    pub validation: String,
    pub bytes: u64,
    pub file_count: u64,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_restore_volume: Option<String>,
}

impl RestoreDoneResult {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.phase.as_str(), "prepare" | "apply") {
            return Err("phase must be prepare or apply".into());
        }
        if !is_restore_id(&self.restore_id) || !safe_id(&self.stage_id) {
            return Err("restoreId or stageId has an invalid shape".into());
        }
        if self.validation != "volume-shape" {
            return Err("unsupported validation".into());
        }
        if self.file_count == 0 {
            return Err("a valid restore payload cannot be empty".into());
        }
        match (self.phase.as_str(), &self.pre_restore_volume) {
            ("prepare", None) => {}
            ("prepare", Some(_)) => return Err("prepare must not carry preRestoreVolume".into()),
            ("apply", Some(volume)) if safe_id(volume) => {}
            ("apply", _) => return Err("apply requires a safe preRestoreVolume".into()),
            _ => {}
        }
        Ok(())
    }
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

/// `DONE` ack whose result has the exact control-plane shape.
pub fn done_ack(seq: i64, result: &RestoreDoneResult) -> CellOpAck {
    CellOpAck {
        seq,
        status: "DONE",
        result: serde_json::to_value(result).ok(),
        error: None,
    }
}

/// Concurrent archive downloads per cell.
pub const MAX_DOWNLOADS: usize = 2;
/// Runner result files are small JSON proofs; cap them before parsing so a
/// malformed local writer cannot turn op polling into unbounded memory use.
const MAX_RESULT_BYTES: u64 = 64 * 1024;

/// Control-plane side of the restore object channel: cell-token
/// authenticated, op-scoped. The endpoint mints one short-lived presigned GET;
/// no object-storage credential ever reaches the cell.
pub struct RestorePlane {
    base: String,
    token: SharedTokenProvider,
    http: reqwest::Client,
    object: reqwest::Client,
}

impl RestorePlane {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
        download_timeout: Duration,
    ) -> Result<Self, String> {
        let base = reqwest::Url::parse(base_url).map_err(|e| format!("restore plane base: {e}"))?;
        if !safe_id(cell_id) {
            return Err("restore plane cell id is invalid".into());
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("restore plane http client: {e}"))?;
        let object = reqwest::Client::builder()
            .timeout(download_timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("restore object http client: {e}"))?;
        Ok(Self {
            base: format!(
                "{}/api/internal/clusters/{cell_id}/of/volume-restores",
                base.as_str().trim_end_matches('/')
            ),
            token: token.into_token_provider(),
            http,
            object,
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
        Ok(match value.get("data") {
            Some(data) if data.is_object() => data.clone(),
            _ => value,
        })
    }

    /// Mint a fresh download URL for the prepare op. The response is a bearer
    /// secret and is passed only to the download task in memory.
    pub async fn download_url(&self, op_id: &str) -> Result<DownloadUrlResponse, String> {
        let data = self
            .post(op_id, "download-url", serde_json::json!({}))
            .await?;
        serde_json::from_value(data)
            .map_err(|e| format!("download-url: invalid response shape: {e}"))
    }

    /// Download the exact object into `final_path` through a 0600 partial
    /// file. Byte count and sha256 are enforced while streaming; a mismatch
    /// never reaches the final path.
    pub async fn download_archive(
        &self,
        response: &DownloadUrlResponse,
        expected_bytes: u64,
        expected_sha256: &str,
        partial_path: PathBuf,
        final_path: PathBuf,
    ) -> Result<(), String> {
        validate_download_response(response, expected_bytes, expected_sha256)?;
        let url = reqwest::Url::parse(&response.url)
            .map_err(|_| "download-url: invalid url".to_string())?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err("download-url: url must be http(s)".into());
        }
        let result = async {
            let resp = self
                .object
                .get(url)
                .send()
                .await
                .map_err(|e| transport("archive download", e))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(format!(
                    "archive download rejected: HTTP {}",
                    status.as_u16()
                ));
            }
            let mut file =
                open_partial(&partial_path).map_err(|e| format!("archive spool open: {e}"))?;
            let mut stream = resp.bytes_stream();
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| transport("archive download", e))?;
                let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                if total.saturating_add(len) > expected_bytes {
                    return Err("archive is larger than the plane-recorded byte count".into());
                }
                file.write_all(&chunk)
                    .await
                    .map_err(|e| format!("archive spool write: {e}"))?;
                hasher.update(&chunk);
                total += len;
            }
            if total != expected_bytes {
                return Err(format!(
                    "archive byte count mismatch: got {total}, expected {expected_bytes}"
                ));
            }
            file.sync_all()
                .await
                .map_err(|e| format!("archive spool sync: {e}"))?;
            drop(file);
            let sha256 = hex::encode(hasher.finalize());
            if sha256 != expected_sha256 {
                return Err("archive sha256 does not match the plane-recorded digest".into());
            }
            std::fs::rename(&partial_path, &final_path)
                .map_err(|e| format!("archive spool rename: {e}"))?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = std::fs::remove_file(&partial_path);
        }
        result
    }
}

fn open_partial(path: &Path) -> Result<tokio::fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    Ok(tokio::fs::File::from_std(file))
}

fn validate_download_response(
    response: &DownloadUrlResponse,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<(), String> {
    if response.method != "GET" {
        return Err("download-url: method must be GET".into());
    }
    if response.bytes != expected_bytes || response.sha256 != expected_sha256 {
        return Err("download-url: object metadata does not match the signed op".into());
    }
    let expires = chrono::DateTime::parse_from_rfc3339(&response.expires_at)
        .map_err(|_| "download-url: invalid expiresAt".to_string())?;
    if expires <= chrono::Utc::now() + chrono::Duration::seconds(5) {
        return Err("download-url: url expires too soon".into());
    }
    Ok(())
}

/// Transport error text without the request URL.
fn transport(context: &str, error: reqwest::Error) -> String {
    format!("{context}: {}", error.without_url())
}

/// Outcome of one executor call.
#[derive(Debug, PartialEq)]
pub enum VolumeRestoreExecution {
    Terminal(CellOpAck),
    /// Download or runner work is still in flight; re-pulled until `expiresAt`.
    Defer,
}

fn failed(op: &CellOp, code: &str, message: &str) -> CellOpAck {
    failed_ack(op.seq, code, message)
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("volume restore deadline passed".into()),
    }
}

/// Runner deadline for the extraction/apply phase. Most of the op budget is
/// runner time; a bounded tail is kept so the controller can observe the
/// result and acknowledge it before the control plane expires the op.
pub fn runner_deadline_ms(now_ms: u64, expires_ms: u64) -> u64 {
    let left = expires_ms.saturating_sub(now_ms);
    let reserve = (left / 8).clamp(1, 120_000);
    expires_ms.saturating_sub(reserve)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct DownloadJob {
    op: CellOp,
    payload: RestorePayload,
    dir: PathBuf,
}

struct RunningDownload {
    handle: tokio::task::JoinHandle<()>,
    outcome: Arc<Mutex<Option<Result<(), CellOpAck>>>>,
}

enum DownloadState {
    Running(RunningDownload),
    Finished(CellOpAck),
    Aborted(tokio::task::JoinHandle<()>),
}

struct DownloadEntry {
    state: DownloadState,
    expires_ms: u64,
    seq: i64,
}

/// Executor for `CONTAINER_VOLUME_RESTORE` prepare/apply ops.
pub struct VolumeRestoreExecutor {
    dir: PathBuf,
    plane: Arc<RestorePlane>,
    downloads: Mutex<BTreeMap<String, DownloadEntry>>,
    permits: Arc<Semaphore>,
}

impl VolumeRestoreExecutor {
    /// `standalone_dir` is `[standalone].dir`; the runner shares it.
    pub fn new(standalone_dir: &Path, plane: Arc<RestorePlane>) -> Result<Self, String> {
        let dir = standalone_dir.join(DIR);
        std::fs::create_dir_all(&dir).map_err(|e| format!("volume restore dir: {e}"))?;
        Ok(Self {
            dir,
            plane,
            downloads: Mutex::new(BTreeMap::new()),
            permits: Arc::new(Semaphore::new(MAX_DOWNLOADS)),
        })
    }

    fn file(&self, op_id: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{op_id}{suffix}"))
    }

    /// The co-located runner advertises restore support through its marker.
    pub fn runner_ready(&self) -> bool {
        self.dir.join(RUNNER_MARKER).exists()
    }

    fn cleanup(&self, op_id: &str) {
        for suffix in [
            REQUEST_SUFFIX,
            RESULT_SUFFIX,
            SPOOL_SUFFIX,
            PARTIAL_SUFFIX,
            TAR_SUFFIX,
            TAR_PARTIAL_SUFFIX,
        ] {
            let path = self.file(op_id, suffix);
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(op_id, path = %path.display(), %error, "volume restore cleanup failed");
                }
            }
        }
    }

    /// Maintain asynchronous downloads even when their op briefly leaves the
    /// pending page. Expired tasks are cancelled and their spool removed.
    pub async fn reap(&self) {
        enum Action {
            Keep,
            Remove,
            Abort,
            Finish,
        }
        let now = now_ms();
        let mut aborting = Vec::new();
        let mut removed = Vec::new();
        let mut finished = Vec::new();
        {
            let mut downloads = self.downloads.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = downloads.keys().cloned().collect();
            for id in ids {
                let action = {
                    let Some(entry) = downloads.get(&id) else {
                        continue;
                    };
                    if now >= entry.expires_ms {
                        match &entry.state {
                            DownloadState::Running(running) if !running.handle.is_finished() => {
                                Action::Abort
                            }
                            DownloadState::Aborted(handle) if !handle.is_finished() => Action::Keep,
                            _ => Action::Remove,
                        }
                    } else {
                        match &entry.state {
                            DownloadState::Running(running) if running.handle.is_finished() => {
                                Action::Finish
                            }
                            DownloadState::Aborted(handle) if handle.is_finished() => {
                                Action::Remove
                            }
                            _ => Action::Keep,
                        }
                    }
                };
                match action {
                    Action::Keep => {}
                    Action::Remove => {
                        downloads.remove(&id);
                        removed.push(id.clone());
                    }
                    Action::Abort => {
                        if let Some(entry) = downloads.get_mut(&id) {
                            let state = std::mem::replace(
                                &mut entry.state,
                                DownloadState::Finished(failed_ack(
                                    entry.seq,
                                    E_DOWNLOAD,
                                    "download state missing",
                                )),
                            );
                            if let DownloadState::Running(running) = state {
                                running.handle.abort();
                                entry.state = DownloadState::Aborted(running.handle);
                                aborting.push(id.clone());
                            } else {
                                entry.state = state;
                            }
                        }
                    }
                    Action::Finish => {
                        let mut remove_success = false;
                        if let Some(entry) = downloads.get_mut(&id) {
                            let outcome = match &entry.state {
                                DownloadState::Running(running) => running.outcome.clone(),
                                _ => continue,
                            };
                            let seq = entry.seq;
                            let outcome = outcome
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                                .unwrap_or_else(|| {
                                    Err(failed_ack(
                                        seq,
                                        E_DOWNLOAD,
                                        "download task ended without outcome",
                                    ))
                                });
                            match outcome {
                                Ok(()) => remove_success = true,
                                Err(ack) => entry.state = DownloadState::Finished(ack),
                            }
                        }
                        if remove_success {
                            downloads.remove(&id);
                            finished.push(id.clone());
                        }
                    }
                }
            }
        }
        for op_id in aborting {
            self.cleanup(&op_id);
            tracing::info!(op_id, "volume restore download expired");
        }
        for op_id in removed {
            self.cleanup(&op_id);
        }
        for op_id in finished {
            tracing::info!(op_id, "volume restore archive downloaded");
        }
    }

    /// Mark the journal boundary for a terminal outcome. The runner's output
    /// is durable in the executed-op journal now, so op files can go.
    pub fn receipt_persisted(&self, op_id: &str) {
        self.cleanup(op_id);
    }

    /// Drop a finished download outcome after the control plane accepted it.
    pub fn receipt_acked(&self, op_id: &str) {
        let remove = {
            let mut downloads = self.downloads.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                downloads.get(op_id).map(|entry| &entry.state),
                Some(DownloadState::Finished(_))
            ) {
                downloads.remove(op_id).is_some()
            } else {
                false
            }
        };
        if remove {
            self.cleanup(op_id);
        }
    }

    pub async fn execute(&self, op: &CellOp) -> VolumeRestoreExecution {
        self.reap().await;
        let payload: RestorePayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(error) => {
                return VolumeRestoreExecution::Terminal(failed(
                    op,
                    E_INVALID,
                    &format!("payload: {error}"),
                ));
            }
        };
        if let Err(error) = payload.validate(op) {
            return VolumeRestoreExecution::Terminal(failed(op, E_INVALID, &error));
        }
        let Some(expires_at) = op.expires_at else {
            return VolumeRestoreExecution::Terminal(failed(op, E_INVALID, "missing expiresAt"));
        };
        let expires_ms = u64::try_from(expires_at).unwrap_or(0).saturating_mul(1000);
        let now = now_ms();
        if now >= expires_ms {
            return VolumeRestoreExecution::Terminal(expired(op));
        }

        enum Existing {
            None,
            Busy,
            Finished(CellOpAck),
        }
        let existing = {
            let downloads = self.downloads.lock().unwrap_or_else(|e| e.into_inner());
            match downloads.get(&op.id).map(|entry| &entry.state) {
                None => Existing::None,
                Some(DownloadState::Finished(ack)) => Existing::Finished(ack.clone()),
                Some(_) => Existing::Busy,
            }
        };
        match existing {
            Existing::Busy => return VolumeRestoreExecution::Defer,
            Existing::Finished(mut ack) => {
                ack.seq = op.seq;
                return VolumeRestoreExecution::Terminal(ack);
            }
            Existing::None => {}
        }

        let result_path = self.file(&op.id, RESULT_SUFFIX);
        if result_path.exists() {
            return self.on_result(op, &payload, &result_path);
        }
        let request_path = self.file(&op.id, REQUEST_SUFFIX);
        if request_path.exists() {
            return VolumeRestoreExecution::Defer;
        }
        if !self.runner_ready() {
            tracing::debug!(op_id = %op.id, "volume restore runner marker missing");
            return VolumeRestoreExecution::Defer;
        }

        if payload.phase == "apply" {
            return self.write_request(op, &payload, None, now, expires_ms);
        }
        if self.file(&op.id, SPOOL_SUFFIX).exists() {
            let spool = format!("{}{SPOOL_SUFFIX}", op.id);
            return self.write_request(op, &payload, Some(spool), now, expires_ms);
        }

        // A crashed or expired earlier attempt can leave a partial object.
        // It is definitionally unverified and never reused.
        let _ = std::fs::remove_file(self.file(&op.id, PARTIAL_SUFFIX));
        let permit = match self.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return VolumeRestoreExecution::Defer,
        };
        let job = DownloadJob {
            op: op.clone(),
            payload: payload.clone(),
            dir: self.dir.clone(),
        };
        let outcome = Arc::new(Mutex::new(None));
        let task_outcome = outcome.clone();
        let plane = self.plane.clone();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            let result = download(plane, job).await;
            *task_outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        });
        self.downloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                op.id.clone(),
                DownloadEntry {
                    state: DownloadState::Running(RunningDownload { handle, outcome }),
                    expires_ms,
                    seq: op.seq,
                },
            );
        tracing::info!(op_id = %op.id, bytes = payload.bytes, "volume restore download started");
        VolumeRestoreExecution::Defer
    }

    fn write_request(
        &self,
        op: &CellOp,
        payload: &RestorePayload,
        spool_file: Option<String>,
        now: u64,
        expires_ms: u64,
    ) -> VolumeRestoreExecution {
        let request = match RunnerRequest::from_payload(
            payload,
            op,
            spool_file,
            runner_deadline_ms(now, expires_ms),
        ) {
            Ok(request) => request,
            Err(error) => {
                return VolumeRestoreExecution::Terminal(failed(op, E_INVALID, &error));
            }
        };
        let path = self.file(&op.id, REQUEST_SUFFIX);
        match serde_json::to_vec(&request)
            .map_err(std::io::Error::other)
            .and_then(|bytes| of_securefs::atomic_write(&path, &bytes, 0o600))
        {
            Ok(()) => {
                tracing::info!(
                    op_id = %op.id,
                    phase = %payload.phase,
                    tenant = %payload.tenant,
                    container = %payload.container_id,
                    volume = %payload.volume_id,
                    "volume restore handed to runner"
                );
                VolumeRestoreExecution::Defer
            }
            Err(error) => {
                tracing::warn!(op_id = %op.id, %error, "volume restore request write failed");
                VolumeRestoreExecution::Defer
            }
        }
    }

    fn on_result(
        &self,
        op: &CellOp,
        payload: &RestorePayload,
        path: &Path,
    ) -> VolumeRestoreExecution {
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
            Ok(result) => result,
            Err(error) => {
                return VolumeRestoreExecution::Terminal(failed(
                    op,
                    E_RUNNER,
                    &format!("unreadable runner result: {error}"),
                ));
            }
        };
        if result.op_id != op.id {
            return VolumeRestoreExecution::Terminal(failed(
                op,
                E_RUNNER,
                "runner result opId mismatch",
            ));
        }
        if result.phase != payload.phase || result.restore_id != payload.restore_id {
            return VolumeRestoreExecution::Terminal(failed(
                op,
                E_RUNNER,
                "runner result phase/restoreId mismatch",
            ));
        }
        match result.status.as_str() {
            "FAILED" => {
                let code = result
                    .code
                    .as_deref()
                    .filter(|c| c.starts_with("E_VOLUME_RESTORE_") && c.len() <= 64)
                    .unwrap_or(E_RUNNER);
                let message = result.message.as_deref().unwrap_or("runner failed");
                VolumeRestoreExecution::Terminal(failed(op, code, message))
            }
            "DONE" => {
                let done = match done_result(payload, &result) {
                    Ok(done) => done,
                    Err(error) => {
                        return VolumeRestoreExecution::Terminal(failed(op, E_RUNNER, &error));
                    }
                };
                if let Err(error) = done.validate() {
                    return VolumeRestoreExecution::Terminal(failed(op, E_RUNNER, &error));
                }
                VolumeRestoreExecution::Terminal(done_ack(op.seq, &done))
            }
            _ => VolumeRestoreExecution::Terminal(failed(
                op,
                E_RUNNER,
                "unknown runner result status",
            )),
        }
    }
}

/// Validate and convert a runner DONE row into the exact control-plane
/// result. Measurements are runner-reported extracted bytes/files, never the
/// encrypted archive's metadata.
fn done_result(
    payload: &RestorePayload,
    result: &RunnerResult,
) -> Result<RestoreDoneResult, String> {
    let stage_id = result
        .stage_id
        .clone()
        .ok_or("DONE result missing stageId")?;
    if payload.phase == "apply" && payload.stage_id.as_deref() != Some(stage_id.as_str()) {
        return Err("apply result stageId does not match the confirmed stage".into());
    }
    if payload.phase == "prepare" && payload.stage_id.is_some() {
        return Err("prepare result unexpectedly carries an op stage".into());
    }
    let validation = result
        .validation
        .clone()
        .ok_or("DONE result missing validation")?;
    // Unlike the signed archive metadata, this byte count is plaintext
    // evidence. A valid volume can consist entirely of zero-length files, so
    // zero is legal here; `fileCount` is the non-empty payload proof.
    let bytes = result.bytes.ok_or("DONE result missing bytes")?;
    let file_count = result.file_count.ok_or("DONE result missing fileCount")?;
    Ok(RestoreDoneResult {
        phase: payload.phase.clone(),
        restore_id: payload.restore_id.clone(),
        stage_id,
        validation,
        bytes,
        file_count,
        duration_ms: result.duration_ms,
        pre_restore_volume: result.pre_restore_volume.clone(),
    })
}

struct DownloadWork {
    op: CellOp,
    payload: RestorePayload,
    dir: PathBuf,
}

/// Download and verify one archive. The error is already a terminal ack; the
/// presigned URL is never included in it.
async fn download(plane: Arc<RestorePlane>, job: DownloadJob) -> Result<(), CellOpAck> {
    let work = DownloadWork {
        dir: job.dir.clone(),
        op: job.op,
        payload: job.payload,
    };
    let fail = |code: &str, message: String| failed_ack(work.op.seq, code, &message);
    let response = match plane.download_url(&work.op.id).await {
        Ok(response) => response,
        Err(error) => return Err(fail(E_DOWNLOAD, error)),
    };
    let partial = work.dir.join(format!("{}{PARTIAL_SUFFIX}", work.op.id));
    let final_path = work.dir.join(format!("{}{SPOOL_SUFFIX}", work.op.id));
    plane
        .download_archive(
            &response,
            work.payload.bytes,
            &work.payload.sha256,
            partial,
            final_path,
        )
        .await
        .map_err(|error| {
            let code = if error.contains("sha256")
                || error.contains("byte count")
                || error.contains("larger than")
                || error.contains("metadata")
            {
                E_INTEGRITY
            } else {
                E_DOWNLOAD
            };
            fail(code, error)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> CellOp {
        CellOp {
            id: "op_restore_01".into(),
            seq: 21,
            kind: VOLUME_RESTORE_KIND.into(),
            worker_id: String::new(),
            resource_key: "vol_01".into(),
            payload: serde_json::json!({}),
            tenant_id: None,
            expires_at: Some(1_767_225_600),
        }
    }

    fn payload(phase: &str) -> RestorePayload {
        RestorePayload {
            phase: phase.into(),
            restore_id: "vres_01".into(),
            backup_id: "vbk_01".into(),
            tenant: "tn_01".into(),
            container_id: "ct_01".into(),
            volume_id: "vol_01".into(),
            bytes: 15_728_640,
            sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            payload_kind: "volume-tar".into(),
            validation: "volume-shape".into(),
            recipient_public_key: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
                .into(),
            apply_mode: "swap-existing".into(),
            pre_restore_grace_days: 7,
            stage_id: (phase == "apply").then(|| "ofrestore-stage-01".into()),
        }
    }

    #[test]
    fn payload_validation_is_phase_exact() {
        let op = op();
        payload("prepare").validate(&op).unwrap();
        payload("apply").validate(&op).unwrap();
        let mut missing_stage = payload("apply");
        missing_stage.stage_id = None;
        assert!(missing_stage.validate(&op).is_err());
        let mut prepare_with_stage = payload("prepare");
        prepare_with_stage.stage_id = Some("ofrestore-stage-01".into());
        assert!(prepare_with_stage.validate(&op).is_err());
        let mut wrong_volume = payload("prepare");
        wrong_volume.volume_id = "vol_other".into();
        assert!(wrong_volume.validate(&op).is_err());
    }

    #[test]
    fn done_result_requires_the_apply_pre_restore_volume() {
        let mut result = RestoreDoneResult {
            phase: "apply".into(),
            restore_id: "vres_01".into(),
            stage_id: "ofrestore-stage-01".into(),
            validation: "volume-shape".into(),
            bytes: 15_204_352,
            file_count: 1,
            duration_ms: 12,
            pre_restore_volume: None,
        };
        assert!(result.validate().is_err());
        result.pre_restore_volume = Some("of-prerestore-vol-01-01".into());
        result.validate().unwrap();
        result.phase = "prepare".into();
        assert!(result.validate().is_err());
        result.pre_restore_volume = None;
        result.validate().unwrap();
    }

    #[test]
    fn done_result_accepts_zero_plaintext_bytes_when_files_exist() {
        let mut runner = RunnerResult {
            op_id: "op_restore_01".into(),
            status: "DONE".into(),
            phase: "prepare".into(),
            restore_id: "vres_01".into(),
            stage_id: Some("ofrestore-stage-01".into()),
            validation: Some("volume-shape".into()),
            bytes: Some(0),
            file_count: Some(3),
            pre_restore_volume: None,
            duration_ms: 7,
            code: None,
            message: None,
        };
        let done = done_result(&payload("prepare"), &runner).unwrap();
        assert_eq!(done.bytes, 0);
        done.validate().unwrap();

        runner.file_count = Some(0);
        let done = done_result(&payload("prepare"), &runner).unwrap();
        assert!(done.validate().is_err());
    }

    #[test]
    fn runner_request_separates_prepare_spool_from_apply() {
        let op = op();
        let prepare = payload("prepare");
        RunnerRequest::from_payload(
            &prepare,
            &op,
            Some("op_restore_01.tar.zst.age".into()),
            1_767_225_600_000,
        )
        .unwrap();
        assert!(RunnerRequest::from_payload(&prepare, &op, None, 1_767_225_600_000).is_err());
        let apply = payload("apply");
        RunnerRequest::from_payload(&apply, &op, None, 1_767_225_600_000).unwrap();
        assert!(
            RunnerRequest::from_payload(
                &apply,
                &op,
                Some("op_restore_01.tar.zst.age".into()),
                1_767_225_600_000,
            )
            .is_err()
        );
    }

    async fn start_plane_and_object(object: Vec<u8>) -> String {
        use axum::extract::Path as AxumPath;
        use axum::http::HeaderMap;
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use sha2::{Digest, Sha256};
        use std::sync::Arc;

        let object = Arc::new(object);
        let sha = hex::encode(Sha256::digest(object.as_slice()));
        let bytes = object.len() as u64;
        let download_object = object.clone();
        let app = axum::Router::new()
            .route(
                "/api/internal/clusters/cell-1/of/volume-restores/{op}/download-url",
                post(move |AxumPath(_op): AxumPath<String>, headers: HeaderMap| {
                    let sha = sha.clone();
                    async move {
                        let host = headers
                            .get(axum::http::header::HOST)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("127.0.0.1")
                            .to_string();
                        axum::Json(serde_json::json!({
                            "data": {
                                "url": format!("http://{host}/object"),
                                "method": "GET",
                                "expiresAt": (chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
                                "bytes": bytes,
                                "sha256": sha,
                            }
                        }))
                    }
                }),
            )
            .route(
                "/object",
                get(move || {
                    let object = download_object.clone();
                    async move { object.as_ref().clone().into_response() }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn executor(
        tmp: &tempfile::TempDir,
        plane: Arc<RestorePlane>,
        marker: bool,
    ) -> VolumeRestoreExecutor {
        let exec = VolumeRestoreExecutor::new(tmp.path(), plane).unwrap();
        if marker {
            std::fs::write(exec.dir.join(RUNNER_MARKER), br#"{"version":1}"#).unwrap();
        }
        exec
    }

    fn executable_op(phase: &str, seq: i64) -> CellOp {
        let mut op = op();
        op.seq = seq;
        op.payload = serde_json::to_value(payload(phase)).unwrap();
        op.expires_at = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + 3600,
        );
        op
    }

    async fn wait_for(path: &Path) {
        for _ in 0..300 {
            if path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{} never appeared", path.display());
    }

    #[tokio::test]
    async fn prepare_downloads_verifies_and_hands_exact_spool_to_runner() {
        let object = b"verified encrypted object bytes".to_vec();
        let sha = hex::encode(sha2::Sha256::digest(&object));
        let base = start_plane_and_object(object.clone()).await;
        let plane = Arc::new(
            RestorePlane::new(
                &base,
                "cell-1",
                "cell-token",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let exec = executor(&tmp, plane, true);
        let mut op = executable_op("prepare", 51);
        op.payload["sha256"] = serde_json::Value::String(sha.clone());
        op.payload["bytes"] = serde_json::json!(object.len() as u64);

        assert_eq!(
            exec.execute(&op).await,
            VolumeRestoreExecution::Defer,
            "first call starts the bounded download"
        );
        let spool = exec.file(&op.id, SPOOL_SUFFIX);
        wait_for(&spool).await;
        assert_eq!(std::fs::read(&spool).unwrap(), object);

        let request_path = exec.file(&op.id, REQUEST_SUFFIX);
        for _ in 0..100 {
            assert_eq!(exec.execute(&op).await, VolumeRestoreExecution::Defer);
            if request_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let request: RunnerRequest =
            serde_json::from_slice(&std::fs::read(&request_path).unwrap()).unwrap();
        assert_eq!(request.phase, "prepare");
        assert_eq!(request.sha256, sha);
        assert_eq!(request.bytes, object.len() as u64);
        assert_eq!(
            request.spool_file.as_deref(),
            Some("op_restore_01.tar.zst.age")
        );
        assert!(request.deadline_unix_ms < op.expires_at.unwrap() as u64 * 1000);

        let runner_done = RunnerResult {
            op_id: op.id.clone(),
            status: "DONE".into(),
            phase: "prepare".into(),
            restore_id: "vres_01".into(),
            stage_id: Some("ofrestore-stage-01".into()),
            validation: Some("volume-shape".into()),
            bytes: Some(123),
            file_count: Some(2),
            pre_restore_volume: None,
            duration_ms: 7,
            code: None,
            message: None,
        };
        std::fs::write(
            exec.file(&op.id, RESULT_SUFFIX),
            serde_json::to_vec(&runner_done).unwrap(),
        )
        .unwrap();
        let terminal = exec.execute(&op).await;
        let VolumeRestoreExecution::Terminal(ack) = terminal else {
            panic!("runner result did not become a terminal ack: {terminal:?}");
        };
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["stageId"], "ofrestore-stage-01");
        assert_eq!(result["bytes"], 123);
        assert_eq!(result["fileCount"], 2);
    }

    #[tokio::test]
    async fn digest_mismatch_never_writes_a_runner_request() {
        let object = b"object bytes".to_vec();
        let base = start_plane_and_object(object.clone()).await;
        let plane = Arc::new(
            RestorePlane::new(
                &base,
                "cell-1",
                "cell-token",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let exec = executor(&tmp, plane, true);
        let mut op = executable_op("prepare", 52);
        op.payload["bytes"] = serde_json::json!(object.len() as u64);
        op.payload["sha256"] = serde_json::Value::String("0".repeat(64));

        assert_eq!(exec.execute(&op).await, VolumeRestoreExecution::Defer);
        let mut terminal = None;
        for _ in 0..300 {
            if let VolumeRestoreExecution::Terminal(ack) = exec.execute(&op).await {
                terminal = Some(ack);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ack = terminal.expect("digest mismatch never finished");
        assert_eq!(ack.status, "FAILED");
        assert!(
            ack.error
                .as_deref()
                .unwrap_or_default()
                .contains(E_INTEGRITY),
            "{}",
            ack.error.as_deref().unwrap_or_default()
        );
        assert!(!exec.file(&op.id, SPOOL_SUFFIX).exists());
        assert!(!exec.file(&op.id, REQUEST_SUFFIX).exists());
    }

    #[tokio::test]
    async fn oversized_runner_result_is_rejected_before_parsing() {
        let base = start_plane_and_object(b"unused".to_vec()).await;
        let plane = Arc::new(
            RestorePlane::new(
                &base,
                "cell-1",
                "cell-token",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let exec = executor(&tmp, plane, true);
        let op = executable_op("apply", 54);
        assert_eq!(exec.execute(&op).await, VolumeRestoreExecution::Defer);
        std::fs::write(exec.file(&op.id, RESULT_SUFFIX), vec![b'x'; 65 * 1024]).unwrap();
        let VolumeRestoreExecution::Terminal(ack) = exec.execute(&op).await else {
            panic!("oversized result did not become terminal");
        };
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.as_deref().unwrap_or_default().contains(E_RUNNER));
    }

    #[tokio::test]
    async fn runner_failure_with_exact_identity_preserves_its_error_code() {
        let base = start_plane_and_object(b"unused".to_vec()).await;
        let plane = Arc::new(
            RestorePlane::new(
                &base,
                "cell-1",
                "cell-token",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let exec = executor(&tmp, plane, true);
        let op = executable_op("apply", 55);
        assert_eq!(exec.execute(&op).await, VolumeRestoreExecution::Defer);
        let runner_failed = RunnerResult {
            op_id: op.id.clone(),
            status: "FAILED".into(),
            phase: "apply".into(),
            restore_id: "vres_01".into(),
            stage_id: None,
            validation: None,
            bytes: None,
            file_count: None,
            pre_restore_volume: None,
            duration_ms: 3,
            code: Some(E_CONFLICT.into()),
            message: Some("target container is not stopped in desired state".into()),
        };
        std::fs::write(
            exec.file(&op.id, RESULT_SUFFIX),
            serde_json::to_vec(&runner_failed).unwrap(),
        )
        .unwrap();
        let VolumeRestoreExecution::Terminal(ack) = exec.execute(&op).await else {
            panic!("runner failure did not become terminal");
        };
        assert_eq!(ack.status, "FAILED");
        let error = ack.error.as_deref().unwrap_or_default();
        assert!(error.contains(E_CONFLICT), "{error}");
        assert!(!error.contains(E_RUNNER), "{error}");
        assert!(error.contains("not stopped"), "{error}");
    }

    #[tokio::test]
    async fn apply_writes_no_spool_and_requires_runner_readiness() {
        let base = start_plane_and_object(b"unused".to_vec()).await;
        let plane = Arc::new(
            RestorePlane::new(
                &base,
                "cell-1",
                "cell-token",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let tmp = tempfile::TempDir::new().unwrap();
        let op = executable_op("apply", 53);
        let unready = executor(&tmp, plane.clone(), false);
        assert_eq!(unready.execute(&op).await, VolumeRestoreExecution::Defer);
        assert!(!unready.file(&op.id, REQUEST_SUFFIX).exists());

        let exec = executor(&tmp, plane, true);
        assert_eq!(exec.execute(&op).await, VolumeRestoreExecution::Defer);
        let request: RunnerRequest =
            serde_json::from_slice(&std::fs::read(exec.file(&op.id, REQUEST_SUFFIX)).unwrap())
                .unwrap();
        assert_eq!(request.phase, "apply");
        assert_eq!(request.stage_id.as_deref(), Some("ofrestore-stage-01"));
        assert_eq!(request.spool_file, None);
    }
}
