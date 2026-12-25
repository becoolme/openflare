//! `CONTAINER_MIGRATION_PREPARE` cell ops -- controller half.
//!
//! The controller validates the plane operation and hands it to the
//! co-located `of-container-runner` through
//! `<standalone.dir>/container-migrations/`. The runner owns Docker, registry
//! credentials and the ephemeral age private key. This process only forwards
//! the bounded public preparation evidence into the cell-op ACK.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::execset::{CellOp, CellOpAck};

pub const MIGRATION_PREPARE_KIND: &str = "CONTAINER_MIGRATION_PREPARE";
pub const DIR: &str = "container-migrations";
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const MARKER_VERSION: u32 = 1;
pub const MAX_VOLUMES: usize = 64;

/// Stable cell-contract error codes. The control plane classifies migration
/// preparation failures by these literals; detail text after the colon is
/// diagnostic only.
pub const E_INVALID: &str = "E_MIGRATION_PREPARE_INVALID";
pub const E_TARGET_VOLUME_NON_EMPTY: &str = "E_MIGRATION_PREPARE_TARGET_VOLUME_NON_EMPTY";
pub const E_TARGET_VOLUME_CONFLICT: &str = "E_MIGRATION_PREPARE_TARGET_VOLUME_CONFLICT";
pub const E_IMAGE_PULL: &str = "E_MIGRATION_PREPARE_IMAGE_PULL";
pub const E_REGISTRY_CREDENTIAL: &str = "E_MIGRATION_PREPARE_REGISTRY_CREDENTIAL";
pub const E_RUNNER: &str = "E_MIGRATION_PREPARE_RUNNER";
pub const E_TIMEOUT: &str = "E_MIGRATION_PREPARE_TIMEOUT";
pub const E_IO: &str = "E_MIGRATION_PREPARE_IO";

pub const SWEEP_INTERVAL_MS: u64 = 60_000;
/// Prepare ops live for one hour. Abandoned request/result files are
/// reclaimed well after the last legitimate redelivery.
pub const ORPHAN_TTL_MS: u64 = 3 * 3600 * 1000;
pub const DEADLINE_GRACE_MS: u64 = SWEEP_INTERVAL_MS;
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const MAX_RESULT_BYTES: u64 = 64 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

pub fn is_migration_prepare_kind(kind: &str) -> bool {
    kind == MIGRATION_PREPARE_KIND
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareVolume {
    pub volume_id: String,
    pub name: String,
}

/// Op payload minted by the control plane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparePayload {
    pub migration_id: String,
    pub tenant: String,
    pub container_id: String,
    pub image: String,
    pub image_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_credential_ref: Option<String>,
    pub volumes: Vec<PrepareVolume>,
}

/// `<opId>.request.json` -- the runner's input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerRequest {
    pub op_id: String,
    pub migration_id: String,
    pub tenant: String,
    pub container_id: String,
    pub image: String,
    pub image_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_credential_ref: Option<String>,
    pub volumes: Vec<PrepareVolume>,
    pub deadline_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeResult {
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<String>,
    pub state: String,
    pub safe: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// `<opId>.result.json` -- the runner's output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerResult {
    pub op_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pulled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<Vec<VolumeResult>>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub enum MigrationPrepareExecution {
    Terminal(CellOpAck),
    Defer,
}

pub struct MigrationPrepareExecutor {
    dir: PathBuf,
    last_sweep_ms: std::sync::Mutex<u64>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Identifier charset shared with the control-plane container spec:
/// `[A-Za-z0-9_.:-]`, 1..=128. These values are not used as local file names;
/// only the op id is, and it keeps the stricter `safe_id` rule.
fn valid_control_identifier(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn valid_volume_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.bytes().any(|b| b.is_ascii_control() || b == b'/')
}

/// Control-plane credential refs use the container-spec identifier charset,
/// which includes `:` (unlike the stricter local file-name id rule).
fn valid_credential_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn normalize_digest(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| hex.to_string())
}

/// Construct the digest-only pull reference. A tag on `image` is never pulled:
/// only the repository identity is retained and `imageDigest` is appended.
pub fn digest_reference(image: &str, image_digest: &str) -> Result<String, String> {
    let digest = normalize_digest(image_digest).ok_or_else(|| "invalid imageDigest".to_string())?;
    if image.len() > 512
        || image.is_empty()
        || image.contains("://")
        || image
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return Err("invalid image".into());
    }
    let (repository, pinned) = match image.rsplit_once('@') {
        Some((repository, pinned)) => {
            let pinned_hex =
                normalize_digest(pinned).ok_or_else(|| "invalid image digest".to_string())?;
            if pinned_hex != digest {
                return Err("image digest does not match imageDigest".into());
            }
            (repository, true)
        }
        None => (image, false),
    };
    if repository.is_empty() || repository.split('/').any(|part| part.is_empty()) {
        return Err("invalid image repository".into());
    }
    let repository = if pinned {
        repository.to_string()
    } else {
        match repository.rfind(':') {
            Some(colon) if repository.rfind('/').is_none_or(|slash| colon > slash) => {
                repository[..colon].to_string()
            }
            _ => repository.to_string(),
        }
    };
    let reference = format!("{repository}@sha256:{digest}");
    if !of_config::valid_digest_image_reference(&reference) {
        return Err("image does not form a valid digest-pinned reference".into());
    }
    Ok(reference)
}

fn valid_age_recipient(value: &str) -> bool {
    value.len() == 62
        && value.starts_with("age1")
        && value[4..].bytes().all(|b| {
            matches!(
                b,
                b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'
            )
        })
}

fn valid_error_code(code: &str) -> bool {
    matches!(
        code,
        E_INVALID
            | E_TARGET_VOLUME_NON_EMPTY
            | E_TARGET_VOLUME_CONFLICT
            | E_IMAGE_PULL
            | E_REGISTRY_CREDENTIAL
            | E_RUNNER
            | E_TIMEOUT
            | E_IO
    )
}

fn failed(op: &CellOp, code: &str, message: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(format!(
            "{code}: {}",
            crate::execset::truncate_utf16(message, MAX_ERROR_MESSAGE_CHARS).0
        )),
    }
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("dispatch deadline passed".into()),
    }
}

impl PreparePayload {
    fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("migrationId", &self.migration_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
        ] {
            if !valid_control_identifier(value) {
                return Err(format!("invalid {label}"));
            }
        }
        digest_reference(&self.image, &self.image_digest)?;
        if let Some(credential) = &self.image_credential_ref {
            if !valid_credential_ref(credential) {
                return Err("invalid imageCredentialRef".into());
            }
        }
        if self.volumes.len() > MAX_VOLUMES {
            return Err("too many volumes".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        for volume in &self.volumes {
            if !valid_control_identifier(&volume.volume_id) {
                return Err("invalid volumeId".into());
            }
            if !valid_volume_name(&volume.name) {
                return Err("invalid volume name".into());
            }
            if !ids.insert(volume.volume_id.as_str()) || !names.insert(volume.name.as_str()) {
                return Err("duplicate volume identity".into());
            }
        }
        Ok(())
    }
}

impl MigrationPrepareExecutor {
    pub fn new(standalone_dir: &Path) -> Self {
        Self {
            dir: standalone_dir.join(DIR),
            last_sweep_ms: std::sync::Mutex::new(0),
        }
    }

    fn file(&self, op_id: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{op_id}{suffix}"))
    }

    pub fn runner_ready(&self) -> bool {
        let marker = std::fs::read(self.dir.join(RUNNER_MARKER))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        marker.and_then(|marker| marker.get("version").and_then(|v| v.as_u64()))
            == Some(MARKER_VERSION as u64)
    }

    fn cleanup(&self, op_id: &str) {
        // `receipt_persisted` runs even for an op rejected before validation
        // could write anything. Never turn an unchecked op id into a path:
        // `../` must not make cleanup reach outside this directory.
        if !safe_id(op_id) {
            return;
        }
        for suffix in [REQUEST_SUFFIX, RESULT_SUFFIX] {
            let path = self.file(op_id, suffix);
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(%error, op_id, "migration prepare cleanup failed");
                }
            }
        }
    }

    fn terminal(&self, ack: CellOpAck) -> MigrationPrepareExecution {
        MigrationPrepareExecution::Terminal(ack)
    }

    /// Mark the durable journal boundary for a terminal outcome. Until this
    /// point the runner files must survive: they are the only way to rebuild
    /// the same outcome if the controller crashes before `ExecutedSet` syncs.
    pub fn receipt_persisted(&self, op_id: &str) {
        self.cleanup(op_id);
    }

    fn maybe_sweep(&self, current_op_id: &str, now: u64) {
        {
            let mut last = self.last_sweep_ms.lock().unwrap_or_else(|e| e.into_inner());
            if *last != 0 && now.saturating_sub(*last) < SWEEP_INTERVAL_MS {
                return;
            }
            *last = now;
        }
        let removed = self.sweep_stale(current_op_id, now);
        if removed > 0 {
            tracing::debug!(removed, "swept abandoned migration prepare files");
        }
    }

    fn sweep_stale(&self, current_op_id: &str, now_ms: u64) -> usize {
        #[derive(Default)]
        struct Stem {
            has_request: bool,
            has_result: bool,
            deadline_ms: Option<u64>,
            oldest_mtime_ms: Option<u64>,
        }
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut stems: std::collections::BTreeMap<String, Stem> = std::collections::BTreeMap::new();
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let (stem, is_request) = if let Some(stem) = name.strip_suffix(REQUEST_SUFFIX) {
                (stem, true)
            } else if let Some(stem) = name.strip_suffix(RESULT_SUFFIX) {
                (stem, false)
            } else {
                continue;
            };
            if !safe_id(stem) || stem == current_op_id {
                continue;
            }
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64);
            let slot = stems.entry(stem.to_string()).or_default();
            slot.oldest_mtime_ms = slot
                .oldest_mtime_ms
                .map_or(mtime_ms, |old| Some(old.min(mtime_ms.unwrap_or(old))));
            if is_request {
                slot.has_request = true;
                if meta.len() <= MAX_REQUEST_BYTES {
                    if let Ok(bytes) = std::fs::read(entry.path()) {
                        if let Ok(request) = serde_json::from_slice::<RunnerRequest>(&bytes) {
                            slot.deadline_ms = Some(request.deadline_unix_ms);
                        }
                    }
                }
            } else {
                slot.has_result = true;
            }
        }
        let orphan_past_ttl = |stem: &Stem| {
            stem.oldest_mtime_ms
                .is_some_and(|mtime| now_ms.saturating_sub(mtime) >= ORPHAN_TTL_MS)
        };
        let mut removed = 0;
        for (stem, slot) in &stems {
            let stale = match slot.deadline_ms {
                Some(deadline) => now_ms >= deadline.saturating_add(DEADLINE_GRACE_MS),
                None => orphan_past_ttl(slot),
            };
            if !stale {
                continue;
            }
            for suffix in [REQUEST_SUFFIX, RESULT_SUFFIX] {
                let present = if suffix == REQUEST_SUFFIX {
                    slot.has_request
                } else {
                    slot.has_result
                };
                if !present {
                    continue;
                }
                match std::fs::remove_file(self.file(stem, suffix)) {
                    Ok(()) => removed += 1,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        tracing::warn!(%error, op_id = %stem, "migration prepare orphan sweep failed");
                    }
                }
            }
        }
        removed
    }

    pub async fn execute(&self, op: &CellOp) -> MigrationPrepareExecution {
        self.maybe_sweep(&op.id, now_ms());
        if !safe_id(&op.id) {
            return MigrationPrepareExecution::Terminal(failed(op, E_INVALID, "invalid op id"));
        }
        let payload: PreparePayload = match serde_json::from_value(op.payload.clone()) {
            Ok(payload) => payload,
            Err(error) => {
                return MigrationPrepareExecution::Terminal(failed(
                    op,
                    E_INVALID,
                    &format!("payload: {error}"),
                ))
            }
        };
        if op.resource_key != payload.container_id {
            return MigrationPrepareExecution::Terminal(failed(
                op,
                E_INVALID,
                "payload containerId does not match the operation resource",
            ));
        }
        if let Err(error) = payload.validate() {
            return MigrationPrepareExecution::Terminal(failed(op, E_INVALID, &error));
        }
        let Some(expires_at) = op.expires_at else {
            return MigrationPrepareExecution::Terminal(failed(op, E_INVALID, "missing expiresAt"));
        };
        let expires_ms = u64::try_from(expires_at).unwrap_or(0).saturating_mul(1000);
        let now = now_ms();
        if now >= expires_ms {
            return self.terminal(expired(op));
        }
        let result_path = self.file(&op.id, RESULT_SUFFIX);
        if result_path.exists() {
            return self.on_result(op, &payload, &result_path);
        }
        let request_path = self.file(&op.id, REQUEST_SUFFIX);
        if request_path.exists() {
            return MigrationPrepareExecution::Defer;
        }
        if !self.runner_ready() {
            tracing::debug!(op_id = %op.id, "migration prepare runner marker missing");
            return MigrationPrepareExecution::Defer;
        }
        let request = RunnerRequest {
            op_id: op.id.clone(),
            migration_id: payload.migration_id,
            tenant: payload.tenant,
            container_id: payload.container_id,
            image: payload.image,
            image_digest: payload.image_digest,
            image_credential_ref: payload.image_credential_ref,
            volumes: payload.volumes,
            deadline_unix_ms: expires_ms,
        };
        match serde_json::to_vec(&request)
            .map_err(std::io::Error::other)
            .and_then(|bytes| of_securefs::atomic_write(&request_path, &bytes, 0o600))
        {
            Ok(()) => {
                tracing::info!(op_id = %op.id, migration = %request.migration_id, container = %request.container_id, "migration prepare handed to runner");
                MigrationPrepareExecution::Defer
            }
            Err(error) => {
                tracing::warn!(op_id = %op.id, %error, "migration prepare request write failed");
                MigrationPrepareExecution::Defer
            }
        }
    }

    fn on_result(
        &self,
        op: &CellOp,
        payload: &PreparePayload,
        path: &Path,
    ) -> MigrationPrepareExecution {
        let result = match std::fs::File::open(path)
            .map_err(|error| error.to_string())
            .and_then(|file| {
                use std::io::Read as _;
                let mut bytes = Vec::new();
                file.take(MAX_RESULT_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                if bytes.len() as u64 > MAX_RESULT_BYTES {
                    return Err("runner result exceeds the read size bound".into());
                }
                serde_json::from_slice::<RunnerResult>(&bytes).map_err(|error| error.to_string())
            }) {
            Ok(result) => result,
            Err(error) => {
                return self.terminal(failed(
                    op,
                    E_RUNNER,
                    &format!("unreadable runner result: {error}"),
                ))
            }
        };
        if result.op_id != op.id {
            return self.terminal(failed(op, E_RUNNER, "runner result opId mismatch"));
        }
        match result.status.as_str() {
            "FAILED" => {
                let code = result
                    .code
                    .as_deref()
                    .filter(|code| valid_error_code(code))
                    .unwrap_or(E_RUNNER);
                let message = result.message.as_deref().unwrap_or("runner failed");
                self.terminal(failed(op, code, message))
            }
            "DONE" => self.on_done(op, payload, result),
            _ => self.terminal(failed(op, E_RUNNER, "unknown runner result status")),
        }
    }

    fn on_done(
        &self,
        op: &CellOp,
        payload: &PreparePayload,
        result: RunnerResult,
    ) -> MigrationPrepareExecution {
        let (
            Some(migration_id),
            Some(container_id),
            Some(image_digest),
            Some(image_pulled),
            Some(ready),
            Some(recipient_public_key),
            Some(volumes),
        ) = (
            result.migration_id,
            result.container_id,
            result.image_digest,
            result.image_pulled,
            result.ready,
            result.recipient_public_key,
            result.volumes,
        )
        else {
            return self.terminal(failed(op, E_RUNNER, "DONE result missing fields"));
        };
        let expected_digest = normalize_digest(&payload.image_digest).unwrap_or_default();
        if migration_id != payload.migration_id
            || container_id != payload.container_id
            || normalize_digest(&image_digest).as_deref() != Some(expected_digest.as_str())
            || !image_pulled
            || !ready
            || !valid_age_recipient(&recipient_public_key)
            || result.duration_ms > 24 * 3600 * 1000
        {
            return self.terminal(failed(op, E_RUNNER, "invalid DONE result"));
        }
        let expected_ids: std::collections::BTreeSet<&str> = payload
            .volumes
            .iter()
            .map(|volume| volume.volume_id.as_str())
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        for volume in &volumes {
            let state_ok = matches!(volume.state.as_str(), "absent" | "empty");
            let valid_entry = expected_ids.contains(volume.volume_id.as_str())
                && seen.insert(volume.volume_id.as_str())
                && volume.name.as_deref().is_none_or(|name| {
                    payload.volumes.iter().any(|expected| {
                        expected.volume_id == volume.volume_id && expected.name == name
                    })
                })
                && volume
                    .volume_name
                    .as_deref()
                    .is_none_or(|name| !name.is_empty() && name.len() <= 128)
                && matches!(
                    volume.state.as_str(),
                    "absent" | "empty" | "non-empty" | "occupied" | "unknown"
                )
                && volume
                    .evidence
                    .as_deref()
                    .is_none_or(|evidence| !evidence.is_empty() && evidence.len() <= 256);
            if !valid_entry {
                return self.terminal(failed(op, E_RUNNER, "invalid DONE volume evidence"));
            }
            if !state_ok || !volume.safe {
                let code = if volume.state == "non-empty" {
                    E_TARGET_VOLUME_NON_EMPTY
                } else {
                    E_TARGET_VOLUME_CONFLICT
                };
                return self.terminal(failed(
                    op,
                    code,
                    &format!("target volume {} is not safe to write", volume.volume_id),
                ));
            }
        }
        if seen.len() != expected_ids.len() {
            return self.terminal(failed(op, E_RUNNER, "DONE volume evidence incomplete"));
        }
        // Runner evidence may carry local corroborating fields (`name`,
        // `volumeName`) for validation. The migration DONE contract carries
        // only the fields below; do not leak runner-local detail, and omit
        // optional evidence when absent rather than emitting null.
        let ack_volumes: Vec<serde_json::Value> = volumes
            .iter()
            .map(|volume| {
                let mut entry = serde_json::Map::new();
                entry.insert(
                    "volumeId".into(),
                    serde_json::Value::String(volume.volume_id.clone()),
                );
                entry.insert(
                    "state".into(),
                    serde_json::Value::String(volume.state.clone()),
                );
                entry.insert("safe".into(), serde_json::Value::Bool(volume.safe));
                if let Some(evidence) = &volume.evidence {
                    entry.insert(
                        "evidence".into(),
                        serde_json::Value::String(evidence.clone()),
                    );
                }
                serde_json::Value::Object(entry)
            })
            .collect();
        let ack = CellOpAck {
            bookmark: None,
            seq: op.seq,
            status: "DONE",
            result: Some(serde_json::json!({
                "migrationId": migration_id,
                "containerId": container_id,
                "imageDigest": image_digest,
                "imagePulled": true,
                "ready": true,
                "recipientPublicKey": recipient_public_key,
                "volumes": ack_volumes,
                "durationMs": result.duration_ms,
            })),
            error: None,
        };
        self.terminal(ack)
    }
}

/// Build the production executor from the optional `[standalone]` section.
/// Startup may race the runner, so an absent marker is a warning here; the
/// reconcile loop keeps refreshing the capability bit.
pub fn executor(
    standalone: Option<&crate::standalone::StandaloneConfig>,
) -> Option<std::sync::Arc<MigrationPrepareExecutor>> {
    let exec = standalone
        .map(|standalone| std::sync::Arc::new(MigrationPrepareExecutor::new(&standalone.dir)));
    if let Some(exec) = &exec {
        if !exec.runner_ready() {
            tracing::warn!(
                "migration prepare runner has not advertised support yet; capability stays off"
            );
        }
    }
    exec
}

/// Whether the wired executor's runner generation has advertised support.
pub fn ready(exec: &Option<std::sync::Arc<MigrationPrepareExecutor>>) -> bool {
    exec.as_ref().is_some_and(|exec| exec.runner_ready())
}

/// Refresh the dynamic ACK bit as either process starts or upgrades.
pub fn refresh_capability(
    controller: &mut crate::controller::CellController,
    exec: Option<&std::sync::Arc<MigrationPrepareExecutor>>,
) {
    if let Some(exec) = exec {
        controller.set_container_migration_prepare_capability(exec.runner_ready());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> String {
        "a".repeat(64)
    }

    fn payload() -> PreparePayload {
        PreparePayload {
            migration_id: "mig_1".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            image: "ghcr.io/acme/api:1.2.3".into(),
            image_digest: digest(),
            image_credential_ref: None,
            volumes: vec![PrepareVolume {
                volume_id: "vol_1".into(),
                name: "data".into(),
            }],
        }
    }

    fn op(payload: PreparePayload) -> CellOp {
        CellOp {
            id: "op1".into(),
            seq: 7,
            kind: MIGRATION_PREPARE_KIND.into(),
            worker_id: String::new(),
            resource_key: "c1".into(),
            payload: serde_json::to_value(payload).unwrap(),
            tenant_id: None,
            expires_at: Some(now_ms() as i64 / 1000 + 300),
        }
    }

    fn marker(root: &Path) {
        let dir = root.join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(RUNNER_MARKER), r#"{"version":1}"#).unwrap();
    }

    #[tokio::test]
    async fn invalid_payload_fails_permanently_without_runner() {
        let root = tempfile::tempdir().unwrap();
        let exec = MigrationPrepareExecutor::new(root.path());
        let mut bad = payload();
        bad.image_digest = "not-a-digest".into();
        let outcome = exec.execute(&op(bad)).await;
        let MigrationPrepareExecution::Terminal(ack) = outcome else {
            panic!("invalid payload must terminate");
        };
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().starts_with(E_INVALID));
    }

    #[tokio::test]
    async fn resource_key_mismatch_fails_permanently_without_runner() {
        let root = tempfile::tempdir().unwrap();
        let exec = MigrationPrepareExecutor::new(root.path());
        let mut op = op(payload());
        op.resource_key = "other-container".into();
        let MigrationPrepareExecution::Terminal(ack) = exec.execute(&op).await else {
            panic!("resource mismatch must terminate");
        };
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().starts_with(E_INVALID));
        assert!(!root.path().join(DIR).exists());
    }

    #[test]
    fn age_recipient_shape_uses_the_contract_charset() {
        assert!(valid_age_recipient(&format!("age1{}", "q".repeat(58))));
        for excluded in ["1", "b", "i", "o"] {
            assert!(
                !valid_age_recipient(&format!("age1{}", excluded.repeat(58))),
                "recipient charset accepted excluded character {excluded}"
            );
        }
    }

    #[tokio::test]
    async fn unsafe_op_id_is_rejected_before_any_runner_file_write() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let mut op = op(payload());
        op.id = "../escape".into();
        let MigrationPrepareExecution::Terminal(ack) = exec.execute(&op).await else {
            panic!("unsafe op id must terminate");
        };
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().starts_with(E_INVALID));
        assert!(!root.path().join("escape.request.json").exists());
    }

    #[tokio::test]
    async fn unsafe_op_id_never_escapes_cleanup_after_journaling() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let outside = root.path().join("escape.request.json");
        std::fs::write(&outside, b"keep").unwrap();
        let mut op = op(payload());
        op.id = "../escape".into();
        let MigrationPrepareExecution::Terminal(_) = exec.execute(&op).await else {
            panic!("unsafe op id must terminate");
        };
        exec.receipt_persisted(&op.id);
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
    }

    #[test]
    fn sweep_removes_expired_abandoned_request_and_result() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let op = op(payload());
        std::fs::create_dir_all(root.path().join(DIR)).unwrap();
        let request = payload();
        let request = RunnerRequest {
            op_id: op.id.clone(),
            migration_id: request.migration_id,
            tenant: request.tenant,
            container_id: request.container_id,
            image: request.image,
            image_digest: request.image_digest,
            image_credential_ref: request.image_credential_ref,
            volumes: request.volumes,
            deadline_unix_ms: now_ms().saturating_sub(DEADLINE_GRACE_MS + 1),
        };
        std::fs::write(
            root.path().join(DIR).join("op1.request.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        std::fs::write(root.path().join(DIR).join("op1.result.json"), b"{}").unwrap();
        assert_eq!(exec.sweep_stale("other", now_ms()), 2);
        assert!(!root.path().join(DIR).join("op1.request.json").exists());
        assert!(!root.path().join(DIR).join("op1.result.json").exists());
    }

    #[tokio::test]
    async fn writes_digest_scoped_request_and_defers() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let outcome = exec.execute(&op(payload())).await;
        assert!(matches!(outcome, MigrationPrepareExecution::Defer));
        let bytes = std::fs::read(root.path().join(DIR).join("op1.request.json")).unwrap();
        let request: RunnerRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request.image_digest, digest());
        assert_eq!(request.volumes[0].volume_id, "vol_1");
    }

    #[tokio::test]
    async fn runner_failure_codes_are_whitelisted() {
        for (runner_code, expected) in [
            (E_IMAGE_PULL, E_IMAGE_PULL),
            ("E_MIGRATION_PREPARE_MADE_UP", E_RUNNER),
        ] {
            let root = tempfile::tempdir().unwrap();
            marker(root.path());
            let exec = MigrationPrepareExecutor::new(root.path());
            let op = op(payload());
            std::fs::create_dir_all(root.path().join(DIR)).unwrap();
            let result = RunnerResult {
                op_id: "op1".into(),
                status: "FAILED".into(),
                migration_id: None,
                container_id: None,
                image_digest: None,
                image_pulled: None,
                ready: None,
                recipient_public_key: None,
                volumes: None,
                duration_ms: 1,
                code: Some(runner_code.into()),
                message: Some("detail".into()),
            };
            std::fs::write(
                root.path().join(DIR).join("op1.result.json"),
                serde_json::to_vec(&result).unwrap(),
            )
            .unwrap();
            let MigrationPrepareExecution::Terminal(ack) = exec.execute(&op).await else {
                panic!("failure result must terminate");
            };
            assert_eq!(ack.status, "FAILED");
            assert!(
                ack.error.unwrap().starts_with(expected),
                "{runner_code} must map to {expected}"
            );
        }
    }

    #[tokio::test]
    async fn valid_done_result_becomes_digest_pinned_ack() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let op = op(payload());
        std::fs::create_dir_all(root.path().join(DIR)).unwrap();
        let recipient = format!("age1{}", "q".repeat(58));
        let result = RunnerResult {
            op_id: "op1".into(),
            status: "DONE".into(),
            migration_id: Some("mig_1".into()),
            container_id: Some("c1".into()),
            image_digest: Some(format!("sha256:{}", digest())),
            image_pulled: Some(true),
            ready: Some(true),
            recipient_public_key: Some(recipient.clone()),
            volumes: Some(vec![VolumeResult {
                volume_id: "vol_1".into(),
                name: Some("data".into()),
                volume_name: Some("ofv-t1-vol-1-12345678".into()),
                state: "empty".into(),
                safe: true,
                evidence: Some("networkless read-only helper found no entries".into()),
            }]),
            duration_ms: 1234,
            code: None,
            message: None,
        };
        std::fs::write(
            root.path().join(DIR).join("op1.result.json"),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
        let outcome = exec.execute(&op).await;
        let MigrationPrepareExecution::Terminal(ack) = outcome else {
            panic!("result must terminate");
        };
        assert_eq!(ack.status, "DONE");
        let result = ack.result.expect("DONE result");
        assert_eq!(result["migrationId"], "mig_1");
        assert_eq!(result["containerId"], "c1");
        assert_eq!(result["imageDigest"], format!("sha256:{}", digest()));
        assert_eq!(result["imagePulled"], true);
        assert_eq!(result["ready"], true);
        assert_eq!(result["recipientPublicKey"], recipient);
        assert_eq!(result["volumes"][0]["volumeId"], "vol_1");
        assert_eq!(result["volumes"][0]["state"], "empty");
        assert_eq!(result["volumes"][0]["safe"], true);
        assert!(
            result["volumes"][0].get("name").is_none(),
            "runner-only volume name must not enter the strict DONE ack"
        );
        assert!(
            result["volumes"][0].get("volumeName").is_none(),
            "runner-only Docker volume name must not enter the strict DONE ack"
        );
        assert_eq!(result["durationMs"], 1234);
        let result_path = root.path().join(DIR).join("op1.result.json");
        assert!(
            result_path.exists(),
            "runner evidence must survive until the outcome journal is durable"
        );
        exec.receipt_persisted("op1");
        assert!(!result_path.exists());
    }

    #[tokio::test]
    async fn unsafe_done_volume_becomes_conflict_failure() {
        let root = tempfile::tempdir().unwrap();
        marker(root.path());
        let exec = MigrationPrepareExecutor::new(root.path());
        let op = op(payload());
        std::fs::create_dir_all(root.path().join(DIR)).unwrap();
        let result = RunnerResult {
            op_id: "op1".into(),
            status: "DONE".into(),
            migration_id: Some("mig_1".into()),
            container_id: Some("c1".into()),
            image_digest: Some(digest()),
            image_pulled: Some(true),
            ready: Some(true),
            recipient_public_key: Some(format!("age1{}", "q".repeat(58))),
            volumes: Some(vec![VolumeResult {
                volume_id: "vol_1".into(),
                name: Some("data".into()),
                volume_name: Some("ofv-test".into()),
                state: "non-empty".into(),
                safe: false,
                evidence: Some("entry present".into()),
            }]),
            duration_ms: 5,
            code: None,
            message: None,
        };
        std::fs::write(
            root.path().join(DIR).join("op1.result.json"),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
        let outcome = exec.execute(&op).await;
        let MigrationPrepareExecution::Terminal(ack) = outcome else {
            panic!("result must terminate");
        };
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().starts_with(E_TARGET_VOLUME_NON_EMPTY));
    }

    #[test]
    fn digest_reference_matches_runner_contract() {
        let digest = digest();
        assert_eq!(
            digest_reference("ghcr.io/acme/api:1.2.3", &digest).unwrap(),
            format!("ghcr.io/acme/api@sha256:{digest}")
        );
        assert!(digest_reference("ghcr.io/acme/api:1.2.3", "bad").is_err());
    }

    #[test]
    fn credential_ref_uses_the_control_plane_identifier_charset() {
        assert!(valid_credential_ref("registry:production"));
        assert!(valid_credential_ref("registry.prod"));
        assert!(!valid_credential_ref("registry/production"));
    }

    #[test]
    fn payload_identities_use_the_control_plane_identifier_charset() {
        let mut payload = payload();
        payload.tenant = "team:v1".into();
        payload.container_id = "ctr:v1".into();
        payload.volumes[0].volume_id = "vol:1".into();
        assert!(payload.validate().is_ok());
        payload.tenant = "..".into();
        assert!(payload.validate().is_err());
    }
}
