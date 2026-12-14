//! `CONTAINER_VOLUME_RESTORE` protocol — controller/runner wire types.
//!
//! This module is the protocol contract before the executor lands. The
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

use serde::{Deserialize, Serialize};

use crate::execset::{truncate_utf16, CellOp, CellOpAck};

pub const VOLUME_RESTORE_KIND: &str = "CONTAINER_VOLUME_RESTORE";

/// Shared with `of-container-runner` (`standalone::volume_restore`).
pub const DIR: &str = "volume-restores";
pub const RUNNER_MARKER: &str = "restore-runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const SPOOL_SUFFIX: &str = ".tar.zst.age";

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
            .all(|b| b.is_ascii_digit() || (b'a'..=b'z').contains(&b))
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
        assert!(RunnerRequest::from_payload(
            &apply,
            &op,
            Some("op_restore_01.tar.zst.age".into()),
            1_767_225_600_000,
        )
        .is_err());
    }
}
