//! `CONTAINER_EXEC` cell ops — controller half.
//!
//! The controller never touches Docker. It validates the plane op, hands it
//! to the co-located `of-container-runner` through
//! `<standalone.dir>/container-exec/`, and returns the runner's bounded,
//! structured result as the cell-op result. The handoff is fail closed:
//! without the runner marker the op is deferred (and expires), never acked as
//! executed.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::execset::{CellOp, CellOpAck};

pub const CONTAINER_EXEC_KIND: &str = "CONTAINER_EXEC";
pub const DIR: &str = "container-exec";
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const MARKER_VERSION: u32 = 2;

pub const MAX_STDOUT_BYTES: usize = 512 * 1024;
pub const MAX_STDERR_BYTES: usize = 64 * 1024;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 120_000;

pub const E_INVALID: &str = "E_CONTAINER_EXEC_INVALID";
pub const E_RUNNER: &str = "E_CONTAINER_EXEC_RUNNER";

/// How often `execute` sweeps the exec dir for abandoned ops. The
/// sweep is a `read_dir` over the whole directory, so it runs at most
/// once per interval no matter how many ops a reconcile tick carries.
pub const SWEEP_INTERVAL_MS: u64 = 60_000;
/// Age past which an UNPARSABLE request file, or a result file with no
/// paired request, counts as an orphan: far beyond the longest
/// legitimate op lifetime (`MAX_TIMEOUT_MS` plus redelivery slack),
/// mirroring the volume-backup `ORPHAN_TTL` sweep. Parsable requests
/// instead expire at their own `deadline_unix_ms`, plus
/// [`DEADLINE_GRACE_MS`].
pub const ORPHAN_TTL_MS: u64 = (2 * 3600 + MAX_TIMEOUT_MS / 1000) * 1000;
/// Grace after a parsable request's deadline before its files are
/// swept. The sweep runs inside `execute` of the CURRENT op and can
/// only exempt that op, so an op still pending later in the same tick
/// must not lose its (unconsumed) result the instant its deadline
/// passes: the tick that delivers it runs within this window and its
/// own `execute` consumes the result first. Abandoned pairs are still
/// reclaimed, one interval late.
pub const DEADLINE_GRACE_MS: u64 = SWEEP_INTERVAL_MS;
/// Requests this controller writes are a few hundred bytes; a larger
/// file in the dir is not trusted enough to parse for a deadline.
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;

pub fn is_container_exec_kind(kind: &str) -> bool {
    kind == CONTAINER_EXEC_KIND
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecCommand {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// Op payload minted by the control plane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecPayload {
    pub exec_id: String,
    pub tenant: String,
    pub container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica: Option<u32>,
    pub command: ExecCommand,
    pub timeout_ms: u64,
}

/// `<opId>.request.json` — the runner's input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerRequest {
    pub op_id: String,
    pub exec_id: String,
    pub tenant: String,
    pub container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica: Option<u32>,
    pub command: ExecCommand,
    pub timeout_ms: u64,
    pub deadline_unix_ms: u64,
}

/// `<opId>.result.json` — the runner's output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerResult {
    pub op_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_bytes: Option<u64>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub enum ContainerExecExecution {
    Terminal(CellOpAck),
    Defer,
}

pub struct ContainerExecExecutor {
    dir: PathBuf,
    /// Wall-clock ms of the last orphan sweep (0 = never; the first
    /// `execute` always sweeps).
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

fn failed(op: &CellOp, code: &str, message: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(format!("{code}: {message}")),
    }
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("exec deadline exceeded".into()),
    }
}

fn valid_pg_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn valid_path(path: &str, allow_root: bool) -> bool {
    if !path.starts_with('/') || path.len() > 1024 || (path.ends_with('/') && path != "/") {
        return false;
    }
    if path == "/" {
        return allow_root;
    }
    if path.bytes().any(|b| b.is_ascii_control())
        || path
            .chars()
            .any(|c| matches!(c, '\0' | ';' | '&' | '|' | '<' | '>' | '`' | '$'))
    {
        return false;
    }
    if path[1..]
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return false;
    }
    !["/proc", "/sys", "/dev", "/run/secrets"]
        .iter()
        .any(|forbidden| path == *forbidden || path.starts_with(&format!("{forbidden}/")))
}

impl ExecCommand {
    fn validate(&self) -> Result<(), String> {
        match self.kind.as_str() {
            "readFile" | "listDirectory" => {
                if self.database.is_some() || self.user.is_some() {
                    return Err("database/user apply only to postgresDump".into());
                }
                let Some(path) = &self.path else {
                    return Err("path is required".into());
                };
                if !valid_path(path, self.kind == "listDirectory") {
                    return Err("invalid path".into());
                }
            }
            "postgresDump" => {
                if self.path.is_some() {
                    return Err("path does not apply to postgresDump".into());
                }
                let Some(database) = &self.database else {
                    return Err("database is required".into());
                };
                if !valid_pg_name(database) {
                    return Err("invalid database".into());
                }
                if self
                    .user
                    .as_deref()
                    .is_some_and(|user| !valid_pg_name(user))
                {
                    return Err("invalid user".into());
                }
            }
            _ => return Err("unsupported command type".into()),
        }
        Ok(())
    }
}

impl ExecPayload {
    pub fn validate(&self, op: &CellOp) -> Result<(), String> {
        if !safe_id(&op.id) {
            return Err("invalid op id".into());
        }
        for (label, value) in [
            ("execId", &self.exec_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
        ] {
            if !safe_id(value) {
                return Err(format!("invalid {label}"));
            }
        }
        if op.resource_key != self.container_id {
            return Err("resourceKey does not match containerId".into());
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(format!(
                "timeoutMs must be within {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"
            ));
        }
        if self.replica.is_some_and(|replica| replica > 7) {
            return Err("replica must be within 0..=7".into());
        }
        self.command.validate()
    }
}

fn valid_b64_bounded(value: &str, max_bytes: usize) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map(|bytes| bytes.len() <= max_bytes)
        .unwrap_or(false)
}

impl ContainerExecExecutor {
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
        self.runner_ready_for(true)
    }

    /// Whether the advertised runner contract is sufficient for one command
    /// class. Only path-reading commands need the atomic in-container helper;
    /// `postgresDump` uses the same fixed non-filesystem argv in both runner
    /// generations and can continue across the version-1/version-2 rollout.
    fn runner_ready_for(&self, filesystem: bool) -> bool {
        let marker = std::fs::read(self.dir.join(RUNNER_MARKER))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        let Some(marker) = marker else {
            return false;
        };
        let version = marker.get("version").and_then(|v| v.as_u64());
        if !filesystem {
            return version == Some(MARKER_VERSION as u64)
                || (version == Some(1)
                    && marker.get("canonicalizesPaths").and_then(|v| v.as_bool()) == Some(true));
        }
        // Atomic filesystem reads are a security capability, not a cosmetic
        // runner implementation detail. A controller that understands the
        // realpath-to-read race must fail closed with an older runner rather
        // than let a workload swap the target between two Docker execs.
        version == Some(MARKER_VERSION as u64)
            && marker
                .get("atomicFilesystemReads")
                .and_then(|v| v.as_bool())
                == Some(true)
    }

    fn cleanup(&self, op_id: &str) {
        for suffix in [REQUEST_SUFFIX, RESULT_SUFFIX] {
            let path = self.file(op_id, suffix);
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(%error, op_id, "container exec cleanup failed");
                }
            }
        }
    }

    fn terminal(&self, op_id: &str, ack: CellOpAck) -> ContainerExecExecution {
        self.cleanup(op_id);
        ContainerExecExecution::Terminal(ack)
    }

    /// Throttled orphan sweep, run from `execute`: at most once per
    /// [`SWEEP_INTERVAL_MS`], always on the first call.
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
            tracing::debug!(removed, "swept abandoned container exec files");
        }
    }

    /// Delete request/result pairs whose deadline has passed, plus
    /// unparsable requests and unpaired results older than
    /// [`ORPHAN_TTL_MS`] (by mtime). `current_op_id` is exempt: the
    /// in-flight op's own terminal path (expiry/result) owns its files.
    /// Without this sweep an op the plane abandons after `Defer` leaks
    /// its pair forever, and the runner's per-tick `read_dir` over the
    /// directory grows without bound. Returns files removed.
    fn sweep_stale(&self, current_op_id: &str, now_ms: u64) -> usize {
        #[derive(Default)]
        struct Stem {
            has_request: bool,
            has_result: bool,
            /// `Some(deadline)` for a parsable request, `None` for an
            /// unparsable one.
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
                // Parsable request: expire at its deadline plus the
                // grace above. The runner stops at `timeoutMs`,
                // strictly inside this deadline (which adds a
                // poll/readback margin).
                Some(deadline) => now_ms >= deadline.saturating_add(DEADLINE_GRACE_MS),
                None if slot.has_request => orphan_past_ttl(slot),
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
                        tracing::warn!(%error, op_id = %stem, "container exec orphan sweep failed");
                    }
                }
            }
        }
        removed
    }

    pub async fn execute(&self, op: &CellOp) -> ContainerExecExecution {
        // Reclaim ops the plane abandoned after a Defer (their
        // terminal path will never run again), throttled to once per
        // interval and exempting the op being executed.
        self.maybe_sweep(&op.id, now_ms());
        let payload: ExecPayload = match serde_json::from_value(op.payload.clone()) {
            Ok(payload) => payload,
            Err(error) => {
                return ContainerExecExecution::Terminal(failed(
                    op,
                    E_INVALID,
                    &format!("payload: {error}"),
                ))
            }
        };
        if let Err(error) = payload.validate(op) {
            return ContainerExecExecution::Terminal(failed(op, E_INVALID, &error));
        }
        let Some(expires_at) = op.expires_at else {
            return ContainerExecExecution::Terminal(failed(op, E_INVALID, "missing expiresAt"));
        };
        let expires_ms = u64::try_from(expires_at).unwrap_or(0).saturating_mul(1000);
        let now = now_ms();
        if now >= expires_ms {
            return self.terminal(&op.id, expired(op));
        }
        let result_path = self.file(&op.id, RESULT_SUFFIX);
        if result_path.exists() {
            return self.on_result(op, &result_path);
        }
        let request_path = self.file(&op.id, REQUEST_SUFFIX);
        if request_path.exists() {
            return ContainerExecExecution::Defer;
        }
        let filesystem = matches!(payload.command.kind.as_str(), "readFile" | "listDirectory");
        if !self.runner_ready_for(filesystem) {
            tracing::debug!(op_id = %op.id, "container exec runner marker missing");
            return ContainerExecExecution::Defer;
        }
        // Leave a small margin for the controller's next poll and result
        // readback. The runner also caps execution by timeoutMs.
        let deadline = (now + payload.timeout_ms + 5_000).min(expires_ms);
        let request = RunnerRequest {
            op_id: op.id.clone(),
            exec_id: payload.exec_id,
            tenant: payload.tenant,
            container_id: payload.container_id,
            replica: payload.replica,
            command: payload.command,
            timeout_ms: payload.timeout_ms,
            deadline_unix_ms: deadline,
        };
        match serde_json::to_vec(&request)
            .map_err(std::io::Error::other)
            .and_then(|bytes| of_securefs::atomic_write(&request_path, &bytes, 0o600))
        {
            Ok(()) => {
                tracing::info!(op_id = %op.id, container = %request.container_id, "container exec handed to runner");
                ContainerExecExecution::Defer
            }
            Err(error) => {
                tracing::warn!(op_id = %op.id, %error, "container exec request write failed");
                ContainerExecExecution::Defer
            }
        }
    }

    fn on_result(&self, op: &CellOp, path: &Path) -> ContainerExecExecution {
        let result = match std::fs::read(path)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                serde_json::from_slice::<RunnerResult>(&bytes).map_err(|error| error.to_string())
            }) {
            Ok(result) => result,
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
                    .filter(|code| code.starts_with("E_CONTAINER_EXEC_") && code.len() <= 64)
                    .unwrap_or(E_RUNNER);
                let message = result.message.as_deref().unwrap_or("runner failed");
                self.terminal(&op.id, failed(op, code, message))
            }
            "DONE" => {
                let (
                    Some(instance),
                    Some(exit_code),
                    Some(stdout),
                    Some(stderr),
                    Some(stdout_bytes),
                    Some(stderr_bytes),
                ) = (
                    result.instance,
                    result.exit_code,
                    result.stdout_base64,
                    result.stderr_base64,
                    result.stdout_bytes,
                    result.stderr_bytes,
                )
                else {
                    return self.terminal(
                        &op.id,
                        failed(op, E_RUNNER, "DONE result missing output fields"),
                    );
                };
                if !safe_id(&instance)
                    || !valid_b64_bounded(&stdout, MAX_STDOUT_BYTES)
                    || !valid_b64_bounded(&stderr, MAX_STDERR_BYTES)
                    || result.duration_ms > MAX_TIMEOUT_MS + 10_000
                {
                    return self.terminal(&op.id, failed(op, E_RUNNER, "invalid DONE result"));
                }
                let ack = CellOpAck {
                    bookmark: None,
                    seq: op.seq,
                    status: "DONE",
                    result: Some(serde_json::json!({
                        "instance": instance,
                        "exitCode": exit_code,
                        "stdoutBase64": stdout,
                        "stderrBase64": stderr,
                        "stdoutBytes": stdout_bytes,
                        "stderrBytes": stderr_bytes,
                        "stdoutTruncated": result.stdout_truncated,
                        "stderrTruncated": result.stderr_truncated,
                        "durationMs": result.duration_ms,
                    })),
                    error: None,
                };
                self.terminal(&op.id, ack)
            }
            _ => self.terminal(&op.id, failed(op, E_RUNNER, "unknown runner result status")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> CellOp {
        CellOp {
            id: "op1".into(),
            seq: 7,
            kind: CONTAINER_EXEC_KIND.into(),
            worker_id: String::new(),
            resource_key: "ctr_1".into(),
            payload: serde_json::json!({
                "execId": "cex_1",
                "tenant": "tm_1",
                "containerId": "ctr_1",
                "command": {"type": "readFile", "path": "/etc/os-release"},
                "timeoutMs": 5000
            }),
            tenant_id: None,
            expires_at: Some(now_ms() as i64 / 1000 + 60),
        }
    }

    #[tokio::test]
    async fn writes_request_after_runner_marker() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        std::fs::create_dir_all(root.path().join(DIR)).unwrap();
        std::fs::write(
            root.path().join(DIR).join(RUNNER_MARKER),
            serde_json::to_vec(
                &serde_json::json!({"version": MARKER_VERSION, "atomicFilesystemReads": true}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            executor.execute(&op()).await,
            ContainerExecExecution::Defer
        ));
        let request =
            std::fs::read_to_string(root.path().join(DIR).join("op1.request.json")).unwrap();
        assert!(request.contains("\"opId\":\"op1\""));
        assert!(request.contains("\"deadlineUnixMs\""));
    }

    #[test]
    fn runner_marker_must_advertise_atomic_filesystem_reads() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let dir = root.path().join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join(RUNNER_MARKER);

        for (atomic, expected) in [(None, false), (Some(false), false), (Some(true), true)] {
            let mut body = serde_json::json!({"version": MARKER_VERSION});
            if let Some(value) = atomic {
                body["atomicFilesystemReads"] = serde_json::json!(value);
            }
            std::fs::write(&marker, serde_json::to_vec(&body).unwrap()).unwrap();
            assert_eq!(executor.runner_ready(), expected, "{body}");
        }
        std::fs::write(
            &marker,
            serde_json::to_vec(&serde_json::json!({"version": 1, "atomicFilesystemReads": true}))
                .unwrap(),
        )
        .unwrap();
        assert!(
            !executor.runner_ready(),
            "a v1 runner must never receive filesystem ops: it canonicalizes and reads in separate execs"
        );
    }

    #[tokio::test]
    async fn postgres_dump_remains_available_across_the_runner_rollout() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let dir = root.path().join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(RUNNER_MARKER),
            serde_json::to_vec(&serde_json::json!({"version": 1, "canonicalizesPaths": true}))
                .unwrap(),
        )
        .unwrap();

        let mut op = op();
        op.payload["command"] = serde_json::json!({
            "type": "postgresDump",
            "database": "appdb",
            "user": "postgres"
        });
        assert!(matches!(
            executor.execute(&op).await,
            ContainerExecExecution::Defer
        ));
        assert!(
            dir.join(format!("op1{REQUEST_SUFFIX}")).exists(),
            "a non-filesystem command was blocked by a filesystem-only capability gap"
        );
    }

    #[tokio::test]
    async fn symlink_shaped_path_waits_for_atomic_read_runner() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let dir = root.path().join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join(RUNNER_MARKER);
        std::fs::write(
            &marker,
            serde_json::to_vec(&serde_json::json!({"version": MARKER_VERSION})).unwrap(),
        )
        .unwrap();

        let mut op = op();
        // This path is lexically allowed; only the runner can discover that
        // `/app/secrets` is a symlink. With an older marker the controller
        // must not hand it off at all, because that runner would execute the
        // lexical path directly.
        op.payload["command"]["path"] = serde_json::json!("/app/secrets/db-password");
        assert!(matches!(
            executor.execute(&op).await,
            ContainerExecExecution::Defer
        ));
        assert!(
            !dir.join(format!("op1{REQUEST_SUFFIX}")).exists(),
            "older runner received a path it cannot read atomically"
        );

        std::fs::write(
            &marker,
            serde_json::to_vec(
                &serde_json::json!({"version": MARKER_VERSION, "atomicFilesystemReads": true}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            executor.execute(&op).await,
            ContainerExecExecution::Defer
        ));
        assert!(
            dir.join(format!("op1{REQUEST_SUFFIX}")).exists(),
            "atomic-read runner did not receive the handoff"
        );
    }

    #[tokio::test]
    async fn rejects_shell_metacharacter_path_before_handoff() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let mut op = op();
        op.payload["command"]["path"] = serde_json::json!("/etc/passwd;id");
        match executor.execute(&op).await {
            ContainerExecExecution::Terminal(ack) => {
                assert_eq!(ack.status, "FAILED");
                assert!(ack.error.unwrap().contains(E_INVALID));
            }
            ContainerExecExecution::Defer => panic!("invalid payload deferred"),
        }
    }

    #[tokio::test]
    async fn propagates_runner_forbidden_result_for_symlinked_path() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let dir = root.path().join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let mut op = op();
        // `/app/secrets` is lexically allowed, so the controller must hand it
        // to the runner. When the runner's in-container atomic filesystem read
        // refuses it as a symlink into a forbidden mount, the controller must
        // propagate that refusal unchanged instead of retrying or masking it.
        op.payload["command"]["path"] = serde_json::json!("/app/secrets/db-password");
        std::fs::write(
            dir.join(RUNNER_MARKER),
            serde_json::to_vec(
                &serde_json::json!({"version": MARKER_VERSION, "atomicFilesystemReads": true}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            executor.execute(&op).await,
            ContainerExecExecution::Defer
        ));
        assert!(dir.join(format!("op1{REQUEST_SUFFIX}")).exists());

        let result = serde_json::json!({
            "opId": "op1",
            "status": "FAILED",
            "stdoutTruncated": false,
            "stderrTruncated": false,
            "durationMs": 1,
            "code": "E_CONTAINER_EXEC_FORBIDDEN",
            "message": "resolved path is forbidden"
        });
        std::fs::write(
            dir.join(format!("op1{RESULT_SUFFIX}")),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();

        match executor.execute(&op).await {
            ContainerExecExecution::Terminal(ack) => {
                assert_eq!(ack.status, "FAILED");
                let error = ack.error.unwrap();
                assert!(error.contains("E_CONTAINER_EXEC_FORBIDDEN"), "{error}");
                assert!(error.contains("resolved path is forbidden"), "{error}");
            }
            ContainerExecExecution::Defer => panic!("runner refusal deferred"),
        }
    }

    fn write_request(dir: &Path, op_id: &str, deadline_unix_ms: u64) {
        let request = serde_json::json!({
            "opId": op_id,
            "execId": "cex_1",
            "tenant": "tm_1",
            "containerId": "ctr_1",
            "command": {"type": "readFile", "path": "/etc/os-release"},
            "timeoutMs": 5000,
            "deadlineUnixMs": deadline_unix_ms,
        });
        std::fs::write(
            dir.join(format!("{op_id}{REQUEST_SUFFIX}")),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn execute_sweeps_abandoned_expired_pairs_but_keeps_live_and_current() {
        let root = tempfile::tempdir().unwrap();
        let executor = ContainerExecExecutor::new(root.path());
        let dir = root.path().join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let now = now_ms();
        // Abandoned pair past its deadline plus the grace: swept.
        write_request(&dir, "op-old", now - DEADLINE_GRACE_MS - 1);
        std::fs::write(dir.join(format!("op-old{RESULT_SUFFIX}")), b"{}").unwrap();
        // Deadline just passed, inside the grace: kept, so an op
        // still pending later in this tick can consume its result.
        write_request(&dir, "op-grace", now - 1);
        std::fs::write(dir.join(format!("op-grace{RESULT_SUFFIX}")), b"{}").unwrap();
        // Fresh pair with a future deadline: runner may still take it.
        write_request(&dir, "op-fresh", now + 3_600_000);
        std::fs::write(dir.join(format!("op-fresh{RESULT_SUFFIX}")), b"{}").unwrap();
        // The current op's own expired-deadline request: exempt — its
        // terminal path owns the files (execute returns Defer here
        // because the request file merely exists).
        write_request(&dir, "op1", now - 1);
        // Fresh unpaired result + fresh unparsable request: kept.
        std::fs::write(dir.join(format!("op-res{RESULT_SUFFIX}")), b"{}").unwrap();
        std::fs::write(dir.join(format!("op-junk{REQUEST_SUFFIX}")), b"junk").unwrap();

        assert!(matches!(
            executor.execute(&op()).await,
            ContainerExecExecution::Defer
        ));
        assert!(
            !dir.join(format!("op-old{REQUEST_SUFFIX}")).exists(),
            "expired abandoned request swept"
        );
        assert!(!dir.join(format!("op-old{RESULT_SUFFIX}")).exists());
        assert!(dir.join(format!("op-fresh{REQUEST_SUFFIX}")).exists());
        assert!(dir.join(format!("op-fresh{RESULT_SUFFIX}")).exists());
        assert!(
            dir.join(format!("op-grace{RESULT_SUFFIX}")).exists(),
            "result inside the deadline grace is not swept under a pending op"
        );
        assert!(
            dir.join(format!("op1{REQUEST_SUFFIX}")).exists(),
            "current op is exempt from the sweep"
        );
        assert!(dir.join(format!("op-res{RESULT_SUFFIX}")).exists());
        assert!(dir.join(format!("op-junk{REQUEST_SUFFIX}")).exists());

        // Throttled: a second execute inside the interval does not
        // re-sweep, even for a newly abandoned expired pair.
        write_request(&dir, "op-old2", now - DEADLINE_GRACE_MS - 1);
        assert!(matches!(
            executor.execute(&op()).await,
            ContainerExecExecution::Defer
        ));
        assert!(
            dir.join(format!("op-old2{REQUEST_SUFFIX}")).exists(),
            "sweep is throttled to once per interval"
        );
    }

    #[test]
    fn bounded_base64_validation() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"abc");
        assert!(valid_b64_bounded(&encoded, 3));
        assert!(!valid_b64_bounded(&encoded, 2));
        assert!(!valid_b64_bounded("not base64!", 3));
    }
}
