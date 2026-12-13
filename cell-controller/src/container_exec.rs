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
pub const MARKER_VERSION: u32 = 1;

pub const MAX_STDOUT_BYTES: usize = 512 * 1024;
pub const MAX_STDERR_BYTES: usize = 64 * 1024;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 120_000;

pub const E_INVALID: &str = "E_CONTAINER_EXEC_INVALID";
pub const E_RUNNER: &str = "E_CONTAINER_EXEC_RUNNER";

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
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(format!("{code}: {message}")),
    }
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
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
        }
    }

    fn file(&self, op_id: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{op_id}{suffix}"))
    }

    pub fn runner_ready(&self) -> bool {
        std::fs::read(self.dir.join(RUNNER_MARKER))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|value| value.get("version")?.as_u64())
            == Some(MARKER_VERSION as u64)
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

    pub async fn execute(&self, op: &CellOp) -> ContainerExecExecution {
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
        if !self.runner_ready() {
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
            serde_json::to_vec(&serde_json::json!({"version": MARKER_VERSION})).unwrap(),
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

    #[test]
    fn bounded_base64_validation() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"abc");
        assert!(valid_b64_bounded(&encoded, 3));
        assert!(!valid_b64_bounded(&encoded, 2));
        assert!(!valid_b64_bounded("not base64!", 3));
    }
}
