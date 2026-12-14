//! Mediated read-only container exec, runner half.
//!
//! cell-controller drops `<standalone.dir>/container-exec/<opId>.request.json`.
//! The runner validates the request again against the accepted assignment,
//! resolves the target instance itself, and executes one fixed argv template
//! through Docker's exec API. There is never a shell: argv is passed to
//! Docker as an array, so shell metacharacters cannot reinterpret it.
//!
//! The primitive is deliberately small. v1 templates are:
//!
//! - `readFile` → `cat -- <path>`
//! - `listDirectory` → `ls -la -- <path>`
//! - `postgresDump` → `pg_dump --no-password --format=plain --username=<user> --dbname=<database>`
//!
//! Output is base64 in the result because exec output is bytes, not text.
//! The stream caps are part of the contract; a larger stream is truncated
//! and marked as such rather than being allowed to grow the cell-op journal.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::docker::{DockerApi, ExecOutput};
use super::model::Assignment;
use super::volume_backup::safe_id;

pub const DIR: &str = "container-exec";
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const MARKER_VERSION: u32 = 1;

pub const MAX_STDOUT_BYTES: usize = 512 * 1024;
pub const MAX_STDERR_BYTES: usize = 64 * 1024;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 120_000;
pub const MAX_JOBS: usize = 4;

pub const E_INVALID: &str = "E_CONTAINER_EXEC_INVALID";
pub const E_NOT_FOUND: &str = "E_CONTAINER_EXEC_NOT_FOUND";
pub const E_FORBIDDEN: &str = "E_CONTAINER_EXEC_FORBIDDEN";
pub const E_TIMEOUT: &str = "E_CONTAINER_EXEC_TIMEOUT";
pub const E_EXEC: &str = "E_CONTAINER_EXEC_EXEC";
pub const E_IO: &str = "E_CONTAINER_EXEC_IO";

pub const T_READ_FILE: &str = "readFile";
pub const T_LIST_DIRECTORY: &str = "listDirectory";
pub const T_POSTGRES_DUMP: &str = "postgresDump";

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecRequest {
    pub op_id: String,
    pub exec_id: String,
    pub tenant: String,
    pub container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica: Option<u32>,
    pub command: ExecCommand,
    pub timeout_ms: u64,
    /// Unix milliseconds after which the job is abandoned.
    pub deadline_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecResult {
    pub op_id: String,
    /// `DONE` means Docker exec completed; a non-zero `exitCode` is still
    /// DONE because it is truthful command output, not mediation failure.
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

impl ExecResult {
    pub fn failed(op_id: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            op_id: op_id.into(),
            status: "FAILED".into(),
            instance: None,
            exit_code: None,
            stdout_base64: None,
            stderr_base64: None,
            stdout_bytes: None,
            stderr_bytes: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 0,
            code: Some(code.into()),
            message: Some(message.into()),
        }
    }
}

pub fn dir(standalone_dir: &Path) -> PathBuf {
    standalone_dir.join(DIR)
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn write_marker(standalone_dir: &Path) -> io::Result<()> {
    let dir = dir(standalone_dir);
    std::fs::create_dir_all(&dir)?;
    let body = serde_json::json!({
        "version": MARKER_VERSION,
        "commands": [T_READ_FILE, T_LIST_DIRECTORY, T_POSTGRES_DUMP],
        "maxStdoutBytes": MAX_STDOUT_BYTES,
        "maxStderrBytes": MAX_STDERR_BYTES,
    });
    of_securefs::atomic_write(
        &dir.join(RUNNER_MARKER),
        &serde_json::to_vec(&body).map_err(io::Error::other)?,
        0o600,
    )
}

pub fn write_result(dir: &Path, result: &ExecResult) -> io::Result<()> {
    of_securefs::atomic_write(
        &dir.join(format!("{}{RESULT_SUFFIX}", result.op_id)),
        &serde_json::to_vec(result).map_err(io::Error::other)?,
        0o600,
    )
}

pub fn pending_requests(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(REQUEST_SUFFIX) {
                let result_path = dir.join(format!("{id}{RESULT_SUFFIX}"));
                let result_missing = matches!(
                    std::fs::symlink_metadata(result_path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                );
                if safe_id(id) && result_missing {
                    out.push(id.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

/// Database names/users are deliberately identifier-like. They are passed
/// as separate argv entries, but the narrow charset keeps logs and audit
/// unambiguous and rejects shell punctuation by construction.
fn valid_pg_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Absolute normalized path, without kernel/secret mounts or shell
/// metacharacters. `allow_root` is for `ls /`; `cat /` would just fail.
fn valid_path(path: &str, allow_root: bool) -> bool {
    if !path.starts_with('/') || path.len() > 1024 || path.ends_with('/') && path != "/" {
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
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    for forbidden in ["/proc", "/sys", "/dev", "/run/secrets"] {
        if path == forbidden || path.starts_with(&format!("{forbidden}/")) {
            return false;
        }
    }
    true
}

impl ExecCommand {
    pub fn validate(&self) -> Result<(), String> {
        let exactly = |present: bool, label: &str| -> Result<(), String> {
            if present {
                Ok(())
            } else {
                Err(format!("{label} is required"))
            }
        };
        match self.kind.as_str() {
            T_READ_FILE | T_LIST_DIRECTORY => {
                if self.database.is_some() || self.user.is_some() {
                    return Err("database/user apply only to postgresDump".into());
                }
                exactly(self.path.is_some(), "path")?;
                let path = self.path.as_deref().unwrap_or_default();
                if !valid_path(path, self.kind == T_LIST_DIRECTORY) {
                    return Err("invalid path".into());
                }
            }
            T_POSTGRES_DUMP => {
                if self.path.is_some() {
                    return Err("path does not apply to postgresDump".into());
                }
                exactly(self.database.is_some(), "database")?;
                if !valid_pg_name(self.database.as_deref().unwrap_or_default()) {
                    return Err("invalid database".into());
                }
                if let Some(user) = &self.user {
                    if !valid_pg_name(user) {
                        return Err("invalid user".into());
                    }
                }
            }
            _ => return Err("unsupported command type".into()),
        }
        Ok(())
    }

    /// Fixed argv template. The user-controlled values are positional data,
    /// never interpreted by a shell and never parsed as options because
    /// `--` terminates option parsing where supported.
    pub fn argv(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        match self.kind.as_str() {
            T_READ_FILE => Ok(vec![
                "cat".into(),
                "--".into(),
                self.path.clone().unwrap_or_default(),
            ]),
            T_LIST_DIRECTORY => Ok(vec![
                "ls".into(),
                "-la".into(),
                "--".into(),
                self.path.clone().unwrap_or_default(),
            ]),
            T_POSTGRES_DUMP => Ok(vec![
                "pg_dump".into(),
                "--no-password".into(),
                "--format=plain".into(),
                format!(
                    "--username={}",
                    self.user.clone().unwrap_or_else(|| "postgres".into())
                ),
                format!("--dbname={}", self.database.clone().unwrap_or_default()),
            ]),
            _ => Err("unsupported command type".into()),
        }
    }
}

impl ExecRequest {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("opId", &self.op_id),
            ("execId", &self.exec_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
        ] {
            if !safe_id(value) {
                return Err(format!("invalid {label}"));
            }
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

/// The requested logical container must be present in the last accepted
/// assignment. The runner never trusts the op channel alone.
pub fn check_assignment(
    assignment: Option<&Assignment>,
    request: &ExecRequest,
) -> Result<(), (String, String)> {
    let Some(assignment) = assignment else {
        return Err((E_NOT_FOUND.into(), "no assignment accepted".into()));
    };
    let Some(tenant) = assignment
        .tenants
        .iter()
        .find(|tenant| tenant.tenant_id == request.tenant)
    else {
        return Err((E_FORBIDDEN.into(), "tenant is not assigned".into()));
    };
    if !tenant
        .standalone_containers
        .iter()
        .any(|container| container.container_id == request.container_id)
    {
        return Err((E_NOT_FOUND.into(), "container is not assigned".into()));
    }
    Ok(())
}

/// Execute the fixed argv in `instance`. The caller has already verified
/// ownership and deadline.
pub async fn run<D: DockerApi>(
    mut docker: D,
    instance: String,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<ExecOutput, (String, String)> {
    match docker
        .exec_readonly(
            &instance,
            &argv,
            timeout,
            MAX_STDOUT_BYTES,
            MAX_STDERR_BYTES,
        )
        .await
    {
        Ok(Some(output)) => Ok(output),
        Ok(None) => Err((E_NOT_FOUND.into(), "instance not found".into())),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            Err((E_TIMEOUT.into(), "exec timed out".into()))
        }
        Err(error) => Err((E_EXEC.into(), error.to_string())),
    }
}

pub fn done_result(
    op_id: &str,
    instance: &str,
    output: ExecOutput,
    duration_ms: u64,
) -> ExecResult {
    let b64 = base64::engine::general_purpose::STANDARD;
    ExecResult {
        op_id: op_id.into(),
        status: "DONE".into(),
        instance: Some(instance.into()),
        exit_code: Some(output.exit_code),
        stdout_base64: Some(b64.encode(output.stdout)),
        stderr_base64: Some(b64.encode(output.stderr)),
        stdout_bytes: Some(output.stdout_bytes),
        stderr_bytes: Some(output.stderr_bytes),
        stdout_truncated: output.stdout_truncated,
        stderr_truncated: output.stderr_truncated,
        duration_ms,
        code: None,
        message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(kind: &str) -> ExecCommand {
        ExecCommand {
            kind: kind.into(),
            path: Some("/etc/os-release".into()),
            database: None,
            user: None,
        }
    }

    #[test]
    fn fixed_read_templates_have_no_shell() {
        assert_eq!(
            command(T_READ_FILE).argv().unwrap(),
            ["cat", "--", "/etc/os-release"]
        );
        let mut ls = command(T_LIST_DIRECTORY);
        ls.path = Some("/".into());
        assert_eq!(ls.argv().unwrap(), ["ls", "-la", "--", "/"]);
    }

    #[test]
    fn paths_reject_writes_shell_and_secret_mounts() {
        for path in [
            "/../x",
            "/proc/1/environ",
            "/sys/kernel",
            "/dev/null",
            "/run/secrets/db-password",
            "/x;rm -rf /",
            "/x$(id)",
        ] {
            let mut c = command(T_READ_FILE);
            c.path = Some(path.into());
            assert!(c.validate().is_err(), "{path}");
        }
    }

    #[test]
    fn postgres_dump_argv_is_fixed() {
        let c = ExecCommand {
            kind: T_POSTGRES_DUMP.into(),
            path: None,
            database: Some("app".into()),
            user: Some("postgres".into()),
        };
        assert_eq!(
            c.argv().unwrap(),
            [
                "pg_dump",
                "--no-password",
                "--format=plain",
                "--username=postgres",
                "--dbname=app"
            ]
        );
        for bad in ["db;drop", "db`id`", ""] {
            let mut c = c.clone();
            c.database = Some(bad.into());
            assert!(c.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn pending_requests_skip_ids_that_already_have_results() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.request.json"), b"{}").unwrap();
        std::fs::write(dir.path().join("a.result.json"), b"{}").unwrap();
        std::fs::write(dir.path().join("b.request.json"), b"{}").unwrap();
        assert_eq!(pending_requests(dir.path()), vec!["b".to_string()]);
    }
}
