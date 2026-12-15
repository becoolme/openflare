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
//! - `readFile` → `realpath <path>`, then `cat -- <resolved>`
//! - `listDirectory` → `realpath <path>`, then `ls -la -- <resolved>`
//! - `postgresDump` → `pg_dump --no-password --format=plain --username=<user> --dbname=<database>`
//!
//! Filesystem paths are canonicalized inside the container before the read.
//! Resolution is fail closed: an unresolvable, malformed or forbidden
//! canonical path is a mediation failure, never a fallback to the lexical
//! request path.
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

/// `realpath` prints one canonical path plus its newline. The cap is loose
/// enough for the 1024-byte path bound and small enough that a hostile or
/// broken resolver cannot grow the mediation channel.
const REALPATH_STDOUT_CAP: usize = 2048;
const REALPATH_STDERR_CAP: usize = 1024;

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
        "canonicalizesPaths": true,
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

fn forbidden_path(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/run/secrets"]
        .iter()
        .any(|forbidden| path == *forbidden || path.starts_with(&format!("{forbidden}/")))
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
    !forbidden_path(path)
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

    /// Fixed argv template for commands that do not read through a
    /// caller-selected filesystem path. Filesystem commands must use
    /// [`Self::resolution_argv`] and then [`Self::final_argv`] instead: the
    /// lexical request path is never executed directly.
    fn argv(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        match self.kind.as_str() {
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
            _ => Err("filesystem commands require path resolution".into()),
        }
    }

    /// Canonicalization probe for a filesystem command. There is no `--`
    /// here: BusyBox `realpath` takes no options and would treat it as another
    /// input path. Validation already requires an absolute path, so the value
    /// cannot be mistaken for an option.
    fn resolution_argv(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        match self.kind.as_str() {
            T_READ_FILE | T_LIST_DIRECTORY => Ok(vec![
                "realpath".into(),
                self.path.clone().unwrap_or_default(),
            ]),
            _ => Err("command has no filesystem path".into()),
        }
    }

    /// Fixed read/list argv for an already canonicalized in-container path.
    /// The user-controlled values are positional data, never interpreted by
    /// a shell and never parsed as options because `--` terminates option
    /// parsing where supported.
    fn final_argv(&self, resolved_path: &str) -> Result<Vec<String>, String> {
        self.validate()?;
        match self.kind.as_str() {
            T_READ_FILE => Ok(vec!["cat".into(), "--".into(), resolved_path.into()]),
            T_LIST_DIRECTORY => Ok(vec![
                "ls".into(),
                "-la".into(),
                "--".into(),
                resolved_path.into(),
            ]),
            _ => Err("command has no filesystem path".into()),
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

async fn exec_once<D: DockerApi>(
    docker: &mut D,
    instance: &str,
    argv: &[String],
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
) -> Result<ExecOutput, (String, String)> {
    match docker
        .exec_readonly(instance, argv, timeout, stdout_cap, stderr_cap)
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

/// `realpath` output is machine input to the mediation boundary, not text
/// for the caller. Accept exactly one bounded UTF-8 line; anything else is
/// treated as an untrusted resolver rather than parsed leniently.
fn parse_realpath_output(output: &ExecOutput) -> Result<String, (String, String)> {
    let untrusted = || {
        (
            E_EXEC.into(),
            "path resolver returned untrusted output".to_string(),
        )
    };
    if output.exit_code != 0 {
        return Err((E_EXEC.into(), "path resolution failed".into()));
    }
    if output.stdout_truncated {
        return Err(untrusted());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| untrusted())?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(untrusted());
    };
    if line.is_empty() || line.contains('\n') || line.len() > 1024 {
        return Err(untrusted());
    }
    Ok(line.to_string())
}

fn check_resolved_path(path: &str, allow_root: bool) -> Result<(), (String, String)> {
    if forbidden_path(path) {
        return Err((E_FORBIDDEN.into(), "resolved path is forbidden".into()));
    }
    if !valid_path(path, allow_root) {
        return Err((
            E_EXEC.into(),
            "path resolver returned a non-canonical or invalid path".into(),
        ));
    }
    Ok(())
}

fn remaining_timeout(
    started: std::time::Instant,
    timeout: Duration,
) -> Result<Duration, (String, String)> {
    match timeout.checked_sub(started.elapsed()) {
        Some(remaining) if !remaining.is_zero() => Ok(remaining),
        _ => Err((E_TIMEOUT.into(), "exec timed out".into())),
    }
}

/// Execute the mediated command in `instance`. The caller has already
/// verified ownership and deadline. Filesystem commands first resolve their
/// target inside the container, re-check the canonical form, and only then
/// run the read/list template against that canonical path.
pub async fn run<D: DockerApi>(
    mut docker: D,
    instance: String,
    command: ExecCommand,
    timeout: Duration,
) -> Result<ExecOutput, (String, String)> {
    command
        .validate()
        .map_err(|error| (E_INVALID.into(), error))?;
    let started = std::time::Instant::now();
    let argv = match command.kind.as_str() {
        T_READ_FILE | T_LIST_DIRECTORY => {
            let resolution_argv = command
                .resolution_argv()
                .map_err(|error| (E_INVALID.into(), error))?;
            let resolution = exec_once(
                &mut docker,
                &instance,
                &resolution_argv,
                timeout,
                REALPATH_STDOUT_CAP,
                REALPATH_STDERR_CAP,
            )
            .await?;
            let resolved = parse_realpath_output(&resolution)?;
            check_resolved_path(&resolved, command.kind == T_LIST_DIRECTORY)?;
            command
                .final_argv(&resolved)
                .map_err(|error| (E_INVALID.into(), error))?
        }
        _ => command.argv().map_err(|error| (E_INVALID.into(), error))?,
    };
    let remaining = remaining_timeout(started, timeout)?;
    exec_once(
        &mut docker,
        &instance,
        &argv,
        remaining,
        MAX_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    )
    .await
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
    fn runner_marker_advertises_path_canonicalization() {
        let root = tempfile::tempdir().unwrap();
        write_marker(root.path()).unwrap();
        let marker: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir(root.path()).join(RUNNER_MARKER)).unwrap(),
        )
        .unwrap();
        assert_eq!(marker["version"], MARKER_VERSION);
        assert_eq!(marker["canonicalizesPaths"], true);
    }

    #[test]
    fn filesystem_commands_resolve_before_reading() {
        let read = command(T_READ_FILE);
        assert_eq!(
            read.resolution_argv().unwrap(),
            ["realpath", "/etc/os-release"]
        );
        assert_eq!(
            read.final_argv("/etc/os-release").unwrap(),
            ["cat", "--", "/etc/os-release"]
        );
        assert!(read.argv().is_err());

        let mut ls = command(T_LIST_DIRECTORY);
        ls.path = Some("/".into());
        assert_eq!(ls.resolution_argv().unwrap(), ["realpath", "/"]);
        assert_eq!(ls.final_argv("/").unwrap(), ["ls", "-la", "--", "/"]);
    }

    fn output(exit_code: i64, stdout: &[u8]) -> ExecOutput {
        ExecOutput {
            exit_code,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            stdout_bytes: stdout.len() as u64,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn realpath_output_requires_exactly_one_bounded_utf8_line() {
        assert_eq!(
            parse_realpath_output(&output(0, b"/data/file\n")).unwrap(),
            "/data/file"
        );
        for stdout in [
            &b"/data/file"[..],
            b"/data/file\n/other\n",
            b"\xff\n",
            b"\n",
        ] {
            assert!(
                parse_realpath_output(&output(0, stdout)).is_err(),
                "{stdout:?}"
            );
        }
        assert!(parse_realpath_output(&output(1, b"/data/file\n")).is_err());
        let mut truncated = output(0, b"/data/file\n");
        truncated.stdout_truncated = true;
        assert!(parse_realpath_output(&truncated).is_err());
    }

    #[test]
    fn resolved_paths_recheck_kernel_and_secret_mounts() {
        for path in [
            "/proc/1/environ",
            "/proc",
            "/sys/kernel",
            "/dev/null",
            "/run/secrets/db-password",
        ] {
            let (code, _) = check_resolved_path(path, true).unwrap_err();
            assert_eq!(code, E_FORBIDDEN, "{path}");
        }
        assert!(check_resolved_path("/data/file", false).is_ok());
        assert!(check_resolved_path("/", true).is_ok());
        for path in ["/data/../etc/passwd", "/data//file", "relative"] {
            let (code, _) = check_resolved_path(path, true).unwrap_err();
            assert_eq!(code, E_EXEC, "{path}");
        }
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
