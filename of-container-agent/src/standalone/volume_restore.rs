//! Runner half of `CONTAINER_VOLUME_RESTORE` (see
//! `cell-controller/src/volume_restore.rs` for the protocol).
//!
//! Prepare decrypts a controller-verified archive only after re-checking its
//! byte count and sha256, validates and sanitizes the tar stream, and extracts
//! a fresh runner-owned staging volume through an unprivileged networkless
//! helper container. Apply re-checks stage and target ownership, snapshots the
//! target into a labelled pre-restore volume, swaps the staged bytes in, and
//! rolls back from the snapshot when the swap copy fails.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::docker::DockerApi;
use super::{naming, volume_backup};
use crate::standalone::model::{Assignment, StandaloneContainerDesired};

pub const DIR: &str = "volume-restores";
pub const RUNNER_MARKER: &str = "restore-runner.json";
pub const MARKER_VERSION: u32 = 1;
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const SPOOL_SUFFIX: &str = ".tar.zst.age";
pub const SPOOL_PARTIAL_SUFFIX: &str = ".tar.zst.age.part";
pub const TAR_SUFFIX: &str = ".tar";
pub const TAR_PARTIAL_SUFFIX: &str = ".tar.part";
pub const STAGE_SUFFIX: &str = ".stage.json";
pub const APPLY_STATE_SUFFIX: &str = ".apply-state.json";

pub const E_INVALID: &str = "E_VOLUME_RESTORE_INVALID";
pub const E_INTEGRITY: &str = "E_VOLUME_RESTORE_INTEGRITY";
pub const E_CONFLICT: &str = "E_VOLUME_RESTORE_CONFLICT";
pub const E_RUNNER: &str = "E_VOLUME_RESTORE_RUNNER";
pub const E_APPLY: &str = "E_VOLUME_RESTORE_APPLY";
pub const E_TIMEOUT: &str = "E_VOLUME_RESTORE_TIMEOUT";

pub const MAX_JOBS: usize = 2;
pub const MAX_HOLD: Duration = Duration::from_secs(6 * 3600);
pub const ORPHAN_TTL: Duration = Duration::from_secs(MAX_HOLD.as_secs() + 2 * 3600);
pub const MIN_FREE_BYTES: u64 = volume_backup::MIN_FREE_BYTES;
pub const RESERVE_FREE_BYTES: u64 = volume_backup::RESERVE_FREE_BYTES;
pub const MAX_FILES: u64 = 100_000;
/// A compressed archive is not a bound on its plaintext. This absolute cap
/// keeps a small ciphertext from expanding until the host disk is full; the
/// streaming free-space reserve below normally trips far earlier.
pub const MAX_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024 * 1024;

pub const LABEL_RESTORE_ID: &str = "openflare.restore.id";
pub const LABEL_RESTORE_OF: &str = "openflare.restore.of";
pub const LABEL_RESTORE_OP: &str = "openflare.restore.op";
pub const LABEL_RESTORE_ROLE: &str = "openflare.restore.role";
pub const LABEL_PRERESTORE_OF: &str = "openflare.prerestore.of";
pub const LABEL_PRERESTORE_OP: &str = "openflare.prerestore.op";
pub const LABEL_PRERESTORE_EXPIRES: &str = "openflare.prerestore.expires";

pub const STAGE_ROLE: &str = "restore-stage";
/// Same digest-pinned, networkless helper image as the documented manual
/// restore path. It is infrastructure-only and never joins a tenant network.
pub const HELPER_IMAGE: &str =
    "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreRequest {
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
    pub spool_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    pub deadline_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreResult {
    pub op_id: String,
    pub phase: String,
    pub restore_id: String,
    /// `DONE` or `FAILED`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_restore_volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl RestoreResult {
    pub fn failed(request: &RestoreRequest, code: &str, message: impl Into<String>) -> Self {
        Self {
            op_id: request.op_id.clone(),
            phase: request.phase.clone(),
            restore_id: request.restore_id.clone(),
            status: "FAILED".into(),
            stage_id: None,
            validation: None,
            bytes: None,
            file_count: None,
            duration_ms: 0,
            pre_restore_volume: None,
            code: Some(code.to_string()),
            message: Some(message.into()),
        }
    }
}

/// Internal proof that a staging volume is the exact payload prepare
/// validated. Labels alone are not enough: apply must never swap a volume
/// whose provenance is only claim-shaped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StageMetadata {
    pub restore_id: String,
    pub op_id: String,
    pub stage_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub target_volume: String,
    pub validation: String,
    pub bytes: u64,
    pub file_count: u64,
    pub archive_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<AppliedStage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppliedStage {
    pub op_id: String,
    pub pre_restore_volume: String,
}

/// Internal crash-recovery journal for the destructive part of apply. It is
/// written only after the pre-restore copy is complete, so its presence proves
/// that rollback data exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyState {
    pub op_id: String,
    pub restore_id: String,
    pub stage_id: String,
    pub target_volume: String,
    pub pre_restore_volume: String,
    pub status: String,
}

impl RestoreRequest {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("opId", &self.op_id),
            ("restoreId", &self.restore_id),
            ("backupId", &self.backup_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
            ("volumeId", &self.volume_id),
        ] {
            if !volume_backup::safe_id(value) {
                return Err(format!("invalid {label}"));
            }
        }
        match self.phase.as_str() {
            "prepare" => {
                if self.stage_id.is_some() {
                    return Err("prepare must not carry stageId".into());
                }
                let Some(spool) = &self.spool_file else {
                    return Err("prepare missing spoolFile".into());
                };
                if !volume_backup::safe_id(spool) || !spool.ends_with(SPOOL_SUFFIX) {
                    return Err("invalid spoolFile".into());
                }
            }
            "apply" => {
                if self.spool_file.is_some() {
                    return Err("apply must not carry spoolFile".into());
                }
                let Some(stage) = &self.stage_id else {
                    return Err("apply missing stageId".into());
                };
                if !volume_backup::safe_id(stage) {
                    return Err("invalid stageId".into());
                }
            }
            _ => return Err("unknown phase".into()),
        }
        if self.bytes == 0 || self.bytes > i64::MAX as u64 {
            return Err("invalid bytes".into());
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid sha256".into());
        }
        if self.payload_kind != "volume-tar" {
            return Err("unsupported payloadKind".into());
        }
        if self.validation != "volume-shape" {
            return Err("unsupported validation".into());
        }
        if !matches!(self.apply_mode.as_str(), "require-empty" | "swap-existing") {
            return Err("unsupported applyMode".into());
        }
        if !(1..=30).contains(&self.pre_restore_grace_days) {
            return Err("invalid preRestoreGraceDays".into());
        }
        age::x25519::Recipient::from_str(&self.recipient_public_key)
            .map_err(|_| "recipientPublicKey is not an age x25519 recipient".to_string())?;
        if self.deadline_unix_ms <= unix_ms() {
            return Err("deadline already passed".into());
        }
        Ok(())
    }
}

pub fn dir(standalone_dir: &Path) -> PathBuf {
    standalone_dir.join(DIR)
}

pub fn write_marker(standalone_dir: &Path) -> io::Result<()> {
    let dir = dir(standalone_dir);
    std::fs::create_dir_all(&dir)?;
    let body = serde_json::json!({
        "version": MARKER_VERSION,
        "payloadKinds": ["volume-tar"],
        "validations": ["volume-shape"],
        "applyModes": ["require-empty", "swap-existing"],
    });
    of_securefs::atomic_write(
        &dir.join(RUNNER_MARKER),
        &serde_json::to_vec(&body).map_err(io::Error::other)?,
        0o600,
    )
}

pub fn write_result(dir: &Path, result: &RestoreResult) -> io::Result<()> {
    let bytes = serde_json::to_vec(result).map_err(io::Error::other)?;
    of_securefs::atomic_write(
        &dir.join(format!("{}{RESULT_SUFFIX}", result.op_id)),
        &bytes,
        0o600,
    )
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn hold_until(now: Instant, request: &RestoreRequest) -> Instant {
    let left = Duration::from_millis(request.deadline_unix_ms.saturating_sub(unix_ms()));
    now + left.min(MAX_HOLD)
}

/// Pending request files without a result, in name order.
pub fn pending_requests(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            entry
                .file_name()
                .into_string()
                .ok()?
                .strip_suffix(REQUEST_SUFFIX)
                .map(str::to_string)
        })
        .filter(|id| {
            volume_backup::safe_id(id)
                && !dir.join(format!("{id}{RESULT_SUFFIX}")).exists()
        })
        .collect();
    ids.sort();
    ids
}

pub fn remove_file_quietly(path: &Path) {
    volume_backup::remove_file_quietly(path)
}

fn metadata_path(dir: &Path, stage_id: &str) -> PathBuf {
    dir.join(format!("{stage_id}{STAGE_SUFFIX}"))
}

fn apply_state_path(dir: &Path, op_id: &str) -> PathBuf {
    dir.join(format!("{op_id}{APPLY_STATE_SUFFIX}"))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    of_securefs::atomic_write(path, &bytes, 0o600)
}

/// Load the identity selected by an age x25519 recipient public key. The
/// operator provisions it out-of-band as `<identity-dir>/<recipient>`; the
/// file contains exactly one `AGE-SECRET-KEY-...` line, is owned by the
/// runner uid, and is mode 0600. Secret material is never logged or copied
/// into a request, result, or ACK.
pub fn load_identity(
    identity_dir: &Path,
    recipient_public_key: &str,
) -> Result<age::x25519::Identity, String> {
    let recipient = age::x25519::Recipient::from_str(recipient_public_key)
        .map_err(|_| "recipientPublicKey is not an age x25519 recipient".to_string())?;
    if recipient.to_string() != recipient_public_key {
        return Err("recipientPublicKey is not canonical".into());
    }
    let path = identity_dir.join(recipient_public_key);
    let secret = of_securefs::load_service_secret(&path, of_securefs::SecretPurpose::Credential)
        .map_err(|_| "restore identity for recipientPublicKey is not provisioned".to_string())?;
    let text = String::from_utf8(secret.into_bytes())
        .map_err(|_| "restore identity is not valid UTF-8".to_string())?;
    let identity = age::x25519::Identity::from_str(text.trim())
        .map_err(|_| "restore identity is not an age x25519 identity".to_string())?;
    if identity.to_public().to_string() != recipient_public_key {
        return Err("restore identity does not match recipientPublicKey".into());
    }
    Ok(identity)
}

/// Count/hash a spool file without holding it in memory.
pub fn sha256_file(path: &Path) -> io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 128 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total += read as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadStats {
    pub bytes: u64,
    pub file_count: u64,
    pub postgres_layout: bool,
}

struct ReserveWriter<W> {
    inner: W,
    path: PathBuf,
    free: volume_backup::FreeSpace,
    since_check: u64,
}

impl<W: Write> Write for ReserveWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.since_check += written as u64;
        if self.since_check >= 64 * 1024 * 1024 {
            self.since_check = 0;
            if (self.free)(&self.path)? < RESERVE_FREE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "plaintext spool reserve reached",
                ));
            }
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn sanitize_components(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if raw.starts_with(b"/") {
        return Err("tar entry has an absolute path".into());
    }
    let mut out = Vec::new();
    for part in raw.split(|b| *b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            return Err("tar entry path traverses above the volume root".into());
        }
        if part.contains(&0) {
            return Err("tar entry path contains NUL".into());
        }
        if part.len() > 255 {
            return Err("tar entry path component is too long".into());
        }
        out.push(part.to_vec());
    }
    if out.join(&b"/"[..]).len() > 4096 {
        return Err("tar entry path is too long".into());
    }
    Ok(out)
}

/// Strip the archive's top-level mount-name component, exactly like the
/// restore contract's `--strip-components=1`, while rejecting traversal and
/// absolute paths before they can reach Docker extraction.
fn stripped_path(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let components = sanitize_components(raw)?;
    if components.len() <= 1 {
        return Ok(None);
    }
    Ok(Some(
        components[1..]
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>()
            .join(&b"/"[..]),
    ))
}

fn constrain_link_target(raw: &[u8], hardlink: bool) -> Result<Vec<u8>, String> {
    if raw.is_empty() || raw.starts_with(b"/") {
        return Err("tar link target is empty or absolute".into());
    }
    let components = sanitize_components(raw)?;
    if components.is_empty() {
        return Err("tar link target is empty".into());
    }
    let components = if hardlink {
        // Hard-link targets are tar archive paths and need the same
        // strip-components rewrite as the entries they point at.
        if components.len() <= 1 {
            return Err("tar hardlink target escapes the stripped volume root".into());
        }
        components[1..].to_vec()
    } else {
        components
    };
    if components.is_empty() {
        return Err("tar link target is empty".into());
    }
    Ok(components
        .iter()
        .map(Vec::as_slice)
        .collect::<Vec<_>>()
        .join(&b"/"[..]))
}

fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

fn invalid_archive(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Decrypt, decompress, validate and rewrite one backup tar into a plain tar
/// whose paths are already relative to the volume root. The output preserves
/// regular files, directories, symlinks and hardlinks with their modes,
/// ownership and timestamps; devices, FIFOs, sparse entries, absolute paths,
/// traversal and escaping links are rejected before anything is extracted.
///
/// Returns content evidence in payload terms: regular-file bytes and count.
/// `postgres_layout` means the payload has the required top-level PostgreSQL
/// data-directory shape (`PG_VERSION` plus `global/`).
pub fn decrypt_sanitize(
    encrypted: &Path,
    identity: &age::x25519::Identity,
    output: &Path,
    free: volume_backup::FreeSpace,
) -> Result<PayloadStats, io::Error> {
    let file = std::fs::File::open(encrypted)?;
    let decryptor = age::Decryptor::new(file)
        .map_err(|e| invalid_archive(format!("age header: {e}")))?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| invalid_archive(format!("age decrypt: {e}")))?;
    let zstd = zstd::stream::read::Decoder::new(reader)?;
    let mut archive = tar::Archive::new(zstd);

    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)?;
    let writer = ReserveWriter {
        inner: io::BufWriter::with_capacity(1024 * 1024, file),
        path: output.parent().unwrap_or(Path::new("/")).to_path_buf(),
        free,
        since_check: 0,
    };
    let mut builder = tar::Builder::new(writer);
    let mut stats = PayloadStats {
        bytes: 0,
        file_count: 0,
        postgres_layout: false,
    };
    let mut pg_version = false;
    let mut pg_version_numeric = false;
    let mut pg_global = false;
    let mut saw_leaf = false;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path_bytes().into_owned();
        let Some(stripped) = stripped_path(&raw_path).map_err(invalid_archive)? else {
            continue;
        };
        saw_leaf = true;
        let path = path_from_bytes(&stripped);
        let path_text = String::from_utf8_lossy(&stripped).into_owned();
        let entry_type = entry.header().entry_type();
        let is_file = entry_type.is_file() || entry_type.is_contiguous();
        if !(is_file || entry_type.is_dir() || entry_type.is_symlink() || entry_type.is_hard_link())
        {
            return Err(invalid_archive(format!(
                "unsupported tar entry type at {path_text}"
            )));
        }
        let mut header = entry.header().clone();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let link = entry
                .link_name_bytes()
                .map(|v| v.into_owned())
                .ok_or_else(|| invalid_archive(format!("missing link target at {path_text}")))?;
            let rewritten = constrain_link_target(&link, entry_type.is_hard_link())
                .map_err(invalid_archive)?;
            if entry_type.is_hard_link() {
                header
                    .set_link_name(path_from_bytes(&rewritten))
                    .map_err(|e| invalid_archive(format!("hardlink target: {e}")))?;
            }
            header.set_size(0);
        }
        if entry_type.is_dir() {
            header.set_size(0);
            if stripped == b"global" {
                pg_global = true;
            }
        }
        if is_file {
            stats.file_count += 1;
            if stats.file_count > MAX_FILES {
                return Err(invalid_archive("tar contains too many files"));
            }
            let size = header.size().map_err(|e| invalid_archive(format!("tar size: {e}")))?;
            stats.bytes = stats.bytes.saturating_add(size);
            if stats.bytes > MAX_PAYLOAD_BYTES {
                return Err(invalid_archive("tar plaintext exceeds the restore bound"));
            }
            if stripped == b"PG_VERSION" {
                pg_version = true;
                let mut content = Vec::new();
                if size > 64 {
                    return Err(invalid_archive("PG_VERSION is implausibly large"));
                }
                entry.read_to_end(&mut content)?;
                pg_version_numeric = content
                    .split(|b| *b == b'\n')
                    .next()
                    .is_some_and(|line| {
                        !line.is_empty() && line.iter().all(|b| b.is_ascii_digit())
                    });
                builder
                    .append_data(&mut header, &path, &content[..])
                    .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
                continue;
            }
        }
        builder
            .append_data(&mut header, &path, &mut entry)
            .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
    }
    if !saw_leaf || stats.file_count == 0 {
        return Err(invalid_archive("volume payload is empty"));
    }
    stats.postgres_layout = pg_version;
    if pg_version && !(pg_version_numeric && pg_global) {
        return Err(invalid_archive(
            "PostgreSQL data-directory layout is incomplete",
        ));
    }
    let writer = builder.into_inner()?;
    let mut inner = writer.inner;
    inner.flush()?;
    let file = inner
        .into_inner()
        .map_err(|error| error.into_error())?;
    file.sync_all()?;
    Ok(stats)
}

pub fn classify_io(error: &io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::InvalidData {
        E_INTEGRITY
    } else if error.kind() == io::ErrorKind::StorageFull || error.raw_os_error() == Some(libc::ENOSPC)
    {
        E_RUNNER
    } else {
        E_RUNNER
    }
}

/// The assigned container and its expected Docker volume labels. Prepare may
/// run while the container is stopped or running because it never writes the
/// target; apply additionally requires the signed desired state to be the
/// stopped form before it even considers the swap.
pub fn check_assignment<'a>(
    assignment: Option<&'a Assignment>,
    request: &RestoreRequest,
    apply: bool,
) -> Result<&'a StandaloneContainerDesired, (&'static str, String)> {
    let Some(assignment) = assignment else {
        return Err((E_CONFLICT, "no accepted assignment".into()));
    };
    let spec = assignment
        .tenants
        .iter()
        .filter(|t| t.tenant_id == request.tenant)
        .flat_map(|t| t.standalone_containers.iter())
        .find(|c| c.container_id == request.container_id)
        .ok_or((E_CONFLICT, "container is not assigned to this cell".into()))?;
    if !spec
        .volumes
        .iter()
        .any(|v| v.volume_id == request.volume_id)
    {
        return Err((E_CONFLICT, "volume is not mounted by this container".into()));
    }
    if apply && !spec.stopped {
        return Err((
            E_CONFLICT,
            "target container is not stopped in desired state".into(),
        ));
    }
    Ok(spec)
}

pub fn target_volume_name(request: &RestoreRequest) -> String {
    naming::volume_name(&request.tenant, &request.volume_id)
}

pub fn target_volume_labels(
    spec: &StandaloneContainerDesired,
    request: &RestoreRequest,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            naming::LABEL_RUNNER.to_string(),
            naming::RUNNER_VALUE.to_string(),
        ),
        (naming::LABEL_TENANT.to_string(), request.tenant.clone()),
        (naming::LABEL_ENV.to_string(), spec.network_id.clone()),
        ("openflare.volume".to_string(), request.volume_id.clone()),
        (naming::LABEL_ROLE.to_string(), "data".to_string()),
    ])
}

pub fn exact_labels(labels: &BTreeMap<String, String>, expected: &BTreeMap<String, String>) -> bool {
    expected
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

pub fn stage_id_for(restore_id: &str, tenant: &str, volume_id: &str) -> String {
    format!(
        "ofrestore-{}",
        &hex::encode(Sha256::digest(
            format!("{restore_id}\0{tenant}\0{volume_id}").as_bytes(),
        ))[..32]
    )
}

pub fn stage_id(request: &RestoreRequest) -> String {
    stage_id_for(&request.restore_id, &request.tenant, &request.volume_id)
}

pub fn pre_restore_volume_name(request: &RestoreRequest) -> String {
    format!(
        "ofprerestore-{}",
        &hex::encode(Sha256::digest(
            format!(
                "{}\0{}\0{}",
                request.op_id, request.restore_id, request.volume_id
            )
            .as_bytes(),
        ))[..32]
    )
}

pub fn helper_name(op_id: &str) -> String {
    format!(
        "ofrestore-helper-{}",
        &hex::encode(Sha256::digest(op_id.as_bytes()))[..32]
    )
}

pub fn stage_labels(request: &RestoreRequest) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            naming::LABEL_RUNNER.to_string(),
            naming::RUNNER_VALUE.to_string(),
        ),
        (naming::LABEL_TENANT.to_string(), request.tenant.clone()),
        (LABEL_RESTORE_ID.to_string(), request.restore_id.clone()),
        (LABEL_RESTORE_OF.to_string(), request.volume_id.clone()),
        (LABEL_RESTORE_OP.to_string(), request.op_id.clone()),
        (LABEL_RESTORE_ROLE.to_string(), STAGE_ROLE.to_string()),
    ])
}

pub fn pre_restore_labels(request: &RestoreRequest, expires_unix_ms: u64) -> BTreeMap<String, String> {
    let secs = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(expires_unix_ms as i64)
        .unwrap_or_else(chrono::Utc::now);
    BTreeMap::from([
        (
            naming::LABEL_RUNNER.to_string(),
            naming::RUNNER_VALUE.to_string(),
        ),
        (naming::LABEL_TENANT.to_string(), request.tenant.clone()),
        (naming::LABEL_ROLE.to_string(), "pre-restore".to_string()),
        (LABEL_PRERESTORE_OF.to_string(), request.volume_id.clone()),
        (LABEL_PRERESTORE_OP.to_string(), request.op_id.clone()),
        (
            LABEL_PRERESTORE_EXPIRES.to_string(),
            secs.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ),
    ])
}

fn op_file(name: &str) -> Option<(&str, &str)> {
    for suffix in [
        REQUEST_SUFFIX,
        RESULT_SUFFIX,
        SPOOL_SUFFIX,
        SPOOL_PARTIAL_SUFFIX,
        TAR_SUFFIX,
        TAR_PARTIAL_SUFFIX,
        APPLY_STATE_SUFFIX,
    ] {
        if let Some(id) = name.strip_suffix(suffix) {
            return volume_backup::safe_id(id).then_some((id, suffix));
        }
    }
    None
}

/// Sweep op-scoped files after their TTL. Stage metadata is deliberately not
/// in `op_file`: it is the only proof that a prepared staging volume is the
/// validated payload, and a successful stage may legitimately wait longer
/// than one op deadline for its operator-confirmed apply.
pub fn sweep_orphans(dir: &Path, now: SystemTime, ttl: Duration, live: &BTreeSet<String>) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let Some((id, _)) = name.to_str().and_then(op_file) else {
            continue;
        };
        if live.contains(id) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= ttl);
        if !stale {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    file = %name.to_string_lossy(),
                    %error,
                    "removing orphaned volume restore file failed"
                );
            }
        }
    }
    removed
}

/// Successful phase evidence shared by prepare/apply result construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreSuccess {
    pub stage_id: String,
    pub validation: String,
    pub bytes: u64,
    pub file_count: u64,
    pub pre_restore_volume: Option<String>,
}

fn io_failure(context: &str, error: io::Error) -> (String, String) {
    (
        classify_io(&error).to_string(),
        format!("{context}: {error}"),
    )
}

fn conflict(message: impl Into<String>) -> (String, String) {
    (E_CONFLICT.to_string(), message.into())
}

fn apply_failure(message: impl Into<String>) -> (String, String) {
    (E_APPLY.to_string(), message.into())
}

fn runner_failure(message: impl Into<String>) -> (String, String) {
    (E_RUNNER.to_string(), message.into())
}

fn stage_labels_for_prepare_op(request: &RestoreRequest, prepare_op_id: &str) -> BTreeMap<String, String> {
    let mut labels = stage_labels(request);
    labels.insert(LABEL_RESTORE_OP.to_string(), prepare_op_id.to_string());
    labels
}

fn validate_volume_shape(
    info: &crate::standalone::docker::VolumeInfo,
    expected: &BTreeMap<String, String>,
    what: &str,
) -> Result<(), (String, String)> {
    if info.driver != "local" {
        return Err(conflict(format!("{what} is not a local Docker volume")));
    }
    if !exact_labels(&info.labels, expected) {
        return Err(conflict(format!("{what} labels do not match its expected ownership")));
    }
    Ok(())
}

async fn volume_info<D: DockerApi>(
    docker: &mut D,
    name: &str,
) -> Result<Option<crate::standalone::docker::VolumeInfo>, (String, String)> {
    docker
        .volume_info(name)
        .await
        .map_err(|e| runner_failure(format!("inspect volume {name}: {e}")))
}

/// Fail prepare early when an existing target cannot ever be applied to.
/// Prepare itself creates nothing and writes nothing on the target.
async fn preflight_existing_target<D: DockerApi>(
    docker: &mut D,
    spec: &StandaloneContainerDesired,
    request: &RestoreRequest,
) -> Result<(), (String, String)> {
    let target = target_volume_name(request);
    if let Some(info) = volume_info(docker, &target).await? {
        validate_volume_shape(&info, &target_volume_labels(spec, request), "target volume")?;
    }
    Ok(())
}

fn read_stage_metadata(dir: &Path, stage_id: &str) -> Result<Option<StageMetadata>, (String, String)> {
    let path = metadata_path(dir, stage_id);
    if !path.exists() {
        return Ok(None);
    }
    read_json(&path)
        .map(Some)
        .map_err(|e| conflict(format!("stage metadata is invalid: {e}")))
}

fn helper_body(
    op_id: &str,
    tenant: &str,
    mounts: &[(&str, &str, bool)],
) -> serde_json::Value {
    let mounts: Vec<serde_json::Value> = mounts
        .iter()
        .map(|(source, target, read_only)| {
            serde_json::json!({
                "Type": "volume",
                "Source": source,
                "Target": target,
                "ReadOnly": read_only,
                "VolumeOptions": { "NoCopy": true },
            })
        })
        .collect();
    serde_json::json!({
        "Image": HELPER_IMAGE,
        "Cmd": ["sleep", "3600"],
        "User": "root",
        "Labels": {
            "openflare.restore.helper": op_id,
            naming::LABEL_TENANT: tenant,
        },
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": true,
            "CapDrop": ["ALL"],
            // Copying arbitrary volume ownership needs these exact file
            // capabilities. They are still confined to a networkless helper
            // whose only host-visible filesystems are the declared volumes.
            "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"],
            "SecurityOpt": ["no-new-privileges"],
            "Mounts": mounts,
        }
    })
}

async fn remove_helper<D: DockerApi>(docker: &mut D, name: &str) {
    if let Err(error) = docker.remove(name).await {
        tracing::warn!(%error, helper = %name, "restore helper cleanup failed");
    }
}

async fn start_helper<D: DockerApi>(
    docker: &mut D,
    name: &str,
    op_id: &str,
    tenant: &str,
    mounts: &[(&str, &str, bool)],
) -> Result<(), (String, String)> {
    docker
        .ensure_image(HELPER_IMAGE, None)
        .await
        .map_err(|e| runner_failure(format!("restore helper image: {e}")))?;
    // A stale helper from an interrupted older attempt has the deterministic
    // name. Removing it is safe because only this op uses that name.
    docker
        .remove(name)
        .await
        .map_err(|e| runner_failure(format!("remove stale restore helper: {e}")))?;
    let body = helper_body(op_id, tenant, mounts);
    docker
        .create(name, &body)
        .await
        .map_err(|e| runner_failure(format!("create restore helper: {e}")))?;
    if let Err(error) = docker.start(name).await {
        let _ = docker.remove(name).await;
        return Err(runner_failure(format!("start restore helper: {error}")));
    }
    Ok(())
}

async fn exec_helper<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    argv: &[&str],
    timeout: Duration,
    stdout_cap: usize,
) -> Result<crate::standalone::docker::ExecOutput, (String, String)> {
    let argv: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let output = docker
        .exec_readonly(helper, &argv, timeout, stdout_cap, 1024)
        .await
        .map_err(|e| apply_failure(format!("restore helper command failed: {e}")))?
        .ok_or_else(|| apply_failure("restore helper vanished during command"))?;
    if output.exit_code != 0 {
        return Err(apply_failure(format!(
            "restore helper command exited {}",
            output.exit_code
        )));
    }
    Ok(output)
}

async fn ensure_exact_volume<D: DockerApi>(
    docker: &mut D,
    name: &str,
    labels: &BTreeMap<String, String>,
    what: &str,
) -> Result<bool, (String, String)> {
    let existed = volume_info(docker, name).await?.is_some();
    if !existed {
        docker
            .ensure_volume(name, labels)
            .await
            .map_err(|e| runner_failure(format!("create {what}: {e}")))?;
    }
    let info = volume_info(docker, name).await?
        .ok_or_else(|| conflict(format!("{what} disappeared during restore")))?;
    validate_volume_shape(&info, labels, what)?;
    Ok(existed)
}

/// Prepare one archive in a fresh staging volume. The target volume is only
/// inspected, never created or written. Retrying the same prepare op first
/// looks for its stage metadata, so a result-write retry does not duplicate or
/// rewrite an already validated stage.
pub async fn prepare<D: DockerApi>(
    docker: &mut D,
    request: &RestoreRequest,
    spec: &StandaloneContainerDesired,
    dir: &Path,
    identity_dir: &Path,
    free: volume_backup::FreeSpace,
) -> Result<RestoreSuccess, (String, String)> {
    preflight_existing_target(docker, spec, request).await?;
    let stage = stage_id(request);
    let target = target_volume_name(request);
    let metadata_file = metadata_path(dir, &stage);
    if metadata_file.exists() {
        let metadata: StageMetadata = read_json(&metadata_file)
            .map_err(|e| conflict(format!("stage metadata is invalid: {e}")))?;
        if metadata.restore_id == request.restore_id
            && metadata.op_id == request.op_id
            && metadata.stage_id == stage
            && metadata.tenant == request.tenant
            && metadata.container_id == request.container_id
            && metadata.volume_id == request.volume_id
            && metadata.target_volume == target
            && metadata.validation == request.validation
            && metadata.archive_sha256 == request.sha256
            && metadata.applied.is_none()
        {
            let info = volume_info(docker, &stage).await?
                .ok_or_else(|| conflict("validated staging volume is missing"))?;
            validate_volume_shape(&info, &stage_labels(request), "staging volume")?;
            return Ok(RestoreSuccess {
                stage_id: stage,
                validation: metadata.validation,
                bytes: metadata.bytes,
                file_count: metadata.file_count,
                pre_restore_volume: None,
            });
        }
        return Err(conflict("staging metadata does not match this prepare op"));
    }

    if free(dir).map_err(|e| runner_failure(format!("free space check: {e}")))? < MIN_FREE_BYTES {
        return Err(runner_failure("not enough free space for restore staging"));
    }
    let Some(spool_name) = &request.spool_file else {
        return Err((E_INVALID.into(), "prepare missing spoolFile".into()));
    };
    let spool = dir.join(spool_name);
    let (bytes, sha256) = sha256_file(&spool).map_err(|e| io_failure("read archive spool", e))?;
    if bytes != request.bytes || sha256 != request.sha256 {
        return Err((
            E_INTEGRITY.into(),
            "archive spool bytes or sha256 do not match the signed op".into(),
        ));
    }
    let identity = load_identity(identity_dir, &request.recipient_public_key)
        .map_err(|e| (E_INVALID.into(), e))?;

    let tar_partial = dir.join(format!("{}{TAR_PARTIAL_SUFFIX}", request.op_id));
    let tar_final = dir.join(format!("{}{TAR_SUFFIX}", request.op_id));
    remove_file_quietly(&tar_partial);
    remove_file_quietly(&tar_final);
    let decrypt_input = spool.clone();
    let decrypt_output = tar_partial.clone();
    let stats = tokio::task::spawn_blocking(move || {
        decrypt_sanitize(&decrypt_input, &identity, &decrypt_output, free)
    })
    .await
    .map_err(|e| runner_failure(format!("restore sanitize task: {e}")))?
    .map_err(|e| {
        remove_file_quietly(&tar_partial);
        (classify_io(&e).to_string(), format!("archive validation failed: {e}"))
    })?;
    if let Err(error) = std::fs::rename(&tar_partial, &tar_final) {
        remove_file_quietly(&tar_partial);
        return Err(io_failure("commit plaintext restore tar", error));
    }

    // A same-op retry after a crash may find a stage this runner created but
    // never validated. Exact labels plus absent metadata prove it is ours and
    // incomplete; anything else is a conflict and is left untouched.
    if let Some(info) = volume_info(docker, &stage).await? {
        let expected = stage_labels(request);
        if info.driver != "local" || !exact_labels(&info.labels, &expected) {
            remove_file_quietly(&tar_final);
            return Err(conflict("staging volume name is already occupied"));
        }
        docker
            .remove_volume(&stage)
            .await
            .map_err(|e| runner_failure(format!("remove incomplete staging volume: {e}")))?;
    }
    docker
        .ensure_volume(&stage, &stage_labels(request))
        .await
        .map_err(|e| runner_failure(format!("create staging volume: {e}")))?;
    validate_volume_shape(
        &volume_info(docker, &stage)
            .await?
            .ok_or_else(|| conflict("staging volume disappeared during create"))?,
        &stage_labels(request),
        "staging volume",
    )?;

    let helper = helper_name(&request.op_id);
    let extraction = async {
        start_helper(
            docker,
            &helper,
            &request.op_id,
            &request.tenant,
            &[(&stage, "/stage", false)],
        )
        .await?;
        docker
            .put_archive_file(&helper, "/stage", &tar_final)
            .await
            .map_err(|e| runner_failure(format!("extract staging volume: {e}")))?;
        Ok::<(), (String, String)>(())
    }
    .await;
    remove_helper(docker, &helper).await;
    remove_file_quietly(&tar_final);
    if let Err(error) = extraction {
        let _ = docker.remove_volume(&stage).await;
        return Err(error);
    }

    let metadata = StageMetadata {
        restore_id: request.restore_id.clone(),
        op_id: request.op_id.clone(),
        stage_id: stage.clone(),
        tenant: request.tenant.clone(),
        container_id: request.container_id.clone(),
        volume_id: request.volume_id.clone(),
        target_volume: target,
        validation: request.validation.clone(),
        bytes: stats.bytes,
        file_count: stats.file_count,
        archive_sha256: request.sha256.clone(),
        applied: None,
    };
    if let Err(error) = write_json(&metadata_file, &metadata) {
        let _ = docker.remove_volume(&stage).await;
        return Err(io_failure("write stage metadata", error));
    }
    Ok(RestoreSuccess {
        stage_id: stage,
        validation: request.validation.clone(),
        bytes: stats.bytes,
        file_count: stats.file_count,
        pre_restore_volume: None,
    })
}

fn validate_pre_volume_shape(
    info: &crate::standalone::docker::VolumeInfo,
    request: &RestoreRequest,
) -> Result<(), (String, String)> {
    if info.driver != "local" {
        return Err(conflict("pre-restore volume is not a local Docker volume"));
    }
    let mut expected = pre_restore_labels(request, unix_ms());
    // Expiry is deliberately not byte-compared across retries: it is computed
    // once at creation and must remain stable so an idempotent retry recognizes
    // the same volume. Validate its syntax and ownership instead.
    expected.remove(LABEL_PRERESTORE_EXPIRES);
    if !exact_labels(&info.labels, &expected) {
        return Err(conflict("pre-restore volume labels do not match its expected ownership"));
    }
    let Some(expires) = info.labels.get(LABEL_PRERESTORE_EXPIRES) else {
        return Err(conflict("pre-restore volume has no expiry label"));
    };
    let valid_rfc3339 = chrono::DateTime::parse_from_rfc3339(expires).is_ok();
    let valid_epoch = expires.bytes().all(|b| b.is_ascii_digit()) && !expires.is_empty();
    if !(valid_rfc3339 || valid_epoch) {
        return Err(conflict("pre-restore volume expiry label is invalid"));
    }
    Ok(())
}

fn read_apply_state(dir: &Path, op_id: &str) -> Result<Option<ApplyState>, (String, String)> {
    let path = apply_state_path(dir, op_id);
    if !path.exists() {
        return Ok(None);
    }
    read_json(&path)
        .map(Some)
        .map_err(|e| conflict(format!("apply recovery state is invalid: {e}")))
}

async fn no_running_writers<D: DockerApi>(
    docker: &mut D,
    volume: &str,
) -> Result<(), (String, String)> {
    let users = docker
        .volume_containers(volume)
        .await
        .map_err(|e| runner_failure(format!("list target volume writers: {e}")))?;
    if let Some(user) = users.iter().find(|user| user.running) {
        return Err(conflict(format!(
            "target volume has a running writer ({})",
            user.name
        )));
    }
    Ok(())
}

async fn clear_volume<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    timeout: Duration,
) -> Result<(), (String, String)> {
    exec_helper(
        docker,
        helper,
        &[
            "sh",
            "-c",
            "find /dst -mindepth 1 -maxdepth 1 -exec rm -rf {} +",
        ],
        timeout,
        1,
    )
    .await
    .map(|_| ())
}

async fn copy_volume<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    from: &str,
    to: &str,
    timeout: Duration,
) -> Result<(), (String, String)> {
    let script = format!("cp -a {from}/. {to}/");
    exec_helper(docker, helper, &["sh", "-c", &script], timeout, 1)
        .await
        .map(|_| ())
}

async fn rollback_target<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    timeout: Duration,
) -> Result<(), (String, String)> {
    clear_volume(docker, helper, timeout).await?;
    copy_volume(docker, helper, "/pre", "/dst", timeout).await
}

/// Apply one validated stage. The destructive sequence is journaled after the
/// pre-restore snapshot completes: an interrupted retry can therefore resume
/// the swap instead of mistaking a partial pre-restore copy for rollback data.
pub async fn apply<D: DockerApi>(
    docker: &mut D,
    request: &RestoreRequest,
    spec: &StandaloneContainerDesired,
    dir: &Path,
) -> Result<RestoreSuccess, (String, String)> {
    let Some(stage) = request.stage_id.clone() else {
        return Err((E_INVALID.into(), "apply missing stageId".into()));
    };
    let metadata_file = metadata_path(dir, &stage);
    let mut metadata = read_stage_metadata(dir, &stage)?
        .ok_or_else(|| conflict("staging volume has no validated prepare metadata"))?;
    if metadata.restore_id != request.restore_id
        || metadata.stage_id != stage
        || metadata.tenant != request.tenant
        || metadata.container_id != request.container_id
        || metadata.volume_id != request.volume_id
        || metadata.validation != request.validation
        || metadata.archive_sha256 != request.sha256
    {
        return Err(conflict("staging metadata does not match this apply op"));
    }
    let target = target_volume_name(request);
    if metadata.target_volume != target {
        return Err(conflict("staging metadata target volume mismatch"));
    }

    // Idempotent completion after a crash or result-write failure: metadata is
    // updated only after the swap succeeded. Repeating the same apply op then
    // returns the same outcome without copying anything again.
    if let Some(applied) = &metadata.applied {
        if applied.op_id != request.op_id {
            return Err(conflict("staging volume was already applied by another op"));
        }
        let pre = pre_restore_volume_name(request);
        if applied.pre_restore_volume != pre {
            return Err(conflict("applied stage pre-restore volume mismatch"));
        }
        validate_pre_volume_shape(
            &volume_info(docker, &pre)
                .await?
                .ok_or_else(|| conflict("pre-restore volume is missing after apply"))?,
            request,
        )?;
        let _ = docker.remove_volume(&stage).await;
        return Ok(RestoreSuccess {
            stage_id: stage,
            validation: metadata.validation,
            bytes: metadata.bytes,
            file_count: metadata.file_count,
            pre_restore_volume: Some(pre),
        });
    }

    let expected_stage = stage_labels_for_prepare_op(request, &metadata.op_id);
    validate_volume_shape(
        &volume_info(docker, &stage)
            .await?
            .ok_or_else(|| conflict("staging volume is missing"))?,
        &expected_stage,
        "staging volume",
    )?;

    let target_labels = target_volume_labels(spec, request);
    let target_existed = ensure_exact_volume(docker, &target, &target_labels, "target volume").await?;
    let pre = pre_restore_volume_name(request);
    let expires = unix_ms() + u64::from(request.pre_restore_grace_days) * 86_400_000;
    let pre_labels = pre_restore_labels(request, expires);
    let state_file = apply_state_path(dir, &request.op_id);
    let prior_state = read_apply_state(dir, &request.op_id)?;
    if let Some(state) = &prior_state {
        if state.op_id != request.op_id
            || state.restore_id != request.restore_id
            || state.stage_id != stage
            || state.target_volume != target
            || state.pre_restore_volume != pre
            || state.status != "snapshot"
        {
            return Err(conflict("apply recovery state does not match this op"));
        }
    }

    let helper = helper_name(&request.op_id);
    // Remove a stale deterministic helper before measuring writers; otherwise
    // the helper itself would be a false positive.
    docker
        .remove(&helper)
        .await
        .map_err(|e| runner_failure(format!("remove stale restore helper: {e}")))?;
    no_running_writers(docker, &target).await?;

    let mut resume_snapshot = prior_state.is_some();
    if !resume_snapshot {
        if let Some(info) = volume_info(docker, &pre).await? {
            let same_op = info.labels.get(LABEL_PRERESTORE_OP) == Some(&request.op_id);
            if !same_op || validate_pre_volume_shape(&info, request).is_err() {
                return Err(conflict("pre-restore volume name is already occupied"));
            }
            // Same op, no snapshot journal: the copy never completed, so this
            // exact owned volume is partial and safe to discard.
            docker
                .remove_volume(&pre)
                .await
                .map_err(|e| runner_failure(format!("remove partial pre-restore volume: {e}")))?;
        }
        docker
            .ensure_volume(&pre, &pre_labels)
            .await
            .map_err(|e| runner_failure(format!("create pre-restore volume: {e}")))?;
    } else {
        validate_pre_volume_shape(
            &volume_info(docker, &pre)
                .await?
                .ok_or_else(|| conflict("journaled pre-restore volume is missing"))?,
            request,
        )?;
    }

    let timeout = Duration::from_secs(6 * 3600);
    let work = async {
        start_helper(
            docker,
            &helper,
            &request.op_id,
            &request.tenant,
            &[(&stage, "/src", true), (&target, "/dst", false), (&pre, "/pre", false)],
        )
        .await?;

        if request.apply_mode == "require-empty" && target_existed {
            let output = exec_helper(
                docker,
                &helper,
                &["sh", "-c", "ls -A /dst 2>/dev/null | head -n 1"],
                Duration::from_secs(30),
                2,
            )
            .await?;
            if !output.stdout.is_empty() {
                return Err(conflict("target volume is not empty"));
            }
        }

        if !resume_snapshot {
            copy_volume(docker, &helper, "/dst", "/pre", timeout).await?;
            let state = ApplyState {
                op_id: request.op_id.clone(),
                restore_id: request.restore_id.clone(),
                stage_id: stage.clone(),
                target_volume: target.clone(),
                pre_restore_volume: pre.clone(),
                status: "snapshot".into(),
            };
            write_json(&state_file, &state)
                .map_err(|e| io_failure("write apply recovery state", e))?;
            resume_snapshot = true;
        }

        // Re-check immediately before the first target write. A stopped
        // runner-owned instance cannot be restarted by reconcile while this
        // job holds the container; a foreign running writer is a conflict.
        no_running_writers(docker, &target).await?;

        let clear = clear_volume(docker, &helper, timeout).await;
        let swap = match clear {
            Ok(()) => copy_volume(docker, &helper, "/src", "/dst", timeout).await,
            Err(error) => Err(error),
        };
        if let Err((_, swap_message)) = swap {
            match rollback_target(docker, &helper, timeout).await {
                Ok(()) => {
                    return Err(apply_failure(format!(
                        "target swap failed and was rolled back: {swap_message}"
                    )))
                }
                Err((_, rollback_message)) => {
                    return Err(apply_failure(format!(
                        "target swap failed ({swap_message}); rollback also failed ({rollback_message}); pre-restore volume retained"
                    )))
                }
            }
        }
        // Record completion while the helper is still running. If this final
        // proof cannot be persisted, do not report a restore as failed while
        // leaving staged bytes in the target: roll it back first. If rollback
        // itself fails, retain the pre-restore copy for operator recovery.
        let applied = AppliedStage {
            op_id: request.op_id.clone(),
            pre_restore_volume: pre.clone(),
        };
        let completed_metadata = StageMetadata {
            applied: Some(applied),
            ..metadata.clone()
        };
        if let Err(error) = write_json(&metadata_file, &completed_metadata) {
            let write_message = format!("record applied stage: {error}");
            return match rollback_target(docker, &helper, timeout).await {
                Ok(()) => Err(apply_failure(format!(
                    "{write_message}; target was rolled back"
                ))),
                Err((_, rollback_message)) => Err(apply_failure(format!(
                    "{write_message}; rollback also failed ({rollback_message}); pre-restore volume retained"
                ))),
            };
        }
        metadata.applied = completed_metadata.applied;
        Ok::<(), (String, String)>(())
    }
    .await;
    remove_helper(docker, &helper).await;
    if let Err(error) = work {
        // Before the snapshot journal exists the target was never modified,
        // so the exact owned partial pre-restore copy can be discarded. After
        // the journal exists it must stay: it is the rollback evidence.
        if !state_file.exists() {
            let _ = docker.remove_volume(&pre).await;
        }
        return Err(error);
    }

    if let Err(error) = docker.remove_volume(&stage).await {
        tracing::warn!(%error, volume = %stage, "applied staging volume cleanup failed");
    }
    Ok(RestoreSuccess {
        stage_id: stage,
        validation: metadata.validation,
        bytes: metadata.bytes,
        file_count: metadata.file_count,
        pre_restore_volume: Some(pre),
    })
}
