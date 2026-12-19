//! Runner half of `CONTAINER_VOLUME_RESTORE` (see
//! `cell-controller/src/volume_restore.rs` for the protocol).
//!
//! Prepare hashes the archive ciphertext while decrypting it, so the bytes
//! whose count and sha256 are checked are exactly the bytes decrypted from
//! the one open spool file; it then validates and sanitizes the tar stream
//! and extracts a fresh runner-owned staging volume through an unprivileged
//! networkless helper container. Setuid and setgid bits are masked off every
//! restored entry (the sticky bit is kept) so an archive cannot plant
//! privileged executables in a data volume. Apply re-checks stage and target
//! ownership, verifies free space for a full target snapshot plus the staged
//! copy before touching anything, snapshots the target into a labelled
//! pre-restore volume, swaps the staged bytes in, and rolls back from the
//! snapshot -- contents and volume-root ownership/mode -- when the swap fails.
//! The apply journal records the target root metadata captured before the
//! snapshot and advances from `snapshot` to `swap` before the first target
//! write, which is what makes same-op-id retries resumable and new-op-id
//! retries after a mid-swap crash refuse instead of snapshotting a
//! half-written target.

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
pub const E_NO_SPACE: &str = "E_VOLUME_RESTORE_NO_SPACE";
pub const E_IO: &str = "E_VOLUME_RESTORE_IO";

pub const MAX_JOBS: usize = 2;
pub const MAX_HOLD: Duration = Duration::from_secs(6 * 3600);
pub const ORPHAN_TTL: Duration = Duration::from_secs(MAX_HOLD.as_secs() + 2 * 3600);
pub const MIN_FREE_BYTES: u64 = volume_backup::MIN_FREE_BYTES;
pub const RESERVE_FREE_BYTES: u64 = volume_backup::RESERVE_FREE_BYTES;
pub const MAX_FILES: u64 = 100_000;
/// Depth below the volume root. This is deliberately much larger than normal
/// application trees while still bounding recursion and path-construction
/// cost before Docker extraction sees attacker-controlled entries.
pub const MAX_PATH_DEPTH: usize = 128;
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
pub const LABEL_RESTORE_HELPER: &str = "openflare.restore.helper";
pub const RESTORE_HELPER_LABEL_VALUE: &str = "1";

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
    pub fn failed_parts(
        op_id: &str,
        phase: &str,
        restore_id: &str,
        code: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            op_id: op_id.to_string(),
            phase: phase.to_string(),
            restore_id: restore_id.to_string(),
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

    pub fn failed(request: &RestoreRequest, code: &str, message: impl Into<String>) -> Self {
        Self::failed_parts(
            &request.op_id,
            &request.phase,
            &request.restore_id,
            code,
            message,
        )
    }

    pub fn done(request: &RestoreRequest, success: &RestoreSuccess) -> Self {
        Self {
            op_id: request.op_id.clone(),
            phase: request.phase.clone(),
            restore_id: request.restore_id.clone(),
            status: "DONE".into(),
            stage_id: Some(success.stage_id.clone()),
            validation: Some(success.validation.clone()),
            bytes: Some(success.bytes),
            file_count: Some(success.file_count),
            duration_ms: 0,
            pre_restore_volume: success.pre_restore_volume.clone(),
            code: None,
            message: None,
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
    pub root: Option<RootMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<AppliedStage>,
}

/// Ownership and mode of the archive's stripped mount-root directory. Docker
/// volume copy-up populates a fresh volume root as `root:root`, while the
/// original volume root often belongs to the service account (a PostgreSQL
/// data directory is the canonical case). The tar rewrite strips the root
/// entry itself, so apply must carry and restore this metadata explicitly or
/// a restore into a fresh volume is unusable by ownership-sensitive services.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootMetadata {
    pub uid: u64,
    pub gid: u64,
    pub mode: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppliedStage {
    pub op_id: String,
    pub pre_restore_volume: String,
}

/// Internal crash-recovery journal for the destructive part of apply. It is
/// written only after the pre-restore copy is complete, so its presence proves
/// that rollback data exists. `status` is `snapshot` while the target is still
/// untouched and advances to `swap` immediately before the first target write;
/// a `swap` journal therefore means the target may be half-written and must
/// never be re-snapshotted by a different op. `target_root` is the target
/// volume root's ownership/mode captured before the snapshot, restored on
/// rollback (a contents-only copy never carries the root's own metadata).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyState {
    pub op_id: String,
    pub restore_id: String,
    pub stage_id: String,
    pub target_volume: String,
    pub pre_restore_volume: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_root: Option<RootMetadata>,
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
        volume_backup::X25519Recipient::from_str(&self.recipient_public_key)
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
            volume_backup::safe_id(id) && !dir.join(format!("{id}{RESULT_SUFFIX}")).exists()
        })
        .collect();
    ids.sort();
    ids
}

pub fn remove_file_quietly(path: &Path) {
    volume_backup::remove_file_quietly(path)
}

pub(crate) fn metadata_path(dir: &Path, stage_id: &str) -> PathBuf {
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
    let recipient = volume_backup::X25519Recipient::from_str(recipient_public_key)
        .map_err(|_| "recipientPublicKey is not an age x25519 recipient".to_string())?;
    if recipient.to_string() != recipient_public_key {
        return Err("recipientPublicKey is not canonical".into());
    }
    let path = identity_dir.join(recipient_public_key);
    let secret = of_securefs::load_service_secret(&path, of_securefs::SecretPurpose::Credential)
        .map_err(|_| "restore identity for recipientPublicKey is not provisioned".to_string())?;
    let text = std::str::from_utf8(secret.as_bytes())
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
    pub root: Option<RootMetadata>,
    /// Ciphertext evidence gathered while decrypting: the exact bytes fed to
    /// the age decryptor, so verification covers the decrypted object itself
    /// rather than a separate earlier read of the spool path.
    pub archive_bytes: u64,
    pub archive_sha256: String,
}

/// Plaintext an encoder may legitimately leave after the tar end-of-archive
/// blocks (the final zstd block plus padding). Draining the decrypted stream
/// to its end is required to hash every ciphertext byte and to let age verify
/// its trailing authentication tag; the bound keeps a hostile trailing
/// plaintext from turning that drain into unbounded work.
const MAX_TAR_TRAILING_BYTES: u64 = 16 * 1024 * 1024;

/// Modes keep the sticky bit but lose setuid/setgid on restore: a data-volume
/// archive has no legitimate need to plant privileged executables, and a
/// setuid root binary in a restored volume is a persistence foothold.
const RESTORE_MODE_MASK: u32 = 0o1777;

/// Shared-kept because the hashing reader is moved into the age decryptor and
/// cannot be recovered from the boxed plaintext reader afterwards.
struct CiphertextEvidence {
    hasher: Sha256,
    total: u64,
}

struct HashingReader<R> {
    inner: R,
    evidence: std::sync::Arc<std::sync::Mutex<CiphertextEvidence>>,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        if read > 0 {
            let mut evidence = self
                .evidence
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            evidence.hasher.update(&buf[..read]);
            evidence.total = evidence.total.saturating_add(read as u64);
        }
        Ok(read)
    }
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
    if components.len() > MAX_PATH_DEPTH {
        return Err("tar link target exceeds the depth bound".into());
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

/// Decode errors inside the attacker-controlled age/zstd/tar stream are
/// payload validation failures. Wrapping the reader keeps them distinct from
/// write-side I/O errors in the sanitized output tar.
struct ValidatingReader<R> {
    inner: R,
}

impl<R: Read> Read for ValidatingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner
            .read(buf)
            .map_err(|e| invalid_archive(format!("archive decode: {e}")))
    }
}

/// Yields exactly `remaining` bytes from `inner` or fails: `tar::Builder`
/// pads by the bytes actually copied, so a short read would otherwise write
/// an entry whose header size disagrees with its data.
struct ExactReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for ExactReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && self.remaining > 0 && !buf.is_empty() {
            return Err(invalid_archive("tar entry data is truncated"));
        }
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

/// Decrypt, decompress, validate and rewrite one backup tar into a plain tar
/// whose paths are already relative to the volume root. The output preserves
/// regular files, directories, symlinks and hardlinks with their modes
/// (setuid/setgid masked off), ownership and timestamps; devices, FIFOs,
/// sparse entries, absolute paths,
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
    decrypt_sanitize_reader(file, identity, output, free, None)
}

/// Decrypt from `reader` while hashing every ciphertext byte it yields, then
/// compare the result against `expected` when given. Prepare passes the signed
/// byte count and sha256 here so there is exactly one open of the spool and
/// the verified bytes are the decrypted bytes; there is no hash-then-reopen
/// window in which the path could be swapped for a different object.
///
/// The encrypted stream is drained to its end after the tar entries, within
/// [`MAX_TAR_TRAILING_BYTES`]: until the age reader reaches EOF its final
/// authentication tag is unchecked and trailing ciphertext unhashed, and the
/// tar reader alone may stop long before either. A count or digest mismatch
/// is an integrity failure (`InvalidData`), never a successful validation.
pub fn decrypt_sanitize_reader<R: Read>(
    encrypted: R,
    identity: &age::x25519::Identity,
    output: &Path,
    free: volume_backup::FreeSpace,
    expected: Option<(u64, &str)>,
) -> Result<PayloadStats, io::Error> {
    let evidence = std::sync::Arc::new(std::sync::Mutex::new(CiphertextEvidence {
        hasher: Sha256::new(),
        total: 0,
    }));
    let hashing = HashingReader {
        inner: encrypted,
        evidence: evidence.clone(),
    };
    let decryptor =
        age::Decryptor::new(hashing).map_err(|e| invalid_archive(format!("age header: {e}")))?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| invalid_archive(format!("age decrypt: {e}")))?;
    let zstd = zstd::stream::read::Decoder::new(reader)
        .map_err(|e| invalid_archive(format!("zstd header: {e}")))?;
    let mut archive = tar::Archive::new(ValidatingReader { inner: zstd });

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
        root: None,
        archive_bytes: 0,
        archive_sha256: String::new(),
    };
    let mut pg_version = false;
    let mut pg_version_numeric = false;
    let mut pg_global = false;
    let mut saw_leaf = false;
    let mut entry_count = 0u64;
    let mut payload_bytes = 0u64;
    let mut root: Option<RootMetadata> = None;

    let entries = archive
        .entries()
        .map_err(|e| invalid_archive(format!("tar entries: {e}")))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| invalid_archive(format!("tar entry: {e}")))?;
        entry_count += 1;
        if entry_count > MAX_FILES {
            return Err(invalid_archive("tar contains too many entries"));
        }
        payload_bytes = payload_bytes.saturating_add(entry.size());
        if payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(invalid_archive("tar plaintext exceeds the restore bound"));
        }
        let raw_path = entry.path_bytes().into_owned();
        let components = sanitize_components(&raw_path).map_err(invalid_archive)?;
        if components.len() <= 1 {
            // The archive root itself (the mounted directory's entry) strips
            // to nothing. Its ownership/mode are still restore-critical
            // metadata: capture the first directory root best-effort so apply
            // can restore the target volume root, which `cp` contents-copying
            // never carries.
            if root.is_none() && components.len() == 1 && entry.header().entry_type().is_dir() {
                root = entry
                    .header()
                    .uid()
                    .ok()
                    .zip(entry.header().gid().ok())
                    .zip(entry.header().mode().ok())
                    .map(|((uid, gid), mode)| RootMetadata {
                        uid,
                        gid,
                        mode: mode & RESTORE_MODE_MASK,
                    });
            }
            continue;
        }
        if components.len() - 1 > MAX_PATH_DEPTH {
            return Err(invalid_archive("tar entry path exceeds the depth bound"));
        }
        let stripped: Vec<u8> = components[1..]
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>()
            .join(&b"/"[..]);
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
        if stripped.starts_with(b"global/") {
            pg_global = true;
        }
        // The output entry is rebuilt from validated values only. The cloned
        // ustar header still carries the raw on-disk size and link-name
        // fields, which PAX/GNU extensions may override for the reader we
        // validated with; never let those raw fields (or any data blocks a
        // non-file entry declares) reach the output, or a second tar reader
        // could see entries this validator never did.
        let mut header = entry.header().clone();
        // Strip setuid/setgid from the rewritten header (sticky is kept), so
        // neither the raw mode field nor a PAX mode override can restore them.
        // Some writers leave the mode field empty; extraction would default
        // such entries anyway, so fall back to the conventional safe mode
        // instead of rejecting an otherwise valid archive.
        let mode = header
            .mode()
            .unwrap_or(if entry_type.is_dir() { 0o755 } else { 0o644 });
        header.set_mode(mode & RESTORE_MODE_MASK);
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let link = entry
                .link_name_bytes()
                .map(|v| v.into_owned())
                .ok_or_else(|| invalid_archive(format!("missing link target at {path_text}")))?;
            let target = if entry_type.is_hard_link() {
                constrain_link_target(&link, true).map_err(invalid_archive)?
            } else {
                constrain_link_target(&link, false).map_err(invalid_archive)?;
                link
            };
            header.set_size(0);
            builder
                .append_link(&mut header, &path, path_from_bytes(&target))
                .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
            continue;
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
            // `entry.size()` honours a PAX `size` override; the raw header
            // field does not, so it is neither a sound bound nor a sound
            // output size.
            let size = entry.size();
            header.set_size(size);
            stats.bytes = stats.bytes.saturating_add(size);
            if stripped == b"PG_VERSION" {
                pg_version = true;
                let mut content = Vec::new();
                if size > 64 {
                    return Err(invalid_archive("PG_VERSION is implausibly large"));
                }
                entry.read_to_end(&mut content)?;
                pg_version_numeric = content.split(|b| *b == b'\n').next().is_some_and(|line| {
                    !line.is_empty() && line.iter().all(|b| b.is_ascii_digit())
                });
                builder
                    .append_data(&mut header, &path, &content[..])
                    .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
                continue;
            }
        }
        if is_file {
            let size = header
                .size()
                .map_err(|e| invalid_archive(format!("tar size: {e}")))?;
            let mut data = ExactReader {
                inner: (&mut entry).take(size),
                remaining: size,
            };
            builder
                .append_data(&mut header, &path, &mut data)
                .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
        } else {
            builder
                .append_data(&mut header, &path, io::empty())
                .map_err(|e| invalid_archive(format!("rewrite {path_text}: {e}")))?;
        }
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
    stats.root = root;
    // Drain the decrypted stream to its end (bounded): only then has the
    // hashing reader seen every ciphertext byte and age verified its final
    // authentication tag. The tar reader stops at the end-of-archive blocks,
    // well before either guarantee.
    let mut rest = archive.into_inner();
    let mut drained = 0u64;
    let mut sink = [0u8; 8192];
    loop {
        let read = rest.read(&mut sink)?;
        if read == 0 {
            break;
        }
        drained = drained.saturating_add(read as u64);
        if drained > MAX_TAR_TRAILING_BYTES {
            return Err(invalid_archive(
                "tar stream has implausible trailing plaintext",
            ));
        }
    }
    {
        let evidence = evidence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stats.archive_bytes = evidence.total;
        stats.archive_sha256 = hex::encode(evidence.hasher.clone().finalize());
    }
    if let Some((expected_bytes, expected_sha256)) = expected {
        if stats.archive_bytes != expected_bytes || stats.archive_sha256 != expected_sha256 {
            return Err(invalid_archive(
                "archive spool bytes or sha256 do not match the signed op",
            ));
        }
    }
    let writer = builder.into_inner()?;
    let mut inner = writer.inner;
    inner.flush()?;
    let file = inner.into_inner().map_err(|error| error.into_error())?;
    file.sync_all()?;
    Ok(stats)
}

pub fn classify_io(error: &io::Error) -> &'static str {
    // These kinds are produced while parsing the already digest-verified but
    // still attacker-controlled zstd/tar plaintext. They are payload
    // verification failures, not runner faults.
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof
    ) {
        E_INTEGRITY
    } else if error.kind() == io::ErrorKind::StorageFull
        || error.raw_os_error() == Some(libc::ENOSPC)
    {
        E_NO_SPACE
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

pub fn exact_labels(
    labels: &BTreeMap<String, String>,
    expected: &BTreeMap<String, String>,
) -> bool {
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

pub(crate) fn helper_name(op_id: &str) -> String {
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

pub fn pre_restore_labels(
    request: &RestoreRequest,
    expires_unix_ms: u64,
) -> BTreeMap<String, String> {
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

/// Labels required before an expired pre-restore volume may be removed. The
/// expiry label is operational evidence, but ownership labels are the safety
/// boundary: a lookalike or foreign volume is never cleanup candidate.
pub(crate) fn owned_pre_restore_labels(labels: &BTreeMap<String, String>) -> bool {
    labels.get(naming::LABEL_RUNNER) == Some(&naming::RUNNER_VALUE.to_string())
        && labels.get(naming::LABEL_ROLE) == Some(&"pre-restore".to_string())
        && labels
            .get(naming::LABEL_TENANT)
            .is_some_and(|value| volume_backup::safe_id(value))
        && labels
            .get(LABEL_PRERESTORE_OF)
            .is_some_and(|value| volume_backup::safe_id(value))
        && labels
            .get(LABEL_PRERESTORE_OP)
            .is_some_and(|value| volume_backup::safe_id(value))
}

pub(crate) fn pre_restore_expiry_ms(value: &str) -> Option<u64> {
    if let Ok(time) = chrono::DateTime::parse_from_rfc3339(value) {
        return u64::try_from(time.timestamp_millis()).ok();
    }
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<u64>().ok();
    }
    None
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

fn stage_labels_for_prepare_op(
    request: &RestoreRequest,
    prepare_op_id: &str,
) -> BTreeMap<String, String> {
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
        return Err(conflict(format!(
            "{what} labels do not match its expected ownership"
        )));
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

fn read_stage_metadata(
    dir: &Path,
    stage_id: &str,
) -> Result<Option<StageMetadata>, (String, String)> {
    let path = metadata_path(dir, stage_id);
    if !path.exists() {
        return Ok(None);
    }
    read_json(&path)
        .map(Some)
        .map_err(|e| conflict(format!("stage metadata is invalid: {e}")))
}

/// Host security settings every restore helper must inherit from the runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperConfig {
    pub runtime: String,
    pub multi_tenant: bool,
}

pub struct RestoreHelperPlan<'a> {
    pub op_id: &'a str,
    pub tenant: &'a str,
    pub container_id: &'a str,
    pub volume_id: &'a str,
    pub network_id: &'a str,
    pub image: &'a str,
    pub runtime: &'a str,
    pub multi_tenant: bool,
    pub mounts: &'a [(&'a str, &'a str, bool)],
}

/// Build and policy-check the networkless copy helper. Copying arbitrary
/// volume ownership needs the exact file capabilities below; they remain
/// confined to a read-only-rootfs container with no network and only the
/// declared volume mounts. The sleep is deliberately longer than the six-hour
/// op bound so the init process cannot exit mid-copy.
pub fn helper_create_body(plan: &RestoreHelperPlan<'_>) -> Result<serde_json::Value, String> {
    let memory = 128 * 1024 * 1024i64;
    let mounts: Vec<serde_json::Value> = plan
        .mounts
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
    let body = serde_json::json!({
        "Image": plan.image,
        "Hostname": "openflare-volume-restore",
        "Env": [],
        "Entrypoint": [],
        "Cmd": crate::policy::RESTORE_HELPER_CMD,
        "Labels": {
            naming::LABEL_RUNNER: naming::RUNNER_VALUE,
            naming::LABEL_TENANT: plan.tenant,
            naming::LABEL_ENV: plan.network_id,
            naming::LABEL_CONTAINER: plan.container_id,
            naming::LABEL_ROLE: crate::policy::RESTORE_HELPER_ROLE,
            "openflare.volume": plan.volume_id,
            crate::policy::RESTORE_HELPER_LABEL_OP: plan.op_id,
        },
        "HostConfig": {
            "Runtime": plan.runtime,
            "Privileged": false,
            "CapDrop": ["ALL"],
            "CapAdd": crate::policy::RESTORE_HELPER_CAP_ADD,
            "SecurityOpt": ["no-new-privileges"],
            "NetworkMode": "none",
            "PortBindings": {},
            "PublishAllPorts": false,
            "NanoCpus": 200_000_000i64,
            "Memory": memory,
            "MemorySwap": memory,
            "PidsLimit": 64,
            "Ulimits": [{ "Name": "nofile", "Soft": 1024, "Hard": 1024 }],
            "ReadonlyRootfs": true,
            "Mounts": mounts,
            "RestartPolicy": { "Name": "no" },
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "1m", "max-file": "1" } },
        }
    });
    let expectation = crate::policy::RestoreHelperCreateExpectation {
        image: plan.image.to_string(),
        runtime: plan.runtime.to_string(),
        multi_tenant: plan.multi_tenant,
        network_id: plan.network_id.to_string(),
        tenant: plan.tenant.to_string(),
        container: plan.container_id.to_string(),
        volume: plan.volume_id.to_string(),
        op: plan.op_id.to_string(),
        mounts: plan
            .mounts
            .iter()
            .map(|(source, target, read_only)| {
                ((*source).to_string(), (*target).to_string(), *read_only)
            })
            .collect(),
    };
    crate::policy::assert_restore_helper_create(&body, &expectation).map_err(|error| {
        format!(
            "restore helper create policy assertion failed: {}",
            error.reason
        )
    })?;
    Ok(body)
}

async fn remove_helper<D: DockerApi>(docker: &mut D, name: &str) {
    if let Err(error) = docker.remove(name).await {
        tracing::warn!(%error, helper = %name, "restore helper cleanup failed");
    }
}

async fn start_helper<D: DockerApi>(
    docker: &mut D,
    name: &str,
    request: &RestoreRequest,
    spec: &StandaloneContainerDesired,
    config: &HelperConfig,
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
    let body = helper_create_body(&RestoreHelperPlan {
        op_id: &request.op_id,
        tenant: &request.tenant,
        container_id: &request.container_id,
        volume_id: &request.volume_id,
        network_id: &spec.network_id,
        image: HELPER_IMAGE,
        runtime: &config.runtime,
        multi_tenant: config.multi_tenant,
        mounts,
    })
    .map_err(runner_failure)?;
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
    argv: &[String],
    timeout: Duration,
    stdout_cap: usize,
) -> Result<crate::standalone::docker::ExecOutput, (String, String)> {
    let output = docker
        .exec_readonly(helper, argv, timeout, stdout_cap, 1024)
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

/// Wrap a potentially long-running copy/delete command in the helper image's
/// own timeout. The Docker exec call has a client-side deadline too, but a
/// client timeout must not leave an unbounded copy running inside the helper.
fn timeout_argv(timeout: Duration, command: &[&str]) -> Vec<String> {
    let mut argv = vec!["timeout".to_string(), timeout.as_secs().max(1).to_string()];
    argv.extend(command.iter().map(|arg| (*arg).to_string()));
    argv
}

/// Give the Docker API enough time to observe the in-helper timeout and
/// return its bounded output instead of racing it and detaching first.
fn exec_api_timeout(command_timeout: Duration) -> Duration {
    command_timeout + Duration::from_secs(30)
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
    let info = volume_info(docker, name)
        .await?
        .ok_or_else(|| conflict(format!("{what} disappeared during restore")))?;
    validate_volume_shape(&info, labels, what)?;
    Ok(existed)
}

/// Ownership proof for a stage that has no metadata. Because metadata is the
/// only proof validation completed, its absence makes the volume incomplete
/// regardless of which prepare op created it. The op label itself must exist
/// and be safe, but need not equal the retrying op: keeping that stricter
/// equality would strand every retry after a crash between extraction and the
/// metadata write.
fn incomplete_stage_owned(
    info: &crate::standalone::docker::VolumeInfo,
    request: &RestoreRequest,
) -> bool {
    info.driver == "local"
        && info.labels.get(naming::LABEL_RUNNER) == Some(&naming::RUNNER_VALUE.to_string())
        && info.labels.get(naming::LABEL_TENANT) == Some(&request.tenant)
        && info.labels.get(LABEL_RESTORE_ID) == Some(&request.restore_id)
        && info.labels.get(LABEL_RESTORE_OF) == Some(&request.volume_id)
        && info.labels.get(LABEL_RESTORE_ROLE) == Some(&STAGE_ROLE.to_string())
        && info
            .labels
            .get(LABEL_RESTORE_OP)
            .is_some_and(|op| volume_backup::safe_id(op))
}

/// Prepare one archive in a fresh staging volume. The target volume is only
/// inspected, never created or written. Retrying prepare -- with the same op
/// or a replacement op for the same restore and archive digest -- first looks
/// for its stage metadata, so a result-write retry (or an expired first op)
/// does not duplicate, rewrite, or permanently conflict with an already
/// validated stage.
pub async fn prepare<D: DockerApi>(
    docker: &mut D,
    request: &RestoreRequest,
    spec: &StandaloneContainerDesired,
    dir: &Path,
    identity_dir: &Path,
    helper_config: &HelperConfig,
    free: volume_backup::FreeSpace,
) -> Result<RestoreSuccess, (String, String)> {
    preflight_existing_target(docker, spec, request).await?;
    let stage = stage_id(request);
    let target = target_volume_name(request);
    let metadata_file = metadata_path(dir, &stage);
    if metadata_file.exists() {
        let metadata: StageMetadata = read_json(&metadata_file)
            .map_err(|e| conflict(format!("stage metadata is invalid: {e}")))?;
        // A retry minted as a new op for the same restore and the same signed
        // archive reuses the validated stage instead of conflicting forever:
        // the stage id is derived from the restore identity, and the metadata
        // proves this exact archive digest was already extracted and checked.
        // The prepare op id is deliberately not part of the match -- pinning it
        // stranded every retry after the first op expired. A different digest
        // still conflicts, because the stage holds a different payload.
        if metadata.restore_id == request.restore_id
            && metadata.stage_id == stage
            && metadata.tenant == request.tenant
            && metadata.container_id == request.container_id
            && metadata.volume_id == request.volume_id
            && metadata.target_volume == target
            && metadata.validation == request.validation
            && metadata.archive_sha256 == request.sha256
            && metadata.applied.is_none()
        {
            let info = volume_info(docker, &stage)
                .await?
                .ok_or_else(|| conflict("validated staging volume is missing"))?;
            validate_volume_shape(
                &info,
                &stage_labels_for_prepare_op(request, &metadata.op_id),
                "staging volume",
            )?;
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
        return Err((
            E_NO_SPACE.into(),
            "not enough free space for restore staging".into(),
        ));
    }
    let Some(spool_name) = &request.spool_file else {
        return Err((E_INVALID.into(), "prepare missing spoolFile".into()));
    };
    let spool = dir.join(spool_name);
    let identity = load_identity(identity_dir, &request.recipient_public_key)
        .map_err(|e| (E_INVALID.into(), e))?;

    let tar_partial = dir.join(format!("{}{TAR_PARTIAL_SUFFIX}", request.op_id));
    let tar_final = dir.join(format!("{}{TAR_SUFFIX}", request.op_id));
    remove_file_quietly(&tar_partial);
    remove_file_quietly(&tar_final);
    // One open of the spool: decrypt_sanitize_reader hashes the ciphertext as
    // the age decryptor consumes it and compares count and sha256 against the
    // signed op before reporting success, so the verified bytes are exactly
    // the decrypted bytes (no hash-then-reopen window on the path).
    let expected_bytes = request.bytes;
    let expected_sha256 = request.sha256.clone();
    let decrypt_output = tar_partial.clone();
    let stats = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&spool)?;
        decrypt_sanitize_reader(
            file,
            &identity,
            &decrypt_output,
            free,
            Some((expected_bytes, &expected_sha256)),
        )
    })
    .await
    .map_err(|e| runner_failure(format!("restore sanitize task: {e}")))?
    .map_err(|e| {
        remove_file_quietly(&tar_partial);
        (
            classify_io(&e).to_string(),
            format!("archive validation failed: {e}"),
        )
    })?;
    if let Err(error) = std::fs::rename(&tar_partial, &tar_final) {
        remove_file_quietly(&tar_partial);
        return Err(io_failure("commit plaintext restore tar", error));
    }

    // A same-op retry after a crash may find a stage this runner created but
    // never validated. Exact labels plus absent metadata prove it is ours and
    // incomplete; anything else is a conflict and is left untouched.
    if let Some(info) = volume_info(docker, &stage).await? {
        if !incomplete_stage_owned(&info, request) {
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
            request,
            spec,
            helper_config,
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
        root: stats.root.clone(),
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
        return Err(conflict(
            "pre-restore volume labels do not match its expected ownership",
        ));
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

pub(crate) fn read_apply_state(
    dir: &Path,
    op_id: &str,
) -> Result<Option<ApplyState>, (String, String)> {
    let path = apply_state_path(dir, op_id);
    if !path.exists() {
        return Ok(None);
    }
    read_json(&path)
        .map(Some)
        .map_err(|e| conflict(format!("apply recovery state is invalid: {e}")))
}

/// True when stage metadata proves this exact apply op already completed the
/// swap. The reconcile loop uses it to let an idempotent replay skip the
/// stopped-desired-state gate: after a successful apply the operator may have
/// restarted the container, and a replay must return the original result, not
/// a conflict. This only relaxes that one gate -- assignment, volume ownership
/// and the applied short-circuit in [`apply`] still run in full.
pub fn applied_replay(dir: &Path, request: &RestoreRequest) -> bool {
    if request.phase != "apply" {
        return false;
    }
    let Some(stage) = request.stage_id.as_deref() else {
        return false;
    };
    let Ok(Some(metadata)) = read_stage_metadata(dir, stage) else {
        return false;
    };
    metadata
        .applied
        .as_ref()
        .is_some_and(|applied| applied.op_id == request.op_id)
        && metadata.restore_id == request.restore_id
        && metadata.stage_id == stage
        && metadata.tenant == request.tenant
        && metadata.container_id == request.container_id
        && metadata.volume_id == request.volume_id
        && metadata.target_volume == target_volume_name(request)
        && metadata.validation == request.validation
        && metadata.archive_sha256 == request.sha256
}

/// Free bytes apply needs before it snapshots: a fresh apply copies the whole
/// target into the pre-restore volume and then the whole stage into the
/// target, so it requires both sizes (plus the standing reserve) up front,
/// before the target is cleared. A resumed apply already paid for the
/// snapshot, so only the staged copy remains.
pub(crate) fn required_apply_free_bytes(
    target_used: u64,
    stage_used: u64,
    resume_snapshot: bool,
) -> u64 {
    let copies = if resume_snapshot {
        stage_used
    } else {
        target_used.saturating_add(stage_used)
    };
    copies.saturating_add(RESERVE_FREE_BYTES)
}

/// A different op's journal in `swap` status for this stage means a previous
/// apply may have left the target half-written. Returns a refusal detail
/// naming the older pre-restore volume (the only copy of the original bytes)
/// when such a journal exists; a `snapshot` journal needs no refusal because
/// the target was provably not yet written. An unreadable journal is also
/// blocking: its stage cannot be proven unrelated.
fn blocking_foreign_swap_journal(
    dir: &Path,
    request: &RestoreRequest,
    stage: &str,
    target: &str,
) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.strip_suffix(APPLY_STATE_SUFFIX)
                .is_some_and(|op| op != request.op_id && volume_backup::safe_id(op))
        })
        .collect();
    names.sort();
    for name in names {
        let op = name.strip_suffix(APPLY_STATE_SUFFIX).unwrap_or_default();
        match read_json::<ApplyState>(&dir.join(&name)) {
            Ok(state)
                if state.restore_id == request.restore_id
                    && state.stage_id == stage
                    && state.target_volume == target
                    && state.status == "swap" =>
            {
                return Some(format!(
                    "apply op {} is mid-swap; its pre-restore volume {} holds the original bytes, \
                     so this op refuses to snapshot the target again -- retry the original op",
                    state.op_id, state.pre_restore_volume
                ));
            }
            Ok(_) => {}
            Err(_) => {
                return Some(format!(
                    "apply journal of op {op} is unreadable and cannot be proven unrelated"
                ));
            }
        }
    }
    None
}

async fn no_running_writers<D: DockerApi>(
    docker: &mut D,
    volume: &str,
    helper: &str,
) -> Result<(), (String, String)> {
    let users = docker
        .volume_containers(volume)
        .await
        .map_err(|e| runner_failure(format!("list target volume writers: {e}")))?;
    // The restore helper itself mounts the target while it copies. It is
    // networkless and runner-owned, but must not make this exclusion check
    // impossible; every other running mount is a writer and refuses apply.
    if let Some(user) = users
        .iter()
        .find(|user| user.running && user.name != helper)
    {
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
        &timeout_argv(
            timeout,
            &[
                "find",
                "/dst",
                "-mindepth",
                "1",
                "-maxdepth",
                "1",
                "-exec",
                "rm",
                "-rf",
                "{}",
                "+",
            ],
        ),
        exec_api_timeout(timeout),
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
    let source = format!("{from}/.");
    let dest = format!("{to}/");
    exec_helper(
        docker,
        helper,
        &timeout_argv(timeout, &["cp", "-a", &source, &dest]),
        exec_api_timeout(timeout),
        1,
    )
    .await
    .map(|_| ())
}

/// Roll the target contents back from the pre-restore snapshot and restore
/// the root ownership/mode recorded before the snapshot. The swap applies the
/// archived root metadata to `/dst` before some failures can surface (a failed
/// chmod, or the applied-metadata write), so a contents-only rollback would
/// leave the volume root owned by the archive's account. The root restore is
/// attempted even when the contents copy fails; the contents error is the one
/// reported.
async fn rollback_target<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    timeout: Duration,
    original_root: Option<&RootMetadata>,
) -> Result<(), (String, String)> {
    clear_volume(docker, helper, timeout).await?;
    let copied = copy_volume(docker, helper, "/pre", "/dst", timeout).await;
    let rooted = apply_target_root(docker, helper, original_root).await;
    match (copied, rooted) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
    }
}

/// Parse `stat -c '%u %g %a'` output for a volume root. The mode is octal as
/// printed; anything else is a helper failure, never a guessed default.
fn parse_root_stat(stdout: &[u8]) -> Result<RootMetadata, (String, String)> {
    let text = String::from_utf8_lossy(stdout);
    let mut fields = text.split_whitespace();
    let invalid = || {
        apply_failure(format!(
            "target volume root metadata is unreadable: {:?}",
            text.trim()
        ))
    };
    let uid = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let gid = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let mode = fields
        .next()
        .and_then(|value| u32::from_str_radix(value, 8).ok())
        .ok_or_else(invalid)?;
    if fields.next().is_some() || mode > 0o7777 {
        return Err(invalid());
    }
    Ok(RootMetadata {
        uid,
        gid,
        mode: mode & RESTORE_MODE_MASK,
    })
}

/// Capture `/dst` root ownership/mode inside the helper, before any snapshot
/// or swap write, so rollback can restore them exactly.
async fn capture_target_root<D: DockerApi>(
    docker: &mut D,
    helper: &str,
) -> Result<RootMetadata, (String, String)> {
    let timeout = Duration::from_secs(25);
    let output = exec_helper(
        docker,
        helper,
        &timeout_argv(timeout, &["stat", "-c", "%u %g %a", "/dst"]),
        exec_api_timeout(timeout),
        64,
    )
    .await?;
    parse_root_stat(&output.stdout)
}

/// Restore the archived ownership/mode of the volume root itself. `cp -a`
/// copies the volume's contents but never the root directory's own metadata,
/// and Docker creates fresh volume roots as `root:root` — without this step a
/// restore into a fresh volume is unusable by ownership-sensitive services
/// (the PostgreSQL data-directory check is the canonical failure). Numeric
/// ids and an octal mode need no shell. Failure is a swap failure: the caller
/// rolls the target contents back.
async fn apply_target_root<D: DockerApi>(
    docker: &mut D,
    helper: &str,
    root: Option<&RootMetadata>,
) -> Result<(), (String, String)> {
    let Some(root) = root else {
        return Ok(());
    };
    let timeout = Duration::from_secs(25);
    let ownership = format!("{}:{}", root.uid, root.gid);
    exec_helper(
        docker,
        helper,
        &timeout_argv(timeout, &["chown", &ownership, "/dst"]),
        exec_api_timeout(timeout),
        1,
    )
    .await?;
    let mode = format!("{:o}", root.mode & RESTORE_MODE_MASK);
    exec_helper(
        docker,
        helper,
        &timeout_argv(timeout, &["chmod", &mode, "/dst"]),
        exec_api_timeout(timeout),
        1,
    )
    .await?;
    Ok(())
}

/// Apply one validated stage. The destructive sequence is journaled after the
/// pre-restore snapshot completes and again as `swap` before the first target
/// write: an interrupted same-op retry can therefore resume the swap instead
/// of mistaking a partial pre-restore copy for rollback data, while a new op
/// is refused (see [`blocking_foreign_swap_journal`]) rather than
/// snapshotting a half-written target.
pub async fn apply<D: DockerApi>(
    docker: &mut D,
    request: &RestoreRequest,
    spec: &StandaloneContainerDesired,
    dir: &Path,
    helper_config: &HelperConfig,
    free: volume_backup::FreeSpace,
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

    // The applied short-circuit above runs before the stopped check so an
    // idempotent replay after the container restarted still returns the
    // original result instead of a conflict. Any real swap from here on
    // requires the stopped desired state.
    if !spec.stopped {
        return Err(conflict("target container is not stopped in desired state"));
    }
    // A previous op may have crashed mid-swap, leaving the target
    // half-written with the original bytes only in its pre-restore volume.
    // Refuse this new op instead of snapshotting the partial target as fresh
    // rollback evidence; the refusal names that older volume.
    if let Some(detail) = blocking_foreign_swap_journal(dir, request, &stage, &target) {
        return Err(conflict(format!(
            "another apply already started the swap for this stage: {detail}"
        )));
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
    let target_existed =
        ensure_exact_volume(docker, &target, &target_labels, "target volume").await?;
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
            || !matches!(state.status.as_str(), "snapshot" | "swap")
        {
            return Err(conflict("apply recovery state does not match this op"));
        }
    }

    // Free-space precheck before the snapshot/swap copies: a fresh apply must
    // have room for the whole target snapshot plus the whole staged copy (and
    // the standing reserve) while both still exist, instead of discovering a
    // full disk midway through the swap with the target already cleared.
    // Sizes come from Docker's own volume accounting; the stage falls back to
    // its validated regular-file bytes when Docker has no row for it. A
    // resumed apply already paid for its snapshot, so only the stage counts.
    {
        let sizes = docker
            .volume_sizes()
            .await
            .map_err(|e| runner_failure(format!("volume sizes for restore precheck: {e}")))?;
        let target_used = sizes.get(&target).map(|size| size.used_bytes).unwrap_or(0);
        let stage_used = sizes
            .get(&stage)
            .map(|size| size.used_bytes)
            .unwrap_or(metadata.bytes);
        let required = required_apply_free_bytes(target_used, stage_used, prior_state.is_some());
        let free_now = free(dir).map_err(|e| runner_failure(format!("free space check: {e}")))?;
        if free_now < required {
            return Err((
                E_NO_SPACE.into(),
                format!(
                    "not enough free space for restore apply: have {free_now} bytes, need {required} \
                     (target used {target_used}, stage used {stage_used}, plus reserve; checked before snapshot)"
                ),
            ));
        }
    }

    let helper = helper_name(&request.op_id);
    // Remove a stale deterministic helper before measuring writers; otherwise
    // the helper itself would be a false positive.
    docker
        .remove(&helper)
        .await
        .map_err(|e| runner_failure(format!("remove stale restore helper: {e}")))?;
    no_running_writers(docker, &target, &helper).await?;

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

    // Copying cannot be killed mid-operation without risking consistency, so
    // this is a bounded safety cap rather than a precise controller deadline.
    // The runner deadline still controls whether apply may start and whether
    // its result is useful to the plane.
    let timeout = Duration::from_secs(6 * 3600);
    let mut rolled_back = false;
    let work = async {
        start_helper(
            docker,
            &helper,
            request,
            spec,
            helper_config,
            &[(&stage, "/src", true), (&target, "/dst", false), (&pre, "/pre", false)],
        )
        .await?;

        if request.apply_mode == "require-empty" && target_existed {
            let command_timeout = Duration::from_secs(25);
            let output = exec_helper(
                docker,
                &helper,
                &timeout_argv(
                    command_timeout,
                    &["sh", "-c", "ls -A /dst 2>/dev/null | head -n 1"],
                ),
                exec_api_timeout(command_timeout),
                2,
            )
            .await?;
            if !output.stdout.is_empty() {
                return Err(conflict("target volume is not empty"));
            }
        }

        // The target root's own metadata is recorded before the snapshot so a
        // rollback can restore it: `cp -a /dst/.` carries contents only, and
        // the swap overwrites the root ownership/mode from the archive. On a
        // resumed apply the journaled value (captured by the first attempt)
        // is the original again -- the current root may already be the
        // archive's if the crash happened late in the swap.
        let mut original_root = prior_state
            .as_ref()
            .and_then(|state| state.target_root.clone());

        if !resume_snapshot {
            original_root = Some(capture_target_root(docker, &helper).await?);
            copy_volume(docker, &helper, "/dst", "/pre", timeout).await?;
            let state = ApplyState {
                op_id: request.op_id.clone(),
                restore_id: request.restore_id.clone(),
                stage_id: stage.clone(),
                target_volume: target.clone(),
                pre_restore_volume: pre.clone(),
                status: "snapshot".into(),
                target_root: original_root.clone(),
            };
            write_json(&state_file, &state)
                .map_err(|e| io_failure("write apply recovery state", e))?;
            resume_snapshot = true;
        }

        // Re-check immediately before the first target write. A stopped
        // runner-owned instance cannot be restarted by reconcile while this
        // job holds the container; a foreign running writer is a conflict.
        no_running_writers(docker, &target, &helper).await?;

        // Advance the journal to `swap` before clearing the target. From here
        // the target may be half-written, so a retry must be this same op
        // resuming from the journaled snapshot; a new op is refused above
        // instead of re-snapshotting the partial target.
        let swap_state = ApplyState {
            op_id: request.op_id.clone(),
            restore_id: request.restore_id.clone(),
            stage_id: stage.clone(),
            target_volume: target.clone(),
            pre_restore_volume: pre.clone(),
            status: "swap".into(),
            target_root: original_root.clone(),
        };
        write_json(&state_file, &swap_state)
            .map_err(|e| io_failure("write apply swap state", e))?;

        let clear = clear_volume(docker, &helper, timeout).await;
        let swap = match clear {
            Ok(()) => match copy_volume(docker, &helper, "/src", "/dst", timeout).await {
                Ok(()) => apply_target_root(docker, &helper, metadata.root.as_ref()).await,
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        if let Err((_, swap_message)) = swap {
            match rollback_target(docker, &helper, timeout, original_root.as_ref()).await {
                Ok(()) => {
                    rolled_back = true;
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
            return match rollback_target(docker, &helper, timeout, original_root.as_ref()).await {
                Ok(()) => {
                    rolled_back = true;
                    Err(apply_failure(format!(
                        "{write_message}; target was rolled back"
                    )))
                }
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
        } else if rolled_back {
            // The rollback completed, so the target again holds exactly the
            // snapshot contents. Return the journal to `snapshot` status:
            // the target is provably untouched-by-swap now, and a retry may
            // legitimately arrive under a new op id (which the foreign-journal
            // refusal would otherwise block until the journal is swept).
            // A crash before this rewrite leaves `swap` in place, which is
            // the safe direction.
            if let Ok(Some(mut state)) = read_apply_state(dir, &request.op_id) {
                state.status = "snapshot".into();
                if let Err(error) = write_json(&state_file, &state) {
                    tracing::warn!(%error, op_id = %request.op_id, "downgrading apply journal after rollback failed");
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o640);
            header.set_cksum();
            builder.append_data(&mut header, *path, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// Hand-built ustar entry. The tar crate refuses some malicious paths at
    /// construction time, while real archives can of course contain them.
    fn raw_tar_file(path: &str, data: &[u8]) -> Vec<u8> {
        assert!(path.len() < 100);
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000640\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let mut out = header.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    fn make_link_tar(path: &str, target: &str, hard: bool) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(if hard {
            tar::EntryType::Link
        } else {
            tar::EntryType::Symlink
        });
        header.set_size(0);
        header.set_link_name(target).unwrap();
        header.set_cksum();
        builder.append_data(&mut header, path, io::empty()).unwrap();
        builder.into_inner().unwrap()
    }

    fn encrypt(plaintext: &[u8], identity: &age::x25519::Identity) -> Vec<u8> {
        let recipient = identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut encrypted = encryptor.wrap_output(Vec::new()).unwrap();
        {
            let mut zstd = zstd::stream::write::Encoder::new(&mut encrypted, 3).unwrap();
            zstd.write_all(plaintext).unwrap();
            zstd.finish().unwrap();
        }
        encrypted.finish().unwrap()
    }

    fn sanitize_tar(
        tmp: &tempfile::TempDir,
        tar: &[u8],
    ) -> Result<(PayloadStats, Vec<u8>), io::Error> {
        let identity = age::x25519::Identity::generate();
        let encrypted_path = tmp.path().join("in.age");
        let output = tmp.path().join("out.tar");
        std::fs::write(&encrypted_path, encrypt(tar, &identity)).unwrap();
        let stats = decrypt_sanitize(&encrypted_path, &identity, &output, |_| Ok(u64::MAX))?;
        Ok((stats, std::fs::read(output).unwrap()))
    }

    fn tar_file_contents(tar: &[u8], wanted: &str) -> Option<Vec<u8>> {
        let mut archive = tar::Archive::new(tar);
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap() == Path::new(wanted) {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                return Some(data);
            }
        }
        None
    }

    /// One hand-built ustar header block with an arbitrary declared size,
    /// type flag and raw link-name field.
    fn raw_header(path: &str, kind: u8, size: usize, link: &str) -> Vec<u8> {
        assert!(path.len() < 100 && link.len() < 100);
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000640\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        header.to_vec()
    }

    fn padded(data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        out
    }

    fn pax_size_record(size: u64) -> Vec<u8> {
        let suffix = format!(" size={size}\n");
        let mut record_len = suffix.len() + 1;
        while record_len.to_string().len() + suffix.len() != record_len {
            record_len = record_len.to_string().len() + suffix.len();
        }
        format!("{record_len} size={size}\n").into_bytes()
    }

    fn output_entries(tar: &[u8]) -> Vec<(String, tar::EntryType, Option<String>)> {
        let mut archive = tar::Archive::new(tar);
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.path().unwrap().to_string_lossy().into_owned(),
                    entry.header().entry_type(),
                    entry
                        .link_name()
                        .unwrap()
                        .map(|link| link.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    #[test]
    fn sanitize_drops_data_blocks_smuggled_behind_non_file_entries() {
        // A directory entry that declares a 512-byte body. The validating
        // reader skips that body; the output must not copy it, or a second
        // reader would parse the embedded header as a character device.
        let mut input = raw_header("data/d/", b'5', 512, "");
        input.extend(raw_header("pwn", b'3', 0, ""));
        input.extend(raw_header("data/f", b'0', 2, ""));
        input.extend(padded(b"ok"));
        input.extend([0u8; 1024]);
        let tmp = tempfile::tempdir().unwrap();
        let (_, output) = sanitize_tar(&tmp, &input).unwrap();
        let entries = output_entries(&output);
        assert_eq!(
            entries.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(),
            vec!["d", "f"],
            "{entries:?}"
        );
        assert!(entries.iter().all(|e| e.1 != tar::EntryType::Char));
        assert_eq!(tar_file_contents(&output, "f"), Some(b"ok".to_vec()));
    }

    #[test]
    fn sanitize_writes_the_validated_pax_link_target_not_the_raw_field() {
        let mut input = raw_header("data/././@PaxHeader", b'x', 21, "");
        input.extend(padded(b"21 linkpath=harmless\n"));
        input.extend(raw_header("data/link", b'2', 0, "/etc/passwd"));
        input.extend(raw_header("data/f", b'0', 2, ""));
        input.extend(padded(b"ok"));
        input.extend([0u8; 1024]);
        let tmp = tempfile::tempdir().unwrap();
        let (_, output) = sanitize_tar(&tmp, &input).unwrap();
        let link = output_entries(&output)
            .into_iter()
            .find(|entry| entry.0 == "link")
            .unwrap();
        assert_eq!(link.1, tar::EntryType::Symlink);
        assert_eq!(link.2.as_deref(), Some("harmless"));
    }

    #[test]
    fn sanitize_bounds_and_copies_files_by_their_pax_size() {
        let mut input = raw_header("data/././@PaxHeader", b'x', 11, "");
        input.extend(padded(b"11 size=10\n"));
        input.extend(raw_header("data/f", b'0', 0, ""));
        input.extend(padded(b"0123456789"));
        input.extend([0u8; 1024]);
        let tmp = tempfile::tempdir().unwrap();
        let (stats, output) = sanitize_tar(&tmp, &input).unwrap();
        assert_eq!(stats.bytes, 10);
        assert_eq!(
            tar_file_contents(&output, "f"),
            Some(b"0123456789".to_vec())
        );
    }

    #[test]
    fn sanitize_counts_single_component_entries_toward_entry_bound() {
        let entry = raw_header("root", b'0', 0, "");
        let mut input = Vec::with_capacity(entry.len() * (MAX_FILES as usize + 1));
        for _ in 0..=MAX_FILES {
            input.extend_from_slice(&entry);
        }
        let tmp = tempfile::tempdir().unwrap();
        let error = sanitize_tar(&tmp, &input).unwrap_err();
        assert!(error.to_string().contains("too many entries"), "{error}");
    }

    #[test]
    fn sanitize_counts_single_component_file_size_toward_payload_bound() {
        let record = pax_size_record(MAX_PAYLOAD_BYTES + 1);
        let mut input = raw_header("data/././@PaxHeader", b'x', record.len(), "");
        input.extend(padded(&record));
        input.extend(raw_header("root", b'0', 0, ""));
        input.extend([0u8; 1024]);
        let tmp = tempfile::tempdir().unwrap();
        let error = sanitize_tar(&tmp, &input).unwrap_err();
        assert!(error.to_string().contains("plaintext exceeds"), "{error}");
    }

    #[test]
    fn sanitize_counts_non_file_entry_data_toward_payload_bound() {
        let record = pax_size_record(MAX_PAYLOAD_BYTES + 1);
        let mut input = raw_header("data/././@PaxHeader", b'x', record.len(), "");
        input.extend(padded(&record));
        input.extend(raw_header("data/d/", b'5', 0, ""));
        input.extend([0u8; 1024]);
        let tmp = tempfile::tempdir().unwrap();
        let error = sanitize_tar(&tmp, &input).unwrap_err();
        assert!(error.to_string().contains("plaintext exceeds"), "{error}");
    }

    #[test]
    fn sanitize_strips_mount_component_and_preserves_file_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[
            ("data/hello.txt", b"hello".as_slice()),
            ("data/nested/world.bin", b"world".as_slice()),
        ]);
        let (stats, output) = sanitize_tar(&tmp, &input).unwrap();
        assert_eq!(stats.bytes, 10);
        assert_eq!(stats.file_count, 2);
        assert!(!stats.postgres_layout);
        assert_eq!(
            tar_file_contents(&output, "hello.txt"),
            Some(b"hello".to_vec())
        );
        assert_eq!(
            tar_file_contents(&output, "nested/world.bin"),
            Some(b"world".to_vec())
        );
        assert_eq!(tar_file_contents(&output, "data/hello.txt"), None);
    }

    #[test]
    fn sanitize_captures_volume_root_ownership_and_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_uid(1234);
        dir_header.set_gid(4321);
        dir_header.set_mode(0o750);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, "data", io::empty())
            .unwrap();
        let mut file_header = tar::Header::new_gnu();
        file_header.set_size(3);
        file_header.set_mode(0o640);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, "data/pgdump", &b"abc"[..])
            .unwrap();
        let input = builder.into_inner().unwrap();

        let (stats, output) = sanitize_tar(&tmp, &input).unwrap();
        assert_eq!(
            stats.root,
            Some(RootMetadata {
                uid: 1234,
                gid: 4321,
                mode: 0o750,
            })
        );
        // The root entry itself is stripped, exactly like `--strip-components=1`.
        assert_eq!(tar_file_contents(&output, "data"), None);
    }

    #[test]
    fn sanitize_accepts_zero_length_files_as_a_nonempty_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[("data/empty.txt", b"".as_slice())]);
        let (stats, output) = sanitize_tar(&tmp, &input).unwrap();
        assert_eq!(stats.bytes, 0);
        assert_eq!(stats.file_count, 1);
        assert_eq!(tar_file_contents(&output, "empty.txt"), Some(Vec::new()));
    }

    #[test]
    fn sanitize_rejects_traversal_and_absolute_paths() {
        for path in ["data/../evil", "/evil", "data//../evil"] {
            let tmp = tempfile::tempdir().unwrap();
            let input = raw_tar_file(path, b"evil");
            let error = sanitize_tar(&tmp, &input).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{path}: {error}");
        }
    }

    #[test]
    fn sanitize_rejects_escaping_links() {
        for (target, hard) in [
            ("../outside", false),
            ("/etc/passwd", false),
            ("../outside", true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let input = make_link_tar("data/link", target, hard);
            let error = sanitize_tar(&tmp, &input).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{target}: {error}"
            );
        }
    }

    #[test]
    fn sanitize_rewrites_hardlink_targets_after_stripping() {
        let tmp = tempfile::tempdir().unwrap();
        let mut input = make_tar(&[("data/target", b"target".as_slice())]);
        input.extend(make_link_tar("data/link", "data/target", true));
        // Concatenating two tar archives leaves an early end-of-archive marker,
        // so build the combined archive directly instead.
        let mut builder = tar::Builder::new(Vec::new());
        let mut file_header = tar::Header::new_gnu();
        file_header.set_size(6);
        file_header.set_mode(0o640);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, "data/target", &b"target"[..])
            .unwrap();
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Link);
        link_header.set_size(0);
        link_header.set_link_name("data/target").unwrap();
        link_header.set_cksum();
        builder
            .append_data(&mut link_header, "data/link", io::empty())
            .unwrap();
        input = builder.into_inner().unwrap();

        let (_, output) = sanitize_tar(&tmp, &input).unwrap();
        let mut archive = tar::Archive::new(&output[..]);
        let link = archive
            .entries()
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| entry.path().unwrap() == Path::new("link"))
            .unwrap();
        assert_eq!(link.link_name().unwrap().unwrap(), Path::new("target"));
    }

    #[test]
    fn sanitize_enforces_the_depth_bound_for_entries_and_links() {
        let deep_file = format!(
            "data/{}",
            std::iter::repeat_n("d", MAX_PATH_DEPTH + 1)
                .collect::<Vec<_>>()
                .join("/")
        );
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[(deep_file.as_str(), b"x".as_slice())]);
        let error = sanitize_tar(&tmp, &input).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("depth"), "{error}");

        let deep_target = std::iter::repeat_n("d", MAX_PATH_DEPTH + 1)
            .collect::<Vec<_>>()
            .join("/");
        let error = constrain_link_target(deep_target.as_bytes(), false).unwrap_err();
        assert!(error.contains("depth"), "{error}");

        let acceptable = format!(
            "data/{}",
            std::iter::repeat_n("d", MAX_PATH_DEPTH)
                .collect::<Vec<_>>()
                .join("/")
        );
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[(acceptable.as_str(), b"x".as_slice())]);
        assert!(sanitize_tar(&tmp, &input).is_ok());
    }

    #[test]
    fn sanitize_accepts_postgres_layout_with_implicit_global_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[
            ("data/PG_VERSION", b"15\n".as_slice()),
            ("data/global/pg_control", b"control".as_slice()),
        ]);
        let (stats, _) = sanitize_tar(&tmp, &input).unwrap();
        assert!(stats.postgres_layout);
    }

    #[test]
    fn sanitize_rejects_non_numeric_postgres_version() {
        let tmp = tempfile::tempdir().unwrap();
        let input = make_tar(&[
            ("data/PG_VERSION", b"not-a-version\n".as_slice()),
            ("data/global/pg_control", b"control".as_slice()),
        ]);
        let error = sanitize_tar(&tmp, &input).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("PostgreSQL"));
    }

    fn output_modes(tar: &[u8]) -> Vec<(String, u32)> {
        let mut archive = tar::Archive::new(tar);
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.path().unwrap().to_string_lossy().into_owned(),
                    entry.header().mode().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn sanitize_masks_setuid_and_setgid_but_keeps_sticky() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        // Archive root with setuid+setgid: captured root metadata is masked.
        let mut root_header = tar::Header::new_gnu();
        root_header.set_entry_type(tar::EntryType::Directory);
        root_header.set_size(0);
        root_header.set_uid(10);
        root_header.set_gid(11);
        root_header.set_mode(0o6750);
        root_header.set_cksum();
        builder
            .append_data(&mut root_header, "data", io::empty())
            .unwrap();
        for (path, kind, mode) in [
            ("data/tool", tar::EntryType::Regular, 0o4755),
            ("data/grp", tar::EntryType::Directory, 0o2755),
            ("data/sticky", tar::EntryType::Directory, 0o1755),
            ("data/plain", tar::EntryType::Regular, 0o640),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(if kind.is_file() { 1 } else { 0 });
            header.set_mode(mode);
            header.set_cksum();
            let data: &[u8] = if kind.is_file() { b"x" } else { b"" };
            builder.append_data(&mut header, path, data).unwrap();
        }
        let input = builder.into_inner().unwrap();
        let (stats, output) = sanitize_tar(&tmp, &input).unwrap();
        assert_eq!(
            stats.root,
            Some(RootMetadata {
                uid: 10,
                gid: 11,
                mode: 0o750,
            }),
            "root mode must lose setuid/setgid"
        );
        let modes: std::collections::BTreeMap<String, u32> =
            output_modes(&output).into_iter().collect();
        assert_eq!(modes.get("tool"), Some(&0o755), "setuid file not masked");
        assert_eq!(modes.get("grp"), Some(&0o755), "setgid dir not masked");
        assert_eq!(modes.get("sticky"), Some(&0o1755), "sticky bit dropped");
        assert_eq!(modes.get("plain"), Some(&0o640));
    }

    #[test]
    fn verified_decrypt_hashes_the_bytes_it_decrypts() {
        let tmp = tempfile::tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        let tar = make_tar(&[("data/hello.txt", b"hello".as_slice())]);
        let encrypted = encrypt(&tar, &identity);
        let sha256 = hex::encode(Sha256::digest(&encrypted));
        let output = tmp.path().join("verified.tar");
        let stats = decrypt_sanitize_reader(
            io::Cursor::new(encrypted.clone()),
            &identity,
            &output,
            |_| Ok(u64::MAX),
            Some((encrypted.len() as u64, &sha256)),
        )
        .unwrap();
        assert_eq!(stats.archive_bytes, encrypted.len() as u64);
        assert_eq!(stats.archive_sha256, sha256);

        // A payload far larger than the decoder/age chunk buffers still
        // hashes completely: the drain after the tar entries must pull every
        // remaining ciphertext chunk through the hashing reader.
        let big_tar = make_tar(&[("data/blob.bin", &vec![7u8; 1024 * 1024])]);
        let big_encrypted = encrypt(&big_tar, &identity);
        let big_sha256 = hex::encode(Sha256::digest(&big_encrypted));
        let stats = decrypt_sanitize_reader(
            io::Cursor::new(big_encrypted.clone()),
            &identity,
            &tmp.path().join("big.tar"),
            |_| Ok(u64::MAX),
            Some((big_encrypted.len() as u64, &big_sha256)),
        )
        .unwrap();
        assert_eq!(stats.archive_bytes, big_encrypted.len() as u64);
        assert_eq!(stats.archive_sha256, big_sha256);

        for (bytes, digest) in [
            (encrypted.len() as u64, "0".repeat(64)),
            (encrypted.len() as u64 + 1, sha256.clone()),
        ] {
            let output = tmp.path().join("rejected.tar");
            let error = decrypt_sanitize_reader(
                io::Cursor::new(encrypted.clone()),
                &identity,
                &output,
                |_| Ok(u64::MAX),
                Some((bytes, &digest)),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
            assert!(error.to_string().contains("do not match"), "{error}");
            let _ = std::fs::remove_file(&output);
        }
    }

    #[test]
    fn required_apply_space_counts_snapshot_and_stage_unless_resumed() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(
            required_apply_free_bytes(3 * gib, 2 * gib, false),
            5 * gib + RESERVE_FREE_BYTES
        );
        assert_eq!(
            required_apply_free_bytes(3 * gib, 2 * gib, true),
            2 * gib + RESERVE_FREE_BYTES,
            "a resumed snapshot is already paid for"
        );
        assert_eq!(
            required_apply_free_bytes(u64::MAX, u64::MAX, false),
            u64::MAX,
            "size addition must saturate, never wrap below the requirement"
        );
    }

    #[test]
    fn root_stat_parsing_accepts_helper_output_and_rejects_garbage() {
        assert_eq!(
            parse_root_stat(b"1234 4321 750\n").unwrap(),
            RootMetadata {
                uid: 1234,
                gid: 4321,
                mode: 0o750,
            }
        );
        assert_eq!(
            parse_root_stat(b"0 0 4755").unwrap(),
            RootMetadata {
                uid: 0,
                gid: 0,
                mode: 0o755,
            },
            "setuid must be masked at capture"
        );
        for garbage in [
            &b""[..],
            b"1 2",
            b"1 2 not-a-mode",
            b"1 2 750 extra",
            b"-1 2 750",
        ] {
            assert!(parse_root_stat(garbage).is_err(), "{garbage:?}");
        }
    }
}
