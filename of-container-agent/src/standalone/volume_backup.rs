//! Container volume backup, runner half.
//!
//! cell-controller drops `<standalone.dir>/volume-backups/<opId>.request.json`
//! (a `CONTAINER_VOLUME_BACKUP` cell-op, already validated by the
//! controller). The runner, from its reconcile loop:
//!
//! 1. checks the request against the accepted assignment (the container must
//!    mount `volumeId` at `mountPath`) and the Docker volume's labels (runner,
//!    tenant and volume id, exactly as written at create time);
//! 2. checks free space on the spool filesystem
//!    ([`E_VOLUME_BACKUP_NO_SPACE`]);
//! 3. with `stopContainer`, holds the container (reconcile neither supervises
//!    nor rolls it) and stops its running instances with the normal grace;
//! 4. streams `GET /containers/<instance>/archive?path=<mountPath>` → zstd →
//!    age (x25519 recipients only) → `<opId>.tar.zst.age.part`, fsyncs it and
//!    renames it to `<opId>.tar.zst.age`, recording bytes and sha256 of the
//!    encrypted object;
//! 5. releases the hold and restarts exactly the instances it stopped, on
//!    success and on failure, then writes `<opId>.result.json`.
//!
//! Holds live in memory and are bounded by the request deadline (at most
//! [`MAX_HOLD`]): a runner restart drops them and the next runner adopts the
//! stopped instances as exited, i.e. restarts them through the usual backoff.
//! The controller owns the request, result and spool files after the result
//! is written (it uploads, then deletes them). Files the controller never
//! reads (an op it expired, a runner that crashed mid-archive) are removed
//! by [`sweep_orphans`] from the reconcile loop once they are older than
//! [`ORPHAN_TTL`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::docker::DockerApi;
use super::model::{Assignment, StandaloneContainerDesired};
use super::naming;

/// Directory under `<standalone.dir>`.
pub const DIR: &str = "volume-backups";
/// Written at runner start: the controller only executes backups when the
/// runner advertises support.
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const SPOOL_SUFFIX: &str = ".tar.zst.age";
pub const PARTIAL_SUFFIX: &str = ".tar.zst.age.part";
pub const MARKER_VERSION: u32 = 1;

pub const E_INVALID: &str = "E_VOLUME_BACKUP_INVALID";
pub const E_NOT_FOUND: &str = "E_VOLUME_BACKUP_NOT_FOUND";
pub const E_FORBIDDEN: &str = "E_VOLUME_BACKUP_FORBIDDEN";
pub const E_VOLUME_BACKUP_NO_SPACE: &str = "E_VOLUME_BACKUP_NO_SPACE";
pub const E_ARCHIVE: &str = "E_VOLUME_BACKUP_ARCHIVE";
pub const E_STOP: &str = "E_VOLUME_BACKUP_STOP";
pub const E_TIMEOUT: &str = "E_VOLUME_BACKUP_TIMEOUT";
pub const E_IO: &str = "E_VOLUME_BACKUP_IO";

/// Upper bound for a hold whatever the request says.
pub const MAX_HOLD: Duration = Duration::from_secs(6 * 3600);
/// Age after which files of an op with no live job are orphans. It is
/// [`MAX_HOLD`] plus a margin: the controller aborts the upload and removes
/// the op's files at the op expiry, which is at most one hour after the
/// runner deadline, so two hours of slack cover a slow controller.
pub const ORPHAN_TTL: Duration = Duration::from_secs(MAX_HOLD.as_secs() + 2 * 3600);
/// Free space required before a backup starts.
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
/// Free space kept while writing; below it the backup fails as no-space.
pub const RESERVE_FREE_BYTES: u64 = 256 * 1024 * 1024;
/// Concurrent backups per runner.
pub const MAX_JOBS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRequest {
    pub op_id: String,
    pub backup_id: String,
    pub tenant: String,
    pub container_id: String,
    pub volume_id: String,
    pub mount_path: String,
    pub stop_container: bool,
    pub recipients: Vec<String>,
    pub compression: String,
    /// Unix milliseconds after which the backup is abandoned.
    pub deadline_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupResult {
    pub op_id: String,
    /// `DONE` or `FAILED`.
    pub status: String,
    /// Spool file name (inside the backups dir) on `DONE`.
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

impl BackupResult {
    pub fn failed(op_id: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            op_id: op_id.to_string(),
            status: "FAILED".into(),
            spool_file: None,
            bytes: None,
            sha256: None,
            stopped_container: false,
            duration_ms: 0,
            code: Some(code.to_string()),
            message: Some(message.into()),
        }
    }
}

/// `[A-Za-z0-9_.-]{1,128}` without a leading dot: safe as a file name stem.
pub fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Classic age X25519 recipient (`age1…`). age 0.13 deprecates it in favour
/// of post-quantum recipients; volume backups keep X25519 so operator keys and
/// existing archives stay compatible. Moving to `age::pq` is a separate
/// backup-format decision, so the deprecation is acknowledged here once.
#[allow(deprecated)]
pub type X25519Recipient = age::x25519::Recipient;

/// x25519 age recipients only (`age1…`); anything else (ssh keys, plugins)
/// is refused.
pub fn parse_recipients(values: &[String]) -> Result<Vec<X25519Recipient>, String> {
    if values.is_empty() {
        return Err("no age recipients".into());
    }
    values
        .iter()
        .map(|value| {
            if !value.starts_with("age1") {
                return Err("recipient is not an age x25519 recipient".to_string());
            }
            X25519Recipient::from_str(value)
                .map_err(|_| "recipient is not a valid age x25519 recipient".to_string())
        })
        .collect()
}

impl BackupRequest {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("opId", &self.op_id),
            ("backupId", &self.backup_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
            ("volumeId", &self.volume_id),
        ] {
            if !safe_id(value) {
                return Err(format!("invalid {label}"));
            }
        }
        if !self.mount_path.starts_with('/')
            || self.mount_path.len() > 4096
            || self.mount_path.split('/').any(|part| part == "..")
            || self.mount_path.contains('\0')
        {
            return Err("invalid mountPath".into());
        }
        if self.compression != "zstd" {
            return Err("unsupported compression".into());
        }
        parse_recipients(&self.recipients)?;
        Ok(())
    }
}

pub fn dir(standalone_dir: &Path) -> PathBuf {
    standalone_dir.join(DIR)
}

/// Create the backups dir and advertise support to the controller.
pub fn write_marker(standalone_dir: &Path) -> io::Result<()> {
    let dir = dir(standalone_dir);
    std::fs::create_dir_all(&dir)?;
    let body = serde_json::json!({ "version": MARKER_VERSION, "compression": ["zstd"] });
    of_securefs::atomic_write(
        &dir.join(RUNNER_MARKER),
        &serde_json::to_vec(&body).map_err(io::Error::other)?,
        0o600,
    )
}

pub fn write_result(dir: &Path, result: &BackupResult) -> io::Result<()> {
    let bytes = serde_json::to_vec(result).map_err(io::Error::other)?;
    of_securefs::atomic_write(
        &dir.join(format!("{}{RESULT_SUFFIX}", result.op_id)),
        &bytes,
        0o600,
    )
}

/// Bytes available to unprivileged writers on the filesystem of `path`.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the
    // call and `stat` points to writable memory sized for `statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `statvfs` returned 0, so it initialised `stat`.
    let stat = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

pub type FreeSpace = fn(&Path) -> io::Result<u64>;

/// Counts and hashes everything written through it.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
    since_check: u64,
    path: PathBuf,
    free: FreeSpace,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes += written as u64;
        self.since_check += written as u64;
        if self.since_check >= 64 * 1024 * 1024 {
            self.since_check = 0;
            if (self.free)(&self.path)? < RESERVE_FREE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "spool reserve reached",
                ));
            }
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Blocking half: tar chunks from `rx` → zstd → age → `partial`. Returns
/// (bytes, sha256 hex) of the encrypted file, fsynced. The caller renames
/// it only when the producer finished cleanly.
pub fn encode_to_file(
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    recipients: Vec<X25519Recipient>,
    partial: &Path,
    free: FreeSpace,
) -> io::Result<(u64, String)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(partial)?;
    let writer = HashingWriter {
        inner: io::BufWriter::with_capacity(1024 * 1024, file),
        hasher: Sha256::new(),
        bytes: 0,
        since_check: 0,
        path: partial.parent().unwrap_or(Path::new("/")).to_path_buf(),
        free,
    };
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|error| io::Error::other(format!("age: {error}")))?;
    let encrypted = encryptor.wrap_output(writer)?;
    let mut zstd = zstd::stream::write::Encoder::new(encrypted, 3)?;
    while let Some(chunk) = rx.blocking_recv() {
        zstd.write_all(&chunk)?;
    }
    let encrypted = zstd.finish()?;
    let mut writer = encrypted.finish()?;
    writer.flush()?;
    let HashingWriter {
        inner,
        hasher,
        bytes,
        ..
    } = writer;
    let file = inner.into_inner().map_err(|error| error.into_error())?;
    file.sync_all()?;
    Ok((bytes, hex::encode(hasher.finalize())))
}

pub fn classify_io(error: &io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::StorageFull || error.raw_os_error() == Some(libc::ENOSPC) {
        E_VOLUME_BACKUP_NO_SPACE
    } else {
        E_IO
    }
}

/// Successful data path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archived {
    pub spool_file: String,
    pub bytes: u64,
    pub sha256: String,
}

pub struct BackupHelperPlan<'a> {
    pub op_id: &'a str,
    pub tenant: &'a str,
    pub container_id: &'a str,
    pub volume_id: &'a str,
    pub mount_path: &'a str,
    pub volume_name: &'a str,
    pub network_id: &'a str,
    pub image: &'a str,
    pub runtime: &'a str,
    pub multi_tenant: bool,
}

pub fn helper_create_body(plan: &BackupHelperPlan<'_>) -> Result<Value, String> {
    let memory = 16 * 1024 * 1024i64;
    let body = serde_json::json!({
        "Image": plan.image,
        "Hostname": "openflare-volume-backup",
        "Env": [],
        "Entrypoint": [crate::policy::BACKUP_HELPER_ENTRYPOINT],
        "Cmd": [],
        "Labels": {
            naming::LABEL_RUNNER: naming::RUNNER_VALUE,
            naming::LABEL_TENANT: plan.tenant,
            naming::LABEL_ENV: plan.network_id,
            naming::LABEL_CONTAINER: plan.container_id,
            naming::LABEL_ROLE: crate::policy::BACKUP_HELPER_ROLE,
            "openflare.volume": plan.volume_id,
            naming::LABEL_BACKUP_OP: plan.op_id,
        },
        "HostConfig": {
            "Runtime": plan.runtime,
            "Privileged": false,
            "CapDrop": ["ALL"],
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges"],
            "NetworkMode": "none",
            "PortBindings": {},
            "PublishAllPorts": false,
            "NanoCpus": 100_000_000i64,
            "Memory": memory,
            "MemorySwap": memory,
            "PidsLimit": 16,
            "Ulimits": [{ "Name": "nofile", "Soft": 1024, "Hard": 1024 }],
            "ReadonlyRootfs": true,
            "Mounts": [{
                "Type": "volume",
                "Source": plan.volume_name,
                "Target": plan.mount_path,
                "ReadOnly": true,
                "VolumeOptions": { "NoCopy": true },
            }],
            "RestartPolicy": { "Name": "no" },
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "1m", "max-file": "1" } },
        }
    });
    let expectation = crate::policy::BackupHelperCreateExpectation {
        image: plan.image.to_string(),
        runtime: plan.runtime.to_string(),
        multi_tenant: plan.multi_tenant,
        network_id: plan.network_id.to_string(),
        tenant: plan.tenant.to_string(),
        container: plan.container_id.to_string(),
        volume: plan.volume_id.to_string(),
        op: plan.op_id.to_string(),
        volume_name: plan.volume_name.to_string(),
        mount_path: plan.mount_path.to_string(),
    };
    crate::policy::assert_backup_helper_create(&body, &expectation).map_err(|error| {
        format!(
            "backup helper create policy assertion failed: {}",
            error.reason
        )
    })?;
    Ok(body)
}

pub struct HelperArchive {
    pub helper_name: String,
    pub image: String,
    pub registry_auth: Option<String>,
    pub create_body: Value,
    pub mount_path: String,
}

/// Archive → zstd → age → spool for one instance. On any failure the partial
/// file is removed and `(code, message)` returned.
pub async fn archive<D: DockerApi>(
    docker: D,
    instance: String,
    mount_path: String,
    recipients: Vec<X25519Recipient>,
    dir: PathBuf,
    op_id: String,
    free: FreeSpace,
) -> Result<Archived, (String, String)> {
    archive_stream(docker, instance, mount_path, recipients, dir, op_id, free).await
}

pub async fn archive_with_helper<D: DockerApi>(
    mut docker: D,
    helper: HelperArchive,
    recipients: Vec<X25519Recipient>,
    dir: PathBuf,
    op_id: String,
    free: FreeSpace,
) -> Result<Archived, (String, String)> {
    if let Err(error) = docker
        .ensure_image(&helper.image, helper.registry_auth.as_deref())
        .await
    {
        return Err((
            E_ARCHIVE.into(),
            format!("backup helper image prepare: {error}"),
        ));
    }
    if let Err(error) = docker.remove(&helper.helper_name).await {
        return Err((
            E_ARCHIVE.into(),
            format!("stale backup helper remove: {error}"),
        ));
    }
    if let Err(error) = docker
        .create(&helper.helper_name, &helper.create_body)
        .await
    {
        return Err((E_ARCHIVE.into(), format!("backup helper create: {error}")));
    }
    archive_stream(
        docker,
        helper.helper_name,
        helper.mount_path,
        recipients,
        dir,
        op_id,
        free,
    )
    .await
}

async fn archive_stream<D: DockerApi>(
    mut docker: D,
    instance: String,
    mount_path: String,
    recipients: Vec<X25519Recipient>,
    dir: PathBuf,
    op_id: String,
    free: FreeSpace,
) -> Result<Archived, (String, String)> {
    let partial = dir.join(format!("{op_id}{PARTIAL_SUFFIX}"));
    let final_name = format!("{op_id}{SPOOL_SUFFIX}");
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let encode_path = partial.clone();
    let encoder =
        tokio::task::spawn_blocking(move || encode_to_file(rx, recipients, &encode_path, free));
    let produced = docker.archive_to(&instance, &mount_path, &tx).await;
    drop(tx);
    let encoded = encoder
        .await
        .map_err(|error| io::Error::other(format!("encoder task: {error}")))
        .and_then(|result| result);
    let outcome = match (produced, encoded) {
        (Ok(()), Ok((bytes, sha256))) => match std::fs::rename(&partial, dir.join(&final_name)) {
            Ok(()) => {
                return Ok(Archived {
                    spool_file: final_name,
                    bytes,
                    sha256,
                })
            }
            Err(error) => (classify_io(&error).to_string(), error.to_string()),
        },
        // The encoder's error explains a producer that saw the channel close.
        (_, Err(error)) => (classify_io(&error).to_string(), error.to_string()),
        (Err(error), Ok(_)) => (E_ARCHIVE.to_string(), error.to_string()),
    };
    let _ = std::fs::remove_file(&partial);
    Err(outcome)
}

/// Check the request against the accepted assignment: the container must be
/// desired and mount `volumeId` at `mountPath`.
pub fn check_assignment<'a>(
    assignment: Option<&'a Assignment>,
    request: &BackupRequest,
) -> Result<&'a StandaloneContainerDesired, (&'static str, String)> {
    let Some(assignment) = assignment else {
        return Err((E_NOT_FOUND, "no accepted assignment".into()));
    };
    let spec = assignment
        .tenants
        .iter()
        .filter(|t| t.tenant_id == request.tenant)
        .flat_map(|t| t.standalone_containers.iter())
        .find(|c| c.container_id == request.container_id)
        .ok_or((E_NOT_FOUND, "container is not assigned to this cell".into()))?;
    let mount = spec
        .volumes
        .iter()
        .find(|v| v.volume_id == request.volume_id)
        .ok_or((
            E_FORBIDDEN,
            "volume is not mounted by this container".into(),
        ))?;
    if mount.mount_path != request.mount_path {
        return Err((
            E_FORBIDDEN,
            "mountPath does not match the volume mount".into(),
        ));
    }
    Ok(spec)
}

/// Same ownership labels as written by `create::plan`.
pub fn check_labels(
    labels: Option<&BTreeMap<String, String>>,
    request: &BackupRequest,
) -> Result<(), (&'static str, String)> {
    let Some(labels) = labels else {
        return Err((E_NOT_FOUND, "volume does not exist".into()));
    };
    let get = |key: &str| labels.get(key).map(String::as_str);
    if get(naming::LABEL_RUNNER) != Some(naming::RUNNER_VALUE)
        || get(naming::LABEL_TENANT) != Some(request.tenant.as_str())
        || get("openflare.volume") != Some(request.volume_id.as_str())
    {
        return Err((E_FORBIDDEN, "volume labels do not match the request".into()));
    }
    Ok(())
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hold deadline for a request: its own deadline, capped at [`MAX_HOLD`].
pub fn hold_until(now: Instant, request: &BackupRequest) -> Instant {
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
                .to_str()
                .and_then(|name| name.strip_suffix(REQUEST_SUFFIX))
                .map(str::to_string)
        })
        .filter(|id| safe_id(id))
        .filter(|id| !dir.join(format!("{id}{RESULT_SUFFIX}")).exists())
        .collect();
    ids.sort();
    ids
}

/// Split an op file name into its op id and suffix. Anything else (the
/// runner marker, an unrelated name, a name whose stem is not a safe id) is
/// not ours to touch.
fn op_file(name: &str) -> Option<(&str, &'static str)> {
    const SUFFIXES: [&str; 4] = [PARTIAL_SUFFIX, SPOOL_SUFFIX, RESULT_SUFFIX, REQUEST_SUFFIX];
    SUFFIXES.iter().find_map(|suffix| {
        name.strip_suffix(suffix)
            .filter(|id| safe_id(id))
            .map(|id| (id, *suffix))
    })
}

/// Remove request, result, spool and partial files of ops that have no live
/// job and were last written more than `ttl` ago. `live` holds the op ids of
/// in-flight jobs, whose files must survive however old they look.
///
/// Returns the number of files removed.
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
                    "removing orphaned volume backup file failed"
                );
            }
        }
    }
    removed
}

/// Remove one backup file, ignoring a file that is already gone.
pub fn remove_file_quietly(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        if error.kind() != io::ErrorKind::NotFound {
            tracing::warn!(path = %path.display(), %error, "removing volume backup file failed");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use std::io::Read;

    pub fn identity() -> age::x25519::Identity {
        age::x25519::Identity::generate()
    }

    pub fn decrypt(path: &Path, identity: &age::x25519::Identity) -> Vec<u8> {
        let file = std::fs::File::open(path).unwrap();
        let decryptor = age::Decryptor::new(file).unwrap();
        let mut reader = decryptor
            .decrypt(std::iter::once(identity as &dyn age::Identity))
            .unwrap();
        let mut compressed = Vec::new();
        reader.read_to_end(&mut compressed).unwrap();
        zstd::stream::decode_all(&compressed[..]).unwrap()
    }

    fn plenty(_: &Path) -> io::Result<u64> {
        Ok(u64::MAX)
    }

    #[test]
    fn recipients_must_be_age_x25519() {
        let id = identity();
        assert!(parse_recipients(&[id.to_public().to_string()]).is_ok());
        assert!(parse_recipients(&[]).is_err());
        assert!(parse_recipients(&["ssh-ed25519 AAAA".into()]).is_err());
        assert!(parse_recipients(&["age1notvalid".into()]).is_err());
        // Never echo a secret key back as a recipient.
        let secret = id.to_string().expose_secret().to_string();
        assert!(parse_recipients(&[secret]).is_err());
    }

    #[tokio::test]
    async fn tar_zstd_age_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let id = identity();
        let payload: Vec<u8> = (0..300_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let partial = tmp.path().join("op.part");
        let recipients = parse_recipients(&[id.to_public().to_string()]).unwrap();
        let path = partial.clone();
        let task =
            tokio::task::spawn_blocking(move || encode_to_file(rx, recipients, &path, plenty));
        for chunk in payload.chunks(10_000) {
            tx.send(chunk.to_vec()).await.unwrap();
        }
        drop(tx);
        let (bytes, sha) = task.await.unwrap().unwrap();
        let on_disk = std::fs::read(&partial).unwrap();
        assert_eq!(bytes, on_disk.len() as u64);
        assert_eq!(sha, hex::encode(Sha256::digest(&on_disk)));
        assert!(on_disk.starts_with(b"age-encryption.org/v1"));
        assert_eq!(decrypt(&partial, &id), payload);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&partial).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn op_file_names_are_parsed_conservatively() {
        assert_eq!(
            op_file("op_1.tar.zst.age.part"),
            Some(("op_1", PARTIAL_SUFFIX))
        );
        assert_eq!(op_file("op_1.tar.zst.age"), Some(("op_1", SPOOL_SUFFIX)));
        assert_eq!(op_file("op_1.result.json"), Some(("op_1", RESULT_SUFFIX)));
        assert_eq!(op_file("op_1.request.json"), Some(("op_1", REQUEST_SUFFIX)));
        for name in [
            RUNNER_MARKER,
            "notes.txt",
            ".request.json",
            "../op.request.json",
            "op_1/result.json",
        ] {
            assert_eq!(op_file(name), None, "{name}");
        }
    }

    #[test]
    fn request_validation() {
        let id = identity();
        let good = BackupRequest {
            op_id: "op_1".into(),
            backup_id: "bk_1".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            stop_container: true,
            recipients: vec![id.to_public().to_string()],
            compression: "zstd".into(),
            deadline_unix_ms: unix_ms() + 60_000,
        };
        assert!(good.validate().is_ok());
        for edit in [
            (|r: &mut BackupRequest| r.op_id = "../x".into()) as fn(&mut BackupRequest),
            |r| r.mount_path = "data".into(),
            |r| r.mount_path = "/data/../etc".into(),
            |r| r.compression = "gzip".into(),
            |r| r.recipients = vec![],
        ] {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    /// The controller writes these files (`cell-controller`'s
    /// `volume_backup_fixtures`); the runner must read and write the same
    /// shapes byte-for-byte in JSON value terms.
    #[test]
    fn controller_wire_fixtures_round_trip() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/of-wire");
        let read = |name: &str| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap()
        };
        let request = read("volume-backup-runner-request.json");
        let parsed: BackupRequest = serde_json::from_value(request.clone()).unwrap();
        parsed.validate().unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), request);
        for name in [
            "volume-backup-runner-result-done.json",
            "volume-backup-runner-result-failed.json",
        ] {
            let result = read(name);
            let parsed: BackupResult = serde_json::from_value(result.clone()).unwrap();
            assert_eq!(serde_json::to_value(&parsed).unwrap(), result, "{name}");
        }
    }
}
