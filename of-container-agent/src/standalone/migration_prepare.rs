//! Runner half of `CONTAINER_MIGRATION_PREPARE`.
//!
//! cell-controller drops `<standalone.dir>/container-migrations/<opId>.request.json`.
//! The runner proves the exact digest-pinned image can be pulled under the
//! migration's tenant-scoped credential, inspects every target volume through
//! a networkless read-only helper (never through a tenant workload), and only
//! then persists the private half of a migration-scoped age keypair locally.
//! The ACK carries only the public recipient.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::docker::DockerApi;
use super::inputs::Inputs;
use super::model::{valid_identifier, Assignment};
use super::{naming, volume_backup, volume_restore};

pub const DIR: &str = "container-migrations";
pub const KEYS_DIR: &str = "keys";
pub const RUNNER_MARKER: &str = "runner.json";
pub const REQUEST_SUFFIX: &str = ".request.json";
pub const RESULT_SUFFIX: &str = ".result.json";
pub const MARKER_VERSION: u32 = 1;
pub const MAX_JOBS: usize = 2;
pub const MAX_VOLUMES: usize = 64;
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
pub const MAX_HOLD: Duration = Duration::from_secs(2 * 3600);
/// Fallback bound for a migration that never reaches the target assignment
/// (for example rollback before the shadow deployment). Successful migration
/// and superseded-op cleanup are exact; this is only the orphan bound.
pub const ORPHAN_KEY_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// Stable cell-contract error codes. The control plane classifies by these
/// prefixes/substrings, so they are part of the wire contract, not log text.
pub const E_INVALID: &str = "E_MIGRATION_PREPARE_INVALID";
pub const E_TARGET_VOLUME_NON_EMPTY: &str = "E_MIGRATION_PREPARE_TARGET_VOLUME_NON_EMPTY";
pub const E_TARGET_VOLUME_CONFLICT: &str = "E_MIGRATION_PREPARE_TARGET_VOLUME_CONFLICT";
pub const E_IMAGE_PULL: &str = "E_MIGRATION_PREPARE_IMAGE_PULL";
pub const E_REGISTRY_CREDENTIAL: &str = "E_MIGRATION_PREPARE_REGISTRY_CREDENTIAL";
pub const E_RUNNER: &str = "E_MIGRATION_PREPARE_RUNNER";
pub const E_TIMEOUT: &str = "E_MIGRATION_PREPARE_TIMEOUT";
pub const E_IO: &str = "E_MIGRATION_PREPARE_IO";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareVolume {
    pub volume_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareRequest {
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
pub struct PrepareVolumeResult {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareResult {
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
    pub volumes: Option<Vec<PrepareVolumeResult>>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl PrepareResult {
    pub fn failed(op_id: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            op_id: op_id.into(),
            status: "FAILED".into(),
            migration_id: None,
            container_id: None,
            image_digest: None,
            image_pulled: None,
            ready: None,
            recipient_public_key: None,
            volumes: None,
            duration_ms: 0,
            code: Some(code.into()),
            message: Some(message.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareSuccess {
    pub image_digest: String,
    pub recipient_public_key: String,
    pub volumes: Vec<PrepareVolumeResult>,
}

/// Runner-owned metadata for one ephemeral migration identity. The secret
/// itself is `<keys>/<recipientPublicKey>` in the same one-line age format as
/// operator-provisioned restore identities; this JSON carries no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyMetadata {
    pub version: u32,
    pub migration_id: String,
    pub op_id: String,
    pub tenant: String,
    pub container_id: String,
    pub recipient_public_key: String,
    pub volume_ids: Vec<String>,
    pub created_unix_ms: u64,
    #[serde(default)]
    pub saw_target_assignment: bool,
}

pub fn dir(standalone_dir: &Path) -> PathBuf {
    standalone_dir.join(DIR)
}

pub fn key_dir(standalone_dir: &Path) -> PathBuf {
    dir(standalone_dir).join(KEYS_DIR)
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
        "volumeStates": ["absent", "empty", "non-empty", "occupied", "unknown"],
        "maxVolumes": MAX_VOLUMES,
    });
    of_securefs::atomic_write(
        &dir.join(RUNNER_MARKER),
        &serde_json::to_vec(&body).map_err(io::Error::other)?,
        0o600,
    )
}

pub fn write_result(dir: &Path, result: &PrepareResult) -> io::Result<()> {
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
                let result_missing = matches!(
                    std::fs::symlink_metadata(dir.join(format!("{id}{RESULT_SUFFIX}"))),
                    Err(error) if error.kind() == io::ErrorKind::NotFound
                );
                if volume_backup::safe_id(id) && result_missing {
                    out.push(id.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

pub fn hold_until(now: Instant, request: &PrepareRequest) -> Instant {
    let left = Duration::from_millis(request.deadline_unix_ms.saturating_sub(unix_ms()));
    now + left.min(MAX_HOLD)
}

fn valid_name(value: &str) -> bool {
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

pub fn normalize_digest(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| hex.to_string())
}

/// Build the immutable reference the runner may pull. A tag is stripped from
/// the final repository component; the digest is never derived from a tag and
/// a tag-only pull is impossible by construction.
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
        // A tag belongs to the final path component. A colon before the last
        // slash is a registry port and must survive.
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

impl PrepareRequest {
    pub fn validate(&self) -> Result<(), String> {
        // The op id names the local request/result files, so it keeps the
        // stricter file-safe rule. The remaining identities follow the
        // control-plane container-spec identifier charset (which allows `:`).
        if !volume_backup::safe_id(&self.op_id) {
            return Err("invalid opId".into());
        }
        for (label, value) in [
            ("migrationId", &self.migration_id),
            ("tenant", &self.tenant),
            ("containerId", &self.container_id),
        ] {
            if !valid_identifier(value) {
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
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for volume in &self.volumes {
            if !valid_identifier(&volume.volume_id) {
                return Err("invalid volumeId".into());
            }
            if !valid_name(&volume.name) {
                return Err("invalid volume name".into());
            }
            if !ids.insert(volume.volume_id.as_str()) || !names.insert(volume.name.as_str()) {
                return Err("duplicate volume identity".into());
            }
        }
        Ok(())
    }
}

fn secret_path(keys: &Path, recipient: &str) -> PathBuf {
    keys.join(recipient)
}

fn metadata_path(keys: &Path, recipient: &str) -> PathBuf {
    keys.join(format!("{recipient}.json"))
}

fn valid_recipient(recipient: &str) -> bool {
    volume_backup::X25519Recipient::from_str(recipient)
        .map(|parsed| parsed.to_string() == recipient)
        .unwrap_or(false)
}

fn remove_key_material(keys: &Path, recipient: &str) {
    for path in [secret_path(keys, recipient), metadata_path(keys, recipient)] {
        if let Err(error) = std::fs::remove_file(&path) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(%error, "migration key cleanup failed");
            }
        }
    }
}

fn read_metadata(path: &Path) -> Result<KeyMetadata, String> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("read migration key metadata: {error}"))?;
    let metadata: KeyMetadata = serde_json::from_slice(&bytes)
        .map_err(|error| format!("parse migration key metadata: {error}"))?;
    if metadata.version != 1
        || !valid_recipient(&metadata.recipient_public_key)
        || metadata_path(
            path.parent().unwrap_or(path),
            &metadata.recipient_public_key,
        ) != path
        || !valid_identifier(&metadata.migration_id)
        || !volume_backup::safe_id(&metadata.op_id)
        || !valid_identifier(&metadata.tenant)
        || !valid_identifier(&metadata.container_id)
        || metadata.volume_ids.len() > MAX_VOLUMES
        || metadata
            .volume_ids
            .iter()
            .any(|volume_id| !valid_identifier(volume_id))
    {
        return Err("migration key metadata is invalid".into());
    }
    Ok(metadata)
}

fn write_metadata(keys: &Path, metadata: &KeyMetadata) -> io::Result<()> {
    of_securefs::atomic_write(
        &metadata_path(keys, &metadata.recipient_public_key),
        &serde_json::to_vec(metadata).map_err(io::Error::other)?,
        0o600,
    )
}

/// Load a migration-scoped identity by recipient. Missing is `Ok(None)`;
/// present-but-unusable secret material is an error (fail closed).
pub fn load_ephemeral_identity(
    standalone_dir: &Path,
    recipient: &str,
) -> Result<Option<age::x25519::Identity>, String> {
    if !valid_recipient(recipient) {
        return Err("recipientPublicKey is not a canonical age x25519 recipient".into());
    }
    let keys = key_dir(standalone_dir);
    let path = secret_path(&keys, recipient);
    if !path.exists() {
        return Ok(None);
    }
    volume_restore::load_identity(&keys, recipient).map(Some)
}

pub fn ephemeral_identity_exists(standalone_dir: &Path, recipient: &str) -> bool {
    valid_recipient(recipient) && secret_path(&key_dir(standalone_dir), recipient).is_file()
}

pub fn ephemeral_identity_scoped(
    standalone_dir: &Path,
    recipient: &str,
    tenant: &str,
    container_id: &str,
    volume_id: &str,
) -> bool {
    if !ephemeral_identity_exists(standalone_dir, recipient) {
        return false;
    }
    let keys = key_dir(standalone_dir);
    read_metadata(&metadata_path(&keys, recipient)).is_ok_and(|metadata| {
        metadata.tenant == tenant
            && metadata.container_id == container_id
            && metadata.volume_ids.iter().any(|id| id == volume_id)
    })
}

fn unknown_volume_state(volume_id: &str, detail: impl std::fmt::Display) -> (String, String) {
    (
        E_TARGET_VOLUME_CONFLICT.into(),
        format!("target volume {volume_id} state unknown: {detail}"),
    )
}

/// Remove the identity minted for one prepare op when that op fails or is
/// superseded. Success leaves it in place for later restore decryption.
pub fn remove_op_identity(standalone_dir: &Path, migration_id: &str, op_id: &str) {
    let keys = key_dir(standalone_dir);
    let Ok(entries) = std::fs::read_dir(&keys) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(recipient) = name.strip_suffix(".json") else {
            continue;
        };
        let Ok(metadata) = read_metadata(&entry.path()) else {
            continue;
        };
        if metadata.migration_id == migration_id && metadata.op_id == op_id {
            remove_key_material(&keys, recipient);
        }
    }
}

fn identity_for_request(
    standalone_dir: &Path,
    request: &PrepareRequest,
) -> Result<String, (String, String)> {
    let keys = key_dir(standalone_dir);
    if let Err(error) = of_securefs::ensure_private_dir(&keys) {
        return Err((E_IO.into(), format!("migration key directory: {error}")));
    }
    let mut same_migration = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&keys) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(recipient) = name.strip_suffix(".json") else {
                continue;
            };
            if let Ok(metadata) = read_metadata(&entry.path()) {
                if metadata.migration_id == request.migration_id {
                    same_migration.push((recipient.to_string(), metadata));
                }
            }
        }
    }
    for (recipient, metadata) in &same_migration {
        if metadata.op_id != request.op_id {
            remove_key_material(&keys, recipient);
        }
    }
    let volume_ids: Vec<String> = request
        .volumes
        .iter()
        .map(|volume| volume.volume_id.clone())
        .collect();
    if let Some((recipient, metadata)) = same_migration
        .iter()
        .find(|(_, metadata)| metadata.op_id == request.op_id)
    {
        if metadata.tenant == request.tenant
            && metadata.container_id == request.container_id
            && metadata.volume_ids == volume_ids
        {
            return match volume_restore::load_identity(&keys, recipient) {
                Ok(_) => Ok(recipient.clone()),
                Err(error) => Err((E_IO.into(), format!("migration identity unusable: {error}"))),
            };
        }
        remove_key_material(&keys, recipient);
    }

    use age::secrecy::ExposeSecret;
    // The migration wire contract is age X25519 (`age1...` recipients), not
    // the newer post-quantum recipient format; suppress the crate-wide advisory
    // at this single deliberate use.
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let secret = format!("{}\n", identity.to_string().expose_secret());
    if let Err(error) =
        of_securefs::atomic_write(&secret_path(&keys, &recipient), secret.as_bytes(), 0o600)
    {
        return Err((E_IO.into(), format!("persist migration identity: {error}")));
    }
    let metadata = KeyMetadata {
        version: 1,
        migration_id: request.migration_id.clone(),
        op_id: request.op_id.clone(),
        tenant: request.tenant.clone(),
        container_id: request.container_id.clone(),
        recipient_public_key: recipient.clone(),
        volume_ids,
        created_unix_ms: unix_ms(),
        saw_target_assignment: false,
    };
    if let Err(error) = write_metadata(&keys, &metadata) {
        remove_key_material(&keys, &recipient);
        return Err((
            E_IO.into(),
            format!("persist migration identity metadata: {error}"),
        ));
    }
    Ok(recipient)
}

fn expected_volume_labels(
    request: &PrepareRequest,
    volume_id: &str,
) -> Vec<(&'static str, String)> {
    vec![
        (naming::LABEL_RUNNER, naming::RUNNER_VALUE.to_string()),
        (naming::LABEL_TENANT, request.tenant.clone()),
        (naming::LABEL_VOLUME, volume_id.to_string()),
        (naming::LABEL_ROLE, "data".to_string()),
    ]
}

fn volume_shape_error(
    info: &crate::standalone::docker::VolumeInfo,
    request: &PrepareRequest,
    volume_id: &str,
) -> Option<String> {
    if info.driver != "local" {
        return Some("target volume is not a local Docker volume".into());
    }
    for (key, value) in expected_volume_labels(request, volume_id) {
        if info.labels.get(key) != Some(&value) {
            return Some("target volume labels do not match its expected ownership".into());
        }
    }
    None
}

pub(crate) fn migration_helper_name(op_id: &str, volume_id: &str) -> String {
    format!(
        "ofmigration-helper-{}",
        &hex::encode(Sha256::digest(format!("{op_id}\0{volume_id}").as_bytes()))[..32]
    )
}

/// Build the fixed networkless probe. Unlike a restore copy helper it adds no
/// file-copy capabilities at all: the volume is read-only, the root filesystem
/// is read-only, there is no network, and the one executed command is a
/// bounded directory emptiness test.
fn probe_helper_create_body(
    plan: &volume_restore::RestoreHelperPlan<'_>,
) -> Result<serde_json::Value, String> {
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
            naming::LABEL_ROLE: crate::policy::migration::MIGRATION_PROBE_HELPER_ROLE,
            "openflare.volume": plan.volume_id,
            crate::policy::RESTORE_HELPER_LABEL_OP: plan.op_id,
        },
        "HostConfig": {
            "Runtime": plan.runtime,
            "Privileged": false,
            "CapDrop": ["ALL"],
            "CapAdd": crate::policy::migration::MIGRATION_PROBE_HELPER_CAP_ADD,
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
    crate::policy::migration::assert_probe_create(&body, &expectation).map_err(|error| {
        format!(
            "migration probe helper create policy assertion failed: {}",
            error.reason
        )
    })?;
    Ok(body)
}

async fn remove_helper<D: DockerApi>(docker: &mut D, helper: &str) {
    if let Err(error) = docker.remove(helper).await {
        tracing::warn!(%error, helper, "migration probe helper cleanup failed");
    }
}

async fn probe_existing_volume<D: DockerApi>(
    docker: &mut D,
    request: &PrepareRequest,
    volume: &PrepareVolume,
    volume_name: &str,
    helper_config: &volume_restore::HelperConfig,
) -> Result<PrepareVolumeResult, (String, String)> {
    let helper = migration_helper_name(&request.op_id, &volume.volume_id);
    let mut users = docker
        .volume_containers(volume_name)
        .await
        .map_err(|error| unknown_volume_state(&volume.volume_id, format!("list users: {error}")))?;
    if users.iter().any(|user| user.name == helper) {
        // A crashed earlier attempt can leave this operation's own probe
        // mounted. That infrastructure container is not application occupancy;
        // remove it before judging business-container use.
        docker.remove(&helper).await.map_err(|error| {
            unknown_volume_state(
                &volume.volume_id,
                format!("remove stale migration probe helper: {error}"),
            )
        })?;
        users.retain(|user| user.name != helper);
    }
    if !users.is_empty() {
        return Err((
            E_TARGET_VOLUME_CONFLICT.into(),
            format!("target volume {} is occupied", volume.volume_id),
        ));
    }

    // The probe helper is infrastructure-only: digest-pinned, networkless,
    // read-only root filesystem, and the target mounted read-only. It is not
    // a tenant workload and never joins a tenant network.
    docker
        .ensure_image(volume_restore::HELPER_IMAGE, None)
        .await
        .map_err(|error| {
            (
                E_RUNNER.into(),
                format!("migration probe helper image: {error}"),
            )
        })?;
    let helper = migration_helper_name(&request.op_id, &volume.volume_id);
    docker.remove(&helper).await.map_err(|error| {
        unknown_volume_state(
            &volume.volume_id,
            format!("remove stale migration probe helper: {error}"),
        )
    })?;
    let mounts = [(volume_name, "/dst", true)];
    let body = probe_helper_create_body(&volume_restore::RestoreHelperPlan {
        op_id: &request.op_id,
        tenant: &request.tenant,
        container_id: &request.container_id,
        volume_id: &volume.volume_id,
        network_id: "migration",
        image: volume_restore::HELPER_IMAGE,
        runtime: &helper_config.runtime,
        multi_tenant: helper_config.multi_tenant,
        mounts: &mounts,
    })
    .map_err(|error| (E_RUNNER.into(), error))?;
    docker.create(&helper, &body).await.map_err(|error| {
        (
            E_RUNNER.into(),
            format!("create migration probe helper: {error}"),
        )
    })?;
    if let Err(error) = docker.start(&helper).await {
        remove_helper(docker, &helper).await;
        return Err((
            E_RUNNER.into(),
            format!("start migration probe helper: {error}"),
        ));
    }
    let output = docker
        .exec_readonly(
            &helper,
            &[
                // `find` stops at the first entry instead of sorting a large
                // directory, and its nonzero exit status still distinguishes
                // an unreadable directory from a proven-empty one.
                "find".to_string(),
                "/dst".to_string(),
                "-mindepth".to_string(),
                "1".to_string(),
                "-maxdepth".to_string(),
                "1".to_string(),
                "-print".to_string(),
                "-quit".to_string(),
            ],
            Duration::from_secs(20),
            1024,
            1024,
        )
        .await;
    remove_helper(docker, &helper).await;
    let output = output
        .map_err(|error| unknown_volume_state(&volume.volume_id, format!("probe failed: {error}")))?
        .ok_or_else(|| {
            unknown_volume_state(&volume.volume_id, "migration probe helper vanished")
        })?;
    if output.exit_code != 0 {
        return Err(unknown_volume_state(
            &volume.volume_id,
            format!("probe exited {}", output.exit_code),
        ));
    }
    if output.stdout.is_empty() {
        Ok(PrepareVolumeResult {
            volume_id: volume.volume_id.clone(),
            name: Some(volume.name.clone()),
            volume_name: Some(volume_name.to_string()),
            state: "empty".into(),
            safe: true,
            evidence: Some("networkless read-only helper found no entries".into()),
        })
    } else {
        Err((
            E_TARGET_VOLUME_NON_EMPTY.into(),
            format!("target volume {} is not empty", volume.volume_id),
        ))
    }
}

async fn probe_volume<D: DockerApi>(
    docker: &mut D,
    request: &PrepareRequest,
    volume: &PrepareVolume,
    helper_config: &volume_restore::HelperConfig,
) -> Result<PrepareVolumeResult, (String, String)> {
    let volume_name = naming::volume_name(&request.tenant, &volume.volume_id);
    let Some(info) = docker.volume_info(&volume_name).await.map_err(|error| {
        unknown_volume_state(&volume.volume_id, format!("inspect failed: {error}"))
    })?
    else {
        return Ok(PrepareVolumeResult {
            volume_id: volume.volume_id.clone(),
            name: Some(volume.name.clone()),
            volume_name: Some(volume_name),
            state: "absent".into(),
            safe: true,
            evidence: Some("docker volume absent".into()),
        });
    };
    if let Some(error) = volume_shape_error(&info, request, &volume.volume_id) {
        return Err((E_TARGET_VOLUME_CONFLICT.into(), error));
    }
    probe_existing_volume(docker, request, volume, &volume_name, helper_config).await
}

/// Execute one prepare request. Pulls are forced through the registry even
/// when a local image exists: success is evidence that this tenant authority
/// can read the exact immutable digest, not merely that some image is cached.
pub async fn run<D: DockerApi>(
    docker: &mut D,
    inputs: &Inputs,
    request: &PrepareRequest,
    standalone_dir: &Path,
    helper_config: &volume_restore::HelperConfig,
) -> Result<PrepareSuccess, (String, String)> {
    if request.deadline_unix_ms <= unix_ms() {
        return Err((E_TIMEOUT.into(), "request deadline passed".into()));
    }
    request
        .validate()
        .map_err(|error| (E_INVALID.into(), error))?;
    let reference = digest_reference(&request.image, &request.image_digest)
        .map_err(|error| (E_INVALID.into(), error))?;
    let auth = match request.image_credential_ref.as_deref() {
        Some(credential_ref) => Some(
            inputs
                .registry_auth(&request.tenant, credential_ref, &reference)
                .map_err(|error| (E_REGISTRY_CREDENTIAL.into(), error))?,
        ),
        None => None,
    };
    docker
        .pull_image(&reference, auth.as_deref())
        .await
        .map_err(|error| (E_IMAGE_PULL.into(), format!("image pull failed: {error}")))?;

    // Stop at the first unsafe target. FAILED cell-op acks carry only the
    // stable error, so probing later volumes cannot add control-plane
    // evidence; fail-fast avoids pointless helper work on an already
    // unsuccessful preparation.
    let mut volumes = Vec::with_capacity(request.volumes.len());
    for volume in &request.volumes {
        volumes.push(probe_volume(docker, request, volume, helper_config).await?);
    }
    let recipient = identity_for_request(standalone_dir, request)?;
    let image_digest = normalize_digest(&request.image_digest)
        .ok_or_else(|| (E_INVALID.into(), "invalid imageDigest".to_string()))?;
    Ok(PrepareSuccess {
        image_digest,
        recipient_public_key: recipient,
        volumes,
    })
}

pub fn done_result(
    request: &PrepareRequest,
    success: &PrepareSuccess,
    duration_ms: u64,
) -> PrepareResult {
    PrepareResult {
        op_id: request.op_id.clone(),
        status: "DONE".into(),
        migration_id: Some(request.migration_id.clone()),
        container_id: Some(request.container_id.clone()),
        image_digest: Some(success.image_digest.clone()),
        image_pulled: Some(true),
        ready: Some(true),
        recipient_public_key: Some(success.recipient_public_key.clone()),
        volumes: Some(success.volumes.clone()),
        duration_ms,
        code: None,
        message: None,
    }
}

fn assignment_stopped(
    assignment: Option<&Assignment>,
    tenant: &str,
    container: &str,
) -> Option<bool> {
    assignment?
        .tenants
        .iter()
        .find(|t| t.tenant_id == tenant)?
        .standalone_containers
        .iter()
        .find(|spec| spec.container_id == container)
        .map(|spec| spec.stopped)
}

/// Exact key lifecycle cleanup plus the bounded orphan fallback:
///
/// - a successful cutover makes the target container non-stopped in the
///   assignment, so no future restore can need the migration key;
/// - if the shadow assignment appeared and then disappeared, rollback or
///   deletion ended the migration;
/// - a key whose migration never reaches the target is bounded by
///   [`ORPHAN_KEY_TTL`].
///
/// Active op ids are exempt so cleanup can never race an in-flight prepare.
pub fn sweep_keys(
    standalone_dir: &Path,
    assignment: Option<&Assignment>,
    active_ops: &BTreeSet<String>,
) -> usize {
    let keys = key_dir(standalone_dir);
    let Ok(entries) = std::fs::read_dir(&keys) else {
        return 0;
    };
    let mut removed = 0;
    let now = unix_ms();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let path = entry.path();
        if !name.ends_with(".json") {
            if valid_recipient(&name) && !metadata_path(&keys, &name).exists() {
                let old_enough = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .is_some_and(|age| now.saturating_sub(age.as_millis() as u64) >= 60_000);
                if old_enough && std::fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
            continue;
        }
        let Some(recipient) = name.strip_suffix(".json") else {
            continue;
        };
        let metadata = match read_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                tracing::warn!(%error, "removing invalid migration key metadata");
                remove_key_material(&keys, recipient);
                removed += 1;
                continue;
            }
        };
        if active_ops.contains(&metadata.op_id) {
            continue;
        }
        if !secret_path(&keys, recipient).is_file() {
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
            continue;
        }
        let stopped = assignment_stopped(assignment, &metadata.tenant, &metadata.container_id);
        let mut delete = assignment.is_some()
            && (stopped == Some(false) || (stopped.is_none() && metadata.saw_target_assignment));
        if !delete && stopped == Some(true) && !metadata.saw_target_assignment {
            let mut updated = metadata.clone();
            updated.saw_target_assignment = true;
            let _ = write_metadata(&keys, &updated);
        }
        if !delete {
            let age_ms = now.saturating_sub(metadata.created_unix_ms);
            delete = age_ms >= ORPHAN_KEY_TTL.as_millis() as u64;
        }
        if delete {
            remove_key_material(&keys, recipient);
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> String {
        "a".repeat(64)
    }

    #[test]
    fn digest_reference_never_pulls_a_tag() {
        let digest = digest();
        assert_eq!(
            digest_reference("ghcr.io/acme/api:1.2.3", &digest).unwrap(),
            format!("ghcr.io/acme/api@sha256:{digest}")
        );
        assert_eq!(
            digest_reference(&format!("ghcr.io/acme/api@sha256:{digest}"), &digest).unwrap(),
            format!("ghcr.io/acme/api@sha256:{digest}")
        );
        assert_eq!(
            digest_reference("registry:5000/acme/api:dev", &digest).unwrap(),
            format!("registry:5000/acme/api@sha256:{digest}")
        );
        assert!(digest_reference("ghcr.io/acme/api:1.2.3", &"b".repeat(64)).is_ok());
        assert!(digest_reference(
            &format!("ghcr.io/acme/api@sha256:{}", "b".repeat(64)),
            &digest
        )
        .is_err());
        assert!(digest_reference("ghcr.io/acme/api", "not-a-digest").is_err());
    }

    #[test]
    fn request_validation_rejects_duplicate_volumes() {
        let deadline = unix_ms() + 60_000;
        let volume = PrepareVolume {
            volume_id: "vol_1".into(),
            name: "data".into(),
        };
        let mut request = PrepareRequest {
            op_id: "op_1".into(),
            migration_id: "mig_1".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            image: "ghcr.io/acme/api:1".into(),
            image_digest: digest(),
            image_credential_ref: None,
            volumes: vec![volume.clone(), volume],
            deadline_unix_ms: deadline,
        };
        assert!(request.validate().is_err());
        request.volumes.truncate(1);
        assert!(request.validate().is_ok());
    }

    #[test]
    fn credential_ref_uses_the_control_plane_identifier_charset() {
        assert!(valid_credential_ref("registry:production"));
        assert!(valid_credential_ref("registry.prod"));
        assert!(!valid_credential_ref("registry/production"));
    }

    #[test]
    fn request_identities_use_the_control_plane_identifier_charset() {
        let mut request = PrepareRequest {
            op_id: "op_1".into(),
            migration_id: "mig:1".into(),
            tenant: "team:v1".into(),
            container_id: "ctr:v1".into(),
            image: "ghcr.io/acme/api:1".into(),
            image_digest: digest(),
            image_credential_ref: None,
            volumes: vec![PrepareVolume {
                volume_id: "vol:1".into(),
                name: "data".into(),
            }],
            deadline_unix_ms: unix_ms() + 60_000,
        };
        assert!(request.validate().is_ok());
        request.tenant = "..".into();
        assert!(request.validate().is_err());
    }

    #[test]
    fn error_codes_match_cell_contract() {
        let definition: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contract/definitions/runtime-cell-op-container-migration-prepare-error-codes.v1.json"
        ))
        .unwrap();
        let contracted: BTreeSet<String> = definition["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| case["input"].as_str().unwrap().to_string())
            .collect();
        let implemented: BTreeSet<String> = [
            E_INVALID,
            E_TIMEOUT,
            E_IO,
            E_RUNNER,
            E_REGISTRY_CREDENTIAL,
            E_IMAGE_PULL,
            E_TARGET_VOLUME_NON_EMPTY,
            E_TARGET_VOLUME_CONFLICT,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(implemented, contracted);
    }

    #[test]
    fn orphan_key_sweep_is_bounded_without_assignment_evidence() {
        let root = tempfile::tempdir().unwrap();
        #[allow(deprecated)]
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let keys = key_dir(root.path());
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(secret_path(&keys, &recipient), b"secret").unwrap();
        let metadata = KeyMetadata {
            version: 1,
            migration_id: "mig_old".into(),
            op_id: "op_old".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            recipient_public_key: recipient.clone(),
            volume_ids: vec![],
            created_unix_ms: unix_ms().saturating_sub(ORPHAN_KEY_TTL.as_millis() as u64 + 1),
            saw_target_assignment: false,
        };
        write_metadata(&keys, &metadata).unwrap();
        assert_eq!(sweep_keys(root.path(), None, &BTreeSet::new()), 1);
        assert!(!secret_path(&keys, &recipient).exists());
        assert!(!metadata_path(&keys, &recipient).exists());
    }

    #[test]
    fn migration_key_metadata_accepts_the_control_plane_identifier_charset() {
        let root = tempfile::tempdir().unwrap();
        #[allow(deprecated)]
        let identity = age::x25519::Identity::generate();
        let keys = key_dir(root.path());
        std::fs::create_dir_all(&keys).unwrap();
        let metadata = KeyMetadata {
            version: 1,
            migration_id: "mig:1".into(),
            op_id: "op_1".into(),
            tenant: "team:v1".into(),
            container_id: "ctr:v1".into(),
            recipient_public_key: identity.to_public().to_string(),
            volume_ids: vec!["vol:1".into()],
            created_unix_ms: unix_ms(),
            saw_target_assignment: false,
        };
        write_metadata(&keys, &metadata).unwrap();
        assert_eq!(
            read_metadata(&metadata_path(&keys, &metadata.recipient_public_key)).unwrap(),
            metadata
        );
    }

    #[test]
    fn ephemeral_identity_scope_is_bound_to_migration_metadata() {
        let root = tempfile::tempdir().unwrap();
        let request = PrepareRequest {
            op_id: "op_scope".into(),
            migration_id: "mig_1".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            image: "ghcr.io/acme/api:1".into(),
            image_digest: digest(),
            image_credential_ref: None,
            volumes: vec![PrepareVolume {
                volume_id: "vol_1".into(),
                name: "data".into(),
            }],
            deadline_unix_ms: unix_ms() + 60_000,
        };
        let recipient = identity_for_request(root.path(), &request).unwrap();
        assert!(ephemeral_identity_scoped(
            root.path(),
            &recipient,
            "t1",
            "c1",
            "vol_1"
        ));
        for (tenant, container, volume) in [
            ("other", "c1", "vol_1"),
            ("t1", "other", "vol_1"),
            ("t1", "c1", "vol_2"),
        ] {
            assert!(
                !ephemeral_identity_scoped(root.path(), &recipient, tenant, container, volume),
                "migration identity escaped its metadata scope"
            );
        }
    }

    #[test]
    fn identity_is_reused_for_same_op_and_superseded_by_new_op() {
        let root = tempfile::tempdir().unwrap();
        let mut request = PrepareRequest {
            op_id: "op_1".into(),
            migration_id: "mig_1".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            image: "ghcr.io/acme/api:1".into(),
            image_digest: digest(),
            image_credential_ref: None,
            volumes: vec![],
            deadline_unix_ms: unix_ms() + 60_000,
        };
        let first = identity_for_request(root.path(), &request).unwrap();
        assert_eq!(identity_for_request(root.path(), &request).unwrap(), first);
        assert!(ephemeral_identity_exists(root.path(), &first));
        request.op_id = "op_2".into();
        let second = identity_for_request(root.path(), &request).unwrap();
        assert_ne!(first, second);
        assert!(!ephemeral_identity_exists(root.path(), &first));
        assert!(ephemeral_identity_exists(root.path(), &second));
        assert!(load_ephemeral_identity(root.path(), &second)
            .unwrap()
            .is_some());
    }
}
