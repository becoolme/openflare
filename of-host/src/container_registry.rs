//! Host-only container registry credential artifact consumption.
//!
//! The cell-controller artifact is a distribution document keyed by
//! `credentialRef` and intentionally carries authorization metadata
//! (`tenantId`, `repositoryPrefix` and `credentialRevision`) in addition to
//! the runtime secret. of-host uses that metadata to decide whether signed
//! provenance may authorize a credential for one exact immutable image
//! reference on behalf of its owning tenant, then
//! writes only the narrower agent runtime shape into the supervisor's
//! dedicated credential directory. Password material never appears in Debug
//! output, error text, descriptors, logs, or tenant-facing configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use of_config::SecretValue;
use serde::Deserialize;

pub const CONTAINER_REGISTRY_CREDENTIAL_SCHEMA: &str = "of-container-registry-credential/v1";
const MAX_ARTIFACT_BYTES: u64 = 256 * 1024;
const MAX_CREDENTIALS: usize = 64;

#[derive(Clone)]
pub struct ContainerRegistryCredential {
    /// Owning tenant. `None` is accepted only as a rolling-upgrade wire shape;
    /// authorization refuses it because a cell-global credential is not a
    /// tenant capability.
    tenant_id: Option<String>,
    pub registry: String,
    pub username: String,
    password: SecretValue,
    pub repository_prefix: String,
    pub credential_revision: u64,
}

impl std::fmt::Debug for ContainerRegistryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerRegistryCredential")
            .field("tenant_id", &self.tenant_id)
            .field("registry", &self.registry)
            .field("username", &self.username)
            .field("password", &"***")
            .field("repository_prefix", &self.repository_prefix)
            .field("credential_revision", &self.credential_revision)
            .finish()
    }
}

impl ContainerRegistryCredential {
    fn runtime_json(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&serde_json::json!({
            "schema": CONTAINER_REGISTRY_CREDENTIAL_SCHEMA,
            "registry": self.registry,
            "username": self.username,
            "password": self.password.expose(),
        }))
        .map_err(|_| "container registry credential runtime encode failed".to_string())
    }
}

#[derive(Clone, Debug, Default)]
pub struct ContainerRegistryCredentials {
    credentials: BTreeMap<String, ContainerRegistryCredential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactWire {
    credentials: BTreeMap<String, CredentialWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialWire {
    schema: String,
    #[serde(default)]
    tenant_id: Option<String>,
    registry: String,
    username: String,
    password: String,
    repository_prefix: String,
    credential_revision: u64,
}

fn valid_container_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':'))
}

pub fn valid_container_credential_ref(value: &str) -> bool {
    valid_container_identifier(value)
}

impl ContainerRegistryCredentials {
    /// Load and validate the cell-controller artifact. Every load re-checks
    /// ownership, mode and size so a permission regression fails closed rather
    /// than continuing to distribute a stale trusted generation.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|_| "container registry credential artifact unreadable".to_string())?;
        if !meta.is_file() {
            return Err("container registry credential artifact is not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid(2) has no preconditions and cannot fail.
            if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o600 {
                return Err(
                    "container registry credential artifact must be owner-only 0600".into(),
                );
            }
        }
        if meta.len() > MAX_ARTIFACT_BYTES {
            return Err("container registry credential artifact too large".into());
        }
        let bytes = std::fs::read(path)
            .map_err(|_| "container registry credential artifact unreadable".to_string())?;
        let wire: ArtifactWire = serde_json::from_slice(&bytes)
            .map_err(|_| "container registry credential artifact parse failed".to_string())?;
        if wire.credentials.len() > MAX_CREDENTIALS {
            return Err("too many container registry credentials".into());
        }
        let mut credentials = BTreeMap::new();
        for (credential_ref, credential) in wire.credentials {
            if !valid_container_credential_ref(&credential_ref) {
                return Err("container registry credential ref invalid".into());
            }
            if credential.schema != CONTAINER_REGISTRY_CREDENTIAL_SCHEMA {
                return Err("container registry credential schema mismatch".into());
            }
            if credential
                .tenant_id
                .as_deref()
                .is_some_and(|tenant| !valid_container_identifier(tenant))
            {
                return Err("container registry credential tenant invalid".into());
            }
            for (value, max) in [
                (&credential.registry, 253usize),
                (&credential.username, 256usize),
                (&credential.password, 1024usize),
                (&credential.repository_prefix, 256usize),
            ] {
                if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
                    return Err("container registry credential field outside bounds".into());
                }
            }
            if credential.registry.contains('/')
                || credential.registry.contains("://")
                || credential.registry.chars().any(char::is_whitespace)
            {
                return Err("container registry credential registry invalid".into());
            }
            if !credential.repository_prefix.ends_with('/') {
                return Err("container registry credential repository prefix must end at a namespace boundary".into());
            }
            credentials.insert(
                credential_ref,
                ContainerRegistryCredential {
                    tenant_id: credential.tenant_id,
                    registry: credential.registry,
                    username: credential.username,
                    password: SecretValue::new(credential.password),
                    repository_prefix: credential.repository_prefix,
                    credential_revision: credential.credential_revision,
                },
            );
        }
        Ok(Self { credentials })
    }

    pub fn get(&self, credential_ref: &str) -> Option<&ContainerRegistryCredential> {
        self.credentials.get(credential_ref)
    }

    /// Validate that `credential_ref` may prepare exactly this signed image
    /// reference for `tenant_id`. The registry comparison uses the same
    /// Docker-normalized identity helper as the agent; the repository-prefix
    /// check is additional host-side blast-radius scoping and is not a
    /// substitute for the signed provenance field.
    pub fn authorize_reference(
        &self,
        tenant_id: &str,
        credential_ref: &str,
        reference: &str,
    ) -> Result<(), String> {
        if !valid_container_identifier(tenant_id) || !valid_container_credential_ref(credential_ref)
        {
            return Err("signed container credential tenant/ref invalid".into());
        }
        let credential = self
            .get(credential_ref)
            .ok_or_else(|| "signed container credential ref missing from artifact".to_string())?;
        if credential.tenant_id.as_deref() != Some(tenant_id) {
            return Err("container registry credential tenant scope mismatch".into());
        }
        let Some((identity, _digest)) = of_config::normalized_image_identity(reference) else {
            return Err("signed credential-scoped image reference invalid".into());
        };
        let Some((registry, repository)) = identity.split_once('/') else {
            return Err("signed credential-scoped image reference invalid".into());
        };
        if registry != credential.registry {
            return Err("container registry credential registry scope mismatch".into());
        }
        if !repository.starts_with(&credential.repository_prefix) {
            return Err("container registry credential repository scope mismatch".into());
        }
        Ok(())
    }

    fn runtime_json(&self, credential_ref: &str) -> Result<Vec<u8>, String> {
        self.get(credential_ref)
            .ok_or_else(|| "signed container credential ref missing from artifact".to_string())?
            .runtime_json()
    }
}

/// Write the current required runtime credential files before descriptor
/// updates. Files are keyed by `segment_encode(credentialRef)`, owner-only
/// 0600, and contain only the agent-facing schema — distribution metadata
/// remains in the source artifact.
pub fn write_runtime_credentials(
    dir: &Path,
    credentials: &ContainerRegistryCredentials,
    required_refs: &BTreeSet<String>,
) -> io::Result<()> {
    of_securefs::ensure_secure_dir(dir)?;
    for credential_ref in required_refs {
        if !valid_container_credential_ref(credential_ref) {
            return Err(io::Error::other("signed container credential ref invalid"));
        }
        let bytes = credentials
            .runtime_json(credential_ref)
            .map_err(io::Error::other)?;
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(io::Error::other(
                "container registry credential runtime file outside bounded size",
            ));
        }
        // Rotation changes the bytes and rewrites; an unchanged tick
        // skips the fsync pair.
        of_securefs::atomic_write_if_changed(
            &dir.join(of_securefs::segment_encode(credential_ref)),
            &bytes,
            0o600,
        )?;
    }
    Ok(())
}

/// Remove credential files that are no longer required by the adopted signed
/// state. This runs only after descriptor writes succeed; on provisioning
/// failure the previous files remain so the previous generation can continue
/// preparing/restarting against the old authority boundary.
pub fn prune_runtime_credentials(dir: &Path, required_refs: &BTreeSet<String>) -> io::Result<()> {
    of_securefs::validate_secure_dir(dir)?;
    let wanted: BTreeSet<String> = required_refs
        .iter()
        .map(|credential_ref| of_securefs::segment_encode(credential_ref))
        .collect();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if wanted.contains(&name) {
            continue;
        }
        // The directory is dedicated to credentialRef-keyed files. Foreign
        // names are left as operational evidence; decodable stale refs are
        // removed so revoked authority cannot be reused by a future descriptor.
        if of_securefs::segment_decode(&name).is_some() {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(name: &str) -> of_securefs::ShortRoot {
        of_securefs::ShortRoot::new(name).unwrap()
    }

    fn write_artifact(path: &Path, password: &str) {
        let body = serde_json::json!({
            "credentials": {
                "platform-runtime-images": {
                    "schema": CONTAINER_REGISTRY_CREDENTIAL_SCHEMA,
                    "tenantId": "tenant:alpha",
                    "registry": "ghcr.io",
                    "username": "builder",
                    "password": password,
                    "repositoryPrefix": "vibeploy/of-containers/",
                    "credentialRevision": 7,
                }
            }
        });
        of_securefs::atomic_write(path, serde_json::to_vec(&body).unwrap().as_slice(), 0o600)
            .unwrap();
    }

    fn reference(repo: &str) -> String {
        format!("ghcr.io/{repo}@sha256:{}", "a".repeat(64))
    }

    #[test]
    fn artifact_load_validates_scope_and_redacts_secret() {
        let root = root("of-creg-load");
        let path = root.path().join("credentials.json");
        write_artifact(&path, "registry-secret");
        let credentials = ContainerRegistryCredentials::load(&path).unwrap();
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("registry-secret"));
        credentials
            .authorize_reference(
                "tenant:alpha",
                "platform-runtime-images",
                &reference("vibeploy/of-containers/worker/source"),
            )
            .unwrap();
        for repo in [
            "other/of-containers/worker/source",
            "vibeploy/of-containers-evil/worker/source",
        ] {
            assert!(credentials
                .authorize_reference("tenant:alpha", "platform-runtime-images", &reference(repo))
                .is_err());
        }
        assert!(credentials
            .authorize_reference(
                "tenant:alpha",
                "missing",
                &reference("vibeploy/of-containers/worker/source")
            )
            .is_err());
        assert!(credentials
            .authorize_reference(
                "tenant:beta",
                "platform-runtime-images",
                &reference("vibeploy/of-containers/worker/source")
            )
            .is_err());
    }

    #[test]
    fn credential_without_ownership_evidence_cannot_authorize() {
        let root = root("of-creg-unowned");
        let path = root.path().join("credentials.json");
        let body = serde_json::json!({
            "credentials": {
                "platform-runtime-images": {
                    "schema": CONTAINER_REGISTRY_CREDENTIAL_SCHEMA,
                    "registry": "ghcr.io",
                    "username": "builder",
                    "password": "registry-secret",
                    "repositoryPrefix": "vibeploy/of-containers/",
                    "credentialRevision": 7,
                }
            }
        });
        of_securefs::atomic_write(&path, serde_json::to_vec(&body).unwrap().as_slice(), 0o600)
            .unwrap();
        let credentials = ContainerRegistryCredentials::load(&path).unwrap();
        let error = credentials
            .authorize_reference(
                "tenant:alpha",
                "platform-runtime-images",
                &reference("vibeploy/of-containers/worker/source"),
            )
            .unwrap_err();
        assert!(error.contains("tenant scope"), "{error}");
        assert!(!error.contains("registry-secret"), "{error}");
    }

    #[test]
    fn runtime_files_are_narrow_atomic_and_pruned() {
        let root = root("of-creg-sync");
        let artifact_path = root.path().join("credentials.json");
        write_artifact(&artifact_path, "registry-secret");
        let credentials = ContainerRegistryCredentials::load(&artifact_path).unwrap();
        let dir = root.path().join("runtime");
        let mut required = BTreeSet::from(["platform-runtime-images".to_string()]);
        write_runtime_credentials(&dir, &credentials, &required).unwrap();
        let file = dir.join(of_securefs::segment_encode("platform-runtime-images"));
        let body = std::fs::read_to_string(&file).unwrap();
        assert!(body.contains("registry-secret"));
        assert!(!body.contains("repositoryPrefix"));
        assert!(!body.contains("credentialRevision"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        }

        required.clear();
        prune_runtime_credentials(&dir, &required).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn malformed_artifacts_fail_closed() {
        let root = root("of-creg-bad");
        let path = root.path().join("credentials.json");
        of_securefs::atomic_write(&path, br#"{"credentials":{"bad/ref":{}}}"#, 0o600).unwrap();
        assert!(ContainerRegistryCredentials::load(&path).is_err());
        of_securefs::atomic_write(
            &path,
            br#"{"credentials":{"platform-runtime-images":{"schema":"of-container-registry-credential/v1","registry":"ghcr.io","username":"u","password":"p","repositoryPrefix":"x/","credentialRevision":1,"extra":true}}}"#,
            0o600,
        )
        .unwrap();
        assert!(ContainerRegistryCredentials::load(&path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o644);
            std::fs::set_permissions(&path, permissions).unwrap();
            assert!(ContainerRegistryCredentials::load(&path).is_err());
        }
    }
}
