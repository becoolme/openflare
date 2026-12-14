//! Secret values and registry credentials for standalone containers.
//!
//! Both come from cell-controller's render-inputs directory (§8.7: reuse
//! the of-host and agent secret file conventions):
//!
//! - `render-inputs.json` → `{ "vars": {tenant: {..}}, "secrets": {tenant:
//!   {secretRef: value}} }`. Container secrets use refs
//!   `ctrsec:<containerId>:<NAME>` (validated in [`super::model`]).
//! - `container-registry-credentials.json` → `{ "credentials": {ref: {schema,
//!   tenantId, registry, username, password, repositoryPrefix,
//!   credentialRevision}} }`, the same artifact of-host authorizes
//!   worker-container pulls with. The runner applies the tenant, registry and
//!   repository-prefix scope checks before handing a credential to Docker.
//!   A legacy entry without `tenantId` is never usable: absence of ownership
//!   evidence fails closed instead of falling back to a cell-global credential.
//!
//! Both files must be regular files with no group/other permission bits.
//! Values are never formatted into logs (no `Debug` on value-carrying types).

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use base64::Engine as _;
use serde::Deserialize;

pub const RENDER_INPUTS_FILE: &str = "render-inputs.json";
pub const REGISTRY_CREDENTIALS_FILE: &str = "container-registry-credentials.json";
pub const REGISTRY_CREDENTIAL_SCHEMA: &str = "of-container-registry-credential/v1";
const MAX_RENDER_INPUTS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REGISTRY_BYTES: u64 = 256 * 1024;

#[derive(Default, Clone)]
pub struct Inputs {
    /// tenant → secretRef → value. `None` tenant entry = tenant unavailable.
    secrets: BTreeMap<String, BTreeMap<String, String>>,
    /// tenant → credentialRef → credential. Ownership is part of the key:
    /// a ref is opaque, never proof that the requesting tenant may use it.
    registry: BTreeMap<String, BTreeMap<String, RegistryCredential>>,
}

#[derive(Clone)]
struct RegistryCredential {
    registry: String,
    username: String,
    password: String,
    repository_prefix: String,
}

#[derive(Deserialize)]
struct RenderInputsWire {
    #[serde(default)]
    secrets: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryArtifactWire {
    credentials: BTreeMap<String, RegistryCredentialWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistryCredentialWire {
    schema: String,
    #[serde(default)]
    tenant_id: Option<String>,
    registry: String,
    username: String,
    password: String,
    repository_prefix: String,
    #[allow(dead_code)]
    credential_revision: u64,
}

fn read_private(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    // O_NONBLOCK: the file type is only checked after `open`, and a
    // blocking open of a FIFO (or some device nodes) at an input path waits
    // for a writer forever, wedging the runner. A non-blocking open returns
    // at once so the `is_file` check below rejects it; it has no effect on
    // reads from a regular file.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("{} unreadable", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|_| format!("{} unreadable", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} must not be group/other accessible",
            path.display()
        ));
    }
    if meta.len() > max {
        return Err(format!("{} exceeds size bound", path.display()));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(max) as usize);
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("{} unreadable", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} exceeds size bound", path.display()));
    }
    Ok(Some(bytes))
}

impl Inputs {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let mut inputs = Inputs::default();
        if let Some(bytes) = read_private(&dir.join(RENDER_INPUTS_FILE), MAX_RENDER_INPUTS_BYTES)? {
            let wire: RenderInputsWire = serde_json::from_slice(&bytes)
                .map_err(|_| "render-inputs.json is not valid JSON".to_string())?;
            inputs.secrets = wire.secrets;
        }
        if let Some(bytes) = read_private(&dir.join(REGISTRY_CREDENTIALS_FILE), MAX_REGISTRY_BYTES)?
        {
            let wire: RegistryArtifactWire = serde_json::from_slice(&bytes)
                .map_err(|_| "registry credential artifact parse failed".to_string())?;
            for (credential_ref, credential) in wire.credentials {
                if !super::model::valid_identifier(&credential_ref) {
                    return Err("registry credential ref invalid".into());
                }
                if credential.schema != REGISTRY_CREDENTIAL_SCHEMA {
                    return Err("registry credential schema mismatch".into());
                }
                if credential
                    .tenant_id
                    .as_deref()
                    .is_some_and(|tenant| !super::model::valid_identifier(tenant))
                {
                    return Err("registry credential tenant invalid".into());
                }
                for (value, max) in [
                    (&credential.registry, 253usize),
                    (&credential.username, 256),
                    (&credential.password, 1024),
                    (&credential.repository_prefix, 256),
                ] {
                    if value.is_empty() || value.len() > max || value.chars().any(char::is_control)
                    {
                        return Err("registry credential field outside bounds".into());
                    }
                }
                if credential.registry.contains('/')
                    || credential.registry.chars().any(char::is_whitespace)
                    || !credential.repository_prefix.ends_with('/')
                {
                    return Err("registry credential registry/prefix invalid".into());
                }
                if let Some(tenant_id) = credential.tenant_id {
                    inputs.registry.entry(tenant_id).or_default().insert(
                        credential_ref,
                        RegistryCredential {
                            registry: credential.registry,
                            username: credential.username,
                            password: credential.password,
                            repository_prefix: credential.repository_prefix,
                        },
                    );
                }
            }
        }
        Ok(inputs)
    }

    #[cfg(test)]
    pub fn with_secret(mut self, tenant: &str, secret_ref: &str, value: &str) -> Self {
        self.secrets
            .entry(tenant.to_string())
            .or_default()
            .insert(secret_ref.to_string(), value.to_string());
        self
    }

    #[cfg(test)]
    pub fn with_registry_credential(
        mut self,
        tenant: &str,
        credential_ref: &str,
        registry: &str,
        repository_prefix: &str,
    ) -> Self {
        self.registry.entry(tenant.to_string()).or_default().insert(
            credential_ref.to_string(),
            RegistryCredential {
                registry: registry.to_string(),
                username: "user".to_string(),
                password: "password".to_string(),
                repository_prefix: repository_prefix.to_string(),
            },
        );
        self
    }

    /// Every secret value of `tenant` (log redaction).
    pub fn tenant_secret_values(&self, tenant: &str) -> Vec<String> {
        self.secrets
            .get(tenant)
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn secret(&self, tenant: &str, secret_ref: &str) -> Option<&str> {
        self.secrets
            .get(tenant)
            .and_then(|map| map.get(secret_ref))
            .map(String::as_str)
    }

    /// Docker `X-Registry-Auth` for `reference`, after checking the
    /// credential's tenant, registry and repository-prefix scope (a tenant
    /// must not borrow a credential to pull another namespace's private image).
    pub fn registry_auth(
        &self,
        tenant_id: &str,
        credential_ref: &str,
        reference: &str,
    ) -> Result<String, String> {
        let credential = self
            .registry
            .get(tenant_id)
            .and_then(|credentials| credentials.get(credential_ref))
            .ok_or_else(|| format!("registry credential {credential_ref} unavailable"))?;
        let (identity, _) = of_config::normalized_image_identity(reference)
            .ok_or_else(|| "credential-scoped image reference invalid".to_string())?;
        let (registry, repository) = identity
            .split_once('/')
            .ok_or_else(|| "credential-scoped image reference invalid".to_string())?;
        if registry != credential.registry {
            return Err("registry credential registry scope mismatch".into());
        }
        if !repository.starts_with(&credential.repository_prefix) {
            return Err("registry credential repository scope mismatch".into());
        }
        let auth = serde_json::json!({
            "username": credential.username,
            "password": credential.password,
            "serveraddress": credential.registry,
        });
        let bytes = serde_json::to_vec(&auth).map_err(|_| "auth encode failed".to_string())?;
        Ok(base64::engine::general_purpose::URL_SAFE.encode(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write(dir: &Path, name: &str, body: &str, mode: u32) {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn loads_secrets_and_scopes_registry_credentials() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            RENDER_INPUTS_FILE,
            r#"{"vars":{},"secrets":{"t1":{"ctrsec:c1:DB":"s3cret"}}}"#,
            0o600,
        );
        write(
            dir.path(),
            REGISTRY_CREDENTIALS_FILE,
            r#"{"credentials":{"reg1":{"schema":"of-container-registry-credential/v1",
            "tenantId":"t1","registry":"ghcr.io","username":"u","password":"p",
            "repositoryPrefix":"acme/","credentialRevision":1},
            "legacy":{"schema":"of-container-registry-credential/v1",
            "registry":"ghcr.io","username":"u","password":"p","repositoryPrefix":"acme/",
            "credentialRevision":1}}}"#,
            0o600,
        );
        let inputs = Inputs::load(dir.path()).unwrap();
        assert_eq!(inputs.secret("t1", "ctrsec:c1:DB"), Some("s3cret"));
        assert_eq!(inputs.secret("t2", "ctrsec:c1:DB"), None);
        let digest = "a".repeat(64);
        assert!(inputs
            .registry_auth("t1", "reg1", &format!("ghcr.io/acme/api@sha256:{digest}"))
            .is_ok());
        assert!(inputs
            .registry_auth("t1", "reg1", &format!("ghcr.io/other/api@sha256:{digest}"))
            .is_err());
        assert!(inputs
            .registry_auth("t1", "reg1", &format!("docker.io/acme/api@sha256:{digest}"))
            .is_err());
        assert!(inputs
            .registry_auth("t2", "reg1", &format!("ghcr.io/acme/api@sha256:{digest}"))
            .is_err());
        assert!(inputs
            .registry_auth("t1", "legacy", &format!("ghcr.io/acme/api@sha256:{digest}"))
            .is_err());
    }

    #[test]
    fn rejects_group_readable_inputs() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), RENDER_INPUTS_FILE, r#"{"secrets":{}}"#, 0o640);
        assert!(Inputs::load(dir.path()).is_err());
    }

    #[test]
    fn missing_files_are_empty() {
        let dir = tempfile::tempdir().unwrap();
        let inputs = Inputs::load(dir.path()).unwrap();
        assert!(inputs.secret("t", "r").is_none());
    }

    #[test]
    fn fifo_input_is_rejected_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RENDER_INPUTS_FILE);
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path for the call's duration.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // A blocking open would wait for a writer forever; bound the probe
        // so a regression fails instead of hanging the test run.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_private(&path, 1024));
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("opening a FIFO input must not block");
        assert!(res.unwrap_err().contains("not a regular file"));
    }

    #[test]
    fn bytes_read_after_metadata_are_still_bounded() {
        // Linux procfs files often report st_size zero even though the opened
        // snapshot yields bytes. That shape reproduces the metadata-then-read
        // race deterministically: the old unbounded read accepted those bytes,
        // while the bounded reader must reject them. The probe is absent on
        // other Unix systems, where this regression is not exercisable.
        let path = Path::new("/proc/self/environ");
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if !meta.file_type().is_file() || meta.mode() & 0o077 != 0 {
            return;
        }
        assert!(read_private(path, 1).is_err());
    }
}
