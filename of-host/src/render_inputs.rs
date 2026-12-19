//! T17/F1: hot-reloadable render inputs (vars + tenant secrets).
//!
//! Before T17 the capnp assembler read `varsFile`/`secretsFile` once at
//! process start — a rotated secret or a re-deployed var only took
//! effect after a host restart, and nothing in `readyz` could tell.
//! Now the [`RenderInputsProvider`] is consulted on every converge;
//! the loaded values flow into BOTH the render params and the
//! `spec_fingerprint`, so a change is a new expected spec (old
//! generation keeps serving until the new one is actually loaded —
//! "received ≠ loaded" stays false).
//!
//! The provider is the single typed boundary: platform mode points it
//! at the control-plane-rendered files, standalone mode at the
//! `of-local`-maintained files — same shape
//! `{tenantId: {varRef: value}}` / `{tenantId: {secretRef: value}}`,
//! same fail-closed checks.

use of_config::SecretValue;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::PathBuf;

/// Render inputs resolved per converge tick.
#[derive(Clone, Debug, Default)]
pub struct RenderInputs {
    /// `tenantId → varRef → plaintext` (non-secret — appears in config
    /// text). Tenant-scoped like `secrets`: a flat map let one tenant's
    /// binding resolve another tenant's varRef.
    pub vars: BTreeMap<String, BTreeMap<String, String>>,
    /// `tenantId → secretRef → value` (env-only, T13/M6 namespacing).
    pub secrets: BTreeMap<String, BTreeMap<String, SecretValue>>,
}

/// Load failures — constant names only (paths/values never logged).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RenderInputsError {
    /// File missing or unreadable.
    #[error("render inputs unreadable")]
    Io,
    /// File exists but is not `0600` owner-only.
    #[error("render inputs file permissions insecure")]
    Permissions,
    /// JSON shape/type mismatch.
    #[error("render inputs parse failed")]
    Parse,
    /// File exceeds the size cap.
    #[error("render inputs too large")]
    TooLarge,
}

/// Typed provider for hot-render inputs. `load` is called ONCE per
/// converge: the converger freezes that snapshot and uses it for every
/// tenant's fingerprint and any assembly in the same tick. Outside
/// converge (actor retry-reassembly) `load` is called again, so a
/// rotated secret is picked up without a restart. Implementations must
/// return the freshest committed state each call.
pub trait RenderInputsProvider: Send + Sync + Debug {
    /// Freshly load vars + secrets; any failure fails closed.
    fn load(&self) -> Result<RenderInputs, RenderInputsError>;
}

/// Absolute ceiling per input file — bounds JSON parse work.
const MAX_INPUT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// File-backed provider used by BOTH modes: platform renders these
/// files from the control plane; `of-local` writes them from local
/// state. Every `load` re-verifies `0600` + size before parsing — a
/// `chmod` regression between converges fails closed, never silently
/// keeps serving stale secrets.
#[derive(Debug)]
pub struct FileRenderInputs {
    vars_file: Option<PathBuf>,
    secrets_file: Option<PathBuf>,
    /// T19b/B4: single combined file `{"vars":{...},"secrets":{...}}`
    /// — the platform cell-controller's atomic write target. One file
    /// is the only shape where `load` can never observe a mixed
    /// vars/secrets generation.
    combined_file: Option<PathBuf>,
}

impl FileRenderInputs {
    /// `None` for a file means "no such inputs" — an absent config
    /// never fails, a configured-but-broken file always does.
    pub fn new(vars_file: Option<PathBuf>, secrets_file: Option<PathBuf>) -> Self {
        Self {
            vars_file,
            secrets_file,
            combined_file: None,
        }
    }

    /// Combined-file mode (platform cells). Takes precedence in
    /// `render_inputs_provider` when `renderInputsFile` is configured.
    pub fn new_combined(path: PathBuf) -> Self {
        Self {
            vars_file: None,
            secrets_file: None,
            combined_file: Some(path),
        }
    }
}

fn read_secure_json(path: &PathBuf) -> Result<serde_json::Value, RenderInputsError> {
    use std::io::Read as _;
    // Open ONCE and take metadata + the bounded read from the same
    // handle: stat-then-reopen-by-path raced the writer's atomic
    // rename, so a replacement landing between the checks and the read
    // was read unbounded (wrong mode / far over the cap).
    let mut file = std::fs::File::open(path).map_err(|_| RenderInputsError::Io)?;
    let meta = file.metadata().map_err(|_| RenderInputsError::Io)?;
    if !meta.is_file() {
        return Err(RenderInputsError::Io);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o777 != 0o600 {
            return Err(RenderInputsError::Permissions);
        }
    }
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err(RenderInputsError::TooLarge);
    }
    // One byte past the cap distinguishes "exactly at the cap" from
    // "file grew after the metadata check" without buffering more.
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(MAX_INPUT_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| RenderInputsError::Io)?;
    if raw.len() as u64 > MAX_INPUT_FILE_BYTES {
        return Err(RenderInputsError::TooLarge);
    }
    serde_json::from_slice(&raw).map_err(|_| RenderInputsError::Parse)
}

impl RenderInputsProvider for FileRenderInputs {
    fn load(&self) -> Result<RenderInputs, RenderInputsError> {
        if let Some(path) = &self.combined_file {
            let doc: serde_json::Value = read_secure_json(path)?;
            let vars: BTreeMap<String, BTreeMap<String, String>> =
                serde_json::from_value(doc["vars"].clone())
                    .map_err(|_| RenderInputsError::Parse)?;
            let raw: BTreeMap<String, BTreeMap<String, String>> =
                serde_json::from_value(doc["secrets"].clone())
                    .map_err(|_| RenderInputsError::Parse)?;
            let secrets = raw
                .into_iter()
                .map(|(t, m)| {
                    (
                        t,
                        m.into_iter()
                            .map(|(k, v)| (k, SecretValue::new(v)))
                            .collect(),
                    )
                })
                .collect();
            return Ok(RenderInputs { vars, secrets });
        }
        // vars.json is tenant-scoped too (`{tenantId: {varRef: value}}`,
        // same shape as the combined file's "vars") — the standalone
        // writer wraps its single-tenant union itself.
        let vars: BTreeMap<String, BTreeMap<String, String>> = match &self.vars_file {
            None => BTreeMap::new(),
            Some(path) => serde_json::from_value(read_secure_json(path)?)
                .map_err(|_| RenderInputsError::Parse)?,
        };
        let secrets: BTreeMap<String, BTreeMap<String, SecretValue>> = match &self.secrets_file {
            None => BTreeMap::new(),
            Some(path) => {
                let raw: BTreeMap<String, BTreeMap<String, String>> =
                    serde_json::from_value(read_secure_json(path)?)
                        .map_err(|_| RenderInputsError::Parse)?;
                raw.into_iter()
                    .map(|(t, m)| {
                        (
                            t,
                            m.into_iter()
                                .map(|(k, v)| (k, SecretValue::new(v)))
                                .collect(),
                        )
                    })
                    .collect()
            }
        };
        Ok(RenderInputs { vars, secrets })
    }
}

/// Fingerprint material for loaded inputs — mixed into the assembler's
/// params fingerprint so ANY value change produces a new expected spec.
/// Secret values enter only via a keyed hash (`pepper`): the digest
/// changes with the value but can never reveal it.
pub fn inputs_material(inputs: &RenderInputs, pepper: &[u8; 32], material: &mut Vec<u8>) {
    inputs_material_for(inputs, None, pepper, material)
}

/// Same material as [`inputs_material`], optionally restricted to one
/// tenant. The converge loads the union ONCE and fingerprints each
/// tenant from that shared snapshot — filtering here costs a map walk
/// instead of cloning and dropping every other tenant's entries.
pub fn inputs_material_for(
    inputs: &RenderInputs,
    tenant_id: Option<&str>,
    pepper: &[u8; 32],
    material: &mut Vec<u8>,
) {
    use sha2::Digest;
    let wanted = |t: &String| tenant_id.is_none_or(|id| id == t);
    for (t, map) in inputs.vars.iter().filter(|(t, _)| wanted(t)) {
        for (k, v) in map {
            material.push(0);
            material.extend_from_slice(t.as_bytes());
            material.push(0);
            material.extend_from_slice(k.as_bytes());
            material.push(0);
            material.extend_from_slice(v.as_bytes());
        }
    }
    for (t, map) in inputs.secrets.iter().filter(|(t, _)| wanted(t)) {
        for (k, v) in map {
            let mut h = sha2::Sha256::new();
            h.update(pepper);
            h.update(t.as_bytes());
            h.update([0]);
            h.update(k.as_bytes());
            h.update([0]);
            h.update(v.expose().as_bytes());
            material.push(1);
            material.extend_from_slice(&h.finalize());
        }
    }
}

/// One tenant's slice of a loaded union, in the same shape
/// `of_config` expects. Rendering only ever resolves refs inside the
/// owning tenant's maps, so carrying the other tenants there would
/// only re-validate (and clone) the whole file per assemble.
pub fn tenant_render_inputs(inputs: &RenderInputs, tenant_id: &str) -> RenderInputs {
    RenderInputs {
        vars: inputs
            .vars
            .get(tenant_id)
            .cloned()
            .map(|map| (tenant_id.to_string(), map))
            .into_iter()
            .collect(),
        secrets: inputs
            .secrets
            .get(tenant_id)
            .cloned()
            .map(|map| (tenant_id.to_string(), map))
            .into_iter()
            .collect(),
    }
}

/// Convenience for tests/standalone: static inputs baked at startup
/// (used where hot reload is deliberately not wanted).
#[derive(Debug)]
pub struct StaticRenderInputs(pub RenderInputs);

impl RenderInputsProvider for StaticRenderInputs {
    fn load(&self) -> Result<RenderInputs, RenderInputsError> {
        Ok(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn write_file(path: &std::path::Path, bytes: &[u8], mode: u32) {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        let mut f = opts.open(path).unwrap();
        f.write_all(bytes).unwrap();
    }

    #[test]
    fn combined_file_loads_at_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inputs.json");
        write_file(
            &path,
            br#"{"vars":{"t":{"A":"1"}},"secrets":{"t":{"S":"x"}}}"#,
            0o600,
        );
        let provider = FileRenderInputs::new_combined(path);
        let loaded = provider.load().unwrap();
        assert_eq!(loaded.vars["t"]["A"], "1");
        assert_eq!(loaded.secrets["t"]["S"].expose(), "x");
    }

    #[cfg(unix)]
    #[test]
    fn insecure_permissions_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inputs.json");
        write_file(&path, br#"{"vars":{},"secrets":{}}"#, 0o644);
        // The create mode applies only on creation; chmod is explicit
        // so a pre-existing file cannot mask the check.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let provider = FileRenderInputs::new_combined(path);
        assert!(matches!(
            provider.load(),
            Err(RenderInputsError::Permissions)
        ));
    }

    #[test]
    fn oversize_file_is_rejected_without_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inputs.json");
        // One byte past the cap, otherwise valid JSON padding.
        let mut bytes = br#"{"vars":{},"secrets":{},"pad":""#.to_vec();
        bytes.resize((MAX_INPUT_FILE_BYTES + 1) as usize - 2, b'a');
        bytes.extend_from_slice(b"\"}");
        assert_eq!(bytes.len() as u64, MAX_INPUT_FILE_BYTES + 1);
        write_file(&path, &bytes, 0o600);
        let provider = FileRenderInputs::new_combined(path);
        assert!(matches!(provider.load(), Err(RenderInputsError::TooLarge)));
    }
}
