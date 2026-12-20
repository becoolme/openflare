//! OpenFlare build artifacts for the untrusted-build → trusted-runner handoff.
//!
//! `of build --format openflare-artifact` consumes the exact worker
//! normalization/gather/bundle pipeline used by deploys, then publishes a deterministic directory:
//!
//! ```text
//! manifest.json                    canonical JSON, schema version 1
//! bundle/<runtime-bundle-digest>   canonical of VersionBundle stored document
//! assets/manifests/<sha256>        canonical assets manifest (when declared)
//! assets/objects/<sha256>          deduplicated asset object bytes (when declared)
//! ```
//!
//! Module contents are intentionally carried inside the canonical runtime
//! bundle rather than duplicated as a second copy. `manifest.json` contains
//! their names, types, byte sizes and content sha256 values; a validator can
//! parse the self-verifying bundle and compare that table exactly.
//!
//! No secret values are inputs to this format. `[secrets]` config contributes
//! binding names only; neither standalone secret refs nor values are emitted.
//! Resource references in `deployment.bindings`, queue consumers and tail
//! consumers remain LOGICAL names. For KV/R2/D1 a plain string is the
//! explicit logical target, while the exact `{"autoProvision": true}` object
//! records an omitted wrangler resource identifier. The trusted runner must
//! resolve both shapes with the same control-plane translation rules used by
//! `of deploy` before calling the plane API. Cell/team identifiers are deliberately absent.
//!
//! Hostname provenance, additive Durable Object migrations, workflow
//! declarations and explicit `flagship.json` apps are part of the logical
//! deployment document because control-plane `of deploy` supports them.
//! Durable Object rename/delete/transfer lifecycle steps remain build errors:
//! the plane requires explicit lifecycle operations for those rather than a
//! declarative deploy replay. Worker container declarations are build errors
//! until the schema and plane deploy contract can represent them. Worker tags
//! are represented exactly; the plane version API persists them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use of_config::canonical::{canonical_bytes, utf16_cmp};
use of_config::{Module, ModuleType, VersionBundle};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;
use snapshot_protocol::compute_desired::BindingDesired;

use crate::plane;
use crate::worker_pkg::{self, DeployOverrides};

pub const ARTIFACT_FORMAT: &str = "openflare-artifact";
pub const ARTIFACT_SCHEMA_VERSION: u32 = 1;
pub const DIGEST_ALGORITHM: &str = "openflare-artifact-sha256-v1";
pub const CANONICALIZATION: &str = "openflare-canonical-json-v1";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Largest legitimate payload file: the runtime bundle stored document. The
/// bundle validator bound (`of_config::manifest::MAX_STORED_BYTES`, 96 MiB)
/// covers the base64-encoded module bytes plus JSON framing.
const MAX_BUNDLE_DOCUMENT_BYTES: u64 = of_config::manifest::MAX_STORED_BYTES as u64;
/// Asset manifest cap; the same limit the provider enforces on ingress.
const MAX_ASSET_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Single asset object cap; the same bound as the platform upload.
const MAX_ASSET_OBJECT_BYTES: u64 = 8 * 1024 * 1024;
/// Platform hard ceiling for asset files in one manifest.
const MAX_ASSET_FILES: usize = 8192;
/// Plane team quota for total asset bytes.
const MAX_ASSET_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// No single artifact payload can legitimately exceed the largest file the
/// format allows, the bundle stored document.
const MAX_ARTIFACT_FILE_BYTES: u64 = MAX_BUNDLE_DOCUMENT_BYTES;
/// `manifest.json` plus one bundle, one asset manifest and at most 8192 asset objects.
const MAX_ARTIFACT_FILES: usize = MAX_ASSET_FILES + 3;
/// The exact layout has five directories. The bound only stops a hostile tree
/// from forcing an unbounded directory walk before the layout check runs.
const MAX_ARTIFACT_DIRECTORIES: usize = 16;
/// The largest legitimate artifact: the bundle stored document, both
/// manifests and the 512 MiB asset quota.
const MAX_ARTIFACT_TOTAL_BYTES: u64 = MAX_BUNDLE_DOCUMENT_BYTES
    + MAX_ASSET_MANIFEST_BYTES
    + MAX_MANIFEST_BYTES as u64
    + MAX_ASSET_TOTAL_BYTES;
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const PLANE_API: &str = "v1";
const BUNDLE_FORMAT: &str = "of-version-bundle";
const CANONICAL_JSON_SPEC: &str =
    "UTF-8 JSON with no insignificant whitespace; object keys sort by UTF-16 code unit; leaf values use deterministic serde_json encoding";
const PREIMAGE_SPEC: &str =
    "sha256(canonicalJson({\"algorithm\":\"openflare-artifact-sha256-v1\",\"manifest\":<manifest.json parsed as JSON with integrity.artifact replaced by 64 ASCII zero characters>,\"payloads\":[{\"path\":<relative slash path>,\"sha256\":<lowercase hex sha256(file bytes)>,\"size\":<byte length>} sorted ascending by path in UTF-16 order]}))";
const TREE_SPEC: &str =
    "payloads are every regular file except manifest.json; reject extra or missing files, symlinks, non-regular files, absolute paths, backslashes, dot/dotdot segments, duplicate paths, unsafe manifest-referenced paths, and every digest or size mismatch; asset manifest file rows sort ascending by path in byte-wise UTF-8 order and artifact asset object rows sort ascending by sha256";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactManifest {
    pub format: String,
    pub schema_version: u32,
    pub producer: ArtifactProducer,
    pub worker: ArtifactWorker,
    pub compatibility: ArtifactCompatibility,
    pub main_module: String,
    pub bundle: ArtifactBundle,
    pub modules: Vec<ArtifactModule>,
    pub deployment: ArtifactDeployment,
    pub assets: Option<ArtifactAssets>,
    pub integrity: ArtifactIntegrity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactProducer {
    pub tool: String,
    pub version: String,
    pub crate_version: String,
    pub revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactWorker {
    pub name: String,
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactCompatibility {
    pub date: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactFileRef {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactBundle {
    pub format: String,
    pub schema_version: u32,
    pub digest: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactModule {
    pub name: String,
    #[serde(rename = "type")]
    pub module_type: ModuleType,
    pub size: u64,
    pub sha256: String,
}

/// Control-plane hostname inputs with their deploy-time provenance. Native
/// `hostnames` and wrangler custom domains are auto-claimable; wrangler
/// pattern routes require an already verified attachment unless also present
/// in one of the claimable lists. The trusted runner recomputes
/// `plane::plane_hostname_plan` from these exact lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactHostnames {
    pub hostnames: Vec<String>,
    pub route_hostnames: Vec<String>,
    pub custom_domains: Vec<String>,
}

impl ArtifactHostnames {
    fn is_empty(&self) -> bool {
        self.hostnames.is_empty()
            && self.route_hostnames.is_empty()
            && self.custom_domains.is_empty()
    }
}

/// One explicitly file-provided Flagship app definition. `config` is the
/// exact serialized module config produced by `flagship.json` normalization;
/// apps that are bound but expected to pre-exist in the plane store are not materialized here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactFlagshipApp {
    pub app_id: String,
    pub config: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactDeployment {
    pub plane_api: String,
    pub entrypoint: String,
    /// Exact desired non-secret vars for this version. An empty object is an
    /// explicit empty set, not the deploy-source API's "inherit current vars"
    /// behavior; a runner must send the key even when it is empty.
    pub vars: BTreeMap<String, Value>,
    pub secret_bindings: Vec<String>,
    /// Normalized logical `[bindings]` config. Resource names/ids are not
    /// resolved here; `versionMetadata` stays in this object for fidelity and
    /// is also exposed typed below.
    pub bindings: Value,
    pub crons: Vec<Value>,
    pub queue_consumers: Vec<Value>,
    pub tail_consumers: Vec<Value>,
    pub streaming_tail_consumers: Vec<Value>,
    // Schema-v1 extension fields are omitted when empty. That keeps artifacts
    // using the original feature subset readable by exact-key schema-v1
    // consumers; artifacts using newer control-plane capabilities fail closed
    // there instead of being silently misdeployed.
    #[serde(default, skip_serializing_if = "ArtifactHostnames::is_empty")]
    pub hostnames: ArtifactHostnames,
    /// Logical normalized Durable Object config. Additive class migrations
    /// are deployable; rename/delete migration steps remain format errors
    /// because control-plane deploy requires explicit lifecycle operations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub durable_object_bindings: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub durable_object_migrations: Vec<Value>,
    /// Logical normalized workflow declarations. `scriptName` stays a worker
    /// name for trusted-plane resolution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<Value>,
    /// Explicit `flagship.json` app definitions to upsert before activation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flagship_apps: Vec<ArtifactFlagshipApp>,
    pub version_metadata: Option<String>,
    pub observability: Value,
    pub quotas: Value,
    pub assets_routing: Option<String>,
    pub assets_run_worker_first: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_base_path: Option<String>,
    pub resolution: ArtifactResolution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactResolution {
    pub bindings: String,
    pub queue_consumers: String,
    pub tail_consumers: String,
    pub secret_bindings: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactAssets {
    pub binding: String,
    pub manifest: ArtifactAssetManifest,
    pub objects: Vec<ArtifactFileRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactAssetManifest {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub files: u64,
    pub html_handling: String,
    pub not_found_handling: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactIntegrity {
    pub algorithm: String,
    pub artifact: String,
    pub specification: ArtifactIntegritySpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactIntegritySpec {
    pub canonicalization: String,
    pub canonical_json: String,
    pub preimage: String,
    pub tree_rules: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactBuildReport {
    pub format: String,
    pub schema_version: u32,
    pub artifact_digest: String,
    pub bundle_digest: String,
    pub worker: String,
    pub modules: usize,
    pub asset_manifest: Option<String>,
    pub asset_objects: usize,
    pub files: usize,
    pub bytes: u64,
    pub output: String,
}

#[derive(Debug)]
struct PayloadFile {
    path: String,
    bytes: Vec<u8>,
    sha256: String,
    size: u64,
}

impl PayloadFile {
    fn new(path: String, bytes: Vec<u8>) -> Self {
        let sha256 = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        Self {
            path,
            bytes,
            sha256,
            size,
        }
    }

    fn file_ref(&self) -> ArtifactFileRef {
        ArtifactFileRef {
            path: self.path.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

fn lower_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn artifact_error(message: impl Into<String>) -> String {
    format!("artifact: {}", message.into())
}

fn json_array<T: Serialize>(rows: &[T]) -> Result<Vec<Value>, String> {
    rows.iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| artifact_error(format!("encode deployment metadata: {e}")))
}

fn module_decoded_len(module: &Module) -> Result<u64, String> {
    match module {
        Module::EsModule(m) | Module::CommonJs(m) | Module::Text(m) | Module::Json(m) => {
            Ok(m.text.len() as u64)
        }
        Module::Data(m) | Module::Wasm(m) => {
            let len = m.data_base64.len();
            if len == 0 || len % 4 != 0 {
                return Err(artifact_error(
                    "bundle module has non-canonical base64 length",
                ));
            }
            let padding = m.data_base64.as_bytes()[len - 1..]
                .iter()
                .take_while(|b| **b == b'=')
                .count()
                + usize::from(m.data_base64.as_bytes()[len - 2] == b'=');
            Ok((len / 4 * 3 - padding) as u64)
        }
    }
}

fn module_entries(bundle: &VersionBundle) -> Result<Vec<ArtifactModule>, String> {
    let mut by_name = BTreeMap::new();
    for module in &bundle.manifest().modules {
        by_name.insert(
            module.name().to_string(),
            (module, module_decoded_len(module)?),
        );
    }
    let mut out = Vec::new();
    for digest in bundle.module_digests() {
        let Some((module, size)) = by_name.get(&digest.name) else {
            return Err(artifact_error("bundle module digest table is inconsistent"));
        };
        debug_assert_eq!(
            *module,
            bundle
                .manifest()
                .modules
                .iter()
                .find(|m| m.name() == digest.name)
                .unwrap()
        );
        if digest.digest.len() != 64 {
            return Err(artifact_error("bundle module digest is invalid"));
        }
        out.push(ArtifactModule {
            name: digest.name,
            module_type: digest.module_type,
            size: *size,
            sha256: digest.digest,
        });
    }
    Ok(out)
}

fn integrity_spec() -> ArtifactIntegritySpec {
    ArtifactIntegritySpec {
        canonicalization: CANONICALIZATION.to_string(),
        canonical_json: CANONICAL_JSON_SPEC.to_string(),
        preimage: PREIMAGE_SPEC.to_string(),
        tree_rules: TREE_SPEC.to_string(),
    }
}

fn integrity_zeroed() -> ArtifactIntegrity {
    ArtifactIntegrity {
        algorithm: DIGEST_ALGORITHM.to_string(),
        artifact: ZERO_DIGEST.to_string(),
        specification: integrity_spec(),
    }
}

fn payload_refs_sorted(payloads: &[PayloadFile]) -> Vec<ArtifactFileRef> {
    let mut refs: Vec<ArtifactFileRef> = payloads.iter().map(PayloadFile::file_ref).collect();
    refs.sort_by(|a, b| utf16_cmp(&a.path, &b.path));
    refs
}

fn digest_preimage(
    zeroed_manifest: &ArtifactManifest,
    payloads: &[ArtifactFileRef],
) -> Result<Vec<u8>, String> {
    let manifest = serde_json::to_value(zeroed_manifest)
        .map_err(|e| artifact_error(format!("encode manifest preimage: {e}")))?;
    let payload_values = serde_json::to_value(payloads)
        .map_err(|e| artifact_error(format!("encode payload preimage: {e}")))?;
    Ok(canonical_bytes(&serde_json::json!({
        "algorithm": DIGEST_ALGORITHM,
        "manifest": manifest,
        "payloads": payload_values,
    })))
}

fn validate_logical_worker_references(meta: &Value) -> Result<(), String> {
    if let Some(service_bindings) = meta
        .get("bindings")
        .and_then(|bindings| bindings.get("service"))
        .and_then(Value::as_object)
    {
        for (binding, target) in service_bindings {
            let service = match target {
                Value::String(service) => Some(service.as_str()),
                Value::Object(object) => object.get("service").and_then(Value::as_str),
                _ => None,
            };
            let service = service.ok_or_else(|| {
                artifact_error(format!("service binding {binding} has an invalid target"))
            })?;
            if !plane::valid_plane_worker_name(service) {
                return Err(artifact_error(format!(
                    "service binding {binding} target is not a valid control-plane worker name"
                )));
            }
        }
    }
    for field in ["tailConsumers", "streamingTailConsumers"] {
        let Some(rows) = meta.get(field).and_then(Value::as_array) else {
            continue;
        };
        for (index, row) in rows.iter().enumerate() {
            let service = row.get("service").and_then(Value::as_str).ok_or_else(|| {
                artifact_error(format!("{field}[{index}].service must be a worker name"))
            })?;
            if !plane::valid_plane_worker_name(service) {
                return Err(artifact_error(format!(
                    "{field}[{index}].service is not a valid control-plane worker name"
                )));
            }
        }
    }
    Ok(())
}

struct BuiltArtifact {
    manifest: ArtifactManifest,
    manifest_bytes: Vec<u8>,
    payloads: Vec<PayloadFile>,
}

/// Build the in-memory artifact. This is deliberately separate from the
/// filesystem publish step: the complete byte set is fixed before staging is
/// created, so a pack error can never leave output residue.
fn build_artifact_bytes(
    worker_dir: &Path,
    overrides: &DeployOverrides,
) -> Result<BuiltArtifact, String> {
    // The public builder API accepts `DeployOverrides` because that is the
    // shared CLI/config override type, but only the fields representable in
    // this schema may be non-default. Extra desired bindings/hostnames and
    // preview-only evaluation would otherwise be validated by `assemble` and
    // then silently absent from the artifact.
    if overrides.is_preview {
        return Err(artifact_error(
            "openflare-artifact does not support preview builds",
        ));
    }
    if !overrides.bindings.is_empty() || !overrides.hostnames.is_empty() {
        return Err(artifact_error(
            "openflare-artifact does not support programmatic extra bindings or hostnames",
        ));
    }
    let g = worker_pkg::gather_dir_for_env_preview_sandbox(
        worker_dir,
        overrides.env_name.as_deref(),
        overrides.is_preview,
        overrides.config_sandbox,
    )
    .map_err(|e| e.to_string())?;

    // Logical plane-facing config: the same normalized WorkerToml deploy uses,
    // plus non-secret --var/--name overrides. Secret refs are not copied out.
    let mut logical_meta = g.meta.clone();
    for (key, value) in &overrides.vars {
        logical_meta.vars.insert(key.clone(), value.clone());
    }
    if let Some(name) = &overrides.name {
        logical_meta.name = name.clone();
    }
    if !logical_meta.containers.is_empty() {
        return Err(artifact_error(
            "openflare-artifact cannot represent container declarations",
        ));
    }
    plane::valid_plane_id("worker name", &logical_meta.name)?;

    let meta_json = serde_json::to_value(&logical_meta)
        .map_err(|e| artifact_error(format!("encode normalized config: {e}")))?;
    validate_logical_worker_references(&meta_json)?;

    let (config_hostnames, route_hostnames, custom_domains) =
        logical_meta.control_plane_hostname_inputs();
    plane::plane_hostname_plan(&config_hostnames, &route_hostnames, &custom_domains)?;
    let durable_object_bindings = json_array(&logical_meta.durable_object_bindings)?;
    let durable_object_migrations = json_array(&logical_meta.durable_object_migrations)?;
    plane::validate_plane_durable_object_config(
        Some(&Value::Array(durable_object_bindings.clone())),
        Some(&Value::Array(durable_object_migrations.clone())),
    )?;
    let workflows = json_array(&logical_meta.workflows)?;
    plane::plane_workflow_declarations(Some(&Value::Array(workflows.clone())))?;
    let flagship_apps = g
        .flagship_apps
        .as_ref()
        .map(|apps| {
            apps.iter()
                .map(|app| ArtifactFlagshipApp {
                    app_id: app.app_id.clone(),
                    config: app.config.clone(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // Build the canonical runtime bundle through the same pack conversion the
    // deploy path feeds to of-config. Then run the full standalone assembly
    // and desired-state validation as a semantic oracle. Synthetic service
    // worker ids are used ONLY inside that oracle: existence/resolution is a
    // trusted-runner plane operation and no synthetic id is emitted.
    let (pack, _) =
        worker_pkg::build_pack_json(&logical_meta, &g.files).map_err(|e| e.to_string())?;
    let bundle = VersionBundle::from_pack(&pack).map_err(|e| e.to_string())?;
    let validation_self_id = crate::check::validation_worker_id(&logical_meta.name);
    let resolver_self_id = validation_self_id.clone();
    let resolver_name = logical_meta.name.clone();
    let resolver = move |service: &str| {
        if service == resolver_name {
            return Some(resolver_self_id.clone());
        }
        let digest = sha256_hex(service.as_bytes());
        Some(format!("w_{}", &digest[..16]))
    };
    // DO/workflow unique-key derivation needs deploy-key-shaped material in
    // the standalone packer. These bytes never leave the validation oracle:
    // the artifact carries only logical declarations and the trusted plane
    // derives/owns the real identities at deploy time.
    let validation_do_ctx = worker_pkg::DoPackCtx {
        pepper: [0x5a; 32],
        prior_classes: &[],
        deleted_unique_keys: &[],
    };
    let packed = worker_pkg::assemble(
        g,
        overrides,
        "artifact-tenant",
        &resolver,
        Some(&validation_do_ctx),
    )
    .map_err(|e| e.to_string())?;
    if packed.digest != bundle.digest() || packed.stored_document != bundle.stored_document() {
        return Err(artifact_error(
            "internal error: validation bundle diverged from artifact bundle",
        ));
    }
    let mut reference_worker_ids = BTreeSet::new();
    for binding in &packed.bindings {
        match binding {
            BindingDesired::Service(service) if service.worker_id != validation_self_id => {
                reference_worker_ids.insert(service.worker_id.clone());
            }
            BindingDesired::DurableObject(durable_object) => {
                if let Some(worker_id) = &durable_object.service_worker_id {
                    if *worker_id != validation_self_id {
                        reference_worker_ids.insert(worker_id.clone());
                    }
                }
            }
            _ => {}
        }
    }
    for workflow in &packed.workflows {
        if let Some(worker_id) = &workflow.service_worker_id {
            if *worker_id != validation_self_id {
                reference_worker_ids.insert(worker_id.clone());
            }
        }
    }
    for tail in packed
        .tail_consumers
        .iter()
        .chain(&packed.streaming_tail_consumers)
    {
        if tail.worker_id != validation_self_id {
            reference_worker_ids.insert(tail.worker_id.clone());
        }
    }
    crate::check::validate_packed_worker_with_reference_stubs(
        &packed,
        overrides,
        &reference_worker_ids,
        true,
    )
    .map_err(|e| e.to_string())?;

    let vars = plane::plane_vars_from_meta(&meta_json, &overrides.vars)?;
    for key in vars.keys() {
        plane::validate_binding_name(key)?;
    }
    let bindings_value = meta_json
        .get("bindings")
        .cloned()
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| serde_json::json!({}));
    let version_metadata = plane::plane_version_metadata(&bindings_value)?;
    let observability = meta_json
        .get("observability")
        .cloned()
        .unwrap_or(Value::Null);
    plane::validate_plane_observability(&observability)?;
    let quotas = meta_json.get("quotas").cloned().unwrap_or(Value::Null);
    plane::validate_plane_quotas(&quotas)?;
    let assets_config = plane::plane_assets_config(meta_json.get("assets"))?;

    let mut payloads = vec![PayloadFile::new(
        format!("bundle/{}", bundle.digest()),
        bundle.stored_document().to_vec(),
    )];
    let modules = module_entries(&bundle)?;

    let mut secret_bindings: Vec<String> = logical_meta.secrets.keys().cloned().collect();
    secret_bindings.sort();
    for key in &secret_bindings {
        plane::validate_binding_name(key)?;
    }

    let deployment = ArtifactDeployment {
        plane_api: PLANE_API.to_string(),
        entrypoint: logical_meta.main_module.clone(),
        vars: vars.into_iter().collect(),
        secret_bindings,
        bindings: bindings_value,
        crons: json_array(&logical_meta.crons)?,
        queue_consumers: json_array(&logical_meta.queue_consumers)?,
        tail_consumers: json_array(&logical_meta.tail_consumers)?,
        streaming_tail_consumers: json_array(&logical_meta.streaming_tail_consumers)?,
        hostnames: ArtifactHostnames {
            hostnames: config_hostnames,
            route_hostnames,
            custom_domains,
        },
        durable_object_bindings,
        durable_object_migrations,
        workflows,
        flagship_apps,
        version_metadata,
        observability,
        quotas,
        assets_routing: assets_config
            .as_ref()
            .and_then(|assets| assets.routing.map(str::to_string)),
        assets_run_worker_first: assets_config
            .as_ref()
            .map(|assets| assets.run_worker_first.clone())
            .unwrap_or_default(),
        assets_base_path: assets_config
            .as_ref()
            .and_then(|assets| assets.base_path.clone()),
        resolution: ArtifactResolution {
            bindings: "plane-resources-unresolved".into(),
            queue_consumers: "plane-resources-unresolved".into(),
            tail_consumers: "worker-names-unresolved".into(),
            secret_bindings: "existing-values-required".into(),
        },
    };

    let assets = if let Some(config) = assets_config {
        let pending = packed
            .pending_assets
            .as_ref()
            .ok_or_else(|| artifact_error("internal error: assets config without content"))?;
        plane::validate_plane_assets_payload(pending)?;
        let asset_manifest_json: Value = serde_json::from_slice(&pending.manifest_bytes)
            .map_err(|_| artifact_error("internal error: asset manifest is not JSON"))?;
        let files = asset_manifest_json
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| artifact_error("internal error: asset manifest files missing"))?;
        let html_handling = asset_manifest_json
            .get("htmlHandling")
            .and_then(Value::as_str)
            .ok_or_else(|| artifact_error("internal error: asset htmlHandling missing"))?
            .to_string();
        let not_found_handling = asset_manifest_json
            .get("notFoundHandling")
            .and_then(Value::as_str)
            .ok_or_else(|| artifact_error("internal error: asset notFoundHandling missing"))?
            .to_string();
        let manifest_payload = PayloadFile::new(
            format!("assets/manifests/{}", pending.manifest_digest),
            pending.manifest_bytes.clone(),
        );
        let asset_manifest = ArtifactAssetManifest {
            path: manifest_payload.path.clone(),
            sha256: manifest_payload.sha256.clone(),
            size: manifest_payload.size,
            files: files.len() as u64,
            html_handling,
            not_found_handling,
        };
        payloads.push(manifest_payload);
        let mut dedup: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (digest, bytes) in &pending.objects {
            dedup.entry(digest.clone()).or_insert_with(|| bytes.clone());
        }
        let mut objects = Vec::with_capacity(dedup.len());
        for (digest, bytes) in dedup {
            let payload = PayloadFile::new(format!("assets/objects/{digest}"), bytes);
            objects.push(payload.file_ref());
            payloads.push(payload);
        }
        Some(ArtifactAssets {
            binding: config.binding,
            manifest: asset_manifest,
            objects,
        })
    } else {
        None
    };

    let bundle_sha256 = sha256_hex(bundle.stored_document());
    let tag = overrides.tag.clone().filter(|tag| !tag.is_empty());
    let release = option_env!("OF_RELEASE_TAG").unwrap_or(env!("CARGO_PKG_VERSION"));
    let revision = option_env!("OF_GIT_REVISION").unwrap_or("unknown");
    let mut manifest = ArtifactManifest {
        format: ARTIFACT_FORMAT.to_string(),
        schema_version: ARTIFACT_SCHEMA_VERSION,
        producer: ArtifactProducer {
            tool: "of".into(),
            version: release.to_string(),
            crate_version: env!("CARGO_PKG_VERSION").to_string(),
            revision: revision.to_string(),
        },
        worker: ArtifactWorker {
            name: logical_meta.name.clone(),
            tag,
        },
        compatibility: ArtifactCompatibility {
            date: logical_meta.compatibility_date.clone(),
            flags: logical_meta.compatibility_flags.clone(),
        },
        main_module: logical_meta.main_module.clone(),
        bundle: ArtifactBundle {
            format: BUNDLE_FORMAT.into(),
            schema_version: of_config::SCHEMA_VERSION.into(),
            digest: bundle.digest().to_string(),
            path: format!("bundle/{}", bundle.digest()),
            sha256: bundle_sha256,
            size: bundle.stored_document().len() as u64,
        },
        modules,
        deployment,
        assets,
        integrity: integrity_zeroed(),
    };

    let refs = payload_refs_sorted(&payloads);
    let digest = sha256_hex(&digest_preimage(&manifest, &refs)?);
    manifest.integrity.artifact = digest;
    let manifest_value = serde_json::to_value(&manifest)
        .map_err(|e| artifact_error(format!("encode manifest: {e}")))?;
    let manifest_bytes = canonical_bytes(&manifest_value);
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(artifact_error("manifest exceeds the 1 MiB format limit"));
    }
    // Producer environment mistakes (for example an invalid release-tag
    // override) must fail the build rather than emit an artifact the trusted
    // verifier will reject later.
    verify_manifest_semantics(&manifest)?;
    Ok(BuiltArtifact {
        manifest,
        manifest_bytes,
        payloads,
    })
}

fn ensure_output_parent_and_target(output: &Path) -> Result<(PathBuf, String), String> {
    let file_name = output
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .ok_or_else(|| artifact_error("output path must name a directory"))?
        .to_string();
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let parent_meta = std::fs::symlink_metadata(&parent)
        .map_err(|e| artifact_error(format!("stat output parent {}: {e}", parent.display())))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(artifact_error(format!(
            "output parent {} is not a real directory",
            parent.display()
        )));
    }
    match std::fs::symlink_metadata(output) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(artifact_error(format!(
                    "output {} exists and is not a directory",
                    output.display()
                )));
            }
            let mut entries = std::fs::read_dir(output)
                .map_err(|e| artifact_error(format!("read output {}: {e}", output.display())))?;
            if entries.next().is_some() {
                return Err(artifact_error(format!(
                    "output {} exists and is not empty",
                    output.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(artifact_error(format!(
                "stat output {}: {e}",
                output.display()
            )))
        }
    }
    Ok((parent, file_name))
}

fn mkdir_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(path)
        .map_err(|e| artifact_error(format!("create {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| artifact_error(format!("chmod {}: {e}", path.display())))
}

fn write_regular(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|e| artifact_error(format!("create {}: {e}", path.display())))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| artifact_error(format!("write {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| artifact_error(format!("chmod {}: {e}", path.display())))
}

fn sync_dir(path: &Path) -> Result<(), String> {
    std::fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| artifact_error(format!("sync {}: {e}", path.display())))
}

struct StagingGuard(PathBuf);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Publish a fully materialized staging directory. The output path is never
/// opened for incremental writes: the only publication step is one same-
/// filesystem rename. An existing empty directory may be replaced by rename;
/// a non-empty target fails before staging and again at the rename race point.
fn publish(built: &BuiltArtifact, output: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let (parent, file_name) = ensure_output_parent_and_target(output)?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut staging = None;
    for _ in 0..16 {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.of-artifact-tmp-{}-{seq}",
            std::process::id()
        ));
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                staging = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(artifact_error(format!(
                    "create artifact staging {}: {e}",
                    candidate.display()
                )))
            }
        }
    }
    let staging = staging.ok_or_else(|| artifact_error("could not allocate artifact staging"))?;
    let guard = StagingGuard(staging.clone());

    let write_result = (|| -> Result<(), String> {
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| artifact_error(format!("chmod staging: {e}")))?;
        mkdir_mode(&staging.join("bundle"), 0o755)?;
        let has_assets = built.manifest.assets.is_some();
        if has_assets {
            mkdir_mode(&staging.join("assets"), 0o755)?;
            mkdir_mode(&staging.join("assets/manifests"), 0o755)?;
            mkdir_mode(&staging.join("assets/objects"), 0o755)?;
        }
        for payload in &built.payloads {
            let rel = Path::new(&payload.path);
            if rel.components().count() < 2 {
                return Err(artifact_error("internal error: invalid payload path"));
            }
            write_regular(&staging.join(rel), &payload.bytes)?;
        }
        write_regular(&staging.join(MANIFEST_FILE), &built.manifest_bytes)?;
        sync_dir(&staging.join("bundle"))?;
        if has_assets {
            sync_dir(&staging.join("assets/objects"))?;
            sync_dir(&staging.join("assets/manifests"))?;
            sync_dir(&staging.join("assets"))?;
        }
        // The artifact is non-secret and must cross the builder/runner uid
        // boundary. Modes are fixed rather than umask-dependent.
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| artifact_error(format!("chmod staging root: {e}")))?;
        sync_dir(&staging)?;
        std::fs::rename(&staging, output).map_err(|e| {
            artifact_error(format!(
                "publish output {} atomically (target absent or empty required): {e}",
                output.display()
            ))
        })?;
        sync_dir(&parent)?;
        Ok(())
    })();

    if write_result.is_ok() {
        std::mem::forget(guard);
    }
    write_result
}

/// Build and atomically publish one OpenFlare artifact directory.
pub fn build_openflare_artifact(
    worker_dir: &Path,
    output: &Path,
    overrides: &DeployOverrides,
) -> Result<ArtifactBuildReport, String> {
    let built = build_artifact_bytes(worker_dir, overrides)?;
    publish(&built, output)?;
    let payload_bytes: u64 = built.payloads.iter().map(|p| p.size).sum();
    let asset_objects = built
        .manifest
        .assets
        .as_ref()
        .map(|a| a.objects.len())
        .unwrap_or_default();
    Ok(ArtifactBuildReport {
        format: ARTIFACT_FORMAT.to_string(),
        schema_version: ARTIFACT_SCHEMA_VERSION,
        artifact_digest: built.manifest.integrity.artifact.clone(),
        bundle_digest: built.manifest.bundle.digest.clone(),
        worker: built.manifest.worker.name.clone(),
        modules: built.manifest.modules.len(),
        asset_manifest: built
            .manifest
            .assets
            .as_ref()
            .map(|a| a.manifest.sha256.clone()),
        asset_objects,
        files: built.payloads.len() + 1,
        bytes: payload_bytes + built.manifest_bytes.len() as u64,
        output: output.to_string_lossy().into_owned(),
    })
}

#[derive(Debug)]
struct ScannedFile {
    sha256: String,
    size: u64,
}

/// Resource bounds applied while walking an untrusted artifact tree. Every
/// file is checked against `max_file_bytes` before it is opened and again
/// while it is hashed, so a large or sparse file cannot force an unbounded
/// `read`/allocation even if it grows between stat and open.
#[derive(Debug, Clone, Copy)]
struct ScanLimits {
    max_file_bytes: u64,
    max_files: usize,
    max_directories: usize,
    max_total_bytes: u64,
}

const ARTIFACT_SCAN_LIMITS: ScanLimits = ScanLimits {
    max_file_bytes: MAX_ARTIFACT_FILE_BYTES,
    max_files: MAX_ARTIFACT_FILES,
    max_directories: MAX_ARTIFACT_DIRECTORIES,
    max_total_bytes: MAX_ARTIFACT_TOTAL_BYTES,
};

fn scan_file(path: &Path, max_bytes: u64) -> Result<ScannedFile, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| artifact_error(format!("open {}: {e}", path.display())))?;
    let declared = file
        .metadata()
        .map_err(|e| artifact_error(format!("stat {}: {e}", path.display())))?
        .len();
    if declared > max_bytes {
        return Err(artifact_error(format!(
            "{} exceeds the {} MiB limit",
            path.display(),
            max_bytes / (1024 * 1024)
        )));
    }
    // Bound the read as well: the file can grow after the metadata check.
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = sha2::Sha256::new();
    let mut size = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| artifact_error(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    if size > max_bytes {
        return Err(artifact_error(format!(
            "{} exceeds the {} MiB limit",
            path.display(),
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(ScannedFile {
        sha256: hex::encode(hasher.finalize()),
        size,
    })
}

fn scan_tree(root: &Path) -> Result<(BTreeMap<String, ScannedFile>, BTreeSet<String>), String> {
    scan_tree_with_limits(root, ARTIFACT_SCAN_LIMITS)
}

fn scan_tree_with_limits(
    root: &Path,
    limits: ScanLimits,
) -> Result<(BTreeMap<String, ScannedFile>, BTreeSet<String>), String> {
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| artifact_error(format!("stat artifact root {}: {e}", root.display())))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(artifact_error("artifact root is not a real directory"));
    }
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::from([String::new()]);
    let mut total_bytes = 0u64;
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| artifact_error(format!("read {}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| artifact_error(format!("read dir entry: {e}")))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(artifact_error("artifact path is not valid UTF-8"));
            };
            if name.is_empty() || name == "." || name == ".." || name.contains('\\') {
                return Err(artifact_error("artifact path contains an unsafe segment"));
            }
            let rel = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}/{name}")
            };
            let meta = std::fs::symlink_metadata(entry.path())
                .map_err(|e| artifact_error(format!("stat {}: {e}", rel)))?;
            if meta.file_type().is_symlink() {
                return Err(artifact_error(format!("artifact path {rel} is a symlink")));
            }
            if meta.is_dir() {
                if dirs.len() >= limits.max_directories {
                    return Err(artifact_error(format!(
                        "artifact contains more than {} directories",
                        limits.max_directories
                    )));
                }
                if !dirs.insert(rel.clone()) {
                    return Err(artifact_error(format!(
                        "duplicate artifact directory {rel}"
                    )));
                }
                stack.push((entry.path(), rel));
            } else if meta.is_file() {
                if files.len() >= limits.max_files {
                    return Err(artifact_error(format!(
                        "artifact contains more than {} files",
                        limits.max_files
                    )));
                }
                if meta.len() > limits.max_file_bytes {
                    return Err(artifact_error(format!(
                        "artifact file {rel} exceeds the {} MiB format limit",
                        limits.max_file_bytes / (1024 * 1024)
                    )));
                }
                let scanned = scan_file(&entry.path(), limits.max_file_bytes)?;
                total_bytes = total_bytes
                    .checked_add(scanned.size)
                    .ok_or_else(|| artifact_error("artifact size overflow"))?;
                if total_bytes > limits.max_total_bytes {
                    return Err(artifact_error(format!(
                        "artifact payloads exceed the {} MiB total limit",
                        limits.max_total_bytes / (1024 * 1024)
                    )));
                }
                if files.insert(rel.clone(), scanned).is_some() {
                    return Err(artifact_error(format!("duplicate artifact file {rel}")));
                }
            } else {
                return Err(artifact_error(format!(
                    "artifact path {rel} is not a regular file"
                )));
            }
        }
    }
    Ok((files, dirs))
}

/// Read at most `max_bytes` from `path`, rejecting oversized files from their
/// metadata before allocating and again if the file grows while reading.
fn read_file_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
    too_large: &str,
) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| artifact_error(format!("read {label}: {e}")))?;
    let declared = file
        .metadata()
        .map_err(|e| artifact_error(format!("stat {label}: {e}")))?
        .len();
    if declared > max_bytes {
        return Err(artifact_error(too_large));
    }
    let mut bytes = Vec::with_capacity(declared.min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| artifact_error(format!("read {label}: {e}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(artifact_error(too_large));
    }
    Ok(bytes)
}

fn expect_spec(spec: &ArtifactIntegritySpec) -> Result<(), String> {
    if spec.canonicalization != CANONICALIZATION
        || spec.canonical_json != CANONICAL_JSON_SPEC
        || spec.preimage != PREIMAGE_SPEC
        || spec.tree_rules != TREE_SPEC
    {
        return Err(artifact_error("integrity specification is not schema v1"));
    }
    Ok(())
}

fn expected_payload_refs(manifest: &ArtifactManifest) -> Vec<ArtifactFileRef> {
    let mut refs = vec![ArtifactFileRef {
        path: manifest.bundle.path.clone(),
        sha256: manifest.bundle.sha256.clone(),
        size: manifest.bundle.size,
    }];
    if let Some(assets) = &manifest.assets {
        refs.push(ArtifactFileRef {
            path: assets.manifest.path.clone(),
            sha256: assets.manifest.sha256.clone(),
            size: assets.manifest.size,
        });
        refs.extend(assets.objects.iter().cloned());
    }
    refs.sort_by(|a, b| utf16_cmp(&a.path, &b.path));
    refs
}

fn valid_resource_or_worker_name(value: &str) -> bool {
    plane::valid_plane_worker_name(value)
        || (value.len() == 26
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

fn validate_cron_shapes(crons: &[Value]) -> Result<(), String> {
    if crons.len() > snapshot_protocol::compute_desired::MAX_CRONS_PER_WORKER {
        return Err(artifact_error(
            "deployment.crons exceeds the schema count limit",
        ));
    }
    for (index, cron) in crons.iter().enumerate() {
        let object = cron.as_object().ok_or_else(|| {
            artifact_error(format!("deployment.crons[{index}] must be an object"))
        })?;
        for key in object.keys() {
            if key != "scheduleId" && key != "expression" {
                return Err(artifact_error(format!(
                    "deployment.crons[{index}] has unknown field '{key}'"
                )));
            }
        }
        let schedule = object
            .get("scheduleId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                artifact_error(format!("deployment.crons[{index}].scheduleId invalid"))
            })?;
        let valid_id = !schedule.is_empty()
            && schedule.len() <= snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN
            && schedule
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
        if !valid_id {
            return Err(artifact_error(format!(
                "deployment.crons[{index}].scheduleId invalid"
            )));
        }
        // Apply the same grammar and length bound the signed desired state
        // enforces (`valid_cron_expression`). A non-empty check alone lets an
        // artifact admit an expression that the scheduler later rejects, or
        // interprets differently than the build/check path.
        if !object
            .get("expression")
            .and_then(Value::as_str)
            .is_some_and(snapshot_protocol::compute_desired::valid_cron_expression)
        {
            return Err(artifact_error(format!(
                "deployment.crons[{index}].expression invalid"
            )));
        }
    }
    Ok(())
}

fn validate_queue_consumer_shapes(rows: &[Value]) -> Result<(), String> {
    if rows.len() > 100 {
        return Err(artifact_error(
            "deployment.queueConsumers exceeds the schema count limit",
        ));
    }
    for (index, row) in rows.iter().enumerate() {
        let object = row.as_object().ok_or_else(|| {
            artifact_error(format!(
                "deployment.queueConsumers[{index}] must be an object"
            ))
        })?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "queue"
                    | "deadLetterQueue"
                    | "maxBatchSize"
                    | "maxBatchTimeoutMs"
                    | "maxRetries"
                    | "retryDelaySeconds"
                    | "maxConcurrency"
            ) {
                return Err(artifact_error(format!(
                    "deployment.queueConsumers[{index}] has unknown field '{key}'"
                )));
            }
        }
        let queue = object
            .get("queue")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                artifact_error(format!("deployment.queueConsumers[{index}].queue invalid"))
            })?;
        if !valid_resource_or_worker_name(queue) {
            return Err(artifact_error(format!(
                "deployment.queueConsumers[{index}].queue is not a plane queue name or id"
            )));
        }
        if let Some(dead) = object.get("deadLetterQueue").filter(|v| !v.is_null()) {
            let dead = dead
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    artifact_error(format!(
                        "deployment.queueConsumers[{index}].deadLetterQueue invalid"
                    ))
                })?;
            if !valid_resource_or_worker_name(dead) {
                return Err(artifact_error(format!(
                    "deployment.queueConsumers[{index}].deadLetterQueue is not a plane queue name or id"
                )));
            }
        }
        for (key, max, min) in [
            ("maxBatchSize", 100_u64, 1_u64),
            ("maxBatchTimeoutMs", 60_000, 0),
            ("maxRetries", 100, 0),
            ("retryDelaySeconds", 86_400, 0),
            ("maxConcurrency", 1_000, 1),
        ] {
            if let Some(value) = object.get(key).filter(|v| !v.is_null()) {
                let number = value.as_u64().ok_or_else(|| {
                    artifact_error(format!("deployment.queueConsumers[{index}].{key} invalid"))
                })?;
                if number < min || number > max {
                    return Err(artifact_error(format!(
                        "deployment.queueConsumers[{index}].{key} out of range"
                    )));
                }
                if key == "maxBatchTimeoutMs" && number % 1000 != 0 {
                    return Err(artifact_error(format!(
                        "deployment.queueConsumers[{index}].maxBatchTimeoutMs must be whole seconds"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_tail_deployment(manifest: &ArtifactManifest) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for (field, rows) in [
        ("tailConsumers", &manifest.deployment.tail_consumers),
        (
            "streamingTailConsumers",
            &manifest.deployment.streaming_tail_consumers,
        ),
    ] {
        if rows.len() > snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER {
            return Err(artifact_error(format!(
                "deployment.{field} exceeds the schema count limit"
            )));
        }
        for (index, row) in rows.iter().enumerate() {
            let object = row.as_object().ok_or_else(|| {
                artifact_error(format!("deployment.{field}[{index}] must be an object"))
            })?;
            if object.len() != 1 || !object.contains_key("service") {
                return Err(artifact_error(format!(
                    "deployment.{field}[{index}] must contain only service"
                )));
            }
            let service = object
                .get("service")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    artifact_error(format!("deployment.{field}[{index}].service invalid"))
                })?;
            if service == manifest.worker.name {
                return Err(artifact_error(format!(
                    "deployment.{field}[{index}] cannot target the deploying worker itself"
                )));
            }
            if !seen.insert(service.to_string()) {
                return Err(artifact_error(format!(
                    "deployment.{field}[{index}] duplicates a tail target"
                )));
            }
        }
    }
    Ok(())
}

fn validate_logical_bindings(manifest: &ArtifactManifest) -> Result<(), String> {
    if !manifest.deployment.bindings.is_object() {
        return Err(artifact_error("deployment.bindings must be an object"));
    }
    // The artifact stores the normalized logical `[bindings]` document, so
    // exact serde normalization is the first boundary: unknown families or
    // malformed entry shapes must fail here rather than reach a runner that
    // could ignore them. Plane resource existence is deliberately not checked
    // in this offline verifier.
    let bindings: worker_pkg::BindingsToml =
        serde_json::from_value(manifest.deployment.bindings.clone()).map_err(|e| {
            artifact_error(format!(
                "deployment.bindings does not match the normalized binding schema: {e}"
            ))
        })?;
    plane::plane_flagship_binding_apps(&manifest.deployment.bindings)?;
    let extracted = plane::plane_version_metadata(&manifest.deployment.bindings)?;
    if extracted != manifest.deployment.version_metadata {
        return Err(artifact_error(
            "deployment.versionMetadata does not match bindings.versionMetadata",
        ));
    }

    let mut resource_names = Vec::new();
    let note_binding = |name: &str, resource_names: &mut Vec<String>| -> Result<(), String> {
        plane::validate_binding_name(name)?;
        resource_names.push(name.to_string());
        Ok(())
    };

    for (name, stream) in &bindings.k2 {
        if !plane::valid_plane_k2_stream_name(stream) {
            return Err(artifact_error(format!(
                "deployment.bindings.k2.{name} must match [A-Za-z0-9_-]{{1,256}}"
            )));
        }
    }
    for (name, digest) in &bindings.assets {
        if !lower_hex64(digest) {
            return Err(artifact_error(format!(
                "deployment.bindings.assets.{name} must be a lowercase sha256 manifest digest"
            )));
        }
    }
    for (name, dataset) in &bindings.analytics_engine {
        if dataset.is_empty()
            || dataset.len() > 256
            || !dataset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(artifact_error(format!(
                "deployment.bindings.analyticsEngine.{name} must match [A-Za-z0-9_]{{1,256}}"
            )));
        }
    }
    for (name, target) in &bindings.queue {
        if let Some(delay) = target.delivery_delay_seconds() {
            if delay > snapshot_protocol::compute_desired::MAX_QUEUE_DELIVERY_DELAY_SECS {
                return Err(artifact_error(format!(
                    "deployment.bindings.queue.{name}.deliveryDelaySeconds out of range"
                )));
            }
        }
    }
    for (name, target) in &bindings.service {
        if !plane::valid_plane_worker_name(target.service()) {
            return Err(artifact_error(format!(
                "deployment.bindings.service.{name} target is not a valid control-plane worker name"
            )));
        }
        if let Some(entrypoint) = target.entrypoint() {
            if !snapshot_protocol::compute_desired::valid_service_entrypoint(entrypoint) {
                return Err(artifact_error(format!(
                    "deployment.bindings.service.{name}.entrypoint is invalid"
                )));
            }
        }
        if let Some(props) = target.props() {
            if !snapshot_protocol::compute_desired::valid_service_props(props) {
                return Err(artifact_error(format!(
                    "deployment.bindings.service.{name}.props is invalid"
                )));
            }
        }
    }
    for (name, config) in &bindings.secrets_store {
        let store_id = config.store_id.as_deref().unwrap_or("default");
        plane::plane_secrets_store_target(store_id, &config.secret_name)
            .map_err(|e| artifact_error(format!("deployment.bindings.secretsStore.{name}: {e}")))?;
    }
    for (name, config) in &bindings.vectorize {
        let index_name = config.index_name.as_str();
        if index_name.is_empty()
            || index_name.len() > 64
            || !index_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || index_name.starts_with('-')
            || index_name.ends_with('-')
        {
            return Err(artifact_error(format!(
                "deployment.bindings.vectorize.{name}.index_name must be 1-64 lowercase kebab-case characters"
            )));
        }
        if !(1..=1536).contains(&config.dimensions) {
            return Err(artifact_error(format!(
                "deployment.bindings.vectorize.{name}.dimensions must be within 1..=1536"
            )));
        }
        if !matches!(
            config.metric.as_str(),
            "cosine" | "euclidean" | "dot-product"
        ) {
            return Err(artifact_error(format!(
                "deployment.bindings.vectorize.{name}.metric must be cosine, euclidean, or dot-product"
            )));
        }
    }
    for (name, config) in &bindings.ratelimit {
        if config.namespace_id.is_empty()
            || config.namespace_id.len() > 32
            || !config.namespace_id.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(artifact_error(format!(
                "deployment.bindings.ratelimit.{name}.namespaceId must be 1..32 decimal digits"
            )));
        }
        if !(1..=1_000_000).contains(&config.limit) {
            return Err(artifact_error(format!(
                "deployment.bindings.ratelimit.{name}.limit must be within 1..=1000000"
            )));
        }
        if config.period != 10 && config.period != 60 {
            return Err(artifact_error(format!(
                "deployment.bindings.ratelimit.{name}.period must be 10 or 60"
            )));
        }
    }
    for (name, config) in &bindings.send_email {
        if config.destination_address.is_some() && !config.allowed_destination_addresses.is_empty()
        {
            return Err(artifact_error(format!(
                "deployment.bindings.sendEmail.{name} cannot set both destinationAddress and allowedDestinationAddresses"
            )));
        }
        for address in config
            .destination_address
            .iter()
            .chain(config.allowed_destination_addresses.iter())
            .chain(config.allowed_sender_addresses.iter())
        {
            if !crate::project_cfg::valid_email(address) {
                return Err(artifact_error(format!(
                    "deployment.bindings.sendEmail.{name} has an invalid email address"
                )));
            }
        }
    }

    for name in bindings
        .kv
        .keys()
        .chain(bindings.r2.keys())
        .chain(bindings.d1.keys())
        .chain(bindings.queue.keys())
        .chain(bindings.k2.keys())
        .chain(bindings.send_email.keys())
        .chain(bindings.secrets_store.keys())
        .chain(bindings.pg.keys())
        .chain(bindings.hyperdrive.keys())
        .chain(bindings.ratelimit.keys())
        .chain(bindings.service.keys())
        .chain(bindings.assets.keys())
        .chain(bindings.vectorize.keys())
        .chain(bindings.flagship.keys())
        .chain(bindings.analytics_engine.keys())
    {
        note_binding(name, &mut resource_names)?;
    }
    for name in bindings
        .worker_loaders
        .iter()
        .chain(bindings.unsafe_evals.iter())
        .chain(bindings.images.iter())
        .chain(bindings.browser.iter())
        .chain(bindings.ai.iter())
    {
        note_binding(name, &mut resource_names)?;
    }

    // Durable Object bindings become plane version bindings after trusted
    // resolution, so they participate in both the 64-binding cap and env-name
    // conflict checks. Their class existence/mode is intentionally resolution-
    // time plane state; the additive migration boundary itself is exact here.
    let durable_bindings = Value::Array(manifest.deployment.durable_object_bindings.clone());
    let durable_migrations = Value::Array(manifest.deployment.durable_object_migrations.clone());
    plane::validate_plane_durable_object_config(
        Some(&durable_bindings),
        Some(&durable_migrations),
    )?;
    if let Some(rows) = durable_bindings.as_array() {
        for row in rows {
            let name = row
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| artifact_error("durable object binding missing validated name"))?;
            resource_names.push(name.to_string());
        }
    }

    let total_resource_bindings = resource_names.len() + usize::from(manifest.assets.is_some());
    if total_resource_bindings > 64 {
        return Err(artifact_error(
            "deployment exceeds the plane 64 resource-binding limit",
        ));
    }
    let mut env_names = BTreeSet::new();
    for key in manifest
        .deployment
        .vars
        .keys()
        .chain(manifest.deployment.secret_bindings.iter())
    {
        if !env_names.insert(key.clone()) {
            return Err(artifact_error(format!(
                "env binding '{key}' is declared more than once"
            )));
        }
    }
    if let Some(version_metadata) = &manifest.deployment.version_metadata {
        if !env_names.insert(version_metadata.clone()) {
            return Err(artifact_error(
                "versionMetadata binding conflicts with another env binding",
            ));
        }
    }
    for name in resource_names {
        if !env_names.insert(name.clone()) {
            return Err(artifact_error(format!(
                "binding name '{name}' conflicts with another env binding"
            )));
        }
    }
    if let Some(assets) = &manifest.assets {
        if !env_names.insert(assets.binding.clone()) {
            return Err(artifact_error(format!(
                "binding name '{}' conflicts with another env binding",
                assets.binding
            )));
        }
    }

    // Workflow declarations are plane rows outside the version binding array,
    // but their `env.<binding>` names share the same environment namespace.
    let workflow_value = Value::Array(manifest.deployment.workflows.clone());
    let workflow_declarations = plane::plane_workflow_declarations(Some(&workflow_value))?;
    for workflow in workflow_declarations {
        if !env_names.insert(workflow.binding.clone()) {
            return Err(artifact_error(format!(
                "workflow binding '{}' conflicts with another env binding",
                workflow.binding
            )));
        }
    }
    Ok(())
}

fn validate_hostname_deployment(manifest: &ArtifactManifest) -> Result<(), String> {
    let hostnames = &manifest.deployment.hostnames;
    plane::plane_hostname_plan(
        &hostnames.hostnames,
        &hostnames.route_hostnames,
        &hostnames.custom_domains,
    )?;
    Ok(())
}

fn validate_flagship_apps(manifest: &ArtifactManifest) -> Result<(), String> {
    if manifest
        .deployment
        .flagship_apps
        .windows(2)
        .any(|pair| pair[0].app_id >= pair[1].app_id)
    {
        return Err(artifact_error(
            "deployment.flagshipApps is not canonically ordered",
        ));
    }
    for app in &manifest.deployment.flagship_apps {
        if !plane::valid_plane_flagship_app_id(&app.app_id) {
            return Err(artifact_error(format!(
                "flagship app '{}' does not match the plane app-id charset",
                app.app_id
            )));
        }
        snapshot_protocol::compute_desired::validate_flagship_config(&app.config).map_err(|e| {
            artifact_error(format!(
                "flagship app '{}' config is invalid: {e}",
                app.app_id
            ))
        })?;
        let config: Value = serde_json::from_str(&app.config).map_err(|_| {
            artifact_error(format!("flagship app '{}' config is not JSON", app.app_id))
        })?;
        if config.get("appId").and_then(Value::as_str) != Some(app.app_id.as_str()) {
            return Err(artifact_error(format!(
                "flagship app '{}' config appId mismatch",
                app.app_id
            )));
        }
    }
    Ok(())
}

fn validate_deployment_schema(manifest: &ArtifactManifest) -> Result<(), String> {
    for (key, value) in &manifest.deployment.vars {
        plane::validate_binding_name(key)?;
        if !value.is_string() {
            let encoded = serde_json::to_vec(value)
                .map_err(|_| artifact_error(format!("deployment.vars.{key} is not JSON")))?;
            if encoded.len() > 16 * 1024 {
                return Err(artifact_error(format!(
                    "deployment.vars.{key} exceeds the plane 16 KiB JSON binding limit"
                )));
            }
        }
    }
    if manifest
        .deployment
        .secret_bindings
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(artifact_error(
            "deployment.secretBindings is not canonically ordered",
        ));
    }
    validate_cron_shapes(&manifest.deployment.crons)?;
    validate_queue_consumer_shapes(&manifest.deployment.queue_consumers)?;
    validate_tail_deployment(manifest)?;
    validate_hostname_deployment(manifest)?;
    validate_flagship_apps(manifest)?;
    plane::validate_plane_observability(&manifest.deployment.observability)?;
    plane::validate_plane_quotas(&manifest.deployment.quotas)?;
    validate_logical_bindings(manifest)?;
    let deployment_json = serde_json::to_value(&manifest.deployment)
        .map_err(|e| artifact_error(format!("encode deployment metadata: {e}")))?;
    validate_logical_worker_references(&deployment_json)?;
    match manifest.deployment.assets_routing.as_deref() {
        None => {}
        Some("ASSETS_FIRST") | Some("WORKER_FIRST") if manifest.assets.is_some() => {}
        Some(_) => {
            return Err(artifact_error(
                "deployment.assetsRouting is invalid without an asset binding",
            ))
        }
    }
    if !manifest.deployment.assets_run_worker_first.is_empty() {
        if manifest.assets.is_none()
            || manifest.deployment.assets_routing.as_deref() != Some("ASSETS_FIRST")
            || !snapshot_protocol::compute_desired::valid_run_worker_first_rules(
                &manifest.deployment.assets_run_worker_first,
            )
        {
            return Err(artifact_error("deployment.assetsRunWorkerFirst is invalid"));
        }
    }
    if let Some(base_path) = &manifest.deployment.assets_base_path {
        if manifest.assets.is_none()
            || manifest.deployment.assets_routing.as_deref() != Some("ASSETS_FIRST")
            || !snapshot_protocol::compute_desired::valid_base_path(base_path)
        {
            return Err(artifact_error("deployment.assetsBasePath is invalid"));
        }
    }
    if manifest.assets.is_none()
        && (manifest.deployment.assets_routing.is_some()
            || !manifest.deployment.assets_run_worker_first.is_empty()
            || manifest.deployment.assets_base_path.is_some())
    {
        return Err(artifact_error(
            "deployment asset routing is present without asset content",
        ));
    }
    Ok(())
}

fn valid_producer_version(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_producer_revision(value: &str) -> bool {
    // Revisions are provenance metadata, not a runtime value. Keep them
    // bounded and printable without prescribing one VCS or release-stamping
    // format (40/64-character hex, `unknown`, or a future describe string).
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn verify_manifest_semantics(manifest: &ArtifactManifest) -> Result<(), String> {
    if manifest.format != ARTIFACT_FORMAT {
        return Err(artifact_error("format is not openflare-artifact"));
    }
    if manifest.schema_version != ARTIFACT_SCHEMA_VERSION {
        return Err(artifact_error("unsupported artifact schemaVersion"));
    }
    if manifest.producer.tool != "of"
        || !valid_producer_version(&manifest.producer.version)
        || !valid_producer_version(&manifest.producer.crate_version)
        || !valid_producer_revision(&manifest.producer.revision)
    {
        return Err(artifact_error("producer identity is invalid"));
    }
    plane::valid_plane_id("worker name", &manifest.worker.name)?;
    if let Some(tag) = manifest.worker.tag.as_deref() {
        if tag.is_empty() {
            return Err(artifact_error("worker tag must be null or non-empty"));
        }
        plane::validate_plane_version_tag(tag)?;
    }
    if manifest.deployment.plane_api != PLANE_API {
        return Err(artifact_error("unsupported plane API version"));
    }
    if manifest.deployment.entrypoint != manifest.main_module {
        return Err(artifact_error(
            "deployment entrypoint does not match mainModule",
        ));
    }
    for key in manifest.deployment.vars.keys() {
        plane::validate_binding_name(key)?;
    }
    let mut secrets = BTreeSet::new();
    for key in &manifest.deployment.secret_bindings {
        plane::validate_binding_name(key)?;
        if !secrets.insert(key) {
            return Err(artifact_error("duplicate secret binding declaration"));
        }
    }
    if manifest.deployment.secret_bindings.len() != secrets.len() {
        return Err(artifact_error("secret binding list is not deterministic"));
    }
    if let Some(version_metadata) = &manifest.deployment.version_metadata {
        plane::validate_binding_name(version_metadata)?;
    }
    let resolution = &manifest.deployment.resolution;
    if resolution.bindings != "plane-resources-unresolved"
        || resolution.queue_consumers != "plane-resources-unresolved"
        || resolution.tail_consumers != "worker-names-unresolved"
        || resolution.secret_bindings != "existing-values-required"
    {
        return Err(artifact_error("deployment resolution markers are invalid"));
    }
    validate_deployment_schema(manifest)
}

fn verify_bundle(dir: &Path, manifest: &ArtifactManifest) -> Result<(), String> {
    let bundle = &manifest.bundle;
    if bundle.format != BUNDLE_FORMAT
        || bundle.schema_version != u32::from(of_config::SCHEMA_VERSION)
    {
        return Err(artifact_error("unsupported runtime bundle descriptor"));
    }
    if !lower_hex64(&bundle.digest) || !lower_hex64(&bundle.sha256) {
        return Err(artifact_error(
            "bundle digests must be lowercase sha256 hex",
        ));
    }
    if bundle.path != format!("bundle/{}", bundle.digest) {
        return Err(artifact_error("bundle path does not match its digest"));
    }
    if bundle.size > MAX_BUNDLE_DOCUMENT_BYTES {
        return Err(artifact_error(format!(
            "bundle exceeds the {} MiB format limit",
            MAX_BUNDLE_DOCUMENT_BYTES / (1024 * 1024)
        )));
    }
    let bytes = read_file_capped(
        &dir.join(&bundle.path),
        MAX_BUNDLE_DOCUMENT_BYTES,
        "bundle",
        &format!(
            "bundle exceeds the {} MiB format limit",
            MAX_BUNDLE_DOCUMENT_BYTES / (1024 * 1024)
        ),
    )?;
    if bytes.len() as u64 != bundle.size || sha256_hex(&bytes) != bundle.sha256 {
        return Err(artifact_error("bundle payload digest/size mismatch"));
    }
    let stored_json: Value = serde_json::from_slice(&bytes)
        .map_err(|_| artifact_error("bundle stored document is not JSON"))?;
    if canonical_bytes(&stored_json) != bytes {
        return Err(artifact_error(
            "bundle stored document is not canonical JSON",
        ));
    }
    let parsed = VersionBundle::parse_stored(&bytes).map_err(|e| e.to_string())?;
    if parsed.digest() != bundle.digest {
        return Err(artifact_error("bundle runtime digest does not verify"));
    }
    let parsed_manifest = parsed.manifest();
    if parsed_manifest.main_module != manifest.main_module
        || parsed_manifest.compatibility_date != manifest.compatibility.date
        || parsed_manifest.compatibility_flags != manifest.compatibility.flags
    {
        return Err(artifact_error(
            "bundle compatibility/main metadata mismatch",
        ));
    }
    let modules = module_entries(&parsed)?;
    if modules != manifest.modules {
        return Err(artifact_error(
            "manifest module table does not match bundle contents",
        ));
    }
    let workflow_value = Value::Array(manifest.deployment.workflows.clone());
    let workflow_declarations = plane::plane_workflow_declarations(Some(&workflow_value))?;
    if !workflow_declarations.is_empty() {
        let esm_sources = parsed
            .manifest()
            .modules
            .iter()
            .filter_map(|module| match module {
                Module::EsModule(module) => Some(module.text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        for declaration in workflow_declarations {
            if declaration
                .script_name
                .as_deref()
                .is_none_or(|script| script == manifest.worker.name)
            {
                worker_pkg::validate_workflow_entrypoint_class(
                    &esm_sources,
                    &declaration.class_name,
                )
                .map_err(|e| artifact_error(format!("workflow '{}': {e}", declaration.name)))?;
            }
        }
    }
    Ok(())
}

fn verify_assets(dir: &Path, manifest: &ArtifactManifest) -> Result<(), String> {
    let Some(assets) = &manifest.assets else {
        return Ok(());
    };
    plane::validate_binding_name(&assets.binding)?;
    let am = &assets.manifest;
    if !lower_hex64(&am.sha256) || am.path != format!("assets/manifests/{}", am.sha256) {
        return Err(artifact_error("asset manifest path/digest is invalid"));
    }
    if am.size > MAX_ASSET_MANIFEST_BYTES {
        return Err(artifact_error(
            "asset manifest exceeds the plane 1 MiB ingress limit",
        ));
    }
    let bytes = read_file_capped(
        &dir.join(&am.path),
        MAX_ASSET_MANIFEST_BYTES,
        "asset manifest",
        "asset manifest exceeds the plane 1 MiB ingress limit",
    )?;
    if bytes.len() as u64 != am.size || sha256_hex(&bytes) != am.sha256 {
        return Err(artifact_error("asset manifest digest/size mismatch"));
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| artifact_error("asset manifest is not JSON"))?;
    if canonical_bytes(&value) != bytes {
        return Err(artifact_error("asset manifest is not canonical JSON"));
    }
    if value.get("schemaVersion") != Some(&serde_json::json!(1)) {
        return Err(artifact_error(
            "asset manifest schemaVersion is unsupported",
        ));
    }
    let html = value.get("htmlHandling").and_then(Value::as_str);
    let not_found = value.get("notFoundHandling").and_then(Value::as_str);
    if html != Some(am.html_handling.as_str()) || not_found != Some(am.not_found_handling.as_str())
    {
        return Err(artifact_error("asset handling metadata mismatch"));
    }
    // Equality with the typed fields is not enough: an untrusted producer
    // controls both copies, so a bogus mode would pass the comparison above
    // and then drive asset request normalization for the tenant. Require
    // membership in the same allowed sets the producer and the plane pre-upload validator enforce.
    if !html.is_some_and(|v| worker_pkg::ALLOWED_HTML_HANDLING.contains(&v)) {
        return Err(artifact_error("asset manifest htmlHandling is invalid"));
    }
    if !not_found.is_some_and(|v| worker_pkg::ALLOWED_NOT_FOUND_HANDLING.contains(&v)) {
        return Err(artifact_error("asset manifest notFoundHandling is invalid"));
    }
    let files = value
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| artifact_error("asset manifest files missing"))?;
    if files.len() as u64 != am.files {
        return Err(artifact_error("asset manifest file count mismatch"));
    }
    if files.len() > MAX_ASSET_FILES {
        return Err(artifact_error(
            "asset manifest exceeds the plane 8192-file limit",
        ));
    }
    let mut referenced = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut sorted = true;
    let mut previous: Option<String> = None;
    let mut total_asset_bytes = 0_u64;
    for file in files {
        let object = file
            .as_object()
            .ok_or_else(|| artifact_error("asset manifest file entry must be an object"))?;
        for key in object.keys() {
            if !matches!(key.as_str(), "path" | "sha256" | "size" | "mime") {
                return Err(artifact_error(
                    "asset manifest file entry has an unknown field",
                ));
            }
        }
        let path = file.get("path").and_then(Value::as_str).unwrap_or_default();
        let digest = file
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let size = file.get("size").and_then(Value::as_u64);
        let mime = file.get("mime").and_then(Value::as_str).unwrap_or_default();
        if path.is_empty() || !lower_hex64(digest) || size.is_none() {
            return Err(artifact_error("asset manifest file entry is invalid"));
        }
        let size = size.unwrap();
        if !plane::valid_plane_asset_path(path) {
            return Err(artifact_error(
                "asset manifest file path is invalid for the plane",
            ));
        }
        if size > MAX_ASSET_OBJECT_BYTES {
            return Err(artifact_error(
                "asset file exceeds the plane 8 MiB object limit",
            ));
        }
        if mime.is_empty() || mime.len() > 128 || !mime.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(artifact_error(
                "asset manifest MIME type is invalid for the plane",
            ));
        }
        total_asset_bytes = total_asset_bytes
            .checked_add(size)
            .ok_or_else(|| artifact_error("asset manifest size overflow"))?;
        if !paths.insert(path.to_string()) {
            return Err(artifact_error("duplicate asset request path"));
        }
        if let Some(prev) = &previous {
            if prev.as_str() >= path {
                sorted = false;
            }
        }
        previous = Some(path.to_string());
        referenced.insert(digest.to_string());
    }
    if total_asset_bytes > MAX_ASSET_TOTAL_BYTES {
        return Err(artifact_error("assets exceed the plane 512 MiB team quota"));
    }
    if !sorted {
        return Err(artifact_error(
            "asset manifest files are not deterministically ordered",
        ));
    }
    let mut objects = BTreeSet::new();
    let mut previous_object: Option<&str> = None;
    for object in &assets.objects {
        if !lower_hex64(&object.sha256)
            || object.path != format!("assets/objects/{}", object.sha256)
            || !objects.insert(object.sha256.clone())
        {
            return Err(artifact_error("asset object list is invalid or duplicated"));
        }
        if previous_object.is_some_and(|previous| previous >= object.sha256.as_str()) {
            return Err(artifact_error(
                "asset object list is not canonically ordered",
            ));
        }
        if object.size > MAX_ASSET_OBJECT_BYTES {
            return Err(artifact_error(
                "asset object exceeds the plane 8 MiB object limit",
            ));
        }
        previous_object = Some(object.sha256.as_str());
    }
    if referenced != objects {
        return Err(artifact_error(
            "asset objects do not exactly match asset manifest references",
        ));
    }
    let object_sizes: BTreeMap<&str, u64> = assets
        .objects
        .iter()
        .map(|object| (object.sha256.as_str(), object.size))
        .collect();
    for file in files {
        let digest = file
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let size = file.get("size").and_then(Value::as_u64).unwrap_or_default();
        if object_sizes.get(digest).copied() != Some(size) {
            return Err(artifact_error(
                "asset object size does not match manifest entry",
            ));
        }
    }
    Ok(())
}

/// Strictly verify one artifact directory and return its typed manifest. This
/// is the same contract the trusted git-runner must enforce before uploading:
/// canonical schema, exact file inventory, runtime-bundle self-verification,
/// asset referential integrity, and the schema-v1 artifact digest.
pub fn verify_openflare_artifact(dir: &Path) -> Result<ArtifactManifest, String> {
    let (files, dirs) = scan_tree(dir)?;
    let manifest_path = dir.join(MANIFEST_FILE);
    let manifest_bytes = read_file_capped(
        &manifest_path,
        MAX_MANIFEST_BYTES as u64,
        "manifest.json",
        "manifest.json exceeds the 1 MiB format limit",
    )?;
    let manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| artifact_error(format!("parse manifest.json: {e}")))?;
    let manifest_value = serde_json::to_value(&manifest)
        .map_err(|e| artifact_error(format!("re-encode manifest.json: {e}")))?;
    if canonical_bytes(&manifest_value) != manifest_bytes {
        return Err(artifact_error(
            "manifest.json is not canonical schema bytes",
        ));
    }
    verify_manifest_semantics(&manifest)?;
    expect_spec(&manifest.integrity.specification)?;
    if manifest.integrity.algorithm != DIGEST_ALGORITHM
        || !lower_hex64(&manifest.integrity.artifact)
    {
        return Err(artifact_error(
            "artifact integrity algorithm/digest is invalid",
        ));
    }

    let Some(manifest_scanned) = files.get(MANIFEST_FILE) else {
        return Err(artifact_error("manifest.json missing from file inventory"));
    };
    if manifest_scanned.size != manifest_bytes.len() as u64
        || manifest_scanned.sha256 != sha256_hex(&manifest_bytes)
    {
        return Err(artifact_error("internal error: manifest scan mismatch"));
    }
    let mut payloads = Vec::new();
    for (path, scanned) in &files {
        if path == MANIFEST_FILE {
            continue;
        }
        payloads.push(ArtifactFileRef {
            path: path.clone(),
            sha256: scanned.sha256.clone(),
            size: scanned.size,
        });
    }
    payloads.sort_by(|a, b| utf16_cmp(&a.path, &b.path));
    let mut zeroed = manifest.clone();
    zeroed.integrity.artifact = ZERO_DIGEST.to_string();
    let actual = sha256_hex(&digest_preimage(&zeroed, &payloads)?);
    if actual != manifest.integrity.artifact {
        return Err(artifact_error("artifact digest mismatch"));
    }

    let expected = expected_payload_refs(&manifest);
    if expected != payloads {
        return Err(artifact_error(
            "artifact file inventory does not exactly match manifest references",
        ));
    }
    let mut expected_dirs = BTreeSet::from([String::new(), "bundle".to_string()]);
    if manifest.assets.is_some() {
        expected_dirs.insert("assets".to_string());
        expected_dirs.insert("assets/manifests".to_string());
        expected_dirs.insert("assets/objects".to_string());
    }
    if dirs != expected_dirs {
        return Err(artifact_error("artifact directory layout is not exact"));
    }
    verify_bundle(dir, &manifest)?;
    verify_assets(dir, &manifest)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(
        max_file_bytes: u64,
        max_files: usize,
        max_directories: usize,
        max_total_bytes: u64,
    ) -> ScanLimits {
        ScanLimits {
            max_file_bytes,
            max_files,
            max_directories,
            max_total_bytes,
        }
    }

    #[test]
    fn scan_tree_rejects_files_above_the_per_file_cap() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("large"), b"0123456789").unwrap();
        let err = scan_tree_with_limits(tmp.path(), limits(9, 10, 10, 100)).unwrap_err();
        assert!(err.contains("exceeds the"), "{err}");
    }

    #[test]
    fn scan_tree_rejects_more_files_than_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("one"), b"1").unwrap();
        std::fs::write(tmp.path().join("two"), b"2").unwrap();
        let err = scan_tree_with_limits(tmp.path(), limits(10, 1, 10, 100)).unwrap_err();
        assert!(err.contains("more than 1 files"), "{err}");
    }

    #[test]
    fn scan_tree_rejects_more_total_bytes_than_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("one"), b"0123456789").unwrap();
        std::fs::write(tmp.path().join("two"), b"0123456789").unwrap();
        let err = scan_tree_with_limits(tmp.path(), limits(10, 10, 10, 19)).unwrap_err();
        assert!(err.contains("total limit"), "{err}");
    }

    #[test]
    fn scan_tree_rejects_more_directories_than_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("nested")).unwrap();
        let err = scan_tree_with_limits(tmp.path(), limits(10, 10, 1, 100)).unwrap_err();
        assert!(err.contains("more than 1 directories"), "{err}");
    }

    #[test]
    fn cron_shapes_apply_the_desired_state_grammar_and_length_bound() {
        fn crons(expression: &str) -> Vec<Value> {
            vec![serde_json::json!({
                "scheduleId": "cron:worker:0",
                "expression": expression
            })]
        }

        validate_cron_shapes(&crons("*/15 * * * *")).unwrap();

        // A five-field expression that is otherwise well formed but exceeds
        // the desired-state length cap.
        let oversized = format!("{} * * * *", vec!["0"; 70].join(","));
        assert!(oversized.len() > snapshot_protocol::compute_desired::MAX_CRON_EXPR_LEN);
        for expression in ["", "not a cron", "60 * * * *", oversized.as_str()] {
            assert!(
                validate_cron_shapes(&crons(expression)).is_err(),
                "{expression:?}"
            );
        }
    }
}
