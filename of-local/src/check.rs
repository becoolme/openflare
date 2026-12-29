//! `of check` — pre-flight "can this worker deploy" validation.
//!
//! Runs the identical pipeline a real deploy runs — wrangler/of.toml
//! normalization, pack assembly (module table, binding projection, DO
//! context), bundle materialization — then wraps the packed worker in
//! a synthetic one-tenant `ComputeDesired` and calls the SAME
//! `ComputeDesired::validate` a cell applies to every snapshot. The
//! report therefore covers every deploy-blocking check that is
//! computable without live state.
//!
//! Honest limits (state-dependent, unverifiable offline):
//! - `service` binding targets resolve against deployed workers —
//!   `assemble` fails closed on a miss, so a worker dir that binds a
//!   sibling reports "unknown worker" rather than "probably fine".
//! - Secret *values* (`[secrets]` refs, secrets-store derived refs)
//!   are not provisioned here — declared refs are shape-checked but
//!   existence is verified at real deploy time.
//! - Cell capability admission (ACK bits) is server-side only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use sha2::Digest;
use snapshot_protocol::compute_desired::{
    BindingDesired, ComputeDesired, DoClassDesired, RouteDesired, TenantDesired, VersionDesired,
    WorkerDesired,
};

use crate::state::LocalState;
use crate::worker_pkg::{assemble, gather_dir_for_env_preview_sandbox, DeployOverrides};
use crate::LocalError;

/// Synthetic ids for the validation snapshot — identifier-charset
/// clean, never persisted.
const CHECK_CELL: &str = "check-cell";
const CHECK_TENANT: &str = "check-tenant";

/// Machine-readable `of check` report.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckReport {
    /// Worker name from the resolved config (`--name`/env applied).
    pub name: String,
    /// True when every stage the check can evaluate passed.
    pub ok: bool,
    /// Binding names + types that survived projection, e.g.
    /// `kv:KV`, `versionMetadata:CF_VERSION_METADATA`.
    pub bindings: Vec<String>,
    /// Files gathered into the pack (main + discovered modules,
    /// rules-typed text/data/wasm, assets excluded).
    pub files: usize,
    /// Content-addressed version id a real deploy of this exact
    /// content would mint — lets CI see whether a change would roll
    /// a new version.
    pub version_id: String,
    /// sha256 digest of the canonical runtime bundle assembled during
    /// validation.
    pub bundle_digest: String,
    /// Byte length of the canonical stored bundle document.
    pub bundle_bytes: u64,
}

/// Run the full offline-deployable validation for `worker_dir`.
/// `overrides` carries `--env`/`--var`/`--tag` the same way deploy
/// consumes them, so the checked artifact is byte-identical to what
/// a deploy would produce.
pub fn check_worker(
    worker_dir: &Path,
    overrides: &DeployOverrides,
) -> Result<CheckReport, LocalError> {
    let g = gather_dir_for_env_preview_sandbox(
        worker_dir,
        overrides.env_name.as_deref(),
        overrides.is_preview,
        overrides.config_sandbox,
    )?;
    let files = g.files.len();
    let name = overrides
        .name
        .clone()
        .unwrap_or_else(|| g.meta.name.clone());
    // DO/Workflow validation needs a key-derivation context for
    // uniqueKeys and migration lineage. Check mints a synthetic one:
    // the pepper never persists (the pack is validated and dropped),
    // and the empty prior class set is exactly right for first-deploy
    // validation — a rename/delete referencing already-deployed
    // classes cannot be verified offline either way, and dev/deploy
    // re-validate against live state.
    let do_ctx = crate::worker_pkg::DoPackCtx {
        pepper: [0x63; 32],
        prior_classes: &[],
        deleted_unique_keys: &[],
    };
    let pkg = assemble(g, overrides, CHECK_TENANT, &|_| None, Some(&do_ctx))?;
    validate_packed_worker(&pkg, overrides)?;

    let bindings = pkg.bindings.iter().map(binding_label).collect();
    Ok(CheckReport {
        name,
        ok: true,
        bindings,
        files,
        version_id: LocalState::version_id_for_check(&pkg),
        bundle_digest: pkg.digest.clone(),
        bundle_bytes: pkg.stored_document.len() as u64,
    })
}

/// Synthetic validation worker id for one worker name. Artifact assembly
/// uses the same id so a service binding that names the deploying worker
/// resolves as a genuine self-reference rather than as a fabricated stub.
pub(crate) fn validation_worker_id(worker_name: &str) -> String {
    format!("check-{worker_name}")
}

/// Validate one packed worker inside the same synthetic one-tenant
/// snapshot `of check` uses. Artifact building reuses this check but
/// discards every synthetic id/ref produced by the standalone packer;
/// the snapshot exists only to exercise the production desired-state
/// validator before anything is published.
pub(crate) fn validate_packed_worker(
    pkg: &crate::worker_pkg::PackedWorker,
    overrides: &DeployOverrides,
) -> Result<(), LocalError> {
    validate_packed_worker_with_reference_stubs(pkg, overrides, &BTreeSet::new(), false)
}

/// [`validate_packed_worker`] plus synthetic stub workers for references
/// whose existence is intentionally outside the offline trust boundary.
/// Artifact building uses this for logical service/tail targets: shape,
/// uniqueness, self-tail rejection and local cycle behavior still exercise
/// the production validator, while target existence remains the trusted
/// control-plane runner's job. The stubs have no outgoing service edges,
/// so no fabricated cross-target graph is implied.
pub(crate) fn validate_packed_worker_with_reference_stubs(
    pkg: &crate::worker_pkg::PackedWorker,
    overrides: &DeployOverrides,
    reference_worker_ids: &BTreeSet<String>,
    plane_resolution_mode: bool,
) -> Result<(), LocalError> {
    // Synthetic snapshot around the packed worker — the same
    // validator a cell runs on every signed snapshot. The real
    // versionId/digest are reused so format checks exercise
    // production values, not placeholders.
    let active_version = VersionDesired {
        version_id: LocalState::version_id_for_check(pkg),
        artifact_digest: pkg.digest.clone(),
        compatibility_date: pkg.compatibility_date.clone(),
        compatibility_flags: pkg.compatibility_flags.clone(),
        tag: overrides.tag.clone().unwrap_or_default(),
        created_at: chrono::Utc::now().to_rfc3339(),
    };
    let worker_id = validation_worker_id(&pkg.name);
    let synthetic_do_class = |owner: &str, class_name: &str| DoClassDesired {
        class_name: class_name.to_string(),
        unique_key: hex::encode(sha2::Sha256::digest(
            format!("artifact-unresolved-do:{owner}:{class_name}").as_bytes(),
        )),
        enable_sql: false,
        from_worker_id: None,
    };
    let mut own_durable_object_classes = pkg.durable_object_classes.clone();
    let mut external_durable_object_classes: BTreeMap<String, Vec<DoClassDesired>> =
        BTreeMap::new();
    if plane_resolution_mode {
        // Durable Object class existence is control-plane state, not artifact
        // content. Model only the classes required by logical bindings so the
        // standalone desired-state validator can still check shapes and
        // uniqueness; the trusted runner performs the real existence and
        // storage-mode reconciliation before activation.
        for binding in &pkg.bindings {
            let BindingDesired::DurableObject(durable_object) = binding else {
                continue;
            };
            if let Some(target) = durable_object
                .service_worker_id
                .as_deref()
                .filter(|target| *target != worker_id)
            {
                if reference_worker_ids.contains(target) {
                    let classes = external_durable_object_classes
                        .entry(target.to_string())
                        .or_default();
                    if !classes
                        .iter()
                        .any(|class| class.class_name == durable_object.class_name)
                    {
                        classes.push(synthetic_do_class(target, &durable_object.class_name));
                    }
                }
            } else if !own_durable_object_classes
                .iter()
                .any(|class| class.class_name == durable_object.class_name)
            {
                own_durable_object_classes
                    .push(synthetic_do_class(&worker_id, &durable_object.class_name));
            }
        }
    }
    let mut workers = vec![WorkerDesired {
        network_id: None,
        tcp_routes: Vec::new(),
        cache: None,
        worker_id: worker_id.clone(),
        name: pkg.name.clone(),
        active_version: active_version.clone(),
        bindings: pkg.bindings.clone(),
        // `of check` is a validation snapshot, not a preview
        // deploy — `cloudflare.config.*` evaluates with
        // isPreview = false.
        preview: None,
        routes: overrides
            .hostnames
            .iter()
            .map(|h| RouteDesired {
                hostname: h.clone(),
            })
            .collect(),
        crons: pkg.crons.clone(),
        queue_consumers: pkg.queue_consumers.clone(),
        observability: pkg.observability.clone(),
        streaming_tail_consumers: pkg.streaming_tail_consumers.clone(),
        durable_object_classes: own_durable_object_classes,
        containers: pkg.containers.clone(),
        workflows: pkg.workflows.clone(),
        tail_consumers: pkg.tail_consumers.clone(),
        quotas: pkg.quotas.clone(),
        traffic_split: Vec::new(),
        placement_generation: 0,
    }];
    let mut used_names = std::collections::BTreeSet::from([pkg.name.clone()]);
    for reference_id in reference_worker_ids {
        if reference_id == &worker_id {
            continue;
        }
        let mut index = 0_u32;
        let stub_name = loop {
            let candidate = format!("artifact-ref-{index}");
            if used_names.insert(candidate.clone()) {
                break candidate;
            }
            index += 1;
        };
        workers.push(WorkerDesired {
            network_id: None,
            tcp_routes: Vec::new(),
            cache: None,
            worker_id: reference_id.clone(),
            name: stub_name,
            active_version: active_version.clone(),
            bindings: Vec::new(),
            preview: None,
            routes: Vec::new(),
            crons: Vec::new(),
            queue_consumers: Vec::new(),
            observability: None,
            streaming_tail_consumers: Vec::new(),
            durable_object_classes: external_durable_object_classes
                .get(reference_id)
                .cloned()
                .unwrap_or_default(),
            containers: Vec::new(),
            workflows: Vec::new(),
            tail_consumers: Vec::new(),
            quotas: pkg.quotas.clone(),
            traffic_split: Vec::new(),
            placement_generation: 0,
        });
    }
    let desired = ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: snapshot_protocol::compute_desired::SCHEMA_VERSION,
        cell_id: CHECK_CELL.to_string(),
        revision: 1,
        tenants: vec![TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: CHECK_TENANT.to_string(),
            workers,
            flagship_apps: pkg.flagship_apps.clone(),
        }],
        deletions: Vec::new(),
    };
    desired
        .validate()
        .map_err(|e| LocalError::WorkerOwned(format!("desired: {e}")))
}

fn binding_label(b: &BindingDesired) -> String {
    let ty = serde_json::to_value(b)
        .ok()
        .and_then(|v| v.get("type").and_then(|t| t.as_str().map(String::from)))
        .unwrap_or_else(|| "unknown".to_string());
    format!("{ty}:{}", b.name())
}
