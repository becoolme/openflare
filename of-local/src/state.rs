//! `state/state.json` — typed local truth (schema v2). The envelope is
//! always a pure function of this document (`revision` included), so a
//! torn or missing envelope is fully recoverable by re-signing.
//!
//! v2 (T17/F2): version records carry their OWN bindings/var values/
//! crons/quotas — matching platform semantics where `varValuesDigest`
//! and the binding set are part of version identity (`ofAdapter.ts`
//! `computeVersionSha`). Rollback therefore restores a version's whole
//! behavior, not just its code. `var_ref` embeds a content hash of the
//! var set, so `vars.json` can hold EVERY stored version's entries as
//! a union — the crash window between the vars write and the envelope
//! write can never leave the published revision pointing at missing
//! keys.
use crate::{LocalError, WorkerStatus};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use snapshot_protocol::compute_desired::{
    BindingDesired, ComputeDesired, CronDesired, RouteDesired, TenantDesired, VersionDesired,
    WorkerDesired, WorkerQuotas,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
pub const STATE_SCHEMA_VERSION: u8 = 2;

/// Hard ceiling for `max_versions_per_worker` — bounds state size.
pub const MAX_VERSIONS_CEILING: u32 = 256;
/// Default retained versions per worker (platform-parity ballpark).
pub const DEFAULT_MAX_VERSIONS: u32 = 64;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalState {
    pub schema_version: u8,
    pub cell_id: String,
    pub tenant_id: String,
    /// Monotone publish counter — every mutating op bumps it exactly
    /// once; the envelope fence rejects anything ≤ a delivered rev.
    pub revision: u64,
    /// Retained versions per worker; evicting the oldest non-active
    /// version is the F4 fix (a full history must not brick deploys).
    #[serde(default = "default_max_versions")]
    pub max_versions_per_worker: u32,
    /// System module digests seeded at init (facade dist) — GC keeps
    /// these objects even though no worker version references them.
    #[serde(default)]
    pub system_objects: BTreeSet<String>,
    /// `worker name → record`. BTreeMap = deterministic desired order.
    pub workers: BTreeMap<String, WorkerRecord>,
    /// Tenant-level Flagship app store — flag definitions ride the
    /// desired doc's tenant section so edits propagate without a
    /// redeploy (CF ≤30s propagation analog). `#[serde(default)]`
    /// keeps pre-feature state files loadable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flagship_apps: Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>,
    /// #416: signed DO deletion tombstones accumulated from explicit
    /// `deleted_classes` migrations on activating deploys. Projected
    /// into every desired document (`to_desired`) so the host purges
    /// exactly those storage directories -- without them the sweep
    /// retains deleted classes' data forever, and a later re-add of
    /// the name would resurrect it. Standalone has no control-plane
    /// ack channel to prune consumed tombstones with, so the list is
    /// retained; projection caps it at the protocol maximum (host
    /// tombstones union monotonically, so earlier revisions already
    /// carried the dropped tail to any host that applied them).
    /// `#[serde(default)]` keeps pre-feature state files loadable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub do_deletions: Vec<snapshot_protocol::compute_desired::DeletionDesired>,
}

fn default_max_versions() -> u32 {
    DEFAULT_MAX_VERSIONS
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerRecord {
    /// Stable identifier assigned at first deploy.
    pub worker_id: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// `of dev` inbound TCP ports (wrangler `connect`), worker-level
    /// like hostnames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_ports: Vec<u16>,
    /// Immutable versions; `active_version_id` selects which serves.
    #[serde(default)]
    pub versions: Vec<VersionRecord>,
    #[serde(default)]
    pub active_version_id: Option<String>,
}

/// Lifecycle of one stored version.
///
/// Only one version per worker may be `Active`; `Preview` versions
/// are uploaded but not selected by `activeVersionId`, and `Archived`
/// versions are historical. The status is deliberately NOT part of
/// version identity (see [`LocalState::version_id`]), so previewing a
/// version and later promoting it cannot mint a second id.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VersionStatus {
    /// Historical version that is neither active nor being previewed.
    #[default]
    Archived,
    /// Uploaded by `deploy --preview`; never served until promoted.
    Preview,
    /// The version selected by `activeVersionId` and projected into
    /// the signed desired document.
    Active,
}

/// One immutable version — code identity PLUS everything that decides
/// runtime behavior (platform `OfWorkerVersion` parity, F2).
///
/// Deliberately NOT `deny_unknown_fields`: a cell running an older
/// build must be able to read a `state.json` written by a newer build
/// that added version-scoped fields. Dropping an unknown field is safe
/// here (the state is re-projected through `to_desired`, and the host
/// re-validates), whereas failing the decode bricks the tenant on a
/// rollback. Same downgrade rule #48 established for `observability`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRecord {
    pub version_id: String,
    pub artifact_digest: String,
    pub compatibility_date: String,
    #[serde(default)]
    pub compatibility_flags: Vec<String>,
    /// Lifecycle status. Missing on state files written before the
    /// versioning MVP; `read` normalizes the active record to
    /// [`VersionStatus::Active`] and older non-active records to
    /// [`VersionStatus::Archived`].
    #[serde(default)]
    pub status: VersionStatus,
    /// Creation time (unix ms). Metadata only — excluded from version
    /// identity, so redeploying the same input keeps the same id.
    #[serde(default)]
    pub created_at_unix_ms: u64,
    /// Creator identity when the caller can provide one. Standalone
    /// mode has no authenticated principal, so this is `None` today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Hash of the behavior/config half of the version record
    /// (`cfg_<sha256-prefix>`). Included for diagnostics; the bundle
    /// itself stays content-addressed by `artifact_digest`.
    #[serde(default)]
    pub config_hash: String,
    /// Desired bindings resolved at deploy time (var refs are
    /// content-hash scoped — see `worker_pkg`).
    #[serde(default)]
    pub bindings: Vec<BindingDesired>,
    /// `varRef → value` for THIS version's var bindings.
    #[serde(default)]
    pub var_values: BTreeMap<String, String>,
    #[serde(default)]
    pub crons: Vec<CronDesired>,
    /// T37b: the set of queues the worker consumes when this version is activated (CF semantics --
    /// consumer relations follow the version, and rollback restores the original consumption relations).
    #[serde(default)]
    pub queue_consumers: Vec<snapshot_protocol::compute_desired::QueueConsumerDesired>,
    /// `[observability]` — version-scoped collection gates; a
    /// rollback restores the earlier gates with the version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observability: Option<snapshot_protocol::compute_desired::ObservabilityDesired>,
    /// Streaming tail consumers — version-scoped like `tail_consumers`
    /// (CF treats `streaming_tail_consumers` as a deploy-time setting;
    /// rollback restores the earlier set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streaming_tail_consumers: Vec<snapshot_protocol::compute_desired::TailConsumerDesired>,
    /// P3c-1: the DO class set declared by this version (migrations were already
    /// resolved to the final set at pack time, `uniqueKey` is fixed; rollback restores the original declaration --
    /// the storage identity of the `renamed_classes` lineage follows the version).
    #[serde(default)]
    pub durable_object_classes: Vec<snapshot_protocol::compute_desired::DoClassDesired>,
    /// M2.2: container-enabled DO class declarations for this version.
    /// Like DO classes/workflows they roll back with the version; absent on
    /// old state files means no containers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<snapshot_protocol::compute_desired::ContainerDesired>,
    /// W1: the workflow set declared by this version (`uniqueKey` was already
    /// derived at pack time; the same-worker restriction has passed). skip-if-empty keeps old version records
    /// byte compatible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<snapshot_protocol::compute_desired::WorkflowDesired>,
    /// Tail Workers this version forwards invocation events to. Resolved
    /// to same-tenant worker ids at pack time; rollback restores the
    /// version's consumer set. skip-if-empty keeps old records
    /// byte-compatible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tail_consumers: Vec<snapshot_protocol::compute_desired::TailConsumerDesired>,
    /// CF `--tag` — the version's user label (`versionMetadata.tag`).
    /// `""` = untagged. Part of version identity (the binding exposes
    /// it), so `version_id` does NOT strip it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    pub quotas: WorkerQuotas,
}

/// Version metadata fields (`tag`, `created_at`) ride the wire only when
/// the version declares the `versionMetadata` binding — pre-
/// versionMetadata cells use `deny_unknown_fields` and would reject the
/// whole snapshot, so they must never see the fields otherwise.
fn version_metadata_fields(version: &VersionRecord) -> (String, String) {
    let has_version_metadata = version
        .bindings
        .iter()
        .any(|b| matches!(b, BindingDesired::VersionMetadata(_)));
    if !has_version_metadata {
        return (String::new(), String::new());
    }
    (
        version.tag.clone(),
        chrono::DateTime::from_timestamp_millis(version.created_at_unix_ms as i64)
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default(),
    )
}

/// PREVIEW: stable instance id for `<worker_id>` serving
/// `<version_id>`. Deterministic (a re-converge of the same desired
/// state must not churn sockets) and SHORT: the id ends up in a
/// `<gen>/sock/<id>.sock` path, and `sun_path` is 104 bytes.
pub fn preview_instance_id(worker_id: &str, version_id: &str) -> String {
    let digest = hex::encode(sha2::Sha256::digest(version_id.as_bytes()));
    format!("{worker_id}.pv{}", &digest[..8])
}

/// PREVIEW: worker display name for an instance — unique per tenant,
/// a valid lowercase DNS label (no `--`), and derived from the
/// production name so logs/status stay readable.
pub fn preview_instance_name(name: &str, version_id: &str) -> String {
    let digest = hex::encode(sha2::Sha256::digest(version_id.as_bytes()));
    let suffix = format!("-pv{}", &digest[..8]);
    let keep = snapshot_protocol::compute_desired::MAX_WORKER_NAME_LEN
        .saturating_sub(suffix.len())
        .max(1);
    let mut base: String = name.chars().take(keep).collect();
    while base.ends_with('-') {
        base.pop();
    }
    format!("{base}{suffix}")
}

/// PREVIEW: project one stored preview version into the worker
/// instance the host renders and routes. Everything that would let a
/// preview act as the production version is dropped here (and the
/// protocol validator rejects a snapshot that reintroduces it):
///
/// - no routes (the preview hostname is host-derived),
/// - no crons / queue consumers / workflows / tail consumers,
/// - no secret or secrets-store bindings (tenant secrets are not
///   version-scoped),
/// - no durable-object classes (previews may not share or fork DO
///   storage; a version declaring DOs is refused at preview time).
fn preview_worker_desired(
    worker: &WorkerRecord,
    name: &str,
    tenant_id: &str,
    version: &VersionRecord,
) -> WorkerDesired {
    let (tag, created_at) = version_metadata_fields(version);
    let instance_id = preview_instance_id(&worker.worker_id, &version.version_id);
    WorkerDesired {
        network_id: None,
        tcp_routes: Vec::new(),
        cache: None,
        worker_id: instance_id.clone(),
        name: preview_instance_name(name, &version.version_id),
        active_version: VersionDesired {
            version_id: version.version_id.clone(),
            artifact_digest: version.artifact_digest.clone(),
            compatibility_date: version.compatibility_date.clone(),
            compatibility_flags: version.compatibility_flags.clone(),
            tag,
            created_at,
        },
        bindings: version
            .bindings
            .iter()
            .filter(|b| !b.delivers_tenant_secret())
            .map(|binding| match binding {
                BindingDesired::Hyperdrive(hyperdrive) => {
                    let mut scoped = hyperdrive.clone();
                    let (binding_id, synthetic_host) =
                        crate::worker_pkg::hyperdrive_binding_identity(
                            tenant_id,
                            &instance_id,
                            &scoped.name,
                        );
                    scoped.binding_id = binding_id;
                    scoped.synthetic_host = synthetic_host;
                    BindingDesired::Hyperdrive(scoped)
                }
                other => other.clone(),
            })
            .collect(),
        routes: Vec::new(),
        crons: Vec::new(),
        queue_consumers: Vec::new(),
        durable_object_classes: Vec::new(),
        containers: Vec::new(),
        workflows: Vec::new(),
        tail_consumers: Vec::new(),
        streaming_tail_consumers: Vec::new(),
        observability: version.observability.clone(),
        quotas: version.quotas.clone(),
        preview: Some(snapshot_protocol::compute_desired::PreviewDesired {
            worker_id: worker.worker_id.clone(),
            version_id: version.version_id.clone(),
        }),
        traffic_split: Vec::new(),
        placement_generation: 0,
    }
}
impl LocalState {
    pub fn new(cell_id: &str, tenant_id: &str) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            cell_id: cell_id.to_string(),
            tenant_id: tenant_id.to_string(),
            revision: 0,
            max_versions_per_worker: DEFAULT_MAX_VERSIONS,
            system_objects: BTreeSet::new(),
            workers: BTreeMap::new(),
            flagship_apps: Vec::new(),
            do_deletions: Vec::new(),
        }
    }

    pub fn cell_id(&self) -> &str {
        &self.cell_id
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    fn max_versions(&self) -> usize {
        self.max_versions_per_worker.clamp(1, MAX_VERSIONS_CEILING) as usize
    }

    /// Canonical behavior half of a version record — the input to both
    /// `versionId` and `configHash`. Lifecycle metadata (`versionId`,
    /// timestamps, status, creator, config hash itself) is removed so
    /// a lifecycle transition can never change content identity.
    ///
    /// Deriving the input from the record's own struct (instead of a
    /// hand-maintained `json!` list) makes every version-scoped field
    /// join identity automatically: a field added to `VersionRecord`
    /// — and therefore replayed by `to_desired`/rollback — cannot be
    /// silently deduped away by `apply_deploy` because someone forgot
    /// to copy it here. This was the root cause of repeated fail-open
    /// bugs (`queueConsumers`, `tailConsumers`, `observability`,
    /// `streamingTailConsumers`): a pure config change "deployed"
    /// successfully but never reached desired.
    fn identity_value(record: &VersionRecord) -> serde_json::Value {
        let mut canonical = serde_json::to_value(record).unwrap_or_default();
        if let Some(obj) = canonical.as_object_mut() {
            for metadata in [
                "versionId",
                "createdAtUnixMs",
                "createdBy",
                "status",
                "configHash",
            ] {
                obj.remove(metadata);
            }
        }
        canonical
    }

    /// Semantic version identity — `of_<sha256-prefix>` over the
    /// canonical behavior half of the record.
    ///
    /// Absent/skipped fields keep their old canonical bytes, so
    /// workers that never declared the newer fields retain their
    /// pre-feature version ids (no churn on upgrade). The lifecycle
    /// fields added by the versioning MVP are removed above, so ids
    /// minted before it remain byte-identical.
    pub(crate) fn version_id(pkg: &crate::worker_pkg::PackedWorker) -> String {
        let record = Self::version_record(pkg, String::new());
        let bytes = serde_json::to_vec(&Self::identity_value(&record)).unwrap_or_default();
        let digest = hex::encode(sha2::Sha256::digest(&bytes));
        format!("of_{}", &digest[..28])
    }

    /// `of check` reports the version id a real deploy would mint —
    /// same identity function, no state needed.
    pub(crate) fn version_id_for_check(pkg: &crate::worker_pkg::PackedWorker) -> String {
        Self::version_id(pkg)
    }

    fn config_hash(record: &VersionRecord) -> String {
        let bytes = serde_json::to_vec(&Self::identity_value(record)).unwrap_or_default();
        let digest = hex::encode(sha2::Sha256::digest(&bytes));
        format!("cfg_{}", &digest[..28])
    }

    /// One stored version record for `pkg` — shared by `version_id`
    /// (identity input) and `apply_deploy`/`apply_preview` (persisted
    /// row) so the two can never drift.
    fn version_record(pkg: &crate::worker_pkg::PackedWorker, version_id: String) -> VersionRecord {
        let mut record = VersionRecord {
            version_id,
            artifact_digest: pkg.digest.clone(),
            compatibility_date: pkg.compatibility_date.clone(),
            compatibility_flags: pkg.compatibility_flags.clone(),
            status: VersionStatus::Archived,
            created_by: None,
            config_hash: String::new(),
            bindings: pkg.bindings.clone(),
            var_values: pkg.var_values.clone(),
            crons: pkg.crons.clone(),
            queue_consumers: pkg.queue_consumers.clone(),
            streaming_tail_consumers: pkg.streaming_tail_consumers.clone(),
            tail_consumers: pkg.tail_consumers.clone(),
            observability: pkg.observability.clone(),
            durable_object_classes: pkg.durable_object_classes.clone(),
            containers: pkg.containers.clone(),
            workflows: pkg.workflows.clone(),
            tag: pkg.tag.clone(),
            created_at_unix_ms: chrono::Utc::now().timestamp_millis().max(0) as u64,
            quotas: pkg.quotas.clone(),
        };
        record.config_hash = Self::config_hash(&record);
        record
    }

    fn worker_entry(&mut self, pkg: &crate::worker_pkg::PackedWorker) -> &mut WorkerRecord {
        self.workers
            .entry(pkg.name.clone())
            .or_insert_with(|| WorkerRecord {
                worker_id: format!("w_{}", &pkg.first_deploy_id),
                hostnames: Vec::new(),
                tcp_ports: Vec::new(),
                versions: Vec::new(),
                active_version_id: None,
            })
    }

    /// Record one immutable version. `activate` selects whether the
    /// new version becomes the worker's active pointer (deploy) or
    /// stays a preview (deploy --preview).
    ///
    /// Activation keeps the legacy F4 behavior: identical content is
    /// deduped and the oldest NON-ACTIVE version is evicted past the
    /// cap. Preview never evicts (the MVP intentionally has no
    /// retention policy for previews) and never touches hostnames or
    /// `activeVersionId`.
    fn apply_packaged(
        &mut self,
        pkg: &crate::worker_pkg::PackedWorker,
        now_unix_ms: u64,
        activate: bool,
    ) -> Result<(String, String), &'static str> {
        let max = self.max_versions();
        let version_id = Self::version_id(pkg);
        let record = self.worker_entry(pkg);
        if activate {
            // Hostnames remain worker-level (platform parity — routes
            // are not versioned); redeployable, newest non-empty wins.
            // Preview deliberately skips this: a preview must not
            // change the live route map.
            if !pkg.hostnames.is_empty() {
                record.hostnames = pkg.hostnames.clone();
            }
            record.tcp_ports = pkg.tcp_ports.clone();
            let mut new_record = Self::version_record(pkg, version_id.clone());
            new_record.status = VersionStatus::Active;
            new_record.created_at_unix_ms = now_unix_ms;
            if !record.versions.iter().any(|v| v.version_id == version_id) {
                // F4: never refuse — evict oldest non-active first.
                while record.versions.len() >= max {
                    let pos = record
                        .versions
                        .iter()
                        .position(|v| record.active_version_id.as_ref() != Some(&v.version_id))
                        .ok_or("versions")?;
                    record.versions.remove(pos);
                }
                record.versions.push(new_record);
            } else if let Some(existing) = record
                .versions
                .iter_mut()
                .find(|v| v.version_id == version_id)
            {
                existing.status = VersionStatus::Active;
                if existing.created_at_unix_ms == 0 {
                    existing.created_at_unix_ms = now_unix_ms;
                }
            }
            for v in record.versions.iter_mut() {
                if v.version_id != version_id && v.status == VersionStatus::Active {
                    v.status = VersionStatus::Archived;
                }
            }
            record.active_version_id = Some(version_id.clone());
        } else {
            let mut new_record = Self::version_record(pkg, version_id.clone());
            new_record.status = VersionStatus::Preview;
            new_record.created_at_unix_ms = now_unix_ms;
            match record
                .versions
                .iter_mut()
                .find(|v| v.version_id == version_id)
            {
                Some(existing) => {
                    // Re-previewing the active version leaves it active;
                    // re-previewing any other stored version makes it the
                    // NEWEST preview: refresh `createdAtUnixMs` so the
                    // render order and the retention policy both treat it
                    // as the build the operator just asked for. Without
                    // this, re-previewing an old version could hand back
                    // a URL that is not projected (or is pruned by the
                    // same deploy's retention pass).
                    if record.active_version_id.as_deref() != Some(version_id.as_str()) {
                        existing.status = VersionStatus::Preview;
                        existing.created_at_unix_ms = now_unix_ms;
                    } else if existing.created_at_unix_ms == 0 {
                        existing.created_at_unix_ms = now_unix_ms;
                    }
                }
                None => record.versions.push(new_record),
            }
        }
        // #416: an activating deploy that explicitly deleted DO
        // classes records signed tombstones for their keys (deduped
        // by worker+key; idempotent across redeploys of the same
        // content). Preview never records: it does not serve, and
        // preview deploys with DO classes are refused upstream.
        if activate && !pkg.deleted_do_unique_keys.is_empty() {
            if let Some(worker_id) = self.workers.get(&pkg.name).map(|w| w.worker_id.clone()) {
                for key in &pkg.deleted_do_unique_keys {
                    self.record_do_tombstone(&worker_id, key);
                }
            }
        }
        Ok((version_id, pkg.digest.clone()))
    }

    /// Apply a normal deploy: activate the version (see
    /// [`LocalState::apply_packaged`]).
    pub fn apply_deploy(
        &mut self,
        pkg: &crate::worker_pkg::PackedWorker,
        now_unix_ms: u64,
    ) -> Result<(String, String), &'static str> {
        self.apply_packaged(pkg, now_unix_ms, true)
    }

    /// Store a preview version without changing `activeVersionId`.
    pub fn apply_preview(
        &mut self,
        pkg: &crate::worker_pkg::PackedWorker,
        now_unix_ms: u64,
    ) -> Result<(String, String), &'static str> {
        self.apply_packaged(pkg, now_unix_ms, false)
    }

    /// Look up one stored version on one worker.
    pub fn version(&self, worker: &str, version_id: &str) -> Option<&VersionRecord> {
        self.workers
            .get(worker)
            .and_then(|w| w.versions.iter().find(|v| v.version_id == version_id))
    }

    fn mark_active(record: &mut WorkerRecord, version_id: &str) {
        for v in record.versions.iter_mut() {
            if v.version_id == version_id {
                v.status = VersionStatus::Active;
            } else if v.status == VersionStatus::Active {
                v.status = VersionStatus::Archived;
            }
        }
        record.active_version_id = Some(version_id.to_string());
    }

    /// Point one worker at `version_id`. Returns `true` when the
    /// active pointer changed. A repeated promote of the current
    /// version is a no-op (`false`) and never errors.
    pub fn promote(&mut self, worker: &str, version_id: &str) -> Result<bool, LocalError> {
        let record = self
            .workers
            .get_mut(worker)
            .ok_or(LocalError::NotFound("worker"))?;
        if !record.versions.iter().any(|v| v.version_id == version_id) {
            return Err(LocalError::NotFound("version"));
        }
        let changed = record.active_version_id.as_deref() != Some(version_id);
        Self::mark_active(record, version_id);
        Ok(changed)
    }

    /// Backwards-compatible rollback entry point; identical pointer
    /// semantics to promote.
    pub fn rollback(&mut self, worker: &str, version_id: &str) -> Result<(), LocalError> {
        self.promote(worker, version_id).map(|_| ())
    }

    /// Record one signed DO deletion tombstone (deduped by
    /// tenant+worker+key). Shared by `deleted_classes` deploys (#416)
    /// and whole-worker removal (#438): a key already tombstoned keeps
    /// its first confirming revision.
    fn record_do_tombstone(&mut self, worker_id: &str, class_key: &str) {
        let retained = self.do_deletions.iter().any(|d| {
            d.tenant_id == self.tenant_id
                && d.worker_id.as_deref() == Some(worker_id)
                && d.class_key.as_deref() == Some(class_key)
        });
        if !retained {
            self.do_deletions
                .push(snapshot_protocol::compute_desired::DeletionDesired {
                    tenant_id: self.tenant_id.clone(),
                    worker_id: Some(worker_id.to_string()),
                    class_key: Some(class_key.to_string()),
                    revision: self.revision,
                });
        }
    }

    /// Remove one worker record entirely and tombstone every DO class
    /// key any of its stored versions ever declared. Returns the
    /// removed worker's id.
    ///
    /// This is the purge path for a standalone worker rename: the
    /// renamed project deploys under a new name (new worker id, new
    /// DO keys), and without this the old worker kept serving forever
    /// with its storage dirs never reclaimable (#438). The union
    /// across ALL stored versions matters: a class an archived version
    /// served may already have a directory on the host even when the
    /// active version no longer declares it. Tombstones are per-key
    /// (not one whole-worker tombstone) so the `to_desired`
    /// suppression rule still applies if the name is later
    /// re-deployed: a key it serves again is never purged, while
    /// genuinely dead keys stay tombstoned.
    ///
    /// Callers must validate the resulting desired document before
    /// persisting (the `OfLocal` ops do): a worker still referenced
    /// by another worker leaves dangling targets the validator
    /// rejects, failing the removal closed with nothing persisted.
    pub fn remove_worker(&mut self, worker: &str) -> Result<String, LocalError> {
        let record = self
            .workers
            .remove(worker)
            .ok_or(LocalError::NotFound("worker"))?;
        let mut served_keys: BTreeSet<String> = BTreeSet::new();
        for version in &record.versions {
            for class in &version.durable_object_classes {
                served_keys.insert(class.unique_key.clone());
            }
        }
        for key in &served_keys {
            self.record_do_tombstone(&record.worker_id, key);
        }
        Ok(record.worker_id)
    }

    pub fn set_hostname(
        &mut self,
        worker: &str,
        hostname: &str,
        add: bool,
    ) -> Result<(), LocalError> {
        let record = self
            .workers
            .get_mut(worker)
            .ok_or(LocalError::NotFound("worker"))?;
        if add {
            if !record.hostnames.iter().any(|h| h == hostname) {
                if record.hostnames.len() >= 64 {
                    return Err(LocalError::State("hostnames"));
                }
                record.hostnames.push(hostname.to_string());
            }
        } else {
            let before = record.hostnames.len();
            record.hostnames.retain(|h| h != hostname);
            if record.hostnames.len() == before {
                return Err(LocalError::NotFound("hostname"));
            }
        }
        Ok(())
    }

    /// `vars.json` content = UNION of every stored version's var
    /// values. Content-hash-scoped refs make the union disjoint, so a
    /// torn publish can never strand the live envelope (F2).
    pub fn vars_union(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for w in self.workers.values() {
            for v in &w.versions {
                out.extend(v.var_values.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        out
    }

    /// Object digests still referenced — bundles of stored versions
    /// plus init-seeded system modules. Everything else under
    /// `objects/` is GC-eligible (F4).
    pub fn referenced_digests(&self) -> BTreeSet<String> {
        let mut out = self.system_objects.clone();
        for w in self.workers.values() {
            for v in &w.versions {
                out.insert(v.artifact_digest.clone());
            }
        }
        out
    }
    /// Project state into the protocol payload. The host re-validates
    /// everything (`verify_compute_desired` + `validate`) — producing
    /// an invalid doc here is a bug this method surfaces at publish.
    pub fn to_desired(&self) -> Result<ComputeDesired, LocalError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(LocalError::State("schemaVersion"));
        }
        if self.revision == 0 {
            return Err(LocalError::State("revision"));
        }
        let mut workers = Vec::with_capacity(self.workers.len());
        for (name, w) in &self.workers {
            // A preview-only worker has versions but no active pointer.
            // It must not enter the desired document (nothing may serve
            // it yet); a dangling pointer still fails closed below.
            let Some(active_id) = w.active_version_id.as_ref() else {
                continue;
            };
            let active = w
                .versions
                .iter()
                .find(|v| &v.version_id == active_id)
                .ok_or(LocalError::State("activeVersion"))?;
            let (tag, created_at) = version_metadata_fields(active);
            workers.push(WorkerDesired {
                network_id: None,
                tcp_routes: crate::dev::tcp::routes(&w.tcp_ports),
                cache: None,
                worker_id: w.worker_id.clone(),
                name: name.clone(),
                active_version: VersionDesired {
                    version_id: active.version_id.clone(),
                    artifact_digest: active.artifact_digest.clone(),
                    compatibility_date: active.compatibility_date.clone(),
                    compatibility_flags: active.compatibility_flags.clone(),
                    tag,
                    created_at,
                },
                bindings: active.bindings.clone(),
                routes: w
                    .hostnames
                    .iter()
                    .map(|h| RouteDesired {
                        hostname: h.clone(),
                    })
                    .collect(),
                crons: active.crons.clone(),
                queue_consumers: active.queue_consumers.clone(),
                observability: active.observability.clone(),
                streaming_tail_consumers: active.streaming_tail_consumers.clone(),
                durable_object_classes: active.durable_object_classes.clone(),
                containers: active.containers.clone(),
                workflows: active.workflows.clone(),
                tail_consumers: active.tail_consumers.clone(),
                quotas: active.quotas.clone(),
                preview: None,
                traffic_split: Vec::new(),
                placement_generation: 0,
            });
            // PREVIEW: every still-previewable version becomes an extra
            // worker instance of this tenant (same process, own socket,
            // own version pin). The host turns each instance into
            // `<versionId>--<name>.<previewDomain>` and never touches
            // `activeVersionId`, so preview traffic can neither move nor
            // impersonate production. Newest first and capped: the cap
            // bounds the rendered config, not the stored history — an
            // older preview stays stored/promotable, it is just not
            // served over HTTP until re-previewed.
            //
            // Newest = `createdAtUnixMs`, then Vec position (append-only,
            // so a later deploy wins a same-millisecond tie). This is the
            // SAME order the retention policy uses to pick what it keeps,
            // so GC can never drop a preview the renderer would serve.
            let mut previewable: Vec<(usize, &VersionRecord)> = w
                .versions
                .iter()
                .enumerate()
                .filter(|(_, v)| v.status == VersionStatus::Preview)
                .collect();
            previewable.sort_by(|(ia, a), (ib, b)| {
                b.created_at_unix_ms
                    .cmp(&a.created_at_unix_ms)
                    .then_with(|| ib.cmp(ia))
            });
            for (_, version) in previewable
                .into_iter()
                .take(snapshot_protocol::compute_desired::MAX_PREVIEWS_PER_WORKER)
            {
                workers.push(preview_worker_desired(w, name, &self.tenant_id, version));
            }
        }
        // #416: project accumulated DO deletion tombstones. A
        // tombstone whose key is live again (rollback/promote
        // re-declared that exact class generation) is suppressed:
        // the host sweep keeps live classes regardless, and
        // re-emitting would queue purges for a serving class. A
        // re-added class name mints a FRESH key at pack time, so its
        // tombstone (for the dead key) correctly stays.
        let live_keys: BTreeSet<(&str, &str)> = workers
            .iter()
            .flat_map(|w| {
                w.durable_object_classes
                    .iter()
                    .map(move |c| (w.worker_id.as_str(), c.unique_key.as_str()))
            })
            .collect();
        let mut deletions: Vec<snapshot_protocol::compute_desired::DeletionDesired> = self
            .do_deletions
            .iter()
            .filter(|d| {
                let live = d
                    .worker_id
                    .as_deref()
                    .zip(d.class_key.as_deref())
                    .is_some_and(|pair| live_keys.contains(&pair));
                !live
            })
            .cloned()
            .collect();
        for d in &mut deletions {
            if d.revision == 0 {
                d.revision = self.revision;
            }
        }
        // Newest first (the cap below keeps the newest), deterministic
        // tie-break, triples deduplicated (storage dedupes already;
        // this also covers hand-edited state files).
        deletions.sort_by(|a, b| {
            b.revision
                .cmp(&a.revision)
                .then_with(|| a.worker_id.cmp(&b.worker_id))
                .then_with(|| a.class_key.cmp(&b.class_key))
        });
        let mut seen_deletions: BTreeSet<(String, Option<String>, Option<String>)> =
            BTreeSet::new();
        deletions.retain(|d| {
            seen_deletions.insert((
                d.tenant_id.clone(),
                d.worker_id.clone(),
                d.class_key.clone(),
            ))
        });
        // Protocol bound: keep the newest MAX_DELETIONS tombstones.
        // Older ones rode earlier revisions to any host that applied
        // them (the host unions tombstones monotonically); a host
        // that never applied them retains the data -- the safe
        // failure direction, never a spurious purge.
        deletions.truncate(snapshot_protocol::compute_desired::MAX_DELETIONS);
        Ok(ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: snapshot_protocol::compute_desired::SCHEMA_VERSION,
            cell_id: self.cell_id.clone(),
            revision: self.revision,
            tenants: vec![TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: self.tenant_id.clone(),
                workers,
                flagship_apps: self.flagship_apps.clone(),
            }],
            deletions,
        })
    }

    /// Enforce the lifecycle invariant on load: exactly the record
    /// selected by `activeVersionId` is `Active`; every other record
    /// can never be `Active`. State files written before the versioning
    /// MVP have no `status` field, so their active version decodes as
    /// `Archived` and is corrected here. This runs in memory only; the
    /// normalized form is persisted by the next mutating op.
    fn normalize_lifecycle(&mut self) {
        for w in self.workers.values_mut() {
            let active = w.active_version_id.clone();
            for v in w.versions.iter_mut() {
                if active.as_deref() == Some(v.version_id.as_str()) {
                    v.status = VersionStatus::Active;
                } else if v.status == VersionStatus::Active {
                    v.status = VersionStatus::Archived;
                }
                if v.config_hash.is_empty() {
                    v.config_hash = Self::config_hash(v);
                }
            }
        }
    }

    pub fn worker_status(&self, quotas_enforced: bool) -> Vec<WorkerStatus> {
        self.workers
            .iter()
            .map(|(name, w)| {
                let quotas = w
                    .active_version_id
                    .as_ref()
                    .and_then(|id| w.versions.iter().find(|v| &v.version_id == id))
                    .map(|v| v.quotas.clone())
                    .unwrap_or_else(WorkerQuotas::platform_default);
                WorkerStatus {
                    name: name.clone(),
                    worker_id: w.worker_id.clone(),
                    active_version_id: w.active_version_id.clone(),
                    versions: w.versions.iter().map(|v| v.version_id.clone()).collect(),
                    hostnames: w.hostnames.clone(),
                    // Enforced only when the cell can render limits AND
                    // this worker actually declared an enforceable one.
                    quotas_enforced: quotas_enforced && quotas.declares_enforceable_limit(),
                    quotas,
                }
            })
            .collect()
    }
}

pub fn read(root: &Path) -> Result<LocalState, LocalError> {
    let raw = std::fs::read(crate::layout::state_dir(root).join("state.json"))
        .map_err(|_| LocalError::Layout("state"))?;
    let mut st: LocalState =
        serde_json::from_slice(&raw).map_err(|_| LocalError::State("decode"))?;
    if st.schema_version != STATE_SCHEMA_VERSION {
        return Err(LocalError::State("schemaVersion"));
    }
    st.normalize_lifecycle();
    Ok(st)
}

pub fn write(root: &Path, st: &LocalState) -> Result<(), LocalError> {
    let bytes = serde_json::to_vec_pretty(st).map_err(|_| LocalError::State("encode"))?;
    of_securefs::atomic_write(
        &crate::layout::state_dir(root).join("state.json"),
        &bytes,
        0o600,
    )
    .map_err(|_| LocalError::Layout("state write"))
}

pub type SecretMap = BTreeMap<String, BTreeMap<String, String>>;

pub fn read_secrets(root: &Path) -> Result<SecretMap, LocalError> {
    let raw = std::fs::read(crate::layout::secrets_file(root))
        .map_err(|_| LocalError::Layout("secrets"))?;
    serde_json::from_slice(&raw).map_err(|_| LocalError::State("secrets decode"))
}
pub fn write_secrets(root: &Path, secrets: &SecretMap) -> Result<(), LocalError> {
    let bytes = serde_json::to_vec(secrets).map_err(|_| LocalError::State("secrets"))?;
    of_securefs::atomic_write(&crate::layout::secrets_file(root), &bytes, 0o600)
        .map_err(|_| LocalError::Layout("secrets write"))
}

/// vars.json shape matches the platform combined file's "vars" —
/// `{tenantId: {varRef: value}}` — so the host resolves var refs inside
/// the same tenant namespace in both modes. Standalone has exactly one
/// tenant; the union of its version-scoped refs is still disjoint.
pub fn write_vars(
    root: &Path,
    tenant_id: &str,
    vars: &BTreeMap<String, String>,
) -> Result<(), LocalError> {
    let doc = serde_json::json!({ tenant_id: vars });
    let bytes = serde_json::to_vec(&doc).map_err(|_| LocalError::State("vars"))?;
    of_securefs::atomic_write(&crate::layout::vars_file(root), &bytes, 0o600)
        .map_err(|_| LocalError::Layout("vars write"))
}

#[cfg(test)]
mod tests;
