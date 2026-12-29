//! `AckSink` — the typed acknowledgement the cell reports back to the
//! control plane (`POST /api/internal/clusters/<clusterId>/of/desired/ack`).
//!
//! Wire shape (zod-validated server-side):
//! `{revision, payloadDigest, status: APPLIED|REJECTED|PARTIAL, reason?,
//!   appliedAt}`. `cellId` is NOT sent — the server derives it from the
//! authenticated cluster identity; a forged body can never claim another
//! cell's publication.

use crate::retry::RetryPlan;
use crate::token::{IntoTokenProvider, SharedTokenProvider};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use thiserror::Error;

/// Terminal convergence verdict for one publication revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckStatus {
    /// Every assigned pod applied the revision.
    #[serde(rename = "APPLIED")]
    Applied,
    /// Envelope failed verification — nothing was applied.
    #[serde(rename = "REJECTED")]
    Rejected,
    /// Verified, but at least one assigned pod did not apply.
    #[serde(rename = "PARTIAL")]
    Partial,
}

/// Compact fence attestation echoed when the persisted fence is ahead of the
/// acked revision (issue #63).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FenceProof {
    pub revision: u64,
    pub payload_digest: String,
    pub envelope_digest: String,
    pub attestation: String,
}

/// One acknowledgement report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AckReport {
    /// Publication revision the report binds to.
    pub revision: u64,
    /// `payloadDigest` of the (claimed or verified) envelope — the server
    /// only accepts the report when it matches the stored publication.
    pub payload_digest: String,
    /// sha256 of the full signed envelope (canonical form) — the server
    /// binds the ack to BOTH digests (T11/F11).
    pub envelope_digest: String,
    /// The cell's persisted revision fence (T11/F5) — lets a restored
    /// control-plane DB lift its counter back above the fence.
    pub fence_revision: u64,
    /// Issue #63: proof for `fenceRevision` when it is ahead of this ack's
    /// revision (typically after a control-plane restore). Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fence_proof: Option<FenceProof>,
    /// Convergence verdict.
    pub status: AckStatus,
    /// Typed reason code (see [`crate::verify::RejectReason::code`]) or a
    /// short free-form PARTIAL detail — never secrets/envelope content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Cell-side apply completion instant (server clock authoritative).
    pub applied_at: DateTime<Utc>,
    /// T21: runtime capabilities the cell declares — the control plane
    /// only schedules `crons`/ASSETS onto cells that claim support; an
    /// old cell (field absent) is treated as unsupported (fail closed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<AckCapabilities>,
    /// MIG-1: tenant-level failures observed while applying this
    /// revision — the control plane marks exactly these workers failed.
    /// MIG-6: `Some(set)` ALWAYS serializes the key — an explicit `[]`
    /// is the "this revision carries no tenant failures" clear that
    /// lets the server persist a clean diagnosis instead of retaining
    /// a stale one; `None` omits the key entirely and is used ONLY by
    /// the bounded strip-and-retry for a pre-MIG-1 control plane whose
    /// strict schema rejects the unknown key (400).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_failures: Option<Vec<crate::pod::TenantFailure>>,
}

/// Runtime capability bits carried in every ACK (T21). Reported per
/// revision; the latest ack wins server-side.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckCapabilities {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge_security: bool,
    /// Every live host enforces v2 policy fields. The controller derives
    /// this from the hosts' `/readyz` answers; a configured value is ignored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge_security_v2: bool,
    /// Cron delivery wired (pods + single-replica lease).
    pub cron: bool,
    /// `WorkerDesired.placementGeneration` is understood by this cell's
    /// snapshot parser and shared Cron lease handover. The field is part of
    /// this generation unconditionally; omit the bit while false so older
    /// strict control planes keep accepting acks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub placement_generation: bool,
    /// ASSETS materialization available (host asset sync + provider).
    pub assets: bool,
    /// T35: D1 ops executor wired ([d1sql] config present) — the
    /// control plane only admits D1 bindings onto cells that claim it.
    #[serde(default)]
    pub d1: bool,
    /// T37b: queue consumer dispatcher wired — the control plane only
    /// admits queue consumers onto cells that claim it. Same `[d1sql]`
    /// authority; absent on pre-T37b cells ⇒ consumer deploys 409.
    #[serde(default)]
    pub queue: bool,
    #[serde(default)]
    pub queue_http_pull: bool,
    #[serde(default)]
    pub queue_http_dlq: bool,
    /// W2: `WorkerDesired.workflows` render wired — the control plane
    /// only admits workflow declarations onto cells that claim it.
    /// Absent on pre-W2 cells ⇒ workflow deploys 409 (fail closed).
    #[serde(default)]
    pub workflows: bool,
    /// W3: workflow instance-op executor wired (`/of/cell-ops` →
    /// of-host `/v1/wfops` → facade). Absent on pre-W3 cells (and on
    /// cells without `[[pods]]`) ⇒ instance ops 409 (fail closed).
    #[serde(default)]
    pub workflows_ops: bool,
    /// W4: D1 ops (EXECUTE/MIGRATIONS_APPLY/DROP) pulled from the
    /// generic `/of/cell-ops` channel instead of `/of/d1-ops`.
    /// Absent on pre-W4 cells ⇒ dispatch stays on `of_d1_ops`
    /// (fail closed).
    #[serde(default)]
    pub d1_cell_ops: bool,
    /// D1 EXPORT/IMPORT transfer executor wired (of-sql transfer endpoints
    /// + the control-plane artifact channel). Absent on older cells ⇒ the
    /// control plane refuses transfer ops onto this cell (409, fail
    /// closed). Omitted while false so older strict control planes keep
    /// accepting acks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub d1_transfer: bool,
    /// D1 writer takeover is served by the signed of-sql endpoint this cell
    /// uses. The bit is refreshed from `/internal/d1/capabilities`; absent or
    /// false means the control plane must not dispatch `TAKEOVER` here.
    /// Omitted while false so older strict control planes keep accepting acks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub d1_takeover: bool,
    /// sha256 fingerprint of the writer's normalized shared S3 persistence
    /// location (endpoint, bucket and prefix). Two cells reporting the same
    /// value can take over each other's D1 object-store chain. `fs` and
    /// local-only persistence omit it; the hash never exposes coordinates or
    /// credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d1_store: Option<String>,
    /// W7: `WorkflowDesired.service_worker_id` understood — the
    /// control plane only admits cross-worker (`script_name`) workflow
    /// declarations onto cells that claim it. Absent ⇒ 409 (fail
    /// closed); same-worker decls remain under `workflows`.
    #[serde(default)]
    pub workflows_cross_worker: bool,
    /// Queued Workflow admission (`admissionMode` + `queueDepthLimit`)
    /// is understood by the desired-state parser AND applied by the
    /// Workflow backend this cell runs. A pre-queue-admission cell
    /// rejects the unknown declaration fields through
    /// `deny_unknown_fields`, so the control plane only publishes queued
    /// admission onto cells that claim it. Omitted while false (rolling
    /// upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub workflows_queue_admission: bool,
    /// RV-R70: STORAGE_PURGE executor wired (`[storage_purge]` backend
    /// built successfully) — the control plane only dispatches
    /// KV/R2 purge ops onto cells that claim it. Absent ⇒ the purge
    /// op is never queued for this cell (fail closed).
    #[serde(default)]
    pub storage_purge: bool,
    /// Workers Cache serving — the `cache` per-worker desired field
    /// (CF `[cache]`: entrypoint response cache + key shaping) renders
    /// with this generation. A pre-cache cell rejects the unknown worker
    /// field via `deny_unknown_fields`, so the control plane only admits
    /// cache-enabled workers onto cells that claim it. Omitted while
    /// false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache: bool,
    /// CACHE_PURGE executor wired (`[cache_purge]` + token + loopback
    /// pod bases) — the control plane only dispatches cache purge ops
    /// onto cells that claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache_purge: bool,
    /// `[storage_purge.vectorize]` wired — the control plane may enqueue
    /// `STORAGE_PURGE{storage:"vectorize"}` ops. Omitted while false for
    /// rolling upgrades.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vectorize_purge: bool,
    /// KV backend wired on this cell (`[storage_purge]` carries the KV
    /// backend config mirroring the provider's `[kv]`/`[kvrocks]`). The
    /// control plane rejects KV bindings (409 OF_CAPABILITY_UNSUPPORTED)
    /// unless this is claimed. Omitted from the wire while false so an
    /// older strict control plane keeps accepting acks (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kv: bool,
    /// R2 backend wired on this cell (`R2_LIST/HEAD/GET/PUT/DELETE`
    /// object data ops). The control plane rejects R2 object data ops
    /// (409 OF_CAPABILITY_UNSUPPORTED) unless claimed. Omitted from the
    /// wire while false (rolling-upgrade compatibility, like `kv`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub r2: bool,
    /// `ServiceBinding.entrypoint` (named `WorkerEntrypoint` export) is
    /// understood by this generation. A pre-entrypoint host rejects the
    /// field via `deny_unknown_fields`, which would refuse the WHOLE
    /// snapshot, so the control plane only admits named entrypoints onto
    /// cells that claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_entrypoint: bool,
    /// `ServiceBinding.props` (`ctx.props`) is understood by this
    /// generation. A pre-props cell rejects the field via
    /// `deny_unknown_fields` (the whole snapshot), so the control plane
    /// only admits props onto cells that claim it. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_props: bool,
    /// Queue `deliveryDelaySeconds` (queue-level default send delay) is
    /// understood by this generation; pre-delay cells reject it via
    /// `deny_unknown_fields`. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub queue_delivery_delay: bool,
    /// Queue message retention configuration is understood by this
    /// generation's of-sql queue backend. The control plane only sends
    /// `QUEUE_CONFIG` retention operations to cells that claim it.
    /// Omitted while false; an older control plane strips the unknown
    /// capability key rather than rejecting the ack (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub queue_message_retention: bool,
    /// `workerLoader` bindings render to the pinned fork's
    /// `workerLoader = (maxWorkers=N)` capnp — a cell on an older
    /// workerd pin would fail to parse the whole worker config, so the
    /// control plane only admits loader bindings onto cells that claim
    /// it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub worker_loader: bool,
    /// Per-worker quotas: this cell's of-host renders the workerd
    /// `limits` block (`cpuMs`/`memoryMb`/`subRequests`) for declared
    /// quotas, i.e. its workerd is the OF fork with the limits patch.
    /// The control plane rejects deploys that declare a non-default
    /// quota (409 `OF_CAPABILITY_UNSUPPORTED`) unless this is claimed.
    /// Omitted while false so an older strict control plane keeps
    /// accepting acks (rolling upgrade); the control plane must learn
    /// the bit BEFORE any cell enables it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quotas: bool,
    /// Simultaneous outbound-connection quotas
    /// (`limits.outboundConnections`) render and are enforced by this
    /// cell's workerd. This is a sub-bit of `quotas`: an older fork can
    /// render the other dimensions while rejecting the outbound field at
    /// config load, so the control plane requires both bits for an
    /// outbound-connections deviation. The control-plane schema already
    /// knows this key, so the current cell serializes `false` explicitly.
    #[serde(default)]
    pub quotas_outbound_connections: bool,
    /// `analyticsEngine` bindings render AND the per-tenant AE ingest
    /// socket is served by this generation's of-host (`AeService`
    /// ships in the same release). A pre-AE cell would reject the
    /// `analyticsEngine` wire field via `deny_unknown_fields` — the
    /// control plane only admits dataset bindings onto cells that
    /// claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub analytics_engine: bool,
    /// `{"type":"unsafeEval"}` bindings (CF
    /// `[[unsafe.bindings]] type="unsafe_eval"`) render to workerd's
    /// `unsafeEval` capability — a pre-unsafe-eval cell rejects the
    /// unknown binding variant via `deny_unknown_fields`, so the
    /// control plane only admits them onto cells that claim it.
    /// Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsafe_eval: bool,
    /// Container-enabled DO declarations (`WorkerDesired.containers`)
    /// render on this cell generation. Opt-in at the controller: the bit is
    /// meaningful only after the per-tenant agent socket runtime triple is
    /// provisioned, and absent/false makes container deploys fail closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub containers: bool,
    /// Version-scoped container instance ceilings (`containers[].instance`)
    /// are understood by this cell generation and projected into per-tenant
    /// agent enforcement. This is a sub-bit of `containers`: the same operator
    /// opt-in is required because enforcement depends on the provisioned
    /// per-tenant agent path. Omitted while false for rolling upgrades.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_instance_types: bool,
    /// M5: default-policy maxInstances admission is enforced by tenant agents.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_max_instances: bool,
    /// Signed registry credential provenance is consumed by of-host and the
    /// co-located supervisor runtime credential directory. This is a separate
    /// operator opt-in from `containers`: enabling it before both sides are
    /// wired would admit deploys whose descriptors cannot be provisioned.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_registry_credentials: bool,
    /// `observability` per-worker settings (CF `[observability]`) —
    /// collection gates + head sampling applied by the rendered
    /// `of-tail` collector. A pre-observability cell rejects the
    /// unknown worker field via `deny_unknown_fields`, so the control
    /// plane only admits observability-bearing workers onto cells
    /// that claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observability: bool,
    /// `streamingTailConsumers` renders to workerd `streamingTails`
    /// designators — a pre-streaming-tail cell rejects the
    /// `streamingTailConsumers` wire field via `deny_unknown_fields`,
    /// so the control plane only admits consumer declarations onto
    /// cells that claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streaming_tail_consumers: bool,
    /// Batched Tail Workers render to `tails` on this generation. Omitted
    /// while false so older strict control planes retain rolling compatibility.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tail_consumers: bool,
    /// `{"type":"flagship"}` bindings + `flagshipApps` tenant entries
    /// render to a `wrapped` binding over the
    /// `cloudflare-internal:flagship` module — a cell whose workerd
    /// predates that module would fail the whole config load, so the
    /// control plane only admits flagship bindings onto cells that
    /// claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flagship: bool,
    /// `{"type":"k2"}` bindings render a `wrapped` binding over
    /// `cloudflare-internal:k2` routed through `facade-k2` — a cell
    /// predating either fails the snapshot parse or the whole config
    /// load, so the control plane only admits K2 bindings onto cells
    /// that claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub k2: bool,
    /// `{"type":"sendEmail"}` bindings render a `wrapped` binding over
    /// `cloudflare-internal:send-email` routed through `facade-email` —
    /// a cell predating either fails the snapshot parse or the config
    /// load, so email bindings only admit onto cells claiming it.
    /// Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email: bool,
    /// `{"type":"images"}` bindings render a `wrapped` binding over
    /// `cloudflare-internal:images-api` routed through the `of-egress`
    /// relay into `facade-images`
    /// — a cell predating either fails the snapshot parse
    /// (`deny_unknown_fields` on the binding variant) or the whole
    /// config load (missing system worker), so the control plane only
    /// admits Images bindings onto cells that claim it. Omitted while
    /// false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub images: bool,
    /// `{"type":"secretsStore"}` bindings render a service binding to
    /// the per-worker bundled `/workerd/secrets-store.js` worker — a
    /// cell predating the wire variant fails the snapshot parse
    /// (`deny_unknown_fields`), so the control plane only admits
    /// secrets-store bindings onto cells that claim it. Omitted while
    /// false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secrets_store: bool,
    /// `{"type":"versionMetadata"}` bindings + the `activeVersion`
    /// `tag`/`createdAt` wire fields — a cell predating either fails
    /// the snapshot parse (`deny_unknown_fields`), so the control
    /// plane only admits version-metadata bindings onto cells that
    /// claim it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub version_metadata: bool,
    /// `{"type":"json"}` bindings decode, validate, and render as
    /// workerd `json` bindings — typed non-string wrangler `[vars]`.
    /// A pre-json cell rejects the unknown binding variant at snapshot
    /// parse, so the control plane admits typed vars only onto cells
    /// claiming it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub json_bindings: bool,
    /// `{"type":"vectorize"}` bindings render to a `wrapped` binding over
    /// `cloudflare-internal:vectorize-api` + `facade-vectorize` — a cell
    /// predating either fails the snapshot parse (`deny_unknown_fields`) or
    /// the whole config load, so the control plane only admits Vectorize
    /// bindings onto cells that claim it. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vectorize: bool,
    /// `{"type":"browser"}` bindings render a service binding to
    /// `facade-browser` (`BrowserBinding` entrypoint) — a cell predating
    /// either fails the snapshot parse (`deny_unknown_fields` on the
    /// binding variant) or the manifest parse (REQUIRED_FACADES), so the
    /// control plane only admits browser bindings onto cells that claim
    /// it. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser: bool,
    /// `{"type":"ai"}` bindings render a `wrapped` binding over
    /// `cloudflare-internal:ai-api` through `facade-ai`, and the cell's
    /// provider AI relay has an upstream configured. The upstream is
    /// operator-level cell configuration rather than signed desired state,
    /// so this bit is an explicit operator opt-in: without it the control
    /// plane refuses AI bindings here instead of deploying a worker whose
    /// inference calls can only fail closed. The control-plane schema
    /// already knows this key, so the current cell serializes `false`
    /// explicitly.
    #[serde(default)]
    pub ai: bool,
    /// `BROWSER_RUN` control-plane execution ops are wired through the
    /// tenant-ingress runner bridge. Separate from `browser`: a cell can
    /// serve tenant CDP bindings without accepting control-plane actions.
    /// Omitted while false so older strict control planes keep accepting acks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser_run: bool,
    /// Standalone containers (tenant `networks` / `standaloneContainers`,
    /// worker `networkId`, `containerService` bindings, top-level
    /// `containerDeletions`). Claimed only when the operator configured a
    /// `[standalone]` runner delivery dir — a cell without it would verify
    /// the snapshot but never run the containers, so the control plane
    /// refuses to publish them there (fail closed). Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub standalone_containers: bool,
    /// Standalone container ports may use the `tcp` protocol (never routed
    /// or HTTP-probed). Rides with `standaloneContainers` in this
    /// generation. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_tcp_ports: bool,
    /// `publicTcp` exposures are served on this cell (operator configured
    /// `[standalone.public_tcp]`): the direct-connect address and the host
    /// port pool the control plane allocates from. Omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_containers_public_tcp: Option<PublicTcpCapability>,
    /// `CONTAINER_VOLUME_BACKUP` ops are executed here: the operator opted
    /// in (`[standalone] volume_backup = true`, i.e. the co-located runner
    /// ships the backup half) and the upload executor was built. Omitted
    /// while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_volume_backup: bool,
    /// Instance-less archive of a volume whose container is stopped: the
    /// runner uses a networkless, read-only helper rather than starting the
    /// business process. Rides with `containerVolumeBackup` in this
    /// generation. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_stopped_volume_archive: bool,
    /// `CONTAINER_VOLUME_RESTORE` staged prepare/apply ops are executed here.
    /// The protocol exists before the executor rollout; cells therefore report
    /// this bit only once the operator has opted in and the co-located runner
    /// advertises the restore implementation. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_volume_restore: bool,
    /// `CONTAINER_EXEC` mediated read-only ops are executed here: the
    /// operator opted in (`[standalone] exec = true`) and the runner
    /// generation advertises the fixed command templates. Omitted while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_exec: bool,
    /// `CONTAINER_MIGRATION_PREPARE` target-cell preparation is executed here:
    /// the standalone runner generation advertises digest-only image pulls,
    /// read-only target-volume probes and migration-scoped age recipients.
    /// Omitted while false so older strict control planes keep accepting acks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_migration_prepare: bool,
    /// `StandaloneContainerDesired.stopped` is understood: the runner
    /// converges stopped containers to zero instances without removing
    /// them from desired state. Rides with `standaloneContainers` in
    /// this generation. Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_stopped_state: bool,
    /// `{"type":"mtlsCertificate"}` bindings and the tenant `mtls`
    /// render-inputs credential payload are both understood by this cell
    /// generation. A pre-mTLS cell rejects the signed binding variant at
    /// snapshot parse or drops the credential payload, so the control plane
    /// only admits mTLS certificate bindings onto cells that claim it.
    /// Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mtls_certificates: bool,
    /// `WorkerDesired.trafficSplit` weighted version routing is
    /// understood: the cell serves each listed version and chooses per
    /// request by percentage. A cell omitting this bit causes the
    /// control plane to reject split activation at publish time (409,
    /// fail closed). Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub version_traffic_splits: bool,
    /// `DO_PRE_DEPLOY_SNAPSHOT_LIST`/`DO_PRE_DEPLOY_RESTORE` cell-ops
    /// relay wired (`[[pods]]` loopback bases): the control plane only
    /// dispatches pre-deploy snapshot operations onto cells that claim
    /// it. Absent ⇒ the ops are never queued for this cell (fail
    /// closed). Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub do_pre_deploy_restore: bool,
    /// `DO_EXPORT` cold SQLite export relay plus artifact upload are wired.
    /// The control plane only queues exports onto cells claiming this bit.
    /// Omitted while false (rolling upgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub do_export: bool,
    /// Fingerprint of the cell's shared external storage domain (S3-backed
    /// `[objstore]` plus external `[storage_purge.kvrocks]`). Two cells that
    /// report the same value share stateful-worker storage and may take over
    /// each other's durable objects. Omitted for local storage or when either
    /// shared backend is absent; the value is a hash, never endpoints or
    /// credentials in clear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_domain: Option<String>,
    /// `DO_FAILOVER_FENCE` relay is wired. The controller masks this bit
    /// off until every live host also proves the same shared placement
    /// store, so claiming it means an op can actually be delivered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub do_failover_fence: bool,
    /// Shared Durable Object placement store reported uniformly by every
    /// live host. Omitted for local/fs placement, mixed pod answers, or
    /// hosts too old to report it; never carries endpoints or credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub do_placement_store:
        Option<snapshot_protocol::cell_capabilities::DoPlacementStoreCapability>,
    /// `WorkerDesired.tcpRoutes` are served: every live host runs the
    /// inbound TCP listener with the same configured range. Derived per ACK
    /// from the hosts' readyz reports, together with `tcpIngressPorts`.
    /// Omitted while false (rolling upgrade, nodes that did not opt in).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tcp_ingress: bool,
    /// The inclusive public port range the control plane allocates worker
    /// TCP route ports from. Present exactly when `tcpIngress` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ingress_ports: Option<snapshot_protocol::cell_capabilities::TcpIngressCapability>,
}

/// `standaloneContainersPublicTcp` capability body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicTcpCapability {
    /// Public IP or DNS-only host name clients connect to.
    pub address: String,
    /// Inclusive host port pool `[start, end]`.
    pub port_range: [u16; 2],
}

/// Server-side bound for `reason` (zod `.max(256)`) — an oversized
/// reason would reject the WHOLE ack report and stall convergence
/// (RV-R68). Bound at construction, in UTF-16 code units like the
/// server counts.
pub const MAX_REASON_CHARS: usize = 256;

/// Truncate `reason` to the server bound — pod-id lists in
/// `pods-not-applied:<ids>` can grow past 256 units on large cells.
pub fn bounded_reason(reason: Option<String>) -> Option<String> {
    reason.map(|r| crate::execset::truncate_utf16(&r, MAX_REASON_CHARS).0)
}

/// MIG-1: server-side bounds for `tenantFailures` (zod: ≤128 entries,
/// ≤64 workerIds each, names ≤191, code ≤64 lowercase-dash, detail
/// ≤512 UTF-16 units). Enforced at construction so a report can never
/// reject itself over a bound.
pub const MAX_TENANT_FAILURE_ENTRIES: usize = 128;
pub const MAX_FAILURE_WORKER_IDS: usize = 64;
pub const MAX_FAILURE_NAME_CHARS: usize = 191;
pub const MAX_FAILURE_DETAIL_CHARS: usize = 512;
pub const MAX_FAILURE_CODE_CHARS: usize = 64;

/// Bound `tenant_failures` to the wire contract — drops entries that
/// could not be represented rather than risking a whole-report reject.
pub fn bounded_tenant_failures(
    failures: Vec<crate::pod::TenantFailure>,
) -> Vec<crate::pod::TenantFailure> {
    failures
        .into_iter()
        .filter(|f| !f.tenant.is_empty())
        .take(MAX_TENANT_FAILURE_ENTRIES)
        .map(|mut f| {
            f.tenant = crate::execset::truncate_utf16(&f.tenant, MAX_FAILURE_NAME_CHARS).0;
            f.worker_ids = f
                .worker_ids
                .into_iter()
                .filter(|w| !w.is_empty())
                .map(|w| crate::execset::truncate_utf16(&w, MAX_FAILURE_NAME_CHARS).0)
                .take(MAX_FAILURE_WORKER_IDS)
                .collect();
            f.code = crate::execset::truncate_utf16(&f.code, MAX_FAILURE_CODE_CHARS).0;
            f.detail = f
                .detail
                .map(|d| crate::execset::truncate_utf16(&d, MAX_FAILURE_DETAIL_CHARS).0);
            f
        })
        .collect()
}

/// ACK delivery failure — a single `report` retries per [`RetryPlan`];
/// the CONTROLLER additionally re-sends an undelivered APPLIED ack
/// across reconcile ticks under `deps.ack_retry` (T12/G1).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AckError {
    /// Attempt timed out.
    #[error("ack delivery timed out")]
    Timeout,
    /// Server rejected the report (409 digest mismatch, 4xx, 5xx).
    #[error("ack endpoint returned HTTP {0}")]
    Status(u16),
    /// Transport failure.
    #[error("ack transport error")]
    Transport,
}

impl AckError {
    /// Most 4xx are deterministic server verdicts (digest mismatch,
    /// terminal state conflict, auth) — retrying the SAME report cannot
    /// change them. 408 (Request Timeout) and 429 (Too Many Requests)
    /// are transient backpressure instead: the plane was briefly unable
    /// to accept the report, so they are treated like 5xx. 5xx,
    /// timeout, and transport failures are transient too. T12/G1 uses
    /// this to latch a terminal state instead of retrying forever.
    pub fn is_terminal(&self) -> bool {
        matches!(self, AckError::Status(code) if (400..500).contains(code) && !matches!(code, 408 | 429))
    }

    /// Whether this status is transient backpressure (408/429) that the
    /// HTTP sink retried per its [`RetryPlan`] instead of returning at
    /// once.
    fn is_retryable_backpressure(code: u16) -> bool {
        matches!(code, 408 | 429)
    }
}

/// Upper bound applied to a server-supplied `Retry-After` delay. The
/// hint is honored up to this cap; beyond it the sink retries at the
/// cap and the controller's bounded ack re-delivery (`ack_retry`)
/// spaces further attempts across reconcile ticks.
pub const MAX_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Parse a `Retry-After` header value: delay-seconds or an HTTP-date
/// (IMF-fixdate, as sent by reqwest/chrono parsers). Returns `None`
/// for unparsable values; a date at or before `now` means "retry now"
/// (`Some(Duration::ZERO)`). Results are capped at [`MAX_RETRY_AFTER`].
fn parse_retry_after(value: &str, now: DateTime<Utc>) -> Option<std::time::Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(std::time::Duration::from_secs(secs).min(MAX_RETRY_AFTER));
    }
    let when = DateTime::parse_from_rfc2822(value).ok()?;
    let delta = when.with_timezone(&Utc) - now;
    let secs = delta.num_seconds();
    if secs <= 0 {
        // A date at or before now means "retry now" — but only when it
        // parsed as a coherent date; sub-second deltas round to 0.
        return Some(std::time::Duration::ZERO);
    }
    Some(std::time::Duration::from_secs(secs as u64).min(MAX_RETRY_AFTER))
}

/// Typed sink for acknowledgement reports.
#[async_trait::async_trait]
pub trait AckSink: Send + Sync {
    /// Deliver one report; must be idempotent server-side.
    async fn report(&self, ack: &AckReport) -> Result<(), AckError>;
}

/// HTTP POST implementation (bearer, bounded retries).
pub struct HttpAckSink {
    client: reqwest::Client,
    url: String,
    token: SharedTokenProvider,
    plan: RetryPlan,
}

impl HttpAckSink {
    /// `timeout` bounds each attempt; `plan` bounds attempts.
    pub fn new(
        url: impl Into<String>,
        token: impl IntoTokenProvider,
        timeout: std::time::Duration,
        plan: RetryPlan,
    ) -> Result<Self, AckError> {
        let client = of_tls::client_builder()
            .timeout(timeout)
            .build()
            .map_err(|_| AckError::Transport)?;
        Ok(Self {
            client,
            url: url.into(),
            token: token.into_token_provider(),
            plan,
        })
    }
}

#[async_trait::async_trait]
impl AckSink for HttpAckSink {
    async fn report(&self, ack: &AckReport) -> Result<(), AckError> {
        let mut attempts = 0usize;
        let mut last = AckError::Transport;
        let mut retry_after: Option<std::time::Duration> = None;
        while self.plan.can_retry(attempts) {
            if attempts > 0 {
                let planned = self.plan.delay_for(attempts);
                let delay = retry_after.map_or(planned, |hint| planned.max(hint));
                tokio::time::sleep(delay).await;
            }
            attempts += 1;
            retry_after = None;
            match self
                .client
                .post(&self.url)
                .bearer_auth(self.token.token())
                .json(ack)
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => {
                    let code = response.status().as_u16();
                    // 408/429 are transient backpressure: retry per the
                    // plan (honoring Retry-After) so a briefly overloaded
                    // plane does not latch the revision terminal. Every
                    // other 4xx (digest mismatch / validation) is
                    // terminal — the report itself will never be
                    // accepted; no retry.
                    if response.status().is_client_error()
                        && !AckError::is_retryable_backpressure(code)
                    {
                        return Err(AckError::Status(code));
                    }
                    if AckError::is_retryable_backpressure(code) {
                        retry_after = response
                            .headers()
                            .get(reqwest::header::RETRY_AFTER)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| parse_retry_after(v, Utc::now()));
                    }
                    last = AckError::Status(code);
                }
                Err(e) => {
                    last = if e.is_timeout() {
                        AckError::Timeout
                    } else {
                        AckError::Transport
                    };
                }
            }
        }
        Err(last)
    }
}

/// In-memory sink for tests: records every delivered report; optional
/// scripted failures.
#[derive(Debug, Default)]
pub struct MemoryAckSink {
    sent: Mutex<Vec<AckReport>>,
    /// Every report ATTEMPTED (delivered or rejected) — retry/strip
    /// assertions read the exact sequence the controller emitted.
    attempted: Mutex<Vec<AckReport>>,
    fail_next: Mutex<usize>,
    fail_terminal_next: Mutex<usize>,
    /// Queue of scripted HTTP status rejections consumed in order —
    /// `fail_terminal_next` is the legacy 409 alias kept for older
    /// tests; MIG-6 tests script 400 vs 409 explicitly.
    fail_status_next: Mutex<std::collections::VecDeque<u16>>,
}

impl MemoryAckSink {
    /// Reports delivered so far.
    pub fn sent(&self) -> Vec<AckReport> {
        self.sent.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reports attempted so far — including the ones scripted to fail.
    pub fn attempted(&self) -> Vec<AckReport> {
        self.attempted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Make the next `n` `report` calls fail with `Transport`.
    pub fn fail_next(&self, n: usize) {
        *self.fail_next.lock().unwrap_or_else(|e| e.into_inner()) = n;
    }

    /// Make the next `n` `report` calls fail with a TERMINAL 409 — the
    /// server-side conflict shape that must latch an observable error
    /// instead of being retried forever (T12/G1).
    pub fn fail_terminal_next(&self, n: usize) {
        *self
            .fail_terminal_next
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = n;
    }

    /// Make the next `report` call fail with the given HTTP status
    /// (queue of one per call; MIG-6 distinguishes 400 schema rejects
    /// from 409 terminal conflicts).
    pub fn fail_status_next(&self, codes: &[u16]) {
        self.fail_status_next
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(codes.iter().copied());
    }
}

#[async_trait::async_trait]
impl AckSink for MemoryAckSink {
    async fn report(&self, ack: &AckReport) -> Result<(), AckError> {
        self.attempted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ack.clone());
        {
            let mut codes = self
                .fail_status_next
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(code) = codes.pop_front() {
                return Err(AckError::Status(code));
            }
        }
        {
            let mut term = self
                .fail_terminal_next
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *term > 0 {
                *term -= 1;
                return Err(AckError::Status(409));
            }
        }
        let mut fails = self.fail_next.lock().unwrap_or_else(|e| e.into_inner());
        if *fails > 0 {
            *fails -= 1;
            return Err(AckError::Transport);
        }
        drop(fails);
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ack.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(fence_proof: Option<FenceProof>) -> AckReport {
        AckReport {
            revision: 5,
            payload_digest: "a".repeat(64),
            envelope_digest: "b".repeat(64),
            fence_revision: 9,
            fence_proof,
            status: AckStatus::Rejected,
            reason: Some("revision-rollback".to_string()),
            applied_at: chrono::Utc::now(),
            capabilities: None,
            tenant_failures: None,
        }
    }

    #[test]
    fn container_registry_credentials_bit_is_explicit_and_camel_cased() {
        let mut capabilities = AckCapabilities::default();
        let mut report = report(None);
        report.capabilities = Some(capabilities.clone());
        let wire = serde_json::to_value(&report).unwrap();
        assert!(wire["capabilities"]
            .get("containerRegistryCredentials")
            .is_none());

        capabilities.container_registry_credentials = true;
        report.capabilities = Some(capabilities);
        let wire = serde_json::to_value(&report).unwrap();
        assert_eq!(
            wire["capabilities"]["containerRegistryCredentials"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn standalone_containers_bit_is_explicit_and_camel_cased() {
        let mut capabilities = AckCapabilities::default();
        let mut report = report(None);
        report.capabilities = Some(capabilities.clone());
        let wire = serde_json::to_value(&report).unwrap();
        assert!(wire["capabilities"].get("standaloneContainers").is_none());

        capabilities.standalone_containers = true;
        report.capabilities = Some(capabilities.clone());
        let wire = serde_json::to_value(&report).unwrap();
        assert_eq!(
            wire["capabilities"]["standaloneContainers"],
            serde_json::json!(true)
        );
        assert!(wire["capabilities"].get("containerTcpPorts").is_none());
        assert!(wire["capabilities"]
            .get("standaloneContainersPublicTcp")
            .is_none());

        capabilities.container_tcp_ports = true;
        capabilities.standalone_containers_public_tcp = Some(PublicTcpCapability {
            address: "203.0.113.10".into(),
            port_range: [20000, 20999],
        });
        report.capabilities = Some(capabilities.clone());
        let wire = serde_json::to_value(&report).unwrap();
        assert_eq!(
            wire["capabilities"]["containerTcpPorts"],
            serde_json::json!(true)
        );
        assert_eq!(
            wire["capabilities"]["standaloneContainersPublicTcp"],
            serde_json::json!({"address": "203.0.113.10", "portRange": [20000, 20999]})
        );
        assert!(wire["capabilities"].get("containerStoppedState").is_none());
        assert!(wire["capabilities"]
            .get("containerStoppedVolumeArchive")
            .is_none());

        capabilities.container_stopped_volume_archive = true;
        report.capabilities = Some(capabilities.clone());
        let wire = serde_json::to_value(&report).unwrap();
        assert_eq!(
            wire["capabilities"]["containerStoppedVolumeArchive"],
            serde_json::json!(true)
        );

        capabilities.container_stopped_state = true;
        report.capabilities = Some(capabilities);
        let wire = serde_json::to_value(&report).unwrap();
        assert_eq!(
            wire["capabilities"]["containerStoppedState"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn version_traffic_splits_bit_is_camel_cased_and_omitted_while_false() {
        let off = serde_json::to_value(AckCapabilities::default()).unwrap();
        assert!(off.get("versionTrafficSplits").is_none());
        let on = serde_json::to_value(AckCapabilities {
            version_traffic_splits: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(on["versionTrafficSplits"], serde_json::json!(true));
        let back: AckCapabilities = serde_json::from_value(serde_json::json!({
            "cron": true,
            "assets": true
        }))
        .unwrap();
        assert!(!back.version_traffic_splits);
    }

    #[test]
    fn fence_proof_is_omitted_when_absent_and_camel_cased_when_present() {
        let without = serde_json::to_value(report(None)).unwrap();
        assert!(without.get("fenceProof").is_none());

        let with = serde_json::to_value(report(Some(FenceProof {
            revision: 9,
            payload_digest: "c".repeat(64),
            envelope_digest: "d".repeat(64),
            attestation: "c2ln".to_string(),
        })))
        .unwrap();
        let proof = with.get("fenceProof").expect("camelCase fenceProof");
        assert_eq!(proof.get("revision").unwrap(), 9);
        assert_eq!(proof.get("attestation").unwrap(), "c2ln");
        assert_eq!(with.get("fenceRevision").unwrap(), 9);
    }

    #[test]
    fn backpressure_statuses_are_not_terminal() {
        for code in [400u16, 401, 403, 404, 409, 422] {
            assert!(
                AckError::Status(code).is_terminal(),
                "{code} must stay terminal"
            );
        }
        for code in [408u16, 429, 500, 502, 503] {
            assert!(
                !AckError::Status(code).is_terminal(),
                "{code} must be retried, not latched terminal"
            );
        }
        assert!(!AckError::Timeout.is_terminal());
        assert!(!AckError::Transport.is_terminal());
    }

    #[test]
    fn retry_after_parses_seconds_and_http_dates() {
        let now = Utc::now();
        assert_eq!(
            parse_retry_after("120", now),
            Some(std::time::Duration::from_secs(60)),
            "delay-seconds are capped at MAX_RETRY_AFTER"
        );
        assert_eq!(
            parse_retry_after(" 2 ", now),
            Some(std::time::Duration::from_secs(2))
        );
        assert_eq!(parse_retry_after("0", now), Some(std::time::Duration::ZERO));
        let soon = (now + chrono::Duration::seconds(10))
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let parsed = parse_retry_after(&soon, now).expect("HTTP-date parses");
        assert!(
            parsed >= std::time::Duration::from_secs(8)
                && parsed <= std::time::Duration::from_secs(10),
            "HTTP-date ~10s out, got {parsed:?}"
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
        let past = (now - chrono::Duration::seconds(10))
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        assert_eq!(
            parse_retry_after(&past, now),
            Some(std::time::Duration::ZERO)
        );
    }

    /// Scripted HTTP stub: one response per accepted connection.
    async fn stub_ack_server(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for (status, extra) in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                hits2.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 16384];
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), sock.read(&mut buf))
                        .await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n{extra}\r\n\r\n{{}}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{port}/ack"), hits, handle)
    }

    fn fast_sink(url: String, max_attempts: usize) -> HttpAckSink {
        HttpAckSink::new(
            url,
            "token",
            std::time::Duration::from_secs(3),
            RetryPlan {
                max_attempts,
                base_delay: std::time::Duration::from_millis(1),
                max_delay: std::time::Duration::from_millis(5),
                jitter_seed: 0,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn http_429_is_retried_honoring_retry_after() {
        let (url, hits, server) = stub_ack_server(vec![
            ("429 Too Many Requests", "retry-after: 1\r\n"),
            ("200 OK", ""),
        ])
        .await;
        let sink = fast_sink(url, 3);
        let started = std::time::Instant::now();
        sink.report(&report(None)).await.unwrap();
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(900),
            "Retry-After: 1 must be honored, elapsed {:?}",
            started.elapsed()
        );
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "429 then 200 = two attempts"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_408_is_retried() {
        let (url, hits, server) =
            stub_ack_server(vec![("408 Request Timeout", ""), ("200 OK", "")]).await;
        let sink = fast_sink(url, 3);
        sink.report(&report(None)).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_429_exhaustion_returns_non_terminal_status() {
        let (url, hits, server) = stub_ack_server(vec![
            ("429 Too Many Requests", ""),
            ("429 Too Many Requests", ""),
            ("429 Too Many Requests", ""),
        ])
        .await;
        let sink = fast_sink(url, 3);
        let err = sink.report(&report(None)).await.unwrap_err();
        assert_eq!(err, AckError::Status(429));
        assert!(!err.is_terminal(), "exhausted 429 must not latch terminal");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_400_stays_terminal_and_immediate() {
        let (url, hits, server) = stub_ack_server(vec![("400 Bad Request", "")]).await;
        let sink = fast_sink(url, 3);
        let err = sink.report(&report(None)).await.unwrap_err();
        assert_eq!(err, AckError::Status(400));
        assert!(err.is_terminal());
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "deterministic 4xx must not be retried"
        );
        server.await.unwrap();
    }
}
