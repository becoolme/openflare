//! `compute.desired` snapshot payload: the control plane's desired-state
//! document for one runtime cell.
//!
//! One envelope addressed `kind = "compute.desired"`, `scope = "cell:<cellId>"`
//! carries the complete replacement set of tenant/worker assignments for
//! that cell — never a partial patch, matching the platform invariant that a
//! snapshot contains the full state for its scope (see
//! `doc/platform/control-plane-signed-snapshots.md`).
//!
//! Secrets never appear in this payload: `Secret` bindings carry only a
//! `secretRef` the host resolves separately from encrypted storage, and
//! `Var` bindings carry a `varRef` for the same reason (values are delivered
//! out-of-band per version — see the Phase 0 report §B.3 "vars refs (no values)").
//!
//! All fields are required on the wire: `#[serde(deny_unknown_fields)]` plus
//! no `Option` fields, so an unknown or missing member fails closed at typed
//! decode time, before [`ComputeDesired::validate`] runs.

pub use crate::container_service_binding::ContainerServiceBinding;
use crate::envelope::{verify, ExpectedScope, RevisionGuard, TrustedKey, Verified};
use crate::error::SnapshotError;
pub use crate::mtls_binding::MtlsCertificateBinding;
use crate::names::{is_lower_hex, valid_identifier};
use crate::strict::MAX_SAFE_INTEGER;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub use crate::traffic_split::TrafficSplitDesired;

mod bindings;
mod error;
mod validate_worker;
mod validators;
mod verify;
mod worker_items;

pub use bindings::{
    is_reserved_entrypoint, secrets_store_secret_ref, valid_service_entrypoint,
    valid_service_props, AiBinding, AnalyticsEngineBinding, BindingDesired, BindingPermissions,
    BrowserBinding, D1Binding, DoBindingDesired, FlagshipBinding, HyperdriveBinding, ImagesBinding,
    JsonBinding, K2Binding, KvBinding, PgBinding, QueueBinding, R2Binding, RatelimitBinding,
    SecretBinding, SecretsStoreBinding, SendEmailBinding, ServiceBinding, UnsafeEvalBinding,
    VarBinding, VectorizeBinding, VersionMetadataBinding, WorkerLoaderBinding,
    MAX_QUEUE_DELIVERY_DELAY_SECS, MAX_RATELIMIT_BINDINGS_PER_WORKER, MAX_RATELIMIT_LIMIT,
    RESERVED_ENTRYPOINT_PREFIXES,
};
pub use error::{ComputeDesiredError, DesiredError};
use validate_worker::*;
use validators::*;
pub use validators::{valid_cron_expression, valid_hostname, validate_flagship_config};
pub use verify::{cell_scope, valid_container_mount_path, valid_dns_label, verify_compute_desired};
pub use worker_items::{
    valid_base_path, valid_run_worker_first_rules, AssetsBinding, ContainerDesired,
    ContainerInstanceDesired, ContainerNamedImageDesired, ContainerSchedulingPolicy, CronDesired,
    DoClassDesired, QueueConsumerDesired, RouteDesired, RunWorkerFirst, TailConsumerDesired,
    WorkerQuotas, WorkflowDesired, MAX_RUN_WORKER_FIRST_RULES, MAX_RUN_WORKER_FIRST_RULE_LEN,
};

/// Snapshot kind this payload is carried under.
pub const KIND: &str = "compute.desired";
/// Payload `schemaVersion` produced and accepted by this implementation.
pub const SCHEMA_VERSION: u8 = 1;

/// Maximum tenants in one snapshot (same bound as the gateway payload).
pub const MAX_TENANTS: usize = 512;
/// Maximum workers per tenant entry.
pub const MAX_WORKERS_PER_TENANT: usize = 256;
/// Maximum bindings per worker.
pub const MAX_BINDINGS_PER_WORKER: usize = 64;
/// Maximum routes per worker.
pub const MAX_ROUTES_PER_WORKER: usize = 64;
/// Maximum cron triggers per worker.
pub const MAX_CRONS_PER_WORKER: usize = 32;
/// T37b: the max number of queue consumers a worker may declare (same order of magnitude as the bindings
/// capacity; the CF platform constraint is far below this).
const MAX_QUEUE_CONSUMERS_PER_WORKER: usize = 100;
/// P3c-1: the max number of DO classes a worker may declare (same order of magnitude as the bindings capacity;
/// CF has no explicit limit, a conservative cap is chosen to prevent snapshot bloat).
const MAX_DO_CLASSES_PER_WORKER: usize = 64;
/// CF bound: at most 32 container applications per worker.
pub const MAX_CONTAINERS_PER_WORKER: usize = 32;
/// CF bound: at most 100 named images per durable_object container.
pub const MAX_CONTAINER_NAMED_IMAGES: usize = 100;
const MAX_WORKFLOWS_PER_WORKER: usize = 32;
/// Maximum Tail Workers a producer may declare. Cloudflare's documented
/// config has no explicit cap; this bounds the signed document and the
/// rendered `tails` list without approaching workerd's service limits.
pub const MAX_TAIL_CONSUMERS_PER_WORKER: usize = 16;
/// PREVIEW: preview instances one production worker may carry in one
/// snapshot. Each instance is a rendered worker of the same tenant, so
/// the cap bounds the rendered config (and the workerd process's socket
/// and memory footprint). Older preview versions stay stored and
/// promotable — they are just no longer routable until re-previewed.
pub const MAX_PREVIEWS_PER_WORKER: usize = 4;
/// CF `limits.steps` bound — wrangler accepts positive ints; we cap
/// conservatively (engine default is effectively unbounded).
const MAX_WORKFLOW_STEPS: u32 = 100_000;
/// 26-char lowercase alphanumeric id shared by queue/databaseId (of-sql path rules).
fn valid_queue_id(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}
/// Maximum compatibility flags per version.
pub const MAX_COMPAT_FLAGS: usize = 32;
/// RV-R53: maximum deletion tombstones in one snapshot. Bounded so the
/// signed document stays well inside the envelope byte budget; entries
/// re-emit until the cell ACKs their revision, so a full list simply
/// extends cleanup across revisions.
pub const MAX_DELETIONS: usize = 256;
/// Standalone containers: maximum container tombstones in one snapshot.
pub const MAX_CONTAINER_DELETIONS: usize = 256;
/// Standalone containers: maximum private networks (project
/// environments) per tenant.
pub const MAX_NETWORKS_PER_TENANT: usize = 64;
/// Standalone containers: maximum standalone containers per tenant.
pub const MAX_STANDALONE_CONTAINERS_PER_TENANT: usize = 128;
/// Standalone containers: maximum replicas of one container.
pub const MAX_STANDALONE_REPLICAS: u32 = 8;
/// Standalone containers: maximum exposed ports per container.
pub const MAX_STANDALONE_PORTS: usize = 16;
/// Standalone containers: maximum env entries per container.
pub const MAX_STANDALONE_ENV: usize = 128;
/// Standalone containers: maximum bytes of one plaintext env value.
pub const MAX_STANDALONE_ENV_VALUE_BYTES: usize = 32 * 1024;
/// Standalone containers: maximum `command` + `args` entries.
pub const MAX_STANDALONE_ARGV: usize = 64;
/// Standalone containers: maximum bytes of one `command`/`args` entry.
pub const MAX_STANDALONE_ARG_BYTES: usize = 4096;
/// Standalone containers: maximum public routes per container.
pub const MAX_STANDALONE_ROUTES: usize = 64;
/// Standalone containers: maximum volumes per container.
pub const MAX_STANDALONE_VOLUMES: usize = 8;
/// Standalone containers: maximum public TCP exposures per container.
pub const MAX_STANDALONE_PUBLIC_TCP: usize = MAX_STANDALONE_PORTS;
/// Standalone containers: maximum allow-list entries of one public TCP
/// exposure.
pub const MAX_PUBLIC_TCP_ALLOW_CIDRS: usize = 32;
/// Inbound TCP: maximum TCP routes of one worker.
pub const MAX_WORKER_TCP_ROUTES: usize = 16;
/// Standalone containers: maximum bytes of a mount path / health path.
pub const MAX_STANDALONE_PATH_BYTES: usize = 256;

/// Maximum platform identifier length (same charset/length rule as the
/// gateway's `valid_identifier`).
pub const MAX_IDENTIFIER_LEN: usize = 128;
/// Maximum `varRef`/`secretRef` length.
pub const MAX_REF_LEN: usize = 256;
/// Maximum worker name length (DNS label).
pub const MAX_WORKER_NAME_LEN: usize = 63;
/// Maximum binding name length (JS identifier).
pub const MAX_BINDING_NAME_LEN: usize = 64;
/// Maximum compact-JSON size of a service binding's `props` object.
pub const MAX_SERVICE_PROPS_BYTES: usize = 8 * 1024;
/// Maximum byte size of one `{"type":"json"}` binding value. Matches
/// the control plane's `OF_MAX_JSON_BINDING_BYTES` bound for typed
/// `[vars]`.
pub const MAX_JSON_BINDING_BYTES: usize = 16 * 1024;

/// Flagship apps one tenant may publish — CF allows many apps per
/// account; 64 bounds the signed payload while leaving headroom.
pub const MAX_FLAGSHIP_APPS_PER_TENANT: usize = 64;

/// Serialized `{"flags":{...}}` module config per app — larger than a
/// `json` binding since flag sets include targeting rules, still
/// bounded so a signed snapshot stays small.
pub const MAX_FLAGSHIP_CONFIG_BYTES: usize = 64 * 1024;
/// Maximum route hostname length (DNS).
pub const MAX_HOSTNAME_LEN: usize = 253;
/// Maximum compatibility-flag token length.
pub const MAX_COMPAT_FLAG_LEN: usize = 64;
/// Maximum cron expression length.
pub const MAX_CRON_EXPR_LEN: usize = 128;

/// `quotas.cpuMs` bounds (isolate CPU milliseconds per request).
pub const MIN_CPU_MS: u32 = 1;
/// `quotas.cpuMs` upper bound.
pub const MAX_CPU_MS: u32 = 300_000;
/// `quotas.memoryMb` bounds (per-isolate memory, MiB).
pub const MIN_MEMORY_MB: u32 = 1;
/// `quotas.memoryMb` upper bound. workerd (upstream `limits.memoryMb`, adopted by the OF
/// fork from v1.20261217.1) rejects a value above 3584 MiB at config load.
pub const MAX_MEMORY_MB: u32 = 3584;
/// `quotas.subrequests` bounds (outbound subrequests per request; 0 disables).
pub const MAX_SUBREQUESTS: u32 = 10_000;
/// `quotas.outboundConnections` bounds (simultaneous outbound connections).
/// The pinned workerd rejects `> 1000` at config load ("above the maximum
/// of 1000") — a declared 1001..1024 previously passed our validation and
/// then failed the workerd config check at generation install, so the
/// protocol bound matches the binary's.
pub const MAX_OUTBOUND_CONNECTIONS: u32 = 1000;

/// Platform default CPU budget (ms) — the value a worker that never
/// declared `limits` carries. One source of truth for the control
/// plane, `of-local` and `of-config` (a default that disagreed
/// between them would silently turn into an enforced limit).
pub const DEFAULT_CPU_MS: u32 = 50;
/// Platform default isolate memory (MiB); matches Cloudflare's 128 MB
/// isolate.
pub const DEFAULT_MEMORY_MB: u32 = 128;
/// Platform default outbound subrequests per request.
pub const DEFAULT_SUBREQUESTS: u32 = 50;
/// Platform default simultaneous outbound connections.
pub const DEFAULT_OUTBOUND_CONNECTIONS: u32 = 16;

/// The `compute.desired` payload: complete desired state for one cell.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComputeDesired {
    /// Payload schema version; must equal [`SCHEMA_VERSION`]. New payload
    /// fields require bumping this version so older cells fail closed
    /// instead of silently ignoring semantics.
    pub schema_version: u8,

    /// Runtime cell this document addresses. Must equal the `cell:<cellId>`
    /// suffix of the envelope `scope`; [`verify_compute_desired`] enforces
    /// the binding so a snapshot issued for cell A cannot be fed to cell B.
    pub cell_id: String,

    /// Payload copy of the envelope revision. Must equal the envelope's
    /// `revision` (same binding technique as the gateway's bootstrap
    /// receipt, where `current.revision` must equal the envelope revision).
    pub revision: u64,

    /// Per-tenant desired state; a complete replacement set for the cell.
    pub tenants: Vec<TenantDesired>,

    /// RV-R53: signed deletion tombstones — the ONLY authority under
    /// which a cell may destroy durable data. An absent field (old
    /// control plane) deserializes to empty: every absence from
    /// `tenants` then means "not serving here — RETAIN all local and
    /// object-store data", never delete. `skip_serializing_if` keeps
    /// tombstone-free snapshots byte-identical (old cells reject the
    /// field via `deny_unknown_fields` — fail closed: destruction is
    /// delayed until the cell binary understands tombstones).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deletions: Vec<DeletionDesired>,

    /// Standalone containers: signed container tombstones. Kept apart
    /// from `deletions` on purpose — a `deletions` entry without
    /// `workerId` is a WHOLE-TENANT DO purge, so a container tombstone
    /// must never be expressible there. Omitted when empty so snapshots
    /// without standalone containers stay byte-identical; old cells
    /// reject the field (`deny_unknown_fields`, fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub container_deletions: Vec<ContainerDeletionDesired>,
}

/// Desired state for one tenant (platform team) on the cell.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantDesired {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_security: Option<crate::edge::Policy>,
    /// Platform team/tenant identifier. Identifier charset
    /// (`[A-Za-z0-9_.:-]`), at most [`MAX_IDENTIFIER_LEN`].
    pub tenant_id: String,

    /// Workers assigned to this tenant on this cell.
    pub workers: Vec<WorkerDesired>,

    /// Cloudflare Flagship apps owned by this tenant — the flag
    /// definitions (data plane) behind `{"type":"flagship"}` bindings.
    /// Flag edits mint a new `compute.desired` revision and propagate
    /// without a worker redeploy, matching Flagship's ≤30s global
    /// propagation. Skipped when empty so snapshots stay
    /// byte-identical; old cells reject the field via
    /// `deny_unknown_fields` (fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flagship_apps: Vec<FlagshipAppDesired>,

    /// Standalone containers: private networks (one per project
    /// environment) this tenant runs on the cell. Workers opt in via
    /// `WorkerDesired.networkId`; every standalone container names one.
    /// Omitted when empty (old cells reject the field — fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkDesired>,

    /// Standalone containers: long-running image deployments (not DO
    /// backed). Run by the cell's standalone runner, never by of-host.
    /// Omitted when empty (old cells reject the field — fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standalone_containers: Vec<StandaloneContainerDesired>,
}

/// One Flagship app — the `app_id` a `flagship` binding resolves to.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlagshipAppDesired {
    /// Platform-assigned app identifier (the wrangler `app_id`).
    pub app_id: String,
    /// Serialized `{"appId","accountTag","flags":{...}}` module config,
    /// canonical JSON text — emitted verbatim as the `wrapped`
    /// binding's `config` innerBinding, same precedent as
    /// `JsonBinding.value`. Text (not a nested struct) keeps variant
    /// values free of the canonical-wire safe-integer constraint:
    /// `number` variants may be fractional.
    pub config: String,
}

/// RV-R53: one signed deletion tombstone. Scope:
/// - `workerId` absent → the whole tenant's cell-local DO storage;
/// - `workerId` present + `classKey` absent → that worker's DO dirs;
/// - `classKey` present → exactly that class (`workerId` required).
/// A tombstone may only destroy data for the exact scope it names;
/// it NEVER implies deletion for anything not named — data of
/// workers/tenants merely absent from `tenants` is retained.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeletionDesired {
    /// Tenant (team) the deleted resource belonged to.
    pub tenant_id: String,
    /// Worker identity — absent for tenant-scoped deletion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// DO class `uniqueKey` (`^[0-9a-f]{64}$`) — absent for
    /// worker/tenant-scoped deletion. Requires `workerId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_key: Option<String>,
    /// The `compute.desired` revision in which the control plane
    /// confirmed the deletion — lets cells ignore tombstones
    /// replayed from snapshots older than their last applied one.
    pub revision: u64,
}

/// Standalone containers: one signed container tombstone.
/// - `volumeId` absent → stop and remove the container's instances and
///   sockets; its named volumes are RETAINED;
/// - `volumeId` present → purge exactly that named volume.
///
/// A container merely absent from `standaloneContainers` is stopped but
/// never has data destroyed — only a tombstone may delete a volume.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerDeletionDesired {
    /// Tenant (team) the container belonged to.
    pub tenant_id: String,
    /// Standalone container identifier.
    pub container_id: String,
    /// Named volume to purge; absent = container-only removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    /// Revision in which the control plane confirmed the deletion.
    pub revision: u64,
}

/// Standalone containers: one tenant private network (a project
/// environment). Workers and containers sharing a `networkId` may reach
/// each other; nothing else can.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkDesired {
    /// Network identifier, identifier charset; unique across the
    /// snapshot. The standalone runner keys a bridge by `networkId`
    /// alone, so the same id under two tenants would map both onto one
    /// bridge.
    pub network_id: String,
    /// Outbound policy for containers on this network.
    pub egress: EgressMode,
}

/// File name of one network's internal ingress socket
/// (containers-unified-design §5.3): `net-<20 hex>.sock`.
///
/// of-host listens on it (under its ingress dir) and dispatches only to the
/// tenant's Workers on that network; `of-container-gateway` connects to it
/// for container → Worker calls. A hash keeps tenant input out of the path
/// and the full path under the 108-byte `sun_path` limit.
pub fn network_ingress_socket_name(tenant_id: &str, network_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in ["network-ingress", tenant_id, network_id] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    format!("net-{}.sock", &hex::encode(hasher.finalize())[..20])
}

/// Container egress policy for one network.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum EgressMode {
    /// Public internet only — private/link-local/metadata ranges stay
    /// blocked by the runner's firewall regardless.
    Internet,
    /// No outbound connectivity beyond the network itself.
    None,
}

/// Standalone containers: one long-running image deployment.
///
/// Privileges are deliberately NOT representable: there is no field for
/// capabilities, privileged mode, devices, host paths, host ports,
/// pid/ipc/uts/cgroup namespaces, runtime or user. The runner applies
/// the platform's fixed hardened profile to every container.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneContainerDesired {
    /// Stable container identifier, identifier charset; unique per cell.
    pub container_id: String,
    /// DNS label (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`), unique per
    /// `networkId` — the in-network service name.
    pub name: String,
    /// Network the container joins; must be declared in the tenant's
    /// `networks`.
    pub network_id: String,
    /// Opaque deployment identifier — any change triggers a rolling
    /// replace (a restart is a new deployment id).
    pub deployment_id: String,
    /// Image reference pinned by `@sha256:<64 hex>` digest.
    pub image: String,
    /// Registry credential reference (render-inputs credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_credential_ref: Option<String>,
    /// Entrypoint override; absent = image default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Command arguments override; absent = image default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    /// Environment: plaintext values or secret references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<ContainerEnvDesired>,
    /// Exposed ports (1..=16), names unique.
    pub ports: Vec<ContainerPortDesired>,
    /// Public hostnames routed to a port; unique across every worker
    /// and container route in the snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ContainerRouteDesired>,
    /// Ports exposed on the cell's public TCP address
    /// (capability `standaloneContainersPublicTcp`). Entry-level errors
    /// (wrong protocol, duplicate host port, bad CIDR) are NOT a payload
    /// error: the runtime skips and reports that one entry so a single bad
    /// exposure cannot take every container of the cell down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_tcp: Vec<ContainerPublicTcpDesired>,
    /// Per-replica resources (same bounds as worker containers).
    pub instance: ContainerInstanceDesired,
    /// Replica count, 1..=8; must be 1 when `volumes` is non-empty.
    pub replicas: u32,
    /// Readiness/liveness probe; absent = running counts as ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<ContainerHealthCheckDesired>,
    /// Named persistent volumes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<ContainerVolumeDesired>,
    /// Restart behaviour after the process exits.
    pub restart_policy: ContainerRestartPolicy,
    /// Mount the image root filesystem read-only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub readonly_rootfs: bool,
    /// Stopped desired state: the runner converges every replica to
    /// stopped and starts no replacements, while the container (and
    /// its volumes) stays present in desired state. This is distinct
    /// from disappearance, which removes the instances as teardown.
    /// Routes may remain configured but have no ready backend;
    /// `publicTcp` exposures are not rendered as active listeners
    /// while stopped. Omitted while false so snapshots stay
    /// byte-identical; old cells reject the field
    /// (`deny_unknown_fields`, fail closed), so the plane only
    /// renders it onto cells claiming `containerStoppedState`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stopped: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn default_true() -> bool {
    true
}

/// One container env entry: exactly one of `value` / `secretRef`.
/// `asFile` (secret only) mounts the secret at `/run/secrets/<NAME>`
/// (tmpfs, 0400) instead of exporting it as a variable.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerEnvDesired {
    /// POSIX env name `[A-Za-z_][A-Za-z0-9_]*`.
    pub name: String,
    /// Plaintext value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Secret reference into render-inputs (`ctrsec:<containerId>:<NAME>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Deliver the secret as a file instead of a variable.
    #[serde(default, skip_serializing_if = "is_false")]
    pub as_file: bool,
}

/// One exposed container port.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerPortDesired {
    /// Port name, lowercase DNS label; unique per container.
    pub name: String,
    /// Port inside the container, 1..=65535.
    pub container_port: u16,
    /// Application protocol.
    pub protocol: ContainerPortProtocol,
}

/// Application protocol of an exposed port.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ContainerPortProtocol {
    /// HTTP/1.1 (ingress, `containerService` bindings).
    Http,
    /// Raw TCP (capability `containerTcpPorts`): reachable in-network and
    /// through `publicTcp`; never routed by hostname or bound as a service.
    Tcp,
}

/// One container port exposed on the cell's public TCP address.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerPublicTcpDesired {
    /// Exposed port name; must be a declared `tcp` port.
    pub port_name: String,
    /// Host port allocated by the plane from the cell's port pool.
    pub host_port: u16,
    /// Source allow-list, 1..=32 IPv4/IPv6 CIDRs.
    pub allow_cidrs: Vec<String>,
}

impl ContainerPublicTcpDesired {
    /// Entry-level validity (see [`StandaloneContainerDesired::public_tcp`]):
    /// the referenced port is `tcp`, the host port is non-privileged and
    /// the allow-list is 1..=32 well-formed CIDRs.
    pub fn entry_error(&self, ports: &[ContainerPortDesired]) -> Option<&'static str> {
        match ports.iter().find(|p| p.name == self.port_name) {
            Some(p) if p.protocol == ContainerPortProtocol::Tcp => {}
            Some(_) => return Some("port is not tcp"),
            None => return Some("port not declared"),
        }
        if self.host_port < 1024 {
            return Some("hostPort below 1024");
        }
        if self.allow_cidrs.is_empty() || self.allow_cidrs.len() > MAX_PUBLIC_TCP_ALLOW_CIDRS {
            return Some("allowCidrs must have 1..=32 entries");
        }
        if self.allow_cidrs.iter().any(|c| parse_cidr(c).is_none()) {
            return Some("allowCidrs entry is not a CIDR");
        }
        None
    }
}

/// Parse `a.b.c.d/n` or `x::y/n` into (network address, prefix length).
/// The address must have no bits set beyond the prefix.
pub fn parse_cidr(value: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, prefix) = value.split_once('/')?;
    let addr: std::net::IpAddr = addr.parse().ok()?;
    if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let host_bits_clear = match addr {
        std::net::IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(v4) & !mask == 0
        }
        std::net::IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(v6) & !mask == 0
        }
    };
    host_bits_clear.then_some((addr, prefix))
}

/// One public hostname routed to a container port.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRouteDesired {
    /// Public hostname.
    pub hostname: String,
    /// Target port name (must be declared in `ports`).
    pub port_name: String,
}

/// Container health probe.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerHealthCheckDesired {
    /// Probe kind.
    pub kind: HealthCheckKind,
    /// Probed port name (must be declared in `ports`).
    pub port_name: String,
    /// HTTP path (http only), must start with `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Seconds between probes, 1..=300.
    pub interval_secs: u32,
    /// Probe timeout seconds, 1..=60 and <= interval.
    pub timeout_secs: u32,
    /// Consecutive failures before unhealthy, 1..=10.
    pub retries: u32,
    /// Grace period after start, 0..=600.
    pub start_period_secs: u32,
}

/// Health probe kind.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum HealthCheckKind {
    /// `GET <path>` expecting 2xx/3xx.
    Http,
    /// TCP connect succeeds.
    Tcp,
}

/// One named persistent volume mount.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerVolumeDesired {
    /// Volume identifier, identifier charset; unique per container.
    pub volume_id: String,
    /// Absolute, normalized mount path; not `/` and not under
    /// `/proc`, `/sys`, `/dev` or `/run/secrets`.
    pub mount_path: String,
    /// Mount read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// Restart policy for a standalone container.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ContainerRestartPolicy {
    /// Always restart.
    Always,
    /// Restart only on non-zero exit.
    OnFailure,
}

/// Workers Cache enablement for one worker (Cloudflare `[cache]`).
/// Absent on the worker = caching off. The config is version-scoped:
/// a rollback restores the previous setting with the version.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CacheDesired {
    /// Master switch: consult/populate the entrypoint cache.
    pub enabled: bool,
    /// Share cache entries across versions (default: version is part of
    /// the key, so a deploy starts from an empty cache).
    #[serde(default)]
    pub cross_version_cache: bool,
    /// Optional key shaping (`cf.cacheKey`); absent = default key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<CacheKeyDesired>,
}

/// Query-string shaping for the cache key. Empty `include` means "all",
/// `exclude` always wins; order is normalized (sorted) either way.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CacheKeyDesired {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_query: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_query: Vec<String>,
}

/// Desired state for one worker replica assignment on this cell.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerDesired {
    /// Platform worker identifier; unique across the whole snapshot.
    pub worker_id: String,

    /// Cross-cell placement generation for this worker. The control plane
    /// increments it whenever the worker moves between cells; a cell whose
    /// desired snapshot carries a newer generation may take over an
    /// unexpired shared Cron lease, and the old cell loses on its next
    /// renewal. Omitted (0) keeps snapshots byte-identical and falls back
    /// to expiry-based handover.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub placement_generation: u64,

    /// Worker name as declared at deploy time. Lowercase DNS label without
    /// consecutive dashes (the `--` sequence separates `<worker>--<team>` in
    /// public hostnames); unique per tenant.
    pub name: String,

    /// Version currently serving traffic for this worker.
    pub active_version: VersionDesired,

    /// Bindings declared for this worker; names are unique per worker and
    /// must be valid JS identifiers (they become `env.*` properties).
    pub bindings: Vec<BindingDesired>,

    /// Hostnames routed to this worker; globally unique across the
    /// snapshot.
    pub routes: Vec<RouteDesired>,

    /// Cron triggers; the cell controller fires each `(workerId,
    /// versionId, scheduledTime)` at most once.
    pub crons: Vec<CronDesired>,

    /// T37b: queue consumers -- which queues this worker consumes (CF semantics:
    /// a queue has at most one consumer globally; snapshot-level uniqueness is validated in
    /// [`ComputeDesired::validate`]). Default = no consumer --
    /// compatible with upgrading from old snapshots.
    #[serde(default)]
    pub queue_consumers: Vec<QueueConsumerDesired>,

    /// P3c-1: Durable Object classes this worker DECLARES (workerd
    /// `localDisk` storage). The set is version-scoped — migrations
    /// (`newSqliteClasses`/`newClasses`/`renamedClasses`/
    /// `deletedClasses`) are resolved at deploy into this list; a
    /// `renamed_classes` lineage shares the predecessor's `uniqueKey`
    /// so its data directory survives the rename. Old snapshots
    /// without the field deserialize to empty — upgrade-compatible;
    /// old cells reject a new field via `deny_unknown_fields` (fail
    /// closed, never silently drop DO declarations).
    #[serde(default)]
    pub durable_object_classes: Vec<DoClassDesired>,

    /// M2.2: container-enabled DO classes declared by this worker.
    /// Empty keeps pre-container snapshots byte-identical; old cells reject
    /// the field via `deny_unknown_fields` (fail closed, never silently
    /// dropping container linkage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerDesired>,

    /// W1: `[[workflows]]` declarations. Skipped when empty so
    /// snapshots without workflows stay byte-identical to the TS
    /// canonical form (control-plane W2 hasn't learned the field);
    /// `deny_unknown_fields` on the struct makes OLD cells reject a
    /// snapshot that carries it (fail closed, never silently drop).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<WorkflowDesired>,

    /// Tail Workers this worker forwards invocation events to (wrangler
    /// `tail_consumers`). Each entry names a DIFFERENT worker of the same
    /// tenant, resolved from its deployment name at pack time. Skipped
    /// when empty so snapshots without tail consumers stay
    /// byte-identical; old cells reject a snapshot that carries the
    /// field via `deny_unknown_fields` (fail closed, never silently drop
    /// a declared consumer).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tail_consumers: Vec<TailConsumerDesired>,

    /// Observability (`[observability]`) — Worker Logs gates +
    /// head sampling applied by the platform `of-tail` collector.
    /// Skipped when absent so snapshots without the table stay
    /// byte-identical (old cells reject the field via
    /// `deny_unknown_fields` — fail closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observability: Option<ObservabilityDesired>,
    /// Streaming Tail Workers (`streaming_tail_consumers`) — the same
    /// same-tenant resolution rule as `tail_consumers` but rendered to
    /// workerd `streamingTails` designators: the consumer receives
    /// TailStream events via `tailStream()` rather than batched
    /// `tail()` calls. Skipped when empty so snapshots stay
    /// byte-identical (old cells reject the field via
    /// `deny_unknown_fields` — fail closed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streaming_tail_consumers: Vec<TailConsumerDesired>,

    /// Workers Cache (`[cache]`): ingress response caching for this
    /// worker's `fetch` entrypoints. Absent = off; skipped when absent so
    /// snapshots without caching stay byte-identical. Old cells reject a
    /// snapshot that carries the field (`deny_unknown_fields` — fail
    /// closed), so cells roll out before the control plane emits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheDesired>,

    /// Per-isolate/per-request resource limits enforced by the runtime.
    pub quotas: WorkerQuotas,

    /// Versioned preview instance: present iff this worker entry IS a
    /// preview of another worker of the same tenant, and names the
    /// production worker it previews. A preview instance is rendered as
    /// a normal worker (its own sockets, bindings and version pin) but:
    ///
    /// - it never owns a `routes` entry — the host derives its public
    ///   hostname from `previewDomain` (`<versionId>--<name>.<domain>`),
    ///   so a preview can never shadow or move production traffic;
    /// - it carries no `crons`/`queueConsumers`/`workflows`/`tailConsumers`
    ///   (single-consumer and engine relations stay production-scoped) and
    ///   declares no `durableObjectClasses` (no version-isolated DO
    ///   storage yet);
    /// - it carries no `secret` or `secretsStore` bindings — tenant
    ///   secrets are not version-scoped, so a preview never receives
    ///   them.
    ///
    /// Skipped when absent so snapshots without previews stay
    /// byte-identical; `deny_unknown_fields` makes older cells reject a
    /// snapshot carrying it (fail closed, never silently serve a preview
    /// as production).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<PreviewDesired>,

    /// Weighted version split (integer percentages summing to 100 over
    /// configuration-identical versions); omitted when absent so
    /// single-version snapshots stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic_split: Vec<TrafficSplitDesired>,

    /// Standalone containers: the tenant network (project environment)
    /// this worker belongs to. Required for `containerService` bindings.
    /// Absent = legacy project-less worker; omitted when absent so
    /// snapshots stay byte-identical (old cells reject it — fail closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,

    /// Inbound TCP routes (capability `tcpIngress`): each one opens a
    /// public TCP port on the cell that hands accepted connections to the
    /// worker's `connect(socket)` handler. Ports are unique across the
    /// snapshot. Entry-level problems (port below 1024, bad allow-list) and
    /// node-local ones (port outside the node's configured range) are NOT a
    /// payload error: the host skips and reports that one route, the same
    /// rule as standalone container `publicTcp`. Omitted while empty so
    /// snapshots stay byte-identical; old cells reject the field
    /// (`deny_unknown_fields`, fail closed), so the plane only renders it
    /// onto cells claiming `tcpIngress`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_routes: Vec<WorkerTcpRouteDesired>,
}

/// One inbound TCP route of a worker. See [`WorkerDesired::tcp_routes`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerTcpRouteDesired {
    /// Public port on the cell, chosen by the plane inside the range the
    /// cell reported in `tcpIngressPorts`.
    pub port: u16,
    /// Source allow-list, 1..=32 IPv4/IPv6 CIDRs.
    pub allow_cidrs: Vec<String>,
}

impl WorkerTcpRouteDesired {
    /// Entry-level validity: a non-privileged port and an allow-list of
    /// 1..=32 well-formed CIDRs. Node-local checks (the configured port
    /// range) live in the host, which knows the range.
    pub fn entry_error(&self) -> Option<&'static str> {
        if self.port < 1024 {
            return Some("port below 1024");
        }
        if self.allow_cidrs.is_empty() || self.allow_cidrs.len() > MAX_PUBLIC_TCP_ALLOW_CIDRS {
            return Some("allowCidrs must have 1..=32 entries");
        }
        if self.allow_cidrs.iter().any(|c| parse_cidr(c).is_none()) {
            return Some("allowCidrs entry is not a CIDR");
        }
        None
    }
}

/// PREVIEW: identity of the production worker a preview instance
/// previews. See [`WorkerDesired::preview`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewDesired {
    /// Production worker id (same tenant, non-preview entry).
    pub worker_id: String,
    /// Version id being previewed; equals the instance's
    /// [`VersionDesired::version_id`].
    pub version_id: String,
}

/// `[observability]` — CF Worker Logs collection gates and head
/// sampling. All fields are EFFECTIVE values (wrangler-side defaults
/// and the deprecated top-level `head_sampling_rate` alias are folded
/// at parse). `traces`/`persist`/`destinations` have no counterpart
/// and are rejected upstream.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservabilityDesired {
    /// Master gate (`observability.enabled`, default true).
    pub enabled: bool,
    /// Logs sub-gate (`observability.logs.enabled`, default true).
    /// `enabled && logsEnabled == false` => no collection at all —
    /// the cell emits no `of-tail` collector for the worker.
    pub logs_enabled: bool,
    /// Head sampling rate in parts-per-million [0,1_000_000]
    /// (`logs.headSamplingRate`, with the deprecated top-level alias
    /// folded in): fraction of INVOCATIONS whose records are kept,
    /// decided per-invocation — a dropped invocation keeps none of
    /// its log/exception/outcome records. Integer ppm because the
    /// signed wire's canonical JSON carries safe integers only.
    pub head_sampling_rate_ppm: u32,
    /// `observability.logs.invocation_logs` (default true) — false
    /// drops only the `outcome` (invocation) record; console and
    /// exception records still collect.
    pub invocation_logs: bool,
    /// Opt-in request body capture (#478): record a masked copy of
    /// POST/PUT/PATCH/DELETE bodies on the outcome record
    /// (`meta.requestBody`). Default false; skipped on the wire when
    /// false so snapshots stay byte-identical (old cells reject the
    /// field via `deny_unknown_fields` — fail closed).
    #[serde(default, skip_serializing_if = "is_false")]
    pub request_body_capture: bool,
    /// Request body capture size bound in bytes (1..=16384, hard max;
    /// validation rejects anything outside). Absent means the
    /// render-side default (8 KiB). Skipped when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_max_bytes: Option<u32>,
    /// Partial masking of email addresses and phone numbers inside
    /// captured bodies (default true — `j***@example.com`). Skipped
    /// on the wire when true so snapshots stay byte-identical.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub request_body_mask_contact: bool,
    /// Per-host traffic analytics gates. Absent keeps every gate at its
    /// privacy-preserving default and snapshots byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_analytics: Option<TrafficAnalyticsDesired>,
}

/// Traffic analytics collection gates for one worker. All dimensions
/// that can reconstruct browsing behaviour are opt-in.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficAnalyticsDesired {
    /// Include normalized paths (`:id` folding, no query string) in
    /// per-host traffic analytics. Absent/false disables that dimension.
    #[serde(default)]
    pub collect_paths: bool,
}

/// An immutable, content-addressed worker version.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionDesired {
    /// Platform version identifier.
    pub version_id: String,

    /// sha256 of the version artifact bundle in object storage, lowercase
    /// hex (64 chars, no `sha256:` prefix). The host refuses to load an
    /// artifact whose content hash differs.
    pub artifact_digest: String,

    /// Cloudflare `compatibility_date`, strict `YYYY-MM-DD`.
    pub compatibility_date: String,

    /// Cloudflare `compatibility_flags` tokens.
    pub compatibility_flags: Vec<String>,

    /// CF version tag (`wrangler versions upload --tag`) — surfaced via
    /// the `versionMetadata` binding's `tag`. Projected only when the
    /// version declares the binding, so pre-version-metadata cells never
    /// see the field (deny_unknown_fields would reject the whole
    /// snapshot). `""` = untagged, matching CF.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,

    /// CF version creation timestamp (ISO 8601) — surfaced via the
    /// binding's `timestamp`. Same projection rule as `tag`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
}

#[cfg(test)]
mod boundary_tests;

#[cfg(test)]
mod tests;
