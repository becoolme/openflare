//! `capnp` text generation: one `compute.desired` tenant fragment plus the
//! version bundles and runtime parameters → one deterministic workerd
//! `config.capnp` document for the tenant's workerd process.
//!
//! Layout (mirrors the upstream `packages/runtime/config.capnp` service
//! grammar, minus the dynamic-loader machinery):
//!
//! - one `(name = "worker-<workerId>", worker = …)` service per tenant
//!   worker: modules `embed`d from `bundles/<bundleDigest>/<moduleName>`,
//!   bindings per [`BindingDesired`], `globalOutbound` → the egress
//!   system worker;
//! - one service per [`SystemWorkerRef`] (facade + egress placeholders):
//!   modules `embed`d from `sys/<digest>`; facade workers get
//!   `BINDING_BACKEND` when requested; all non-egress workers share the
//!   tenant `globalOutbound` to the egress service, the egress worker
//!   itself gets `globalOutbound = "outbound-network"`;
//! - `(name = "binding-backend", external = (http = ()))` and
//!   `(name = "outbound-network", network = …)` fixed internal services —
//!   the binding-backend unix address is injected by of-host via
//!   `--external-addr` (returned in [`RenderedConfig::external_addrs`]),
//!   matching the upstream spawn convention. **Tenant workers never bind
//!   these services directly** (only facade system workers hold
//!   `BINDING_BACKEND`); see the service-scope invariant below;
//! - one `unix:` socket per worker (`<socketDir>/<workerId>.sock`):
//!   of-host's local ingress maps `Host → workerId → socket` (main design
//!   §5.1), so the capnp exposes one socket per worker, not per process.
//!
//! Determinism: services, sockets, bindings and module lists are emitted
//! in declaration order; system workers are sorted by service name; all
//! string fields pass a whitelist or full escaping — identical inputs
//! produce identical bytes, and [`RenderedConfig::digest`] is the
//! sha256 of the document.

use crate::bundle::VersionBundle;
use crate::canonical::canonical_bytes;
use crate::canonical::utf16_cmp;
use crate::egress::{EgressPolicy, EGRESS_POLICY_BINDING};
use crate::error::ConfigError;
use crate::escape::capnp_text;
pub(crate) use crate::facade_bindings::{emit_facade_binding, emit_r2_bucket_binding};
use crate::manifest::{valid_compat_date, valid_compat_flag, valid_module_name, MAX_COMPAT_FLAGS};
use crate::traffic_split::{
    expand_traffic_split_tenant, log_worker_id, validate_traffic_split_for_render,
};
use crate::workflow_targets::{wf_defining_id, wf_engine_service_name, wf_targets};
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::{
    valid_dns_label, BindingDesired, ContainerPortDesired, ContainerServiceBinding, RunWorkerFirst,
    StandaloneContainerDesired, TenantDesired, WorkerDesired, WorkerQuotas, MAX_IDENTIFIER_LEN,
};
use snapshot_protocol::traffic_split::traffic_split_origin;
use std::collections::{BTreeMap, BTreeSet, HashSet};

mod bindings;
mod names;
mod render;
mod router;
mod system;
mod validate;
mod worker;

pub(crate) use bindings::WORKER_LOADER_MAX_WORKERS;
use bindings::*;
use names::*;
pub use names::{
    qconsumer_service_name, resolve_secret, resolve_tenant_env, resolve_var, secret_env_name,
    socket_file, unix_socket_addr, SOCKET_FILE_BUDGET, UNIX_PATH_BUDGET,
};
pub use render::render_tenant_config;
use router::*;
use system::*;
pub use system::{
    container_service_name, container_socket_path, cron_facade_service_name, wfops_service_name,
};
use validate::*;
pub(crate) use validate::{is_lower_hex, valid_binding_name, valid_entrypoint, valid_service_name};
pub use worker::ensure_quotas_enforceable;
use worker::*;

/// Maximum length of a capnp service/worker name.
pub const MAX_SERVICE_NAME_LEN: usize = 64;
/// Maximum length of a filesystem path parameter (socket dir / socket).
pub const MAX_PATH_LEN: usize = 512;
/// Maximum length of a resolved var/secret value (bytes) — bounds the
/// config file size a host parameter set can force.
pub const MAX_VALUE_LEN: usize = 64 * 1024;
/// Maximum length of an entrypoint (exported class) name.
pub const MAX_ENTRYPOINT_LEN: usize = 64;
/// Directory (relative to the config file) where of-host materializes
/// extracted bundles: `bundles/<bundleDigest>/<moduleName>`.
pub const BUNDLE_DIR_PREFIX: &str = "bundles";
/// Directory where of-host materializes system modules: `sys/<digest>`.
pub const SYS_DIR_PREFIX: &str = "sys";
/// PT1: in-process watchdog heartbeat service + socket name — one
/// per tenant process, never on ingress, never service-bindable, and
/// rendered only when `params.heartbeat_socket` is set.
pub const HEARTBEAT_SERVICE: &str = "of-heartbeat";
/// capnp socket name for the heartbeat endpoint — deliberately NOT
/// `sock-*`: the ready classifier treats only `sock-*` names as
/// declared tenant endpoints (an unexpected `sock-` event fails the
/// generation install); a non-sock name is ignored there, which is
/// correct — the heartbeat is host-internal, not a tenant socket.
pub const HEARTBEAT_SOCKET_NAME: &str = "of-heartbeat";

/// MIG-13: switch-completion marker socket — emitted only when the
/// render carries DO storage. The prewarmed generation runs a twin
/// config with this socket stripped (and `disk` paths repointed at
/// scratch dirs); the live write that restores real storage re-adds
/// it, so its `listen` control event after a `--watch` reload is the
/// deterministic "final config applied" signal (a same-content reload
/// can never produce it). Non-`sock-*` by the same rule as the
/// heartbeat: never ingress-mapped, never a tenant endpoint.
pub const SWITCH_MARKER_SOCKET: &str = "of-switch";
/// Marker socket file name inside the probe socket's dir. MIG-13-r4:
/// never longer than the probe socket file (`of-wu.sock`) — the two
/// live in the SAME dir, so the assemble `check_socket_path_len`
/// preflight guarantees "probe fits ⇒ marker fits" (`of-switch.sock`
/// was 4 bytes longer and failed deploys the probe still passed —
/// the r4 gate). The socket NAME stays `of-switch`: the supervisor
/// keys on the listen-event socket name, never the file path, so the
/// rename is transparent to rolling upgrades.
pub const SWITCH_MARKER_FILE: &str = "of-sw.sock";

// Compile-time invariant: the marker file must not be longer than
// the probe socket file (`<PROBE_SOCKET_NAME>.sock`). Same parent
// dir ⇒ the marker path can never exceed the probe path that the
// `check_socket_path_len` preflight already gates.
const _: () = assert!(
    SWITCH_MARKER_FILE.len() <= crate::waituntil::PROBE_SOCKET_NAME.len() + ".sock".len(),
    "SWITCH_MARKER_FILE must not be longer than the probe socket file name"
);

/// Service name of the binding-backend external service.
pub const BINDING_BACKEND_SERVICE: &str = "binding-backend";
/// Service name of the raw network used as the egress worker's own
/// `globalOutbound`.
pub const OUTBOUND_NETWORK_SERVICE: &str = "outbound-network";
/// MIG-15: loopback-only network used exclusively for `connect()` to
/// synthetic internal hosts — it terminates at the provider-side
/// pg-wire proxy inside the same pod. `allow=["local"]` means the
/// only reachable target is loopback; nothing else is added.
pub const INTERNAL_NETWORK_SERVICE: &str = "internal-network";

/// MIG-10: request header workerd's `cfBlobHeader` reads on the
/// tenant-ingress socket — the host-synthesized JSON becomes
/// `request.cf` (worker-side), replacing the unix-socket peer
/// credentials (`clientPid`/`clientUid`) that otherwise leak through.
/// `x-of-` prefix = of-host's inbound scrub strips any client copy.
/// Cross-pinned with `CF_BLOB_HEADER` in of-host/src/ingress.rs.
pub const CF_BLOB_HEADER: &str = "x-of-cf-blob";

/// C1: per-tenant Cache API external (`cacheApiOutbound` designator)
/// — bound per tenant to a of-host unix socket via
/// `--external-addr=of-cache=<addr>`; see [`RuntimeParams::cache_addr`].
pub const CACHE_SERVICE: &str = "of-cache";

/// A service name + entrypoint pair (facade/egress targets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceEndpoint {
    /// capnp service name.
    pub service: String,
    /// `WorkerEntrypoint` class name to invoke on the target service.
    pub entrypoint: String,
}

/// Facade services tenant bindings route to (Phase 1 set).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacadeRefs {
    /// `kv` bindings → this facade worker + entrypoint (`KVNamespace`).
    pub kv: ServiceEndpoint,
    /// `r2` bindings → (`R2Transport`), rendered as a native `r2Bucket`
    /// binding (see `docs/r2-binding.md`).
    pub r2: ServiceEndpoint,
    /// `assets` bindings → (`AssetTransport`).
    pub assets: ServiceEndpoint,
    /// `pg` bindings → (`PgTransport`). Tenant workers never reach
    /// `binding-backend` directly; the pg facade holds that privilege.
    pub pg: ServiceEndpoint,
    /// `d1` bindings → wrapped `cloudflare-internal:d1-api` whose inner
    /// `fetcher` service is this facade (T34).
    pub d1: ServiceEndpoint,
    /// `queue` bindings → native workerd `queue` binding whose inner
    /// `service` is this facade (T37 broker wire: /message /batch /metrics).
    pub queue: ServiceEndpoint,
    /// `k2` bindings → wrapped `cloudflare-internal:k2` whose inner
    /// `fetcher` service is this facade (K2 produce wire: POST /send).
    pub k2: ServiceEndpoint,
    /// `images` bindings → wrapped `cloudflare-internal:images-api`
    /// whose inner `fetcher` service is this facade — transforms run
    /// inside facade-images on the vendored WASM engine.
    pub images: ServiceEndpoint,
    /// `ratelimit` bindings -> plain service binding to this facade's
    /// `RateLimiter` entrypoint (MIG-16; no binding-backend).
    pub ratelimit: ServiceEndpoint,
    /// `send_email` bindings → wrapped `cloudflare-internal:send-email`
    /// whose inner `fetcher` service is this facade (POST /send).
    pub email: ServiceEndpoint,
    /// `vectorize` bindings → wrapped `cloudflare-internal:vectorize-api`
    /// whose inner `fetcher` service is this facade → provider's
    /// sqlite-vec index backend.
    pub vectorize: ServiceEndpoint,
    /// `browser` bindings → plain service binding to this facade's
    /// `BrowserBinding` entrypoint (CF `/v1/*` protocol → vendored
    /// kitesurf engine; no provider resource).
    pub browser: ServiceEndpoint,
    /// `ai` bindings → wrapped `cloudflare-internal:ai-api` whose
    /// inner `fetcher` service is this facade → provider's configured
    /// upstream inference adapter.
    pub ai: ServiceEndpoint,
    /// `mtlsCertificate` bindings → plain service binding to this
    /// facade's `MtlsCertificate` entrypoint; the facade relays the
    /// upstream fetch through the provider, which presents the client
    /// certificate. The isolate never sees key material.
    pub mtls: ServiceEndpoint,
}

/// A system module referenced by content digest (the artifact for a
/// facade/egress worker — produced by T4/T6, referenced here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemModuleRef {
    /// Module name (same rule as bundle module names).
    pub name: String,
    /// sha256 of the module bytes, lowercase hex (64 chars).
    pub digest: String,
    /// capnp `Worker.Module` union member — declared by the manifest
    /// (`type`), never sniffed from the name. ES sources, Text-rule
    /// payloads (engine glue/css/dat) and `CompiledWasm` all ride the
    /// same module list.
    pub module_type: crate::manifest::ModuleType,
}

/// A system worker placeholder: a named worker whose modules are
/// content-addressed references of-host materializes from the artifact
/// store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemWorkerRef {
    /// capnp service name (e.g. `facade-kv`, `of-egress`).
    pub service_name: String,
    /// Entry module name; must be present in `modules` (emitted first —
    /// workerd treats `modules[0]` as the worker entry).
    pub main_module: String,
    /// Content-addressed modules (at least one).
    pub modules: Vec<SystemModuleRef>,
    /// Whether to bind `BINDING_BACKEND` → `binding-backend` (facades
    /// need it to reach of-provider; the egress worker does not).
    pub needs_binding_backend: bool,
    /// Per-worker compat flags merged over `system_compat_flags` —
    /// engines that need `nodejs_compat` or `global_fetch_strictly_public`
    /// cannot take them globally (other facades must not change
    /// behaviour). Only stable, non-experimental flags are admitted by
    /// the manifest parser.
    pub compatibility_flags: Vec<String>,
    /// Per-worker `compatibilityDate` override — vendored engines pin
    /// their own date (upstream `compatibility_date`) instead of the
    /// shared `system_compat_date`.
    pub compatibility_date: Option<String>,
    /// Manifest-declared bindings beyond `BINDING_BACKEND` —
    /// `workerLoader` (anonymous page isolates), `service` (engine
    /// payload/front workers and `disk` services), `text`/`json` (vars).
    pub bindings: Vec<SystemBinding>,
    /// Outbound posture — every non-egress system worker defaults to the
    /// deny-all designator; `PublicOnly` emits no `globalOutbound` at
    /// all (workerd's `internet` default) and is only admitted together
    /// with `global_fetch_strictly_public`.
    pub outbound: SystemOutbound,
    /// Platform-declared per-invocation CPU budget (ms) emitted as
    /// `limits = (cpuMs = N)`. `0` keeps the worker unlimited — same
    /// semantic as the capnp field and [`WorkerQuotas::cpu_ms`]: absent
    /// means stock behaviour, never emit a `0` budget.
    pub cpu_ms: u32,
    /// Platform-declared per-invocation memory budget (MB), emitted into
    /// the same `limits` group. The fork accounts V8 heap + external
    /// bytes (ArrayBuffer/WASM backing stores) against it — facade-image
    /// decode bitmaps and egress multipart buffers are both counted.
    /// `0` keeps the worker unlimited.
    pub memory_mb: u32,
    /// Platform-declared per-invocation outbound subrequest count. The
    /// fork counts `fetch()` calls routed through `globalOutbound` and
    /// service-binding calls (e.g. `binding-backend`); calls into
    /// internally-provided services are exempt. `0` keeps the worker
    /// unlimited.
    pub sub_requests: u32,
}

/// Outbound posture of a system worker — see [`SystemWorkerRef::outbound`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SystemOutbound {
    /// `globalOutbound` → the deny-all `of-no-network` entrypoint
    /// (default for every non-egress system worker).
    #[default]
    Deny,
    /// No `globalOutbound` line at all — workerd's `internet` default.
    /// Only admitted with `global_fetch_strictly_public` in the worker's
    /// compat flags, so the fetch surface is restricted to public
    /// addresses by the runtime itself.
    PublicOnly,
}

/// A binding declared on a system worker by the facade manifest —
/// closed set; new kinds extend this enum + the wire parser together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemBinding {
    /// `workerLoader` — anonymous dynamic isolates (`env.LOADER.load`).
    WorkerLoader { name: String, max_workers: u32 },
    /// Plain service binding to another system worker or `disk`
    /// service (engine payload servers, protocol facades, vendored
    /// file trees). No props — system↔system calls are
    /// platform-internal by construction; the parser requires the
    /// target to be declared in the same manifest. An empty
    /// `entrypoint` selects the target worker's default export (and is
    /// mandatory for `disk` services, which have no entrypoints).
    Service {
        name: String,
        service: String,
        entrypoint: String,
    },
    /// `text` binding — a plain string env var (engine toggles, URLs).
    Text { name: String, value: String },
    /// `json` binding — parsed at config load (compiled `_headers`
    /// rules and similar structured payloads).
    Json { name: String, value: String },
}

/// A `disk` service declared by the facade manifest — a read-only
/// directory the runtime serves over HTTP (vendored engine payloads).
/// `path` is the absolute on-host directory at render time (the
/// manifest carries a facade-relative path; the host resolves it when
/// deriving render params).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemDiskService {
    /// capnp service name other workers bind to (e.g.
    /// `facade-kitesurf-public`).
    pub service_name: String,
    /// Absolute directory path emitted verbatim into
    /// `disk = (path = …)`; `writable` stays unset (read-only).
    pub path: String,
}

/// A resolved secret value. It is emitted **only** into
/// [`RenderedConfig::env`] for of-host to inject into the tenant
/// process environment — never into the config text or its digest.
/// `Debug` is redacted and no `Display` exists, so the value cannot leak
/// through logs, diagnostics, or accidental formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    /// Wrap a resolved secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly expose the plaintext. The only legitimate caller is
    /// of-host's child-process environment injection.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(***)")
    }
}

/// Runtime parameters injected at render time — never present in
/// `compute.desired` (vars values, secrets, socket paths, system refs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeParams {
    /// Directory (relative or absolute path) that holds the per-worker
    /// ingress unix sockets: `<socketDir>/<workerId>.sock`.
    pub socket_dir: String,
    /// Per-tenant binding-backend unix socket path; returned in
    /// `external_addrs` for of-host's `--external-addr` flag (never
    /// written into the config, same convention as upstream).
    pub binding_backend_socket: String,
    /// `globalOutbound` target for tenant + non-egress system workers
    /// (the T6 egress entrypoint).
    pub egress: ServiceEndpoint,
    /// Egress policy rendered into the `OF_EGRESS_POLICY` text binding
    /// on the egress worker (T6; `egress.rs` shares the shape with
    /// `facade/egress/policy.ts`).
    pub egress_policy: EgressPolicy,
    /// Deny-all `globalOutbound` target for every non-egress system
    /// worker (`of-no-network`/`DenyAll`, T6 review): facades only ever
    /// talk to `binding-backend`, so their outbound must be a worker
    /// that always denies. workerd defaults `globalOutbound` to
    /// `internet`, so an explicit deny designator is mandatory — a
    /// network-service `allow = []` alternative is unverified.
    pub deny_outbound: ServiceEndpoint,
    /// Facade service endpoints for `kv` / `r2` / `assets` bindings.
    pub facades: FacadeRefs,
    /// System worker definitions; `egress.service` and every
    /// `facades.*.service` must resolve here.
    pub system_workers: Vec<SystemWorkerRef>,
    /// `disk` services declared by the facade manifest (vendored
    /// read-only file trees — e.g. the kitesurf `public/` payload);
    /// emitted as named `disk` services system workers can bind to.
    pub disk_services: Vec<SystemDiskService>,
    /// `compatibilityDate` for system workers (platform lockfile value).
    pub system_compat_date: String,
    /// `compatibilityFlags` for system workers.
    pub system_compat_flags: Vec<String>,
    /// `tenantId → varRef → plaintext value, resolved out-of-band by
    /// the host. Tenant-scoped like `secrets` (T13/M6): a flat map let
    /// one tenant's binding resolve another tenant's varRef.
    pub vars: BTreeMap<String, BTreeMap<String, String>>,
    /// `secretRef` → secret value, resolved from encrypted storage.
    /// Secrets become `fromEnvironment` bindings and are returned via
    /// [`RenderedConfig::env`] for of-host's child-process env — never
    /// written into the config text, argv, or logs.
    /// T13/M6: `tenantId → secretRef → value` — per-tenant
    /// namespaces; a ref resolves only inside the owning tenant's
    /// map (fail closed on cross-tenant guesses).
    pub secrets: BTreeMap<String, BTreeMap<String, SecretValue>>,
    /// P3c-1: absolute path of THIS tenant's Durable Object storage
    /// root (`<doRoot>/<seg(tenantId)>` — of-host pre-creates it and
    /// `<dir>/<workerId>` per declaring worker, 0700 + tenant uid).
    /// Empty ⇒ no DO namespaces may be emitted; a tenant declaring
    /// `durableObjectClasses` with an empty dir fails closed.
    pub do_storage_dir: String,
    /// W3-r2: host-process pepper for wfop facade token derivation
    /// (`HMAC-SHA256(pepper, "of-wfop:"+uniqueKey)`). Set per-assemble
    /// from the Assembler's in-process random material — never read
    /// from host config, persisted, or carried on the op channel.
    /// Empty ⇒ any workflow-declaring worker fails its emit surface
    /// (per-worker skip; an all-workflow tenant gets
    /// `AllWorkersExcluded`).
    pub wfop_pepper: String,
    /// W6: of-host control-listen address (`127.0.0.1:port`) — the
    /// `of-wfdel` external service's `--external-addr` target for
    /// workflow-storage deletes. Empty = no control listener → the
    /// loopback shim degrades to an explicit 501 (never fake success).
    pub wf_delete_addr: String,
    /// C1: this tenant's Cache API service `--external-addr` target
    /// (`unix:<path>` in production; `host:port` under tests). The
    /// path is per-tenant — tenant identity is the socket binding,
    /// never anything on the wire. Empty ⇒ no `cacheApiOutbound` is
    /// emitted and `caches.*` throws `No Cache was configured`
    /// (explicit failure, never silent success).
    pub cache_addr: String,
    /// AE: this tenant's Analytics Engine ingest socket
    /// `--external-addr` target (`unix:<path>`). Empty ⇒ a tenant
    /// declaring `analyticsEngine` bindings fails the whole render
    /// closed — an unbound dataset external would resolve to nothing
    /// and `writeDataPoint()` would fail silently inside workerd.
    pub ae_addr: String,
    /// PT1: watchdog heartbeat unix socket path INSIDE `socket_dir`.
    /// Non-empty ⇒ emit the `of-heartbeat` service + its private
    /// socket; empty ⇒ byte-identical legacy render (no heartbeat).
    pub heartbeat_socket: String,
    /// MIG-12: per-generation waitUntil probe unix socket path INSIDE
    /// `socket_dir`. Non-empty => every emitted tenant worker is wrapped
    /// by the platform entry modules (ctx.waitUntil counting) and the
    /// `of-wu-probe` aggregate service + `of-wu` socket are
    /// added; empty => byte-identical legacy render (no counting).
    pub waituntil_socket: String,
    /// M2.2: raw unix filesystem path of THIS tenant's container-agent
    /// socket. The renderer prefixes `unix:` for workerd. Empty disables
    /// container rendering; tenants declaring containers then fail closed.
    pub container_agent_socket: String,
    /// Digest-pinned workerd egress-interceptor sidecar image. Platform
    /// configuration only, never tenant input.
    pub container_egress_interceptor_image: String,
    /// Docker-safe workerd session id shared with the container agent's
    /// reaper scope. Platform-derived per tenant in production.
    pub container_session_id: String,
    /// Standalone containers: runner socket root. Each `containerService`
    /// target resolves to `<dir>/<tenantId>/<containerId>/<portName>.sock`
    /// (the runner contract; of-host ingress dials the same path).
    /// Empty ⇒ every worker carrying a `containerService` binding fails
    /// its emit surface closed (per-worker exclusion).
    pub container_runtime_dir: String,
    /// Worker log collection (`doc/platform/workers-runtime-logs.md`):
    /// non-empty sink => every tenant worker gets a platform
    /// `of-tail-<id>` tail worker; default => byte-identical legacy
    /// render.
    pub log_tail: crate::logs::LogTailParams,
    /// Unique keys of user DO classes this generation launches
    /// without (see [`crate::do_unavailable`]): left out of
    /// `durableObjectNamespaces`, their bindings render as stand-ins
    /// that reject every call. Empty for a full launch.
    pub unavailable_do_classes: std::collections::BTreeSet<String>,
}

/// Inputs for [`render_tenant_config`].
#[derive(Clone)]
pub struct TenantRenderInput<'a> {
    /// One tenant's `compute.desired` fragment (already snapshot-validated
    /// upstream; rendering re-checks tenant-scoped invariants).
    pub tenant: &'a TenantDesired,
    /// Snapshot revision — emitted into facade props as
    /// `resourceSpecGeneration` (the binding-table generation).
    pub revision: u64,
    /// Version bundles for the workers' `activeVersion.artifactDigest`s.
    /// Missing bundles, extra bundles, or digest mismatch fail closed.
    pub bundles: &'a [VersionBundle],
    /// Runtime injection parameters.
    pub params: &'a RuntimeParams,
}

/// A file of-host must materialize next to the config so `embed`
/// resolves at compile time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbedRef {
    /// Path written into the capnp, relative to the config file dir.
    pub path: String,
    /// Expected sha256 of the file content (lowercase hex). The host
    /// verifies bytes against this digest after materialization.
    pub digest: String,
    /// What produced this embed path.
    pub kind: EmbedKind,
}

/// Provenance of an [`EmbedRef`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmbedKind {
    /// `bundles/<bundleDigest>/<moduleName>` — a tenant worker module
    /// extracted from the version bundle.
    BundleModule {
        /// Worker this module belongs to.
        worker_id: String,
        /// Module name inside the bundle.
        module_name: String,
    },
    /// `sys/<digest>` — a system (facade/egress) module artifact.
    SystemModule {
        /// System service the module belongs to.
        service_name: String,
        /// Module name declared in [`SystemModuleRef`].
        module_name: String,
    },
    /// `sys/<digest>` — a vendored module artifact compiled into
    /// of-config (W1 workflows engine + loopback stub). Content is
    /// resolved from `of_config::workflows::vendored_bytes`, NOT from
    /// params or the object store — the same bytes on every cell.
    VendoredModule {
        /// Registry key understood by `vendored_bytes`.
        name: String,
    },
}

/// An external-service address of-host injects via `--external-addr`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalAddr {
    /// capnp service name.
    pub service: String,
    /// Address value (`unix:<path>`).
    pub address: String,
}

/// Render output: the deterministic capnp text, its digest, and the
/// materialization contract for of-host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedConfig {
    /// The `config.capnp` text (deterministic — same inputs, same bytes).
    pub text: String,
    /// sha256 of `text` (lowercase hex).
    pub digest: String,
    /// Files that must exist under the config dir before compile.
    pub embeds: Vec<EmbedRef>,
    /// `--external-addr=<service>=<address>` argv for of-host.
    pub external_addrs: Vec<ExternalAddr>,
    /// Environment variables of-host must set on the tenant workerd
    /// process — the `fromEnvironment` secret bindings resolve against
    /// these. The config text/digest never contains these values.
    pub env: BTreeMap<String, SecretValue>,
    /// W3-r2: workers excluded from this render because their own emit
    /// surface failed the pre-render dry-run (per-worker fault
    /// isolation — one bad worker must not poison siblings sharing the
    /// tenant workerd). Skipped workers get no socket/service/embed —
    /// their routes answer `worker_unavailable` while siblings serve.
    pub skipped_workers: Vec<String>,
    /// W4-r2 P1: WHY each worker was skipped — stable error code plus a
    /// ≤512-char detail. `ConfigError` payloads are `&'static str`
    /// field names only, so the detail carries no secret/env/binding
    /// material by construction; truncation is a log-hygiene bound.
    pub skipped_reasons: Vec<SkippedWorkerReason>,
    /// W3-r2: `workerId → workflowName → facade token` for the serving
    /// generation. Rendered from the same params pepper + desired
    /// uniqueKeys as `WFOP_TABLE`; of-host injects the matching token
    /// at the `/v1/wfops` hop — the op channel itself never carries
    /// token material. Only non-skipped workers appear.
    pub wfop_tokens: BTreeMap<String, BTreeMap<String, String>>,
}

/// W4-r2 P1: one skipped worker's dry-run failure summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedWorkerReason {
    /// Excluded worker id.
    pub worker_id: String,
    /// Stable `ConfigError::code()`.
    pub code: &'static str,
    /// Display message, truncated to 512 chars.
    pub detail: String,
}

#[cfg(test)]
mod tests;
