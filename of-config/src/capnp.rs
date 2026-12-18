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

/// Render the deterministic workerd `config.capnp` for one tenant
/// process. All checks fail closed before any output is produced.
pub fn render_tenant_config(input: &TenantRenderInput<'_>) -> Result<RenderedConfig, ConfigError> {
    validate_params(input.params)?;
    let expanded = expand_traffic_split_tenant(input.tenant);
    let input = &TenantRenderInput {
        tenant: &expanded,
        revision: input.revision,
        bundles: input.bundles,
        params: input.params,
    };
    validate_tenant(input.tenant)?;

    let bundles = match_bundles(input.tenant, input.bundles)?;

    // Service-name universe: tenant workers, system workers, fixed
    // internal services. Collisions fail closed.
    let mut service_names = HashSet::new();
    service_names.insert(BINDING_BACKEND_SERVICE.to_string());
    service_names.insert(OUTBOUND_NETWORK_SERVICE.to_string());
    for worker in &input.tenant.workers {
        if !service_names.insert(worker_service_name(&worker.worker_id)) {
            return Err(ConfigError::ServiceReference("services"));
        }
        // `worker-<id>-secrets-store` is emitted for workers carrying
        // `secretsStore` bindings — reserve the name so a defined
        // system worker can never shadow it.
        if worker
            .bindings
            .iter()
            .any(|b| matches!(b, BindingDesired::SecretsStore(_)))
            && !service_names.insert(secrets_store_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
        if collects_logs(worker, input.params)
            && !service_names.insert(crate::logs::tail_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
        if worker_assets_first(worker).is_some()
            && !service_names.insert(router_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
    }
    // Standalone containers: one `external` service per resolvable
    // (container, port) target. The `ctr/` prefix carries a `/`, which no
    // worker id, system service, or AE dataset name can contain.
    for (ctr, port) in container_service_targets(input.tenant) {
        service_names.insert(container_service_name(&ctr.container_id, &port.name));
    }
    for system in &input.params.system_workers {
        if !service_names.insert(system.service_name.clone()) {
            return Err(ConfigError::ServiceReference("systemWorkers.serviceName"));
        }
        // Defense in depth behind the manifest bound: a params path that
        // skipped `parse_facade_manifest` (host TOML) must still refuse a
        // budget outside the protocol cap rather than render an
        // effectively-unlimited huge number. `0` is "not declared".
        if system.cpu_ms > snapshot_protocol::compute_desired::MAX_CPU_MS {
            return Err(ConfigError::Quotas("cpuMs"));
        }
        if system.memory_mb > snapshot_protocol::compute_desired::MAX_MEMORY_MB {
            return Err(ConfigError::Quotas("memoryMb"));
        }
        if system.sub_requests > snapshot_protocol::compute_desired::MAX_SUBREQUESTS {
            return Err(ConfigError::Quotas("subRequests"));
        }
    }
    // PT1: a defined system worker may never shadow the watchdog
    // service when the heartbeat is emitted.
    if !input.params.heartbeat_socket.is_empty()
        && !service_names.insert(HEARTBEAT_SERVICE.to_string())
    {
        return Err(ConfigError::ServiceReference("heartbeat"));
    }
    // MIG-12: the waitUntil probe service is platform-reserved — a
    // system worker may never shadow it when the probe is emitted.
    if !input.params.waituntil_socket.is_empty()
        && !service_names.insert(crate::waituntil::PROBE_SERVICE.to_string())
    {
        return Err(ConfigError::ServiceReference("waituntilProbe"));
    }

    // Every referenced facade/egress endpoint must resolve to a defined
    // system worker (or an internal service for `binding-backend`).
    for (field, endpoint) in [
        ("egress", &input.params.egress),
        ("denyOutbound", &input.params.deny_outbound),
        ("facades.kv", &input.params.facades.kv),
        ("facades.r2", &input.params.facades.r2),
        ("facades.assets", &input.params.facades.assets),
        ("facades.pg", &input.params.facades.pg),
        ("facades.d1", &input.params.facades.d1),
        ("facades.ratelimit", &input.params.facades.ratelimit),
        ("facades.vectorize", &input.params.facades.vectorize),
        ("facades.browser", &input.params.facades.browser),
        ("facades.ai", &input.params.facades.ai),
        ("facades.mtls", &input.params.facades.mtls),
    ] {
        // An endpoint must resolve to a defined system worker — and can
        // never be an internal service (`binding-backend`/`outbound-network`
        // are reserved and not defined as system workers, so the reserved
        // check below is belt and braces behind the collision check).
        if endpoint.service == BINDING_BACKEND_SERVICE
            || endpoint.service == OUTBOUND_NETWORK_SERVICE
            || !input
                .params
                .system_workers
                .iter()
                .any(|s| s.service_name == endpoint.service)
        {
            return Err(ConfigError::ServiceReference(field));
        }
    }

    // P3c-1: DO declarations require a configured per-tenant storage
    // root — emitting namespaces without a DiskDirectory would produce
    // a config workerd rejects anyway; failing here keeps the previous
    // generation serving (fail closed at assemble depth).
    if input
        .tenant
        .workers
        .iter()
        .any(|w| !w.durable_object_classes.is_empty() || !w.workflows.is_empty())
        && input.params.do_storage_dir.is_empty()
    {
        return Err(ConfigError::Identifier("doStorageDir"));
    }

    // M2.2: container declarations need the complete platform container
    // runtime triple. A partial configuration is a host misconfig and must
    // never produce a workerd config that silently uses a wrong daemon,
    // unpinned sidecar, or another session scope.
    if input
        .tenant
        .workers
        .iter()
        .any(|w| !w.containers.is_empty())
        && (input.params.container_agent_socket.is_empty()
            || input.params.container_egress_interceptor_image.is_empty()
            || input.params.container_session_id.is_empty())
    {
        return Err(ConfigError::Identifier("containerRuntime"));
    }

    // AE: `analyticsEngine` bindings need the tenant ingest socket —
    // without it the dataset-named `external` service would have no
    // `--external-addr` and workerd could not resolve the designator
    // (fail closed at assemble depth, same as `doStorageDir`).
    if !ae_datasets(input.tenant).is_empty() && input.params.ae_addr.is_empty() {
        return Err(ConfigError::Identifier("aeAddr"));
    }

    // W3-r2 P0: per-worker fault isolation. Every worker in a tenant
    // shares one workerd process, so a render-fatal error inside ANY
    // worker's emit surface would otherwise kill the whole generation
    // (the standalone e2e cascade: one broken workflow worker → every
    // route `worker_unavailable`). Dry-run each worker's complete emit
    // surface into scratch first; a worker that fails is excluded —
    // its routes answer `worker_unavailable`, siblings keep serving —
    // and the exclusion is surfaced via `skipped_workers`. Iterate to
    // a fixpoint: worker B may only fail BECAUSE worker A was dropped
    // (e.g. a service binding targeting A).
    let mut desired_workers = input.tenant.workers.clone();
    let mut skipped_workers: Vec<String> = Vec::new();
    let mut skipped_reasons: Vec<SkippedWorkerReason> = Vec::new();
    loop {
        let filtered_tenant = TenantDesired {
            workers: desired_workers.clone(),
            ..input.tenant.clone()
        };
        let filtered_input = TenantRenderInput {
            tenant: &filtered_tenant,
            revision: input.revision,
            bundles: input.bundles,
            params: input.params,
        };
        let mut dropped: Vec<String> = Vec::new();
        for worker in &desired_workers {
            let mut scratch = String::new();
            let mut scratch_embeds = Vec::new();
            let mut scratch_env = BTreeMap::new();
            let bundle = bundles.get(worker.worker_id.as_str()).copied();
            if let Err(e) = emit_worker_surface(
                &mut scratch,
                worker,
                &filtered_input,
                bundle,
                &mut scratch_embeds,
                &mut scratch_env,
            ) {
                dropped.push(worker.worker_id.clone());
                // W4-r2 P1: keep the typed reason — the operator needs
                // to know WHICH worker died and WHY, not just a count.
                let mut detail = e.to_string();
                detail.truncate(512);
                skipped_reasons.push(SkippedWorkerReason {
                    worker_id: worker.worker_id.clone(),
                    code: e.code(),
                    detail,
                });
            }
        }
        if dropped.is_empty() {
            break;
        }
        skipped_workers.extend(dropped.iter().cloned());
        let drop_set: HashSet<&str> = dropped.iter().map(|d| d.as_str()).collect();
        desired_workers.retain(|w| !drop_set.contains(w.worker_id.as_str()));
    }
    if !skipped_workers.is_empty() && desired_workers.is_empty() {
        // Nothing servable would remain — keep the previous
        // generation serving instead of launching an empty workerd.
        return Err(ConfigError::AllWorkersExcluded);
    }
    // Render over the filtered worker set. When nothing was skipped
    // the filtered tenant is identical to the desired one, so output
    // stays byte-for-byte stable (golden-render contract).
    let filtered_tenant = TenantDesired {
        workers: desired_workers,
        ..input.tenant.clone()
    };
    let filtered_input = TenantRenderInput {
        tenant: &filtered_tenant,
        revision: input.revision,
        bundles: input.bundles,
        params: input.params,
    };
    let input = &filtered_input;

    let mut out = String::new();
    out.push_str("using Workerd = import \"/workerd/workerd.capnp\";\n\n");
    out.push_str(&format!(
        "# of tenant config; tenant={} revision={}\n",
        input.tenant.tenant_id, input.revision
    ));
    out.push_str("const config :Workerd.Config = (\n");
    out.push_str("  structuredLogging = true,\n");
    out.push_str("  services = [\n");

    let mut embeds = Vec::new();
    let mut env = BTreeMap::new();
    for worker in &input.tenant.workers {
        emit_tenant_worker(
            &mut out,
            worker,
            input,
            bundles[worker.worker_id.as_str()],
            &mut embeds,
            &mut env,
        )?;
    }

    // T31c: per-worker `router-<id>` services for assets-first
    // workers — emitted between tenant workers and system workers so
    // opted-out manifests render byte-identically to before.
    for worker in &input.tenant.workers {
        if let Some(assets) = worker_assets_first(worker) {
            emit_router_worker(&mut out, worker, assets, input, &mut embeds)?;
        }
    }

    // Logs: per-worker platform tail collectors (after routers so the
    // disabled path stays byte-identical).
    if input.params.log_tail.enabled() {
        for worker in &input.tenant.workers {
            emit_tail_worker(&mut out, worker, input)?;
        }
    }

    // T37b: per-worker `facade-qconsumer-<id>` services for workers
    // carrying queueConsumers — the dispatcher's delivery endpoint
    // (`env.CONSUMER.queue()` service-binding RPC); absent consumers
    // ⇒ byte-identical legacy output.
    for worker in &input.tenant.workers {
        if !worker.queue_consumers.is_empty() {
            emit_qconsumer_worker(&mut out, worker, input, &mut embeds)?;
        }
    }

    // P3c-1: per-worker `do-storage-<workerId>` DiskDirectory services —
    // the ActorStorage localDisk target (workerd.capnp Config.Service
    // `disk` variant). `<doStorageDir>/<workerId>` is created by
    // of-host (0700, tenant uid) BEFORE compile; absent dir ⇒ workerd
    // fails closed at startup. workerId is validated FS-safe (valid_
    // identifier charset has no `/`; `.`/`..` rejected in
    // validate_tenant) so the join cannot escape the tenant dir.
    for worker in &input.tenant.workers {
        emit_do_storage_service(&mut out, worker, input);
    }

    // W1: per-workflow `wf-engine-<definingId>-<name>` services —
    // each is a Worker carrying the vendored engine module + an
    // `Engine` DO namespace on the DEFINING worker's localDisk (W7:
    // `script_name` targets another same-tenant worker — storage and
    // ops follow CF ownership, not the binding's home). Internal
    // services: nothing routes a socket to them (ingress can only
    // reach `*.sock` endpoints) and their globalOutbound is deny-all.
    let mut any_workflow = false;
    for worker in &input.tenant.workers {
        let targets = wf_targets(input, &worker.worker_id);
        for (decl_worker, wf) in &targets {
            emit_workflow_engine(&mut out, decl_worker, wf, input, &mut embeds)?;
            any_workflow = true;
        }
        // W3: one platform wfops facade per DEFINING worker carrying
        // any workflow — the only channel the cell's op executor may
        // use (ops belong to `script_name`'s worker, W7).
        if !targets.is_empty() {
            emit_wfops_facade(&mut out, worker, &targets, input, &mut embeds)?;
            any_workflow = true;
        }
    }
    if any_workflow {
        for worker in &input.tenant.workers {
            let targets = wf_targets(input, &worker.worker_id);
            if targets.is_empty() {
                continue;
            }
            emit_workflow_loopback(&mut out, worker, &targets, input, &mut embeds)?;
        }
        // W6: the shared `of-wfdel` external designator — emitted
        // only when a control-listen address exists; unreferenced
        // externals would force a spurious --external-addr.
        if !input.params.wf_delete_addr.is_empty() {
            out.push_str(&format!(
                "    (name = {}, external = (http = ())),\n",
                capnp_text(crate::workflows::WFDEL_SERVICE)
            ));
        }
    }

    // Logs: shared `of-logsink` external designator for the per-worker
    // tail workers (emitted only when at least one tail exists).
    if input.params.log_tail.enabled() && !input.tenant.workers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(crate::logs::LOGSINK_SERVICE)
        ));
    }

    // CR1/MANUAL-RUN: every active worker gets a `facade-cron-<id>`
    // service — even with zero configured schedules — so an ad hoc
    // control-plane "Run now" can never be wedged behind the next
    // deploy. The facade is loopback-only and reaches the worker solely
    // through of-host's authenticated trigger path.
    for worker in &input.tenant.workers {
        emit_cron_facade(&mut out, worker, input, &mut embeds)?;
    }

    // Secrets Store: per-worker `worker-<id>-secrets-store` service —
    // the bundled `/workerd/secrets-store.js` worker whose `env:<name>`
    // bindings carry the resolved secret values via `fromEnvironment`
    // (values stay out of the config; upstream `secrets_service`
    // convention). Emitted only for workers that declare bindings.
    for worker in &input.tenant.workers {
        emit_secrets_store_service(&mut out, worker, input)?;
    }

    // Workers Cache: per-worker `ctx.cache` control shims. The tenant
    // binding referencing them is emitted with the worker surface.
    for worker in &input.tenant.workers {
        if cache_enabled(worker) {
            emit_cachectl_shim(&mut out, worker, input);
        }
    }

    let mut systems: Vec<&SystemWorkerRef> = input
        .params
        .system_workers
        .iter()
        // `facade-router`/`facade-qconsumer` are TEMPLATES — only
        // materialized as `router-<workerId>`/`facade-qconsumer-<id>`
        // for opted-in workers above; emitting them unconditionally
        // would change legacy renders byte-for-byte.
        .filter(|s| {
            s.service_name != ROUTER_SYSTEM_SERVICE && s.service_name != QCONSUMER_SYSTEM_SERVICE
        })
        .collect();
    systems.sort_by(|a, b| utf16_cmp(&a.service_name, &b.service_name));
    for system in &systems {
        emit_system_worker(&mut out, system, input.params, &mut embeds, input)?;
    }

    // `disk` services declared by the facade manifest — vendored
    // read-only file trees (e.g. the kitesurf `public/` payload) served
    // by workerd's DiskDirectory HTTP surface. `writable` stays unset:
    // the payload is image-owned and immutable.
    let mut disk_services: Vec<&SystemDiskService> = input.params.disk_services.iter().collect();
    disk_services.sort_by(|a, b| utf16_cmp(&a.service_name, &b.service_name));
    for disk in disk_services {
        out.push_str(&format!(
            "    (name = {}, disk = (path = {})),\n",
            capnp_text(&disk.service_name),
            capnp_text(&disk.path),
        ));
    }

    // PT1: watchdog heartbeat worker — same-process event-loop probe.
    // No bindings, no sockets on ingress, `globalOutbound` deny-all:
    // it can only answer the private liveness GET. Thin-tier cpu/mem
    // (it is a static responder) and no subRequests — it makes zero
    // outbound calls by construction.
    if !input.params.heartbeat_socket.is_empty() {
        out.push_str(&format!(
            "    (name = {}, worker = (\n      compatibilityDate = {},\n{}      modules = [\n        (name = \"of-heartbeat.mjs\", esModule = {}),\n      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(HEARTBEAT_SERVICE),
            capnp_text(&input.params.system_compat_date),
            limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 0),
            capnp_text(crate::heartbeat::HEARTBEAT_JS),
            capnp_text(&input.params.deny_outbound.service),
            capnp_text(&input.params.deny_outbound.entrypoint),
        ));
    }

    // MIG-12: per-generation waitUntil aggregate probe — one
    // supervisor GET fans out to every emitted worker's
    // `OfWaituntilProbe` named entrypoint (the proven facade
    // service-binding mechanism). Deny-all outbound, no tenant
    // bindings: the count is platform-readable only.
    if !input.params.waituntil_socket.is_empty() && !input.tenant.workers.is_empty() {
        // The per-tenant DO-usage token rides these platform-owned
        // bindings as service-binding props (#592): workerd delivers
        // it to each per-worker probe invocation as `ctx.props`,
        // and the probe authorizes against the token's SHA-256 hash
        // baked into the entry. The token itself never appears in
        // tenant-reachable module source.
        let do_token =
            crate::waituntil::do_usage_token(&input.params.wfop_pepper, &input.tenant.tenant_id);
        let mut do_props_obj = serde_json::Map::new();
        do_props_obj.insert(
            crate::waituntil::DO_USAGE_PROPS_KEY.to_string(),
            serde_json::Value::String(do_token),
        );
        let do_props = capnp_text(
            &String::from_utf8(canonical_bytes(&serde_json::Value::Object(do_props_obj)))
                .expect("canonical props are utf8"),
        );
        let mut wu_bindings = String::new();
        let mut wu_names = Vec::new();
        for (i, worker) in input.tenant.workers.iter().enumerate() {
            let bname = format!("{}{i}", crate::waituntil::PROBE_BINDING_PREFIX);
            wu_bindings.push_str(&format!(
                "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                capnp_text(&bname),
                capnp_text(&worker_service_name(&worker.worker_id)),
                capnp_text(crate::waituntil::PROBE_ENTRYPOINT),
                do_props,
            ));
            wu_names.push((bname, worker.worker_id.clone()));
        }
        out.push_str(&format!(
            "    (name = {}, worker = (\n      compatibilityDate = {},\n{}      modules = [\n        (name = {}, esModule = {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(crate::waituntil::PROBE_SERVICE),
            capnp_text(&input.params.system_compat_date),
            // The probe fans out one service-binding call per tenant
            // worker — bound at 2× the fan-out (workers are themselves
            // capped upstream) and never below a useful floor. Twice
            // the thin CPU tier covers parsing N small JSON responses.
            limits_line(
                DYN_CPU_MS * 2,
                DYN_MEMORY_MB,
                (input.tenant.workers.len() as u32 * 2).max(16),
            ),
            capnp_text(crate::waituntil::PROBE_MODULE),
            capnp_text(&crate::waituntil::probe_js_for(&wu_names)),
            wu_bindings,
            capnp_text(&input.params.deny_outbound.service),
            capnp_text(&input.params.deny_outbound.entrypoint),
        ));
    }

    // `binding-backend` is declared ONLY when some system worker binds
    // it (`BINDING_BACKEND` emits under the same predicate) — an
    // unreferenced external would still force every spawn to carry
    // `--external-addr` for a service nothing can call (fail closed:
    // emit only what is declared).
    let needs_backend = systems.iter().any(|s| s.needs_binding_backend);
    if needs_backend {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(BINDING_BACKEND_SERVICE)
        ));
    }
    // C1: per-tenant Cache API service — emitted only when the
    // render carries a `cache_addr`; an unreferenced external would
    // still force every spawn to carry a spurious --external-addr.
    if !input.params.cache_addr.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(CACHE_SERVICE)
        ));
    }
    // Workers Cache: the per-worker `of-cachectl-*` shims forward to the
    // host's private control listener. Emitted only when a cache-enabled
    // worker exists and the host configured that listener.
    let any_cache_facade = input.tenant.workers.iter().any(cache_enabled);
    if any_cache_facade && !input.params.wf_delete_addr.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(crate::cachectl::DEL_SERVICE)
        ));
    }
    // AE: one `external` service per DISTINCT dataset name — workerd
    // copies the designator's service name into the event's `dataset`
    // field (server/bindings.rs `engine.set_dataset(name)`), so the
    // service must be named verbatim after the dataset. All of them
    // resolve to this tenant's single AE ingest socket. Dataset
    // charset `[A-Za-z0-9_]` can never collide with platform service
    // names, which are all hyphenated (`worker-*`, `of-*`, `facade-*`).
    for ds in ae_datasets(input.tenant) {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(ds)
        ));
    }
    // Standalone containers: each bound (container, port) is an HTTP
    // `external` whose `--external-addr` is the runner's per-port unix
    // socket. Iterates the post-exclusion tenant, so every target here
    // already passed the network / existence / port checks in
    // `emit_binding`.
    let container_targets = container_service_targets(input.tenant);
    for (ctr, port) in &container_targets {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(&container_service_name(&ctr.container_id, &port.name))
        ));
    }
    out.push_str(&format!(
        "    (name = {}, network = (\n      allow = [\"public\"],\n      deny = [\"private\", \"local\", \"unix\", \"unix-abstract\"],\n      tlsOptions = (trustBrowserCas = true),\n    )),\n    (name = {}, network = (\n      allow = [\"local\"],\n      deny = [\"unix\", \"unix-abstract\"],\n    )),\n",
        capnp_text(OUTBOUND_NETWORK_SERVICE),
        capnp_text(INTERNAL_NETWORK_SERVICE)
    ));
    out.push_str("  ],\n");

    // W1: extension modules. The wrapped-binding module MUST be
    // `internal = true` — workerd requires wrapped-binding moduleName
    // to resolve to an extension-internal module, never a tenant one,
    // so user code cannot import or shadow it. `miniflare:zod` must
    // NOT be internal: the engine service's `workflows.mjs` is an
    // ordinary worker module, and internal modules are invisible to
    // non-internal importers (W1-r2 P0 — this is also exactly how
    // miniflare registers it: no internal flag). Privileged extension
    // modules may import `node-internal:*` without `nodejs_compat`.
    if any_workflow {
        out.push_str(&format!(
            "  extensions = [ (modules = [\n    (name = {}, internal = true, esModule = {}),\n    (name = {}, esModule = {}),\n  ]) ],\n",
            capnp_text(crate::workflows::WRAPPED_BINDING_MODULE),
            capnp_text(std::str::from_utf8(crate::workflows::WRAPPED_BINDING_OF_JS).map_err(|_| ConfigError::Identifier("wfWrappedUtf8"))?),
            capnp_text(crate::workflows::ZOD_MODULE_NAME),
            capnp_text(std::str::from_utf8(crate::workflows::ZOD_WORKER_JS).map_err(|_| ConfigError::Identifier("wfZodUtf8"))?),
        ));
    }

    out.push_str("  sockets = [\n");
    for worker in &input.tenant.workers {
        emit_worker_sockets(&mut out, worker, input)?;
    }
    // PT1: private heartbeat socket — same socket_dir (private perms
    // by F1), never registered in `worker_endpoints`, so ingress can
    // never map a Host onto it.
    if !input.params.heartbeat_socket.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(HEARTBEAT_SOCKET_NAME),
            capnp_text(&format!("unix:{}", input.params.heartbeat_socket)),
            capnp_text(HEARTBEAT_SERVICE),
        ));
    }
    // MIG-12: private waitUntil probe socket — same socket_dir
    // (0700) as the heartbeat, never registered in worker_endpoints,
    // so tenant ingress can never route onto it.
    if !input.params.waituntil_socket.is_empty() && !input.tenant.workers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(crate::waituntil::PROBE_SOCKET_NAME),
            capnp_text(&format!("unix:{}", input.params.waituntil_socket)),
            capnp_text(crate::waituntil::PROBE_SERVICE),
        ));
    }
    // MIG-13: switch-completion marker — emitted only when the render
    // carries DO storage (same predicate as the `do-storage-*` disk
    // services — the only case the serialized-switch prewarm swaps
    // configs on) AND a waitUntil probe socket exists. The marker
    // lives in the SAME private dir as the probe
    // (`<dir of waituntil_socket>/of-sw.sock`, bound to the probe
    // service) — never a tenant worker service, never `socket_dir`
    // itself: a render outside `assemble_capnp` may carry a relative
    // `socket_dir` whose directory does not exist (`unix:sock/
    // of-sw.sock` was the r1 gate regression), while the probe
    // dir is materialized+length-checked wherever the probe socket is
    // real. An empty `waituntil_socket` therefore means NO marker —
    // prewarm cannot prove reload completion and the supervisor falls
    // back to the classic serialized switch.
    let has_do_storage = input.tenant.workers.iter().any(|w| {
        !w.durable_object_classes.is_empty() || !wf_targets(input, &w.worker_id).is_empty()
    });
    if has_do_storage
        && !input.params.waituntil_socket.is_empty()
        && !input.tenant.workers.is_empty()
    {
        let probe_dir = std::path::Path::new(&input.params.waituntil_socket)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        let marker_path = probe_dir.join(SWITCH_MARKER_FILE);
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(SWITCH_MARKER_SOCKET),
            capnp_text(&format!("unix:{}", marker_path.display())),
            capnp_text(crate::waituntil::PROBE_SERVICE),
        ));
    }
    out.push_str("  ],\n);\n");

    // W3-r2: per-(worker, workflow) facade tokens — the hop's lookup
    // table. Derived from the SAME pepper + uniqueKeys the facade's
    // WFOP_TABLE embeds, so hop-injected headers always match.
    let mut wfop_tokens: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for worker in &input.tenant.workers {
        for wf in &worker.workflows {
            // W7: tokens keyed by the DEFINING worker — the op hop
            // injects on `sock-wfops-<definingId>` (ops belong to
            // `script_name`'s worker, never the declaring one).
            wfop_tokens
                .entry(wf_defining_id(worker, wf).to_string())
                .or_default()
                .insert(
                    wf.name.clone(),
                    crate::workflows::wfop_token(&input.params.wfop_pepper, &wf.unique_key),
                );
        }
    }

    Ok(RenderedConfig {
        digest: hex::encode(Sha256::digest(out.as_bytes())),
        text: out,
        embeds,
        external_addrs: {
            let mut v = Vec::new();
            if needs_backend {
                v.push(ExternalAddr {
                    service: BINDING_BACKEND_SERVICE.into(),
                    address: format!("unix:{}", input.params.binding_backend_socket),
                });
            }
            if any_workflow && !input.params.wf_delete_addr.is_empty() {
                v.push(ExternalAddr {
                    service: crate::workflows::WFDEL_SERVICE.into(),
                    address: input.params.wf_delete_addr.clone(),
                });
            }
            if input.params.log_tail.enabled() && !input.tenant.workers.is_empty() {
                v.push(ExternalAddr {
                    service: crate::logs::LOGSINK_SERVICE.into(),
                    address: input.params.log_tail.sink_addr.clone(),
                });
            }
            if !input.params.cache_addr.is_empty() {
                v.push(ExternalAddr {
                    service: CACHE_SERVICE.into(),
                    address: input.params.cache_addr.clone(),
                });
            }
            if any_cache_facade && !input.params.wf_delete_addr.is_empty() {
                v.push(ExternalAddr {
                    service: crate::cachectl::DEL_SERVICE.into(),
                    address: input.params.wf_delete_addr.clone(),
                });
            }
            for ds in ae_datasets(input.tenant) {
                v.push(ExternalAddr {
                    service: ds.to_string(),
                    address: input.params.ae_addr.clone(),
                });
            }
            for (ctr, port) in &container_targets {
                v.push(ExternalAddr {
                    service: container_service_name(&ctr.container_id, &port.name),
                    address: format!(
                        "unix:{}",
                        container_socket_path(
                            &input.params.container_runtime_dir,
                            &input.tenant.tenant_id,
                            &ctr.container_id,
                            &port.name,
                        )?
                    ),
                });
            }
            v
        },
        env,
        skipped_workers,
        skipped_reasons,
        wfop_tokens,
    })
}

/// W3-r2: one worker's complete emit surface, run into scratch during
/// the pre-render dry-run. Covers every per-worker fragment so a
/// render-fatal error anywhere in the worker's config marks exactly
/// that worker for exclusion — siblings are never poisoned.
#[allow(clippy::too_many_arguments)]
fn emit_worker_surface(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    bundle: Option<&VersionBundle>,
    embeds: &mut Vec<EmbedRef>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    let bundle = bundle.ok_or(ConfigError::BundleMismatch("missing"))?;
    emit_tenant_worker(out, worker, input, bundle, embeds, env)?;
    if input.params.log_tail.enabled() {
        emit_tail_worker(out, worker, input)?;
    }
    if let Some(assets) = worker_assets_first(worker) {
        emit_router_worker(out, worker, assets, input, embeds)?;
    }
    if !worker.queue_consumers.is_empty() {
        emit_qconsumer_worker(out, worker, input, embeds)?;
    }
    emit_do_storage_service(out, worker, input);
    // W7: engines/facade of declarations DEFINING on this worker —
    // the dry-run surface covers the exact emit a defining worker
    // carries (a foreign `script_name` decl adds its engine here).
    let targets = wf_targets(input, &worker.worker_id);
    for (decl_worker, wf) in &targets {
        emit_workflow_engine(out, decl_worker, wf, input, embeds)?;
    }
    if !targets.is_empty() {
        emit_wfops_facade(out, worker, &targets, input, embeds)?;
    }
    // CR1/MANUAL-RUN: cron dispatcher facade — same trusted-socket
    // pattern as wfops/qconsumer; unconditional so ad hoc manual runs
    // do not require a scheduled trigger to be configured first.
    emit_cron_facade(out, worker, input, embeds)?;
    // Secrets Store bundled worker — the worker's own surface (a
    // divergent `env:<name>` mapping or an unresolvable ref is a
    // per-worker fault, not a render-fatal one).
    emit_secrets_store_service(out, worker, input)?;
    if cache_enabled(worker) {
        emit_cachectl_shim(out, worker, input);
    }
    emit_worker_sockets(out, worker, input)
}

/// Emit the workerd `limits` group (`Worker.limits` — an OF fork
/// extension) for a worker's declared quotas.
///
/// Semantics (see `doc/platform/workers-runtime-quotas.md`):
/// - All four dimensions are emitted when declared away from the
///   platform default: `cpuMs`, `memoryMb`, `subRequests`,
///   `outboundConnections`.
/// - A dimension equal to the platform default is "not declared" and is
///   omitted, so a worker without explicit limits renders byte-for-byte
///   like stock workerd (no behaviour change on upgrade).
/// - `0` is never emitted (workerd reads an absent dimension as
///   unlimited; `subrequests = 0` is the protocol's "no budget").
fn emit_worker_limits(out: &mut String, quotas: &WorkerQuotas) {
    let mut dims: Vec<String> = Vec::new();
    if quotas.cpu_ms > 0 && quotas.cpu_ms != snapshot_protocol::compute_desired::DEFAULT_CPU_MS {
        dims.push(format!("cpuMs = {}", quotas.cpu_ms));
    }
    if quotas.memory_mb > 0
        && quotas.memory_mb != snapshot_protocol::compute_desired::DEFAULT_MEMORY_MB
    {
        dims.push(format!("memoryMb = {}", quotas.memory_mb));
    }
    if quotas.subrequests > 0
        && quotas.subrequests != snapshot_protocol::compute_desired::DEFAULT_SUBREQUESTS
    {
        dims.push(format!("subRequests = {}", quotas.subrequests));
    }
    if quotas.outbound_connections > 0
        && quotas.outbound_connections
            != snapshot_protocol::compute_desired::DEFAULT_OUTBOUND_CONNECTIONS
    {
        dims.push(format!(
            "outboundConnections = {}",
            quotas.outbound_connections
        ));
    }
    if !dims.is_empty() {
        out.push_str(&format!("      limits = ({}),\n", dims.join(", ")));
    }
}

/// Fail closed when the target cell cannot enforce per-worker quotas.
///
/// A worker that declares an enforceable limit (`cpuMs`/`memoryMb`/
/// `subRequests` away from the platform default) on a cell whose
/// `quotas` capability is absent must not be served: rendering would
/// either omit the declared limit silently or hand workerd a config it
/// rejects. Callers (of-host assemble, of-local preflight) pass the
/// cell capability bit; `of-config` itself cannot know it.
pub fn ensure_quotas_enforceable(
    tenant: &TenantDesired,
    enforced: bool,
) -> Result<(), ConfigError> {
    if enforced {
        return Ok(());
    }
    for worker in &tenant.workers {
        if worker.quotas.declares_enforceable_limit() {
            return Err(ConfigError::Quotas(
                worker.quotas.declared_deviation().unwrap_or("quotas"),
            ));
        }
    }
    Ok(())
}

/// Emit the `sock-*` socket entries for one worker (main + optional
/// qconsumer/wfops endpoints) — extracted so the dry-run surface can
/// cover them too (capnp_text identifier failures).
fn emit_worker_sockets(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // MIG-7: the tenant-ingress socket derives `request.url`'s scheme
    // from `x-forwarded-proto`, which of-host always overwrites with
    // the protocol resolved from its trusted-source policy (default
    // fail-closed `http`) — client-supplied values never pass through.
    // Queue/cron/wfops sockets only see host-synthesized requests, so
    // their `http = ()` stays untouched.
    // MIG-10: `cfBlobHeader` makes `request.cf` the host-synthesized
    // JSON of-host injects (validated country/colo/httpProtocol, or a
    // minimal blob when the CF chain is untrusted). Without it
    // workerd fills `request.cf` with the unix-socket peer
    // credentials — of-host's own pid/uid as clientPid/clientUid.
    out.push_str(&format!(
        "    (name = {}, address = {}, http = (forwardedProtoHeader = \"x-forwarded-proto\", cfBlobHeader = {}), service = {}),\n",
        capnp_text(&worker_socket_name(&worker.worker_id)),
        capnp_text(&format!(
            "unix:{}",
            unix_socket_addr(&input.params.socket_dir, &socket_file(&worker.worker_id))?
        )),
        capnp_text(CF_BLOB_HEADER),
        capnp_text(&if worker_assets_first(worker).is_some() {
            router_service_name(&worker.worker_id)
        } else {
            worker_service_name(&worker.worker_id)
        }),
    ));
    // T37b: consumer dispatch endpoint socket -- of-host `/v1/queue/dispatch`
    // proxies to it; `*.qconsumer.sock` sits alongside `*.sock` in the same directory.
    if !worker.queue_consumers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&qconsumer_socket_name(&worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-qconsumer", worker.worker_id))
                )?
            )),
            capnp_text(&qconsumer_service_name(&worker.worker_id)),
        ));
    }
    // W3: `<id>-wfops.sock` — of-host `/v1/wfops` proxies here;
    // loopback unix only, never on tenant ingress. W7: on the
    // DEFINING worker (ops belong to `script_name`'s worker).
    if !wf_targets(input, &worker.worker_id).is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&wfops_socket_name(&worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-wfops", worker.worker_id))
                )?
            )),
            capnp_text(&wfops_service_name(&worker.worker_id)),
        ));
    }
    // CR1: `<id>-cron.sock` — of-host `/v1/cron/trigger` dispatches
    // here; loopback unix only. Public traffic can never reach it,
    // and `Fetcher.scheduled()` (the sole scheduled-event channel)
    // requires `service_binding_extra_handlers` — a flag tenants
    // cannot declare — so the event is unforgeable end to end.
    out.push_str(&format!(
        "    (name = {}, address = {}, http = (), service = {}),\n",
        capnp_text(&cron_socket_name(&worker.worker_id)),
        capnp_text(&format!(
            "unix:{}",
            unix_socket_addr(
                &input.params.socket_dir,
                &socket_file(&format!("{}-cron", worker.worker_id))
            )?
        )),
        capnp_text(&cron_facade_service_name(&worker.worker_id)),
    ));
    // IMG1: `<id>-images.sock` — the ingress intercepts `/cdn-cgi/image/`
    // on this worker's hostnames and POSTs multipart transform requests
    // here. Loopback unix only; present iff the worker declares an
    // `images` binding (capability-gated like every other facade).
    if worker.bindings.iter().any(|b| {
        matches!(
            b,
            snapshot_protocol::compute_desired::BindingDesired::Images(_)
        )
    }) {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&format!("sock-images-{}", worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-images", worker.worker_id))
                )?
            )),
            capnp_text(&input.params.facades.images.service),
        ));
    }
    Ok(())
}

/// Emit the per-worker `do-storage-<workerId>` DiskDirectory service
/// (P3c-1) — shared by the real emit and the dry-run surface.
fn emit_do_storage_service(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) {
    // W7: engine SQLite lives under the DEFINING worker — a worker
    // with no own DO/workflow decls still needs its disk service when
    // another worker's `script_name` lands an engine here.
    if !worker.durable_object_classes.is_empty() || !wf_targets(input, &worker.worker_id).is_empty()
    {
        out.push_str(&format!(
            "    (name = {}, disk = (path = {}, writable = true)),\n",
            capnp_text(&do_storage_service_name(&worker.worker_id)),
            capnp_text(&format!(
                "{}/{}",
                input.params.do_storage_dir.trim_end_matches('/'),
                worker.worker_id
            )),
        ));
    }
}

/// Emit `(name = "worker-<id>", worker = (…))`.
fn emit_tenant_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    bundle: &VersionBundle,
    embeds: &mut Vec<EmbedRef>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    let service = worker_service_name(&worker.worker_id);
    // workerd enables Fetcher RPC from 2024-04-03, or earlier with the
    // explicit `rpc` flag; `no_rpc` opts out even on newer dates. The
    // obsolete `workflows_bindings_rpc` flag has no effect. Workflow
    // bindings always use JSRPC, so this worker is unrenderable without it.
    let version = &worker.active_version;
    let rpc_enabled = version.compatibility_date.as_str() >= "2024-04-03"
        || version.compatibility_flags.iter().any(|f| f == "rpc");
    let rpc_disabled = version.compatibility_flags.iter().any(|f| f == "no_rpc");
    if !worker.workflows.is_empty() && (!rpc_enabled || rpc_disabled) {
        return Err(ConfigError::WorkflowCompatibility);
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&service),
        capnp_text(&worker.active_version.compatibility_date),
    ));
    // MIG-1: flags already defaulted at this compat date are stripped —
    // workerd warns on the redundant declaration and `check` refuses.
    let compat_flags = crate::compat_flags::flags_for_compat_date(
        worker
            .active_version
            .compatibility_flags
            .iter()
            .map(|f| f.as_str()),
        &worker.active_version.compatibility_date,
    );
    if !compat_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            compat_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    emit_worker_limits(out, &worker.quotas);
    // Modules: main module first (workerd treats modules[0] as the entry),
    // the rest sorted by name for deterministic output.
    let mut modules: Vec<&crate::manifest::Module> = bundle.manifest().modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(a.name(), b.name()));
    let main = bundle.manifest().main_module.clone();
    modules.sort_by_key(|m| if m.name() == main { 0 } else { 1 });
    // MIG-12: the platform entry wrapper takes modules[0]/modules[1]
    // — a generated module that re-exports the tenant graph behind a
    // ctx.waitUntil-counting shim, plus the shared prelude. Tenant
    // bundle modules may never shadow the reserved pair, and no DO/
    // workflow class may shadow the `OfWaituntilProbe` entrypoint
    // (fail closed, per-worker — the dry-run surface converts this to
    // a skipped worker, never a poisoned sibling).
    // The wrapper is also the `ctx.cache` injection point, so emit it when
    // any worker enables caching even if this host has no waitUntil probe.
    // #462: a worker declaring DO classes always gets the wrapper —
    // its DO storage/request counters live there even when this host
    // did not configure the waitUntil probe socket.
    // #478: effective request body capture for this worker (per-worker
    // setting AND log collection on AND no instance kill switch).
    // Capture needs the entry wrapper even when no other feature does.
    let reqbody = request_body_capture(worker, &input.params);
    let wu_wrap = !input.params.waituntil_socket.is_empty()
        || input.tenant.workers.iter().any(cache_enabled)
        || !worker.durable_object_classes.is_empty()
        || reqbody.is_some();
    if wu_wrap {
        for m in &modules {
            if m.name() == crate::waituntil::ENTRY_MODULE
                || m.name() == crate::waituntil::PRELUDE_MODULE
                || m.name() == crate::request_body::REQUEST_BODY_MODULE
            {
                return Err(ConfigError::Identifier("waitUntilModule"));
            }
            // #462: tenant code may not import the platform wrapper
            // modules by name (that would expose the counters).
            // A literal reference to either reserved module name in
            // any module body fails the render closed. #478: the
            // capture module name is reserved the same way.
            if let Ok(bytes) = m.content_bytes() {
                let hits_reserved =
                    |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                if hits_reserved(crate::waituntil::ENTRY_MODULE.as_bytes())
                    || hits_reserved(crate::waituntil::PRELUDE_MODULE.as_bytes())
                    || hits_reserved(crate::request_body::REQUEST_BODY_MODULE.as_bytes())
                {
                    return Err(ConfigError::Identifier("waitUntilModule"));
                }
            }
        }
    }
    out.push_str("      modules = [\n");
    if wu_wrap {
        // Locally-defined entrypoint classes whose constructor ctx may
        // see ctx.waitUntil: this worker's DO classes + the workflow
        // classes DEFINED on it (W7: script_name resolution). DO
        // classes additionally carry #462 metering; workflow classes
        // keep the legacy wrapping only.
        let mut do_classes: Vec<String> = worker
            .durable_object_classes
            .iter()
            .map(|c| c.class_name.clone())
            .collect();
        do_classes.sort();
        do_classes.dedup();
        let mut other_classes: Vec<String> = wf_targets(input, &worker.worker_id)
            .iter()
            .map(|(_, wf)| wf.class_name.clone())
            .collect();
        other_classes.sort();
        other_classes.dedup();
        other_classes.retain(|c| !do_classes.contains(c));
        if do_classes
            .iter()
            .chain(other_classes.iter())
            .any(|c| c == crate::waituntil::PROBE_ENTRYPOINT)
        {
            return Err(ConfigError::Identifier("waitUntilEntrypoint"));
        }
        let do_token =
            crate::waituntil::do_usage_token(&input.params.wfop_pepper, &input.tenant.tenant_id);
        // #592: tenant-reachable modules carry only the token's
        // SHA-256 hex (probe authorization), never the token.
        let do_hash = crate::waituntil::do_usage_token_hash(&do_token);
        out.push_str(&format!(
            "        (name = {}, esModule = {}),\n        (name = {}, esModule = {}),\n",
            capnp_text(crate::waituntil::ENTRY_MODULE),
            capnp_text(&crate::waituntil::entry_js_do_body(
                &main,
                &do_classes,
                &other_classes,
                &do_hash,
                reqbody.is_some(),
            )),
            capnp_text(crate::waituntil::PRELUDE_MODULE),
            capnp_text(&crate::waituntil::prelude_js()),
        ));
        if let Some(cfg) = reqbody {
            // #478: the capture module rides modules[2] only when
            // capture is effective for this worker; its carrier token
            // matches the tail worker's BODY_TOKEN binding.
            let token = crate::request_body::capture_token(
                &input.params.log_tail.pepper,
                log_worker_id(input.tenant, worker),
            );
            out.push_str(&format!(
                "        (name = {}, esModule = {}),\n",
                capnp_text(crate::request_body::REQUEST_BODY_MODULE),
                capnp_text(&crate::request_body::module_js(&cfg, &token)),
            ));
        }
    }
    for module in modules {
        let path = format!("{BUNDLE_DIR_PREFIX}/{}/{}", bundle.digest(), module.name());
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: hex::encode(Sha256::digest(
                module
                    .content_bytes()
                    .map_err(|_| ConfigError::BundleMismatch("moduleContent"))?,
            )),
            kind: EmbedKind::BundleModule {
                worker_id: worker.worker_id.clone(),
                module_name: module.name().to_owned(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(module.name()),
            module.module_type().capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");

    // M2.2: only container-declaring workers receive a container engine.
    // The socket is the per-tenant agent (never the host Docker socket), and
    // the session is platform-derived so reaper/lease cleanup uses the same
    // Docker label scope.
    if !worker.containers.is_empty() {
        out.push_str(&format!(
            "      containerEngine = (localDocker = (socketPath = {}, containerEgressInterceptorImage = {}, sessionId = {})),\n",
            capnp_text(&format!("unix:{}", input.params.container_agent_socket)),
            capnp_text(&input.params.container_egress_interceptor_image),
            capnp_text(&input.params.container_session_id),
        ));
    }

    out.push_str("      bindings = [\n");
    for binding in &worker.bindings {
        emit_binding(out, binding, worker, input, env)?;
    }
    // Workers Cache: the wrapper attaches `ctx.cache` when this binding is
    // present; the shim owns the token/scope and the host gate.
    if cache_enabled(worker) {
        out.push_str(&format!(
            "        (name = {}, service = {}),\n",
            capnp_text(crate::cachectl::SHIM_BINDING),
            capnp_text(&crate::cachectl::shim_service_name(&worker.worker_id)),
        ));
    }
    // W1: `env.<binding>` — workerd `wrapped` binding whose inner
    // `binding` service points at this workflow's engine service and
    // its `WorkflowBinding` entrypoint (miniflare wrapped-binding
    // wiring). The module itself resolves via config.extensions.
    for wf in &worker.workflows {
        out.push_str(&format!(
            "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"binding\", service = (name = {}, entrypoint = \"WorkflowBinding\")),
            (name = \"createConfirmMs\", json = \"\\\"10000\\\"\")
        ])),\n",
            capnp_text(&wf.binding),
            capnp_text(crate::workflows::WRAPPED_BINDING_MODULE),
            capnp_text(&wf_engine_service_name(
                wf_defining_id(worker, wf),
                &wf.name,
            )),
        ));
    }
    out.push_str("      ],\n");

    // P3c-1: DO namespaces — `durableObjectNamespaces` (worker.capnp
    // Worker.durableObjectNamespaces @7) + `durableObjectStorage`
    // (ActorStorageConfig @8) pointing at the per-worker DiskDirectory
    // service emitted in render_tenant_config. uniqueKey is the
    // server-minted storage identity; enableSql gates `storage.sql`.
    if !worker.durable_object_classes.is_empty() {
        let mut classes: Vec<&snapshot_protocol::compute_desired::DoClassDesired> =
            worker.durable_object_classes.iter().collect();
        classes.sort_by(|a, b| utf16_cmp(&a.class_name, &b.class_name));
        out.push_str("      durableObjectNamespaces = [\n");
        for class in classes {
            let container_options = worker
                .containers
                .iter()
                .find(|container| container.class_name == class.class_name)
                .map(|container| {
                    let mut options = String::from("container = (");
                    if let Some(image) = &container.image_name {
                        options.push_str(&format!("imageName = {}, ", capnp_text(image)));
                    }
                    if !container.named_images.is_empty() {
                        let mut named_images = container.named_images.iter().collect::<Vec<_>>();
                        named_images.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
                        let images = named_images
                            .into_iter()
                            .map(|image| {
                                format!(
                                    "(name = {}, image = {})",
                                    capnp_text(&image.name),
                                    capnp_text(&image.image)
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        options.push_str(&format!("images = [{images}], "));
                    }
                    options.push_str(crate::containers::EMPTY_PRIVILEGES_CAPNP);
                    options.push(')');
                    options
                });
            out.push_str(&format!(
                "        (className = {}, uniqueKey = {}, enableSql = {}{}),\n",
                capnp_text(&class.class_name),
                capnp_text(&class.unique_key),
                if class.enable_sql { "true" } else { "false" },
                container_options
                    .map(|options| format!(", {options}"))
                    .unwrap_or_default(),
            ));
        }
        out.push_str("      ],\n");
        out.push_str(&format!(
            "      durableObjectStorage = (localDisk = {}),\n",
            capnp_text(&do_storage_service_name(&worker.worker_id)),
        ));
    }

    // C1: `cacheApiOutbound` is per-WORKER inside this tenant — every
    // worker of the tenant shares the tenant key space (CF per-zone
    // semantic). Empty addr ⇒ omitted ⇒ workerd throws
    // `No Cache was configured` on `caches.*` (explicit, fail closed).
    if !input.params.cache_addr.is_empty() {
        out.push_str(&format!(
            "      cacheApiOutbound = (name = {}),\n",
            capnp_text(CACHE_SERVICE)
        ));
    }
    // One `tails` list per worker: the platform log collector (when
    // enabled) shares it with user-declared Tail Workers
    // (`tail_consumers`). workerd accepts a list, so declaring a user
    // consumer never replaces the internal collector. The internal one
    // is always first; user entries keep declaration order (validated
    // unique, resolved to same-tenant worker ids at pack time).
    let mut tails: Vec<String> = Vec::new();
    if collects_logs(worker, input.params) {
        tails.push(crate::logs::tail_service_name(&worker.worker_id));
    }
    for tail in &worker.tail_consumers {
        // Per-worker fault isolation (`skipped_workers`) can remove a
        // worker AFTER `validate_tenant`; emitting a designator to it
        // would fail the whole generation. Treat a dropped consumer as
        // a render error so the fixpoint also drops its producers
        // instead of handing workerd a dangling `tails` entry.
        if !input
            .tenant
            .workers
            .iter()
            .any(|w| w.worker_id == tail.worker_id)
        {
            return Err(ConfigError::ServiceReference("tailConsumers"));
        }
        let name = worker_service_name(&tail.worker_id);
        if !tails.contains(&name) {
            tails.push(name);
        }
    }
    if !tails.is_empty() {
        out.push_str("      tails = [");
        out.push_str(
            &tails
                .iter()
                .map(|name| format!("(name = {})", capnp_text(name)))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str("],\n");
    }
    // `streamingTails` designators: the worker's declared
    // `streamingTailConsumers` — same same-tenant resolution rule as
    // `tails`, but consumers get TailStream events via `tailStream()`
    // instead of batched `tail()` calls.
    if !worker.streaming_tail_consumers.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for consumer in &worker.streaming_tail_consumers {
            if !input
                .tenant
                .workers
                .iter()
                .any(|w| w.worker_id == consumer.worker_id)
            {
                return Err(ConfigError::Identifier("streamingTailConsumers.workerId"));
            }
            names.push(worker_service_name(&consumer.worker_id));
        }
        let designators = names
            .iter()
            .map(|n| format!("(name = {})", capnp_text(n)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("      streamingTails = [{designators}],\n"));
    }
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.egress.service),
        capnp_text(&input.params.egress.entrypoint),
    ));
    Ok(())
}

/// Whether this worker gets a `of-tail` collector: platform-wide log
/// collection AND the worker's own `[observability]` gates
/// (`enabled`/`logs.enabled` false => no collector, CF semantics).
/// Effective request body capture (#478) for one worker: the
/// per-worker setting, log collection actually on for this host
/// (sink + pepper), the worker's observability gates open, and the
/// instance-wide kill switch off. `None` renders exactly the legacy
/// config (no capture module, no tail `BODY_TOKEN`).
fn request_body_capture(
    worker: &WorkerDesired,
    params: &RuntimeParams,
) -> Option<crate::request_body::RequestBodyCapture> {
    let obs = worker.observability.as_ref()?;
    if !obs.request_body_capture || !obs.enabled || !obs.logs_enabled {
        return None;
    }
    if params.log_tail.request_body_kill_switch
        || !params.log_tail.enabled()
        || params.log_tail.pepper.is_empty()
    {
        return None;
    }
    Some(crate::request_body::RequestBodyCapture::effective(
        obs.request_body_max_bytes,
        obs.request_body_mask_contact,
    ))
}

fn collects_logs(worker: &WorkerDesired, params: &RuntimeParams) -> bool {
    params.log_tail.enabled()
        && !worker
            .observability
            .as_ref()
            .map(|o| !o.enabled || !o.logs_enabled)
            .unwrap_or(false)
}

/// Emit the platform-owned `of-tail-<workerId>` collector for one
/// tenant worker (see [`crate::logs`]). Identity (`WORKER_ID`,
/// `TOKEN`) is rendered from trusted config; outbound is deny-all and
/// the only reachable service is the `of-logsink` external. Fails
/// closed without a pepper (a forgeable token must never render).
fn emit_tail_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // `[observability]` gates — `enabled`/`logs.enabled` false means
    // NO collector at all (CF: nothing is emitted or collected). Runs
    // before the pepper check: a disabled worker must not fail a
    // missing-pepper render.
    if worker
        .observability
        .as_ref()
        .map(|o| !o.enabled || !o.logs_enabled)
        .unwrap_or(false)
    {
        return Ok(());
    }
    if input.params.log_tail.pepper.is_empty() {
        return Err(ConfigError::Identifier("logTailPepper"));
    }
    let log_id = log_worker_id(input.tenant, worker);
    let token = crate::logs::log_token(&input.params.log_tail.pepper, log_id);
    // OBS carries the sampling/gate settings the collector applies
    // per-invocation; absent `observability` renders no binding and
    // the JS defaults (rate 1, invocation logs on) keep legacy
    // renders byte-identical.
    let obs_binding = worker
        .observability
        .as_ref()
        .map(|o| {
            format!(
                "        (name = \"OBS\", text = {}),\n",
                capnp_text(
                    &json!({
                        "headSamplingRate": o.head_sampling_rate_ppm as f64 / 1e6,
                        "invocationLogs": o.invocation_logs,
                    })
                    .to_string()
                )
            )
        })
        .unwrap_or_default();
    // #478: carrier token binding, present exactly when capture is
    // effective for this worker (same predicate as the entry module).
    let body_binding = match request_body_capture(worker, &input.params) {
        Some(_) => format!(
            "        (name = \"BODY_TOKEN\", text = {}),\n",
            capnp_text(&crate::request_body::capture_token(
                &input.params.log_tail.pepper,
                log_id,
            ))
        ),
        None => String::new(),
    };
    let cell_binding = if input.params.log_tail.cell_id.is_empty() {
        String::new()
    } else {
        format!(
            "        (name = \"CELL_ID\", text = {}),\n",
            capnp_text(&input.params.log_tail.cell_id)
        )
    };
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"of-tail.mjs\", esModule = {}),\n      ],\n      bindings = [\n        (name = \"SINK\", service = {}),\n        (name = \"WORKER_ID\", text = {}),\n        (name = \"TOKEN\", text = {}),\n{}{}{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::logs::tail_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        capnp_text(crate::logs::TAIL_WORKER_JS),
        capnp_text(crate::logs::LOGSINK_SERVICE),
        capnp_text(log_id),
        capnp_text(&token),
        cell_binding,
        obs_binding,
        body_binding,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Emit one `bindings` entry.
fn emit_binding(
    out: &mut String,
    binding: &BindingDesired,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    match binding {
        BindingDesired::Var(var) => {
            let value = resolve_var(&input.params.vars, &input.tenant.tenant_id, &var.var_ref)?;
            out.push_str(&format!(
                "        (name = {}, text = {}),\n",
                capnp_text(&var.name),
                capnp_text(value),
            ));
        }
        BindingDesired::Json(json) => {
            // Typed wrangler var: the signed value is JSON text already
            // validated and bounded by compute.desired; workerd parses it
            // once and exposes the real JS value on `env`.
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&json.name),
                capnp_text(&json.value),
            ));
        }
        BindingDesired::Secret(secret) => {
            // T13/M6: resolve ONLY inside this tenant's namespace —
            // another tenant's ref never resolves (fail closed).
            let value = resolve_secret(
                &input.params.secrets,
                &input.tenant.tenant_id,
                &secret.secret_ref,
            )?;
            // Secrets never enter the config text/digest: the binding is
            // `fromEnvironment` and of-host injects `env` into the
            // child process (main doc §2.3/§3).
            let env_name = secret_env_name(&worker.worker_id, &secret.name);
            if env.insert(env_name.clone(), value.clone()).is_some() {
                return Err(ConfigError::Identifier("secretEnv"));
            }
            out.push_str(&format!(
                "        (name = {}, fromEnvironment = {}),\n",
                capnp_text(&secret.name),
                capnp_text(&env_name),
            ));
        }
        BindingDesired::Kv(kv) => {
            emit_facade_binding(
                out,
                &kv.name,
                &input.params.facades.kv,
                &kv.namespace_id,
                worker,
                input,
                &kv.permissions,
                &kv.name,
            )?;
        }
        BindingDesired::R2(r2) => {
            emit_r2_bucket_binding(
                out,
                &r2.name,
                &input.params.facades.r2,
                &r2.bucket,
                worker,
                input,
                &r2.permissions,
                &r2.name,
            )?;
        }
        BindingDesired::D1(d1) => {
            emit_d1_binding(out, d1, worker, input)?;
        }
        BindingDesired::Assets(assets) => {
            emit_facade_binding(
                out,
                &assets.name,
                &input.params.facades.assets,
                &assets.manifest_digest,
                worker,
                input,
                &assets.permissions,
                &assets.name,
            )?;
        }
        BindingDesired::Service(service) => {
            if !input
                .tenant
                .workers
                .iter()
                .any(|w| w.worker_id == service.worker_id)
            {
                return Err(ConfigError::ServiceTarget);
            }
            // Last trusted boundary for tenant-supplied props: a non-object
            // or over-bound payload must never reach the capnp document.
            if let Some(props) = &service.props {
                if !snapshot_protocol::compute_desired::valid_service_props(props) {
                    return Err(ConfigError::Capacity("serviceProps"));
                }
            }
            let props = service
                .props
                .as_ref()
                .map(|p| String::from_utf8(canonical_bytes(p)).expect("canonical props are utf8"));
            match (service.entrypoint.as_deref(), props.as_deref()) {
                // Legacy bytes: a default-export binding renders exactly
                // as before the field existed.
                (None, None) => out.push_str(&format!(
                    "        (name = {}, service = (name = {})),\n",
                    capnp_text(&service.name),
                    capnp_text(&worker_service_name(&service.worker_id)),
                )),
                (Some(ep), None) => {
                    // Re-checked here (the render is the last trusted
                    // boundary): never route a tenant onto a
                    // platform-injected entrypoint such as the probe.
                    if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep)
                        || ep == crate::waituntil::PROBE_ENTRYPOINT
                    {
                        return Err(ConfigError::ServiceTarget);
                    }
                    out.push_str(&format!(
                        "        (name = {}, service = (name = {}, entrypoint = {})),\n",
                        capnp_text(&service.name),
                        capnp_text(&worker_service_name(&service.worker_id)),
                        capnp_text(ep),
                    ));
                }
                (None, Some(props)) => out.push_str(&format!(
                    "        (name = {}, service = (name = {}, props = (json = {}))),\n",
                    capnp_text(&service.name),
                    capnp_text(&worker_service_name(&service.worker_id)),
                    capnp_text(props),
                )),
                (Some(ep), Some(props)) => {
                    if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep)
                        || ep == crate::waituntil::PROBE_ENTRYPOINT
                    {
                        return Err(ConfigError::ServiceTarget);
                    }
                    out.push_str(&format!(
                        "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                        capnp_text(&service.name),
                        capnp_text(&worker_service_name(&service.worker_id)),
                        capnp_text(ep),
                        capnp_text(props),
                    ));
                }
            }
        }
        BindingDesired::Queue(q) => {
            emit_queue_binding(out, q, worker, input)?;
        }
        BindingDesired::K2(k) => {
            emit_k2_binding(out, k, worker, input)?;
        }
        BindingDesired::SendEmail(e) => {
            emit_email_binding(out, e, worker, input)?;
        }
        BindingDesired::Images(img) => {
            emit_images_binding(out, img, worker, input)?;
        }
        BindingDesired::Vectorize(v) => {
            emit_vectorize_binding(out, v, worker, input)?;
        }
        BindingDesired::Ai(a) => {
            emit_ai_binding(out, a, worker, input)?;
        }
        BindingDesired::Ratelimit(r) => {
            emit_ratelimit_binding(out, r, worker, input)?;
        }
        BindingDesired::ContainerService(b) => {
            let (ctr, port) = resolve_container_service(input.tenant, worker, b)?;
            if input.params.container_runtime_dir.is_empty() {
                return Err(ConfigError::Identifier("containerRuntimeDir"));
            }
            // SUN_LEN guard here (per-worker) so the external-addr build
            // after exclusion can never fail the whole tenant.
            container_socket_path(
                &input.params.container_runtime_dir,
                &input.tenant.tenant_id,
                &ctr.container_id,
                &port.name,
            )?;
            out.push_str(&format!(
                "        (name = {}, service = (name = {})),\n",
                capnp_text(&b.name),
                capnp_text(&container_service_name(&ctr.container_id, &port.name)),
            ));
        }
        BindingDesired::Browser(b) => {
            // `env.<name>` is the Fetcher @cloudflare/puppeteer drives —
            // a plain service binding to facade-browser's BrowserBinding
            // entrypoint. No provider resource: `namespaceResourceId` is
            // the constant "browser" (sessions scope by instanceId).
            emit_facade_binding(
                out,
                &b.name,
                &input.params.facades.browser,
                "browser",
                worker,
                input,
                &snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: true,
                },
                &b.name,
            )?;
        }
        BindingDesired::DurableObject(d) => {
            // P3c-1: `durableObjectNamespace` (Worker.Binding @10) —
            // same-worker designator omits serviceName (workerd
            // default: the actor class lives in this worker); a
            // `serviceWorkerId` names the DECLARING worker's service.
            // A traffic-split version instance owns no DO classes of its
            // own: its same-worker binding resolves back to the declaring
            // production worker's service.
            let svc = d.service_worker_id.as_deref();
            let declares_here = worker
                .durable_object_classes
                .iter()
                .any(|c| c.class_name == d.class_name);
            if (svc.is_none() || svc == Some(worker.worker_id.as_str())) && declares_here {
                out.push_str(&format!(
                    "        (name = {}, durableObjectNamespace = (className = {})),\n",
                    capnp_text(&d.name),
                    capnp_text(&d.class_name),
                ));
            } else {
                let declaring = if svc.is_none() || svc == Some(worker.worker_id.as_str()) {
                    traffic_split_origin(input.tenant, &worker.worker_id)
                        .filter(|origin| {
                            origin
                                .durable_object_classes
                                .iter()
                                .any(|c| c.class_name == d.class_name)
                        })
                        .map(|origin| origin.worker_id.as_str())
                        .unwrap_or_default()
                } else {
                    svc.unwrap_or_default()
                };
                out.push_str(&format!(
                    "        (name = {}, durableObjectNamespace = (className = {}, serviceName = {})),\n",
                    capnp_text(&d.name),
                    capnp_text(&d.class_name),
                    capnp_text(&worker_service_name(declaring)),
                ));
            }
        }
        BindingDesired::Hyperdrive(hd) => {
            // MIG-15: worker-visible Hyperdrive-shaped object as a
            // plain `json` binding — placeholder credentials only;
            // real credentials never enter the isolate (the provider
            // holds them under `credentialRef`). The host is the
            // platform-minted unresolvable synthetic name.
            let conn = format!("postgres://of-hd:of-hd@{}:5432/of", hd.synthetic_host);
            let obj = format!(
                "{{\"connectionString\":\"{}\",\"host\":\"{}\",\"port\":5432,\"user\":\"of-hd\",\"password\":\"of-hd\",\"database\":\"of\"}}",
                conn, hd.synthetic_host
            );
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&hd.name),
                capnp_text(&obj),
            ));
        }
        BindingDesired::MtlsCertificate(m) => {
            // Same privilege rule as PG: the tenant's binding is a plain
            // service binding to facade-mtls, which alone holds
            // BINDING_BACKEND. `namespaceResourceId` pins the certificate
            // id; the rotation fence (`certificateRevision`) is verified
            // provider-side against the credential file — it never
            // travels the facade wire.
            emit_facade_binding(
                out,
                &m.name,
                &input.params.facades.mtls,
                &m.certificate_id,
                worker,
                input,
                &m.permissions,
                &m.name,
            )?;
        }
        BindingDesired::Pg(pg) => {
            // Tenant workers never hold `binding-backend` directly —
            // they would be able to forge `x-open-compute-*` identity
            // headers against the private protocol. PG goes through the
            // pg facade (a system worker with `needs_binding_backend`),
            // whose props pin this binding's database identity.
            emit_facade_binding(
                out,
                &pg.name,
                &input.params.facades.pg,
                &pg.database_id,
                worker,
                input,
                &pg.permissions,
                &pg.name,
            )?;
        }
        BindingDesired::AnalyticsEngine(ae) => {
            // `analyticsEngine` (@17 :ServiceDesignator) — the
            // designator NAME becomes the event's `dataset` field
            // (workerd `engine.set_dataset(designator.get_name())`),
            // so the dataset-named `external` service emitted above is
            // the verbatim target. `$experimental`-gated upstream —
            // assemble derives `--experimental` from the binding.
            out.push_str(&format!(
                "        (name = {}, analyticsEngine = {}),\n",
                capnp_text(&ae.name),
                capnp_text(&ae.dataset),
            ));
        }
        BindingDesired::WorkerLoader(loader) => {
            // workerLoader is `$experimental`-gated upstream — assemble
            // adds `--experimental` to argv when a tenant declares one.
            // `maxWorkers` is the fork's quota field: bounds how many
            // dynamic workers this loader may hold live at once (named
            // cache entries and one-shot `load()` alike). Absent on a
            // stock binary the config would not parse — the platform
            // pins the fork release that defines it.
            out.push_str(&format!(
                "        (name = {}, workerLoader = (maxWorkers = {})),\n",
                capnp_text(&loader.name),
                WORKER_LOADER_MAX_WORKERS,
            ));
        }
        BindingDesired::UnsafeEval(u) => {
            // CF `unsafe.bindings[type="unsafe_eval"]` — workerd's
            // native `unsafeEval` (@23 :Void): `env.<name>` is the
            // `UnsafeEval` object (`.eval`/`.newFunction`/
            // `.newWasmModule`); global eval stays blocked in handlers.
            out.push_str(&format!(
                "        (name = {}, unsafeEval = void),\n",
                capnp_text(&u.name),
            ));
        }
        BindingDesired::Flagship(f) => {
            // CF `[[flagship]]` — `env.<name>` is the async Flagship
            // evaluation API. Rendered as a `wrapped` binding over the
            // `cloudflare-internal:flagship` internal module; the
            // app's serialized flag config rides the `config`
            // innerBinding so evaluation stays inside the isolate
            // (Flagship semantics: no central-service round trip).
            let app = input
                .tenant
                .flagship_apps
                .iter()
                .find(|a| a.app_id == f.app_id)
                .ok_or(ConfigError::UnresolvedReference("flagshipAppId"))?;
            out.push_str(&format!(
                "        (name = {}, wrapped = (\n          moduleName = {},\n          innerBindings = [(\n            name = \"config\",\n            json = {}\n          )],\n        )),\n",
                capnp_text(&f.name),
                capnp_text("cloudflare-internal:flagship"),
                capnp_text(&app.config),
            ));
        }
        BindingDesired::SecretsStore(ss) => {
            // CF `[[secrets_store_secrets]] — `env.<name>` is a
            // `SecretsStoreSecret` RPC stub on the per-worker
            // `secrets-store` bundled-module worker; `get()` resolves
            // to the value (read-only, as on Cloudflare). The value
            // never enters the config: it resolves against this
            // tenant's secret map and rides an `env:<secret_name>`
            // `fromEnvironment` binding on that worker (upstream
            // wrangler.rs `secrets_service` convention).
            let value = resolve_secret(
                &input.params.secrets,
                &input.tenant.tenant_id,
                &ss.secret_ref,
            )?;
            let env_name = secrets_store_env_name(&worker.worker_id, &ss.secret_name);
            match env.entry(env_name) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(value.clone());
                }
                // Same secret_name via two bindings shares the env
                // slot — emit_secrets_store_service refused divergent
                // refs for one name.
                std::collections::btree_map::Entry::Occupied(o) if o.get() == value => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(ConfigError::Identifier("secretEnv"));
                }
            }
            let props = String::from_utf8(canonical_bytes(&json!({
                "store_id": ss.store_id,
                "secret_name": ss.secret_name,
            })))
            .expect("canonical props are utf8");
            out.push_str(&format!(
                "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                capnp_text(&ss.name),
                capnp_text(&secrets_store_service_name(&worker.worker_id)),
                capnp_text("SecretsStoreSecret"),
                capnp_text(&props),
            ));
        }
        BindingDesired::VersionMetadata(vm) => {
            // CF `[version_metadata]` — `env.<name>` is
            // `{id, tag, timestamp}` (`WorkerVersionMetadata`) for
            // the worker's ACTIVE version. Rendered as a `json`
            // binding; the values are version-scoped
            // (`active_version.*`), never binding-carried — keeping
            // them out of the binding preserves content-addressed
            // version dedup (a timestamp inside bindings would mint
            // a new versionId on every identical re-deploy).
            let meta = String::from_utf8(canonical_bytes(&json!({
                "id": worker.active_version.version_id,
                "tag": worker.active_version.tag,
                "timestamp": worker.active_version.created_at,
            })))
            .expect("canonical version metadata is utf8");
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&vm.name),
                capnp_text(&meta),
            ));
        }
    }
    Ok(())
}

/// Platform cap on live workers one `workerLoader` binding may hold —
/// the binding carries no tenant knob (Cloudflare exposes none), so a
/// single platform constant guards a tenant workerd's memory: each
/// live worker holds a compiled isolate. Cloudflare documents no
/// public bound; 32 leaves room for per-user plugin/dispatch use cases
/// while still bounding a runaway `get()` loop.
pub(crate) const WORKER_LOADER_MAX_WORKERS: u32 = 32;

/// MIG-15: synthetic internal TCP targets derived from this tenant's
/// hyperdrive bindings — the ONLY producer of
/// `EgressPolicy::internal_tcp_targets` (platform Rust only; the
/// params/TOML surface cannot carry it).
fn internal_tcp_targets(input: &TenantRenderInput<'_>) -> Vec<crate::egress::EgressAllowEntry> {
    let mut out: Vec<crate::egress::EgressAllowEntry> = Vec::new();
    for worker in &input.tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::Hyperdrive(hd) = binding {
                out.push(crate::egress::EgressAllowEntry {
                    host: hd.synthetic_host.clone(),
                    port: 5432,
                });
            }
        }
    }
    out.sort_by(|a, b| a.host.cmp(&b.host));
    out.dedup_by(|a, b| a.host == b.host && a.port == b.port);
    out
}

/// Egress policy JSON for THIS render — the params policy plus the
/// tenant-derived internal TCP targets (fail closed on validate).
fn egress_policy_json(input: &TenantRenderInput<'_>) -> Result<String, ConfigError> {
    let mut policy = input.params.egress_policy.clone();
    policy.internal_tcp_targets = internal_tcp_targets(input);
    policy.to_policy_json()
}

/// Emit `(name = <b>, service = (name = <facade>, entrypoint = <ep>,
/// props = (json = "<canonical json>"))` — the facade ctx.props contract per
/// `third_party/open-compute` `bindings/protocol.d.ts`
/// (`ResourceBindingProps`), with of mappings documented in
/// `doc/platform/workers-runtime-config.md`.
fn emit_facade_binding(
    out: &mut String,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    emit_facade_binding_as(
        out,
        "service",
        binding_name,
        facade,
        resource_id,
        worker,
        input,
        permissions,
        props_binding_name,
    )
}

/// Native workerd `r2Bucket` binding to the R2 facade. `Worker.Binding.r2Bucket`
/// is a `ServiceDesignator`, so the facade/props contract is identical to
/// [`emit_facade_binding`]; the difference is the tenant-facing surface.
/// workerd supplies the real `R2Bucket` class (R2ObjectBody results,
/// httpMetadata/customMetadata option parsing, `delete(key | keys[])`) and
/// speaks its native R2 wire to the facade's `fetch()`, which the vendored
/// native adapter serves. A plain `service` binding would instead expose the
/// raw `R2Transport` RPC methods to the tenant: string bodies are rejected
/// (stream-only), `get` returns `{meta, body}` without `text()`, and
/// `delete("k")` posts `{keys: "k"}` which the provider rejects.
fn emit_r2_bucket_binding(
    out: &mut String,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    emit_facade_binding_as(
        out,
        "r2Bucket",
        binding_name,
        facade,
        resource_id,
        worker,
        input,
        permissions,
        props_binding_name,
    )
}

fn emit_facade_binding_as(
    out: &mut String,
    binding_field: &str,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        // Wire format `<workerId>~<bindingName>` — matches
        // of-provider::identity::parse_binding_id (single path segment).
        // Authorization always names the *declared* binding, even when
        // the env key is a fixed router constant (T31f/F1).
        "bindingId": format!("{}~{}", worker.worker_id, props_binding_name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": resource_id,
        "permissions": {"read": permissions.read, "write": permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    out.push_str(&format!(
        "        (name = {}, {} = (name = {}, entrypoint = {}, props = (json = {}))),\n",
        capnp_text(binding_name),
        binding_field,
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// MIG-16: emit a `ratelimit` binding as a plain service binding to the
/// facade-ratelimit `RateLimiter` entrypoint. The counter scope is
/// derived by the facade from `instanceId` (tenant) + `workerId` +
/// `namespaceId`, all host-injected props - a tenant can supply only the
/// `key` argument, so two tenants never share a counter.
fn emit_ratelimit_binding(
    out: &mut String,
    r: &snapshot_protocol::compute_desired::RatelimitBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "instanceId": input.tenant.tenant_id,
        "limit": r.limit,
        "namespaceId": r.namespace_id,
        "period": r.period,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.ratelimit;
    out.push_str(&format!(
        "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
        capnp_text(&r.name),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `d1` binding as a workerd `wrapped` binding:
/// `moduleName = "cloudflare-internal:d1-api"`, inner `fetcher` → the
/// facade-d1 system worker with signed props (the same props payload
/// facade bindings carry — `bindingId` names the DECLARED binding).
/// workerd d1-api needs no compat flag on the pinned workerd; that
/// stays verified by the OF_WORKERD_BIN smoke.
fn emit_d1_binding(
    out: &mut String,
    d1: &snapshot_protocol::compute_desired::D1Binding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, d1.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": d1.database_id,
        "permissions": {"read": d1.permissions.read, "write": d1.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.d1;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&d1.name),
        capnp_text("cloudflare-internal:d1-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `queue` binding (T37): `Worker.Binding.queue` IS a
/// `ServiceDesignator` (workerd.capnp:406 `queue @15 :ServiceDesignator`)
/// — the binding points straight at the facade-queue system worker,
/// which receives the broker wire (`POST /message|/batch`, `GET
/// /metrics`) and forwards to the provider's queue route. Routing uses
/// `namespaceResourceId` = queueId in props (request-supplied queue
/// names never reach routing); `queueName` rides in props as worker-
/// facing display metadata only (miniflare: producerEntries →
/// `{name, queue:{name: serviceName}}` — same designator shape).
fn emit_queue_binding(
    out: &mut String,
    q: &snapshot_protocol::compute_desired::QueueBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let mut props = json!({
        "bindingId": format!("{}~{}", worker.worker_id, q.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": q.queue_id,
        "permissions": {"read": q.permissions.read, "write": q.permissions.write},
        "queueName": q.queue_name,
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    });
    // Queue-level default send delay: emitted only when declared, so a
    // queue without `delivery_delay` keeps the exact props bytes it had
    // before the field existed. The facade treats an absent value as
    // "no default"; an explicit per-message delay always wins.
    if let Some(delay) = q.delivery_delay_seconds {
        props
            .as_object_mut()
            .expect("queue props are an object")
            .insert("deliveryDelaySeconds".into(), json!(delay));
    }
    let props = String::from_utf8(canonical_bytes(&props)).expect("canonical props are utf8");
    let facade = &input.params.facades.queue;
    out.push_str(&format!(
        "        (name = {}, queue = (name = {}, entrypoint = {}, props = (json = {}))),
",
        capnp_text(&q.name),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `k2` binding (K2 durable event log): `env.<name>` is a
/// `wrapped` binding over the `cloudflare-internal:k2` internal module;
/// the inner `fetcher` points at the facade-k2 system worker, which
/// signs the request and forwards it to the provider's k2 route.
/// Routing uses `namespaceResourceId` = streamId in props — a
/// client-supplied stream id never reaches routing (T37 precedent).
fn emit_k2_binding(
    out: &mut String,
    k: &snapshot_protocol::compute_desired::K2Binding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, k.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": k.stream_id,
        "permissions": {"read": k.permissions.read, "write": k.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.k2;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&k.name),
        capnp_text("cloudflare-internal:k2"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `send_email` binding (CF Email Service): `env.<name>` is a
/// `wrapped` binding over `cloudflare-internal:send-email`; the inner
/// `fetcher` is facade-email, which signs and forwards to the
/// provider's email route. The binding name doubles as the resource
/// key — restrictions travel in signed desired state, not props.
fn emit_email_binding(
    out: &mut String,
    e: &snapshot_protocol::compute_desired::SendEmailBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, e.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": e.name,
        "permissions": {"read": e.permissions.read, "write": e.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.email;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&e.name),
        capnp_text("cloudflare-internal:send-email"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// `images` — `wrapped` binding over `cloudflare-internal:images-api`
/// (the upstream Miniflare module name); the inner `fetcher` points at
/// the egress worker, which relays `js.images.cloudflare.com` posts to
/// facade-images — for `/transform` it resolves text-source `font.url`
/// into `text_font`/`draw_font` bytes under the egress policy first
/// (the facade is deny-routed and cannot fetch; the upstream service
/// resolved font URLs service-side too). Non-transform posts pass
/// through raw.
fn emit_images_binding(
    out: &mut String,
    img: &snapshot_protocol::compute_desired::ImagesBinding,
    _worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let egress = &input.params.egress;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}))
        ])),
",
        capnp_text(&img.name),
        capnp_text("cloudflare-internal:images-api"),
        capnp_text(&egress.service),
        capnp_text(&egress.entrypoint),
    ));
    Ok(())
}

/// `vectorize` — `wrapped` binding over `cloudflare-internal:vectorize-api`.
/// innerBindings: `fetcher` → facade-vectorize (signed props like k2/d1 —
/// `namespaceResourceId` = indexId), `indexVersion` = "v2" (the current
/// GA wire; v1 is the deprecated beta surface with the same user API).
/// `useNdJson` is omitted so the shim always posts `{vectors:[...]}`
/// JSON — the backend accepts exactly that shape.
fn emit_vectorize_binding(
    out: &mut String,
    v: &snapshot_protocol::compute_desired::VectorizeBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, v.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": v.index_id,
        "permissions": {"read": v.permissions.read, "write": v.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.vectorize;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {}))),
            (name = \"indexId\", text = {}),
            (name = \"indexVersion\", text = \"v2\")
        ])),
",
        capnp_text(&v.name),
        capnp_text("cloudflare-internal:vectorize-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
        capnp_text(&v.index_id),
    ));
    Ok(())
}

/// `ai` — `wrapped` binding over `cloudflare-internal:ai-api`; the
/// inner `fetcher` is facade-ai, which signs and forwards inference
/// calls to the provider's ai route. No resource id travels in props
/// (like send-email): the upstream model map and credentials are
/// operator-level provider configuration, so the binding name alone
/// is the resource key and `namespaceResourceId` carries the name.
fn emit_ai_binding(
    out: &mut String,
    a: &snapshot_protocol::compute_desired::AiBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, a.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": a.name,
        "permissions": {"read": a.permissions.read, "write": a.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.ai;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&a.name),
        capnp_text("cloudflare-internal:ai-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Render one `limits = (...)` group line for a system worker, or ""
/// when every dimension is 0 (stock behaviour — workerd's 0 means
/// unlimited, so an explicit `0` limit would lie about intent). Shared
/// by `emit_system_worker` (manifest-sourced budgets) and the dynamic
/// dispatch emitters (emit-site budgets).
fn limits_line(cpu_ms: u32, memory_mb: u32, sub_requests: u32) -> String {
    let mut dims = Vec::new();
    if cpu_ms > 0 {
        dims.push(format!("cpuMs = {cpu_ms}"));
    }
    if memory_mb > 0 {
        dims.push(format!("memoryMb = {memory_mb}"));
    }
    if sub_requests > 0 {
        dims.push(format!("subRequests = {sub_requests}"));
    }
    if dims.is_empty() {
        String::new()
    } else {
        format!("      limits = ({}),\n", dims.join(", "))
    }
}

/// Thin-tier budgets for dynamic dispatch workers rendered outside
/// `emit_system_worker` (vendored modules with no manifest entry).
/// Same shape as the manifest thin-facade tier; `subRequests` is a
/// per-site decision because the fan-out differs (the waituntil probe
/// calls one binding per tenant worker; the dispatchers call once).
const DYN_CPU_MS: u32 = 1_000;
const DYN_MEMORY_MB: u32 = 128;

/// Emit one system (facade/egress) worker placeholder.
fn emit_system_worker(
    out: &mut String,
    system: &SystemWorkerRef,
    params: &RuntimeParams,
    embeds: &mut Vec<EmbedRef>,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // A vendored engine may pin its own `compatibilityDate` (upstream
    // `compatibility_date`); every other system worker shares
    // `system_compat_date`.
    let compat_date = system
        .compatibility_date
        .as_deref()
        .unwrap_or(&params.system_compat_date);
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&system.service_name),
        capnp_text(compat_date),
    ));
    let mut seen_flags = std::collections::BTreeSet::new();
    let merged_flags: Vec<&str> = params
        .system_compat_flags
        .iter()
        .map(|f| f.as_str())
        .chain(system.compatibility_flags.iter().map(|f| f.as_str()))
        .filter(|flag| seen_flags.insert(*flag))
        .collect();
    let system_flags = crate::compat_flags::flags_for_compat_date(merged_flags, compat_date);
    if !system_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            system_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Platform-declared budgets — the same `limits` group tenant
    // workers get from declared quotas, but sourced from the facade
    // manifest instead of a tenant declaration. System workers run
    // tenant-driven work (image decode/encode, text rasterization,
    // multipart scans, buffered egress payloads) on otherwise
    // unbounded isolates; a `0` dimension stays unlimited and is
    // never emitted.
    out.push_str(&limits_line(
        system.cpu_ms,
        system.memory_mb,
        system.sub_requests,
    ));
    let mut modules: Vec<&SystemModuleRef> = system.modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
    let main = system.main_module.as_str();
    modules.sort_by_key(|m| if m.name == main { 0 } else { 1 });
    out.push_str("      modules = [\n");
    for module in modules {
        let path = format!("{SYS_DIR_PREFIX}/{}", module.digest);
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: module.digest.clone(),
            kind: EmbedKind::SystemModule {
                service_name: system.service_name.clone(),
                module_name: module.name.clone(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(&module.name),
            module.module_type.capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");
    let mut bindings = Vec::new();
    if system.needs_binding_backend {
        bindings.push(format!(
            "(name = \"BINDING_BACKEND\", service = {})",
            capnp_text(BINDING_BACKEND_SERVICE),
        ));
    }
    let is_egress = system.service_name == params.egress.service;
    // facade-mtls evaluates the same egress policy for its relayed
    // upstream fetches — the policy is meaningless if the mTLS path
    // could bypass it.
    let is_mtls = system.service_name == params.facades.mtls.service;
    if is_egress || is_mtls {
        // The egress worker gets the typed policy as canonical JSON in a
        // text binding; it re-validates the document and fails closed.
        bindings.push(format!(
            "(name = {}, text = {})",
            capnp_text(EGRESS_POLICY_BINDING),
            capnp_text(&egress_policy_json(input)?),
        ));
    }
    if is_egress {
        // IMG2: `cf.image` fetch options transform through the shared
        // facade-images worker — wired unconditionally because cf.image
        // is a fetch option, not a declared binding (a tenant that never
        // declares `images` must not get a silently untransformed image).
        bindings.push(format!(
            "(name = \"OF_IMAGES\", service = (name = {}, entrypoint = {}))",
            capnp_text(&params.facades.images.service),
            capnp_text(&params.facades.images.entrypoint),
        ));
    }
    for binding in &system.bindings {
        match binding {
            SystemBinding::WorkerLoader { name, max_workers } => bindings.push(format!(
                "(name = {}, workerLoader = (maxWorkers = {}))",
                capnp_text(name),
                max_workers,
            )),
            SystemBinding::Service {
                name,
                service,
                entrypoint,
            } => {
                // Empty entrypoint = the target's default export (and
                // the only legal form for `disk` service targets).
                let designator = if entrypoint.is_empty() {
                    format!("(name = {})", capnp_text(service))
                } else {
                    format!(
                        "(name = {}, entrypoint = {})",
                        capnp_text(service),
                        capnp_text(entrypoint)
                    )
                };
                bindings.push(format!(
                    "(name = {}, service = {})",
                    capnp_text(name),
                    designator,
                ));
            }
            SystemBinding::Text { name, value } => bindings.push(format!(
                "(name = {}, text = {})",
                capnp_text(name),
                capnp_text(value),
            )),
            SystemBinding::Json { name, value } => bindings.push(format!(
                "(name = {}, json = {})",
                capnp_text(name),
                capnp_text(value),
            )),
        }
    }
    if system.service_name == params.egress.service && !internal_tcp_targets(input).is_empty() {
        // MIG-15: `connect()` to a synthetic internal host is routed
        // through this service binding to the loopback-only network
        // that terminates at the provider's pg-wire proxy.
        bindings.push(format!(
            "(name = \"INTERNAL_NET\", service = (name = {}))",
            capnp_text(INTERNAL_NETWORK_SERVICE),
        ));
    }
    if !bindings.is_empty() {
        out.push_str("      bindings = [\n");
        for binding in bindings {
            out.push_str(&format!("        {binding},\n"));
        }
        out.push_str("      ],\n");
    }
    // Outbound split (T6 review): the egress worker gets the raw
    // `outbound-network`; EVERY other system worker — facades included —
    // gets the deny-all `of-no-network` entrypoint. Facades only talk
    // to `binding-backend` over unix; giving them the tenant egress
    // path would grant public network access they never need. workerd
    // defaults `globalOutbound` to `internet`, so the deny designator
    // must be emitted explicitly.
    if system.service_name == params.egress.service {
        out.push_str(&format!(
            "      globalOutbound = {},\n    )),\n",
            capnp_text(OUTBOUND_NETWORK_SERVICE),
        ));
    } else if system.outbound == SystemOutbound::PublicOnly {
        // Fetch engines (facade-kitesurf): bind explicitly to
        // `outbound-network` (allow = ["public"], deny = ["private",
        // "local", "unix", "unix-abstract"]) rather than omitting
        // globalOutbound and relying on `global_fetch_strictly_public`
        // (which is documented as a no-op in workerd).
        out.push_str(&format!(
            "      globalOutbound = {},\n    )),\n",
            capnp_text(OUTBOUND_NETWORK_SERVICE),
        ));
    } else {
        out.push_str(&format!(
            "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(&params.deny_outbound.service),
            capnp_text(&params.deny_outbound.entrypoint),
        ));
    }
    Ok(())
}

/// `worker-<workerId>` capnp service name.
fn worker_service_name(worker_id: &str) -> String {
    format!("worker-{worker_id}")
}

/// Sorted unique dataset names across a tenant's `analyticsEngine`
/// bindings — one `external` service + one `--external-addr` entry per
/// distinct name (the designator name doubles as the event `dataset`).
fn ae_datasets(tenant: &TenantDesired) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::AnalyticsEngine(ae) = binding {
                out.push(ae.dataset.as_str());
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Standalone containers: capnp service name for one (container, port)
/// target. Container ids are `[A-Za-z0-9_.:-]` and port names DNS
/// labels, so the `/` separators make the join collision-free and
/// disjoint from every other service-name family.
pub fn container_service_name(container_id: &str, port_name: &str) -> String {
    format!("ctr/{container_id}/{port_name}")
}

/// Standalone containers: runner per-port socket path
/// `<runtimeDir>/<tenantId>/<containerId>/<portName>.sock`, under the
/// same SUN_LEN budget as every other workerd unix address.
pub fn container_socket_path(
    runtime_dir: &str,
    tenant_id: &str,
    container_id: &str,
    port_name: &str,
) -> Result<String, ConfigError> {
    if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("containerSocket.tenantId"));
    }
    if !valid_identifier(container_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("containerSocket.containerId"));
    }
    if !valid_dns_label(port_name) {
        return Err(ConfigError::Identifier("containerSocket.portName"));
    }
    unix_socket_addr(
        runtime_dir.trim_end_matches('/'),
        &format!("{tenant_id}/{container_id}/{port_name}.sock"),
    )
}

/// S11: resolve a `containerService` binding against its tenant. The
/// container must exist, the port must resolve (named, or the first http
/// port), and the worker must sit on the container's network — a
/// project-less worker (`networkId` absent) can never reach a container.
fn resolve_container_service<'t>(
    tenant: &'t TenantDesired,
    worker: &WorkerDesired,
    binding: &ContainerServiceBinding,
) -> Result<(&'t StandaloneContainerDesired, &'t ContainerPortDesired), ConfigError> {
    let ctr = tenant
        .standalone_containers
        .iter()
        .find(|c| c.container_id == binding.container_id)
        .ok_or(ConfigError::ContainerServiceTarget("container"))?;
    match worker.network_id.as_deref() {
        Some(net) if net == ctr.network_id => {}
        _ => return Err(ConfigError::ContainerServiceTarget("networkId")),
    }
    let port = ctr
        .resolve_port(binding.port_name.as_deref())
        .ok_or(ConfigError::ContainerServiceTarget("portName"))?;
    Ok((ctr, port))
}

/// Sorted unique, resolvable `containerService` targets across a tenant's
/// workers — one `external` service + `--external-addr` each. Bindings
/// that fail [`resolve_container_service`] are skipped here; their worker
/// fails its own emit surface and is excluded.
fn container_service_targets(
    tenant: &TenantDesired,
) -> Vec<(&StandaloneContainerDesired, &ContainerPortDesired)> {
    let mut out: Vec<(&StandaloneContainerDesired, &ContainerPortDesired)> = Vec::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::ContainerService(b) = binding {
                if let Ok(t) = resolve_container_service(tenant, worker, b) {
                    out.push(t);
                }
            }
        }
    }
    out.sort_unstable_by(|a, b| {
        (a.0.container_id.as_str(), a.1.name.as_str())
            .cmp(&(b.0.container_id.as_str(), b.1.name.as_str()))
    });
    out.dedup_by(|a, b| a.0.container_id == b.0.container_id && a.1.name == b.1.name);
    out
}

/// P3c-1: `do-storage-<workerId>` capnp service name — the worker's
/// `durableObjectStorage.localDisk` target (a `disk`-backed service).
/// W1: `wf-engine-<workerId>-<wfName>` capnp service name. Both
/// components are already identifier-validated in desired::validate
/// (`w_[0-9a-f]{16}` / `[A-Za-z0-9_-]`), so the join is deterministic
/// and collision-free per (worker, workflow).
/// W3: `facade-wfops-<workerId>` capnp service name — of-host's
/// `/v1/wfops` handler resolves this via the endpoint slot map.
pub fn wfops_service_name(worker_id: &str) -> String {
    format!("facade-wfops-{worker_id}")
}

/// W3: `sock-wfops-<workerId>` socket name (of-host endpoint key).
fn wfops_socket_name(worker_id: &str) -> String {
    format!("sock-wfops-{worker_id}")
}

/// CR1: `facade-cron-<workerId>` capnp service name — the
/// platform-owned dispatcher that calls `env.TARGET.scheduled()`.
pub fn cron_facade_service_name(worker_id: &str) -> String {
    format!("facade-cron-{worker_id}")
}

/// CR1: `sock-cron-<workerId>` socket name (of-host endpoint key) —
/// unix-only, `<id>-cron.sock`; never on tenant ingress.
fn cron_socket_name(worker_id: &str) -> String {
    format!("sock-cron-{worker_id}")
}

/// CR1: emit `facade-cron-<workerId>` — the trusted scheduled()
/// dispatcher. `TARGET` points at the tenant worker's DEFAULT
/// entrypoint; `Fetcher.scheduled()` is the only channel that
/// produces a real scheduled event in workerd. It is emitted for every
/// worker — including zero-cron workers — so manual ad hoc triggers are
/// deliverable without waiting for a redeploy; loopback placement and
/// of-host's lease/idempotency gates remain the trust boundary.
/// `service_binding_extra_handlers` is mandatory (it is what enables
/// `.scheduled()` on the caller side — `$experimental`, so the tenant
/// argv derivation adds `--experimental` for every active-worker
/// generation) and unioned in like the qconsumer surface.
fn emit_cron_facade(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::cron_dispatcher_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest,
        kind: EmbedKind::VendoredModule {
            name: "cron-dispatcher".to_string(),
        },
    });
    let mut flags: Vec<&str> = input
        .params
        .system_compat_flags
        .iter()
        .map(|f| f.as_str())
        .collect();
    if !flags.contains(&"service_binding_extra_handlers") {
        flags.push("service_binding_extra_handlers");
    }
    let flags = crate::compat_flags::flags_for_compat_date(flags, &input.params.system_compat_date);
    out.push_str(&format!(
        "    (name = {}, worker = (
      compatibilityDate = {},
      compatibilityFlags = [{}],
{}      modules = [
        (name = {}, esModule = embed {}),
      ],
      bindings = [
        (name = \"TARGET\", service = {}),
      ],
      globalOutbound = (name = {}, entrypoint = {}),
    )),
",
        capnp_text(&cron_facade_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        flags
            .iter()
            .map(|f| capnp_text(f))
            .collect::<Vec<_>>()
            .join(", "),
        // Dispatch glue: one TARGET service-binding call per trigger.
        limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 2),
        capnp_text("cron-dispatcher.js"),
        capnp_text(&path),
        capnp_text(&worker_service_name(&worker.worker_id)),
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Secrets Store: emit `worker-<workerId>-secrets-store` — the bundled
/// `/workerd/secrets-store.js` worker serving `SecretsStoreSecret`
/// entrypoints. One `env:<secret_name>` `fromEnvironment` binding per
/// distinct secret_name the worker's `secretsStore` bindings declare
/// (upstream `secrets_service` shape; the value arrives through the
/// child process env, never the config). Two bindings naming the same
/// `secret_name` must resolve the same ref — a name can only have one
/// value per worker, as on Cloudflare.
fn emit_secrets_store_service(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let mut by_secret: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for binding in &worker.bindings {
        if let BindingDesired::SecretsStore(ss) = binding {
            match by_secret.insert(ss.secret_name.as_str(), ss.secret_ref.as_str()) {
                Some(prev) if prev != ss.secret_ref => {
                    return Err(ConfigError::Identifier("secretsStoreSecretName"));
                }
                _ => {}
            }
        }
    }
    if by_secret.is_empty() {
        return Ok(());
    }
    let mut bindings = String::new();
    for secret_name in by_secret.keys() {
        bindings.push_str(&format!(
            "        (name = {}, fromEnvironment = {}),\n",
            capnp_text(&format!("env:{secret_name}")),
            capnp_text(&secrets_store_env_name(&worker.worker_id, secret_name)),
        ));
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"secrets-store.js\", bundled = \"/workerd/secrets-store.js\"),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&secrets_store_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// W3: emit the platform wfops facade service for a worker. Bindings:
/// `WFOP_TABLE` json = {workflowName: {binding, token}} where token =
/// sha256("of-wfop:" + uniqueKey) — the cell executor derives the same
/// token from the op payload's wfUniqueKey; `WFB_<binding>` service
/// designators point at the SAME engine `WorkflowBinding` entrypoint
/// the tenant's `env.<binding>` wrapped binding uses.
fn emit_wfops_facade(
    out: &mut String,
    worker: &WorkerDesired,
    targets: &[(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )],
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::wfops_facade_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "wfops-facade".to_string(),
        },
    });
    out.push_str(&format!(
        "    (name = {}, worker = (
      compatibilityDate = {},
      compatibilityFlags = [{}],
{}      modules = [
        (name = {}, esModule = embed {}),
      ],
",
        capnp_text(&wfops_service_name(&worker.worker_id)),
        capnp_text(crate::workflows::ENGINE_COMPAT_DATE),
        crate::compat_flags::flags_for_compat_date(
            crate::workflows::ENGINE_COMPAT_FLAGS.iter().copied(),
            crate::workflows::ENGINE_COMPAT_DATE,
        )
        .iter()
        .map(|f| capnp_text(f))
        .collect::<Vec<_>>()
        .join(", "),
        // Ops bridge: one workflow-binding call per op.
        limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 2),
        capnp_text("wfops-facade.js"),
        capnp_text(&path),
    ));
    out.push_str(
        "      bindings = [
",
    );
    // WFOP_TABLE: workflow name → {binding, token}. Token input is the
    // declaration uniqueKey — unguessable storage identity; rendered
    // only here (this service's env), never into the tenant worker.
    // W3-r2: tokens are HMAC'd with the host-process pepper — an
    // empty pepper means the assembler never wired one (misconfig),
    // so this worker's emit fails closed rather than rendering a
    // forgeable token.
    if input.params.wfop_pepper.is_empty() {
        return Err(ConfigError::Identifier("wfopPepper"));
    }
    let mut table = String::from("{");
    for (i, (_, wf)) in targets.iter().enumerate() {
        let token = crate::workflows::wfop_token(&input.params.wfop_pepper, &wf.unique_key);
        table.push_str(&format!(
            "{}\"{}\":{{\"binding\":\"{}\",\"token\":\"{}\"}}",
            if i == 0 { "" } else { "," },
            wf.name.replace('\\', "\\\\").replace('"', "\\\""),
            wf.binding.replace('\\', "\\\\").replace('"', "\\\""),
            token
        ));
    }
    table.push('}');
    out.push_str(&format!(
        "        (name = \"WFOP_TABLE\", json = {}),
",
        capnp_text(&table)
    ));
    // W3-r4: create-confirm budget (ms) rendered into the facade env —
    // bounded hold so a wedge in engine init can NEVER hang the op.
    out.push_str(&format!(
        "        (name = \"WF_CREATE_CONFIRM_MS\", text = {}),
",
        capnp_text("10000")
    ));
    // W6-r2: delete-confirm budget (ms) — bounded get() poll until
    // instance.not_found after the engine committed deleteAll(). The
    // facade no longer touches the loopback: physical unlink is the
    // host reclaimer's job at a proven no-actor safe point.
    out.push_str(&format!(
        "        (name = \"WF_DELETE_CONFIRM_MS\", text = {}),
",
        capnp_text("10000")
    ));
    let mut wfs: Vec<(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )> = targets.to_vec();
    wfs.sort_by(|a, b| utf16_cmp(&a.1.name, &b.1.name));
    for (decl_worker, wf) in wfs {
        out.push_str(&format!(
            "        (name = {}, service = (name = {}, entrypoint = \"WorkflowBinding\")),
",
            capnp_text(&format!("WFB_{}", wf.binding)),
            capnp_text(&wf_engine_service_name(
                wf_defining_id(decl_worker, wf),
                &wf.name,
            )),
        ));
    }
    out.push_str(
        "      ],
",
    );
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),
    )),
",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// W1: emit one internal workflows Engine service. Mirrors miniflare
/// WORKFLOWS_PLUGIN wiring: vendored `binding.worker.js` as
/// `workflows.mjs`, an `Engine` DO namespace (`enableSql`,
/// `preventEviction`, server-minted uniqueKey), and the five engine
/// bindings. `durableObjectStorage` reuses the DEFINING worker's
/// `do-storage-<workerId>` disk service (`service_worker_id`, else
/// the declarer — W7) → engine SQLite lands in the tenant DO dir
/// under that worker's class set (placement, fencing and snapshots
/// all apply — no parallel storage path).
fn emit_workflow_engine(
    out: &mut String,
    worker: &WorkerDesired,
    wf: &snapshot_protocol::compute_desired::WorkflowDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::engine_worker_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "workflows-engine".to_string(),
        },
    });
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      compatibilityFlags = [{}],\n      modules = [\n        (name = {}, esModule = embed {}),\n      ],\n",
        capnp_text(&wf_engine_service_name(
            wf_defining_id(worker, wf),
            &wf.name,
        )),
        capnp_text(crate::workflows::ENGINE_COMPAT_DATE),
        crate::compat_flags::flags_for_compat_date(
            crate::workflows::ENGINE_COMPAT_FLAGS.iter().copied(),
            crate::workflows::ENGINE_COMPAT_DATE,
        )
        .iter()
        .map(|f| capnp_text(f))
        .collect::<Vec<_>>()
        .join(", "),
        capnp_text(crate::workflows::ENGINE_MODULE_NAME),
        capnp_text(&path),
    ));
    out.push_str("      bindings = [\n");
    out.push_str(
        "        (name = \"ENGINE\", durableObjectNamespace = (className = \"Engine\")),\n",
    );
    out.push_str(
        "        (name = \"COORDINATOR\", durableObjectNamespace = (className = \"Coordinator\")),\n",
    );
    // USER_WORKFLOW — service designator points at the DEFINING
    // worker's service + declared entrypoint (W7: `script_name`
    // targets another same-tenant worker's service — workerd service
    // designators are config-global, no loopback hop needed).
    out.push_str(&format!(
        "        (name = \"USER_WORKFLOW\", service = (name = {}, entrypoint = {})),\n",
        capnp_text(&worker_service_name(wf_defining_id(worker, wf))),
        capnp_text(&wf.class_name),
    ));
    out.push_str(&format!(
        "        (name = \"BINDING_NAME\", text = {}),\n",
        capnp_text(&wf.binding),
    ));
    out.push_str(&format!(
        "        (name = \"WORKFLOW_NAME\", text = {}),\n",
        capnp_text(&wf.name),
    ));
    // W6-r2: `env.MINIFLARE_LOOPBACK` → per-worker shim Worker —
    // DELETE records a durable tombstone in the host (physical unlink
    // happens later at the supervisor safe point, never while an
    // actor can hold the db); GET wait returns 204. The engine
    // swallows shim failures, so the FACADE's own bounded get() poll
    // is the op-level confirmation.
    out.push_str(&format!(
        "        (name = {}, service = {}),\n",
        capnp_text(crate::workflows::LOOPBACK_BINDING),
        capnp_text(&crate::workflows::loopback_service_name(wf_defining_id(
            worker, wf,
        ))),
    ));
    if let Some(steps) = wf.limits_steps {
        out.push_str(&format!(
            "        (name = \"STEP_LIMIT\", json = \"{}\"),\n",
            steps,
        ));
    }
    if let Some(ms) = wf.success_retention_ms {
        out.push_str(&format!(
            "        (name = \"WORKFLOW_SUCCESS_RETENTION_MS\", text = \"{}\"),\n",
            ms,
        ));
    }
    if let Some(ms) = wf.error_retention_ms {
        out.push_str(&format!(
            "        (name = \"WORKFLOW_ERROR_RETENTION_MS\", text = \"{}\"),\n",
            ms,
        ));
    }
    if let Some(limit) = wf.concurrency_limit {
        out.push_str(&format!(
            "        (name = \"WORKFLOW_CONCURRENCY_LIMIT\", text = \"{}\"),\n",
            limit,
        ));
    }
    out.push_str("      ],\n");
    out.push_str(&format!(
        "      durableObjectNamespaces = [\n        (className = \"Engine\", uniqueKey = {}, enableSql = true, preventEviction = true),\n        (className = \"Coordinator\", uniqueKey = {}, enableSql = true, preventEviction = true),\n      ],\n",
        capnp_text(&wf.unique_key),
        capnp_text(&crate::workflows::coordinator_unique_key(&wf.unique_key)),
    ));
    out.push_str(&format!(
        "      durableObjectStorage = (localDisk = {}),\n",
        capnp_text(&do_storage_service_name(wf_defining_id(worker, wf))),
    ));
    // The engine talks ONLY to its DO storage + the declaring worker
    // via service bindings — no outbound network.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Workers Cache: whether a worker's version enables the entrypoint cache.
fn cache_enabled(worker: &WorkerDesired) -> bool {
    worker.cache.as_ref().is_some_and(|c| c.enabled)
}

/// Workers Cache: emit the per-worker `of-cachectl-<workerId>` shim that
/// backs `ctx.cache.purge()`. The scope is platform-injected; the token is a
/// `fromEnvironment` binding (never in the config text); the host address is
/// the same private control listener as `of-cachedel`. Internal only:
/// no socket, deny-all outbound — tenant ingress can never reach it.
fn emit_cachectl_shim(out: &mut String, worker: &WorkerDesired, input: &TenantRenderInput<'_>) {
    let scope = serde_json::json!({
        "tenantId": input.tenant.tenant_id,
        "workerId": log_worker_id(input.tenant, worker),
    });
    let mut bindings = format!(
        "        (name = \"OF_CACHE_SCOPE\", json = {}),\n        (name = \"OF_CACHE_TOKEN\", fromEnvironment = {}),\n",
        capnp_text(&scope.to_string()),
        capnp_text(crate::cachectl::TOKEN_ENV),
    );
    if !input.params.wf_delete_addr.is_empty() {
        bindings.push_str(&format!(
            "        (name = \"OF_CACHEDEL\", service = {}),\n",
            capnp_text(crate::cachectl::DEL_SERVICE),
        ));
    }
    out.push_str(&format!(
        "    (name = {},\n      worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"cachectl.mjs\", esModule = {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::cachectl::shim_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        capnp_text(crate::cachectl::SHIM_JS),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
}

/// W6-r2: emit the per-worker `of-wf-loopback-<workerId>` shim —
/// answers the vendored engine's MINIFLARE_LOOPBACK calls by
/// forwarding `DELETE`/`waitForPendingDelete` to the host's
/// tombstone service via `OF_WFDEL`. Without a host control
/// address the shim degrades to explicit 501 on DELETE and
/// 200 {pending:false} on GET. Internal only: no socket, deny-all
/// outbound — tenant workers can never reach it.
fn emit_workflow_loopback(
    out: &mut String,
    worker: &WorkerDesired,
    targets: &[(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )],
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::loopback_worker_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "workflows-loopback".to_string(),
        },
    });
    // WF_UK: tenant-facing workflow name → storage uniqueKey (all
    // declarations DEFINING on this worker — the shim can never mint
    // a path for a name no declaration resolved onto it).
    let mut uk_map = serde_json::Map::new();
    for (_, wf) in targets {
        uk_map.insert(
            wf.name.clone(),
            serde_json::Value::String(wf.unique_key.clone()),
        );
    }
    let mut bindings = format!(
        "        (name = \"WF_UK\", json = {}),\n",
        capnp_text(&serde_json::Value::Object(uk_map).to_string()),
    );
    if !input.params.wf_delete_addr.is_empty() {
        bindings.push_str(&format!(
            "        (name = \"OF_WFDEL\", service = {}),\n",
            capnp_text(crate::workflows::WFDEL_SERVICE),
        ));
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"loopback.mjs\", esModule = embed {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::workflows::loopback_service_name(
            &worker.worker_id,
        )),
        capnp_text(&input.params.system_compat_date),
        capnp_text(&path),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

fn do_storage_service_name(worker_id: &str) -> String {
    format!("do-storage-{worker_id}")
}

/// T31c: `router-<workerId>` capnp service name — the Cloudflare
/// assets-first router system worker emitted between the ingress
/// socket and the user worker when the worker's assets binding
/// carries `assetsFirst`. Absent field ⇒ no router service and the
/// socket points at `worker-<id>` — byte-identical legacy output.
fn router_service_name(worker_id: &str) -> String {
    format!("router-{worker_id}")
}

/// Service name of the assets-first router system worker — resolved
/// from `system_workers` by name (its module set ships in the facade
/// manifest like every other system worker).
const ROUTER_SYSTEM_SERVICE: &str = "facade-router";
/// Text binding carrying the router policy JSON.
const ROUTER_CFG_BINDING: &str = "OF_ROUTER_CFG";
/// Service binding through which the router invokes the user worker.
const ROUTER_USER_WORKER_BINDING: &str = "USER_WORKER";
/// Fixed env binding name the router uses for the assets facade —
/// decoupled from the user's *declared* binding name (wrangler
/// `"assets": {"binding": "STATIC"}` must never rename the router's
/// own env key; `facade-router.ts` reads `env.ASSETS`). The three
/// router binding names are pinned one-to-one with
/// `facade/router-wire.ts` by `router_binding_names_match_ts_wire`.
const ROUTER_ASSETS_BINDING: &str = "ASSETS";

/// `OF_S_<enc(workerId)>__<enc(bindingName)>` — the environment
/// variable name backing a `fromEnvironment` secret binding.
///
/// `enc` keeps `[A-Za-z0-9]` and byte-escapes everything else as
/// `_x<hh>`: `_`→`_x5f`, `-`→`_x2d`, `.`→`_x2e`, `:`→`_x3a`, `$`→`_x24`.
/// Escaped output contains `_` only inside `_xHH` sequences, so the
/// `__` separator can never appear inside an encoded half — the mapping
/// `(workerId, bindingName) → envName` is injective (no two bindings can
/// collide on an env name), deterministic, and composed solely of
/// `[A-Za-z0-9_]` (valid env-name charset).
pub fn secret_env_name(worker_id: &str, binding_name: &str) -> String {
    fn enc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() {
                out.push(b as char);
            } else {
                out.push_str(&format!("_x{b:02x}"));
            }
        }
        out
    }
    format!("OF_S_{}__{}", enc(worker_id), enc(binding_name))
}

/// Env var name backing a Secrets Store binding's `env:<secret_name>`
/// `fromEnvironment` on the bundled secrets-store worker — scoped by
/// worker so two workers' same-named secrets never collide in the one
/// process env.
fn secrets_store_env_name(worker_id: &str, secret_name: &str) -> String {
    secret_env_name(worker_id, &format!("secrets-store:{secret_name}"))
}

/// `worker-<workerId>-secrets-store` capnp service name — the
/// per-worker bundled-module worker that serves `SecretsStoreSecret`
/// entrypoints for that worker's bindings.
fn secrets_store_service_name(worker_id: &str) -> String {
    format!("worker-{worker_id}-secrets-store")
}

/// T17/F1: shared `var` binding resolution — ONE lookup used by both
/// the capnp emitter and the stub/standalone env path. A missing ref
/// fails closed, never silently renders empty. Tenant-scoped ONLY
/// (T13/M6, same rule as [`resolve_secret`]): a ref in another
/// tenant's namespace never resolves.
pub fn resolve_var<'m>(
    vars: &'m std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    tenant_id: &str,
    var_ref: &str,
) -> Result<&'m str, ConfigError> {
    vars.get(tenant_id)
        .and_then(|m| m.get(var_ref))
        .map(|v| v.as_str())
        .ok_or(ConfigError::UnresolvedReference("varRef"))
}

/// T17/F1: shared `secret` binding resolution — tenant-scoped ONLY
/// (T13/M6): a ref in another tenant's namespace never resolves.
pub fn resolve_secret<'m>(
    secrets: &'m std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, SecretValue>,
    >,
    tenant_id: &str,
    secret_ref: &str,
) -> Result<&'m SecretValue, ConfigError> {
    secrets
        .get(tenant_id)
        .and_then(|m| m.get(secret_ref))
        .ok_or(ConfigError::UnresolvedReference("secretRef"))
}

/// T17/F1: resolve every `secret` binding of a tenant's workers into
/// the child-env map (`envName → value`). Shared by the capnp emitter
/// and the stub/standalone assembler so env resolution has exactly
/// one implementation. `vars` are also existence-checked (a stub has
/// no config text to fail at launch time).
pub fn resolve_tenant_env(
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
    vars: &std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    secrets: &std::collections::BTreeMap<String, std::collections::BTreeMap<String, SecretValue>>,
) -> Result<std::collections::BTreeMap<String, SecretValue>, ConfigError> {
    let mut env = std::collections::BTreeMap::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            // PREVIEW: same boundary as the capnp renderer — the stub
            // env path must never resolve a tenant secret into a
            // preview instance, whichever binding variant carries it.
            if worker.preview.is_some() && binding.delivers_tenant_secret() {
                return Err(ConfigError::Identifier("previewSecretBinding"));
            }
            match binding {
                snapshot_protocol::compute_desired::BindingDesired::Var(var) => {
                    resolve_var(vars, &tenant.tenant_id, &var.var_ref)?;
                }
                snapshot_protocol::compute_desired::BindingDesired::Secret(secret) => {
                    let value = resolve_secret(secrets, &tenant.tenant_id, &secret.secret_ref)?;
                    let env_name = secret_env_name(&worker.worker_id, &secret.name);
                    if env.insert(env_name, value.clone()).is_some() {
                        return Err(ConfigError::Identifier("secretEnv"));
                    }
                }
                snapshot_protocol::compute_desired::BindingDesired::SecretsStore(ss) => {
                    let value = resolve_secret(secrets, &tenant.tenant_id, &ss.secret_ref)?;
                    let env_name = secrets_store_env_name(&worker.worker_id, &ss.secret_name);
                    match env.entry(env_name) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(value.clone());
                        }
                        // Same secret_name via two bindings shares the
                        // env slot — the render already refused
                        // divergent refs for one name.
                        std::collections::btree_map::Entry::Occupied(o) if o.get() == value => {}
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(ConfigError::Identifier("secretEnv"));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(env)
}

/// `sock-<workerId>` socket name (of-host maps Host → this socket).
fn worker_socket_name(worker_id: &str) -> String {
    format!("sock-{worker_id}")
}

/// Socket **file** name for a segment. Two deterministic shapes:
///
/// - short segments keep the legible `%XX` encoding (the same escaping as
///   `of_securefs::socket_path`, implemented locally because of-config
///   does not depend on of-securefs) — `<enc(segment)>.sock`;
/// - segments whose encoded form would exceed [`SOCKET_FILE_BUDGET`] render
///   as `h<sha256-hex32>.sock` — fixed-width regardless of input length.
///
/// The unix path budget is unforgiving: Linux `SUN_LEN` is 108 bytes and
/// the socket lives at `<runRoot>/<enc(tenant)>/gen-<n>/sock/<file>`, so a
/// composite worker id like `team-…:assets-…` plus an aux suffix
/// (`-qconsumer`) overflows the whole path even though each piece looks
/// reasonable. workerd answers an overflow with a crash loop
/// (`parseAddress: path must be shorter than SUN_LEN`) — the hash shape
/// removes the input-length amplification entirely, and the render-time
/// guard in `unix_socket_addr` fails closed for the residue (deep roots,
/// pathological tenant ids) instead of ever reaching workerd.
///
/// Both shapes are pure functions of the segment, so every consumer
/// composing through this helper stays consistent; the socket NAME remains
/// `sock-<workerId>` regardless.
pub const SOCKET_FILE_BUDGET: usize = 48;

pub fn socket_file(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() + 5);
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    if out.len() + 5 <= SOCKET_FILE_BUDGET {
        out.push_str(".sock");
        return out;
    }
    let digest = Sha256::digest(segment.as_bytes());
    let mut hashed = String::with_capacity(38);
    hashed.push('h');
    for byte in &digest[..16] {
        hashed.push_str(&format!("{byte:02x}"));
    }
    hashed.push_str(".sock");
    hashed
}

/// Conservative cross-platform unix-socket path budget. Linux allows 108
/// bytes including the NUL; macOS/BSD sits at 104. workerd runs on Linux in
/// production, but a render that only fits Linux is a macOS dev-machine
/// crash loop — validate against the smaller common denominator minus NUL.
pub const UNIX_PATH_BUDGET: usize = 103;

/// `<socketDir>/<file>` joined with traversal and length guards. Returning
/// an error here is fail-closed: the tenant's render — and with it the
/// generation switch — stops with an actionable message instead of emitting
/// a path that escapes its root or crash-looping workerd on SUN_LEN.
pub fn unix_socket_addr(socket_dir: &str, file: &str) -> Result<String, ConfigError> {
    if file.is_empty()
        || file
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(ConfigError::Identifier("socketPathSegments"));
    }
    let addr = format!("{socket_dir}/{file}");
    if addr.len() > UNIX_PATH_BUDGET {
        return Err(ConfigError::Identifier("socketPathSUNLEN"));
    }
    Ok(addr)
}

/// T37b: `facade-qconsumer-<workerId>` capnp service name — the
/// dispatch delivery facade bound `CONSUMER → worker-<id>`.
pub fn qconsumer_service_name(worker_id: &str) -> String {
    format!("facade-qconsumer-{worker_id}")
}

/// T37b: `sock-qconsumer-<workerId>` socket name (of-host
/// `/v1/queue/dispatch` proxies here).
fn qconsumer_socket_name(worker_id: &str) -> String {
    format!("sock-qconsumer-{worker_id}")
}

/// System-worker manifest template for the qconsumer facade.
const QCONSUMER_SYSTEM_SERVICE: &str = "facade-qconsumer";
/// Service binding through which the facade invokes
/// `Fetcher.queue()` on the consumer worker.
const QCONSUMER_BINDING: &str = "CONSUMER";

/// Match each worker's `artifactDigest` to a provided bundle. Missing or
/// extra bundles fail closed; two workers may share one bundle.
fn match_bundles<'a, 't>(
    tenant: &'t TenantDesired,
    bundles: &'a [VersionBundle],
) -> Result<std::collections::HashMap<&'t str, &'a VersionBundle>, ConfigError> {
    let mut by_digest = std::collections::HashMap::new();
    for bundle in bundles {
        if !by_digest.insert(bundle.digest(), bundle).is_none() {
            return Err(ConfigError::BundleMismatch("duplicateBundle"));
        }
    }
    let mut matched = std::collections::HashMap::new();
    let mut used = HashSet::new();
    for worker in &tenant.workers {
        let digest = worker.active_version.artifact_digest.as_str();
        let bundle = by_digest
            .get(digest)
            .ok_or(ConfigError::BundleMismatch("missing"))?;
        used.insert(bundle.digest());
        matched.insert(worker.worker_id.as_str(), *bundle);
    }
    for bundle in bundles {
        if !used.contains(bundle.digest()) {
            return Err(ConfigError::BundleMismatch("extra"));
        }
    }
    Ok(matched)
}

/// Re-check the tenant fragment's fields that render depends on
/// (identifiers, digests, worker/binding names, compat fields, service
/// targets). `compute.desired::validate` is the authoritative gate; this
/// is defense in depth for callers that hold an already-decoded value.
fn validate_tenant(tenant: &TenantDesired) -> Result<(), ConfigError> {
    if !valid_identifier(&tenant.tenant_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("tenantId"));
    }
    let mut worker_ids = HashSet::new();
    for worker in &tenant.workers {
        if !valid_identifier(&worker.worker_id, MAX_IDENTIFIER_LEN)
            || !worker_ids.insert(worker.worker_id.as_str())
        {
            return Err(ConfigError::Identifier("workerId"));
        }
        validate_traffic_split_for_render(worker)?;
        let version = &worker.active_version;
        if !is_lower_hex(&version.artifact_digest) {
            return Err(ConfigError::Digest("artifactDigest"));
        }
        if !valid_compat_date(&version.compatibility_date)
            || version.compatibility_flags.len() > MAX_COMPAT_FLAGS
            || version
                .compatibility_flags
                .iter()
                .any(|f| !valid_compat_flag(f))
        {
            return Err(ConfigError::Identifier("compatibility"));
        }
        // T37b-r2: tenant flags must be KNOWN STABLE — experimental
        // (`service_binding_extra_handlers`, `experimental`, …) or
        // unknown names are rejected at emit depth too (control-plane
        // zod is the first gate). Consumer generations run workerd with
        // `--experimental`, so a slipped flag would silently APPLY to
        // tenant code otherwise. System/facade workers are exempt —
        // the platform emits them itself.
        if version
            .compatibility_flags
            .iter()
            .any(|f| !crate::compat_flags::is_tenant_allowed_compat_flag(f))
        {
            return Err(ConfigError::CompatFlag(
                if version
                    .compatibility_flags
                    .iter()
                    .any(|f| crate::compat_flags::is_experimental_compat_flag(f))
                {
                    "compatFlag.experimental"
                } else {
                    "compatFlag.unknown"
                },
            ));
        }
        if !valid_identifier(&version.version_id, MAX_IDENTIFIER_LEN) {
            return Err(ConfigError::Identifier("versionId"));
        }
        // Per-worker quotas: bounds are re-checked at emit depth
        // (compute.desired validation is the first gate). All four
        // dimensions are enforceable on the pinned fork.
        let quotas = &worker.quotas;
        if !(snapshot_protocol::compute_desired::MIN_CPU_MS
            ..=snapshot_protocol::compute_desired::MAX_CPU_MS)
            .contains(&quotas.cpu_ms)
        {
            return Err(ConfigError::Quotas("cpuMs"));
        }
        if !(snapshot_protocol::compute_desired::MIN_MEMORY_MB
            ..=snapshot_protocol::compute_desired::MAX_MEMORY_MB)
            .contains(&quotas.memory_mb)
        {
            return Err(ConfigError::Quotas("memoryMb"));
        }
        if quotas.subrequests > snapshot_protocol::compute_desired::MAX_SUBREQUESTS {
            return Err(ConfigError::Quotas("subrequests"));
        }
        if quotas.outbound_connections
            > snapshot_protocol::compute_desired::MAX_OUTBOUND_CONNECTIONS
        {
            return Err(ConfigError::Quotas("outboundConnections"));
        }
        let mut names = HashSet::new();
        for binding in &worker.bindings {
            // PREVIEW: tenant secrets are not version-scoped, so a
            // preview instance must never resolve one — re-checked at
            // render depth (defense in depth behind compute.desired
            // validation and of-local preview admission). Both the
            // direct `secret` binding and the `secretsStore` stub
            // deliver the tenant secret value.
            if worker.preview.is_some() && binding.delivers_tenant_secret() {
                return Err(ConfigError::Identifier("previewSecretBinding"));
            }
            if !valid_binding_name(binding.name()) || !names.insert(binding.name()) {
                return Err(ConfigError::Identifier("bindingName"));
            }
            // AE: `dataset` becomes an `--external-addr` service token
            // AND a spool/parquet path segment — the `[A-Za-z0-9_]`
            // bound must hold at emit depth too (defense-in-depth
            // behind compute.desired validation).
            if let BindingDesired::AnalyticsEngine(ae) = binding {
                if ae.dataset.is_empty()
                    || ae.dataset.len() > 256
                    || !ae
                        .dataset
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(ConfigError::Identifier("bindings.dataset"));
                }
            }
        }
        // P3c-1: DO class declarations — format + uniqueness at emit
        // depth (defense-in-depth behind compute.desired validation).
        // A storage-owning worker's id also becomes a DIRECTORY
        // segment (`<doStorageDir>/<workerId>`): a pure-dot id
        // (`"."`, `".."`, or a `:`-carrying name that encodes oddly on
        // some filesystems) must never reach the join — fail closed.
        // Issue #551: storage ownership is not only "declares DO
        // classes" — a workflow's DEFINING worker (`service_worker_id`,
        // else the declarer) owns the Engine's storage dir and disk
        // service while declaring nothing itself, so the check must
        // cover workflow-defining workers too, or a `.`/`..` defining
        // worker slips past validate_tenant into the emitted disk path
        // and of-host's prepare/chown step.
        let is_workflow_defining = tenant.workers.iter().any(|w| {
            w.workflows
                .iter()
                .any(|wf| wf_defining_id(w, wf) == worker.worker_id)
        });
        if (!worker.durable_object_classes.is_empty() || is_workflow_defining)
            && (worker.worker_id.bytes().all(|b| b == b'.')
                || worker.worker_id.contains('/')
                || worker.worker_id.contains('\0'))
        {
            return Err(ConfigError::Identifier("workerId.doPath"));
        }
        let mut class_names = HashSet::new();
        for class in &worker.durable_object_classes {
            if !valid_binding_name(&class.class_name)
                || !class_names.insert(class.class_name.as_str())
            {
                return Err(ConfigError::Identifier("durableObjectClasses"));
            }
            if !is_lower_hex(&class.unique_key) {
                return Err(ConfigError::Digest("durableObjectClasses.uniqueKey"));
            }
        }
    }
    // M2.2: container declarations bind only SQLite DO classes declared by
    // the SAME worker. The wire carries immutable digest references only;
    // privileges are not representable at all, so there is no tenant-controlled
    // capability/device/security-opt surface to validate here.
    for worker in &tenant.workers {
        if worker.containers.len() > snapshot_protocol::compute_desired::MAX_CONTAINERS_PER_WORKER {
            return Err(ConfigError::Capacity("containers"));
        }
        let mut container_classes = HashSet::new();
        for container in &worker.containers {
            if !valid_binding_name(&container.class_name)
                || !container_classes.insert(container.class_name.as_str())
            {
                return Err(ConfigError::Identifier("containers.className"));
            }
            let class = worker
                .durable_object_classes
                .iter()
                .find(|class| class.class_name == container.class_name)
                .ok_or(ConfigError::ServiceReference("containers"))?;
            if !class.enable_sql {
                return Err(ConfigError::Identifier("containers.className"));
            }
            match container.scheduling_policy {
                snapshot_protocol::compute_desired::ContainerSchedulingPolicy::Default => {
                    let image = container
                        .image_name
                        .as_deref()
                        .ok_or(ConfigError::Identifier("containers.imageName"))?;
                    if !crate::containers::valid_digest_image_reference(image)
                        || !container.named_images.is_empty()
                    {
                        return Err(ConfigError::Identifier("containers.imageName"));
                    }
                    if container.max_instances.is_some_and(|max| max > 1024) {
                        return Err(ConfigError::Identifier("containers.maxInstances"));
                    }
                }
                snapshot_protocol::compute_desired::ContainerSchedulingPolicy::DurableObject => {
                    if container.image_name.is_some() || container.max_instances.is_some() {
                        return Err(ConfigError::Identifier("containers.maxInstances"));
                    }
                    if container.named_images.len()
                        > snapshot_protocol::compute_desired::MAX_CONTAINER_NAMED_IMAGES
                    {
                        return Err(ConfigError::Identifier("containers.namedImages"));
                    }
                    let mut names = HashSet::new();
                    for image in &container.named_images {
                        if image.name.is_empty()
                            || image.name.len() > 128
                            || image.name.bytes().any(|b| b < 0x20 || b == 0x7f)
                            || !names.insert(image.name.as_str())
                            || !crate::containers::valid_digest_image_reference(&image.image)
                        {
                            return Err(ConfigError::Identifier("containers.namedImages"));
                        }
                    }
                }
            }
        }
    }
    // P3c-1: DO binding resolution — every `durableObject` binding's
    // (className, serviceWorkerId) must resolve to a class DECLARED by
    // a worker in THIS tenant; anything else binds nothing and fails
    // closed (mirrors the snapshot-layer check, one depth lower).
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::DurableObject(d) = binding {
                if !valid_binding_name(&d.class_name) {
                    return Err(ConfigError::Identifier("bindings.className"));
                }
                let target = d.service_worker_id.as_deref().unwrap_or(&worker.worker_id);
                let origin_id = traffic_split_origin(tenant, &worker.worker_id)
                    .map(|origin| origin.worker_id.as_str());
                let declares = tenant.workers.iter().any(|w| {
                    (w.worker_id == target
                        || (d.service_worker_id.is_none()
                            && origin_id.is_some_and(|id| w.worker_id == id)))
                        && w.durable_object_classes
                            .iter()
                            .any(|c| c.class_name == d.class_name)
                });
                if !declares {
                    return Err(ConfigError::ServiceReference("durableObject"));
                }
            }
        }
    }
    // Tail consumers (`tail_consumers`): same-tenant, different worker,
    // unique per producer. workerd rejects a `tails` designator that
    // names no service, so any dangling/self entry fails the render
    // before a config is written (the snapshot layer already rejects it;
    // this is the last trusted boundary).
    for worker in &tenant.workers {
        if worker.tail_consumers.len()
            > snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER
        {
            return Err(ConfigError::Capacity("tailConsumers"));
        }
        let mut targets = HashSet::new();
        for tail in &worker.tail_consumers {
            if !valid_identifier(&tail.worker_id, MAX_IDENTIFIER_LEN)
                || tail.worker_id == worker.worker_id
                || !worker_ids.contains(tail.worker_id.as_str())
            {
                return Err(ConfigError::ServiceReference("tailConsumers"));
            }
            if !targets.insert(tail.worker_id.as_str()) {
                return Err(ConfigError::Identifier("tailConsumers"));
            }
        }
    }
    Ok(())
}

/// Validate runtime parameters.
fn validate_params(params: &RuntimeParams) -> Result<(), ConfigError> {
    // Policy validity is render-blocking: an invalid policy must not
    // produce a config that leaves the egress worker silently open.
    params.egress_policy.validate()?;
    if params.log_tail.enabled() && params.log_tail.pepper.is_empty() {
        return Err(ConfigError::Identifier("logTailPepper"));
    }
    for (field, path) in [
        ("socketDir", &params.socket_dir),
        ("bindingBackendSocket", &params.binding_backend_socket),
    ] {
        if !valid_path(path) {
            return Err(ConfigError::Identifier(field));
        }
    }
    // P3c-1: an empty `doStorageDir` means "no DO storage configured";
    // a non-empty one must be a traversal-free absolute path (the
    // per-tenant root of-host pre-creates).
    if !params.do_storage_dir.is_empty()
        && (!params.do_storage_dir.starts_with('/') || !valid_path(&params.do_storage_dir))
    {
        return Err(ConfigError::Identifier("doStorageDir"));
    }
    // Container runtime params are all-or-nothing when present. The socket
    // is a raw absolute unix path; workerd receives the `unix:` prefix only
    // in rendered config text. Sidecar images are digest-pinned just like
    // tenant runtime images.
    let container_parts = [
        params.container_agent_socket.is_empty(),
        params.container_egress_interceptor_image.is_empty(),
        params.container_session_id.is_empty(),
    ];
    if container_parts.iter().any(|empty| *empty) && container_parts.iter().any(|empty| !*empty) {
        return Err(ConfigError::Identifier("containerRuntime"));
    }
    if !params.container_agent_socket.is_empty() {
        if !params.container_agent_socket.starts_with('/')
            || params.container_agent_socket.starts_with("unix:")
            || !valid_path(&params.container_agent_socket)
        {
            return Err(ConfigError::Identifier("containerAgentSocket"));
        }
        if !crate::containers::valid_digest_image_reference(
            &params.container_egress_interceptor_image,
        ) {
            return Err(ConfigError::Identifier("containerEgressInterceptorImage"));
        }
        if !crate::containers::valid_session_id(&params.container_session_id) {
            return Err(ConfigError::Identifier("containerSessionId"));
        }
    }
    for (field, endpoint) in [
        ("egress", &params.egress),
        ("denyOutbound", &params.deny_outbound),
        ("facades.kv", &params.facades.kv),
        ("facades.r2", &params.facades.r2),
        ("facades.assets", &params.facades.assets),
        ("facades.pg", &params.facades.pg),
        ("facades.vectorize", &params.facades.vectorize),
        ("facades.ai", &params.facades.ai),
        ("facades.mtls", &params.facades.mtls),
    ] {
        if !valid_service_name(&endpoint.service) {
            return Err(ConfigError::Identifier(field));
        }
        if !valid_entrypoint(&endpoint.entrypoint) {
            return Err(ConfigError::Identifier(field));
        }
    }
    let mut names = BTreeSet::new();
    for system in &params.system_workers {
        if !valid_service_name(&system.service_name) || !names.insert(&system.service_name) {
            return Err(ConfigError::Identifier("systemWorkers.serviceName"));
        }
        if system.modules.is_empty() {
            return Err(ConfigError::Identifier("systemWorkers.modules"));
        }
        if !valid_module_name(&system.main_module)
            || !system.modules.iter().any(|m| m.name == system.main_module)
        {
            return Err(ConfigError::Identifier("systemWorkers.mainModule"));
        }
        for module in &system.modules {
            if !valid_module_name(&module.name) {
                return Err(ConfigError::Identifier("systemWorkers.moduleName"));
            }
            if !is_lower_hex(&module.digest) {
                return Err(ConfigError::Digest("systemWorkers.digest"));
            }
        }
    }
    if !valid_compat_date(&params.system_compat_date)
        || params.system_compat_flags.len() > MAX_COMPAT_FLAGS
        || params
            .system_compat_flags
            .iter()
            .any(|f| !valid_compat_flag(f))
    {
        return Err(ConfigError::Identifier("systemCompatibility"));
    }
    // MIG-14: `connect_pass_through` on the egress worker would bypass
    // `EgressProxy.connect()` entirely — workerd forwards the CONNECT
    // to the worker's own `globalOutbound` (`outbound-network`), i.e.
    // public TCP with no port/name policy. It must never be renderable.
    if params
        .system_compat_flags
        .iter()
        .any(|f| f == "connect_pass_through")
    {
        return Err(ConfigError::Identifier("systemCompatibility"));
    }
    for (tenant_id, map) in &params.vars {
        if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN * 2) || map.len() > 4096 {
            return Err(ConfigError::Identifier("vars"));
        }
        for (key, value) in map {
            if !valid_identifier(key, MAX_IDENTIFIER_LEN * 2) {
                return Err(ConfigError::Identifier("vars"));
            }
            if value.len() > MAX_VALUE_LEN {
                return Err(ConfigError::Capacity("vars"));
            }
        }
    }
    for (tenant_id, map) in &params.secrets {
        if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN * 2) || map.len() > 4096 {
            return Err(ConfigError::Identifier("secrets"));
        }
        for (key, value) in map {
            if !valid_identifier(key, MAX_IDENTIFIER_LEN * 2) {
                return Err(ConfigError::Identifier("secrets"));
            }
            if value.expose().len() > MAX_VALUE_LEN {
                return Err(ConfigError::Capacity("secrets"));
            }
        }
    }
    Ok(())
}

/// `[A-Za-z0-9_.:-]` identifier — same charset as `compute_desired`.
fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        // `.` and `..` pass the charset check but are path components,
        // not identifiers: a worker id is joined under the tenant DO
        // dir (`<doStorageDir>/<workerId>`), where `..` escapes it.
        // Mirrors `compute_desired::valid_identifier` (issue #551).
        && value != "."
        && value != ".."
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// capnp service names for platform-defined services.
pub(crate) fn valid_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SERVICE_NAME_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Exported entrypoint class names (JS identifier).
pub(crate) fn valid_entrypoint(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ENTRYPOINT_LEN
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Binding names — same rule as `compute_desired::valid_binding_name`.
pub(crate) fn valid_binding_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Filesystem path parameter: `[A-Za-z0-9._/-]` only, bounded, absolute or
/// relative, no empty, `.` or `..` segments and no trailing `/`. This is
/// deliberately stricter than POSIX: socket/dir paths are host-controlled
/// config, so anything outside the whitelist fails closed.
fn valid_path(value: &str) -> bool {
    let body = value.strip_prefix('/').unwrap_or(value);
    value.len() <= MAX_PATH_LEN
        && !body.is_empty()
        && !value.ends_with('/')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        && body
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub(crate) fn is_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    #[test]
    fn socket_file_matches_securefs_encoding() {
        assert_eq!(super::socket_file("w1"), "w1.sock");
        assert_eq!(super::socket_file("team-1:edge"), "team-1%3Aedge.sock");
        assert_eq!(
            super::socket_file("team-1:edge-qconsumer"),
            "team-1%3Aedge-qconsumer.sock"
        );
    }

    #[test]
    fn socket_file_is_bounded_for_long_ids() {
        // The e2e overflow that motivated the budget: composite ids of this
        // length crash workerd with SUN_LEN when rendered legibly.
        let long = "team-1796242958194-160767:assets-1796242958194-160767";
        let file = super::socket_file(long);
        assert!(
            file.len() <= super::SOCKET_FILE_BUDGET,
            "file too long: {file}"
        );
        assert!(file.starts_with('h'), "long ids must hash: {file}");
        assert!(file.ends_with(".sock"));
        // deterministic — render and dial side compose independently
        assert_eq!(file, super::socket_file(long));
        // distinct inputs never share a name (within hash collision bounds)
        assert_ne!(file, super::socket_file(&format!("{long}x")));
        // aux suffixes are bounded too
        assert!(
            super::socket_file(&format!("{long}-qconsumer")).len() <= super::SOCKET_FILE_BUDGET
        );
        // short ids keep the legible shape
        assert_eq!(super::socket_file("w1"), "w1.sock");
    }

    #[test]
    fn unix_socket_addr_fails_closed_beyond_budget() {
        assert!(super::unix_socket_addr("/run", "w1.sock").is_ok());
        let deep = "x".repeat(200);
        let err = super::unix_socket_addr(&deep, "w1.sock");
        assert!(
            err.is_err(),
            "overlong dir must fail closed, not reach workerd"
        );
    }

    #[test]
    fn unix_socket_addr_rejects_dot_and_empty_segments() {
        for file in [
            "",
            "..",
            "../w1.sock",
            "tenant/../w1.sock",
            "tenant/./w1.sock",
            "tenant//w1.sock",
            "/tenant/w1.sock",
            "tenant/w1.sock/",
        ] {
            assert!(
                super::unix_socket_addr("/run", file).is_err(),
                "{file:?} must fail closed"
            );
        }
        assert_eq!(
            super::unix_socket_addr("/run", "tenant/ctr/http.sock").unwrap(),
            "/run/tenant/ctr/http.sock"
        );
    }

    #[test]
    fn container_socket_path_rejects_path_component_identifiers() {
        for (tenant, container) in [
            (".", "ctr"),
            ("..", "ctr"),
            ("tenant", "."),
            ("tenant", ".."),
        ] {
            assert!(
                super::container_socket_path("/run/containers", tenant, container, "http").is_err(),
                "tenant={tenant:?} container={container:?} must fail closed"
            );
        }
        assert_eq!(
            super::container_socket_path("/run/containers", "team.v1", "ctr.v1", "http").unwrap(),
            "/run/containers/team.v1/ctr.v1/http.sock"
        );
        assert!(
            super::container_socket_path("/run/containers", "team", "ctr", "../http").is_err(),
            "a traversal port name must fail closed"
        );
    }

    use super::*;

    #[test]
    fn env_name_is_injective_and_env_charset_safe() {
        // `__` separator can never appear inside an encoded half, so the
        // (workerId, bindingName) → name mapping cannot collide.
        let cases = [
            ("w-1", "TOK", "OF_S_w_x2d1__TOK"),
            ("w_1", "$A", "OF_S_w_x5f1___x24A"),
            ("a.b:c", "N", "OF_S_a_x2eb_x3ac__N"),
        ];
        for (w, n, want) in cases {
            let got = secret_env_name(w, n);
            assert_eq!(got, want);
            assert!(got.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        }
        // Tricky pairs that naive `A_B` joining would collide are
        // distinct here.
        let a = secret_env_name("x", "y_z");
        let b = secret_env_name("x_y", "z");
        assert_ne!(a, b);
        assert_eq!(a, "OF_S_x__y_x5fz");
        assert_eq!(b, "OF_S_x_x5fy__z");
    }
}

// ------------------------------------------------------------------
// T31c: Cloudflare-compatible assets-first routing
// ------------------------------------------------------------------

/// The worker's `assets` binding carrying `assetsFirst: true`, when
/// unique. More than one opted-in assets binding is a fail-closed
/// ambiguity — Wrangler supports at most one `assets` block, and the
/// router could never tell which manifest/index to consult.
fn worker_assets_first_checked(
    worker: &WorkerDesired,
) -> Result<Option<&snapshot_protocol::compute_desired::AssetsBinding>, ConfigError> {
    let mut found = worker.bindings.iter().filter_map(|b| match b {
        BindingDesired::Assets(a) if a.assets_first_enabled() => Some(a),
        _ => None,
    });
    let first = found.next();
    if first.is_some() && found.next().is_some() {
        return Err(ConfigError::ServiceReference("bindings.assetsFirst"));
    }
    Ok(first)
}

/// Non-failing variant used by the socket/service-name sweeps — the
/// checked variant runs during emission and reports the ambiguity.
fn worker_assets_first(
    worker: &WorkerDesired,
) -> Option<&snapshot_protocol::compute_desired::AssetsBinding> {
    worker.bindings.iter().find_map(|b| match b {
        BindingDesired::Assets(a) if a.assets_first_enabled() => Some(a),
        _ => None,
    })
}

/// Router policy JSON for `OF_ROUTER_CFG` — mirrors Miniflare's
/// router `static_routing`/`invoke_user_worker_ahead_of_assets`
/// contract (router.worker.js:248–258).
fn router_cfg_json(
    assets: &snapshot_protocol::compute_desired::AssetsBinding,
) -> Result<String, ConfigError> {
    let mut user_worker = Vec::new();
    let mut asset_worker = Vec::new();
    let mut invoke_ahead = false;
    match &assets.run_worker_first {
        Some(RunWorkerFirst::Bool(b)) => invoke_ahead = *b,
        Some(RunWorkerFirst::Rules(rules)) => {
            for rule in rules {
                if let Some(asset) = rule.strip_prefix('!') {
                    asset_worker.push(asset.to_string());
                } else {
                    user_worker.push(rule.clone());
                }
            }
        }
        None => {}
    }
    String::from_utf8(canonical_bytes(&json!({
        "invokeUserWorkerAhead": invoke_ahead,
        "userWorker": user_worker,
        "assetWorker": asset_worker,
        "manifestDigest": assets.manifest_digest,
        // `assets.base_path` rides the per-binding cfg rather than the
        // route-index response: the router's index cache keys on the
        // manifest digest, and two bindings sharing a digest may mount
        // it under different prefixes.
        "basePath": assets.base_path.as_deref().unwrap_or("/"),
    })))
    .map_err(|_| ConfigError::Identifier("routerConfig"))
}

/// Emit `(name = "router-<id>", worker = (…))` — a system worker that
/// sits between the ingress socket and `worker-<id>`, serving
/// asset-first requests via the facade-assets transport and falling
/// back to the user worker on a miss (T31c).
fn emit_router_worker(
    out: &mut String,
    worker: &WorkerDesired,
    assets: &snapshot_protocol::compute_desired::AssetsBinding,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    // Fail-closed ambiguity check (two opted-in assets bindings).
    let checked = worker_assets_first_checked(worker)?;
    debug_assert!(checked.map(|a| a.name.as_str()) == Some(assets.name.as_str()));
    let system = input
        .params
        .system_workers
        .iter()
        .find(|s| s.service_name == ROUTER_SYSTEM_SERVICE)
        .ok_or(ConfigError::ServiceReference("facades.router"))?;
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&router_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
    ));
    let router_flags = crate::compat_flags::flags_for_compat_date(
        input.params.system_compat_flags.iter().map(|f| f.as_str()),
        &input.params.system_compat_date,
    );
    if !router_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            router_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Same story as the qconsumer: the `facade-router` manifest entry
    // supplies the platform-declared budgets.
    out.push_str(&limits_line(
        system.cpu_ms,
        system.memory_mb,
        system.sub_requests,
    ));
    let mut modules: Vec<&SystemModuleRef> = system.modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
    let main = system.main_module.as_str();
    modules.sort_by_key(|m| if m.name == main { 0 } else { 1 });
    out.push_str("      modules = [\n");
    for module in modules {
        let path = format!("{SYS_DIR_PREFIX}/{}", module.digest);
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: module.digest.clone(),
            kind: EmbedKind::SystemModule {
                // The manifest entry that owns these module bytes —
                // `params.system_workers` lookup during assembly keys on
                // this name; `router-<id>` exists only in capnp output.
                service_name: ROUTER_SYSTEM_SERVICE.to_string(),
                module_name: module.name.clone(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(&module.name),
            module.module_type.capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");
    out.push_str("      bindings = [\n");
    // The user worker the router falls back to.
    out.push_str(&format!(
        "        (name = {}, service = (name = {})),\n",
        capnp_text(ROUTER_USER_WORKER_BINDING),
        capnp_text(&worker_service_name(&worker.worker_id)),
    ));
    // The declared assets binding — identical facade endpoint + props
    // the user worker itself would get (same authorized identity).
    emit_facade_binding(
        out,
        ROUTER_ASSETS_BINDING,
        &input.params.facades.assets,
        &assets.manifest_digest,
        worker,
        input,
        &assets.permissions,
        &assets.name,
    )?;
    out.push_str(&format!(
        "        (name = {}, text = {}),\n",
        capnp_text(ROUTER_CFG_BINDING),
        capnp_text(&router_cfg_json(assets)?),
    ));
    out.push_str("      ],\n");
    // Routers only talk to BINDING_BACKEND via the assets facade and
    // the user worker service — deny-all outbound like every other
    // non-egress system worker.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Emit `(name = "facade-qconsumer-<id>", worker = (…))` — a system
/// worker that receives dispatch batches from of-host
/// `/v1/queue/dispatch` over `sock-qconsumer-<id>` and invokes the
/// consumer's `queue(batch)` handler via the `CONSUMER` service
/// binding (`Fetcher.queue()` RPC — the only workerd-internal way to
/// deliver a queue event; capnp :406 `queue @15 :ServiceDesignator`
/// covers producer bindings only, there is no consumer wire type).
fn emit_qconsumer_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let system = input
        .params
        .system_workers
        .iter()
        .find(|s| s.service_name == QCONSUMER_SYSTEM_SERVICE)
        .ok_or(ConfigError::ServiceReference("facades.qconsumer"))?;
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&qconsumer_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
    ));
    // T37b-r: `service_binding_extra_handlers` is MANDATORY here —
    // `Fetcher.queue()` throws "queue event not supported" without it
    // (workerd api/queue.h; miniflare sets the same flag on its queue
    // workers, miniflare index.js:107672). Emit-layer invariant, not
    // an operator choice — union into the configured flags, dedup'd.
    let mut flags: Vec<&str> = input
        .params
        .system_compat_flags
        .iter()
        .map(|f| f.as_str())
        .collect();
    if !flags.contains(&"service_binding_extra_handlers") {
        flags.push("service_binding_extra_handlers");
    }
    let flags = crate::compat_flags::flags_for_compat_date(flags, &input.params.system_compat_date);
    out.push_str(&format!(
        "      compatibilityFlags = [{}],\n",
        flags
            .iter()
            .map(|f| capnp_text(f))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    // Budgets come from the `facade-qconsumer` manifest entry — the
    // per-tenant instance inherits the same platform declaration as the
    // manifest-defined system workers.
    out.push_str(&limits_line(
        system.cpu_ms,
        system.memory_mb,
        system.sub_requests,
    ));
    let mut modules: Vec<&SystemModuleRef> = system.modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
    let main = system.main_module.as_str();
    modules.sort_by_key(|m| if m.name == main { 0 } else { 1 });
    out.push_str("      modules = [\n");
    for module in modules {
        let path = format!("{SYS_DIR_PREFIX}/{}", module.digest);
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: module.digest.clone(),
            kind: EmbedKind::SystemModule {
                service_name: QCONSUMER_SYSTEM_SERVICE.to_string(),
                module_name: module.name.clone(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(&module.name),
            module.module_type.capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");
    out.push_str("      bindings = [\n");
    out.push_str(&format!(
        "        (name = {}, service = (name = {})),\n",
        capnp_text(QCONSUMER_BINDING),
        capnp_text(&worker_service_name(&worker.worker_id)),
    ));
    out.push_str("      ],\n");
    // The facade is a pure RPC bridge — it never needs binding-backend
    // or network: deny-all outbound like every non-egress system worker.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}
