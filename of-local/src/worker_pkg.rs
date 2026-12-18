//! Worker-directory packing — `of.toml` metadata + module files →
//! pack-format JSON → [`VersionBundle::from_pack`]. The stored
//! document/digest are produced by the SAME of-config code path the
//! host verifies, and of-config's `ts_contract` test pins them
//! byte-for-byte against the TypeScript builder.
//!
//! ```toml
//! name = "edge-api"                # worker name (shared DNS-label rule)
//! mainModule = "main.js"
//! compatibilityDate = "2024-09-25"
//! compatibilityFlags = ["nodejs_compat"]
//!
//! [modules]                        # explicit type overrides:
//! "assets/logo.bin" = "data"       #   esModule|commonJs|text|json|data|wasm
//!
//! [vars]                           # plaintext bindings → vars.json
//! LOG_LEVEL = "info"               # var_ref = var:{name}:{vhash8}:{binding}
//!                                  # — values are part of VERSION identity (F2)
//!
//! [secrets]                        # binding name → secretRef (values
//! API_KEY = "api-key-ref"          #   via `of secret put`, never here)
//!
//! [bindings]                       # resource bindings
//! kv = { CACHE = "ns-1" }
//! r2 = { BUCKET = "my-bucket" }
//! pg = { DB = "db-01" }
//! hyperdrive = { DB = "my-db" }    # database_tenant -> ofpgcred:my-db
//! ratelimit = { LIMITER = { namespaceId = "1001", limit = 1500, period = 60 } }
//! service = { SVC = "other-worker" }   # by worker NAME → resolved to workerId
//! assets = { SITE = "<64-hex>" }
//!
//! hostnames = ["api.example.com"]
//! [[crons]]
//! scheduleId = "cron:edge-api:0"
//! expression = "*/15 * * * *"
//!
//! [quotas]
//! cpuMs = 50
//! memoryMb = 128
//! subrequests = 50
//! outboundConnections = 16
//! ```
//!
//! Module discovery is a recursive scan: `.js/.mjs`→esModule,
//! `.cjs`→commonJs, `.json`→json (canonicalized — safe-integer rule
//! applies exactly as the TypeScript side), `.txt`→text,
//! `.wasm`→wasm; anything else requires an explicit `[modules]`
//! entry or the deploy fails closed. `of.toml`, dotfiles and
//! `node_modules/` are skipped; symlinks are rejected.

/// Reserved main-module name for wrangler-shape assets-only workers
/// (config declares `[assets]` but no `main`). Cloudflare serves such
/// workers entirely from the assets infrastructure; of's assets-first
/// router falls back to the user worker on an asset miss, so the
/// synthesized module only ever runs for a terminal response — a plain
/// 404, matching the assets-only miss behavior. The module is final-form
/// JavaScript: it bypasses the bundler (there is no entry file to read).
pub(crate) const ASSETS_ONLY_MAIN: &str = "_of_assets_only.mjs";

/// Final-form module source for [`ASSETS_ONLY_MAIN`].
pub(crate) const ASSETS_ONLY_SOURCE: &str =
    "export default { fetch() { return new Response(null, { status: 404 }) } }\n";

pub(crate) mod bundle_files;
mod worker_toml_inputs;

use crate::module_path::{
    dot_file_path_allowed, dot_roots_for_main, under_dot_root, NEVER_SCANNED_DOT_DIRS,
};
use crate::LocalError;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use snapshot_protocol::compute_desired::{
    AssetsBinding, BindingDesired, BindingPermissions, CronDesired, DoBindingDesired,
    DoClassDesired, HyperdriveBinding, KvBinding, PgBinding, R2Binding, RatelimitBinding,
    RunWorkerFirst, SecretBinding, ServiceBinding, VarBinding, WorkerQuotas,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// One `rules[]` entry — `{type, globs, fallthrough?}`. `type` holds
/// the wrangler `ConfigModuleRuleType` spelling (`ESModule`, ...);
/// validated against the supported set at pack time (of.toml authors
/// it natively, wrangler sources arrive already normalized).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModuleRuleToml {
    #[serde(rename = "type")]
    pub(crate) ty: String,
    #[serde(default)]
    pub(crate) globs: Vec<String>,
    #[serde(default)]
    pub(crate) fallthrough: Option<bool>,
}

/// of.toml document (deny_unknown_fields — a typo must fail closed).
/// pub(crate) — `project_cfg` synthesizes this shape from wrangler
/// sources through the identical deserialize path.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerToml {
    pub(crate) name: String,
    pub(crate) main_module: String,
    pub(crate) compatibility_date: String,
    #[serde(default)]
    pub(crate) compatibility_flags: Vec<String>,
    /// Explicit `path → type` overrides/additions.
    #[serde(default)]
    pub(crate) modules: BTreeMap<String, String>,
    /// CF `rules` — ordered `{type, globs, fallthrough?}` module-typing
    /// rules (wrangler sources; native `of.toml` may declare the same
    /// shape). Evaluated per file before the extension table.
    #[serde(default)]
    pub(crate) module_rules: Vec<ModuleRuleToml>,
    /// CF `base_dir` — the directory rule globs are evaluated against
    /// (CF `moduleRoot`). Default = the `main` directory at pack time.
    #[serde(default)]
    pub(crate) base_dir: Option<String>,
    #[serde(default)]
    pub(crate) vars: BTreeMap<String, String>,
    /// Control-plane-only typed var sidecar populated by wrangler normalization.
    /// Native `of.toml` cannot author it (`skip_deserializing`); the legacy
    /// stringified `vars` map remains the standalone compatibility shape.
    #[serde(
        default,
        skip_deserializing,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub(crate) json_vars: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub(crate) secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) bindings: Option<BindingsToml>,
    #[serde(default)]
    pub(crate) hostnames: Vec<String>,
    /// Wrangler route-derived hostnames. Standalone serving merges them
    /// with `hostnames`/`customDomains`; control-plane deploy keeps the
    /// provenance so routes can require a pre-existing attachment instead
    /// of being auto-claimed.
    #[serde(default, skip_serializing)]
    pub(crate) route_hostnames: Vec<String>,
    /// Wrangler custom-domain routes. Standalone serving merges them into
    /// the same hostname set; control-plane deploy may auto-claim them.
    #[serde(default, skip_serializing)]
    pub(crate) custom_domains: Vec<String>,
    #[serde(default)]
    pub(crate) crons: Vec<CronDesired>,
    /// T37b: `[[queueConsumers]]` -- the queues this worker consumes (queue
    /// is a display name, queueId is derived at pack time as `of-q:{tenant}:{name}`).
    #[serde(default)]
    pub(crate) queue_consumers: Vec<QueueConsumerToml>,
    /// `[observability]` — normalized `{enabled, logsEnabled,
    /// invocationLogs, headSamplingRate}`; gates the platform
    /// `of-tail` collector and head sampling at render time.
    #[serde(default)]
    pub(crate) observability: Option<snapshot_protocol::compute_desired::ObservabilityDesired>,
    /// `streamingTailConsumers` — same `{service}`-by-name shape as
    /// `tailConsumers`, but the consumer receives TailStream events
    /// via `tailStream()` instead of batched `tail()` calls (CF
    /// `streaming_tail_consumers`; workerd `streamingTails`).
    #[serde(default)]
    pub(crate) streaming_tail_consumers: Vec<TailConsumerToml>,
    /// P3c-1: `durableObjectBindings` -- DO namespace bindings
    /// (same shape after normalizing wrangler `durable_objects.bindings[]`).
    #[serde(default)]
    pub(crate) durable_object_bindings: Vec<DoBindingToml>,
    /// P3c-1: `durableObjectMigrations` -- the shape after normalizing wrangler `[[migrations]]`
    /// ; at deploy time evaluated in order into the final class set.
    #[serde(default)]
    pub(crate) durable_object_migrations: Vec<DoMigrationToml>,
    /// `[[containers]]` -- strict digest-only container declarations.
    #[serde(default)]
    pub(crate) containers: Vec<ContainerToml>,
    /// W1: `[[workflows]]` -- same shape after normalization.
    #[serde(default)]
    pub(crate) workflows: Vec<WorkflowToml>,
    /// `[[tailConsumers]]` -- Tail Workers (same-tenant worker names)
    /// that receive this worker's invocation events.
    #[serde(default)]
    pub(crate) tail_consumers: Vec<TailConsumerToml>,
    #[serde(default)]
    pub(crate) quotas: Option<QuotasToml>,
    /// T21: `[assets]` directory declaration.
    #[serde(default)]
    pub(crate) assets: Option<AssetsToml>,
    /// CF `[dev]` — wrangler dev-server settings (`ip`/`port`/`host`),
    /// consumed by `of dev` for the loopback ingress; never part of
    /// the desired state (dev-tooling config, not runtime semantics).
    #[serde(default)]
    pub(crate) dev: Option<DevToml>,
    /// `[bundle]` — wrangler bundler semantics normalized: `main` +
    /// import graph compiled to a single esModule at gather time.
    /// `None` (native of.toml default) keeps the historical
    /// dir-scan module table; wrangler sources always carry it
    /// (`no_bundle = true` normalizes to `enabled: false`).
    #[serde(default)]
    pub(crate) bundle: Option<BundleToml>,
    /// Wrangler `keep_vars`: on control-plane deploy the plane merges vars
    /// per key and keeps remote-only vars. Standalone deploys ignore it and
    /// the wire upload omits it, so it never enters remote deploy bytes.
    #[serde(default, skip_serializing)]
    pub(crate) keep_vars: bool,
    /// Control-plane upload policy (`upload_source_maps` in wrangler
    /// spelling) — client-side only, never in the signed `meta` JSON.
    #[serde(default, skip_serializing)]
    pub(crate) upload_source_maps: Option<bool>,
}

/// `[bundle]` — the wrangler build-step knobs normalized. `enabled`
/// defaults true so a bare `[bundle]` opts a native project in.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BundleToml {
    /// `!no_bundle` — compile `main` + deps into one esModule.
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
    /// CF `find_additional_modules` — also ship every rule-matched
    /// file under `base_dir` as a module (default false when bundling;
    /// wrangler defaults it to `no_bundle`, which is our dir-scan path
    /// already — the scan includes everything).
    #[serde(default)]
    pub(crate) find_additional_modules: bool,
    /// CF `minify`.
    #[serde(default)]
    pub(crate) minify: Option<bool>,
    /// CF `keep_names` (esbuild keepNames; CF default true).
    #[serde(default)]
    pub(crate) keep_names: Option<bool>,
    /// CF `define` — build-time identifier replacement.
    #[serde(default)]
    pub(crate) define: std::collections::BTreeMap<String, String>,
    /// CF `jsx_factory` / `jsx_fragment` (esbuild jsxFactory/jsxFragment).
    #[serde(default)]
    pub(crate) jsx_factory: Option<String>,
    #[serde(default)]
    pub(crate) jsx_fragment: Option<String>,
    /// Wrangler module aliasing: exact specifier -> project-relative file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) alias: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

impl Default for BundleToml {
    fn default() -> Self {
        // Same default as serde — `enabled` is opt-out, not opt-in.
        Self {
            enabled: true,
            find_additional_modules: false,
            minify: None,
            keep_names: None,
            define: BTreeMap::new(),
            jsx_factory: None,
            jsx_fragment: None,
            alias: BTreeMap::new(),
        }
    }
}

/// `[dev]` — wrangler dev-server settings (`of dev` only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DevToml {
    /// Loopback ingress IP (`localhost` normalizes to 127.0.0.1).
    #[serde(default)]
    pub(crate) ip: Option<String>,
    /// Loopback ingress port.
    #[serde(default)]
    pub(crate) port: Option<u16>,
    /// Extra hostname registered for the dev session (CF `dev.host`).
    #[serde(default)]
    pub(crate) host: Option<String>,
}

/// CF `[[secrets_store_secrets]]` target: the account store and the
/// secret's name inside it — the binding is read-only (`get()`), as
/// on Cloudflare.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SecretsStoreToml {
    /// CF `store_id` (CF default `"default"` when unset).
    #[serde(default)]
    pub(crate) store_id: Option<String>,
    pub(crate) secret_name: String,
}

/// CF `[[send_email]]` restriction set (send-bindings): the
/// destination pin and the allowlists travel through signed desired
/// state; the provider enforces them at send time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SendEmailToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) destination_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allowed_destination_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allowed_sender_addresses: Vec<String>,
}

/// Deserialize the exact boolean `true` in the automatic-provisioning wire
/// shape. Rejecting `false` keeps it from becoming a third, meaningless state
/// in signed deployment input.
fn auto_provision_marker<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = bool::deserialize(deserializer)?;
    if value {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("autoProvision must be true"))
    }
}

/// `[bindings.kv|r2|d1]` target. Existing explicit targets keep the legacy
/// plain-string wire shape; a wrangler entry that omitted the resource
/// identifier instead carries the explicit automatic-provisioning marker.
/// The distinction matters because an explicit target equal to the binding
/// name must never be rewritten to the generated resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum ResourceTargetToml {
    Explicit(String),
    AutoProvision(AutoProvisionTargetToml),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AutoProvisionTargetToml {
    #[serde(deserialize_with = "auto_provision_marker")]
    auto_provision: bool,
}

impl ResourceTargetToml {
    pub(crate) fn auto_provision() -> Self {
        Self::AutoProvision(AutoProvisionTargetToml {
            auto_provision: true,
        })
    }

    pub(crate) fn explicit(&self) -> Option<&str> {
        match self {
            Self::Explicit(target) => Some(target),
            Self::AutoProvision(_) => None,
        }
    }

    /// Standalone has no resource manager to provision through. It keeps the
    /// historical local fallback for an omitted wrangler identifier: derive
    /// the local resource from the binding name itself.
    pub(crate) fn local_target<'a>(&'a self, binding: &'a str) -> &'a str {
        self.explicit().unwrap_or(binding)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BindingsToml {
    #[serde(default)]
    pub(crate) kv: BTreeMap<String, ResourceTargetToml>,
    #[serde(default)]
    pub(crate) r2: BTreeMap<String, ResourceTargetToml>,
    /// `name -> user-side database_id` (the server derives the real id at
    /// pack time), or the omission marker for automatic provisioning.
    #[serde(default)]
    pub(crate) d1: BTreeMap<String, ResourceTargetToml>,
    /// T37: queue producer bindings. The value is the user-side queue
    /// name (queueId is derived at pack time from
    /// `of-q:{tenant}:{name}` -- standalone has no control-plane
    /// provisioning), either as the legacy plain-string form or the
    /// `{ queue, deliveryDelaySeconds }` table form carrying a
    /// queue-level default send delay.
    #[serde(default)]
    pub(crate) queue: BTreeMap<String, QueueTargetToml>,
    /// K2: `name -> user-side stream name` (streamId derived at pack time
    /// from `of-k2:{tenant}:{name}` — first 32 hex chars of sha256).
    #[serde(default)]
    pub(crate) k2: BTreeMap<String, String>,
    /// `send_email` bindings: `name -> CF send-bindings restriction set`.
    #[serde(default)]
    pub(crate) send_email: BTreeMap<String, SendEmailToml>,
    /// CF `[[secrets_store_secrets]]`: `name -> {storeId, secretName}`;
    /// the value resolves from the tenant secret map under the derived
    /// `secrets-store:{store_id}:{secret_name}` ref at render.
    #[serde(default)]
    pub(crate) secrets_store: BTreeMap<String, SecretsStoreToml>,
    /// CF `[version_metadata]` — a single binding name (`env.<name>`
    /// serves `{id, tag, timestamp}` of the active version).
    #[serde(default)]
    pub(crate) version_metadata: Option<String>,
    #[serde(default)]
    pub(crate) pg: BTreeMap<String, String>,
    /// CF `[[mtls_certificates]]`: `binding name -> certificate_id`.
    /// Key material resolves provider-side from
    /// `secrets/mtls-certificates.json` — never in the bundle.
    #[serde(default)]
    pub(crate) mtls_certificates: BTreeMap<String, String>,
    /// `binding name -> of database tenant name`; credentials are resolved
    /// from the provider-side `ofpgcred:<database tenant>` entry.
    #[serde(default)]
    pub(crate) hyperdrive: BTreeMap<String, String>,
    /// Named fixed-window rate limiters.
    #[serde(default)]
    pub(crate) ratelimit: BTreeMap<String, RatelimitToml>,
    #[serde(default)]
    pub(crate) service: BTreeMap<String, ServiceTargetToml>,
    #[serde(default)]
    pub(crate) assets: BTreeMap<String, String>,
    /// Dynamic Workers loader bindings — binding names only; a loader
    /// points at no resource (the tenant supplies the code at runtime).
    #[serde(default)]
    pub(crate) worker_loaders: Vec<String>,
    /// CF `[[unsafe.bindings]] type="unsafe_eval"` — binding names only;
    /// each renders as workerd's native `unsafeEval` capability.
    #[serde(default)]
    pub(crate) unsafe_evals: Vec<String>,
    /// CF `[images]` — binding names only; transforms run in-worker on
    /// the vendored WASM engine via facade-images (no resource ref).
    #[serde(default)]
    pub(crate) images: Vec<String>,
    /// CF `[[vectorize]]` — `binding name -> {index_name, dimensions,
    /// metric}`; indexId is derived at pack time from
    /// `of-vx:{tenant}:{index_name}` (first 26 hex chars of sha256).
    #[serde(default)]
    pub(crate) vectorize: BTreeMap<String, VectorizeToml>,
    /// CF `[[flagship]]` — `binding name -> app_id` (the app record
    /// lives tenant-side: standalone resolves it in `flagship.json`,
    /// the platform in the Flagship app store).
    #[serde(default)]
    pub(crate) flagship: BTreeMap<String, String>,
    /// CF `[browser]` — binding names only; sessions are tenant-scoped
    /// and the engine is platform-pinned (facade-browser), so the
    /// binding points at no resource (images precedent).
    #[serde(default)]
    pub(crate) browser: Vec<String>,
    /// CF `[ai]` — binding names only; the upstream inference provider
    /// is operator-level cell configuration, so the binding points at
    /// no deploy-time resource (images precedent).
    #[serde(default)]
    pub(crate) ai: Vec<String>,
    /// CF `[[analytics_engine_datasets]]` — `binding name -> dataset`.
    /// The dataset is a logical namespace/path segment, not a provisioned
    /// resource id; control-plane deploy passes it through as the plane
    /// resourceId after charset validation.
    #[serde(default)]
    pub(crate) analytics_engine: BTreeMap<String, String>,
}

/// `[bindings].vectorize.<name>` normalized shape — mirrors CF
/// `[[vectorize]]` wrangler fields (snake_case kept for parity).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VectorizeToml {
    pub(crate) index_name: String,
    pub(crate) dimensions: u32,
    pub(crate) metric: String,
}

/// `[bindings].ratelimit.<name>` normalized shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RatelimitToml {
    pub(crate) namespace_id: String,
    pub(crate) limit: u64,
    pub(crate) period: u64,
}

/// `[bindings.queue]` value: either the legacy plain queue name or
/// `{ queue, deliveryDelaySeconds }`. The string form serializes exactly
/// as before, so existing packages keep their bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum QueueTargetToml {
    /// Legacy `NAME = "queue-name"`.
    Name(String),
    /// `NAME = { queue = "queue-name", deliveryDelaySeconds = 5 }`.
    Options(QueueOptionsToml),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QueueOptionsToml {
    /// User-side queue name (id derived at pack time).
    pub(crate) queue: String,
    /// Queue-level default send delay, 0..=86,400 seconds. Absent = no
    /// default (Cloudflare's own default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) delivery_delay_seconds: Option<u32>,
}

impl QueueTargetToml {
    pub(crate) fn queue(&self) -> &str {
        match self {
            Self::Name(name) => name,
            Self::Options(options) => &options.queue,
        }
    }

    pub(crate) fn delivery_delay_seconds(&self) -> Option<u32> {
        match self {
            Self::Name(_) => None,
            Self::Options(options) => options.delivery_delay_seconds,
        }
    }
}

/// `[bindings.service]` value: either the target worker name (default
/// entrypoint, the original wire shape) or a table with the target plus an
/// optional named `WorkerEntrypoint` export and/or `props` object. The
/// plain-string form serializes exactly as before, so existing packages
/// keep their bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum ServiceTargetToml {
    Worker(String),
    Named(NamedServiceTargetToml),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NamedServiceTargetToml {
    pub(crate) service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entrypoint: Option<String>,
    /// Cloudflare `services[].props` — a JSON object surfaced as
    /// `ctx.props` on the target entrypoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) props: Option<serde_json::Value>,
}

impl ServiceTargetToml {
    pub(crate) fn service(&self) -> &str {
        match self {
            Self::Worker(s) => s,
            Self::Named(n) => &n.service,
        }
    }

    pub(crate) fn entrypoint(&self) -> Option<&str> {
        match self {
            Self::Worker(_) => None,
            Self::Named(n) => n.entrypoint.as_deref(),
        }
    }

    pub(crate) fn props(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Worker(_) => None,
            Self::Named(n) => n.props.as_ref(),
        }
    }
}

/// T37b `[[queueConsumers]]`: fields aligned with wrangler `queues.consumers[]`
/// (snake->camel is normalized by project_cfg; numeric bounds are checked at pack time,
/// consistent with [`QueueConsumerDesired`] validation).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QueueConsumerToml {
    /// Queue display name (id derived at pack time).
    pub(crate) queue: String,
    /// Dead-letter queue display name.
    pub(crate) dead_letter_queue: Option<String>,
    /// 1..=100.
    pub(crate) max_batch_size: Option<u32>,
    /// Milliseconds, 0..=60_000 (normalized schema `maxBatchTimeoutMs`).
    pub(crate) max_batch_timeout_ms: Option<u32>,
    /// 0..=100.
    pub(crate) max_retries: Option<u32>,
    /// Seconds, 0..=86_400 (normalized `retryDelaySeconds`).
    pub(crate) retry_delay_seconds: Option<u32>,
    /// 1..=1000 (platform dispatch concurrency cap).
    pub(crate) max_concurrency: Option<u32>,
}

/// P3c-1 `durableObjectBindings[]` -- fields aligned with wrangler
/// `durable_objects.bindings[]` (`script_name` -> `scriptName`
/// normalization is done by project_cfg; the native of.toml uses camelCase directly).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DoBindingToml {
    /// The namespace stub handle on `env.<name>`.
    pub(crate) name: String,
    /// The JS class name exported by the target worker.
    pub(crate) class_name: String,
    /// wrangler `script_name` -- another worker name within the same tenant; omitted = this
    /// worker declares the class.
    pub(crate) script_name: Option<String>,
}

/// P3c-1 `durableObjectMigrations[]` -- the normalized shape of wrangler `[[migrations]]`.
/// Evaluated in array order: `newClasses`/`newSqliteClasses` declare,
/// `renamedClasses` inherit storage identity, `deletedClasses` remove.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DoMigrationToml {
    /// Human-readable tag (CF semantics -- identification only, not part of evaluation).
    pub(crate) tag: Option<String>,
    /// KV-backend class -- under localDisk the same storage as SQLite, `enableSql=false`.
    #[serde(default)]
    pub(crate) new_classes: Vec<String>,
    /// SQLite-backend class -- `enableSql=true`, exposes `storage.sql`.
    #[serde(default)]
    pub(crate) new_sqlite_classes: Vec<String>,
    /// `{from,to}` -- `to` inherits `from`'s uniqueKey (data retained).
    #[serde(default)]
    pub(crate) renamed_classes: Vec<DoRenameToml>,
    /// Remove the class declaration; the data directory is cleaned after the generation switch completes.
    #[serde(default)]
    pub(crate) deleted_classes: Vec<String>,
}

/// The `{from,to}` shape of P3c-1 `renamedClasses[]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DoRenameToml {
    /// Existing class name (declared by the current version or by an earlier migration step in this deploy).
    pub(crate) from: String,
    /// New class name -- inherits `from`'s uniqueKey and enableSql.
    pub(crate) to: String,
}

/// Strict deploy-time subset of wrangler `[[containers]]`. Image build,
/// rollout and mutable tags are intentionally not representable here: they
/// either fail closed during normalization or are unknown fields in the
/// native typed document. Default-policy static sizing is representable and
/// resolves to the signed explicit resource ceiling before publication.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ContainerToml {
    pub(crate) class_name: String,
    #[serde(default)]
    pub(crate) scheduling_policy: Option<String>,
    #[serde(default)]
    pub(crate) image: Option<String>,
    #[serde(default)]
    pub(crate) instance_type: Option<ContainerInstanceTypeToml>,
    #[serde(default)]
    pub(crate) max_instances: Option<u32>,
    #[serde(default)]
    pub(crate) images: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum ContainerInstanceTypeToml {
    Named(String),
    Custom(ContainerCustomInstanceToml),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ContainerCustomInstanceToml {
    pub(crate) vcpu: f64,
    pub(crate) memory_mib: u32,
    pub(crate) disk_mb: u32,
}

fn container_instance_ceiling(
    value: Option<&ContainerInstanceTypeToml>,
) -> Result<snapshot_protocol::compute_desired::ContainerInstanceDesired, LocalError> {
    use snapshot_protocol::compute_desired::ContainerInstanceDesired;
    let named = |vcpu_micros, memory_mib, disk_mb| ContainerInstanceDesired {
        vcpu_micros,
        memory_mib,
        disk_mb,
    };
    let resolved = match value {
        None => named(62_500, 256, 2_000),
        Some(ContainerInstanceTypeToml::Named(name)) => match name.as_str() {
            "lite" | "dev" => named(62_500, 256, 2_000),
            "basic" => named(250_000, 1_024, 4_000),
            "standard" | "standard-1" => named(500_000, 4_096, 8_000),
            "standard-2" => named(1_000_000, 6_144, 12_000),
            "standard-3" => named(2_000_000, 8_192, 16_000),
            "standard-4" => named(4_000_000, 12_288, 20_000),
            _ => return Err(LocalError::Worker("unknown container instance type")),
        },
        Some(ContainerInstanceTypeToml::Custom(custom)) => {
            let scaled = custom.vcpu * 1_000_000.0;
            let vcpu_micros = scaled.round();
            if !custom.vcpu.is_finite()
                || (scaled - vcpu_micros).abs() > 0.000001
                || !(62_500.0..=4_000_000.0).contains(&vcpu_micros)
                || !(256..=12_288).contains(&custom.memory_mib)
                || !(2_000..=20_000).contains(&custom.disk_mb)
            {
                return Err(LocalError::Worker(
                    "container instance type outside platform bounds",
                ));
            }
            ContainerInstanceDesired {
                vcpu_micros: vcpu_micros as u32,
                memory_mib: custom.memory_mib,
                disk_mb: custom.disk_mb,
            }
        }
    };
    if !resolved.valid() {
        return Err(LocalError::Worker("invalid container instance type"));
    }
    Ok(resolved)
}

/// W1 `[[workflows]]` -- fields aligned with wrangler (`class_name` ->
/// `className`, `script_name` -> `scriptName` normalization is done by
/// project_cfg). MVP: only classes of the same worker are allowed; when `script_name` points to another
/// worker, pack fails closed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WorkflowToml {
    /// Workflow name (`^[A-Za-z0-9_-]{1,64}$`), unique within the worker.
    pub(crate) name: String,
    /// `env.<binding>` binding name (JS identifier).
    pub(crate) binding: String,
    /// The `WorkflowEntrypoint` class name exported by the same worker.
    pub(crate) class_name: String,
    /// wrangler `script_name` -- only allowed to equal this worker's name (same-
    /// worker); pointing at another worker is rejected at pack (W1 scope restriction).
    pub(crate) script_name: Option<String>,
    /// `limits.steps` (1..=100_000).
    pub(crate) limits_steps: Option<u32>,
}

/// One `[[tailConsumers]]` entry (wrangler `tail_consumers`). The
/// `service` is a worker NAME in the same tenant; pack resolves it to
/// the stable worker id (fail closed when it does not exist).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TailConsumerToml {
    pub(crate) service: String,
}

/// Allowed `htmlHandling` values in an assets manifest. The first entry
/// is the default applied when the config omits the field. Shared by the
/// producer ([`scan_assets_dir`]), the plane pre-upload validator, and
/// the artifact verifier so the sets cannot drift apart.
pub(crate) const ALLOWED_HTML_HANDLING: [&str; 4] = [
    "auto-trailing-slash",
    "force-trailing-slash",
    "drop-trailing-slash",
    "none",
];

/// Allowed `notFoundHandling` values in an assets manifest. The first
/// entry is the default applied when the config omits the field. See
/// [`ALLOWED_HTML_HANDLING`] for why this set is shared.
pub(crate) const ALLOWED_NOT_FOUND_HANDLING: [&str; 3] =
    ["none", "404-page", "single-page-application"];

/// T21: `[assets]` — static-assets directory packed at deploy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AssetsToml {
    /// Directory relative to the worker dir (canonicalized inside).
    pub(crate) dir: String,
    /// Binding name (`env.<name>.fetch()`) — defaults to `ASSETS`.
    #[serde(default = "default_assets_binding")]
    pub(crate) binding: String,
    /// Cloudflare's `html_handling`: `auto-trailing-slash` |
    /// `force-trailing-slash` | `drop-trailing-slash` | `none`.
    #[serde(default)]
    pub(crate) html_handling: Option<String>,
    /// `none` | `404-page` | `single-page-application`.
    #[serde(default)]
    pub(crate) not_found_handling: Option<String>,
    /// T31c: opt into Cloudflare assets-first routing. `of.toml`
    /// native default is `false` — worker-first, assets reachable only
    /// via `env.<binding>.fetch()` — preserving the behavior every
    /// pre-T31c standalone deployment was built and tested against.
    /// Set `assetsFirst = true` for the Cloudflare default.
    #[serde(default)]
    pub(crate) assets_first: bool,
    /// T31c: `run_worker_first` — `true`/array-of-globs overrides per
    /// Cloudflare semantics; `!`-prefixed rules route assets-first.
    #[serde(default)]
    pub(crate) run_worker_first: Option<RunWorkerFirstToml>,
    /// `assets.base_path` (Wrangler 4.148+) — public URL prefix the
    /// manifest is mounted under. Normalized to canonical `/` or
    /// `"/seg/…/"` by `normalize_base_path` at pack time.
    #[serde(default)]
    pub(crate) base_path: Option<String>,
}

/// T31c: `runWorkerFirst` value on `[assets]` — Wrangler wire shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum RunWorkerFirstToml {
    /// `runWorkerFirst = <bool>`.
    Bool(bool),
    /// `runWorkerFirst = ["/path", "!/asset-path", …]`.
    Rules(Vec<String>),
}

fn default_assets_binding() -> String {
    "ASSETS".into()
}

/// `[quotas]` — per-worker resource limits. Every field is optional and
/// defaults to the platform default, so a partial declaration is
/// normalized instead of rejected; `WorkerQuotas::platform_default()` is the single
/// source of truth shared with `of-config` (a default that disagreed
/// would silently become an enforced limit).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuotasToml {
    #[serde(default = "default_cpu_ms")]
    pub(crate) cpu_ms: u32,
    #[serde(default = "default_memory_mb")]
    pub(crate) memory_mb: u32,
    #[serde(default = "default_subrequests")]
    pub(crate) subrequests: u32,
    #[serde(default = "default_outbound_connections")]
    pub(crate) outbound_connections: u32,
}

fn default_cpu_ms() -> u32 {
    WorkerQuotas::platform_default().cpu_ms
}
fn default_memory_mb() -> u32 {
    WorkerQuotas::platform_default().memory_mb
}
fn default_subrequests() -> u32 {
    WorkerQuotas::platform_default().subrequests
}
fn default_outbound_connections() -> u32 {
    WorkerQuotas::platform_default().outbound_connections
}

/// P3c-1: DO packing context -- the deploy key (uniqueKey HMAC derivation) and
/// the class set of the currently active version (source of the `renamed_classes` lineage).
/// `None` => any DO declaration is rejected (`pack`/`pack_with_resolver` have no
/// key/state context, so the produced uniqueKey cannot be proven server-derived).
pub struct DoPackCtx<'a> {
    /// uniqueKey derivation key (standalone: the signing seed; control plane: the snapshot
    /// signing key material). Used only as an HMAC key, never persisted or sent out.
    pub pepper: [u8; 32],
    /// The class set declared by the currently active version (source for resolving rename `from`).
    pub prior_classes: &'a [DoClassDesired],
    /// Storage keys already retired by explicit `deleted_classes` in
    /// earlier deploys of this worker (the persisted tombstone set).
    /// A re-added class name must never re-mint one of these keys --
    /// that would resurrect the deleted class's data directory.
    pub deleted_unique_keys: &'a [String],
}

/// Caller-side augmentations applied on top of of.toml (API surface —
/// e.g. service bindings resolved against live state).
#[derive(Clone, Debug, Default)]
pub struct DeployOverrides {
    /// Override `of.toml` `name` (rare — for programmatic deploys).
    pub name: Option<String>,
    /// Select a named Wrangler environment (`of.toml` has no env blocks).
    pub env_name: Option<String>,
    /// Extra desired bindings appended after of.toml's.
    pub bindings: Vec<BindingDesired>,
    /// Extra hostnames.
    pub hostnames: Vec<String>,
    /// Non-secret var overrides merged into `[vars]` (`--var`,
    /// `.dev.vars` undeclared keys) — same-name config entries lose.
    /// Secret values must NEVER be passed here; they go through
    /// `put_secret` + `[secrets]` refs.
    pub vars: BTreeMap<String, String>,
    /// CF `--tag` (`wrangler deploy`/`versions upload`) — the version's
    /// user label, surfaced via the `versionMetadata` binding's `tag`.
    /// `None`/empty = untagged (CF default).
    pub tag: Option<String>,
    /// `of deploy --preview`: evaluates a `cloudflare.config.*` with
    /// `isPreview = true` (the helper's `--preview` flag). A production
    /// deploy always leaves this `false`, so a config's preview branch is
    /// unreachable from a normal deploy. Ignored by `of.toml`/wrangler
    /// files, which have no preview branch.
    pub is_preview: bool,
    /// `of deploy --config-sandbox=…`: where a `cloudflare.config.*` is
    /// evaluated. `Node` is the historical (default) loader child; `Worker`
    /// evaluates it in a workerd dynamic worker. Ignored by `of.toml` and
    /// wrangler files.
    pub config_sandbox: crate::project_cfg::ConfigSandbox,
    /// `of dev`: load the config with the local-dev profile — bindings
    /// with no local implementation (`[ai]`, Analytics Engine) are left
    /// out instead of failing the deploy. Never set for a real deploy.
    pub local_dev: bool,
}

/// Fully packed worker ready for state application.
pub struct PackedWorker {
    /// Worker name.
    pub name: String,
    /// Bundle digest (content identity).
    pub digest: String,
    /// Stored bundle document bytes (`objects/<digest>`).
    pub stored_document: Vec<u8>,
    /// compat values for the version record.
    pub compatibility_date: String,
    /// compat flags.
    pub compatibility_flags: Vec<String>,
    /// Desired bindings (var/secret/resource).
    pub bindings: Vec<BindingDesired>,
    /// `varRef → value` entries for THIS version — stored on the
    /// version record and projected into `vars.json` as a union
    /// (content-hash-scoped refs keep versions disjoint, F2).
    pub var_values: BTreeMap<String, String>,
    /// Desired crons.
    pub crons: Vec<CronDesired>,
    /// T37b: desired queue consumers (queueId already resolved).
    pub queue_consumers: Vec<snapshot_protocol::compute_desired::QueueConsumerDesired>,
    /// `[observability]` — version-scoped like `tail_consumers`:
    /// rollback restores the earlier collection gates.
    pub observability: Option<snapshot_protocol::compute_desired::ObservabilityDesired>,
    /// Desired streaming tail consumers — same resolution rule as
    /// `tail_consumers`, rendered to `streamingTails` instead of `tails`.
    pub streaming_tail_consumers: Vec<snapshot_protocol::compute_desired::TailConsumerDesired>,
    /// P3c-1: DO class declarations -- the result of evaluating migrations, `uniqueKey`
    /// already derived by HMAC with the deploy key, rename lineage resolved.
    pub durable_object_classes: Vec<DoClassDesired>,
    /// `uniqueKey`s retired by `deleted_classes` during this pack's
    /// migration fold (in deletion order, deduplicated; only keys a
    /// prior active version actually served -- fold-phantom keys are
    /// burnt for this pack but never recorded). State records them as
    /// signed deletion tombstones so the host purges exactly those
    /// storage directories; projection suppresses a tombstone whose
    /// key the new version still declares (rename lineage).
    pub deleted_do_unique_keys: Vec<String>,
    /// Version-scoped container declarations, already resolved to immutable
    /// digest-pinned signed-wire form.
    pub containers: Vec<snapshot_protocol::compute_desired::ContainerDesired>,
    /// W1: workflow declarations -- `uniqueKey` already derived by HMAC with the deploy key
    /// (`of-wf:` domain), the same-worker restriction and name/binding validation have passed.
    pub workflows: Vec<snapshot_protocol::compute_desired::WorkflowDesired>,
    /// Tail Workers this version forwards invocation events to. The
    /// declared service name is resolved to a same-tenant worker id at
    /// pack time; a miss fails closed.
    pub tail_consumers: Vec<snapshot_protocol::compute_desired::TailConsumerDesired>,
    /// Declared hostnames (replaces state list when non-empty).
    pub hostnames: Vec<String>,
    /// Quotas.
    pub quotas: WorkerQuotas,
    /// Deterministic first-deploy worker id material.
    pub first_deploy_id: String,
    /// T21: assets to materialize into the local asset store before
    /// the publish commits (`None` when no `[assets]` dir declared).
    pub pending_assets: Option<PendingAssets>,
    /// Flagship app definitions the deploy carries — merged into the
    /// tenant's `state.flagship_apps` at commit (file-provided apps
    /// overwrite same-id entries; apps bound but undefined get an
    /// empty `{"flags":{}}` config so every binding resolves).
    pub flagship_apps: Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>,
    /// CF `--tag` — the deployed version's user label (stored on the
    /// version record; `""` = untagged). Part of version identity: the
    /// `versionMetadata` binding exposes it, so a tag change is a
    /// behavioral change.
    pub tag: String,
}

/// T21: assets scanned at pack time — the deploy writes objects +
/// manifest through `AssetStore::put_*_verified`, so a digest that
/// does not match the bytes can never be committed.
pub struct PendingAssets {
    /// Canonical manifest JSON bytes.
    pub manifest_bytes: Vec<u8>,
    /// sha256 of `manifest_bytes` (the binding's manifestDigest).
    pub manifest_digest: String,
    /// `(sha256, bytes)` per file — written under `objects/<sha256>`.
    pub objects: Vec<(String, Vec<u8>)>,
}

/// Per-manifest asset caps.
///
/// The file count and per-file size follow Cloudflare Workers' documented
/// limits (20,000 files on the free plan, 100,000 paid; 25 MiB per file).
/// We default to the conservative free-plan count. Cloudflare documents no
/// total-size limit; the total here is a local memory/disk guard for the
/// packer (the bundle is materialized in memory), overridable for large
/// sites through the environment variables below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AssetLimits {
    max_files: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
}

impl Default for AssetLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_bytes: 25 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
        }
    }
}

fn env_limit(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|v| *v != 0)
        .unwrap_or(default)
}

/// Caps for this process. Read once; invalid or zero values fall back to the
/// default for that dimension (a typo must not disable a guard).
fn asset_limits() -> AssetLimits {
    static LIMITS: std::sync::OnceLock<AssetLimits> = std::sync::OnceLock::new();
    *LIMITS.get_or_init(|| {
        let defaults = AssetLimits::default();
        AssetLimits {
            max_files: env_limit("OF_ASSET_MAX_FILES", defaults.max_files as u64) as usize,
            max_file_bytes: env_limit("OF_ASSET_MAX_FILE_BYTES", defaults.max_file_bytes),
            max_total_bytes: env_limit("OF_ASSET_MAX_TOTAL_BYTES", defaults.max_total_bytes),
        }
    })
}

/// Extension→MIME whitelist (mirrors the platform table; unknown
/// extensions map to `application/octet-stream` — never client input).
pub fn mime_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" | "map" => "application/json",
        "txt" => "text/plain",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "csv" => "text/csv",
        "md" => "text/markdown",
        _ => "application/octet-stream",
    }
}

/// Scan `assets_dir` → `(request path, bytes)` entries. Paths are
/// forward-slash `/`-prefixed request paths; `..`/absolute/backslash/
/// NUL names are impossible under `read_dir`, but symlinks and
/// over-cap inputs are still rejected. Manifest construction lives
/// in [`assets_from_entries`] so the upload path shares it.
///
/// Hidden directories (`.git`, `.of`, `.env`-style trees) are never
/// published: the configured root must not resolve through one unless
/// `main` already opened that same framework build root via
/// [`dot_roots`], and nested dot-directories are skipped exactly like
/// [`scan_dir`] skips them for modules. Publishing `.git`/`.of` would
/// expose repository history and local deploy keys
/// (`.of/keys/signing.seed`).
fn scan_assets_dir(
    worker_dir: &Path,
    assets: &AssetsToml,
    dot_roots: &[String],
) -> Result<PendingAssets, LocalError> {
    let dir = worker_dir
        .join(&assets.dir)
        .canonicalize()
        .map_err(|_| LocalError::Worker("assets dir missing"))?;
    let base = worker_dir
        .canonicalize()
        .map_err(|_| LocalError::Worker("worker dir"))?;
    if !dir.is_dir() || !dir.starts_with(&base) {
        return Err(LocalError::Worker("assets dir escapes worker dir"));
    }
    // The root itself may be a dot-directory only when it is the same
    // framework build root `main` lives under (Nitro `.output`,
    // OpenNext `.open-next`). `.git`, `.of` and any unrelated hidden
    // directory are refused before a single file is read.
    let root_rel = dir
        .strip_prefix(&base)
        .map_err(|_| LocalError::Worker("assets dir escapes worker dir"))?;
    let root_rel = root_rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if !assets_root_allowed(&root_rel, dot_roots) {
        return Err(LocalError::Worker("assets dir hidden"));
    }
    let valid_handling = |v: &Option<String>, allowed: &[&str]| -> Result<String, LocalError> {
        match v.as_deref() {
            None => Ok(allowed[0].to_string()),
            Some(v) if allowed.contains(&v) => Ok(v.to_string()),
            Some(_) => Err(LocalError::Worker("assets handling")),
        }
    };
    let html_handling = valid_handling(&assets.html_handling, &ALLOWED_HTML_HANDLING)?;
    let not_found = valid_handling(&assets.not_found_handling, &ALLOWED_NOT_FOUND_HANDLING)?;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|_| LocalError::Worker("assets read"))? {
            let entry = entry.map_err(|_| LocalError::Worker("assets read"))?;
            let ft = entry
                .file_type()
                .map_err(|_| LocalError::Worker("assets stat"))?;
            if ft.is_symlink() {
                return Err(LocalError::Worker("assets symlink rejected"));
            }
            let name = entry.file_name();
            let hidden = name.to_string_lossy().starts_with('.');
            if ft.is_dir() {
                // Dot-directories (`.git`, `.of`, `.cache`, ...) are
                // never published; recurse only into visible ones,
                // exactly as the module scan does. `.well-known`
                // (RFC 8615) is the one exception: it exists to be
                // served publicly (ACME challenges, security.txt,
                // apple-app-site-association, assetlinks.json).
                if !hidden || name == PUBLIC_DOT_ASSET_DIR {
                    stack.push(entry.path());
                }
                continue;
            }
            if hidden {
                continue; // dotfiles skipped, same as module scan
            }
            let entry_path = entry.path();
            let rel = entry_path
                .strip_prefix(&dir)
                .map_err(|_| LocalError::Worker("assets path"))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let req_path = format!("/{rel_str}");
            let bytes =
                std::fs::read(&entry_path).map_err(|_| LocalError::Worker("assets read"))?;
            validate_config_asset(&req_path, &bytes)?;
            entries.push((req_path, bytes));
        }
    }
    assets_from_entries(entries, &html_handling, &not_found)
}

/// Validate an asset configuration file (`/_headers`, `/_redirects`,
/// `/_routes.json`) before it is published. The provider reads these
/// with a smaller cap than ordinary assets and fails closed at request
/// time, and the facade forwards `_headers` names under a bounded list
/// — so an accepted deployment must not ship a file that can 503 every
/// asset request, silently drop configured headers, or leave routing
/// unable to decide whether the Worker runs.
fn validate_config_asset(path: &str, bytes: &[u8]) -> Result<(), LocalError> {
    let result = match path {
        "/_headers" => of_provider::assets_headers::validate_file(bytes),
        "/_redirects" => of_provider::assets_redirects::validate_file(bytes),
        "/_routes.json" => of_provider::assets_routes::validate_file(bytes),
        _ => Ok(()),
    };
    result.map_err(|e| LocalError::WorkerOwned(format!("{path}: {e}")))
}

/// Build the canonical manifest + digest-keyed objects from
/// `(request path, bytes)` entries — shared by the directory scan
/// and any future in-memory source. All caps apply here.
fn assets_from_entries(
    entries: Vec<(String, Vec<u8>)>,
    html_handling: &str,
    not_found: &str,
) -> Result<PendingAssets, LocalError> {
    let limits = asset_limits();
    let mut files: Vec<(String, String, u64, String, Vec<u8>)> = Vec::new();
    let mut total: u64 = 0;
    for (req_path, bytes) in entries {
        let size = bytes.len() as u64;
        if size > limits.max_file_bytes {
            return Err(LocalError::Worker("asset file too large"));
        }
        total += size;
        if total > limits.max_total_bytes {
            return Err(LocalError::Worker("assets total too large"));
        }
        if files.len() >= limits.max_files {
            return Err(LocalError::Worker("too many asset files"));
        }
        let digest = hex::encode(sha2::Sha256::digest(&bytes));
        let rel_str = req_path.trim_start_matches('/');
        let mime = mime_for_path(rel_str).to_string();
        files.push((req_path, digest, size, mime, bytes));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let file_entries: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, sha, size, mime, _)| {
            serde_json::json!({
                "mime": mime,
                "path": path,
                "sha256": sha,
                "size": size,
            })
        })
        .collect();
    let manifest = serde_json::json!({
        "files": file_entries,
        "htmlHandling": html_handling,
        "notFoundHandling": not_found,
        "schemaVersion": 1,
    });
    // Canonical JSON: serde_json emits object keys in insertion order
    // for Map (BTreeMap-backed by default feature `preserve_order`
    // off → keys sorted). Keys above are alphabetically ordered to
    // keep the digest stable across implementations.
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|_| LocalError::Worker("assets manifest"))?;
    let manifest_digest = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    Ok(PendingAssets {
        manifest_bytes,
        manifest_digest,
        objects: files.into_iter().map(|(_, d, _, _, b)| (d, b)).collect(),
    })
}

const MAX_WORKER_DIR_BYTES: u64 = 96 * 1024 * 1024;

/// Pack `worker_dir`. `resolve_worker` maps a worker NAME (service
/// binding target) to a workerId — standalone names are unique, so a
/// name miss fails closed rather than guessing.
pub fn pack(
    worker_dir: &Path,
    overrides: &DeployOverrides,
    tenant_id: &str,
) -> Result<PackedWorker, LocalError> {
    pack_inner(worker_dir, overrides, tenant_id, &|_| None, None)
}

/// Same as [`pack`] with a name→workerId resolver for `service`
/// bindings (standalone workers are looked up in state).
pub fn pack_with_resolver(
    worker_dir: &Path,
    overrides: &DeployOverrides,
    tenant_id: &str,
    resolve_worker: &dyn Fn(&str) -> Option<String>,
) -> Result<PackedWorker, LocalError> {
    pack_inner(worker_dir, overrides, tenant_id, resolve_worker, None)
}

/// Deterministic standalone worker id for `name`: `w_` + the first 16
/// hex chars of `sha256(name)`. Stable across deploys and across a
/// delete + re-create, so per-worker state (DO tombstones) can be
/// looked up by name even when no worker record exists.
pub fn worker_id_for_name(name: &str) -> String {
    let id_material = hex::encode(sha2::Sha256::digest(name.as_bytes()));
    format!("w_{}", &id_material[..16])
}

pub(crate) fn hyperdrive_binding_identity(
    tenant_id: &str,
    worker_id: &str,
    binding: &str,
) -> (String, String) {
    let binding_id = format!("ofhd:{tenant_id}:{worker_id}:{binding}");
    let digest = hex::encode(sha2::Sha256::digest(binding_id.as_bytes()));
    (
        binding_id,
        format!("hd{}.hyperdrive.of.internal", &digest[..24]),
    )
}

/// [`pack_with_resolver`] + DO context -- the deploy entry point (the only caller that can supply
/// keys/state for uniqueKey derivation and rename lineage).
pub fn pack_with_ctx(
    worker_dir: &Path,
    overrides: &DeployOverrides,
    tenant_id: &str,
    resolve_worker: &dyn Fn(&str) -> Option<String>,
    do_ctx: Option<&DoPackCtx<'_>>,
) -> Result<PackedWorker, LocalError> {
    pack_inner(worker_dir, overrides, tenant_id, resolve_worker, do_ctx)
}

fn pack_inner(
    worker_dir: &Path,
    overrides: &DeployOverrides,
    tenant_id: &str,
    resolve_worker: &dyn Fn(&str) -> Option<String>,
    do_ctx: Option<&DoPackCtx<'_>>,
) -> Result<PackedWorker, LocalError> {
    assemble(
        gather_dir_with(
            worker_dir,
            overrides.env_name.as_deref(),
            overrides.is_preview,
            overrides.config_sandbox,
            overrides.local_dev,
        )?,
        overrides,
        tenant_id,
        resolve_worker,
        do_ctx,
    )
}

/// The content a pack consumes — collected from a local worker
/// directory or decoded from a remote-deploy upload. `assemble` runs
/// the identical validation either way: a remote deploy cannot
/// smuggle module bytes, asset digests, or meta fields that a local
/// one could not produce.
pub struct Gathered {
    /// Worker meta (of.toml shape — `project_cfg` normalizes the
    /// wrangler family into this same structure client-side).
    pub meta: WorkerToml,
    /// `/`-separated rel path → file bytes for module candidates.
    /// `[assets] dir` contents and scan exclusions (dotfiles,
    /// `node_modules`, config basenames) are never here.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Paths the directory scan skipped — informational (the
    /// `--dry-run` summary); always empty for uploads.
    pub skipped: Vec<String>,
    /// `[assets] dir` packed content (None when undeclared).
    pub pending_assets: Option<PendingAssets>,
    /// `flagship.json` — the standalone flag store (CF's local flag
    /// store analog): validated `FlagshipAppDesired`s, `None` when the
    /// project ships no file.
    pub flagship_apps: Option<Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>>,
    /// Hidden source-map v3 JSON for the bundled entry module —
    /// control-plane upload metadata, never in the signed bundle.
    pub source_map: Option<String>,
}

/// Collect `worker_dir` into a [`Gathered`]: meta normalization,
/// self-contained-file scan (symlinks rejected), module-byte cap
/// (pre-read), and the `[assets] dir` scan. Type assignment and
/// everything downstream live in [`assemble`] — the single
/// validation path shared by `of deploy --root` and remote uploads.
pub fn gather_dir(worker_dir: &Path) -> Result<Gathered, LocalError> {
    gather_dir_for_env(worker_dir, None)
}

/// [`gather_dir`] with a named Wrangler environment selected before
/// module and asset discovery.
pub fn gather_dir_for_env(
    worker_dir: &Path,
    env_name: Option<&str>,
) -> Result<Gathered, LocalError> {
    gather_dir_for_env_preview(worker_dir, env_name, false)
}

/// [`gather_dir_for_env`] plus the `isPreview` branch. Only a
/// `cloudflare.config.*` evaluation observes `is_preview`; `of.toml` and
/// wrangler files ignore it.
pub fn gather_dir_for_env_preview(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
) -> Result<Gathered, LocalError> {
    gather_dir_for_env_preview_sandbox(
        worker_dir,
        env_name,
        is_preview,
        crate::project_cfg::ConfigSandbox::Node,
    )
}

/// [`gather_dir_for_env_preview`] plus the config-evaluation sandbox.
pub fn gather_dir_for_env_preview_sandbox(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: crate::project_cfg::ConfigSandbox,
) -> Result<Gathered, LocalError> {
    gather_dir_with(worker_dir, env_name, is_preview, sandbox, false)
}

/// [`gather_dir_for_env_preview_sandbox`] plus the `of dev` config
/// profile (see [`DeployOverrides::local_dev`]).
fn gather_dir_with(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: crate::project_cfg::ConfigSandbox,
    local_dev: bool,
) -> Result<Gathered, LocalError> {
    // T31/C4: `of.toml` keeps precedence; otherwise the wrangler family
    // (json > jsonc > toml) normalizes into the same meta shape.
    let mut dev_skipped = Vec::new();
    let (meta, _meta_source) = crate::project_cfg::load_worker_meta_with(
        worker_dir,
        env_name,
        is_preview,
        sandbox,
        local_dev.then_some(&mut dev_skipped),
    )?;
    let mut files = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut total: u64 = 0;
    // `[assets] dir` is content-addressed asset data, not worker
    // modules — exclude it from the module scan (an .html file there
    // must not fail "module type").
    // Canonicalize the worker dir ONCE up front — under a symlinked
    // tempdir (`/var` → `/private/var`) the canonical assets root and
    // the raw `worker_dir` disagree, which used to drop the exclusion.
    let worker_canonical = worker_dir
        .canonicalize()
        .unwrap_or_else(|_| worker_dir.to_path_buf());
    let assets_rel = meta
        .assets
        .as_ref()
        .map(|a| {
            worker_dir
                .join(&a.dir)
                .canonicalize()
                .ok()
                .filter(|p| p.starts_with(&worker_canonical))
        })
        .flatten();
    let main_rel = meta.main_module.clone();
    let dot_roots = dot_roots(&meta);
    scan_dir(
        worker_dir,
        worker_dir,
        &dot_roots,
        &mut |rel, path| {
            if let Some(root) = &assets_rel {
                let canon = path
                    .canonicalize()
                    .unwrap_or_else(|_| worker_canonical.join(rel));
                // The entry itself is never "just an asset": framework
                // adapters (astro `@astrojs/cloudflare`) legitimately
                // place the worker inside the assets tree —
                // `main = dist/_worker.js/index.js` with
                // `assets.directory = dist` — so the exact entry path
                // is exempt from the exclusion. Everything else under
                // the assets root still scans as assets only.
                if canon.starts_with(root) && rel != main_rel {
                    return Ok(());
                }
            }
            total += std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            if total > MAX_WORKER_DIR_BYTES {
                return Err(LocalError::Worker("dir size"));
            }
            let bytes = std::fs::read(path).map_err(|_| LocalError::Worker("read"))?;
            files.insert(rel.to_string(), bytes);
            Ok(())
        },
        &mut |rel| skipped.push(rel.to_string()),
    )?;
    // Wrangler bundler semantics: `main` + its import graph compile
    // to ONE esModule; rule-typed imports stay external wire modules;
    // `find_additional_modules` adds the rest of the rule-matched
    // tree. Bundling is ON for wrangler-sourced meta unless a
    // `bundle` doc flips it off (`no_bundle`); native of.toml stays
    // unbundled unless it opts in via `[bundle]`. Everything else the
    // scan collected is bundler input, not a module — reported via
    // `skipped`.
    let mut meta = meta;
    let mut files = files;
    let mut source_map = None;
    let bundle_on = meta.bundle.as_ref().map(|b| b.enabled).unwrap_or(matches!(
        _meta_source,
        crate::project_cfg::MetaSource::Wrangler(_)
    ));
    crate::worker_pkg::bundle_files::ensure_alias_bundling(meta.bundle.as_ref())?;
    // Local-development log remapping is out of scope, so `of dev` does
    // not pay the generation cost; deploy paths emit unless opted out.
    let emit_source_map = !local_dev && meta.upload_source_maps != Some(false);
    if bundle_on {
        (files, source_map) =
            gather_bundled(worker_dir, &mut meta, files, &mut skipped, emit_source_map)?;
    }
    let pending_assets = match &meta.assets {
        Some(decl) => Some(scan_assets_dir(worker_dir, decl, &dot_roots)?),
        None => None,
    };
    Ok(Gathered {
        meta,
        files,
        skipped,
        pending_assets,
        flagship_apps: gather_flagship_apps(worker_dir)?,
        source_map,
    })
}

/// Bundle-mode gather result: module table + optional entry source map.
type BundledGather = (BTreeMap<String, Vec<u8>>, Option<String>);

/// Bundle mode: compile `main` with rolldown (wrangler esbuild
/// semantics), then rebuild the module set = `{main: bundled ESM}` +
/// external rule-typed files + `find_additional_modules` extras.
/// Scanned leftovers are bundler inputs — moved to `skipped`.
fn gather_bundled(
    worker_dir: &Path,
    meta: &mut WorkerToml,
    mut scanned: BTreeMap<String, Vec<u8>>,
    skipped: &mut Vec<String>,
    emit_source_map: bool,
) -> Result<BundledGather, LocalError> {
    let b = meta.bundle.clone().unwrap_or_default();
    // Same rule table `build_pack_json` evaluates — globs see paths
    // relative to `module_root` (`base_dir` ?? `main` dir).
    let rules = effective_module_rules(&meta.module_rules)?;
    let root = module_root(meta)?;
    let root_prefix = if root.is_empty() {
        String::new()
    } else {
        format!("{root}/")
    };
    let dot_roots = dot_roots(meta);
    let alias =
        crate::worker_pkg::bundle_files::resolve_bundle_aliases(worker_dir, &b.alias, &dot_roots)?;
    let rule_globs: Vec<String> = rules
        .iter()
        .flat_map(|(_, globs)| globs.iter().cloned())
        .collect();
    let rule_prefix_c = root_prefix.clone();
    let is_rule: std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync> =
        std::sync::Arc::new(move |rel: &str| {
            // Scan-side additional modules stay strictly below the
            // module root (CF `find_additional_modules` traverses
            // `base_dir` only) — imported files escaping the root are
            // the bundler's externals concern, not this scan's.
            rel.strip_prefix(&rule_prefix_c).is_some_and(|eval| {
                rules
                    .iter()
                    .any(|(_, globs)| globs.iter().any(|g| glob_match(g, eval)))
            })
        });
    let main = meta.main_module.clone();
    if main == ASSETS_ONLY_MAIN {
        // Assets-only worker: there is no entry file to bundle — inject
        // the synthesized terminal-404 module directly. Anything else in
        // the scan is unreachable user error, but harmless to carry.
        let mut out = BTreeMap::new();
        out.insert(main, ASSETS_ONLY_SOURCE.as_bytes().to_vec());
        return Ok((out, None));
    }
    if !scanned.contains_key(&main) {
        return Err(LocalError::Worker("main"));
    }
    let main_dir = main
        .rfind('/')
        .map(|i| main[..i].to_string())
        .unwrap_or_default();
    // Remapping targets minified stacks: an unminified bundle stays
    // readable, so a map would only upload original source text.
    let emit_entry_source_map = emit_source_map && b.minify == Some(true);
    let bundled = crate::bundle::bundle_sync(
        worker_dir.to_path_buf(),
        main.clone(),
        main_dir,
        rule_globs,
        root_prefix,
        crate::bundle::BundleOpts {
            minify: b.minify,
            keep_names: b.keep_names,
            define: b.define,
            jsx_factory: b.jsx_factory,
            jsx_fragment: b.jsx_fragment,
            nodejs_compat: meta
                .compatibility_flags
                .iter()
                .any(|f| f == "nodejs_compat"),
            compatibility_date: meta.compatibility_date.clone(),
            compatibility_flags: meta.compatibility_flags.clone(),
            alias,
            source_map: emit_entry_source_map,
        },
    )?;
    let mut out = BTreeMap::new();
    out.insert(main.clone(), bundled.main_source.into_bytes());
    // Code-split chunks ride along as sibling esModules — dynamic
    // `import()` stays lazy, same shape wrangler's multi-file upload.
    for (name, code) in bundled.chunks {
        if out.insert(name.clone(), code.into_bytes()).is_some() {
            return Err(LocalError::Worker("module name collision"));
        }
        meta.modules.insert(name, "esModule".into());
    }
    for (name, rel) in bundled.externals {
        let bytes = match scanned.remove(&rel) {
            Some(b) => b,
            // External resolved inside a scan-excluded tree
            // (`node_modules/`) — reject symlinks and paths escaping worker_dir.
            None => crate::worker_pkg::bundle_files::read_confined_external(
                worker_dir, &rel, &dot_roots,
            )?,
        };
        // Two different files emitted under the same specifier would
        // silently overwrite — fail closed instead.
        if out.insert(name.clone(), bytes).is_some() {
            return Err(LocalError::Worker("module name collision"));
        }
    }
    for (rel, bytes) in scanned {
        if b.find_additional_modules && is_rule(&rel) {
            out.insert(rel, bytes);
        } else {
            skipped.push(rel);
        }
    }
    // The entry is never rule/extension-typed — the bundled output is
    // always the single esModule main (wrangler ships the bundle under
    // `main`'s name).
    meta.modules.insert(main, "esModule".into());
    Ok((out, bundled.source_map))
}

/// `flagship.json` cap — a standalone flag store stays small;
/// oversized input fails before parse.
const MAX_FLAGSHIP_FILE_BYTES: u64 = 256 * 1024;

/// Read + validate `<worker_dir>/flagship.json` — the standalone flag
/// store, the analog of CF's local flag store for `wrangler dev` (an
/// app entry supplies the config the `cloudflare-internal:flagship`
/// module receives; absent file → no store, `None`).
fn gather_flagship_apps(
    worker_dir: &Path,
) -> Result<Option<Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>>, LocalError> {
    let raw = match std::fs::read(worker_dir.join("flagship.json")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LocalError::Worker("flagship.json")),
    };
    if raw.len() as u64 > MAX_FLAGSHIP_FILE_BYTES {
        return Err(LocalError::Worker("flagship.json size"));
    }
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&raw).map_err(|_| LocalError::Worker("flagship.json"))?;
    build_flagship_apps(&map).map(Some)
}

/// `{<appId>: {accountTag?, flags}}` → validated
/// `FlagshipAppDesired`s — shared by the local `flagship.json` gather
/// and the remote upload body. The appId lands inside the serialized
/// config so the module sees a self-describing document.
pub fn build_flagship_apps(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>, LocalError> {
    let mut apps = Vec::with_capacity(map.len());
    for (app_id, body) in map {
        let mut config = body
            .as_object()
            .cloned()
            .ok_or(LocalError::Worker("flagship.json app"))?;
        config.insert("appId".into(), serde_json::Value::from(app_id.clone()));
        let config = serde_json::to_string(&serde_json::Value::Object(config))
            .map_err(|_| LocalError::Worker("flagship.json"))?;
        snapshot_protocol::compute_desired::validate_flagship_config(&config)
            .map_err(|_| LocalError::Worker("flagship.json flag model"))?;
        apps.push(snapshot_protocol::compute_desired::FlagshipAppDesired {
            app_id: app_id.clone(),
            config,
        });
    }
    apps.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    Ok(apps)
}

/// Validate a [`Gathered`] into a [`PackedWorker`]. Everything the
/// signed desired doc depends on is computed HERE — tenant id,
/// worker-name resolution, and DO/workflow unique-key derivation are
/// server-side inputs the upload body never carries.
pub fn assemble(
    g: Gathered,
    overrides: &DeployOverrides,
    tenant_id: &str,
    resolve_worker: &dyn Fn(&str) -> Option<String>,
    do_ctx: Option<&DoPackCtx<'_>>,
) -> Result<PackedWorker, LocalError> {
    let Gathered {
        mut meta,
        files,
        pending_assets: gathered_assets,
        flagship_apps: gathered_flagship_apps,
        ..
    } = g;
    // Caller-side non-secret var overrides (`--var`, `.dev.vars`).
    for (k, v) in &overrides.vars {
        meta.vars.insert(k.clone(), v.clone());
    }
    let name = overrides.name.clone().unwrap_or_else(|| meta.name.clone());
    let worker_id = worker_id_for_name(&name);

    // --- modules → pack JSON: typing, caps, and the wire forms the
    // TS builder emits — one shared path for local and remote. ---
    let (pack, esm_sources) = build_pack_json(&meta, &files)?;
    // The shared validator/digester — identical code to the platform.
    let bundle = of_config::VersionBundle::from_pack(&pack)?;

    // --- bindings ---
    let read_write = BindingPermissions {
        read: true,
        write: true,
    };
    let read_only = BindingPermissions {
        read: true,
        write: false,
    };
    let mut bindings: Vec<BindingDesired> = Vec::new();
    let mut var_values = BTreeMap::new();
    // F2: var values are version-scoped — the ref embeds a content
    // hash of this deploy's var set so vars.json can hold every
    // version's entries as a disjoint union (rollback resolves the
    // old version's refs; a var-only edit still yields a new ref set).
    let vars_hash = {
        let canonical = serde_json::to_vec(&meta.vars).unwrap_or_default();
        hex::encode(sha2::Sha256::digest(&canonical))
    };
    for (binding, value) in &meta.vars {
        let var_ref = format!("var:{name}:{}:{binding}", &vars_hash[..8]);
        var_values.insert(var_ref.clone(), value.clone());
        bindings.push(BindingDesired::Var(VarBinding {
            name: binding.clone(),
            var_ref,
        }));
    }
    for (binding, secret_ref) in &meta.secrets {
        bindings.push(BindingDesired::Secret(SecretBinding {
            name: binding.clone(),
            secret_ref: secret_ref.clone(),
        }));
    }
    if let Some(b) = &meta.bindings {
        for (binding, ns) in &b.kv {
            bindings.push(BindingDesired::Kv(KvBinding {
                name: binding.clone(),
                namespace_id: ns.local_target(binding).to_string(),
                permissions: read_write.clone(),
            }));
        }
        for (binding, bucket) in &b.r2 {
            bindings.push(BindingDesired::R2(R2Binding {
                name: binding.clone(),
                bucket: bucket.local_target(binding).to_string(),
                permissions: read_write.clone(),
            }));
        }
        for (binding, user_id) in &b.d1 {
            // databaseId is derived server-side (T34c/F2: includes tenant_id --
            // no format migration is needed when the T35 multi-tenant control plane comes in; for standalone single-tenant
            // it is equivalent to CF account-level database_id semantics). Multiple Workers in the same instance with the same
            // databaseId share the same database (D1 semantics);
            // a Worker never gets an arbitrary id -- the signed snapshot covers the derived value.
            let user_id = user_id.local_target(binding);
            if user_id.is_empty()
                || user_id.len() > 64
                || !user_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(LocalError::Worker(
                    "d1 user id must be 1-64 chars of [A-Za-z0-9_-]",
                ));
            }
            use sha2::Digest;
            let digest = hex::encode(sha2::Sha256::digest(
                format!("of-d1:{tenant_id}:{user_id}").as_bytes(),
            ));
            bindings.push(BindingDesired::D1(
                snapshot_protocol::compute_desired::D1Binding {
                    name: binding.clone(),
                    database_id: digest[..26].to_string(),
                    epoch: 1,
                    writer_addr: None,
                    permissions: read_write.clone(),
                    query_insights: false,
                },
            ));
        }
        for (binding, target) in &b.queue {
            // T37: queueId derivation -- the first 26 hex chars of sha256("of-q:{tenant}:{name}")
            // (hex is a subset of [a-z0-9], same rule as database_id).
            // Multiple producers with the same name in the same instance share the same queue (CF semantics);
            // a worker never gets an arbitrary id -- the signed snapshot covers the derived value.
            let digest = derive_queue_id(tenant_id, target.queue())?;
            if let Some(delay) = target.delivery_delay_seconds() {
                // Cloudflare `delivery_delay` bound; also enforced by
                // snapshot-protocol, but rejected here with a config-side
                // error before a deploy document is built.
                if delay > snapshot_protocol::compute_desired::MAX_QUEUE_DELIVERY_DELAY_SECS {
                    return Err(LocalError::Worker(
                        "queue delivery delay must be 0..=86400 seconds",
                    ));
                }
            }
            bindings.push(BindingDesired::Queue(
                snapshot_protocol::compute_desired::QueueBinding {
                    name: binding.clone(),
                    queue_id: digest,
                    queue_name: binding.clone(),
                    permissions: read_write.clone(),
                    delivery_delay_seconds: target.delivery_delay_seconds(),
                },
            ));
        }
        for (binding, stream_name) in &b.k2 {
            // K2 streamId derivation — first 32 hex chars of
            // sha256("of-k2:{tenant}:{name}"). The produce-only
            // binding carries the write grant (send is a write);
            // consume rides the platform subscription surface, not
            // this binding.
            let stream_id = derive_stream_id(tenant_id, stream_name)?;
            bindings.push(BindingDesired::K2(
                snapshot_protocol::compute_desired::K2Binding {
                    name: binding.clone(),
                    stream_id,
                    permissions: read_write.clone(),
                },
            ));
        }
        for (binding, restriction) in &b.send_email {
            // CF send binding — produce-only write grant; the
            // restriction set is signed into desired state and
            // enforced provider-side on every send.
            bindings.push(BindingDesired::SendEmail(
                snapshot_protocol::compute_desired::SendEmailBinding {
                    name: binding.clone(),
                    destination_address: restriction.destination_address.clone(),
                    allowed_destination_addresses: restriction
                        .allowed_destination_addresses
                        .clone(),
                    allowed_sender_addresses: restriction.allowed_sender_addresses.clone(),
                    permissions: read_write.clone(),
                },
            ));
        }
        for name in &b.images {
            bindings.push(BindingDesired::Images(
                snapshot_protocol::compute_desired::ImagesBinding { name: name.clone() },
            ));
        }
        for name in &b.browser {
            bindings.push(BindingDesired::Browser(
                snapshot_protocol::compute_desired::BrowserBinding { name: name.clone() },
            ));
        }
        for name in &b.ai {
            // Inference is non-mutating upstream relay: the `read`
            // grant gates `.run`; `write` rides along unused (same
            // shape as vectorize's grant for future-proofing).
            bindings.push(BindingDesired::Ai(
                snapshot_protocol::compute_desired::AiBinding {
                    name: name.clone(),
                    permissions: read_write.clone(),
                },
            ));
        }
        for (binding, spec) in &b.vectorize {
            // indexId derivation — first 26 hex chars of
            // sha256("of-vx:{tenant}:{index_name}") — same rule as
            // queue/database ids; the signed snapshot covers the
            // derived value. dims/metric validation runs in
            // `VectorizeBinding::validate`.
            let index_id = derive_index_id(tenant_id, &spec.index_name)?;
            bindings.push(BindingDesired::Vectorize(
                snapshot_protocol::compute_desired::VectorizeBinding {
                    name: binding.clone(),
                    index_id,
                    index_name: spec.index_name.clone(),
                    dimensions: spec.dimensions,
                    metric: spec.metric.clone(),
                    permissions: read_write.clone(),
                },
            ));
        }
        for (binding, certificate_id) in &b.mtls_certificates {
            // Standalone has no control-plane revision source: the fence
            // is the constant 1 and hand-written credential files omit
            // `revision` (unfenced hot reload — see mtls-certificates.md).
            // Platform deploys override the revision plane-side.
            if certificate_id.len() != 26
                || !certificate_id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            {
                return Err(LocalError::Worker(
                    "mtls certificate_id must be 26 lowercase alphanumeric characters",
                ));
            }
            bindings.push(BindingDesired::MtlsCertificate(
                snapshot_protocol::compute_desired::MtlsCertificateBinding {
                    name: binding.clone(),
                    certificate_id: certificate_id.clone(),
                    certificate_revision: 1,
                    permissions: read_write.clone(),
                },
            ));
        }
        for (binding, db) in &b.pg {
            // P1: `name → logical tenant id` — the provider resolves
            // credentials from `secrets/pg-credentials.json` under
            // `ofpgcred:<id>` (never from the bundle). Read+write
            // grant; a `[[pg]] readOnly` toml flag is not part of the
            // standalone shape — read-only local bindings mark the
            // credential payload's `readOnly` instead.
            bindings.push(BindingDesired::Pg(PgBinding {
                name: binding.clone(),
                database_id: format!("ofpg:{db}"),
                credential_ref: format!("ofpgcred:{db}"),
                permissions: read_write.clone(),
            }));
        }
        for (binding, database_tenant) in &b.hyperdrive {
            let (binding_id, synthetic_host) =
                hyperdrive_binding_identity(tenant_id, &worker_id, binding);
            bindings.push(BindingDesired::Hyperdrive(HyperdriveBinding {
                name: binding.clone(),
                binding_id,
                synthetic_host,
                credential_ref: format!("ofpgcred:{database_tenant}"),
                permissions: read_write.clone(),
            }));
        }
        for (binding, config) in &b.ratelimit {
            bindings.push(BindingDesired::Ratelimit(RatelimitBinding {
                name: binding.clone(),
                namespace_id: config.namespace_id.clone(),
                limit: config.limit,
                period: config.period,
            }));
        }
        for (binding, app_id) in &b.flagship {
            bindings.push(BindingDesired::Flagship(
                snapshot_protocol::compute_desired::FlagshipBinding {
                    name: binding.clone(),
                    app_id: app_id.clone(),
                },
            ));
        }
        for (binding, s) in &b.secrets_store {
            let store_id = s.store_id.clone().unwrap_or_else(|| "default".to_string());
            bindings.push(BindingDesired::SecretsStore(
                snapshot_protocol::compute_desired::SecretsStoreBinding {
                    name: binding.clone(),
                    secret_ref: snapshot_protocol::compute_desired::secrets_store_secret_ref(
                        &store_id,
                        &s.secret_name,
                    ),
                    store_id,
                    secret_name: s.secret_name.clone(),
                },
            ));
        }
        if let Some(name) = &b.version_metadata {
            bindings.push(BindingDesired::VersionMetadata(
                snapshot_protocol::compute_desired::VersionMetadataBinding { name: name.clone() },
            ));
        }
        for (binding, target) in &b.service {
            let worker_id =
                resolve_worker(target.service()).ok_or(LocalError::Worker("service target"))?;
            let entrypoint = target.entrypoint().map(str::to_string);
            if let Some(ep) = &entrypoint {
                if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep) {
                    return Err(LocalError::Worker("service entrypoint"));
                }
            }
            let props = target.props().cloned();
            if let Some(props) = &props {
                if !snapshot_protocol::compute_desired::valid_service_props(props) {
                    return Err(LocalError::Worker("service props"));
                }
            }
            bindings.push(BindingDesired::Service(ServiceBinding {
                name: binding.clone(),
                worker_id,
                entrypoint,
                props,
            }));
        }
        for (binding, digest) in &b.assets {
            bindings.push(BindingDesired::Assets(AssetsBinding {
                name: binding.clone(),
                manifest_digest: digest.clone(),
                permissions: read_only.clone(),
                assets_first: None,
                run_worker_first: None,
                base_path: None,
            }));
        }
        for binding in &b.worker_loaders {
            bindings.push(BindingDesired::WorkerLoader(
                snapshot_protocol::compute_desired::WorkerLoaderBinding {
                    name: binding.clone(),
                },
            ));
        }
        for binding in &b.unsafe_evals {
            bindings.push(BindingDesired::UnsafeEval(
                snapshot_protocol::compute_desired::UnsafeEvalBinding {
                    name: binding.clone(),
                },
            ));
        }
        for (binding, dataset) in &b.analytics_engine {
            bindings.push(BindingDesired::AnalyticsEngine(
                snapshot_protocol::compute_desired::AnalyticsEngineBinding {
                    name: binding.clone(),
                    dataset: dataset.clone(),
                },
            ));
        }
    }
    for b in &overrides.bindings {
        // P1: standalone PG is declared via `[bindings].pg` / `[[pg]]`
        // so `credential_ref` (`ofpgcred:<id>`) is minted here, paired
        // with `secrets/pg-credentials.json`. An overrides-injected Pg
        // would smuggle in an arbitrary resource id — fail closed.
        if matches!(b, BindingDesired::Pg(_)) {
            return Err(LocalError::Worker(
                "pg bindings are declared via [bindings].pg or [[pg]], not overrides",
            ));
        }
    }
    bindings.extend(overrides.bindings.iter().cloned());

    // T37b: `[[queueConsumers]]` -- queue name -> queueId derivation (same hash rule as
    // the producer); the DLQ name is derived likewise, self-reference rejected;
    // numeric bounds match the snapshot-protocol validation (two-layer fail closed).
    let mut queue_consumers = Vec::with_capacity(meta.queue_consumers.len());
    for c in &meta.queue_consumers {
        let queue_id = derive_queue_id(tenant_id, &c.queue)?;
        let dead_letter_queue_id = c
            .dead_letter_queue
            .as_deref()
            .map(|dlq| derive_queue_id(tenant_id, dlq))
            .transpose()?;
        if dead_letter_queue_id.as_deref() == Some(queue_id.as_str()) {
            return Err(LocalError::Worker(
                "queueConsumers dead_letter_queue must differ from queue",
            ));
        }
        queue_consumers.push(snapshot_protocol::compute_desired::QueueConsumerDesired {
            queue_id,
            queue_name: c.queue.clone(),
            dead_letter_queue_id,
            max_batch_size: c.max_batch_size,
            max_batch_timeout_secs: c.max_batch_timeout_ms.map(|ms| ms / 1000),
            max_retries: c.max_retries,
            retry_delay_secs: c.retry_delay_seconds,
            max_concurrency: c.max_concurrency,
        });
    }

    // `tailConsumers` / `streamingTailConsumers` — same name→id rule
    // as `[bindings.service]`: the consumer is a sibling worker of
    // THIS tenant/project, and an unresolvable name fails closed
    // (never a dangling trace target). Both lists share one resolver
    // so the self-target, dedupe and cap invariants cannot drift.
    let tail_consumers = resolve_tail_consumers(
        &meta.tail_consumers,
        &name,
        "tail_consumers",
        resolve_worker,
    )?;
    let streaming_tail_consumers = resolve_tail_consumers(
        &meta.streaming_tail_consumers,
        &name,
        "streaming_tail_consumers",
        resolve_worker,
    )?;
    // One consumer cannot appear on both channels: workerd would call
    // its `tail()` AND `tailStream()` for the same event, doubling
    // delivery with no way for the consumer to tell the copies apart.
    // The signed-desired validator enforces the same rule on delivered
    // snapshots; this is the fail-early config error.
    if let Some(dup) = tail_consumers.iter().find(|c| {
        streaming_tail_consumers
            .iter()
            .any(|s| s.worker_id == c.worker_id)
    }) {
        return Err(LocalError::WorkerOwned(format!(
            "worker {} cannot be both a tail consumer and a streaming tail consumer",
            dup.worker_id
        )));
    }

    // Deterministic worker-id material: hash the worker name so a
    // re-deployed directory keeps its identity without stored state.
    // (DO uniqueKey derivation needs it too -- hoisted before assets.)
    let id_material = hex::encode(sha2::Sha256::digest(name.as_bytes()));

    // P3c-1: Durable Objects -- migrations are evaluated in order into the final class
    // set; uniqueKey = HMAC(pepper, "of-do:{tenant}:{worker}:{class}")
    // (ring hmac; pepper = deploy signing key material -- unpredictable to the worker,
    // stable server-side; rename inherits `from`'s key so the directory survives renames).
    let mut durable_object_classes: Vec<DoClassDesired> = Vec::new();
    let mut deleted_do_unique_keys: Vec<String> = Vec::new();
    let has_do_cfg =
        !meta.durable_object_bindings.is_empty() || !meta.durable_object_migrations.is_empty();
    if has_do_cfg {
        let ctx = do_ctx.ok_or(LocalError::Worker("durable objects require deploy context"))?;
        let mut declared: BTreeMap<String, DoClassDesired> = BTreeMap::new();
        // Generation-aware minting (#416). The plain name derivation is
        // only the FIRST generation of a class name: after a rename or
        // delete frees the name, a re-added class is a NEW class and
        // must mint a fresh generation-salted key -- deriving purely
        // from the name again would collide with the rename target
        // (two live classes, one storage directory) or resurrect the
        // deleted class's data. Keys retired by earlier deploys
        // (`ctx.deleted_unique_keys`) and by earlier steps of THIS fold
        // are burnt: a mint never reuses them at any generation.
        // Cumulative migration lists refold deterministically (same
        // tags, same generations), so a redeploy reproduces the exact
        // keys the previous deploy published.
        let mut burnt_keys: BTreeSet<String> = ctx.deleted_unique_keys.iter().cloned().collect();
        let mut deleted_names: BTreeSet<String> = BTreeSet::new();
        let mut mint_gens: BTreeMap<String, u32> = BTreeMap::new();
        let prior_keys: BTreeSet<&str> = ctx
            .prior_classes
            .iter()
            .map(|c| c.unique_key.as_str())
            .collect();
        macro_rules! mint {
            ($class:expr, $sql:expr, $tag:expr) => {{
                let class: &str = $class;
                let tag: Option<&str> = $tag;
                if declared.contains_key(class) {
                    return Err(LocalError::Worker("do class redeclared"));
                }
                let mut gen = mint_gens.get(class).copied().unwrap_or(0);
                let unique_key = loop {
                    let candidate = if gen == 0 {
                        derive_do_unique_key(&ctx.pepper, tenant_id, &worker_id, class)
                    } else {
                        // Salted by the introducing migration's tag when
                        // present (stable across cumulative refolds and
                        // trimmed-history deploys of the same step), else
                        // by generation number alone.
                        let salt = match tag {
                            Some(t) => format!("{t}#{gen}"),
                            None => format!("g{gen}"),
                        };
                        derive_do_unique_key_fresh(&ctx.pepper, tenant_id, &worker_id, class, &salt)
                    };
                    let claimed = burnt_keys.contains(&candidate)
                        || declared.values().any(|c| c.unique_key == candidate);
                    if !claimed {
                        break candidate;
                    }
                    gen += 1;
                    if gen > 1024 {
                        return Err(LocalError::Worker("do uniqueKey collision"));
                    }
                };
                mint_gens.insert(class.to_string(), gen + 1);
                declared.insert(
                    class.to_string(),
                    DoClassDesired {
                        class_name: class.to_string(),
                        unique_key,
                        enable_sql: $sql,
                        from_worker_id: None,
                    },
                );
            }};
        }
        for mig in &meta.durable_object_migrations {
            if mig.tag.as_deref().is_some_and(|t| t.len() > 128) {
                return Err(LocalError::Worker("do migration tag too long"));
            }
            for class in &mig.new_classes {
                valid_do_name(class)?;
                mint!(class, false, mig.tag.as_deref());
            }
            for class in &mig.new_sqlite_classes {
                valid_do_name(class)?;
                mint!(class, true, mig.tag.as_deref());
            }
            for rename in &mig.renamed_classes {
                valid_do_name(&rename.from)?;
                valid_do_name(&rename.to)?;
                if declared.contains_key(&rename.to) {
                    return Err(LocalError::Worker("do rename target declared"));
                }
                // A name deleted earlier in this fold no longer exists;
                // falling back to the prior version's entry would
                // resurrect its (retired) storage identity under the
                // new name.
                if deleted_names.contains(&rename.from) {
                    return Err(LocalError::Worker("do rename from deleted class"));
                }
                // `from`'s storage identity = the value already declared in this deploy, otherwise look up the current
                // active version; if neither has it -> the rename points at a nonexistent class,
                // risking silent data loss -> fail closed.
                let entry = declared.remove(&rename.from).or_else(|| {
                    ctx.prior_classes
                        .iter()
                        .find(|c| c.class_name == rename.from)
                        .cloned()
                });
                let Some(entry) = entry else {
                    return Err(LocalError::Worker("do rename from unknown class"));
                };
                declared.insert(
                    rename.to.clone(),
                    DoClassDesired {
                        class_name: rename.to.clone(),
                        unique_key: entry.unique_key,
                        enable_sql: entry.enable_sql,
                        from_worker_id: None,
                    },
                );
            }
            for class in &mig.deleted_classes {
                valid_do_name(class)?;
                let entry = declared.remove(class).or_else(|| {
                    ctx.prior_classes
                        .iter()
                        .find(|c| c.class_name == *class)
                        .cloned()
                });
                let Some(entry) = entry else {
                    return Err(LocalError::Worker("do delete unknown class"));
                };
                deleted_names.insert(class.clone());
                burnt_keys.insert(entry.unique_key.clone());
                // Only a key that actually SERVED (declared by the
                // prior active version, under any name -- rename
                // lineage included) has a storage directory to purge.
                // Fold-phantom keys (minted and deleted inside this
                // same pack, never published) are burnt above but must
                // not become tombstones: recording them would feed
                // back into the next deploy's burnt set and shift the
                // refolded generations on every redeploy.
                if prior_keys.contains(entry.unique_key.as_str())
                    && !deleted_do_unique_keys.contains(&entry.unique_key)
                {
                    deleted_do_unique_keys.push(entry.unique_key);
                }
            }
        }
        durable_object_classes = declared.into_values().collect();
        // Defense in depth (the protocol validator rejects this too):
        // mints and rename lineage must never leave two live classes
        // sharing one storage directory.
        {
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for c in &durable_object_classes {
                if !seen.insert(c.unique_key.as_str()) {
                    return Err(LocalError::Worker("do uniqueKey collision"));
                }
            }
        }
        // bindings declared but no class declaration: this worker has at least one
        // non-script_name binding -> fail closed (same direction as snapshot validation).
        for b in &meta.durable_object_bindings {
            valid_do_name(&b.name)?;
            valid_do_name(&b.class_name)?;
            let service_worker_id = match &b.script_name {
                None => None,
                Some(svc) => {
                    let target =
                        resolve_worker(svc).ok_or(LocalError::Worker("do script_name target"))?;
                    (target != worker_id).then_some(target)
                }
            };
            if service_worker_id.is_none()
                && !durable_object_classes
                    .iter()
                    .any(|c| c.class_name == b.class_name)
            {
                return Err(LocalError::Worker("do binding class not declared"));
            }
            bindings.push(BindingDesired::DurableObject(DoBindingDesired {
                name: b.name.clone(),
                class_name: b.class_name.clone(),
                service_worker_id,
            }));
        }
    }

    // Containers: strict digest-only signed-wire subset. The class must be a
    // same-worker SQLite DO class; build/mutable-tag/max-instance semantics
    // are not silently dropped — normalization rejects them before this point.
    use snapshot_protocol::compute_desired::{
        ContainerDesired, ContainerNamedImageDesired, ContainerSchedulingPolicy,
    };
    let mut containers: Vec<ContainerDesired> = Vec::new();
    if meta.containers.len() > 32 {
        return Err(LocalError::Worker("too many containers"));
    }
    // CF's legacy default shares the host PID namespace. The platform agent
    // correctly refuses that Docker create shape, so a container deployment
    // must opt into the isolated PID-namespace semantics at deploy time
    // rather than fail later inside startAndWaitForPort.
    if !meta.containers.is_empty() {
        let pid_isolated = (meta.compatibility_date.as_str() >= "2026-04-01"
            || meta
                .compatibility_flags
                .iter()
                .any(|flag| flag == "containers_pid_namespace"))
            && !meta
                .compatibility_flags
                .iter()
                .any(|flag| flag == "no_containers_pid_namespace");
        if !pid_isolated {
            return Err(LocalError::Worker(
                "containers require containers_pid_namespace compatibility",
            ));
        }
    }
    let mut seen_container_classes = std::collections::BTreeSet::new();
    for c in &meta.containers {
        valid_do_name(&c.class_name)?;
        if c.class_name.len() > 64 {
            return Err(LocalError::Worker("container class name too long"));
        }
        if !seen_container_classes.insert(c.class_name.clone()) {
            return Err(LocalError::Worker("container class redeclared"));
        }
        if !durable_object_classes
            .iter()
            .any(|d| d.class_name == c.class_name && d.enable_sql)
        {
            return Err(LocalError::Worker(
                "container class must be a same-worker SQLite durable object",
            ));
        }
        if !bindings.iter().any(|binding| {
            matches!(
                binding,
                BindingDesired::DurableObject(do_binding)
                    if do_binding.class_name == c.class_name && do_binding.service_worker_id.is_none()
            )
        }) {
            return Err(LocalError::Worker(
                "container class must have a same-worker durable object binding",
            ));
        }
        let policy = c.scheduling_policy.as_deref().unwrap_or("default");
        match policy {
            "default" => {
                if !c.images.is_empty() {
                    return Err(LocalError::Worker(
                        "named images require durable_object scheduling",
                    ));
                }
                let image = c
                    .image
                    .as_deref()
                    .ok_or(LocalError::Worker("container default requires image"))?;
                if !of_config::valid_digest_image_reference(image) {
                    return Err(LocalError::Worker("container image must be digest pinned"));
                }
                containers.push(ContainerDesired {
                    class_name: c.class_name.clone(),
                    scheduling_policy: ContainerSchedulingPolicy::Default,
                    instance: Some(container_instance_ceiling(c.instance_type.as_ref())?),
                    max_instances: Some(c.max_instances.unwrap_or(20)),
                    image_name: Some(image.to_string()),
                    image_credential_ref: None,
                    named_images: Vec::new(),
                });
            }
            "durable_object" => {
                if c.image.is_some() {
                    return Err(LocalError::Worker(
                        "durable_object scheduling forbids default image",
                    ));
                }
                if c.instance_type.is_some() {
                    return Err(LocalError::Worker(
                        "durable_object runtime-selected instances are not implemented",
                    ));
                }
                if c.max_instances.is_some() {
                    return Err(LocalError::Worker(
                        "durable_object scheduling forbids max_instances",
                    ));
                }
                if c.max_instances.is_some_and(|max| max > 1024) {
                    return Err(LocalError::Worker(
                        "max_instances must be an integer in 0..=1024",
                    ));
                }
                if c.images.len() > 100 {
                    return Err(LocalError::Worker("too many named images"));
                }
                let mut named_images = Vec::new();
                for (name, image) in &c.images {
                    if name.is_empty()
                        || name.len() > 128
                        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
                    {
                        return Err(LocalError::Worker("invalid named image name"));
                    }
                    if !of_config::valid_digest_image_reference(image) {
                        return Err(LocalError::Worker("named image must be digest pinned"));
                    }
                    named_images.push(ContainerNamedImageDesired {
                        name: name.clone(),
                        image: image.clone(),
                        credential_ref: None,
                    });
                }
                containers.push(ContainerDesired {
                    class_name: c.class_name.clone(),
                    scheduling_policy: ContainerSchedulingPolicy::DurableObject,
                    instance: None,
                    max_instances: None,
                    image_name: None,
                    image_credential_ref: None,
                    named_images,
                });
            }
            _ => return Err(LocalError::Worker("invalid container scheduling policy")),
        }
    }
    containers.sort_by(|a, b| a.class_name.cmp(&b.class_name));

    // W1 `[[workflows]]`; since W7 `script_name` may point to another worker in the same tenant
    // worker —— uniqueKey = HMAC(pepper,
    // "of-wf:{tenant}:{definingWorker}:{wfName}") (same
    // identity domain as DO classes with a different prefix; ownership by the defining worker -> both storage and op are under the target worker name,
    // consistent with CF). The target must be a deployed worker (resolve_worker 404
    // -> fail closed, same as DO script_name).
    let mut workflows: Vec<snapshot_protocol::compute_desired::WorkflowDesired> = Vec::new();
    if !meta.workflows.is_empty() {
        let ctx = do_ctx.ok_or(LocalError::Worker("workflows require deploy context"))?;
        let mut seen_names = std::collections::BTreeSet::new();
        for w in &meta.workflows {
            valid_workflow_name(&w.name)?;
            valid_do_name(&w.binding)?;
            valid_do_name(&w.class_name)?;
            if !seen_names.insert(w.name.clone()) {
                return Err(LocalError::Worker("workflow name redeclared"));
            }
            // wrangler: `script_name` defaults to the enclosing
            // script — an explicit self-reference is legal even on
            // first deploy (the worker isn't in the registry yet, so
            // resolve_worker would 404). Any other value must resolve
            // to an already-deployed worker of this tenant (deploy
            // order: the target must exist first — fail closed).
            let service_worker_id = match &w.script_name {
                None => None,
                Some(script) if *script == name => None,
                Some(script) => {
                    let target = resolve_worker(script)
                        .ok_or(LocalError::Worker("workflow script_name target"))?;
                    (target != worker_id).then_some(target)
                }
            };
            if let Some(steps) = w.limits_steps {
                if steps == 0 || steps > 100_000 {
                    return Err(LocalError::Worker("workflow limits.steps bounds"));
                }
            }
            // the uniqueKey derivation domain includes the DEFINING worker -- engine storage belongs to
            // the script_name target; target-side fields are validated separately at the desired layer.
            let defining = service_worker_id.clone().unwrap_or(worker_id.clone());
            // W7 deploy-gate: same-worker class_name must be a named
            // export AND a WorkflowEntrypoint subclass — missing
            // classes die at workerd load anyway (preflight) but with
            // a config-level error; a non-subclass passes workerd's
            // load yet dies at engine init — both rejected HERE with a
            // typed reason instead. `script_name` targets: the target
            // bundle isn't in this pack — existence is proven by the
            // workerd preflight (entrypoint designator fails the load
            // → apply rejected, old generation keeps serving).
            if service_worker_id.is_none() {
                match crate::wf_scan::workflow_class_problems(
                    &esm_sources.join("\n"),
                    std::slice::from_ref(&w.class_name),
                )
                .first()
                {
                    Some(crate::wf_scan::WfClassProblem::NotExported(_)) => {
                        return Err(LocalError::Worker("workflow class not exported by bundle"));
                    }
                    Some(crate::wf_scan::WfClassProblem::NotAClass(_)) => {
                        return Err(LocalError::Worker(
                            "workflow class_name export is not a class",
                        ));
                    }
                    Some(crate::wf_scan::WfClassProblem::NotEntrypoint(_)) => {
                        return Err(LocalError::Worker(
                            "workflow class does not extend WorkflowEntrypoint",
                        ));
                    }
                    None => {}
                }
            }
            workflows.push(snapshot_protocol::compute_desired::WorkflowDesired {
                name: w.name.clone(),
                binding: w.binding.clone(),
                class_name: w.class_name.clone(),
                service_worker_id,
                unique_key: derive_wf_unique_key(&ctx.pepper, tenant_id, &defining, &w.name),
                limits_steps: w.limits_steps,
                success_retention_ms: None,
                error_retention_ms: None,
                concurrency_limit: None,
            });
        }
    }

    // T21: `[assets] dir` — pack the directory into the local
    // content-addressed store (materialized by `Local::deploy`; the
    // binding references the manifest digest it produced).
    let pending_assets = match &meta.assets {
        Some(decl) => {
            // `[assets]` declared but no content gathered — on the
            // upload path the client simply did not ship it (a local
            // gather fails earlier at `scan_assets_dir`). Fail closed.
            let pending = gathered_assets.ok_or(LocalError::Worker("assets missing"))?;
            let base_path = decl
                .base_path
                .as_deref()
                .map(|raw| {
                    crate::project_cfg::normalize_base_path(
                        &serde_json::Value::from(raw),
                        "assets.basePath",
                    )
                })
                .transpose()
                .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
            bindings.push(BindingDesired::Assets(AssetsBinding {
                name: decl.binding.clone(),
                manifest_digest: pending.manifest_digest.clone(),
                permissions: read_only.clone(),
                assets_first: decl.assets_first.then_some(true),
                run_worker_first: decl.run_worker_first.as_ref().map(|r| match r {
                    RunWorkerFirstToml::Bool(b) => RunWorkerFirst::Bool(*b),
                    RunWorkerFirstToml::Rules(rules) => RunWorkerFirst::Rules(rules.clone()),
                }),
                base_path,
            }));
            Some(pending)
        }
        None => None,
    };
    // `[bindings].assets` precomputed digests stay declarable — the
    // deploy verifies the manifest exists in the local store (fail
    // closed when it does not).

    let mut hostnames = meta.hostnames.clone();
    for hostname in meta
        .route_hostnames
        .iter()
        .chain(meta.custom_domains.iter())
    {
        if !hostnames.contains(hostname) {
            hostnames.push(hostname.clone());
        }
    }
    hostnames.extend(overrides.hostnames.iter().cloned());

    // Flagship: every bound `app_id` must resolve to an app — CF's
    // local flag store starts empty and evaluations return defaults,
    // so a bound app with no definitions synthesizes an empty
    // `{"flags":{}}` config rather than failing the deploy.
    let mut flagship_apps = gathered_flagship_apps.unwrap_or_default();
    {
        let mut have: std::collections::HashSet<String> =
            flagship_apps.iter().map(|a| a.app_id.clone()).collect();
        for b in &bindings {
            if let BindingDesired::Flagship(f) = b {
                if have.insert(f.app_id.clone()) {
                    flagship_apps.push(snapshot_protocol::compute_desired::FlagshipAppDesired {
                        app_id: f.app_id.clone(),
                        config: format!(
                            "{{\"appId\":{},\"flags\":{{}}}}",
                            serde_json::to_string(&f.app_id)
                                .map_err(|_| LocalError::Worker("flagship appId"))?
                        ),
                    });
                }
            }
        }
        flagship_apps.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    }

    Ok(PackedWorker {
        name,
        digest: bundle.digest().to_string(),
        stored_document: bundle.stored_document().to_vec(),
        compatibility_date: meta.compatibility_date,
        compatibility_flags: meta.compatibility_flags,
        bindings,
        var_values,
        crons: meta.crons,
        queue_consumers,
        observability: meta.observability,
        streaming_tail_consumers,
        durable_object_classes,
        deleted_do_unique_keys,
        containers,
        workflows,
        tail_consumers,
        hostnames,
        quotas: normalize_quotas(meta.quotas)?,
        first_deploy_id: id_material[..16].to_string(),
        pending_assets,
        flagship_apps,
        tag: overrides.tag.clone().unwrap_or_default(),
    })
}

/// Normalize `[quotas]`: absent → platform defaults (stock behaviour);
/// present → every field is bounds-checked and the FIRST offender is
/// named in a deploy-time error (`OF_CONFIG_INVALID` on the wrangler
/// path, `LocalError::Worker` here). `compute.desired::validate` runs the
/// same bounds again before signing — defense in depth, but this layer
/// owns the human-readable field name.
fn normalize_quotas(quotas: Option<QuotasToml>) -> Result<WorkerQuotas, LocalError> {
    use snapshot_protocol::compute_desired::{
        MAX_CPU_MS, MAX_MEMORY_MB, MAX_OUTBOUND_CONNECTIONS, MAX_SUBREQUESTS, MIN_CPU_MS,
        MIN_MEMORY_MB,
    };
    let Some(q) = quotas else {
        return Ok(WorkerQuotas::platform_default());
    };
    let quotas = WorkerQuotas {
        cpu_ms: q.cpu_ms,
        memory_mb: q.memory_mb,
        subrequests: q.subrequests,
        outbound_connections: q.outbound_connections,
    };
    if !(MIN_CPU_MS..=MAX_CPU_MS).contains(&quotas.cpu_ms) {
        return Err(LocalError::Worker("quotas.cpuMs"));
    }
    if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&quotas.memory_mb) {
        return Err(LocalError::Worker("quotas.memoryMb"));
    }
    if quotas.subrequests > MAX_SUBREQUESTS {
        return Err(LocalError::Worker("quotas.subrequests"));
    }
    if quotas.outbound_connections > MAX_OUTBOUND_CONNECTIONS {
        return Err(LocalError::Worker("quotas.outboundConnections"));
    }
    Ok(quotas)
}

fn type_for_extension(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs") => Some("esModule"),
        Some("cjs") => Some("commonJs"),
        Some("json") => Some("json"),
        Some("txt" | "text") => Some("text"),
        Some("wasm") => Some("wasm"),
        _ => None,
    }
}

/// CF `ConfigModuleRuleType` → wire module type. `PythonModule` /
/// `PythonRequirement` have no mapping (rejected at normalize; a
/// native `moduleRules` carrying them fails here too).
fn rule_type_to_module(ty: &str) -> Option<&'static str> {
    match ty {
        "ESModule" => Some("esModule"),
        "CommonJS" => Some("commonJs"),
        "CompiledWasm" => Some("wasm"),
        "Text" => Some("text"),
        "Data" => Some("data"),
        _ => None,
    }
}

/// CF wrangler implicit rules — appended AFTER user rules
/// (`DEFAULT_MODULE_RULES` in `deployment-bundle/rules.ts`; JS types
/// are intentionally absent — bundling is a wrangler-side concern and
/// our extension table classifies them).
const DEFAULT_MODULE_RULES: [(&str, &[&str]); 3] = [
    ("Text", &["**/*.txt", "**/*.html", "**/*.sql"]),
    ("Data", &["**/*.bin"]),
    ("CompiledWasm", &["**/*.wasm", "**/*.wasm?module"]),
];

/// CF `parseRules`: user rules + implicit defaults, then per-type
/// pruning — the first rule of a type without `fallthrough: true`
/// completes that type; every later rule of the same type is dead and
/// dropped (wrangler warns "does not have a fallback"; pruning keeps
/// the semantics identical). Returns `(wire module type, globs)` in
/// evaluation order.
fn effective_module_rules(
    rules: &[ModuleRuleToml],
) -> Result<Vec<(&'static str, Vec<String>)>, LocalError> {
    struct R {
        module_ty: &'static str,
        globs: Vec<String>,
        fallthrough: bool,
    }
    let mut all: Vec<R> = Vec::with_capacity(rules.len() + DEFAULT_MODULE_RULES.len());
    for r in rules {
        let module_ty = rule_type_to_module(&r.ty).ok_or(LocalError::Worker("moduleRules type"))?;
        for g in &r.globs {
            if g.is_empty() || g.len() > 1024 || g.contains('\0') {
                return Err(LocalError::Worker("moduleRules globs"));
            }
        }
        all.push(R {
            module_ty,
            globs: r.globs.clone(),
            fallthrough: r.fallthrough == Some(true),
        });
    }
    for (ty, globs) in DEFAULT_MODULE_RULES {
        all.push(R {
            module_ty: rule_type_to_module(ty).unwrap(),
            globs: globs.iter().map(|s| (*s).to_string()).collect(),
            fallthrough: false,
        });
    }
    let mut completed: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(all.len());
    for r in all {
        if completed.contains(r.module_ty) {
            continue;
        }
        if !r.fallthrough {
            completed.insert(r.module_ty);
        }
        out.push((r.module_ty, r.globs));
    }
    Ok(out)
}

/// Rule-eval root (CF `moduleRoot`): `base_dir` when declared, else
/// the `main` directory — globs see paths relative to it, so an
/// anchored `*.txt` only matches siblings of `main`.
fn module_root(meta: &WorkerToml) -> Result<String, LocalError> {
    if let Some(b) = &meta.base_dir {
        // Re-prove at the pack boundary — a native of.toml can carry
        // `baseDir` without normalize having seen it.
        if b.is_empty()
            || b.len() > 1024
            || b.starts_with('/')
            || b.contains('\\')
            || b.contains('\0')
            || b.contains(':')
            || b.ends_with('/')
            || b.split('/').any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(LocalError::Worker("baseDir"));
        }
        return Ok(b.clone());
    }
    Ok(match meta.main_module.rfind('/') {
        Some(i) => meta.main_module[..i].to_string(),
        None => String::new(),
    })
}

use crate::glob::glob_match;

/// The only dot-directory [`scan_assets_dir`] descends into below the
/// assets root: RFC 8615 well-known URIs are public by definition.
const PUBLIC_DOT_ASSET_DIR: &str = ".well-known";

/// `.`-prefixed directory subtrees the module scan must enter because
/// `main` explicitly lives inside one — framework build outputs
/// (Nitro `cloudflare_module` → `.output/server/index.mjs`, OpenNext →
/// `.open-next/worker.js`, which imports `./.build/…`). The root is
/// the OUTERMOST dot component of `main`'s directory; inside it,
/// nested dot-dirs are scanned too (dotfiles still are not). Every
/// other dot path stays excluded. [`scan_assets_dir`] also consults
/// this list: its root may sit under an opened build root
/// (`.output/public`, `.open-next/assets`) but never under an
/// unrelated hidden directory such as `.git` or `.of`.
pub(crate) fn dot_roots(meta: &WorkerToml) -> Vec<String> {
    dot_roots_for_main(&meta.main_module)
}

/// Is `rel` (the resolved `[assets] dir` relative to the worker root)
/// safe to publish as a whole tree? Every `.`-prefixed component must
/// be inside a [`dot_roots`] subtree opened by `main` (Nitro
/// `.output/...`, OpenNext `.open-next/...`); `.git`, `.of` and any
/// other hidden directory stay refused. A clean relative path passes.
fn assets_root_allowed(rel: &str, dot_roots: &[String]) -> bool {
    if rel.is_empty() {
        // `assets.dir = "."` — the project root itself. Its hidden
        // subtrees are skipped by the scan below.
        return true;
    }
    let mut prefix = String::new();
    for (i, comp) in rel.split('/').enumerate() {
        if comp.is_empty() || comp == "." || comp == ".." {
            return false;
        }
        if i > 0 {
            prefix.push('/');
        }
        prefix.push_str(comp);
        if comp.starts_with('.')
            && (NEVER_SCANNED_DOT_DIRS.contains(&comp) || !under_dot_root(&prefix, dot_roots))
        {
            return false;
        }
    }
    true
}

/// Recursive scan; skips `of.toml`, dotfiles, `node_modules`
/// (reported via `skipped` so `--dry-run` can list them). Dot-dirs
/// are entered only at/under `dot_roots` (see [`dot_roots`]).
/// Symlinks are rejected — a worker dir must be self-contained.
fn scan_dir(
    root: &Path,
    dir: &Path,
    dot_roots: &[String],
    emit: &mut dyn FnMut(&str, &Path) -> Result<(), LocalError>,
    skipped: &mut dyn FnMut(&str),
) -> Result<(), LocalError> {
    let rel_of = |path: &Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|_| LocalError::Worker("dir read"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let dot_dir_allowed = file_name.starts_with('.')
            && !NEVER_SCANNED_DOT_DIRS.contains(&file_name)
            && under_dot_root(&rel_of(&path), dot_roots)
            && path.is_dir();
        if (file_name.starts_with('.') && !dot_dir_allowed)
            || file_name == "node_modules"
            || crate::project_cfg::is_config_basename(file_name)
        {
            skipped(&rel_of(&path));
            continue;
        }
        let meta = std::fs::symlink_metadata(&path).map_err(|_| LocalError::Worker("stat"))?;
        if meta.file_type().is_symlink() {
            return Err(LocalError::Worker("symlink"));
        }
        if meta.is_dir() {
            scan_dir(root, &path, dot_roots, emit, skipped)?;
        } else if meta.is_file() {
            emit(&rel_of(&path), &path)?;
        }
    }
    Ok(())
}

/// Resolve a `*Consumers[]` `{service}` list to workerIds — shared by
/// `tail_consumers` and `streaming_tail_consumers` so the invariants
/// cannot drift: a self-target is refused (a self `streamingTails`
/// designator amplifies each invocation into another unboundedly, and
/// a self `tails` edge has no documented recursion bound either),
/// duplicates collapse on the declared name, and the resolved list
/// stays within `MAX_TAIL_CONSUMERS_PER_WORKER` — the same bound the
/// signed-desired validator re-checks.
fn resolve_tail_consumers(
    list: &[TailConsumerToml],
    self_name: &str,
    what: &str,
    resolve_worker: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<snapshot_protocol::compute_desired::TailConsumerDesired>, LocalError> {
    use snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER;
    let mut out = Vec::with_capacity(list.len());
    let mut seen = std::collections::BTreeSet::new();
    for c in list {
        if c.service == self_name {
            return Err(LocalError::WorkerOwned(format!(
                "{what} service must be another worker"
            )));
        }
        if !seen.insert(c.service.clone()) {
            continue;
        }
        out.push(snapshot_protocol::compute_desired::TailConsumerDesired {
            worker_id: resolve_worker(&c.service)
                .ok_or_else(|| LocalError::WorkerOwned(format!("{what} service target")))?,
        });
    }
    if out.len() > MAX_TAIL_CONSUMERS_PER_WORKER {
        return Err(LocalError::WorkerOwned(format!(
            "{what} at most {MAX_TAIL_CONSUMERS_PER_WORKER} consumers per worker"
        )));
    }
    Ok(out)
}

/// P3c-1: JS identifier check (class names and binding names follow the same rule --
/// `^[A-Za-z_$][A-Za-z0-9_$]{0,63}$`, consistent with binding name validation;
/// the class name cap is relaxed to 128, consistent with CF).
fn valid_do_name(value: &str) -> Result<(), LocalError> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
    if ok {
        Ok(())
    } else {
        Err(LocalError::Worker(
            "durable object names must be JS identifiers (<=128)",
        ))
    }
}

/// P3c-1: `uniqueKey = HMAC-SHA256(pepper,
/// "of-do:{tenant}:{worker}:{class}")` -- 64 hex. The derivation input contains no
/// user-controllable storage identity: tenant/worker/class are deploy identities, the pepper is
/// the deploy key (standalone signing seed / control-plane snapshot key) -- a worker
/// can neither predict nor forge another class's storage directory.
/// W1: `of-wf:{tenant}:{worker}:{wfName}` -> 64-hex storage identity,
/// same domain as DO uniqueKey with a different prefix (the engine class directory is independent of user classes).
pub fn derive_wf_unique_key(
    pepper: &[u8; 32],
    tenant_id: &str,
    worker_id: &str,
    wf_name: &str,
) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pepper);
    let tag = ring::hmac::sign(
        &key,
        format!("of-wf:{tenant_id}:{worker_id}:{wf_name}").as_bytes(),
    );
    hex::encode(tag.as_ref())
}

/// W1: workflow name validation (`^[A-Za-z0-9_-]{1,64}$`).
fn valid_workflow_name(name: &str) -> Result<(), LocalError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(LocalError::Worker(
            "workflow name must be 1-64 chars of [A-Za-z0-9_-]",
        ));
    }
    Ok(())
}

pub fn derive_do_unique_key(
    pepper: &[u8; 32],
    tenant_id: &str,
    worker_id: &str,
    class_name: &str,
) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pepper);
    let tag = ring::hmac::sign(
        &key,
        format!("of-do:{tenant_id}:{worker_id}:{class_name}").as_bytes(),
    );
    hex::encode(tag.as_ref())
}

/// #416: fresh-generation DO `uniqueKey` for a class name that was
/// already used by an earlier generation (renamed away or deleted,
/// then re-added). Salted HMAC domain (`of-do-gen:`) so a fresh key
/// can never equal the plain name-derived key of any class; the salt
/// is the introducing migration's tag plus generation (or the
/// generation alone when the migration carries no tag), keeping
/// cumulative refolds deterministic.
pub fn derive_do_unique_key_fresh(
    pepper: &[u8; 32],
    tenant_id: &str,
    worker_id: &str,
    class_name: &str,
    salt: &str,
) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pepper);
    let tag = ring::hmac::sign(
        &key,
        format!("of-do-gen:{tenant_id}:{worker_id}:{class_name}:{salt}").as_bytes(),
    );
    hex::encode(tag.as_ref())
}

/// T37/T37b: `of-q:{tenant}:{name}` -> first 26 hex chars of sha256
/// (hex is a subset of `[a-z0-9]{26}`, of-sql path rules). standalone has no control-plane
/// provisioning -- queue names with the same name are unique within the instance.
pub fn derive_queue_id(tenant_id: &str, queue_name: &str) -> Result<String, LocalError> {
    if queue_name.is_empty()
        || queue_name.len() > 64
        || !queue_name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(LocalError::Worker(
            "queue name must be 1-64 chars of [A-Za-z0-9_-]",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-q:{tenant_id}:{queue_name}").as_bytes(),
    ));
    Ok(digest[..26].to_string())
}

/// CF K2 `^[0-9a-f]{32}$` stream id: first 32 hex chars of
/// sha256("of-k2:{tenant}:{stream}") — same derivation rule as
/// `derive_queue_id` (hex is a subset of the id charset; the signed
/// snapshot covers the derived value).
pub fn derive_stream_id(tenant_id: &str, stream_name: &str) -> Result<String, LocalError> {
    if stream_name.is_empty()
        || stream_name.len() > 256
        || !stream_name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(LocalError::Worker(
            "stream name must be 1-256 chars of [A-Za-z0-9_-]",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-k2:{tenant_id}:{stream_name}").as_bytes(),
    ));
    Ok(digest[..32].to_string())
}

/// Vectorize index id: first 26 hex chars of
/// sha256("of-vx:{tenant}:{index_name}") — hex ⊂ the `[a-z0-9]{26}`
/// id charset; the signed snapshot covers the derived value.
pub fn derive_index_id(tenant_id: &str, index_name: &str) -> Result<String, LocalError> {
    if index_name.is_empty()
        || index_name.len() > 64
        || !index_name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(LocalError::Worker(
            "index name must be 1-64 chars of lowercase kebab-case",
        ));
    }
    let digest = hex::encode(sha2::Sha256::digest(
        format!("of-vx:{tenant_id}:{index_name}").as_bytes(),
    ));
    Ok(digest[..26].to_string())
}

/// Modules → pack-format JSON: explicit `[modules]` type override
/// wins, else the extension rule; unknown extensions, absent
/// declared files, over-cap totals, non-UTF8 text, and bad JSON all
/// fail closed. Returns the pack doc + the esModule sources (the
/// workflow class scan needs them).
pub(crate) fn build_pack_json(
    meta: &WorkerToml,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(serde_json::Value, Vec<String>), LocalError> {
    let mut declared = meta.modules.clone();
    let mut typed: BTreeMap<String, String> = BTreeMap::new();
    let mut total: u64 = 0;
    // CF `rules`: effective ordered rules (user + implicit defaults,
    // per-type pruning) classify each gathered file by glob against
    // the module root (`base_dir` ?? `main` dir). The entry is never
    // rule-typed — on CF it is the bundle itself, not an external
    // module. Files under no rule keep the extension table.
    let rules = effective_module_rules(&meta.module_rules)?;
    let root = module_root(meta)?;
    let root_prefix = if root.is_empty() {
        String::new()
    } else {
        format!("{root}/")
    };
    for (rel, bytes) in files {
        total += bytes.len() as u64;
        if total > MAX_WORKER_DIR_BYTES {
            return Err(LocalError::Worker("dir size"));
        }
        let ty = declared
            .remove(rel)
            .or_else(|| {
                if rel == &meta.main_module {
                    return None;
                }
                let eval = rel.strip_prefix(&root_prefix)?;
                rules.iter().find_map(|(ty, globs)| {
                    globs
                        .iter()
                        .any(|g| glob_match(g, eval))
                        .then(|| (*ty).to_string())
                })
            })
            .or_else(|| type_for_extension(Path::new(rel)).map(str::to_string))
            .ok_or(LocalError::Worker("module type"))?;
        typed.insert(rel.clone(), ty);
    }
    // Declared modules that are NOT in the gathered files fail closed.
    if !declared.is_empty() {
        return Err(LocalError::Worker("modules missing"));
    }
    let mut pack_modules = serde_json::Map::new();
    let mut esm_sources: Vec<String> = Vec::new();
    for (rel, ty) in &typed {
        let bytes = &files[rel];
        let wire = match ty.as_str() {
            "esModule" | "commonJs" | "text" | "json" => {
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| LocalError::Worker("utf8"))?
                    .to_string();
                if ty == "esModule" {
                    esm_sources.push(text.clone());
                }
                match ty.as_str() {
                    "esModule" => serde_json::Value::String(text),
                    "commonJs" => serde_json::json!({"cjs": text}),
                    "text" => serde_json::json!({"text": text}),
                    _ => {
                        serde_json::json!({"json": serde_json::from_str::<serde_json::Value>(&text).map_err(|_| LocalError::Worker("json module"))?})
                    }
                }
            }
            "wasm" | "data" => {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
                if ty == "wasm" {
                    serde_json::json!({"wasm_b64": b64})
                } else {
                    serde_json::json!({"data_b64": b64})
                }
            }
            _ => return Err(LocalError::Worker("module type")),
        };
        pack_modules.insert(rel.clone(), wire);
    }
    Ok((
        serde_json::json!({
            "mainModule": meta.main_module,
            "modules": pack_modules,
            "compatibilityDate": meta.compatibility_date,
            "compatibilityFlags": meta.compatibility_flags,
        }),
        esm_sources,
    ))
}

/// `of deploy --dry-run` output — pack-side facts only: worker name,
/// module count, bundle bytes, declared bindings, scan-skipped paths.
/// Server-side derivations (service target ids, DO/workflow unique
/// keys) are listed as declared, never resolved — the dry run proves
/// the pack is valid and shows what WOULD deploy.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploySummary {
    /// Worker name (after overrides).
    pub name: String,
    /// Module count in the bundle.
    pub module_count: usize,
    /// Stored bundle document bytes.
    pub bundle_bytes: usize,
    /// Bundle digest (the version's content identity).
    pub bundle_digest: String,
    /// `kind:bindingName` per declared binding.
    pub bindings: Vec<String>,
    /// Secret binding names (names only — refs/values never print).
    pub secret_bindings: Vec<String>,
    /// Paths the scan ignored (dotfiles, `node_modules`, configs).
    pub ignored: Vec<String>,
}

/// Build the [`DeploySummary`] — runs the full module validation so
/// a dry run fails on exactly what a real deploy would.
pub fn summarize(g: &Gathered, overrides: &DeployOverrides) -> Result<DeploySummary, LocalError> {
    let mut meta = g.meta.clone();
    for (k, v) in &overrides.vars {
        meta.vars.insert(k.clone(), v.clone());
    }
    let (pack, _esm) = build_pack_json(&meta, &g.files)?;
    let bundle = of_config::VersionBundle::from_pack(&pack)?;
    let mut bindings: Vec<String> = Vec::new();
    for name in meta.vars.keys() {
        bindings.push(format!("var:{name}"));
    }
    let mut secret_bindings: Vec<String> = meta.secrets.keys().cloned().collect();
    for name in &secret_bindings {
        bindings.push(format!("secret:{name}"));
    }
    if let Some(b) = &meta.bindings {
        for name in b.kv.keys() {
            bindings.push(format!("kv:{name}"));
        }
        for name in b.r2.keys() {
            bindings.push(format!("r2:{name}"));
        }
        for name in b.d1.keys() {
            bindings.push(format!("d1:{name}"));
        }
        for name in b.queue.keys() {
            bindings.push(format!("queue:{name}"));
        }
        for name in b.k2.keys() {
            bindings.push(format!("k2:{name}"));
        }
        for name in b.send_email.keys() {
            bindings.push(format!("send_email:{name}"));
        }
        for name in &b.images {
            bindings.push(format!("images:{name}"));
        }
        for name in &b.browser {
            bindings.push(format!("browser:{name}"));
        }
        for name in &b.ai {
            bindings.push(format!("ai:{name}"));
        }
        for name in b.analytics_engine.keys() {
            bindings.push(format!("analyticsEngine:{name}"));
        }
        for name in b.pg.keys() {
            bindings.push(format!("pg:{name}"));
        }
        for name in b.mtls_certificates.keys() {
            bindings.push(format!("mtlsCertificate:{name}"));
        }
        for name in b.hyperdrive.keys() {
            bindings.push(format!("hyperdrive:{name}"));
        }
        for name in b.ratelimit.keys() {
            bindings.push(format!("ratelimit:{name}"));
        }
        for name in b.flagship.keys() {
            bindings.push(format!("flagship:{name}"));
        }
        for name in b.service.keys() {
            bindings.push(format!("service:{name}"));
        }
        for name in b.assets.keys() {
            bindings.push(format!("assets:{name}"));
        }
    }
    if let Some(a) = &meta.assets {
        bindings.push(format!("assets:{}", a.binding));
    }
    for b in &meta.durable_object_bindings {
        bindings.push(format!("durableObject:{}", b.name));
    }
    for w in &meta.workflows {
        bindings.push(format!("workflow:{}({})", w.name, w.binding));
    }
    for c in &meta.queue_consumers {
        bindings.push(format!("queueConsumer:{}", c.queue));
    }
    bindings.sort();
    secret_bindings.sort();
    Ok(DeploySummary {
        name: overrides.name.clone().unwrap_or_else(|| meta.name.clone()),
        module_count: g.files.len(),
        bundle_bytes: bundle.stored_document().len(),
        bundle_digest: bundle.digest().to_string(),
        bindings,
        secret_bindings,
        ignored: g.skipped.clone(),
    })
}

/// Validate that concatenated ES module sources export `class_name` as a
/// lexical `WorkflowEntrypoint` subclass. This is the narrow control-plane
/// deploy wrapper around the same scanner used by standalone assembly; it
/// intentionally exposes no resolver or bundle internals.
pub fn validate_workflow_entrypoint_class(
    concatenated_esm_sources: &str,
    class_name: &str,
) -> Result<(), &'static str> {
    match crate::wf_scan::workflow_class_problems(
        concatenated_esm_sources,
        std::slice::from_ref(&class_name.to_string()),
    )
    .first()
    {
        Some(crate::wf_scan::WfClassProblem::NotExported(_)) => {
            Err("workflow class not exported by bundle")
        }
        Some(crate::wf_scan::WfClassProblem::NotAClass(_)) => {
            Err("workflow class_name export is not a class")
        }
        Some(crate::wf_scan::WfClassProblem::NotEntrypoint(_)) => {
            Err("workflow class does not extend WorkflowEntrypoint")
        }
        None => Ok(()),
    }
}

/// Remote-upload wire body (`of deploy --url`): the client
/// materializes meta + module bytes + `[assets]` content locally and
/// the server re-validates everything through [`assemble`]. Secret
/// values travel only inside this body — never in argv, logs, or
/// error text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployUpload {
    /// Worker meta as normalized by `project_cfg` client-side.
    pub meta: WorkerToml,
    /// `/`-separated rel path → base64 file bytes (module candidates
    /// only; `[assets] dir` content belongs in `assets`).
    #[serde(default)]
    pub modules: BTreeMap<String, String>,
    /// `[assets] dir` content (manifest + digest-keyed objects).
    #[serde(default)]
    pub assets: Option<UploadAssets>,
    /// Non-secret var overrides (`--var KEY:VALUE`) — merged into
    /// `[vars]` by `assemble`, identical to a local deploy.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// secretRef → value (`--secrets-file`, `.dev.vars` format) —
    /// written to the tenant secret store before the deploy commits.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Worker name override (`of.toml` name otherwise).
    #[serde(default)]
    pub name: Option<String>,
    /// CF `--tag` — the deployed version's user label
    /// (`versionMetadata.tag`; `None` = untagged).
    #[serde(default)]
    pub tag: Option<String>,
    /// `true` for `deploy --preview`: store the immutable version
    /// without changing the worker's active version.
    #[serde(default)]
    pub preview: bool,
    /// Flagship app definitions gathered client-side
    /// (`flagship.json`) — re-validated server-side with the same
    /// wire-boundary flag-model proof before state application.
    #[serde(default)]
    pub flagship_apps: Option<Vec<snapshot_protocol::compute_desired::FlagshipAppDesired>>,
}

/// Uploaded `[assets]` payload — canonical manifest + objects keyed
/// by their sha256 (each re-hashed server-side).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadAssets {
    /// Canonical manifest JSON, base64.
    pub manifest: String,
    /// sha256 hex → base64 file bytes.
    #[serde(default)]
    pub objects: BTreeMap<String, String>,
}

/// Decode + sanity-check a [`DeployUpload`] into a [`Gathered`].
/// A malformed path, an over-cap body, a digest that does not match
/// its bytes, or a manifest that does not enumerate exactly the
/// shipped objects fails closed here, before `assemble` runs.
pub fn gathered_from_upload(body: &DeployUpload) -> Result<Gathered, LocalError> {
    use base64::Engine;
    let mut files = BTreeMap::new();
    let mut total: u64 = 0;
    let dot_roots = dot_roots(&body.meta);
    for (rel, b64) in &body.modules {
        if !valid_module_rel(rel, &dot_roots) {
            return Err(LocalError::Worker("module path"));
        }
        // Reject absurd payloads before decode — b64 inflates ~4/3,
        // so anything beyond 2x the cap can never fit.
        if b64.len() as u64 > MAX_WORKER_DIR_BYTES * 2 {
            return Err(LocalError::Worker("dir size"));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| LocalError::Worker("module encoding"))?;
        total += bytes.len() as u64;
        if total > MAX_WORKER_DIR_BYTES {
            return Err(LocalError::Worker("dir size"));
        }
        files.insert(rel.clone(), bytes);
    }
    let pending_assets = match &body.assets {
        Some(a) => Some(upload_assets_verified(a)?),
        None => None,
    };
    Ok(Gathered {
        meta: body.meta.clone(),
        files,
        skipped: Vec::new(),
        pending_assets,
        flagship_apps: match &body.flagship_apps {
            Some(apps) => {
                for app in apps {
                    snapshot_protocol::compute_desired::validate_flagship_config(&app.config)
                        .map_err(|_| LocalError::Worker("flagshipApps flag model"))?;
                }
                Some(apps.clone())
            }
            None => None,
        },
        source_map: None,
    })
}

/// Upload-path shape check — mirrors `scan_dir`'s exclusions so a
/// remote body cannot place bytes where a local scan never would:
/// no `.`-prefixed components (except directories at/under a
/// [`dot_roots`] root), no `node_modules`, no config basenames at the
/// leaf, no traversal or separators.
fn valid_module_rel(rel: &str, dot_roots: &[String]) -> bool {
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let comps: Vec<&str> = rel.split('/').collect();
    if comps
        .iter()
        .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return false;
    }
    if comps.contains(&"node_modules") {
        return false;
    }
    if !dot_file_path_allowed(rel, dot_roots) {
        return false;
    }
    if crate::project_cfg::is_config_basename(comps[comps.len() - 1]) {
        return false;
    }
    true
}

/// `/`-prefixed request path in an assets manifest — same rules the
/// scan produces: clean components, no traversal, no separators, and no
/// hidden path segments. [`scan_assets_dir`] never publishes a
/// dot-directory or dotfile (publishing `.git` or `.of` would expose
/// repository history and local deploy keys such as
/// `.of/keys/signing.seed`), so an upload must not place bytes there
/// either. The one directory the scan enters is `.well-known` (RFC
/// 8615), at any depth; a dot-prefixed leaf is a dotfile and stays
/// excluded.
fn valid_asset_req_path(path: &str) -> bool {
    let Some(rel) = path.strip_prefix('/') else {
        return false;
    };
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let comps: Vec<&str> = rel.split('/').collect();
    comps.iter().enumerate().all(|(i, c)| {
        !c.is_empty()
            && *c != "."
            && *c != ".."
            && (!c.starts_with('.') || (*c == PUBLIC_DOT_ASSET_DIR && i + 1 < comps.len()))
    })
}

/// Verify an uploaded `[assets]` payload into [`PendingAssets`] —
/// every object digest must match its bytes, the manifest file
/// table must enumerate EXACTLY the shipped objects, and the same
/// file/total caps apply as the directory scan.
fn upload_assets_verified(a: &UploadAssets) -> Result<PendingAssets, LocalError> {
    use base64::Engine;
    let manifest_bytes = base64::engine::general_purpose::STANDARD
        .decode(&a.manifest)
        .map_err(|_| LocalError::Worker("assets encoding"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| LocalError::Worker("assets manifest"))?;
    let files = manifest["files"]
        .as_array()
        .ok_or(LocalError::Worker("assets manifest"))?;
    let limits = asset_limits();
    if files.len() > limits.max_files {
        return Err(LocalError::Worker("too many asset files"));
    }
    let mut declared = std::collections::BTreeSet::new();
    let mut objects = Vec::with_capacity(files.len());
    let mut total: u64 = 0;
    for f in files {
        let path = f["path"]
            .as_str()
            .ok_or(LocalError::Worker("assets manifest"))?;
        let sha = f["sha256"]
            .as_str()
            .ok_or(LocalError::Worker("assets manifest"))?;
        let size = f["size"]
            .as_u64()
            .ok_or(LocalError::Worker("assets manifest"))?;
        if !valid_asset_req_path(path) {
            return Err(LocalError::Worker("assets path"));
        }
        let Some(b64) = a.objects.get(sha) else {
            return Err(LocalError::Worker("assets object missing"));
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| LocalError::Worker("assets encoding"))?;
        if bytes.len() as u64 != size {
            return Err(LocalError::Worker("assets size"));
        }
        if hex::encode(sha2::Sha256::digest(&bytes)) != sha {
            return Err(LocalError::Worker("assets digest"));
        }
        if size > limits.max_file_bytes {
            return Err(LocalError::Worker("asset file too large"));
        }
        total += size;
        if total > limits.max_total_bytes {
            return Err(LocalError::Worker("assets total too large"));
        }
        validate_config_asset(path, &bytes)?;
        declared.insert(sha.to_string());
        objects.push((sha.to_string(), bytes));
    }
    // Exact match both directions — a hand-crafted upload that ships
    // objects the manifest never names is rejected, not ignored.
    if a.objects.keys().any(|k| !declared.contains(k)) {
        return Err(LocalError::Worker("assets object extra"));
    }
    let manifest_digest = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    Ok(PendingAssets {
        manifest_bytes,
        manifest_digest,
        objects,
    })
}

#[cfg(test)]
mod resource_target_tests {
    use super::*;

    #[test]
    fn resource_target_wire_shape_is_exact() {
        let auto: ResourceTargetToml =
            serde_json::from_value(serde_json::json!({"autoProvision": true})).unwrap();
        assert_eq!(auto, ResourceTargetToml::auto_provision());
        assert_eq!(auto.explicit(), None);
        assert_eq!(
            serde_json::to_value(ResourceTargetToml::auto_provision()).unwrap(),
            serde_json::json!({"autoProvision": true})
        );

        let explicit: ResourceTargetToml =
            serde_json::from_value(serde_json::json!("media")).unwrap();
        assert_eq!(explicit.explicit(), Some("media"));

        for bad in [
            serde_json::json!({"autoProvision": false}),
            serde_json::json!({"autoProvision": null}),
            serde_json::json!({"autoProvision": true, "target": "other"}),
            serde_json::json!({}),
            serde_json::json!(42),
        ] {
            assert!(
                serde_json::from_value::<ResourceTargetToml>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod assets_handling_tests {
    use super::*;

    fn assets(mode: Option<&str>) -> AssetsToml {
        AssetsToml {
            dir: "public".to_string(),
            binding: "ASSETS".to_string(),
            html_handling: mode.map(str::to_string),
            not_found_handling: None,
            assets_first: false,
            run_worker_first: None,
            base_path: None,
        }
    }

    fn assets_in(dir: &str) -> AssetsToml {
        let mut a = assets(None);
        a.dir = dir.to_string();
        a
    }

    /// A remote visitor must never receive repository metadata or the
    /// local deploy keys. Hidden directories under the assets root are
    /// skipped exactly like the module scan skips them.
    #[test]
    fn scan_never_publishes_hidden_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let public = root.join("public");
        for d in [
            "public/.git/objects",
            "public/.of/keys",
            "public/.well-known/acme-challenge",
            "public/assets",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(public.join(".git/config"), b"[remote] url = secret").unwrap();
        std::fs::write(public.join(".git/objects/ab"), b"history").unwrap();
        std::fs::write(public.join(".of/keys/signing.seed"), b"ED25519-SEED").unwrap();
        std::fs::write(public.join(".well-known/acme-challenge/t"), b"token").unwrap();
        std::fs::write(public.join(".env"), b"SECRET=1").unwrap();
        std::fs::write(public.join("index.html"), b"<h1>home</h1>").unwrap();
        std::fs::write(public.join("assets/app.js"), b"console.log(1)").unwrap();

        let pending = scan_assets_dir(root, &assets(None), &[]).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&pending.manifest_bytes).unwrap();
        let files = manifest["files"].as_array().unwrap();
        assert_eq!(files.len(), 3, "{manifest}");
        let text = manifest.to_string();
        for leaked in [
            ".git",
            ".of",
            ".env",
            "signing.seed",
            "ED25519-SEED",
            "history",
        ] {
            assert!(!text.contains(leaked), "{leaked} leaked in {text}");
        }
        assert!(text.contains("/index.html"), "{text}");
        assert!(text.contains("/assets/app.js"), "{text}");
        // RFC 8615 well-known URIs stay published.
        assert!(text.contains("/.well-known/acme-challenge/t"), "{text}");
    }

    /// The upload manifest is checked by the same hidden-tree policy
    /// the directory scan applies: a hand-crafted body cannot publish
    /// `/.git/config` or `/.of/keys/signing.seed`, while the scan's own
    /// `.well-known` output (and therefore a manifest built from it)
    /// still verifies.
    #[test]
    fn asset_upload_paths_follow_scan_hidden_tree_policy() {
        for ok in [
            "/index.html",
            "/assets/app.js",
            "/.well-known/acme-challenge/token",
            "/.well-known/security.txt",
            "/assets/.well-known/assetlinks.json",
        ] {
            assert!(valid_asset_req_path(ok), "{ok} refused");
        }
        for bad in [
            "/.git/config",
            "/.of/keys/signing.seed",
            "/.env",
            "/assets/.cache/app.js",
            "/.well-known",
            "/.well-known/",
            "/assets/.well-known",
            "/.well-known/../.git/config",
            "/.well-known/.git/config",
            "/.well-known/.hidden",
            "/.git",
            "index.html",
            "//index.html",
            "/assets//app.js",
            "/./index.html",
            "/assets/./app.js",
            "/../index.html",
            "/a\\b.js",
            "/.gitx/config",
        ] {
            assert!(!valid_asset_req_path(bad), "{bad} accepted");
        }
        assert!(!valid_asset_req_path(&format!("/{}", "a".repeat(1025))));
        assert!(valid_asset_req_path(&format!("/{}", "a".repeat(1024))));
    }

    /// The configured root itself cannot be a hidden directory unless
    /// `main` opened that same framework build root (Nitro `.output`,
    /// OpenNext `.open-next`). Symlinks are resolved first, so a link
    /// into `.git` is refused too.
    #[test]
    fn scan_rejects_hidden_assets_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in [
            ".git/objects",
            ".of/keys",
            ".output/public",
            "public/.git",
            "public/pages",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join(".git/config"), b"secret").unwrap();
        std::fs::write(root.join(".of/keys/signing.seed"), b"ED25519-SEED").unwrap();
        std::fs::write(root.join(".output/public/index.html"), b"ok").unwrap();
        std::fs::write(root.join("public/.git/config"), b"secret").unwrap();
        std::fs::write(root.join("public/pages/index.html"), b"ok").unwrap();

        let hidden_err = |r: Result<PendingAssets, LocalError>| {
            matches!(r, Err(LocalError::Worker("assets dir hidden")))
        };
        for bad in [".git", ".of", "public/.git"] {
            assert!(
                hidden_err(scan_assets_dir(root, &assets_in(bad), &[])),
                "{bad} must be refused as hidden"
            );
        }
        // A hidden framework build root is allowed only when `main`
        // already lives under it; an unrelated hidden root is not.
        assert!(hidden_err(scan_assets_dir(
            root,
            &assets_in(".output/public"),
            &[]
        )));
        assert!(hidden_err(scan_assets_dir(
            root,
            &assets_in(".output/public"),
            &[".other".into()]
        )));
        let pending =
            scan_assets_dir(root, &assets_in(".output/public"), &[".output".into()]).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&pending.manifest_bytes).unwrap();
        assert!(manifest.to_string().contains("/index.html"));
        assert_eq!(manifest["files"].as_array().unwrap().len(), 1);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join(".git"), root.join("linked")).unwrap();
            assert!(
                hidden_err(scan_assets_dir(root, &assets_in("linked"), &[])),
                "a symlink resolving to .git must be refused"
            );
        }
    }

    /// The caller passes a canonicalized path, so `.`/`..` never reach
    /// this helper in practice; it still refuses them as defense in depth.
    #[test]
    fn assets_root_allowed_only_opens_main_dot_roots() {
        let roots = vec![".output".to_string(), "app/.gen".to_string()];
        assert!(assets_root_allowed("public", &roots));
        assert!(assets_root_allowed("", &roots));
        assert!(assets_root_allowed(".output/public", &roots));
        assert!(assets_root_allowed("app/.gen/assets", &roots));
        assert!(!assets_root_allowed(".git", &roots));
        assert!(!assets_root_allowed(".of", &roots));
        assert!(!assets_root_allowed(".env/public", &roots));
        assert!(!assets_root_allowed("public/../.git", &roots));
        assert!(!assets_root_allowed(".output/../.git", &roots));
    }

    #[test]
    fn scan_accepts_every_cloudflare_html_handling_mode() {
        let root = std::env::temp_dir().join(format!("of-assets-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("public");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), b"x").unwrap();
        for mode in [
            "auto-trailing-slash",
            "force-trailing-slash",
            "drop-trailing-slash",
            "none",
        ] {
            let pending = scan_assets_dir(&root, &assets(Some(mode)), &[])
                .unwrap_or_else(|e| panic!("{mode}: {e:?}"));
            let doc: serde_json::Value = serde_json::from_slice(&pending.manifest_bytes).unwrap();
            assert_eq!(doc["htmlHandling"], mode);
        }
        assert!(scan_assets_dir(&root, &assets(Some("force")), &[]).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Deploy validation: a `_headers`/`_redirects` file the provider
    /// would fail closed on (or could not forward whole) must be
    /// rejected at pack time — for the directory scan and the upload
    /// path alike.
    #[test]
    fn config_assets_are_validated_before_publish() {
        let root = std::env::temp_dir().join(format!("of-assets-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("public");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), b"x").unwrap();

        // Valid files deploy.
        std::fs::write(dir.join("_headers"), b"/*\n  X-Frame-Options: DENY\n").unwrap();
        std::fs::write(dir.join("_redirects"), b"/old /new 301\n").unwrap();
        std::fs::write(
            dir.join("_routes.json"),
            br#"{"version":1,"include":["/api/*"],"exclude":["/api/public/*"]}"#,
        )
        .unwrap();
        let pending = scan_assets_dir(&root, &assets(None), &[]).expect("valid config assets");

        // Non-UTF-8 `_headers` would 503 every asset request.
        std::fs::write(dir.join("_headers"), b"/*\n  X-A: \xff\n").unwrap();
        assert!(scan_assets_dir(&root, &assets(None), &[]).is_err());
        std::fs::write(dir.join("_headers"), b"/*\n  X-Ok: yes\n").unwrap();
        // A `_routes.json` the provider would reject at routing time must
        // not reach the store: no include rules, an unsupported version,
        // and non-trailing wildcards all fail closed.
        for bad in [
            br#"{"version":1,"include":[]}"#.as_slice(),
            br#"{"version":2,"include":["/*"]}"#.as_slice(),
            br#"{"version":1,"include":["/api/*/x"]}"#.as_slice(),
        ] {
            std::fs::write(dir.join("_routes.json"), bad).unwrap();
            assert!(scan_assets_dir(&root, &assets(None), &[]).is_err());
        }
        std::fs::write(
            dir.join("_routes.json"),
            br#"{"version":1,"include":["/*"]}"#,
        )
        .unwrap();
        // Over the provider's parse cap, even though the generic asset
        // cap is larger.
        let mut big = String::from("/*\n");
        while big.len() <= of_provider::assets_headers::MAX_FILE_BYTES {
            big.push_str("# padding padding padding padding padding padding\n");
        }
        std::fs::write(dir.join("_headers"), big.as_bytes()).unwrap();
        assert!(scan_assets_dir(&root, &assets(None), &[]).is_err());
        std::fs::write(dir.join("_headers"), b"/*\n  X-Ok: yes\n").unwrap();

        // The upload path applies the same validation.
        use base64::Engine;
        let bad = b"/old /new 301\n\xff\n".to_vec();
        let sha = hex::encode(sha2::Sha256::digest(&bad));
        let manifest = serde_json::json!({
            "files": [{
                "mime": "text/plain",
                "path": "/_redirects",
                "sha256": sha,
                "size": bad.len(),
            }],
            "htmlHandling": "auto-trailing-slash",
            "notFoundHandling": "none",
            "schemaVersion": 1,
        });
        let mut objects = BTreeMap::new();
        objects.insert(sha, base64::engine::general_purpose::STANDARD.encode(&bad));
        let upload = UploadAssets {
            manifest: base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&manifest).unwrap()),
            objects,
        };
        assert!(upload_assets_verified(&upload).is_err());
        // A legitimate deployment still verifies (digest-keyed objects).
        let pending_ok = upload_assets_verified(&UploadAssets {
            manifest: base64::engine::general_purpose::STANDARD.encode(&pending.manifest_bytes),
            objects: pending
                .objects
                .iter()
                .map(|(d, b)| {
                    (
                        d.clone(),
                        base64::engine::general_purpose::STANDARD.encode(b),
                    )
                })
                .collect(),
        });
        assert!(pending_ok.is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod quotas_tests {
    use super::*;

    /// `[quotas]` is a partial override: an absent dimension takes the
    /// platform default (one shared source of truth), so
    /// `[quotas] cpuMs = 100` never forces the author to restate memory
    /// or subrequests.
    #[test]
    fn partial_quotas_normalize_to_platform_defaults() {
        let q: QuotasToml = toml::from_str("cpuMs = 100").unwrap();
        assert_eq!(q.memory_mb, WorkerQuotas::platform_default().memory_mb);
        assert_eq!(q.subrequests, WorkerQuotas::platform_default().subrequests);
        let out = normalize_quotas(Some(q)).unwrap();
        assert_eq!(out.cpu_ms, 100);
        assert_eq!(
            out,
            WorkerQuotas {
                cpu_ms: 100,
                ..WorkerQuotas::platform_default()
            }
        );
    }

    /// Absent `[quotas]` = platform defaults (stock workerd behaviour),
    /// not a zeroed limit.
    #[test]
    fn absent_quotas_are_platform_defaults() {
        assert_eq!(
            normalize_quotas(None).unwrap(),
            WorkerQuotas::platform_default()
        );
    }

    /// Default asset caps follow Cloudflare's documented Workers limits
    /// (20,000 files on the free plan, 25 MiB per file). The total is a
    /// local packer guard, not a Cloudflare limit.
    #[test]
    fn asset_limits_default_to_cloudflare_limits() {
        let limits = AssetLimits::default();
        assert_eq!(limits.max_files, 20_000);
        assert_eq!(limits.max_file_bytes, 25 * 1024 * 1024);
        assert_eq!(limits.max_total_bytes, 512 * 1024 * 1024);
    }

    /// Out-of-bounds values name the offending field — a deploy-time
    /// error instead of a generic protocol rejection.
    #[test]
    fn out_of_bounds_quotas_name_the_field() {
        for (toml_src, field) in [
            ("cpuMs = 0", "quotas.cpuMs"),
            ("cpuMs = 300001", "quotas.cpuMs"),
            ("memoryMb = 0", "quotas.memoryMb"),
            ("memoryMb = 4097", "quotas.memoryMb"),
            ("subrequests = 10001", "quotas.subrequests"),
            ("outboundConnections = 1025", "quotas.outboundConnections"),
        ] {
            let q: QuotasToml = toml::from_str(toml_src).unwrap();
            match normalize_quotas(Some(q)) {
                Err(LocalError::Worker(field_name)) => assert_eq!(field_name, field, "{toml_src}"),
                other => panic!("{toml_src}: expected Worker({field}), got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod tail_consumer_tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<TailConsumerToml> {
        names
            .iter()
            .map(|s| TailConsumerToml {
                service: (*s).to_string(),
            })
            .collect()
    }

    fn resolve(name: &str) -> Option<String> {
        Some(format!("w-{name}"))
    }

    /// Both lists share this resolver: self-targets are refused (no
    /// recursion bound), duplicates collapse, and the cap is enforced
    /// on the RESOLVED list.
    #[test]
    fn shared_invariants_hold_for_both_lists() {
        let got =
            resolve_tail_consumers(&list(&["a", "a", "b"]), "producer", "tail", &resolve).unwrap();
        assert_eq!(
            got.iter().map(|c| c.worker_id.as_str()).collect::<Vec<_>>(),
            vec!["w-a", "w-b"]
        );

        let err =
            resolve_tail_consumers(&list(&["producer"]), "producer", "tail", &resolve).unwrap_err();
        assert!(format!("{err:?}").contains("another worker"), "{err:?}");

        let many: Vec<TailConsumerToml> = (0..17)
            .map(|i| TailConsumerToml {
                service: format!("c{i}"),
            })
            .collect();
        let err =
            resolve_tail_consumers(&many, "producer", "streaming tail", &resolve).unwrap_err();
        assert!(format!("{err:?}").contains("16"), "{err:?}");
    }
}

#[cfg(test)]
mod module_rules_tests {
    use super::*;

    /// Mirrors `glob-to-regexp` ({globstar:true}) behavior — the
    /// oracle for every case below is wrangler's own regex.
    #[test]
    fn glob_match_semantics() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            // `**/*.txt` — globstar crosses dirs AND matches root.
            (
                "**/*.txt",
                &["a.txt", "d/a.txt", "d/e/a.txt"],
                &["a.txt2", "a.md", "d/a.txt.bak"],
            ),
            // `*.txt` — single star never crosses `/`.
            ("*.txt", &["a.txt"], &["d/a.txt", "a.txt2"]),
            (
                "lang/*.mjs",
                &["lang/a.mjs"],
                &["lang/d/a.mjs", "xlang/a.mjs"],
            ),
            // `?` is a LITERAL char (no `extended`) — `*.wasm?module`
            // matches the query-suffixed name only.
            (
                "**/*.wasm?module",
                &["a.wasm?module", "d/a.wasm?module"],
                &["a.wasmXmodule", "a.wasm"],
            ),
            // `[...]`/`{a,b}` are literal too.
            ("a[0-9].txt", &["a[0-9].txt"], &["a5.txt"]),
            ("{a,b}.txt", &["{a,b}.txt"], &["a.txt", "b.txt"]),
            // `a/**/b` — globstar consumes whole segments only; it may
            // not stop mid-segment.
            ("a/**/b", &["a/b", "a/x/b", "a/x/y/b"], &["a/xb", "a/bc"]),
            // `a/**/x` cannot stop mid-segment (`a/xyz` has no stop
            // where `x` aligns at a boundary).
            ("a/**/x", &["a/x", "a/d/x"], &["a/xyz", "a/xy/xz"]),
            // trailing `**` eats the rest including `/`.
            ("a/**", &["a/b", "a/x/y"], &["a", "ab"]),
            // `**` mid-segment collapses to a single `*`.
            ("a**b", &["axb", "ab"], &["a/x/b"]),
            // `.`/`+`/`(`... are literal.
            ("a+.txt", &["a+.txt"], &["aa.txt", "ax.txt"]),
            // `\.` escapes to a literal dot.
            ("a\\.txt", &["a.txt"], &["axtxt"]),
        ];
        for (pat, yes, no) in cases {
            for p in *yes {
                assert!(glob_match(pat, p), "{pat} should match {p}");
            }
            for p in *no {
                assert!(!glob_match(pat, p), "{pat} should NOT match {p}");
            }
        }
    }

    fn rules(src: &str) -> Vec<ModuleRuleToml> {
        let doc: toml::Value = toml::from_str(src).unwrap();
        let json = serde_json::to_value(&doc).unwrap();
        serde_json::from_value(json["moduleRules"].clone()).unwrap()
    }

    /// CF `parseRules`: a non-fallthrough rule completes its type —
    /// later same-type rules (incl. the implicit defaults) are dead.
    #[test]
    fn per_type_pruning() {
        let user = rules(
            r#"moduleRules = [
                { type = "Text", globs = ["**/*.md"] },
            ]"#,
        );
        let eff = effective_module_rules(&user).unwrap();
        // User Text rule completed `text` — the implicit Text default
        // is gone; Data/Wasm defaults remain.
        assert_eq!(
            eff.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            ["text", "data", "wasm"]
        );
        // With fallthrough the default survives and .txt still types.
        let user_ft = rules(
            r#"moduleRules = [
                { type = "Text", globs = ["**/*.md"], fallthrough = true },
            ]"#,
        );
        let eff = effective_module_rules(&user_ft).unwrap();
        assert_eq!(
            eff.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            ["text", "text", "data", "wasm"]
        );
        // `fallthrough = false` completes the type exactly like unset.
        let user_ff = rules(
            r#"moduleRules = [
                { type = "Text", globs = ["**/*.md"], fallthrough = false },
            ]"#,
        );
        assert_eq!(effective_module_rules(&user_ff).unwrap().len(), 3);
    }

    fn meta(src: &str) -> WorkerToml {
        toml::from_str(&format!(
            "name = \"w\"\nmainModule = \"index.mjs\"\ncompatibilityDate = \"2025-01-01\"\n{src}"
        ))
        .unwrap()
    }

    fn pack_modules(meta: &WorkerToml, files: &[(&str, &[u8])]) -> serde_json::Value {
        let files: BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.to_vec()))
            .collect();
        build_pack_json(meta, &files).unwrap().0["modules"].clone()
    }

    #[test]
    fn assemble_merges_hostname_provenance_in_legacy_order() {
        let m = meta(
            r#"hostnames = ["native.example.com", "shared.example.com"]
               routeHostnames = ["route.example.com", "shared.example.com"]
               customDomains = ["custom.example.com", "route.example.com"]"#,
        );
        let mut files = BTreeMap::new();
        files.insert("index.mjs".to_string(), b"export default {}".to_vec());
        let packed = assemble(
            Gathered {
                meta: m,
                files,
                skipped: Vec::new(),
                pending_assets: None,
                flagship_apps: None,
                source_map: None,
            },
            &DeployOverrides::default(),
            "tenant",
            &|_| None,
            None,
        )
        .unwrap();
        assert_eq!(
            packed.hostnames,
            vec![
                "native.example.com",
                "shared.example.com",
                "route.example.com",
                "custom.example.com"
            ]
        );
    }

    #[test]
    fn rules_classify_gathered_files() {
        let m = meta(
            // `fallthrough = true` keeps the implicit Text default
            // alive so `.html` still classifies (pruning semantics
            // are covered separately in `per_type_pruning`).
            r#"moduleRules = [
                { type = "Text", globs = ["**/*.md"], fallthrough = true },
                { type = "Data", globs = ["**/*.js"], fallthrough = true },
            ]"#,
        );
        let mods = pack_modules(
            &m,
            &[
                ("index.mjs", b"export default {}".as_slice()),
                ("readme.md", b"# hi".as_slice()),
                ("data.js", b"1".as_slice()),
                ("page.html", b"<p/>".as_slice()), // implicit Text default
                ("raw.bin", b"\x01".as_slice()),   // implicit Data default
                ("lib.mjs", b"export {}".as_slice()),
            ],
        );
        assert_eq!(mods["readme.md"], serde_json::json!({"text": "# hi"}));
        assert_eq!(mods["data.js"], serde_json::json!({"data_b64": "MQ=="}));
        assert_eq!(mods["page.html"], serde_json::json!({"text": "<p/>"}));
        assert_eq!(mods["raw.bin"], serde_json::json!({"data_b64": "AQ=="}));
        // Extension table still covers unmatched files; the entry is
        // never rule-typed even though `**/*.js`-style globs exist.
        assert_eq!(mods["lib.mjs"], serde_json::json!("export {}"));
        assert_eq!(mods["index.mjs"], serde_json::json!("export default {}"));
    }

    /// The entry is never retyped by rules — `{ Data: ["**/*.mjs"] }`
    /// cannot turn the main module into a data blob (CF: the entry is
    /// the bundle, not an external module).
    #[test]
    fn entry_skips_rule_typing() {
        let m = meta(r#"moduleRules = [{ type = "Data", globs = ["**/*.mjs"] }]"#);
        let mods = pack_modules(
            &m,
            &[
                ("index.mjs", b"export default {}".as_slice()),
                ("lib.mjs", b"export {}".as_slice()),
            ],
        );
        assert_eq!(mods["index.mjs"], serde_json::json!("export default {}"));
        assert_eq!(
            mods["lib.mjs"],
            serde_json::json!({"data_b64": "ZXhwb3J0IHt9"})
        );
    }

    /// `base_dir` scopes rule evaluation (CF `moduleRoot`): a file
    /// outside the root is not a candidate and falls back to the
    /// extension table.
    #[test]
    fn base_dir_scopes_rule_evaluation() {
        let m = toml::from_str::<WorkerToml>(
            "name = \"w\"\nmainModule = \"src/index.mjs\"\ncompatibilityDate = \"d\"\nbaseDir = \"src\"\nmoduleRules = [{ type = \"Data\", globs = [\"*.mjs\"] }]",
        )
        .unwrap();
        let mods = pack_modules(
            &m,
            &[
                ("src/index.mjs", b"export default {}".as_slice()),
                ("src/lib.mjs", b"export {}".as_slice()),
                ("lib.mjs", b"export {}".as_slice()),
            ],
        );
        // `src/lib.mjs` evaluates as `lib.mjs` — `*.mjs` matches.
        assert_eq!(
            mods["src/lib.mjs"],
            serde_json::json!({"data_b64": "ZXhwb3J0IHt9"})
        );
        // `lib.mjs` at the project root is outside `src/` — not a
        // candidate, extension table types it.
        assert_eq!(mods["lib.mjs"], serde_json::json!("export {}"));
        assert_eq!(
            mods["src/index.mjs"],
            serde_json::json!("export default {}")
        );
    }

    /// Without `base_dir`, the `main` directory is the rule root.
    #[test]
    fn main_dir_is_the_default_rule_root() {
        let m = toml::from_str::<WorkerToml>(
            "name = \"w\"\nmainModule = \"src/index.mjs\"\ncompatibilityDate = \"d\"\nmoduleRules = [{ type = \"Data\", globs = [\"*.txt\"] }]",
        )
        .unwrap();
        let mods = pack_modules(
            &m,
            &[
                ("src/index.mjs", b"export default {}".as_slice()),
                ("src/a.txt", b"x".as_slice()),
                ("b.txt", b"x".as_slice()),
            ],
        );
        // `src/a.txt` → `a.txt` matches `*.txt`; root `b.txt` is
        // outside `src/` but the implicit Text default still types it
        // (its `**/*.txt` crosses the boundary? no — `b.txt` is
        // outside the root, so NO rule sees it → extension table).
        assert_eq!(mods["src/a.txt"], serde_json::json!({"data_b64": "eA=="}));
        assert_eq!(mods["b.txt"], serde_json::json!({"text": "x"}));
    }

    fn container_meta(image: &str) -> WorkerToml {
        let mut meta = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
image = "{image}"
"#
        ));
        meta.compatibility_flags = vec!["containers_pid_namespace".to_string()];
        meta
    }

    fn assemble_container(meta: WorkerToml) -> Result<PackedWorker, LocalError> {
        assemble_container_with_resolver(meta, &|_| None)
    }

    fn assemble_container_with_resolver(
        meta: WorkerToml,
        resolve_worker: &dyn Fn(&str) -> Option<String>,
    ) -> Result<PackedWorker, LocalError> {
        let files: BTreeMap<String, Vec<u8>> =
            [("index.mjs".to_string(), b"export default {}".to_vec())].into();
        let ctx = DoPackCtx {
            pepper: [7; 32],
            prior_classes: &[],
            deleted_unique_keys: &[],
        };
        assemble(
            Gathered {
                meta,
                files,
                skipped: Vec::new(),
                pending_assets: None,
                flagship_apps: None,
                source_map: None,
            },
            &DeployOverrides::default(),
            "tenant",
            resolve_worker,
            Some(&ctx),
        )
    }

    #[test]
    fn containers_resolve_to_signed_digest_declarations() {
        let digest = format!("registry.example/nginx@sha256:{}", "a".repeat(64));
        let packed = assemble_container(container_meta(&digest)).unwrap();
        assert_eq!(packed.containers.len(), 1);
        let container = &packed.containers[0];
        assert_eq!(container.class_name, "Counter");
        assert_eq!(container.image_name.as_deref(), Some(digest.as_str()));
        assert_eq!(
            container.instance,
            Some(
                snapshot_protocol::compute_desired::ContainerInstanceDesired {
                    vcpu_micros: 62_500,
                    memory_mib: 256,
                    disk_mb: 2_000,
                }
            )
        );
        assert!(container.named_images.is_empty());
        assert_eq!(
            packed.durable_object_classes[0].class_name,
            container.class_name
        );
    }

    #[test]
    fn container_instance_types_resolve_and_fail_closed() {
        let image = format!("registry.example/nginx@sha256:{}", "a".repeat(64));
        let mut named = container_meta(&image);
        named.containers[0].instance_type = Some(ContainerInstanceTypeToml::Named("dev".into()));
        let packed = assemble_container(named).unwrap();
        assert_eq!(packed.containers[0].instance.unwrap().vcpu_micros, 62_500);

        let mut standard = container_meta(&image);
        standard.containers[0].instance_type =
            Some(ContainerInstanceTypeToml::Named("standard".into()));
        let packed = assemble_container(standard).unwrap();
        assert_eq!(
            packed.containers[0].instance.unwrap(),
            snapshot_protocol::compute_desired::ContainerInstanceDesired {
                vcpu_micros: 500_000,
                memory_mib: 4_096,
                disk_mb: 8_000,
            }
        );

        let mut custom = container_meta(&image);
        custom.containers[0].instance_type = Some(ContainerInstanceTypeToml::Custom(
            ContainerCustomInstanceToml {
                vcpu: 0.125,
                memory_mib: 512,
                disk_mb: 3_000,
            },
        ));
        let packed = assemble_container(custom).unwrap();
        assert_eq!(packed.containers[0].instance.unwrap().vcpu_micros, 125_000);

        for custom in [
            ContainerCustomInstanceToml {
                vcpu: 0.0625001,
                memory_mib: 512,
                disk_mb: 3_000,
            },
            ContainerCustomInstanceToml {
                vcpu: 5.0,
                memory_mib: 512,
                disk_mb: 3_000,
            },
            ContainerCustomInstanceToml {
                vcpu: 1.0,
                memory_mib: 128,
                disk_mb: 3_000,
            },
            ContainerCustomInstanceToml {
                vcpu: 1.0,
                memory_mib: 512,
                disk_mb: 1_000,
            },
        ] {
            let mut invalid = container_meta(&image);
            invalid.containers[0].instance_type = Some(ContainerInstanceTypeToml::Custom(custom));
            assert!(assemble_container(invalid).is_err());
        }
    }

    #[test]
    fn containers_fail_closed_on_mutable_missing_or_unbound_class() {
        let mutable = assemble_container(container_meta("registry.example/nginx:latest"));
        assert!(mutable.is_err());

        let missing = meta(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
"#,
        );
        assert!(assemble_container(missing).is_err());

        let unbound = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[containers]]
className = "Counter"
image = "registry.example/nginx@sha256:{}"
"#,
            "a".repeat(64)
        ));
        assert!(assemble_container(unbound).is_err());
    }

    #[test]
    fn containers_reject_legacy_host_pid_namespace_semantics() {
        let digest = format!("registry.example/nginx@sha256:{}", "a".repeat(64));
        let legacy = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
image = "{digest}"
"#
        ));
        let err = match assemble_container(legacy) {
            Ok(_) => panic!("legacy host pid namespace must fail"),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("containers_pid_namespace"), "{err}");

        let mut dated = container_meta(&digest);
        dated.compatibility_flags.clear();
        dated.compatibility_date = "2026-04-01".to_string();
        assert!(assemble_container(dated).is_ok());

        let mut disabled = container_meta(&digest);
        disabled.compatibility_flags = vec!["no_containers_pid_namespace".to_string()];
        assert!(assemble_container(disabled).is_err());
    }

    #[test]
    fn containers_reject_duplicate_non_sqlite_cross_script_and_bad_policy() {
        let image = format!("registry.example/nginx@sha256:{}", "a".repeat(64));

        let duplicate = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
image = "{image}"
[[containers]]
className = "Counter"
image = "{image}"
"#
        ));
        assert!(assemble_container(duplicate).is_err());

        let non_sqlite = meta(&format!(
            r#"[[durableObjectMigrations]]
newClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
image = "{image}"
"#
        ));
        assert!(assemble_container(non_sqlite).is_err());

        let cross_script = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
scriptName = "peer"
[[containers]]
className = "Counter"
image = "{image}"
"#
        ));
        assert!(assemble_container_with_resolver(cross_script, &|name| {
            (name == "peer").then(|| "w-peer".to_string())
        })
        .is_err());

        let bad_policy = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
schedulingPolicy = "spot"
image = "{image}"
"#
        ));
        assert!(assemble_container(bad_policy).is_err());
    }

    #[test]
    fn wrangler_containers_survive_gather_and_pack() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.mjs"), "export default {}").unwrap();
        std::fs::write(
            dir.path().join("wrangler.toml"),
            format!(
                r#"name = "svc"
main = "index.mjs"
compatibility_date = "2026-04-01"
no_bundle = true

[durable_objects]
bindings = [{{ name = "COUNTER", class_name = "Counter" }}]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["Counter"]

[[containers]]
class_name = "Counter"
image = "registry.example/nginx@sha256:{}"
"#,
                "a".repeat(64)
            ),
        )
        .unwrap();
        let gathered = gather_dir(dir.path()).unwrap();
        assert_eq!(gathered.meta.containers.len(), 1);
        let packed = assemble_container(gathered.meta).unwrap();
        assert_eq!(packed.containers.len(), 1);
        assert_eq!(
            packed.containers[0].image_name.as_deref(),
            Some(format!("registry.example/nginx@sha256:{}", "a".repeat(64)).as_str())
        );
    }

    #[test]
    fn durable_object_containers_carry_digest_pinned_named_images() {
        let digest = "b".repeat(64);
        let m = meta(&format!(
            r#"[[durableObjectMigrations]]
newSqliteClasses = ["Counter"]
[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"
[[containers]]
className = "Counter"
schedulingPolicy = "durable_object"
[containers.images]
web = "registry.example/web@sha256:{digest}"
"#
        ));
        let mut m = m;
        m.compatibility_flags = vec!["containers_pid_namespace".to_string()];
        let packed = assemble_container(m).unwrap();
        assert_eq!(packed.containers[0].named_images.len(), 1);
        assert_eq!(packed.containers[0].named_images[0].name, "web");
        assert_eq!(
            packed.containers[0].named_images[0].image,
            format!("registry.example/web@sha256:{digest}")
        );
        assert!(packed.containers[0].image_name.is_none());
    }

    /// Invalid rule types in a native `moduleRules` fail closed at the
    /// pack boundary even without normalize having run.
    #[test]
    fn bad_rule_types_fail_closed() {
        let m = meta(r#"moduleRules = [{ type = "PythonModule", globs = ["**/*.py"] }]"#);
        let files: BTreeMap<String, Vec<u8>> =
            [("index.mjs".to_string(), b"export default {}".to_vec())].into();
        assert!(build_pack_json(&m, &files).is_err());
    }
}

#[cfg(test)]
mod vectorize_tests {
    use super::*;

    #[test]
    fn derive_index_id_is_26_hex_and_deterministic() {
        let a = derive_index_id("tenant-1", "docs-ix").unwrap();
        let b = derive_index_id("tenant-1", "docs-ix").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 26);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        // Different tenant or index name → different id.
        assert_ne!(a, derive_index_id("tenant-2", "docs-ix").unwrap());
        assert_ne!(a, derive_index_id("tenant-1", "other-ix").unwrap());
        // Rejected shapes.
        assert!(derive_index_id("t", "").is_err());
        assert!(derive_index_id("t", "UPPER").is_err());
        assert!(derive_index_id("t", "has_underscore").is_err());
        assert!(derive_index_id("t", &"x".repeat(65)).is_err());
    }

    #[test]
    fn gather_bundled_assets_only_injects_stub_without_bundler() {
        // The synthesized assets-only main has no entry file on disk —
        // bundling must be bypassed entirely and the final-form stub
        // injected as the only module.
        let dir = tempfile::tempdir().unwrap();
        let mut meta: WorkerToml = toml::from_str(&format!(
            "name = \"w\"\nmainModule = \"{}\"\ncompatibilityDate = \"d\"\n",
            ASSETS_ONLY_MAIN
        ))
        .unwrap();
        let scanned = BTreeMap::new();
        let mut skipped = Vec::new();
        let (files, source_map) =
            gather_bundled(dir.path(), &mut meta, scanned, &mut skipped, false).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(source_map, None);
        assert_eq!(
            files.get(ASSETS_ONLY_MAIN).map(|b| b.as_slice()),
            Some(ASSETS_ONLY_SOURCE.as_bytes())
        );
    }

    #[test]
    fn vectorize_toml_deserializes_spec() {
        let b: BindingsToml = toml::from_str(
            r#"
            [vectorize.VEC]
            index_name = "docs-ix"
            dimensions = 768
            metric = "cosine"
            "#,
        )
        .unwrap();
        let spec = b.vectorize.get("VEC").unwrap();
        assert_eq!(spec.index_name, "docs-ix");
        assert_eq!(spec.dimensions, 768);
        assert_eq!(spec.metric, "cosine");
        // Unknown keys fail closed.
        assert!(toml::from_str::<BindingsToml>(
            "[vectorize.VEC]\nindex_name = \"x\"\ndimensions = 1\nmetric = \"cosine\"\nbogus = 1\n"
        )
        .is_err());
    }
}

#[cfg(test)]
mod dot_dir_scan_tests {
    use super::bundle_files::read_confined_external;
    use super::*;

    fn meta_with_main(main: &str) -> WorkerToml {
        toml::from_str(&format!(
            "name = \"w\"\nmainModule = \"{main}\"\ncompatibilityDate = \"d\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn dot_roots_is_outermost_dot_dir_of_main() {
        let roots = |m: &str| dot_roots(&meta_with_main(m));
        assert_eq!(roots(".output/server/index.mjs"), vec![".output"]);
        assert_eq!(roots(".open-next/worker.js"), vec![".open-next"]);
        assert_eq!(roots("app/.gen/.x/main.js"), vec!["app/.gen"]);
        assert!(roots("src/index.ts").is_empty());
        assert!(roots("index.ts").is_empty());
        // A dot-prefixed entry FILE opens no directory.
        assert!(roots(".main.js").is_empty());
        // Never-scanned dirs stay closed even when named explicitly.
        assert!(roots(".git/x.js").is_empty());
        assert!(roots(".of/x.js").is_empty());
    }

    #[test]
    fn upload_paths_allow_dot_dirs_only_under_main_root() {
        let roots = vec![".open-next".to_string()];
        assert!(valid_module_rel(".open-next/worker.js", &roots));
        assert!(valid_module_rel(
            ".open-next/.build/durable-objects/queue.js",
            &roots
        ));
        assert!(!valid_module_rel(".open-next/.env", &roots));
        assert!(!valid_module_rel(".open-next/.git/config.js", &roots));
        assert!(!valid_module_rel(".open-next/node_modules/x.js", &roots));
        assert!(!valid_module_rel(".next/server.js", &roots));
        assert!(!valid_module_rel(".open-nextx/a.js", &roots));
        assert!(!valid_module_rel(".open-next/worker.js", &[]));
        assert!(valid_module_rel("src/index.js", &[]));
    }

    /// Nitro `cloudflare_module` layout, straight from `.output/`
    /// (no copy-to-`out/` workaround): main and its chunks are
    /// scanned, `[assets]` under the same dot-dir is packed as assets
    /// (not modules), and unrelated dot paths stay excluded.
    #[test]
    fn gather_scans_main_dot_dir_subtree() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        for d in [
            ".output/server/chunks/.nested",
            ".output/public/_nuxt",
            ".nuxt",
            ".git",
            "node_modules/x",
        ] {
            std::fs::create_dir_all(p.join(d)).unwrap();
        }
        std::fs::write(
            p.join(".output/server/index.mjs"),
            "import './chunks/a.mjs'; export default {}",
        )
        .unwrap();
        std::fs::write(p.join(".output/server/chunks/a.mjs"), "export {}").unwrap();
        std::fs::write(p.join(".output/server/chunks/.nested/b.mjs"), "export {}").unwrap();
        std::fs::write(p.join(".output/server/.DS_Store"), "x").unwrap();
        std::fs::write(p.join(".output/public/_nuxt/app.js"), "1").unwrap();
        std::fs::write(p.join(".output/public/index.html"), "<p>").unwrap();
        std::fs::write(p.join(".nuxt/types.mjs"), "export {}").unwrap();
        std::fs::write(p.join(".git/HEAD"), "ref").unwrap();
        std::fs::write(p.join("node_modules/x/i.js"), "1").unwrap();
        std::fs::write(
            p.join("wrangler.jsonc"),
            r#"{
  "name": "nuxt",
  "main": ".output/server/index.mjs",
  "compatibility_date": "2025-09-01",
  "no_bundle": true,
  "assets": { "directory": ".output/public", "binding": "ASSETS" }
}"#,
        )
        .unwrap();
        let g = gather_dir(p).unwrap();
        let names: Vec<&str> = g.files.keys().map(String::as_str).collect();
        assert!(names.contains(&".output/server/index.mjs"), "{names:?}");
        assert!(names.contains(&".output/server/chunks/a.mjs"), "{names:?}");
        assert!(
            names.contains(&".output/server/chunks/.nested/b.mjs"),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .all(|n| !n.starts_with(".output/public") && !n.ends_with(".DS_Store")),
            "{names:?}"
        );
        assert!(
            names.iter().all(|n| !n.starts_with(".nuxt")
                && !n.starts_with(".git")
                && !n.starts_with("node_modules")),
            "{names:?}"
        );
        let assets = g.pending_assets.expect("assets packed");
        let manifest: serde_json::Value = serde_json::from_slice(&assets.manifest_bytes).unwrap();
        let text = manifest.to_string();
        assert!(text.contains("/_nuxt/app.js"), "{text}");
        assert!(text.contains("/index.html"), "{text}");
        // The packed worker round-trips through the remote-deploy
        // upload check (`of deploy` against a remote plane).
        let roots = dot_roots(&g.meta);
        for rel in g.files.keys() {
            assert!(valid_module_rel(rel, &roots), "{rel}");
        }
    }

    #[test]
    fn read_confined_external_rejects_symlinks_and_parent_escape() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"host-secret").unwrap();

        let proj = tempfile::tempdir().unwrap();
        let nm = proj.path().join("node_modules/pkg");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::write(nm.join("ok.txt"), b"safe").unwrap();
        assert_eq!(
            read_confined_external(proj.path(), "node_modules/pkg/ok.txt", &[]).unwrap(),
            b"safe"
        );
        assert!(read_confined_external(proj.path(), "../secret.txt", &[]).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, nm.join("link.txt")).unwrap();
            assert!(
                read_confined_external(proj.path(), "node_modules/pkg/link.txt", &[]).is_err(),
                "symlink inside node_modules must be rejected"
            );
        }
    }

    #[test]
    fn read_confined_external_reads_the_pnpm_store() {
        // Bundled externals from a pnpm install arrive as the resolver's
        // real path inside node_modules/.pnpm.
        let proj = tempfile::tempdir().unwrap();
        let pkg = proj
            .path()
            .join("node_modules/.pnpm/pkg@1.0.0/node_modules/pkg");
        std::fs::create_dir_all(pkg.join(".of")).unwrap();
        std::fs::write(pkg.join("x.wasm"), b"wasm").unwrap();
        std::fs::write(pkg.join(".of/x.wasm"), b"hidden").unwrap();
        assert_eq!(
            read_confined_external(
                proj.path(),
                "node_modules/.pnpm/pkg@1.0.0/node_modules/pkg/x.wasm",
                &[]
            )
            .unwrap(),
            b"wasm"
        );
        assert!(read_confined_external(
            proj.path(),
            "node_modules/.pnpm/pkg@1.0.0/node_modules/pkg/.of/x.wasm",
            &[]
        )
        .is_err());
    }

    #[test]
    fn read_confined_external_rejects_hidden_paths_even_through_symlinked_dirs() {
        let proj = tempfile::tempdir().unwrap();
        for d in [".of/keys", ".open-next/.build", "node_modules/pkg"] {
            std::fs::create_dir_all(proj.path().join(d)).unwrap();
        }
        std::fs::write(proj.path().join(".of/keys/signing.seed"), b"ED25519-SEED").unwrap();
        std::fs::write(proj.path().join(".open-next/.build/data.txt"), b"data").unwrap();

        assert!(matches!(
            read_confined_external(proj.path(), ".of/keys/signing.seed", &[]),
            Err(LocalError::Worker("external module hidden"))
        ));
        assert!(matches!(
            read_confined_external(proj.path(), ".git/config", &[]),
            Err(LocalError::Worker("external module hidden"))
        ));
        let roots = vec![".open-next".to_string()];
        assert_eq!(
            read_confined_external(proj.path(), ".open-next/.build/data.txt", &roots).unwrap(),
            b"data"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                proj.path().join(".of/keys"),
                proj.path().join("node_modules/pkg/keys-link"),
            )
            .unwrap();
            assert!(
                matches!(
                    read_confined_external(
                        proj.path(),
                        "node_modules/pkg/keys-link/signing.seed",
                        &[],
                    ),
                    Err(LocalError::Worker("external module hidden"))
                ),
                "a visible node_modules path must not resolve into .of"
            );
        }
    }
}
