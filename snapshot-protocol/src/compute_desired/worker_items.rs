//! `WorkerDesired` members other than bindings: Durable Object classes, containers, workflows, tail and queue consumers, assets, routes, crons and quotas.

use super::*;

/// P3c-1 `durableObjectClasses[]`: one DO class declared by this worker.
/// Corresponds to wrangler `new_sqlite_classes` (`enableSql=true`) or
/// `new_classes` (`enableSql=false` -- under localDisk both use the same sqlite
/// backend, and `enableSql` only controls whether `state.storage.sql` is exposed, aligning with CF's
/// KV/SQLite backend semantics).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoClassDesired {
    /// Exported JS class name; unique per worker (JS identifier).
    pub class_name: String,
    /// Server-minted storage identity, `^[0-9a-f]{64}$` — HMAC over
    /// (tenant, worker, class) derived from deployment-secret key
    /// material (doc §6). Determines the per-class subdirectory under
    /// the worker's `localDisk` dir; stable across generations,
    /// versions and `renamed_classes` lineages. NEVER user input.
    pub unique_key: String,
    /// `true` → `ctx.storage.sql.*` surface enabled (SQLite classes);
    /// `false` → KV surface only (KV classes on the same sqlite store).
    pub enable_sql: bool,
    /// DO1 `transferred_classes` lineage marker — the worker whose
    /// DO-storage segment may still hold the data dir for
    /// `unique_key`. The cell MUST move
    /// `<tenant>/<from_worker_id>/<unique_key>` to this worker's
    /// segment (same-tenant atomic rename, epoch-fenced) before
    /// serving the class; absent → no transfer lineage. Old cells
    /// `deny_unknown_fields` → fail closed on this field, never open
    /// an empty dir (rollback-safe).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_worker_id: Option<String>,
}

/// Version-scoped container instance resource ceiling. The control plane
/// resolves CF instance-type names/aliases before publication; the signed wire
/// carries only explicit resources so runtime enforcement does not depend on
/// alias tables. `diskMb` is part of the declared CF shape, but current Docker
/// enforcement covers CPU/memory only (see container-agent docs).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerInstanceDesired {
    /// vCPU allocation in micro-cores: 1/16 vCPU is 62_500; maximum 4 vCPU.
    /// Integer representation keeps the signed canonical form exact and total.
    pub vcpu_micros: u32,
    /// Memory allocation in MiB, 256..=12288.
    pub memory_mib: u32,
    /// Disk allocation in MB, 2000..=20000.
    pub disk_mb: u32,
}

impl ContainerInstanceDesired {
    pub fn valid(&self) -> bool {
        (62_500..=4_000_000).contains(&self.vcpu_micros)
            && (256..=12_288).contains(&self.memory_mib)
            && (2_000..=20_000).contains(&self.disk_mb)
    }
}

/// M2.2: one container-enabled Durable Object class declaration.
///
/// The signed wire carries only runtime-ready, immutable image references —
/// Dockerfile paths and mutable tags must be resolved by the control plane's
/// supply-chain layer before publication. Privileges are deliberately not
/// representable here: workerd's `ContainerOptions.privileges` can grant host
/// access, so the renderer emits the platform constant empty privilege set
/// and tenant input can never widen it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerDesired {
    /// Durable Object class declared by THIS worker. The class must be
    /// SQLite-backed because container-enabled DOs are container-coupled
    /// actors, not legacy KV-surface namespaces.
    pub class_name: String,
    /// CF scheduling policy. `default` carries one application-wide
    /// image; `durable_object` leaves startup image selection to DO code.
    pub scheduling_policy: ContainerSchedulingPolicy,
    /// Static default-policy instance ceiling. Absent means the CF default
    /// (`lite`); durable-object runtime-selected instances are not yet
    /// representable/enforced by the Docker backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<ContainerInstanceDesired>,
    /// Default-policy application concurrency ceiling. Absent means the CF
    /// default (20); durable-object scheduling forbids the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instances: Option<u32>,
    /// Default-policy immutable image reference (`...@sha256:<64 hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    /// Host-only registry credential reference authorized for `imageName`.
    /// Present only when the control plane's immutable supply-chain
    /// substitution produced the reference; user-supplied references never
    /// carry platform credential authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_credential_ref: Option<String>,
    /// Named images exposed through `ctx.container.images` for the
    /// durable-object scheduling policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_images: Vec<ContainerNamedImageDesired>,
}

/// CF `scheduling_policy` values on wrangler `[[containers]]`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ContainerSchedulingPolicy {
    /// Application-wide config-selected image.
    #[serde(rename = "default")]
    Default,
    /// DO code selects a named/digest image at `ctx.container.start()`.
    #[serde(rename = "durable_object")]
    DurableObject,
}

/// One `ctx.container.images.<name>` entry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerNamedImageDesired {
    /// Image alias, 1..=128 bytes, no control characters.
    pub name: String,
    /// Immutable image reference (`...@sha256:<64 hex>`).
    pub image: String,
    /// Host-only registry credential reference authorized for this image.
    /// Absent means anonymous preparation only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

/// W1: one wrangler `[[workflows]]` declaration, normalized. The
/// workflows Engine is a Durable Object class named `Engine` owned by
/// an internal per-workflow service worker; `unique_key` is its
/// server-minted storage identity (same HMAC domain as DO classes,
/// `of-wf:` prefix) — NEVER user input. W7: `script_name` may
/// point at ANOTHER same-tenant worker (`service_worker_id`,
/// resolved server-side like [`DoBindingDesired::service_worker_id`]);
/// the engine service, DO storage, loopback and ops facade then live
/// under the DEFINING worker — CF's `script_name` ownership rule.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowDesired {
    /// Workflow name (wrangler `name`), `^[A-Za-z0-9_-]{1,64}$`.
    /// Unique per worker; also emitted as the engine's WORKFLOW_NAME.
    pub name: String,
    /// env binding name (wrangler `binding`), JS identifier; unique
    /// against every other binding on the worker.
    pub binding: String,
    /// Exported `WorkflowEntrypoint` class name in the defining
    /// worker (`service_worker_id` target, else this worker).
    pub class_name: String,
    /// wrangler `script_name` — a SAME-TENANT worker exporting
    /// `class_name`; server-resolved, `None` = own worker. Serialized
    /// only when set: pre-W7 cells parse same-worker specs unchanged
    /// and fail closed on `deny_unknown_fields` for cross-worker ones
    /// (deploy also gates on the `workflowsCrossWorker` capability).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_worker_id: Option<String>,
    /// Server-minted storage identity for the Engine DO namespace,
    /// `^[0-9a-f]{64}$` — HMAC over (tenant, worker, workflow name).
    /// Determines the engine subdirectory under the defining
    /// worker's `localDisk` dir (`service_worker_id` target, else
    /// the declarer); stable across generations.
    pub unique_key: String,
    /// wrangler `limits.steps` — emitted as the engine's STEP_LIMIT
    /// json binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits_steps: Option<u32>,
    /// `default_retention.success_retention` normalized to milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_retention_ms: Option<u64>,
    /// `default_retention.error_retention` normalized to milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_retention_ms: Option<u64>,
    /// Platform concurrency cap override (1..=4,500); absent = 4,500.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_limit: Option<u32>,
    /// Admission behavior when all concurrency slots are occupied:
    /// absent/`reject` preserves the legacy create error; `queue`
    /// durably queues new instances and releases slots during long waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_mode: Option<String>,
    /// Maximum number of newly created instances held in queued admission
    /// (1..=100,000); absent = 10,000. Waiting instances re-entering the
    /// scheduler are never rejected, but their queued rows count against the
    /// bound for later creates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_depth_limit: Option<u32>,
}

/// One wrangler `tail_consumers[]` entry, resolved to the consumer's
/// stable worker id at pack time. Cloudflare names the consumer by
/// script name; OpenFlare resolves that name inside the deploying
/// tenant and stores the identity so a later rename or a cross-tenant
/// reference can never re-point the designator. The tail handler is
/// best-effort (workerd drops events when the consumer is unavailable)
/// and MUST NOT be used for billing or audit.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TailConsumerDesired {
    /// Consumer worker id in the SAME tenant (never the producer itself).
    pub worker_id: String,
}

/// T37b `queueConsumers[]`: a worker's consumption relationship to a queue (not a binding --
/// it does not appear in `env.*` and only drives the dispatcher to deliver messages to the worker's
/// `queue(batch, env, ctx)` handler). Numeric bounds were checked against miniflare
/// `QueueConsumerOptionsSchema` (broker.worker.js:57-70):
/// `maxBatchSize`/`maxBatchTimeout`/`maxRetries`/`retryDelay`/`deadLetterQueue`;
/// `maxConcurrency` is the platform dispatch concurrency cap (miniflare does not model it, CF docs cap it at
/// 250 -- this field's cap is relaxed to 1000, see section 8 for platform semantics).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueConsumerDesired {
    /// Platform queue id (`^[a-z0-9]{26}$`).
    pub queue_id: String,
    /// Queue display name -- the first argument of `.queue(queueName)` and `batch.queue`.
    pub queue_name: String,
    /// Dead-letter queue id after consumption failures exceed the limit.
    /// The upstream control plane resolves it within the consumer's team.
    /// The cell additionally rejects a target that this snapshot shows is
    /// bound, consumed or dead-lettered by another tenant, and the queue
    /// store rejects a target owned by another tenant at write time.
    pub dead_letter_queue_id: Option<String>,
    /// Batch size 1..=100 (miniflare allows 0 -- 0 never dispatches and is a config error,
    /// rejected fail closed). Default 5.
    pub max_batch_size: Option<u32>,
    /// Seconds to wait for a batch to fill, 0..=60. Default 1.
    pub max_batch_timeout_secs: Option<u32>,
    /// Number of extra retries 0..=100 (total delivery cap = maxRetries+1). Default 2.
    pub max_retries: Option<u32>,
    /// Retry delay in seconds after consumption failure, 0..=86400. Default 0.
    pub retry_delay_secs: Option<u32>,
    /// Cap on in-flight batches for this queue, 1..=1000. Default 10.
    pub max_concurrency: Option<u32>,
}

/// `{"type":"assets"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetsBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// sha256 of the assets manifest, lowercase hex (64 chars).
    pub manifest_digest: String,
    /// Access grant for this binding (assets are read-only today).
    pub permissions: BindingPermissions,
    /// T31c: Cloudflare-compatible assets-first routing opt-in. Absent
    /// (every manifest published before T31c) keeps the historical
    /// worker-first wiring: the ingress socket targets the user
    /// worker directly and assets are only reachable through
    /// `env.ASSETS`. `true` emits a `router-<workerId>` system worker
    /// between socket and user worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_first: Option<bool>,
    /// T31c: `run_worker_first` — `true` invokes the user worker
    /// before any asset lookup; a list of `/`-prefixed glob rules
    /// routes matching paths worker-first while `!`-prefixed rules
    /// route assets-first. Only meaningful with `assets_first`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_worker_first: Option<RunWorkerFirst>,
    /// `assets.base_path` — the public URL prefix the manifest is
    /// mounted under (Wrangler 4.148+, 2026-11-11 changelog). Canonical
    /// stored form per workers-shared `normalizeBasePath`: either `/`
    /// or an absolute pathname with leading AND trailing slashes
    /// (`/blog/`). Absent is the root mount (pre-feature snapshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
}

/// T31c: `run_worker_first` — boolean switch or glob-rule list,
/// mirroring Wrangler/Miniflare `static_routing` semantics.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RunWorkerFirst {
    /// `runWorkerFirst = <bool>`.
    Bool(bool),
    /// `runWorkerFirst = ["/path", "!/asset-path", …]`.
    Rules(Vec<String>),
}

/// Wrangler bound: at most 100 `run_worker_first` rules.
pub const MAX_RUN_WORKER_FIRST_RULES: usize = 100;
/// Wrangler bound: each rule at most 100 bytes.
pub const MAX_RUN_WORKER_FIRST_RULE_LEN: usize = 100;

/// `base_path` canonical-form check — the desired protocol stores the
/// workers-shared `normalizeBasePath` OUTPUT (of-local performs the
/// normalization; anything malformed here is a corrupt snapshot):
/// exactly `/`, or `/seg/…/seg/` with no empty/dot/dotdot segments,
/// no `\`, no `?`/`#`, no `%`, no control bytes, ≤1024 bytes. Unicode
/// pathname bytes pass (upstream allows them).
pub fn valid_base_path(value: &str) -> bool {
    if value == "/" {
        return true;
    }
    if value.len() > 1024
        || !value.starts_with('/')
        || !value.ends_with('/')
        || value.contains(['\\', '?', '#', '%'])
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    // `/a/b/` splits to ["", "a", "b", ""] — the inner segments must
    // be non-empty (no `//`) and never dot/dotdot.
    value[1..value.len() - 1]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validate one `run_worker_first` rule set (Wrangler semantics):
/// every rule starts `/` or `!/`; ≤100 rules; ≤100 bytes each; no
/// duplicates; at least one non-`!` rule when `!` rules are present.
pub fn valid_run_worker_first_rules(rules: &[String]) -> bool {
    if rules.is_empty() || rules.len() > MAX_RUN_WORKER_FIRST_RULES {
        return false;
    }
    let mut seen = std::collections::HashSet::with_capacity(rules.len());
    let mut has_negative = false;
    let mut has_positive = false;
    for rule in rules {
        if rule.is_empty()
            || rule.len() > MAX_RUN_WORKER_FIRST_RULE_LEN
            || !rule.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return false;
        }
        let body = if let Some(rest) = rule.strip_prefix('!') {
            has_negative = true;
            rest
        } else {
            has_positive = true;
            rule.as_str()
        };
        if !body.starts_with('/') {
            return false;
        }
        if !seen.insert(rule.as_str()) {
            return false;
        }
    }
    !has_negative || has_positive
}

impl AssetsBinding {
    /// Whether the worker should get a `router-<id>` service — the
    /// Cloudflare assets-first path. Absent field ⇒ legacy wiring.
    pub fn assets_first_enabled(&self) -> bool {
        self.assets_first == Some(true)
    }
}

/// One public route for a worker.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteDesired {
    /// Lowercase DNS hostname, no wildcards; globally unique across the
    /// snapshot so one hostname can never fan out to two workers.
    pub hostname: String,
}

/// One cron trigger for a worker.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronDesired {
    /// Control-plane schedule identifier (idempotency/audit anchor).
    pub schedule_id: String,
    /// Standard 5-field cron expression
    /// (`minute hour day-of-month month day-of-week`).
    pub expression: String,
}

/// Per-isolate resource limits enforced by the runtime (W2 executor
/// limits); bounds here are protocol-level sanity caps — the control plane
/// applies stricter per-plan values.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerQuotas {
    /// CPU milliseconds per request.
    pub cpu_ms: u32,
    /// Isolate memory in MiB.
    pub memory_mb: u32,
    /// Outbound subrequests per request.
    pub subrequests: u32,
    /// Simultaneous outbound connections.
    pub outbound_connections: u32,
}

impl WorkerQuotas {
    /// The platform default set — what a worker that never declared
    /// `limits` carries. Rendering treats these values as "not
    /// declared": no `limits` dimension is emitted for them, so an
    /// undeclared worker keeps stock workerd behaviour.
    pub const fn platform_default() -> Self {
        Self {
            cpu_ms: DEFAULT_CPU_MS,
            memory_mb: DEFAULT_MEMORY_MB,
            subrequests: DEFAULT_SUBREQUESTS,
            outbound_connections: DEFAULT_OUTBOUND_CONNECTIONS,
        }
    }

    /// True when every dimension equals [`Self::platform_default`].
    pub fn is_platform_default(&self) -> bool {
        self.cpu_ms == DEFAULT_CPU_MS
            && self.memory_mb == DEFAULT_MEMORY_MB
            && self.subrequests == DEFAULT_SUBREQUESTS
            && self.outbound_connections == DEFAULT_OUTBOUND_CONNECTIONS
    }

    /// First dimension that differs from [`Self::platform_default`], in
    /// render order. `None` = nothing was explicitly declared.
    pub fn declared_deviation(&self) -> Option<&'static str> {
        if self.cpu_ms != DEFAULT_CPU_MS {
            return Some("cpuMs");
        }
        if self.memory_mb != DEFAULT_MEMORY_MB {
            return Some("memoryMb");
        }
        if self.subrequests != DEFAULT_SUBREQUESTS {
            return Some("subrequests");
        }
        if self.outbound_connections != DEFAULT_OUTBOUND_CONNECTIONS {
            return Some("outboundConnections");
        }
        None
    }

    /// True when at least one dimension this runtime generation can
    /// render (`cpuMs`, `memoryMb`, `subRequests`,
    /// `outboundConnections`) was declared, i.e. the cell must emit a
    /// `limits` block for this worker.
    ///
    /// `0` means "no declared budget" on any dimension ("unlimited" on
    /// the workerd side); it therefore needs no `limits` entry (omitted
    /// dimension = stock behaviour) and does not count as rendered.
    pub fn declares_enforceable_limit(&self) -> bool {
        (self.cpu_ms != DEFAULT_CPU_MS && self.cpu_ms > 0)
            || (self.memory_mb != DEFAULT_MEMORY_MB && self.memory_mb > 0)
            || (self.subrequests != DEFAULT_SUBREQUESTS && self.subrequests > 0)
            || (self.outbound_connections != DEFAULT_OUTBOUND_CONNECTIONS
                && self.outbound_connections > 0)
    }
}
