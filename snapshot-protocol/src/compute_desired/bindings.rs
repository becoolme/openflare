//! Binding payload types: `BindingDesired` and the per-kind binding structs, with their wire-level helpers.

use super::*;

/// A worker binding. Internally tagged on `type`
/// (`{"type":"kv",...}`); each variant carries the JS binding `name` plus
/// exactly the resource reference for its kind, except `json`, which is
/// the signed plaintext value of a typed variable. Secret material never
/// appears here.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum BindingDesired {
    /// Plaintext variable: reference into the per-version var store; the
    /// value itself is delivered out-of-band, never inside the snapshot.
    Var(VarBinding),
    /// `{"type":"json"}` — typed JSON variable (wrangler non-string
    /// `[vars]`): `env.<name>` is the parsed JSON value. The value is
    /// compact JSON text carried inside the signed snapshot so rollback
    /// restores the serving version's own value.
    Json(JsonBinding),
    /// Secret variable: reference into encrypted storage; the snapshot
    /// never carries the secret value.
    Secret(SecretBinding),
    /// Workers KV namespace owned by this tenant.
    Kv(KvBinding),
    /// R2 bucket owned by this tenant.
    R2(R2Binding),
    /// Hyperdrive-style Postgres database owned by this tenant.
    Pg(PgBinding),
    /// `{\"type\":\"hyperdrive\"}` — MIG-15.
    Hyperdrive(HyperdriveBinding),
    /// `{"type":"ratelimit"}` — MIG-16 in-process fixed-window limiter.
    Ratelimit(RatelimitBinding),
    /// Service binding to another worker of the SAME tenant.
    Service(ServiceBinding),
    /// Static assets manifest, content-addressed by digest.
    Assets(AssetsBinding),
    /// D1-style SQLite database (of-sql data plane, T34).
    D1(D1Binding),
    /// Queue producer binding (of-sql QueueBackend, T37).
    Queue(QueueBinding),
    /// K2 durable event-log produce binding (of-sql K2Backend) —
    /// `env.<name>.send(records)` per the CF K2 public contract.
    K2(K2Binding),
    /// `{"type":"sendEmail"}` — Email Sending binding
    /// (`env.<name>.send(msg)`): the provider relays through the
    /// configured upstream adapter (resend/smtp/cf/log); the binding
    /// carries CF's send-bindings restrictions only.
    SendEmail(SendEmailBinding),
    /// Durable Object namespace binding (P3c-1) — `env.<name>` is the
    /// stub factory (`idFromName`/`get`); the namespace's SQLite
    /// storage lives under the declaring worker's `localDisk` dir.
    DurableObject(DoBindingDesired),
    /// `{"type":"workerLoader"}` — Dynamic Workers loader (`env.<name>`
    /// is a `WorkerLoader`: `.get(name, () => code)` / `.load(code)`).
    /// Points at no provider resource; the tenant supplies code at
    /// runtime. Rendered as workerd `workerLoader` (experimental).
    WorkerLoader(WorkerLoaderBinding),
    /// `{"type":"images"}` — CF Images binding (`env.<name>` is an
    /// `ImagesBinding` with `.info()`/`.input().transform().output()`).
    /// Points at no provider resource: transforms run inside the
    /// facade worker on a vendored WASM engine (jSquash). Rendered
    /// as workerd `wrapped` → `cloudflare-internal:images-api` —
    /// the upstream Miniflare module name.
    Images(ImagesBinding),
    /// `{"type":"vectorize"}` — CF Vectorize index (`env.<name>` is the
    /// upstream `Vectorize` API: `describe/query/insert/upsert/
    /// getByIds/deleteByIds/queryById`). Rendered as `wrapped` →
    /// `cloudflare-internal:vectorize-api` → `facade-vectorize` →
    /// provider vectorize backend (sqlite-vec index files).
    Vectorize(VectorizeBinding),
    /// `{"type":"analyticsEngine"}` — Analytics Engine dataset
    /// (`env.<name>` is a `AnalyticsEngineDataset` with
    /// `writeDataPoint()`). Rendered as workerd `analyticsEngine`
    /// (experimental) targeting the tenant's AE ingest socket; the
    /// emitted service designator name IS the dataset name — workerd
    /// derives the event's `dataset` field from it.
    AnalyticsEngine(AnalyticsEngineBinding),
    /// `{"type":"unsafeEval"}` — CF `[[unsafe.bindings]]
    /// {type="unsafe_eval"}`: workerd's native `unsafeEval` binding —
    /// `env.<name>` is the `UnsafeEval` object (`.eval`/`.newFunction`/
    /// `.newWasmModule`) the worker can call; the global `eval()`/`new
    /// Function()` stay blocked in request handlers. It is the one raw
    /// binding type with no proper wrangler key that workerd runs;
    /// every other `unsafe.bindings` entry fails closed at parse.
    UnsafeEval(UnsafeEvalBinding),
    /// `{"type":"flagship"}` — Cloudflare Flagship feature-flag
    /// binding: `env.<name>` is the async evaluation API
    /// (`get`/`get*Value`/`get*Details`). `app_id` resolves to an app
    /// in the owning tenant's `flagshipApps`; flag content rides the
    /// tenant section so edits propagate without a redeploy. Rendered
    /// as a `wrapped` binding over the `cloudflare-internal:flagship`
    /// module.
    Flagship(FlagshipBinding),
    /// `{"type":"secretsStore"}` — CF Secrets Store binding:
    /// `env.<name>` is a `SecretsStoreSecret` RPC stub whose `get()`
    /// resolves to the secret's value (read-only, as on Cloudflare).
    /// Rendered as a service binding to the per-worker `secrets-store`
    /// bundled-module worker (`/workerd/secrets-store.js`); the VALUE
    /// never enters the config — it rides a `fromEnvironment`
    /// `env:<secret_name>` binding on that worker, resolved from the
    /// tenant's secret map by `secret_ref`.
    SecretsStore(SecretsStoreBinding),
    /// `{"type":"versionMetadata"}` — CF `[version_metadata]`:
    /// `env.<name>` is `{id, tag, timestamp}` describing the worker's
    /// active version. Rendered as a `json` binding; the values come
    /// from `active_version` (`version_id`/`tag`/`created_at`), never
    /// from the binding itself — version metadata is a property of the
    /// version, and keeping it there preserves content-addressed
    /// version dedup.
    VersionMetadata(VersionMetadataBinding),
    /// `{"type":"ai"}` — CF Workers AI binding (`env.<name>` is the
    /// upstream `Ai` API: `run`/`models`). Rendered as `wrapped` →
    /// `cloudflare-internal:ai-api` → `facade-ai` → the provider's AI
    /// route, which relays inference through the configured upstream
    /// adapter (OpenAI-compatible endpoint — OpenRouter, a Cloudflare
    /// AI Gateway, or any compatible API). The binding carries no
    /// resource reference and no upstream config: the upstream choice
    /// and credentials live in provider config, never in signed
    /// desired state (send-email precedent).
    Ai(AiBinding),
    /// `{"type":"browser"}` — CF Browser Rendering (`env.<name>` is the
    /// `Fetcher` `@cloudflare/puppeteer` drives: `/v1/devtools/browser`
    /// acquire/attach, `/v1/sessions|history|limits`). Rendered as a
    /// plain `service` binding to `facade-browser` (entrypoint
    /// `BrowserBinding`), which bridges the protocol onto the vendored
    /// kitesurf engine — no provider resource.
    Browser(BrowserBinding),
    /// `{"type":"containerService"}` — HTTP fetcher to a standalone
    /// container port on the SAME tenant network. Rendered as an
    /// `external` service to the runner's per-port unix socket.
    ContainerService(ContainerServiceBinding),
    /// `{"type":"mtlsCertificate"}` — client-certificate fetch; the
    /// snapshot carries only the certificate reference and rotation fence
    /// (key material rides the render-inputs credential channel).
    MtlsCertificate(MtlsCertificateBinding),
}

/// `{"type":"browser"}` — see [`BindingDesired::Browser`]. `name` is the
/// only field: sessions are tenant-scoped via `instanceId` in props and
/// the engine is platform-pinned, so there is no resource reference.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
}

/// `{"type":"ai"}` — see [`BindingDesired::Ai`]. The binding carries the
/// CF access grant only: which upstream the inference relays to (and
/// every credential for it) is provider/cell configuration, never part
/// of the signed version — a worker can never redirect or rekey the
/// upstream from a deploy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Access grant for this binding (`read` = inference permission).
    pub permissions: BindingPermissions,
}

/// `{"type":"flagship"}` — see [`BindingDesired::Flagship`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlagshipBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// The Flagship app this binding evaluates — must name an entry of
    /// the tenant's `flagshipApps` (checked in
    /// `ComputeDesired::validate`; needs tenant scope).
    pub app_id: String,
}

/// `{"type":"var"}` — see [`BindingDesired::Var`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VarBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Reference into the per-version var store.
    pub var_ref: String,
}

/// `{"type":"json"}` — see [`BindingDesired::Json`]. `value` is compact
/// JSON text (for example `42`, `true`, `null`, or an object/array).
/// Text rather than a nested `serde_json::Value` keeps fractional and
/// large JSON numbers outside the canonical-wire safe-integer constraint
/// and preserves the exact signed bytes for rendering.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JsonBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// JSON text rendered as a workerd `json` binding, at most
    /// [`MAX_JSON_BINDING_BYTES`] bytes.
    pub value: String,
}

/// `{"type":"secret"}` — reference only, never the value.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Reference into encrypted secret storage.
    pub secret_ref: String,
}

/// `{"type":"secretsStore"}` — see [`BindingDesired::SecretsStore`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretsStoreBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// CF `store_id` — names the account-level Secrets Store.
    pub store_id: String,
    /// CF `secret_name` — names the secret inside the store; also the
    /// `env:<secret_name>` key the bundled worker resolves.
    pub secret_name: String,
    /// Reference into the tenant's secret map (derived
    /// `secrets-store:{store_id}:{secret_name}` at pack time).
    pub secret_ref: String,
}

/// The secret-map ref a Secrets Store binding resolves —
/// `secrets-store:{store_id}:{secret_name}` (one derivation shared by
/// pack, render and docs).
pub fn secrets_store_secret_ref(store_id: &str, secret_name: &str) -> String {
    format!("secrets-store:{store_id}:{secret_name}")
}

/// `{"type":"versionMetadata"}` — see [`BindingDesired::VersionMetadata`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionMetadataBinding {
    /// Binding name (`env.<name>`), JS identifier — CF convention is
    /// `CF_VERSION_METADATA` but any name is accepted.
    pub name: String,
}

/// Access grant for a binding that has a provider data plane
/// (`kv`/`r2`/`pg`/`assets`). Required — the control plane states the
/// grant explicitly; `var`/`secret`/`service` bindings have no data-plane
/// grant to declare.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingPermissions {
    /// Read operations (kv get; r2 head/get/list; assets fetch; PG queries
    /// reading data).
    pub read: bool,
    /// Write operations (kv put/delete; r2 put/delete; PG queries
    /// mutating data). Always `false` for assets' current
    /// read-only surface.
    pub write: bool,
}

/// `{"type":"kv"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KvBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Platform-assigned KV namespace identifier.
    pub namespace_id: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// `{"type":"r2"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct R2Binding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Bucket name (lowercase DNS label, 3–63 chars).
    pub bucket: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// `{"type":"pg"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PgBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// `ofpg:<databaseTenantId>` — server-minted tenant reference;
    /// ownership is assigned control-plane-side, never by the worker.
    pub database_id: String,
    /// P1: render-inputs credential key (`ofpgcred:<id>`). Reference
    /// only — the token travels out-of-band in pg-credentials.json.
    /// Cells predating P1 reject this field via `deny_unknown_fields`
    /// (fail closed); serde default keeps pre-P1 snapshots loadable.
    #[serde(default)]
    pub credential_ref: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// `{"type":"hyperdrive"}` — MIG-15: Hyperdrive-compatible pg-wire
/// binding. The worker-visible value is a plain `json` env object
/// (`{connectionString, host, port, user, password, database}`) whose
/// host is the platform-minted `syntheticHost` — an unresolvable name
/// routed by the egress layer to the internal TCP target provider.
/// Real credentials never enter the isolate; `credentialRef` keys the
/// provider-held credential payload (same `ofpgcred:` channel as PG).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HyperdriveBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Server-minted binding identity: `ofhd:<tenantId>:<name>` from control,
    /// `ofhd:<tenantId>:<workerId>:<name>` from standalone `of-local`.
    pub binding_id: String,
    /// Synthetic internal hostname (`hd<hex24>.hyperdrive.of.internal`)
    /// the egress policy routes to the internal TCP provider.
    pub synthetic_host: String,
    /// Render-inputs credential key (`ofpgcred:<id>`). Reference only.
    pub credential_ref: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// Max `ratelimit` bindings per worker (MIG-16).
pub const MAX_RATELIMIT_BINDINGS_PER_WORKER: usize = 16;
/// Max `limit` of a ratelimit binding (MIG-16).
pub const MAX_RATELIMIT_LIMIT: u64 = 1_000_000;

/// `{"type":"ratelimit"}` — MIG-16 Workers Rate Limiting binding. The
/// counter lives in the facade-ratelimit system worker (process local,
/// approximate); scope is derived from tenant + `namespaceId` + `period`
/// from host-injected props, never from tenant input. No permissions: it grants
/// access to no platform resource.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RatelimitBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Decimal digits, 1..=32 chars (CF `namespace_id`).
    pub namespace_id: String,
    /// Allowed calls per period, 1..=[`MAX_RATELIMIT_LIMIT`].
    pub limit: u64,
    /// Window length in seconds: 10 or 60 (CF rule).
    pub period: u64,
}

/// `{"type":"service"}` — same-tenant worker-to-worker binding.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Target worker identifier; must resolve to a worker in the SAME
    /// tenant's `workers` list — cross-tenant service bindings fail closed.
    pub worker_id: String,
    /// Named `WorkerEntrypoint` export of the target worker (wrangler
    /// `services[].entrypoint`). Absent = the default export; absent is
    /// also omitted on the wire, so legacy snapshots keep their bytes.
    /// JS identifier; `default` and the platform-reserved `Of`/`of`
    /// prefix are rejected (one canonical form for the default export,
    /// and no tenant binding onto a platform-injected entrypoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    /// Cloudflare `services[].props`: a JSON object surfaced as
    /// `ctx.props` by the target `WorkerEntrypoint`. Absent is omitted on
    /// the wire, so legacy snapshots keep their bytes. Only objects are
    /// accepted ([`valid_service_props`]); an explicit `null` is not the
    /// same as absent and fails closed.
    #[serde(
        default,
        deserialize_with = "deserialize_service_props",
        skip_serializing_if = "Option::is_none"
    )]
    pub props: Option<Value>,
}

/// Decode `props` so an explicit JSON `null` stays `Some(Value::Null)` and
/// is rejected by [`valid_service_props`], instead of being conflated with
/// an absent field by `Option`'s default null handling.
pub(super) fn deserialize_service_props<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

/// Whether `props` is an acceptable service-binding `ctx.props` payload:
/// a JSON object whose compact serialization is at most
/// [`MAX_SERVICE_PROPS_BYTES`]. Cloudflare surfaces `props` as an object;
/// scalars, arrays and `null` carry no documented shape and fail closed.
pub fn valid_service_props(props: &Value) -> bool {
    props.is_object()
        && serde_json::to_vec(props)
            .map(|bytes| bytes.len() <= MAX_SERVICE_PROPS_BYTES)
            .unwrap_or(false)
}

/// Prefix of entrypoint names the platform injects into tenant workers
/// (e.g. the waitUntil probe). A tenant service binding may not name one.
/// The prefix is only reserved as a whole word: `OfWaituntilProbe`,
/// `of_x` and bare `Of` are reserved, while ordinary words that merely
/// start with the letters (`offer`, `Office`) stay available.
pub const RESERVED_ENTRYPOINT_PREFIXES: [&str; 2] = ["Of", "of"];

/// Whether `ep` starts with a reserved prefix used as a whole word, i.e.
/// the prefix is not followed by a lowercase ASCII letter.
pub fn is_reserved_entrypoint(ep: &str) -> bool {
    RESERVED_ENTRYPOINT_PREFIXES.iter().any(|p| {
        ep.strip_prefix(p)
            .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_lowercase()))
    })
}

/// Whether `ep` is an entrypoint a tenant service binding may target.
pub fn valid_service_entrypoint(ep: &str) -> bool {
    valid_binding_name(ep) && ep != "default" && !is_reserved_entrypoint(ep)
}

/// `{"type":"d1"}` — server-assigned database identity + writer epoch.
/// `databaseId` is minted by the control plane; a Worker can never
/// supply it (signature covers it, provider maps binding→databaseId).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct D1Binding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Server-side database id (`^[a-z0-9]{26}$`, validated in of-sql).
    pub database_id: String,
    /// Current writer epoch (advances on a manual promotion; providers sign
    /// every request with it and the writer rejects stale epochs).
    #[serde(default = "default_d1_epoch")]
    pub epoch: u64,
    /// Optional writer endpoint for this database. When present the provider
    /// routes the writer attempt here instead of its static `ofSql.addr`.
    /// Published atomically with `epoch` so a promoted writer moves traffic in
    /// one signed revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_addr: Option<String>,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
    /// Operator-enabled D1 Query Insights detailed shape collection. Shape
    /// text is literal-free but still schema-revealing, so it is explicit
    /// signed desired state rather than an ambient periodic behavior.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub query_insights: bool,
}

pub(super) fn default_d1_epoch() -> u64 {
    1
}

/// Cloudflare `delivery_delay` bound — a queue-level default send delay
/// of 0..=86,400 seconds (24 hours).
pub const MAX_QUEUE_DELIVERY_DELAY_SECS: u32 = 86_400;

/// `{"type":"queue"}` — server-assigned queue identity (T37). `queueId`
/// is minted by the control plane (same `^[a-z0-9]{26}$` namespace as
/// databaseId); `queueName` is the worker-facing broker name — routing
/// always uses `queueId`, never the request-supplied name.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Platform queue id (`^[a-z0-9]{26}$`).
    pub queue_id: String,
    /// Worker-facing queue name emitted into workerd's `queue` binding.
    pub queue_name: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
    /// Queue-level default delivery delay (wrangler `delivery_delay`),
    /// 0..=[`MAX_QUEUE_DELIVERY_DELAY_SECS`] seconds. A producer send
    /// without an explicit `delaySeconds` inherits it; an explicit
    /// per-message (or per-batch) delay always wins, including `0`.
    /// Absent = no queue-level default and omitted from the wire, so
    /// legacy snapshots keep their canonical bytes. Old cells reject
    /// the field via `deny_unknown_fields` (fail closed, never silently
    /// drop a declared delay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_delay_seconds: Option<u32>,
}

/// `{"type":"k2"}` — server-assigned K2 stream produce binding.
/// `streamId` is minted by the control plane (CF `^[0-9a-f]{32}$`
/// shape); routing always uses it, never a request-supplied name.
/// The binding is produce-only (`send`): consume rides the platform's
/// subscription surface, not a worker binding — `write` grants produce.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct K2Binding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Platform K2 stream id (`^[0-9a-f]{32}$`).
    pub stream_id: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// `{"type":"sendEmail"}` — CF Email Sending binding. The provider
/// relays `send()` through the configured upstream adapter; the
/// binding carries ONLY the CF send-bindings restrictions — the
/// upstream choice/credentials live in provider config, never in the
/// signed desired state.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendEmailBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// CF `destination_address`: every send is forced to this single
    /// recipient (dev/testing pin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_address: Option<String>,
    /// CF `allowed_destination_addresses`: recipient allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_destination_addresses: Vec<String>,
    /// CF `allowed_sender_addresses`: From allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sender_addresses: Vec<String>,
    /// Access grant for this binding (`write` = send permission).
    pub permissions: BindingPermissions,
}

/// `{"type":"durableObject"}` (P3c-1) — binds one DO class. The class
/// must be DECLARED by `serviceWorkerId`'s worker (self when absent) —
/// resolution checked tenant-wide in [`ComputeDesired::validate`].
/// `uniqueKey` lives on the declaration ([`DoClassDesired`]), never on
/// the binding: two bindings to the same class share one namespace.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoBindingDesired {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Exported JS class name (JS identifier, ≤128 chars).
    pub class_name: String,
    /// wrangler `script_name` — a SAME-TENANT worker declaring
    /// `class_name`; its identity is resolved control-plane-side
    /// (never a client-supplied storage id). `None` = own worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_worker_id: Option<String>,
}

/// `{"type":"workerLoader"}` — a Dynamic Workers `WorkerLoader`
/// binding. The worker supplies dynamic code at runtime through the
/// binding's `get()`/`load()` callbacks; the binding itself carries no
/// resource reference — the loader's live-worker bound is a platform
/// constant emitted at capnp render time.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerLoaderBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
}

/// `{"type":"images"}` — a CF Images binding. `name` is the only
/// field: the binding carries no resource reference (the transform
/// engine is embedded in `facade-images`; nothing is stored
/// server-side between calls).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImagesBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
}

/// `{"type":"vectorize"}` — a Vectorize index binding. `index_id` is
/// the platform-assigned index resource id (`namespaceResourceId` in
/// props); `index_name`/`dimensions`/`metric` are the index spec the
/// control plane signed at deploy time — the provider validates the
/// on-disk index against them, so a client can never reshape the index
/// from a request (T37 precedent: routing ids are server-minted).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VectorizeBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Platform index id (26 lowercase alnum).
    pub index_id: String,
    /// Index name — kebab-case, unique per tenant (wrangler `index_name`).
    pub index_name: String,
    /// Fixed vector dimension count (1..=1536, Cloudflare's bound).
    pub dimensions: u32,
    /// Distance metric: `cosine` | `euclidean` | `dot-product`.
    pub metric: String,
    /// Access grant for this binding.
    pub permissions: BindingPermissions,
}

/// `{"type":"analyticsEngine"}` — an Analytics Engine dataset binding.
/// `dataset` becomes both the workerd service-designator name (the
/// event's `dataset` field) and the per-tenant spool/parquet
/// partition, so it is charset-bound at validation
/// (`[A-Za-z0-9_]{1,256}`) — safe as a capnp service name, an
/// `--external-addr` token, and a filesystem path segment.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyticsEngineBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Dataset name — wrangler `dataset`, defaults to the binding name
    /// at project-config parse (mirrors CF).
    pub dataset: String,
}

/// `{"type":"unsafeEval"}` — see [`BindingDesired::UnsafeEval`].
/// Carries no resource reference; the binding name is the only field.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnsafeEvalBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
}
