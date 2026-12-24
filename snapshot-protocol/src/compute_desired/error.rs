//! Validation and verification errors: `DesiredError` and `ComputeDesiredError`.

use super::*;

/// Typed `compute.desired` validation error with stable `DESIRED_*` codes.
/// `&'static str` payloads are field identifiers, never input data.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DesiredError {
    /// `schemaVersion` is not [`SCHEMA_VERSION`].
    #[error("unsupported compute.desired schema version")]
    SchemaVersion,

    /// `revision` is zero or exceeds the JavaScript safe-integer range.
    #[error("payload revision is outside the accepted range")]
    InvalidRevision,

    /// A collection exceeds its size bound; payload is the field name.
    #[error("collection exceeds its capacity bound: {0}")]
    Capacity(&'static str),

    /// An identifier/ref field is malformed; payload is the field name.
    #[error("malformed identifier: {0}")]
    Identifier(&'static str),

    /// `name` is not a valid lowercase DNS label or contains `--`.
    #[error("invalid worker name")]
    WorkerName,

    /// `placementGeneration` is outside the JavaScript safe-integer range.
    #[error("invalid worker placement generation")]
    PlacementGeneration,

    /// A binding name is not a valid JS identifier.
    #[error("invalid binding name")]
    BindingName,

    /// A `json` binding value is not valid JSON text or exceeds
    /// [`MAX_JSON_BINDING_BYTES`]; payload is the failed check.
    #[error("invalid json binding value: {0}")]
    JsonBinding(&'static str),

    /// A route hostname is malformed; payload is the field name.
    #[error("invalid hostname: {0}")]
    Hostname(&'static str),

    /// A value required to be unique appears twice; payload names the
    /// duplicate domain (`tenantId`, `workerId`, `workerName`,
    /// `bindingName`, `hostname`).
    #[error("duplicate value in a unique domain: {0}")]
    Duplicate(&'static str),

    /// A digest field is not 64 lowercase hex chars; payload is the field.
    #[error("malformed digest: {0}")]
    Digest(&'static str),

    /// `compatibilityDate` is not strict `YYYY-MM-DD`.
    #[error("invalid compatibility date")]
    CompatibilityDate,

    /// A compatibility flag is malformed.
    #[error("invalid compatibility flag")]
    CompatibilityFlag,

    /// A service binding targets a worker outside the same tenant.
    #[error("service binding target is not in the same tenant")]
    ServiceTarget,
    /// A service binding's `props` is not a JSON object, or its compact
    /// serialization exceeds [`MAX_SERVICE_PROPS_BYTES`]. Cloudflare
    /// surfaces `props` as `ctx.props`; malformed/oversized payloads fail
    /// closed before they reach the signed render.
    #[error("invalid service binding props")]
    ServiceProps,
    /// T21/F4: service bindings form a directed cycle (A→B→A) — the
    /// runtime cannot bound such recursion inside workerd, so cyclic
    /// graphs are rejected outright (fail closed, never served).
    #[error("service bindings form a cycle")]
    ServiceCycle,

    /// A `durableObject` binding references a class the target worker
    /// does not declare, or a `serviceWorkerId` outside this tenant —
    /// binding without a declared namespace never serves (fail closed).
    #[error("durable object class not declared by target worker")]
    DoClass,

    /// A workflow declaration's `serviceWorkerId` targets a worker
    /// outside this tenant's spec — a dangling engine/USER_WORKFLOW
    /// service designator would fail the whole config load, so the
    /// spec never ships (fail closed). Same rule as `ServiceTarget`.
    #[error("workflow script_name target is not in the same tenant")]
    WorkflowTarget,

    /// A tail consumer names a worker outside this tenant, does not
    /// exist in the spec, or is the producer itself — workerd refuses
    /// a dangling `tails` designator and a self-tail has no documented
    /// CF semantics, so the snapshot never ships either.
    #[error("tail consumer target is invalid")]
    TailConsumer,

    /// `observability.headSamplingRate` is outside [0,1] (NaN
    /// included — a NaN rate can never sample correctly, so it fails
    /// closed rather than degrading to an arbitrary gate).
    #[error("observability headSamplingRate outside [0,1]")]
    ObservabilityBounds,

    /// A `flagship` binding names an app not in the tenant's
    /// `flagshipApps` — the binding would evaluate flags belonging to
    /// nobody or another tenant, so the spec never ships (fail
    /// closed). Same rule as `ServiceTarget`.
    #[error("flagship binding's appId is not in the same tenant")]
    FlagshipApp,

    /// A queue id is bound or consumed by two different tenants. Queue ids
    /// are a platform-wide namespace, so dual ownership can only be a
    /// cross-tenant reference; reject it before any lane is created.
    #[error("queue id is claimed by more than one tenant")]
    QueueScope,

    /// A queue consumer's `deadLetterQueueId` names a queue that another
    /// tenant binds, consumes or dead-letters into in the same snapshot.
    /// Without this check an exhausted batch could be forwarded into
    /// another tenant's queue by id alone.
    #[error("dead-letter queue is owned by another tenant")]
    QueueDeadLetterScope,

    /// A `flagshipApps[].config` payload is malformed — the flag model
    /// is proven at the wire so a bad config cannot reach an isolate.
    #[error("flagship app config is malformed: {0}")]
    FlagshipConfig(&'static str),

    /// A cron expression is not a valid 5-field schedule.
    #[error("invalid cron expression")]
    CronExpression,

    /// A quota field is outside its bounds; payload is the field name.
    #[error("quota outside bounds: {0}")]
    QuotaBounds(&'static str),

    /// `cellId`/`revision` inside the payload does not match the verified
    /// envelope scope/revision.
    #[error("payload does not match the envelope binding")]
    EnvelopeBinding,

    /// RV-R53: a `classKey` tombstone without `workerId` — a class
    /// scope is only meaningful under its declaring worker; an
    /// unscoped class deletion could otherwise hit ANY worker's
    /// same-key data (refused, fail closed).
    #[error("deletion tombstone scope is malformed")]
    DeletionScope,

    /// PREVIEW: a preview instance's `preview.workerId` names a worker
    /// outside this tenant, itself, or another preview instance (a
    /// chain of previews has no production lineage to derive a host
    /// from).
    #[error("preview target is not a production worker of this tenant")]
    PreviewTarget,

    /// PREVIEW: `preview.versionId` disagrees with the instance's
    /// `activeVersion.versionId` — the host would label a route with a
    /// version it is not serving.
    #[error("preview version does not match the served version")]
    PreviewVersion,

    /// PREVIEW: a preview instance declared `routes`.
    #[error("preview instance must not declare routes")]
    PreviewRoutes,

    /// PREVIEW: a preview instance declared a production-side effect
    /// (crons, queue consumers, workflows, tail consumers).
    #[error("preview instance must not declare side effects")]
    PreviewSideEffects,

    /// PREVIEW: a preview instance declared a tenant secret or
    /// secrets-store binding — secrets are not version-scoped, so a
    /// preview must never receive the serving version's secret values.
    #[error("preview instance must not bind secrets")]
    PreviewSecretBinding,

    /// Traffic split: malformed weighted-version list (empty preview,
    /// bad percentage, sum other than 100, version mismatch, ...).
    #[error("invalid traffic split: {0}")]
    TrafficSplit(&'static str),

    /// Standalone containers: a field of a standalone container (or
    /// network) is outside its contract; payload is the field name.
    #[error("invalid standalone container field: {0}")]
    StandaloneContainer(&'static str),

    /// Standalone containers: a `networkId` reference (worker or
    /// container) names a network the tenant does not declare.
    #[error("network is not declared by the tenant")]
    NetworkScope,

    /// Standalone containers: a `containerService` binding targets a
    /// container outside the worker's tenant or network, a worker
    /// without `networkId`, or an undeclared/non-http port.
    #[error("container service binding target is not on the worker's network")]
    ContainerServiceTarget,
}

impl DesiredError {
    /// Stable protocol error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::SchemaVersion => "DESIRED_SCHEMA_VERSION",
            Self::InvalidRevision => "DESIRED_INVALID_REVISION",
            Self::Capacity(_) => "DESIRED_CAPACITY_EXCEEDED",
            Self::Identifier(_) => "DESIRED_INVALID_IDENTIFIER",
            Self::WorkerName => "DESIRED_INVALID_WORKER_NAME",
            Self::PlacementGeneration => "DESIRED_INVALID_PLACEMENT_GENERATION",
            Self::BindingName => "DESIRED_INVALID_BINDING_NAME",
            Self::JsonBinding(_) => "DESIRED_JSON_BINDING",
            Self::Hostname(_) => "DESIRED_INVALID_HOSTNAME",
            Self::Duplicate(_) => "DESIRED_DUPLICATE",
            Self::Digest(_) => "DESIRED_INVALID_DIGEST",
            Self::CompatibilityDate => "DESIRED_INVALID_COMPATIBILITY_DATE",
            Self::CompatibilityFlag => "DESIRED_INVALID_COMPATIBILITY_FLAG",
            Self::ServiceTarget => "DESIRED_SERVICE_TARGET_SCOPE",
            Self::ServiceProps => "DESIRED_SERVICE_PROPS",
            Self::CronExpression => "DESIRED_INVALID_CRON_EXPRESSION",
            Self::QuotaBounds(_) => "DESIRED_QUOTA_BOUNDS",
            Self::EnvelopeBinding => "DESIRED_ENVELOPE_BINDING",
            Self::DeletionScope => "DESIRED_DELETION_SCOPE",
            Self::ServiceCycle => "DESIRED_SERVICE_CYCLE",
            Self::DoClass => "DESIRED_DO_CLASS_UNDECLARED",
            Self::WorkflowTarget => "DESIRED_WORKFLOW_TARGET_SCOPE",
            Self::TailConsumer => "DESIRED_TAIL_CONSUMER_SCOPE",
            Self::ObservabilityBounds => "DESIRED_OBSERVABILITY_BOUNDS",
            Self::FlagshipApp => "DESIRED_FLAGSHIP_APP_SCOPE",
            Self::FlagshipConfig(_) => "DESIRED_FLAGSHIP_CONFIG",
            Self::QueueScope => "DESIRED_QUEUE_SCOPE",
            Self::QueueDeadLetterScope => "DESIRED_QUEUE_DLQ_SCOPE",
            Self::PreviewTarget => "DESIRED_PREVIEW_TARGET",
            Self::PreviewVersion => "DESIRED_PREVIEW_VERSION",
            Self::PreviewRoutes => "DESIRED_PREVIEW_ROUTES",
            Self::PreviewSideEffects => "DESIRED_PREVIEW_SIDE_EFFECTS",
            Self::PreviewSecretBinding => "DESIRED_PREVIEW_SECRET_BINDING",
            Self::TrafficSplit(_) => "DESIRED_TRAFFIC_SPLIT",
            Self::StandaloneContainer(_) => "DESIRED_STANDALONE_CONTAINER",
            Self::NetworkScope => "DESIRED_NETWORK_SCOPE",
            Self::ContainerServiceTarget => "DESIRED_CONTAINER_SERVICE_TARGET",
        }
    }
}

/// Error returned by [`verify_compute_desired`]: either an envelope-layer
/// [`SnapshotError`] or a payload-layer [`DesiredError`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ComputeDesiredError {
    /// Envelope verification or typed decode failed.
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
    /// Payload semantic validation or envelope binding failed.
    #[error(transparent)]
    Payload(#[from] DesiredError),
}

impl ComputeDesiredError {
    /// Stable error code of the underlying error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Snapshot(e) => e.code(),
            Self::Payload(e) => e.code(),
        }
    }
}
