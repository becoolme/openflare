use super::*;
use snapshot_protocol::compute_desired::{ObservabilityDesired, TailConsumerDesired};

fn obs(rate_ppm: u32) -> ObservabilityDesired {
    ObservabilityDesired {
        enabled: true,
        logs_enabled: true,
        head_sampling_rate_ppm: rate_ppm,
        invocation_logs: true,
        request_body_capture: false,
        request_body_max_bytes: None,
        request_body_mask_contact: true,
        traffic_analytics: None,
    }
}

fn tail(id: &str) -> TailConsumerDesired {
    TailConsumerDesired {
        worker_id: id.into(),
    }
}

/// Minimal pack input — every version-scoped field at its empty
/// default so a test can change exactly one dimension.
fn pkg() -> crate::worker_pkg::PackedWorker {
    crate::worker_pkg::PackedWorker {
        name: "svc".into(),
        digest: "a".repeat(64),
        stored_document: Vec::new(),
        compatibility_date: "2025-01-01".into(),
        compatibility_flags: vec![],
        bindings: vec![],
        var_values: BTreeMap::new(),
        crons: vec![],
        queue_consumers: vec![],
        tail_consumers: vec![],
        observability: None,
        streaming_tail_consumers: vec![],
        flagship_apps: vec![],
        durable_object_classes: vec![],
        deleted_do_unique_keys: vec![],
        containers: Vec::new(),
        workflows: vec![],
        hostnames: vec![],
        quotas: WorkerQuotas::platform_default(),
        first_deploy_id: "0123456789abcdef".into(),
        pending_assets: None,
        tcp_ports: Vec::new(),
        tag: String::new(),
    }
}

/// Regression for the root cause (#48/#51): version identity is
/// derived from the stored record's fields, so a deploy that
/// changes ONLY `observability` (or a tail-consumer list) mints a
/// new version instead of being deduped away by `apply_deploy`.
#[test]
fn version_id_covers_every_version_scoped_field() {
    let base = pkg();
    let base_id = LocalState::version_id(&base);

    let mut rate = pkg();
    rate.observability = Some(obs(500_000));
    assert_ne!(base_id, LocalState::version_id(&rate), "sampling rate");

    let mut gates = pkg();
    gates.observability = Some(ObservabilityDesired {
        enabled: false,
        ..obs(1_000_000)
    });
    assert_ne!(base_id, LocalState::version_id(&gates), "enabled gate");

    let mut tails = pkg();
    tails.tail_consumers = vec![tail("w-consumer")];
    assert_ne!(base_id, LocalState::version_id(&tails), "tail consumers");

    let mut streaming = pkg();
    streaming.streaming_tail_consumers = vec![tail("w-live")];
    assert_ne!(
        base_id,
        LocalState::version_id(&streaming),
        "streaming tail consumers"
    );
    assert_ne!(
        LocalState::version_id(&tails),
        LocalState::version_id(&streaming),
        "the two channels must not alias"
    );

    let mut queues = pkg();
    queues.queue_consumers = vec![snapshot_protocol::compute_desired::QueueConsumerDesired {
        queue_id: "q-1".into(),
        queue_name: "q".into(),
        dead_letter_queue_id: None,
        max_batch_size: None,
        max_batch_timeout_secs: None,
        max_retries: None,
        retry_delay_secs: None,
        max_concurrency: None,
    }];
    assert_ne!(base_id, LocalState::version_id(&queues), "queue consumers");

    let mut containers = pkg();
    containers.containers = vec![snapshot_protocol::compute_desired::ContainerDesired {
        class_name: "Counter".into(),
        scheduling_policy: snapshot_protocol::compute_desired::ContainerSchedulingPolicy::Default,
        instance: None,
        max_instances: None,
        image_name: Some(format!("registry.example/nginx@sha256:{}", "a".repeat(64))),
        image_credential_ref: None,
        named_images: Vec::new(),
    }];
    assert_ne!(base_id, LocalState::version_id(&containers), "containers");

    // And identity is a pure function of the record (no clock).
    assert_eq!(base_id, LocalState::version_id(&pkg()));
}

/// Downgrade compatibility: a newer cell may persist fields an
/// older build does not know. `VersionRecord` must ignore them
/// instead of failing the whole state decode (which would brick
/// the tenant on rollback).
#[test]
fn version_record_ignores_unknown_fields() {
    let mut value =
        serde_json::to_value(LocalState::version_record(&pkg(), "of_test".into())).unwrap();
    value["futureKnob"] = serde_json::json!({"x": 1});
    let raw = serde_json::to_vec(&value).unwrap();
    let rec: VersionRecord =
        serde_json::from_slice(&raw).expect("unknown version field must be ignored");
    assert_eq!(rec.version_id, "of_test");
}

#[test]
fn preview_does_not_activate_or_evict() {
    let mut st = LocalState::new("local", "local");
    st.max_versions_per_worker = 1;
    let active = pkg();
    let active_id = LocalState::version_id(&active);
    st.apply_deploy(&active, 1).unwrap();
    let mut preview = pkg();
    preview.observability = Some(obs(500_000));
    let preview_id = LocalState::version_id(&preview);
    assert_ne!(active_id, preview_id);
    st.apply_preview(&preview, 2).unwrap();
    let w = &st.workers["svc"];
    assert_eq!(w.active_version_id.as_deref(), Some(active_id.as_str()));
    assert_eq!(w.versions.len(), 2, "preview is stored, not discarded");
    assert_eq!(
        w.versions
            .iter()
            .find(|v| v.version_id == active_id)
            .unwrap()
            .status,
        VersionStatus::Active
    );
    assert_eq!(
        w.versions
            .iter()
            .find(|v| v.version_id == preview_id)
            .unwrap()
            .status,
        VersionStatus::Preview
    );
    // Preview does not publish a worker without an active version.
    let mut only_preview = LocalState::new("local", "local");
    only_preview.revision = 1;
    only_preview.apply_preview(&preview, 3).unwrap();
    assert_eq!(
        only_preview.to_desired().unwrap().tenants[0].workers.len(),
        0
    );
}

/// PREVIEW: a preview version is projected as a separate worker
/// instance — own socket/version pin, production active pointer
/// untouched, and none of the production-only surface.
#[test]
fn preview_versions_project_as_isolated_instances() {
    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    let mut active = pkg();
    active.hostnames = vec!["api.example.com".into()];
    active.crons = vec![snapshot_protocol::compute_desired::CronDesired {
        schedule_id: "c1".into(),
        expression: "*/5 * * * *".into(),
    }];
    let production_worker_id = format!("w_{}", active.first_deploy_id);
    let (production_binding_id, production_host) =
        crate::worker_pkg::hyperdrive_binding_identity("local", &production_worker_id, "DB");
    active.bindings = vec![
        BindingDesired::Secret(snapshot_protocol::compute_desired::SecretBinding {
            name: "API_TOKEN".into(),
            secret_ref: "sec:tok".into(),
        }),
        BindingDesired::SecretsStore(snapshot_protocol::compute_desired::SecretsStoreBinding {
            name: "STORE_TOKEN".into(),
            store_id: "default".into(),
            secret_name: "store-token".into(),
            secret_ref: "secrets-store:default:store-token".into(),
        }),
        BindingDesired::Hyperdrive(snapshot_protocol::compute_desired::HyperdriveBinding {
            name: "DB".into(),
            binding_id: production_binding_id.clone(),
            synthetic_host: production_host.clone(),
            credential_ref: "ofpgcred:db".into(),
            permissions: snapshot_protocol::compute_desired::BindingPermissions {
                read: true,
                write: true,
            },
        }),
    ];
    let active_id = LocalState::version_id(&active);
    st.apply_deploy(&active, 1).unwrap();
    // Same behavior but a different version identity.
    let mut preview = pkg();
    preview.hostnames = active.hostnames.clone();
    preview.crons = active.crons.clone();
    preview.bindings = active.bindings.clone();
    preview.compatibility_flags = vec!["nodejs_compat".into()];
    let preview_id = LocalState::version_id(&preview);
    st.apply_preview(&preview, 2).unwrap();

    let desired = st.to_desired().unwrap();
    let workers = &desired.tenants[0].workers;
    assert_eq!(workers.len(), 2, "active + one preview instance");

    let prod = workers.iter().find(|w| w.preview.is_none()).unwrap();
    assert_eq!(prod.active_version.version_id, active_id);
    assert_eq!(prod.routes[0].hostname, "api.example.com");
    assert_eq!(prod.crons.len(), 1);
    assert_eq!(
        prod.bindings.len(),
        3,
        "production keeps both secrets and Hyperdrive"
    );

    let pv = workers.iter().find(|w| w.preview.is_some()).unwrap();
    let marker = pv.preview.as_ref().unwrap();
    assert_eq!(marker.worker_id, prod.worker_id);
    assert_eq!(marker.version_id, preview_id);
    assert_eq!(pv.active_version.version_id, preview_id);
    // Own identity (its own socket) — never the production worker id.
    assert_eq!(
        pv.worker_id,
        preview_instance_id(&prod.worker_id, &preview_id)
    );
    assert_ne!(pv.worker_id, prod.worker_id);
    assert_ne!(pv.name, prod.name);
    // No route (the host derives the preview hostname), no crons,
    // no secret or secrets-store bindings.
    assert!(pv.routes.is_empty());
    assert!(pv.crons.is_empty());
    assert_eq!(pv.bindings.len(), 1);
    let Some(BindingDesired::Hyperdrive(preview_hyperdrive)) = pv.bindings.first() else {
        panic!("preview keeps only the Hyperdrive data binding")
    };
    let Some(production_hyperdrive) = prod.bindings.iter().find_map(|binding| match binding {
        BindingDesired::Hyperdrive(value) => Some(value),
        _ => None,
    }) else {
        panic!("production keeps its Hyperdrive binding")
    };
    assert_eq!(production_hyperdrive.binding_id, production_binding_id);
    assert_eq!(production_hyperdrive.synthetic_host, production_host);
    assert_ne!(
        preview_hyperdrive.binding_id,
        production_hyperdrive.binding_id
    );
    assert_ne!(
        preview_hyperdrive.synthetic_host,
        production_hyperdrive.synthetic_host
    );
    let (expected_binding_id, expected_host) =
        crate::worker_pkg::hyperdrive_binding_identity("local", &pv.worker_id, "DB");
    assert_eq!(preview_hyperdrive.binding_id, expected_binding_id);
    assert_eq!(preview_hyperdrive.synthetic_host, expected_host);
    assert_eq!(
        preview_hyperdrive.credential_ref,
        production_hyperdrive.credential_ref
    );
    assert_eq!(
        preview_hyperdrive.permissions,
        production_hyperdrive.permissions
    );
    assert!(pv.durable_object_classes.is_empty());
    // The signed document must validate (protocol invariants).
    desired.validate().unwrap();
}

/// REBASE MERGE (#74 version metadata + #82 preview instances): a
/// preview instance carries the SAME `versionMetadata` projection as
/// production — `tag`/`created_at` are set when the version declares
/// the binding, and stay empty otherwise (pre-versionMetadata cells
/// reject the fields outright).
#[test]
fn preview_instance_projects_version_metadata_only_when_declared() {
    use snapshot_protocol::compute_desired::{VersionDesired, VersionMetadataBinding};

    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    st.apply_deploy(&pkg(), 1).unwrap();

    let mut untagged = pkg();
    untagged.compatibility_flags = vec!["untagged".into()];
    let untagged_id = LocalState::version_id(&untagged);
    st.apply_preview(&untagged, 2).unwrap();

    let mut tagged = pkg();
    tagged.compatibility_flags = vec!["tagged".into()];
    tagged.tag = "release-7".into();
    tagged.bindings = vec![BindingDesired::VersionMetadata(VersionMetadataBinding {
        name: "CF_VERSION_METADATA".into(),
    })];
    let tagged_id = LocalState::version_id(&tagged);
    st.apply_preview(&tagged, 1_700_000_000_000).unwrap();

    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    let preview = |id: &str| -> &VersionDesired {
        &desired.tenants[0]
            .workers
            .iter()
            .find(|w| w.active_version.version_id == id)
            .unwrap()
            .active_version
    };
    assert_eq!(preview(&untagged_id).tag, "");
    assert_eq!(preview(&untagged_id).created_at, "");
    assert_eq!(preview(&tagged_id).tag, "release-7");
    assert_eq!(
        preview(&tagged_id).created_at,
        "2023-11-14T22:13:20.000Z",
        "the preview instance reports its own creation time"
    );
}

#[test]
fn preview_instances_are_capped_newest_first() {
    let cap = snapshot_protocol::compute_desired::MAX_PREVIEWS_PER_WORKER;
    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    st.apply_deploy(&pkg(), 1).unwrap();
    let mut ids = Vec::new();
    for i in 0..(cap + 2) {
        let mut p = pkg();
        p.compatibility_flags = vec![format!("flag{i}")];
        ids.push(LocalState::version_id(&p));
        st.apply_preview(&p, 10 + i as u64).unwrap();
    }
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    let projected: std::collections::BTreeSet<String> = desired.tenants[0]
        .workers
        .iter()
        .filter(|w| w.preview.is_some())
        .map(|w| w.active_version.version_id.clone())
        .collect();
    assert_eq!(projected.len(), cap);
    // Exactly the NEWEST `cap` versions are projected; the older ones
    // stay stored and promotable, they are only not served.
    let newest: std::collections::BTreeSet<String> = ids.iter().rev().take(cap).cloned().collect();
    assert_eq!(projected, newest);
}

/// A promoted version stops being a preview instance: the production
/// worker serves it, and the derived active-version preview host still
/// resolves (route-table side).
#[test]
fn promoted_version_leaves_the_preview_instance_set() {
    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    st.apply_deploy(&pkg(), 1).unwrap();
    let mut p = pkg();
    p.compatibility_flags = vec!["nodejs_compat".into()];
    let preview_id = LocalState::version_id(&p);
    st.apply_preview(&p, 2).unwrap();
    assert_eq!(
        st.to_desired().unwrap().tenants[0]
            .workers
            .iter()
            .filter(|w| w.preview.is_some())
            .count(),
        1
    );
    st.promote("svc", &preview_id).unwrap();
    let desired = st.to_desired().unwrap();
    let workers = &desired.tenants[0].workers;
    assert_eq!(workers.len(), 1);
    assert!(workers[0].preview.is_none());
    assert_eq!(workers[0].active_version.version_id, preview_id);
}

#[test]
fn promote_is_idempotent_and_keeps_one_active() {
    let mut st = LocalState::new("local", "local");
    let first = pkg();
    let first_id = LocalState::version_id(&first);
    st.apply_deploy(&first, 1).unwrap();
    let mut second = pkg();
    second.observability = Some(obs(250_000));
    let second_id = LocalState::version_id(&second);
    st.apply_preview(&second, 2).unwrap();

    assert!(st.promote("svc", &second_id).unwrap());
    assert!(!st.promote("svc", &second_id).unwrap(), "idempotent replay");
    let w = &st.workers["svc"];
    assert_eq!(w.active_version_id.as_deref(), Some(second_id.as_str()));
    assert_eq!(
        w.versions
            .iter()
            .filter(|v| v.status == VersionStatus::Active)
            .count(),
        1,
        "exactly one active version"
    );
    assert_eq!(
        w.versions
            .iter()
            .find(|v| v.version_id == first_id)
            .unwrap()
            .status,
        VersionStatus::Archived
    );
    // Cross-worker promote fails closed.
    assert!(matches!(
        st.promote("other", &second_id),
        Err(LocalError::NotFound("worker"))
    ));
    assert!(matches!(
        st.promote("svc", "of_missing"),
        Err(LocalError::NotFound("version"))
    ));
}

#[test]
fn lifecycle_metadata_is_not_version_identity() {
    let rec = LocalState::version_record(&pkg(), "of_a".into());
    let canonical = LocalState::identity_value(&rec);
    let mut changed = rec.clone();
    changed.version_id = "of_b".into();
    changed.status = VersionStatus::Active;
    changed.created_at_unix_ms = 42;
    changed.created_by = Some("someone".into());
    changed.config_hash = "cfg_other".into();
    assert_eq!(canonical, LocalState::identity_value(&changed));
    // Same input still yields the same id after a lifecycle edit.
    assert_eq!(
        LocalState::version_id(&pkg()),
        LocalState::version_id(&pkg())
    );
}

fn do_class(name: &str, key: &str) -> snapshot_protocol::compute_desired::DoClassDesired {
    snapshot_protocol::compute_desired::DoClassDesired {
        class_name: name.into(),
        unique_key: key.into(),
        enable_sql: true,
        from_worker_id: None,
    }
}

/// #416: an activating deploy that retired a DO class (the pack's
/// `deleted_classes` fold) records a signed tombstone for exactly
/// that key, projected into every later desired document. A
/// re-added class lives under a FRESH key, so the old tombstone
/// stays published; a rollback that re-declares the tombstoned
/// key suppresses it while the class is live.
#[test]
fn delete_deploy_records_tombstone_and_readd_keeps_it() {
    let key_a = "a".repeat(64);
    let key_new = "b".repeat(64);
    let mut st = LocalState::new("local", "local");
    st.revision = 1;

    let mut v1 = pkg();
    v1.durable_object_classes = vec![do_class("Counter", &key_a)];
    st.apply_deploy(&v1, 1).unwrap();
    assert!(st.to_desired().unwrap().deletions.is_empty());
    let v1_id = LocalState::version_id(&v1);

    // v2: Counter deleted -- the pack retired `key_a`.
    st.revision = 2;
    let mut v2 = pkg();
    v2.deleted_do_unique_keys = vec![key_a.clone()];
    st.apply_deploy(&v2, 2).unwrap();
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    assert_eq!(desired.deletions.len(), 1, "exactly the deleted class");
    let d = &desired.deletions[0];
    assert_eq!(d.tenant_id, "local");
    assert_eq!(d.class_key.as_deref(), Some(key_a.as_str()));
    assert_eq!(
        d.worker_id.as_deref(),
        Some(st.workers["svc"].worker_id.as_str())
    );
    assert_eq!(d.revision, 2, "confirmed at the deleting deploy's revision");

    // Redeploying the same delete at a later revision is idempotent.
    st.revision = 3;
    st.apply_deploy(&v2, 3).unwrap();
    assert_eq!(st.to_desired().unwrap().deletions.len(), 1);

    // v3: Counter re-added under a fresh key (pack-minted). The
    // old key's tombstone stays -- it names dead storage only.
    st.revision = 4;
    let mut v3 = pkg();
    v3.durable_object_classes = vec![do_class("Counter", &key_new)];
    v3.deleted_do_unique_keys = vec![key_a.clone()];
    st.apply_deploy(&v3, 4).unwrap();
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    assert_eq!(desired.deletions.len(), 1);
    assert_eq!(
        desired.deletions[0].class_key.as_deref(),
        Some(key_a.as_str())
    );

    // Rollback to v1 re-declares `key_a`: while it is live the
    // tombstone is suppressed (never purge a serving class).
    st.promote("svc", &v1_id).unwrap();
    assert!(
        st.to_desired().unwrap().deletions.is_empty(),
        "live key must not be tombstoned"
    );
}

/// #438: renaming a standalone worker (deploying the same project
/// under a new name) mints a new worker id and therefore new DO
/// keys; the old worker's storage dirs were orphaned with no purge
/// path -- standalone had no worker removal at all, and no
/// tombstones were emitted for the old keys. Removing the old
/// worker record tombstones every key any of its stored versions
/// ever served (an archived version's class may already have a
/// directory on the host), and stops serving the worker.
#[test]
fn worker_removal_tombstones_every_served_key() {
    let key_a = "a".repeat(64);
    let key_b = "b".repeat(64);
    let key_new = "c".repeat(64);
    let mut st = LocalState::new("local", "local");
    st.revision = 1;

    // svc v1 serves Counter(kA) + Other(kB); v2 drops Other. Both
    // keys may already have storage directories on the host.
    let mut v1 = pkg();
    v1.durable_object_classes = vec![do_class("Counter", &key_a), do_class("Other", &key_b)];
    st.apply_deploy(&v1, 1).unwrap();
    let svc_id = st.workers["svc"].worker_id.clone();
    let mut v2 = pkg();
    v2.durable_object_classes = vec![do_class("Counter", &key_a)];
    v2.compatibility_flags = vec!["changed".into()];
    st.revision = 2;
    st.apply_deploy(&v2, 2).unwrap();

    // The rename: the same project deployed as svc2 -- a new
    // worker id, hence a fresh key for the same class name.
    let mut renamed = pkg();
    renamed.name = "svc2".into();
    renamed.first_deploy_id = "fedcba9876543210".into();
    renamed.durable_object_classes = vec![do_class("Counter", &key_new)];
    st.revision = 3;
    st.apply_deploy(&renamed, 3).unwrap();
    let renamed_id = st.workers["svc2"].worker_id.clone();
    assert_ne!(renamed_id, svc_id, "rename mints a new worker id");

    // Remove the old name: exactly its served keys are tombstoned,
    // under the OLD worker id, confirmed at this revision.
    st.revision = 4;
    assert_eq!(st.remove_worker("svc").unwrap(), svc_id);
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    let served: Vec<&str> = desired.tenants[0]
        .workers
        .iter()
        .map(|w| w.name.as_str())
        .collect();
    assert_eq!(served, vec!["svc2"], "old worker no longer served");
    let mut tombstoned: Vec<&str> = desired
        .deletions
        .iter()
        .filter_map(|d| d.class_key.as_deref())
        .collect();
    tombstoned.sort_unstable();
    assert_eq!(
        tombstoned,
        vec![key_a.as_str(), key_b.as_str()],
        "every key the old worker ever served is tombstoned"
    );
    assert!(
        desired
            .deletions
            .iter()
            .all(|d| d.worker_id.as_deref() == Some(svc_id.as_str())),
        "tombstones name the removed worker id, not the rename target"
    );
    assert!(desired.deletions.iter().all(|d| d.revision == 4));

    // Removing again (or an unknown name) fails closed.
    assert!(
        matches!(st.remove_worker("svc"), Err(LocalError::NotFound("worker"))),
        "already removed"
    );
    assert!(
        matches!(
            st.remove_worker("missing"),
            Err(LocalError::NotFound("worker"))
        ),
        "unknown worker"
    );

    // Re-deploying the old name re-incarnates the same worker id
    // (it is name-derived). While it serves kA again that key's
    // tombstone is suppressed; the dead key's tombstone stays.
    st.revision = 5;
    let mut back = pkg();
    back.durable_object_classes = vec![do_class("Counter", &key_a)];
    back.compatibility_flags = vec!["back".into()];
    st.apply_deploy(&back, 5).unwrap();
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    let keys: Vec<&str> = desired
        .deletions
        .iter()
        .filter_map(|d| d.class_key.as_deref())
        .collect();
    assert_eq!(keys, vec![key_b.as_str()], "live-again key suppressed");
}

/// #438 guard: the removal itself is recorded unconditionally, but
/// the publish path validates the resulting desired document before
/// persisting -- a worker still referenced by another worker's
/// tail-consumer list leaves a dangling target that validation
/// rejects, so the delete fails closed and nothing is persisted.
#[test]
fn worker_removal_leaving_dangling_tail_target_fails_validation() {
    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    st.apply_deploy(&pkg(), 1).unwrap();
    let target_id = st.workers["svc"].worker_id.clone();

    let mut consumer = pkg();
    consumer.name = "consumer".into();
    consumer.first_deploy_id = "fedcba9876543210".into();
    consumer.tail_consumers = vec![tail(&target_id)];
    st.revision = 2;
    st.apply_deploy(&consumer, 2).unwrap();
    st.to_desired().unwrap().validate().unwrap();

    st.revision = 3;
    st.remove_worker("svc").unwrap();
    let desired = st.to_desired().unwrap();
    assert!(
        desired.validate().is_err(),
        "dangling tail target must reject the document"
    );
}

#[test]
fn legacy_state_normalizes_lifecycle() {
    let mut st = LocalState::new("local", "local");
    let p = pkg();
    let id = LocalState::version_id(&p);
    st.apply_deploy(&p, 1).unwrap();
    // Simulate a pre-versioning state file: no status field on the
    // record, so decode defaults to Archived.
    let mut value = serde_json::to_value(&st).unwrap();
    value["workers"]["svc"]["versions"][0]
        .as_object_mut()
        .unwrap()
        .remove("status");
    let mut decoded: LocalState = serde_json::from_value(value).unwrap();
    assert_eq!(
        decoded.workers["svc"].versions[0].status,
        VersionStatus::Archived
    );
    decoded.normalize_lifecycle();
    assert_eq!(
        decoded.workers["svc"].versions[0].status,
        VersionStatus::Active
    );
    assert_eq!(
        decoded.workers["svc"].active_version_id.as_deref(),
        Some(id.as_str())
    );
}

/// `of dev` `connect` ports are worker-level: they project as TCP routes
/// on the active instance, follow the latest activation, and never reach
/// a preview instance.
#[test]
fn dev_tcp_ports_project_as_active_tcp_routes() {
    let mut st = LocalState::new("local", "local");
    st.revision = 1;
    let mut active = pkg();
    active.tcp_ports = vec![8788];
    st.apply_deploy(&active, 1).unwrap();
    let mut preview = pkg();
    preview.compatibility_flags = vec!["nodejs_compat".into()];
    preview.tcp_ports = vec![9000];
    st.apply_preview(&preview, 2).unwrap();
    let desired = st.to_desired().unwrap();
    desired.validate().unwrap();
    let workers = &desired.tenants[0].workers;
    let prod = workers.iter().find(|w| w.preview.is_none()).unwrap();
    assert_eq!(prod.tcp_routes.len(), 1);
    assert_eq!(prod.tcp_routes[0].port, 8788);
    let pv = workers.iter().find(|w| w.preview.is_some()).unwrap();
    assert!(pv.tcp_routes.is_empty());

    let mut redeploy = pkg();
    redeploy.compatibility_flags = vec!["nodejs_compat_v2".into()];
    st.apply_deploy(&redeploy, 3).unwrap();
    let desired = st.to_desired().unwrap();
    let prod = desired.tenants[0]
        .workers
        .iter()
        .find(|w| w.preview.is_none())
        .unwrap();
    assert!(
        prod.tcp_routes.is_empty(),
        "a deploy without connect drops the routes"
    );
}

/// A Worker may bind itself through an entrypoint (the TCP service hand-off
/// does). On its first deploy it has no record, so the self-target must
/// resolve to the derived id instead of failing as a missing Worker; any
/// other unknown target still fails closed.
#[test]
fn self_service_binding_resolves_on_first_deploy() {
    use crate::worker_pkg::{pack_with_resolver, worker_id_for_name, DeployOverrides};
    use snapshot_protocol::compute_desired::BindingDesired;
    let dir = tempfile::tempdir().unwrap();
    let write = |target: &str| {
        std::fs::write(
            dir.path().join("of.toml"),
            format!(
                "name = \"me\"\nmainModule = \"m.js\"\ncompatibilityDate = \"2025-01-01\"\n\n\
                 [bindings.service]\nS = {{ service = \"{target}\", entrypoint = \"Svc\" }}\n"
            ),
        )
        .unwrap();
    };
    std::fs::write(dir.path().join("m.js"), "export default {}").unwrap();
    let overrides = DeployOverrides::default();
    write("me");
    let pkg = pack_with_resolver(dir.path(), &overrides, "tenant", &|_| None).unwrap();
    let svc = pkg
        .bindings
        .iter()
        .find_map(|b| match b {
            BindingDesired::Service(s) => Some(s),
            _ => None,
        })
        .expect("service binding packed");
    assert_eq!(svc.worker_id, worker_id_for_name("me"));
    assert_eq!(svc.entrypoint.as_deref(), Some("Svc"));
    write("other");
    let err = pack_with_resolver(dir.path(), &overrides, "tenant", &|_| None)
        .err()
        .expect("unknown target fails closed");
    assert!(format!("{err:?}").contains("service target"), "{err:?}");
}
