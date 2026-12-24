//! RV-R93: the canonical distributed-lease key is `[cron_lease]`.
//! `[cron.lease]` (the old doc spelling) must fail loudly with a hint —
//! never be tolerated, which would silently fall back to the
//! single-replica lease with a durable fencing epoch.

fn load(extra: &str) -> Result<cell_controller::prod::ProdConfig, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.toml");
    let text = format!(
        "cell_id = \"c1\"\ncontrol_plane_url = \"https://cp.example\"\ntoken_file = \"/t\"\ntrusted_keys = []\n{extra}\n"
    );
    std::fs::write(&path, text).unwrap();
    cell_controller::prod::load_config(path.to_str().unwrap())
}

#[test]
fn canonical_cron_lease_table_parses() {
    let cfg = load("replicas = 2\n[cron_lease]\ntype = \"kubernetes\"\nnamespace = \"of-system\"")
        .expect("canonical key loads");
    let lease = cfg.cron_lease.expect("lease configured");
    assert_eq!(lease.kind, "kubernetes");
    assert_eq!(lease.namespace, "of-system");
}

#[test]
fn dotted_cron_lease_is_rejected_with_hint() {
    // `[cron.lease]` must be placed after top-level keys; TOML makes it
    // a top-level `cron` table, an unknown field.
    let err = load("[cron.lease]\ntype = \"kubernetes\"\nnamespace = \"of-system\"")
        .expect_err("old spelling must fail");
    assert!(
        err.contains("cron_lease"),
        "hint names the right key: {err}"
    );
}

#[test]
fn unsupported_lease_type_rejected() {
    let err = load("[cron_lease]\ntype = \"etcd\"\nnamespace = \"x\"").expect_err("bad type");
    assert!(err.contains("unsupported cron_lease type"), "{err}");
}

#[test]
fn kubernetes_lease_requires_namespace() {
    let err = load("replicas = 2\n[cron_lease]\ntype = \"kubernetes\"")
        .expect_err("kubernetes lease needs a namespace");
    assert!(err.contains("namespace"), "{err}");
}

#[test]
fn objstore_lease_parses_with_s3_objstore() {
    let cfg = load(
        "replicas = 2\n[cron_lease]\ntype = \"objstore\"\nlease_seconds = 60\n\
         [objstore]\nbackend = \"s3\"\n\
         [objstore.s3]\nendpoint = \"https://s3.internal:9000\"\nregion = \"of\"\n\
         bucket = \"of-prod\"\naccess_key_file = \"/secrets/access\"\n\
         secret_key_file = \"/secrets/secret\"\nconditional_writes = true",
    )
    .expect("objstore lease config loads");
    let lease = cfg.cron_lease.expect("lease configured");
    assert_eq!(lease.kind, "objstore");
    assert_eq!(lease.lease_seconds, 60);
}

#[test]
fn objstore_lease_rejects_missing_or_unsafe_store() {
    let missing = load("replicas = 2\n[cron_lease]\ntype = \"objstore\"")
        .expect_err("objstore lease needs [objstore]");
    assert!(missing.contains("[objstore]"), "{missing}");

    let no_conditional = load(
        "replicas = 2\n[cron_lease]\ntype = \"objstore\"\n\
         [objstore]\nbackend = \"s3\"\n\
         [objstore.s3]\nendpoint = \"https://s3.internal:9000\"\nregion = \"of\"\n\
         bucket = \"of-prod\"\naccess_key_file = \"/secrets/access\"\n\
         secret_key_file = \"/secrets/secret\"\nconditional_writes = false",
    )
    .expect_err("weak conditional writes must fail closed");
    assert!(
        no_conditional.contains("conditional_writes"),
        "{no_conditional}"
    );
}

#[tokio::test]
async fn objstore_lease_cron_deps_uses_per_schedule_store() {
    let root = tempfile::tempdir().unwrap();
    let mut cfg = load(&format!(
        "replicas = 2\ncron_state_dir = {:?}\n[cron_lease]\ntype = \"objstore\"\nlease_seconds = 30\n\
         [objstore]\nbackend = \"fs\"\n[objstore.fs]\nroot = {:?}\n\
         [[pods]]\nid = \"pod-0\"\ndir = \"/pod\"\nreadyz = \"http://127.0.0.1:9091\"",
        root.path().join("state"),
        root.path().join("objstore")
    ))
    .expect("config loads");
    cfg.storage_purge = None;
    let (_log, _invoker, lease, ttl, capable) =
        cell_controller::prod::cron_deps(&cfg).expect("cron deps build");
    assert!(capable && lease.per_worker_schedule());
    assert_eq!(ttl, chrono::Duration::seconds(30));
    let scope = cell_controller::lease::LeaseScope {
        tenant_id: "team-a".into(),
        worker_id: "w1".into(),
        schedule_id: "c1".into(),
        generation: 1,
    };
    let outcome = lease
        .claim_scoped(&scope, "replica-0", ttl, lease_time(0))
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        cell_controller::lease::LeaseOutcome::Held(_)
    ));
}

#[test]
fn multi_replica_shared_holder_default_rejected() {
    // Regression: the old constant default made every replica present
    // holderIdentity "cell-controller", so every replica could renew
    // as leader. Explicitly configuring it with replicas > 1 plus a
    // distributed lease must fail at load, before any dispatch.
    let err = load(
        "replicas = 2\ncron_holder = \"cell-controller\"\n[cron_lease]\ntype = \"kubernetes\"\nnamespace = \"of-system\"",
    )
    .expect_err("shared holder with multi-replica cron_lease must fail");
    assert!(err.contains("cron_holder"), "{err}");
    assert!(err.contains("unique"), "{err}");
}

#[test]
fn multi_replica_without_holder_uses_unique_default() {
    let cfg = load("replicas = 2\n[cron_lease]\ntype = \"kubernetes\"\nnamespace = \"of-system\"")
        .expect("omitted holder defaults to a per-process identity");
    assert!(!cfg.cron_holder.is_empty());
    assert_ne!(
        cfg.cron_holder,
        cell_controller::prod::SHARED_CRON_HOLDER,
        "default must never be the shared constant"
    );
}

#[test]
fn single_replica_shared_holder_still_loads() {
    // The legacy literal stays legal for a single replica (the
    // lease-store renewTime check still stops a restarted process
    // from renewing a predecessor's write); only the multi-replica
    // distributed case is rejected.
    let cfg = load(
        "replicas = 1\ncron_holder = \"cell-controller\"\n[cron_lease]\ntype = \"kubernetes\"\nnamespace = \"of-system\"",
    )
    .expect("single replica may keep the legacy holder");
    assert_eq!(cfg.cron_holder, "cell-controller");
}

fn lease_time(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc)
        + chrono::Duration::seconds(secs)
}

async fn claim_epoch(
    lease: &std::sync::Arc<dyn cell_controller::lease::LeaseStore>,
    secs: i64,
) -> u64 {
    let cell_controller::lease::LeaseOutcome::Held(claim) = lease
        .claim("ctrl", chrono::Duration::seconds(5), lease_time(secs))
        .await
        .unwrap()
    else {
        panic!("test claim must hold")
    };
    claim.epoch
}

#[tokio::test]
async fn single_replica_prod_lease_epoch_survives_restart() {
    let state = tempfile::tempdir().unwrap();
    let mut cfg = load("").expect("base config loads");
    cfg.cron_state_dir = Some(state.path().join("cron"));

    let (_log, _invoker, lease, _ttl, _capable) =
        cell_controller::prod::cron_deps(&cfg).expect("cron deps build");
    assert_eq!(claim_epoch(&lease, 0).await, 1);
    // Force an expired re-acquire so the previous process presented
    // epoch 2, the failure shape from the restart regression.
    assert_eq!(claim_epoch(&lease, 10).await, 2);
    drop(lease);

    let (_log, _invoker, restarted, _ttl, _capable) =
        cell_controller::prod::cron_deps(&cfg).expect("cron deps rebuild");
    assert_eq!(claim_epoch(&restarted, 20).await, 3);
}
