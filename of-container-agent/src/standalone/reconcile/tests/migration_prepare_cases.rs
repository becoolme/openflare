use super::*;

// ---- container migration preparation -------------------------------

fn migration_prepare_request(op: &str) -> migration_prepare::PrepareRequest {
    migration_prepare::PrepareRequest {
        op_id: op.into(),
        migration_id: "mig_test01".into(),
        tenant: "t1".into(),
        container_id: "c1".into(),
        image: "ghcr.io/acme/api:2026.03".into(),
        image_digest: "a".repeat(64),
        image_credential_ref: Some("reg1".into()),
        volumes: vec![migration_prepare::PrepareVolume {
            volume_id: "vol_1".into(),
            name: "data".into(),
        }],
        deadline_unix_ms: migration_prepare::unix_ms() + 60_000,
    }
}

fn drop_migration_prepare_request(
    h: &Harness,
    request: &migration_prepare::PrepareRequest,
) -> std::path::PathBuf {
    let dir = migration_prepare::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!(
            "{}{}",
            request.op_id,
            migration_prepare::REQUEST_SUFFIX
        )),
        serde_json::to_vec(request).unwrap(),
    )
    .unwrap();
    dir
}

async fn settle_migration_prepare(
    h: &mut Harness,
    dir: &std::path::Path,
    op: &str,
) -> migration_prepare::PrepareResult {
    let path = dir.join(format!("{op}{}", migration_prepare::RESULT_SUFFIX));
    for _ in 0..500 {
        h.runner.tick_migration_prepares(h.now).await;
        if path.exists() {
            return serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("migration prepare {op} never finished");
}

fn prepare_volume_labels(volume_id: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            naming::LABEL_RUNNER.to_string(),
            naming::RUNNER_VALUE.to_string(),
        ),
        (naming::LABEL_TENANT.to_string(), "t1".to_string()),
        (naming::LABEL_VOLUME.to_string(), volume_id.to_string()),
        (naming::LABEL_ROLE.to_string(), "data".to_string()),
    ])
}

fn migration_inputs() -> Inputs {
    Inputs::default().with_registry_credential("t1", "reg1", "ghcr.io", "acme/")
}

#[tokio::test]
async fn migration_prepare_pulls_exact_digest_probes_absent_volume_and_mints_key() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let reference = format!("ghcr.io/acme/api@sha256:{}", "a".repeat(64));
    h.docker.state().private_images.insert(reference.clone());
    let request = migration_prepare_request("op_mig_done");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_done").await;
    assert_eq!(
        result.status,
        "DONE",
        "{}",
        serde_json::to_string(&result).unwrap()
    );
    assert_eq!(result.migration_id.as_deref(), Some("mig_test01"));
    assert_eq!(
        result.image_digest.as_deref(),
        Some("a".repeat(64).as_str())
    );
    assert_eq!(result.image_pulled, Some(true));
    assert_eq!(result.ready, Some(true));
    let recipient = result
        .recipient_public_key
        .clone()
        .expect("DONE recipient public key");
    assert!(recipient.starts_with("age1"));
    assert!(migration_prepare::ephemeral_identity_exists(
        &h.runner.config.standalone_dir,
        &recipient
    ));
    let volumes = result.volumes.expect("volume evidence");
    assert_eq!(volumes.len(), 1);
    assert_eq!(volumes[0].volume_id, "vol_1");
    assert_eq!(volumes[0].name.as_deref(), Some("data"));
    assert_eq!(volumes[0].state, "absent");
    assert!(volumes[0].safe);
    let calls = h.docker.state().calls.clone();
    assert!(
        calls
            .iter()
            .any(|call| call == &format!("force-pull {reference} auth=true")),
        "calls: {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.contains("ghcr.io/acme/api:2026.03")),
        "a mutable tag was pulled: {calls:?}"
    );
}

#[tokio::test]
async fn migration_prepare_probe_is_networkless_and_readonly() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name.clone(), prepare_volume_labels("vol_1"));
    let request = migration_prepare_request("op_mig_empty");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_empty").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    let volume = &result.volumes.as_ref().unwrap()[0];
    assert_eq!(volume.state, "empty");
    assert_eq!(volume.volume_name.as_deref(), Some(volume_name.as_str()));
    let helper = migration_prepare::migration_helper_name("op_mig_empty", "vol_1");
    let body = h
        .docker
        .state()
        .create_bodies
        .get(&helper)
        .expect("migration probe helper create body")
        .clone();
    assert_eq!(body["Image"], volume_restore::HELPER_IMAGE);
    assert_eq!(body["HostConfig"]["NetworkMode"], "none");
    assert_eq!(body["HostConfig"]["ReadonlyRootfs"], true);
    assert_eq!(body["HostConfig"]["CapDrop"], serde_json::json!(["ALL"]));
    assert_eq!(
        body["HostConfig"]["CapAdd"],
        serde_json::json!(["DAC_READ_SEARCH"])
    );
    assert_eq!(
        body["Labels"][naming::LABEL_ROLE],
        crate::policy::migration::MIGRATION_PROBE_HELPER_ROLE
    );
    let mount = &body["HostConfig"]["Mounts"][0];
    assert_eq!(mount["Source"], volume_name);
    assert_eq!(mount["Target"], "/dst");
    assert_eq!(mount["ReadOnly"], true);
    assert!(
        h.docker.state().execs.iter().any(|(name, argv)| {
            name == &helper
                && argv
                    == &[
                        "find",
                        "/dst",
                        "-mindepth",
                        "1",
                        "-maxdepth",
                        "1",
                        "-print",
                        "-quit",
                    ]
        }),
        "probe did not use the bounded first-entry find"
    );
    assert!(
        !h.docker.state().containers.contains_key(&helper),
        "short-lived probe helper was left behind"
    );
}

#[tokio::test]
async fn migration_prepare_non_empty_target_is_a_conflict_and_mints_no_key() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name.clone(), prepare_volume_labels("vol_1"));
    h.docker
        .state()
        .volume_data
        .insert(volume_name, b"existing".to_vec());
    let request = migration_prepare_request("op_mig_nonempty");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_nonempty").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(
        result.code.as_deref(),
        Some(migration_prepare::E_TARGET_VOLUME_NON_EMPTY)
    );
    let keys = migration_prepare::key_dir(&h.runner.config.standalone_dir);
    assert!(
        !keys.exists() || std::fs::read_dir(keys).unwrap().next().is_none(),
        "conflict minted migration key material"
    );
}

#[tokio::test]
async fn migration_prepare_unknown_volume_listing_is_a_conflict_and_mints_no_key() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name, prepare_volume_labels("vol_1"));
    h.docker.state().exec_error = Some("exec socket vanished".into());
    let request = migration_prepare_request("op_mig_unknown");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_unknown").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(
        result.code.as_deref(),
        Some(migration_prepare::E_TARGET_VOLUME_CONFLICT)
    );
    assert!(
        result
            .message
            .as_deref()
            .is_some_and(|message| message.contains("state unknown")),
        "unknown probe outcome was not explained: {result:?}"
    );
    assert!(migration_prepare::key_dir(&h.runner.config.standalone_dir)
        .read_dir()
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(true));
}

#[tokio::test]
async fn migration_prepare_occupied_target_is_a_conflict() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name.clone(), prepare_volume_labels("vol_1"));
    let body = serde_json::json!({
        "Image": "unused",
        "Labels": {},
        "HostConfig": {"Mounts": [{"Type":"volume","Source":volume_name,"Target":"/data"}]},
    });
    h.docker.state().containers.insert(
        "foreign-user".into(),
        MockContainer {
            body,
            id: "f".repeat(64),
            running: true,
            exit_code: 0,
            archives: vec![],
        },
    );
    let request = migration_prepare_request("op_mig_occupied");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_occupied").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(
        result.code.as_deref(),
        Some(migration_prepare::E_TARGET_VOLUME_CONFLICT)
    );
}

#[tokio::test]
async fn migration_prepare_removes_its_own_stale_probe_before_judging_occupancy() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name.clone(), prepare_volume_labels("vol_1"));
    let helper = migration_prepare::migration_helper_name("op_mig_stale_probe", "vol_1");
    h.docker.state().containers.insert(
        helper.clone(),
        MockContainer {
            body: serde_json::json!({
                "Image": volume_restore::HELPER_IMAGE,
                "Labels": {},
                "HostConfig": {"Mounts": [{"Type":"volume","Source":volume_name,"Target":"/dst"}]},
            }),
            id: "s".repeat(64),
            running: false,
            exit_code: 0,
            archives: vec![],
        },
    );
    let request = migration_prepare_request("op_mig_stale_probe");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_stale_probe").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    assert!(
        !h.docker.state().containers.contains_key(&helper),
        "stale probe was not removed"
    );
}

#[tokio::test]
async fn migration_prepare_wrongly_owned_existing_volume_conflicts_without_probe() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let volume_name = naming::volume_name("t1", "vol_1");
    h.docker
        .state()
        .volumes
        .insert(volume_name.clone(), BTreeMap::new());
    let request = migration_prepare_request("op_mig_wrong_owner");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_wrong_owner").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(
        result.code.as_deref(),
        Some(migration_prepare::E_TARGET_VOLUME_CONFLICT)
    );
    let helper = migration_prepare::migration_helper_name("op_mig_wrong_owner", "vol_1");
    assert!(
        !h.docker.state().create_bodies.contains_key(&helper),
        "an unrecognized target volume was probed instead of conflicted"
    );
}

#[tokio::test]
async fn migration_prepare_serializes_ops_for_one_migration() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    h.docker.state().pull_delay = Duration::from_millis(80);
    let dir = migration_prepare::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    for op in ["op_mig_same_a", "op_mig_same_b"] {
        let request = migration_prepare_request(op);
        std::fs::write(
            dir.join(format!("{op}{}", migration_prepare::REQUEST_SUFFIX)),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
    }
    h.runner.tick_migration_prepares(h.now).await;
    assert_eq!(h.runner.migration_prepares.len(), 1);
    assert!(h.runner.migration_prepares.contains_key("op_mig_same_a"));
    let mut second_started = false;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        h.runner.tick_migration_prepares(h.now).await;
        assert!(
            h.runner.migration_prepares.len() <= 1,
            "two prepare ops for one migration ran concurrently"
        );
        if h.runner.migration_prepares.contains_key("op_mig_same_b") {
            second_started = true;
            break;
        }
    }
    assert!(second_started, "the superseding prepare op never started");
}

#[tokio::test]
async fn migration_prepare_arms_stale_probe_helper_sweep() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let stale = migration_prepare::migration_helper_name("op_mig_previous", "vol_1");
    h.docker.state().containers.insert(
        stale.clone(),
        MockContainer {
            body: serde_json::json!({
                "Image": volume_restore::HELPER_IMAGE,
                "Labels": {
                    naming::LABEL_RUNNER: naming::RUNNER_VALUE,
                    naming::LABEL_ROLE: crate::policy::migration::MIGRATION_PROBE_HELPER_ROLE,
                },
                "HostConfig": {"Mounts": []},
            }),
            id: "m".repeat(64),
            running: true,
            exit_code: 0,
            archives: vec![],
        },
    );
    let mut request = migration_prepare_request("op_mig_sweep");
    request.volumes.clear();
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_sweep").await;
    assert_eq!(result.status, "DONE", "{result:?}");
    assert!(
        h.runner.restore_helper_sweep_at.is_some(),
        "migration preparation did not arm the helper sweep"
    );
    h.now += Duration::from_secs(6);
    h.runner.tick_restores(h.now).await;
    assert!(
        !h.docker.state().containers.contains_key(&stale),
        "abandoned migration probe helper survived the sweep"
    );
}

#[tokio::test]
async fn migration_prepare_concurrency_is_bounded() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    h.docker.state().pull_delay = Duration::from_millis(120);
    let dir = migration_prepare::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    for index in 0..6 {
        let op = format!("op_mig_bounded_{index}");
        let mut request = migration_prepare_request(&op);
        request.migration_id = format!("mig_bounded_{index}");
        std::fs::write(
            dir.join(format!("{op}{}", migration_prepare::REQUEST_SUFFIX)),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
    }
    h.runner.tick_migration_prepares(h.now).await;
    assert_eq!(
        h.runner.migration_prepares.len(),
        migration_prepare::MAX_JOBS
    );
    tokio::task::yield_now().await;
    assert_eq!(h.docker.state().active_pulls, migration_prepare::MAX_JOBS);
    tokio::time::sleep(Duration::from_millis(180)).await;
    h.runner.tick_migration_prepares(h.now).await;
    tokio::task::yield_now().await;
    assert!(
        h.docker.state().max_active_pulls <= migration_prepare::MAX_JOBS,
        "max active pulls: {}",
        h.docker.state().max_active_pulls
    );
}

#[tokio::test]
async fn migration_prepare_expired_request_is_timeout_not_invalid() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let mut request = migration_prepare_request("op_mig_expired");
    request.deadline_unix_ms = migration_prepare::unix_ms().saturating_sub(1);
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_expired").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(migration_prepare::E_TIMEOUT));
    assert!(
        !h.docker
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("force-pull")),
        "an expired request pulled an image"
    );
}

#[tokio::test]
async fn migration_prepare_invalid_payload_never_pulls() {
    let mut h = Harness::new();
    let mut request = migration_prepare_request("op_mig_invalid");
    request.image_digest = "not-a-digest".into();
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_invalid").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(migration_prepare::E_INVALID));
    assert!(
        !h.docker
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("force-pull")),
        "invalid request pulled an image"
    );
}

#[tokio::test]
async fn migration_key_survives_stopped_shadow_and_is_deleted_after_cutover() {
    let mut h = Harness::new();
    h.runner.inputs = migration_inputs();
    let request = migration_prepare_request("op_mig_key");
    let dir = drop_migration_prepare_request(&h, &request);
    let result = settle_migration_prepare(&mut h, &dir, "op_mig_key").await;
    let recipient = result.recipient_public_key.unwrap();
    assert!(migration_prepare::ephemeral_identity_exists(
        &h.runner.config.standalone_dir,
        &recipient
    ));

    let mut spec = restore_spec();
    spec.stopped = true;
    h.runner
        .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
    h.runner.tick_migration_prepares(h.now).await;
    assert!(
        migration_prepare::ephemeral_identity_exists(&h.runner.config.standalone_dir, &recipient),
        "a stopped migration target must not end key retention"
    );

    // A restart or an assignment load error is not evidence that the target
    // disappeared. Only an authoritative assignment document may end
    // retention through the missing-target transition.
    h.runner.assignment = None;
    h.runner.tick_migration_prepares(h.now).await;
    assert!(
        migration_prepare::ephemeral_identity_exists(&h.runner.config.standalone_dir, &recipient),
        "an absent in-memory assignment must not delete the migration key"
    );

    spec.stopped = false;
    h.runner
        .set_assignment(assignment(vec![spec]), Inputs::default());
    h.runner.tick_migration_prepares(h.now).await;
    assert!(
        !migration_prepare::ephemeral_identity_exists(&h.runner.config.standalone_dir, &recipient),
        "cutover to a non-stopped target must delete the migration key"
    );
}

#[tokio::test]
async fn migration_recipient_can_decrypt_restore_without_operator_identity_dir() {
    let mut h = Harness::new();
    h.runner.free_space = plenty;
    h.runner.inputs = migration_inputs();
    assert!(h.runner.config.restore_identity_dir.is_none());
    let prepare = migration_prepare_request("op_mig_restore_key");
    let migration_dir = drop_migration_prepare_request(&h, &prepare);
    let prepared = settle_migration_prepare(&mut h, &migration_dir, "op_mig_restore_key").await;
    assert_eq!(prepared.status, "DONE");
    let recipient_text = prepared.recipient_public_key.unwrap();
    let recipient =
        <volume_backup::X25519Recipient as std::str::FromStr>::from_str(&recipient_text).unwrap();

    let spec = restore_spec();
    h.runner
        .set_assignment(assignment(vec![spec]), Inputs::default());
    let dir = volume_restore::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (bytes, sha256) =
        write_restore_archive(&dir, "op_mig_restore", restore_payload_tar(), recipient).await;
    #[allow(deprecated)]
    let dummy = age::x25519::Identity::generate();
    let mut request = restore_request("op_mig_restore", "prepare", &dummy, bytes, &sha256, None);
    request.recipient_public_key = recipient_text;
    drop_restore_request(&h, &request);
    let result = settle_restore(&mut h, &dir, "op_mig_restore").await;
    assert_eq!(
        result.status,
        "DONE",
        "{}",
        serde_json::to_string(&result).unwrap()
    );
}

#[tokio::test]
async fn migration_recipient_does_not_decrypt_restore_outside_volume_scope() {
    let mut h = Harness::new();
    h.runner.free_space = plenty;
    h.runner.inputs = migration_inputs();
    let prepare = migration_prepare_request("op_mig_scope_key");
    let migration_dir = drop_migration_prepare_request(&h, &prepare);
    let prepared = settle_migration_prepare(&mut h, &migration_dir, "op_mig_scope_key").await;
    assert_eq!(prepared.status, "DONE");
    let recipient_text = prepared.recipient_public_key.unwrap();
    let recipient =
        <volume_backup::X25519Recipient as std::str::FromStr>::from_str(&recipient_text).unwrap();

    let mut spec = restore_spec();
    spec.volumes[0].volume_id = "vol_2".into();
    h.runner
        .set_assignment(assignment(vec![spec]), Inputs::default());
    let dir = volume_restore::dir(&h.runner.config.standalone_dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (bytes, sha256) = write_restore_archive(
        &dir,
        "op_mig_scope_restore",
        restore_payload_tar(),
        recipient,
    )
    .await;
    #[allow(deprecated)]
    let dummy = age::x25519::Identity::generate();
    let mut request = restore_request(
        "op_mig_scope_restore",
        "prepare",
        &dummy,
        bytes,
        &sha256,
        None,
    );
    request.recipient_public_key = recipient_text;
    request.volume_id = "vol_2".into();
    drop_restore_request(&h, &request);
    let result = settle_restore(&mut h, &dir, "op_mig_scope_restore").await;
    assert_eq!(result.status, "FAILED");
    assert_eq!(result.code.as_deref(), Some(volume_restore::E_INVALID));
}
