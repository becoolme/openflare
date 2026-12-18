//! Bundle cache + assembly tests — content-addressed store integrity,
//! digest-mismatch eviction, traversal rejection, stub/capnp emit.

mod common;

use common::*;
use of_host::artifact::{
    sha256_hex, ArtifactError, BundleCache, BundleSource, DirBundleSource, MemoryBundleSource,
};
use of_host::assemble::{Assembler, EmitMode};
use of_host::endpoint::WorkerEndpoint;
use of_host::supervisor::TenantAssembler;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn cache_roundtrip_and_digest_eviction() {
    let fx = Fixture::new();
    let cache = BundleCache::new(fx.dir.path().join("cache"));
    let source = MemoryBundleSource::default();

    // Raw object roundtrip via fetch.
    let digest = source.insert(b"module-bytes");
    let bytes = cache.get_or_fetch_raw(&digest, &source).unwrap();
    assert_eq!(bytes, b"module-bytes");
    // Second read comes from cache (source still has it — same result).
    assert_eq!(cache.get_raw(&digest).unwrap(), b"module-bytes");

    // Corrupt the cached file → next read evicts + fetches again.
    std::fs::write(cache.root().join("objects").join(&digest), b"corrupted").unwrap();
    assert!(matches!(
        cache.get_raw(&digest),
        Err(ArtifactError::DigestMismatch)
    ));
    assert!(!cache.root().join("objects").join(&digest).exists());
    let bytes = cache.get_or_fetch_raw(&digest, &source).unwrap();
    assert_eq!(bytes, b"module-bytes");

    // put() refuses mismatched content.
    assert!(matches!(
        cache.put_raw(&digest, b"different"),
        Err(ArtifactError::DigestMismatch)
    ));

    // Traversal impossible — only strict hex is a path segment.
    assert!(matches!(
        cache.get_raw("../../etc/passwd"),
        Err(ArtifactError::BadDigest)
    ));
    assert!(matches!(
        cache.get_raw(&"A".repeat(64)),
        Err(ArtifactError::BadDigest)
    ));
}

#[test]
fn bundle_digest_mismatch_fails_closed() {
    let fx = Fixture::new();
    let cache = BundleCache::new(fx.dir.path().join("cache"));
    let source = MemoryBundleSource::default();

    // A real bundle from of-config's own builder.
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());

    let fetched = cache
        .get_or_fetch_bundle(bundle.digest(), &source)
        .expect("bundle fetch");
    assert_eq!(fetched.digest(), bundle.digest());

    // Poisoned object under a valid key → mismatch → error, nothing cached.
    let bad_key = sha256_hex(b"not-a-bundle");
    source.insert_aliased(&bad_key, b"garbage");
    assert!(matches!(
        cache.get_or_fetch_bundle(&bad_key, &source),
        Err(ArtifactError::DigestMismatch | ArtifactError::BundleInvalid)
    ));

    // Tampered stored document (signature-broken JSON) → fails verify.
    let mut tampered = bundle.stored_document().to_vec();
    tampered[0] = b'[';
    source.insert_aliased(bundle.digest(), &tampered);
    // Drop the cached good copy first so the fetch path runs.
    std::fs::remove_file(cache.root().join("bundles").join(bundle.digest())).unwrap();
    assert!(matches!(
        cache.get_or_fetch_bundle(bundle.digest(), &source),
        Err(ArtifactError::DigestMismatch | ArtifactError::BundleInvalid)
    ));
}

/// Real `VersionBundle` seeded into a memory source — stub assembly
/// (T15/B2) fetches every worker's declared digest, so tests need a
/// verifiable bundle, not a synthetic hex string.
fn seeded_bundle() -> (Arc<MemoryBundleSource>, String) {
    let source = Arc::new(MemoryBundleSource::default());
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    (source, bundle.digest().to_string())
}

#[test]
fn dir_source_reads_by_digest() {
    let fx = Fixture::new();
    let dir = fx.dir.path().join("src");
    std::fs::create_dir_all(&dir).unwrap();
    let content = b"sys-module";
    let digest = sha256_hex(content);
    std::fs::write(dir.join(&digest), content).unwrap();
    let source = DirBundleSource::new(&dir);
    assert_eq!(source.fetch(&digest).unwrap(), content);
    assert!(matches!(
        source.fetch(&"0".repeat(64)),
        Err(ArtifactError::Missing)
    ));
}

#[test]
fn stub_assembly_materializes_spec_and_config() {
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let desired = tenant(
        "t1",
        vec![
            worker("w1", "a.test", &digest),
            worker("w2", "b.test", &digest),
        ],
    );
    let spec = assembler.assemble(&desired, 1, 1).unwrap();
    assert_eq!(spec.worker_endpoints.len(), 2);
    assert!(matches!(
        spec.worker_endpoints["w1"],
        WorkerEndpoint::Tcp(_)
    ));
    assert!(spec.config_path.ends_with("stub-config.json"));
    let config = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(config.contains("sock-w1"));
    // Same desired fragment → same semantic digest across generations.
    let spec2 = assembler.assemble(&desired, 1, 2).unwrap();
    assert_eq!(spec.config_digest, spec2.config_digest);
    assert_ne!(spec.config_path, spec2.config_path);
    // A different tenant → different digest.
    let spec3 = assembler
        .assemble(&tenant("t2", vec![worker("w1", "c.test", &digest)]), 1, 1)
        .unwrap();
    assert_ne!(spec.config_digest, spec3.config_digest);
}

#[test]
fn stub_do_storage_classes_cover_workflows_and_dos() {
    // W1-r4: `worker_classes` is the single typed class set — a
    // workflow-only worker MUST appear (its Engine namespace rides
    // placement/fencing/snapshot/sweep through this map), and a
    // worker declaring both kinds contributes both ukeys.
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let do_ukey = "d".repeat(64);
    let wf_ukey = "e".repeat(64);
    let mut w = worker("w1", "a.test", &digest);
    w.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: do_ukey.clone(),
        enable_sql: true,
        from_worker_id: None,
    }];
    w.workflows = vec![snapshot_protocol::compute_desired::WorkflowDesired {
        service_worker_id: None,
        name: "order-flow".into(),
        binding: "WF".into(),
        class_name: "OrderFlow".into(),
        unique_key: wf_ukey.clone(),
        limits_steps: Some(0),
        success_retention_ms: None,
        error_retention_ms: None,
        concurrency_limit: None,
    }];
    let mut wf_only = worker("w2", "b.test", &digest);
    wf_only.workflows = vec![snapshot_protocol::compute_desired::WorkflowDesired {
        service_worker_id: None,
        name: "f".into(),
        binding: "WF".into(),
        class_name: "F".into(),
        unique_key: "f".repeat(64),
        limits_steps: Some(0),
        success_retention_ms: None,
        error_retention_ms: None,
        concurrency_limit: None,
    }];
    let spec = assembler
        .assemble(&tenant("t1", vec![w, wf_only]), 1, 1)
        .unwrap();
    let do_spec = spec.do_storage.expect("stub spec must carry do_storage");
    let w1 = &do_spec.worker_classes["w1"];
    assert!(w1.contains(&do_ukey), "DO ukey missing: {w1:?}");
    assert!(w1.contains(&wf_ukey), "workflow ukey missing: {w1:?}");
    assert_eq!(
        do_spec.worker_classes["w2"],
        vec!["f".repeat(64)],
        "workflow-only worker must appear in the class map"
    );
}

fn workflow_decl(
    service_worker_id: Option<&str>,
    name: &str,
    ukey: &str,
) -> snapshot_protocol::compute_desired::WorkflowDesired {
    snapshot_protocol::compute_desired::WorkflowDesired {
        service_worker_id: service_worker_id.map(|s| s.to_string()),
        name: name.into(),
        binding: "WF".into(),
        class_name: "Pipe".into(),
        unique_key: ukey.to_string(),
        limits_steps: Some(0),
        success_retention_ms: None,
        error_retention_ms: None,
        concurrency_limit: None,
    }
}

/// Issue #452: a workflow declared with `service_worker_id` (wrangler
/// `script_name`) renders its Engine namespace on the DEFINING
/// worker's `localDisk` (of-config `wf_defining_id` in capnp.rs), so
/// of-host must attribute the ukey to the defining worker — the
/// worker whose dir physically holds `<ukey>/`. Attributing it to
/// the declarer instead sends placement, snapshot/restore, stats
/// and the sweep keep-set to a directory workerd never writes, and
/// leaves the defining worker's real dir outside every keep-set.
#[test]
fn stub_do_storage_attributes_cross_worker_workflow_to_defining_worker() {
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let wf_ukey = "e".repeat(64);
    let own_ukey = "d".repeat(64);
    // wdecl declares the workflow; its engine lives on wdef.
    let mut declarer = worker("wdecl", "a.test", &digest);
    declarer.workflows = vec![workflow_decl(Some("wdef"), "pipe", &wf_ukey)];
    // wdef declares no workflow of its own, only a user DO class.
    let mut defining = worker("wdef", "b.test", &digest);
    defining.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: own_ukey.clone(),
        enable_sql: true,
        from_worker_id: None,
    }];
    let spec = assembler
        .assemble(&tenant("t1", vec![declarer, defining]), 1, 1)
        .unwrap();
    let do_spec = spec.do_storage.expect("stub spec must carry do_storage");
    let defining_keys = do_spec.worker_classes.get("wdef").unwrap_or_else(|| {
        panic!(
            "defining worker must appear in the class map: {:?}",
            do_spec.worker_classes
        )
    });
    assert!(
        defining_keys.contains(&wf_ukey),
        "cross-worker workflow ukey must be kept under the defining worker: {defining_keys:?}"
    );
    assert!(
        defining_keys.contains(&own_ukey),
        "defining worker's own DO ukey missing: {defining_keys:?}"
    );
    assert!(
        !do_spec
            .worker_classes
            .get("wdecl")
            .is_some_and(|keys| keys.contains(&wf_ukey)),
        "workflow ukey must not be attributed to the declarer: {:?}",
        do_spec.worker_classes
    );
    // Exactly one owner: `wf_delete` resolution fails closed on a
    // ukey claimed by two workers, and placement would lease a
    // phantom second dir.
    let owners: Vec<&str> = do_spec
        .worker_classes
        .iter()
        .filter(|(_, keys)| keys.contains(&wf_ukey))
        .map(|(wid, _)| wid.as_str())
        .collect();
    assert_eq!(owners, vec!["wdef"], "single storage owner");
}

/// Minimal capnp `RuntimeParams` for assembly tests: one system service
/// (`sys`) that every facade/egress hook points at.
fn assemble_test_params(sys_digest: String) -> of_config::RuntimeParams {
    of_config::RuntimeParams {
        socket_dir: String::new(),
        binding_backend_socket: "/tmp/binding.sock".to_string(),
        egress: of_config::ServiceEndpoint {
            service: "sys".to_string(),
            entrypoint: "Entrypoint".to_string(),
        },
        egress_policy: of_config::EgressPolicy::default(),
        deny_outbound: of_config::ServiceEndpoint {
            service: "sys".to_string(),
            entrypoint: "Entrypoint".to_string(),
        },
        facades: of_config::FacadeRefs {
            kv: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            r2: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            assets: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            pg: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            d1: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            queue: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            k2: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            ratelimit: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            email: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            images: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            vectorize: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            browser: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            ai: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            mtls: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
        },
        system_workers: vec![of_config::SystemWorkerRef {
            service_name: "sys".to_string(),
            main_module: "sys.js".to_string(),
            modules: vec![of_config::SystemModuleRef {
                name: "sys.js".to_string(),
                digest: sys_digest.clone(),
                module_type: of_config::ModuleType::EsModule,
            }],
            needs_binding_backend: false,
            compatibility_flags: vec![],
            compatibility_date: None,
            bindings: vec![],
            outbound: of_config::SystemOutbound::Deny,
            cpu_ms: 0,
            memory_mb: 0,
            sub_requests: 0,
        }],
        disk_services: vec![],
        system_compat_date: "2024-01-01".to_string(),
        system_compat_flags: vec![],
        vars: Default::default(),
        secrets: Default::default(),
        do_storage_dir: String::new(),
        wfop_pepper: "assemble-test-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
    }
}

/// Issue #452 (capnp mode): the rendered `do-storage-<defining>`
/// disk service must point at a directory `prepare_do_storage`
/// actually created, `worker_classes` (the sweep/placement keep-set
/// source) must key the workflow ukey by that same defining
/// worker, and the wfops endpoint must follow the defining worker
/// too (capnp binds `sock-wfops-<defining>`). The defining worker
/// declares nothing of its own here, so pre-fix assembly created
/// only the declarer's (unused) dir and workerd would fail closed
/// on the missing disk path.
#[test]
fn capnp_cross_worker_workflow_storage_dir_is_the_defining_workers() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-04-03",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");
    let params = assemble_test_params(sys_digest);
    let do_root = fx.dir.path().join("do");
    mkdir700(&do_root);
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"), // not launched — materialization only
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_do_storage(do_root);

    let wf_ukey = "e".repeat(64);
    let mut declarer = worker("wdecl", "a.test", bundle.digest());
    declarer.active_version.compatibility_date = "2024-04-03".to_string();
    declarer.workflows = vec![workflow_decl(Some("wdef"), "pipe", &wf_ukey)];
    let defining = worker("wdef", "b.test", bundle.digest());
    let spec = assembler
        .assemble(&tenant("t1", vec![declarer, defining]), 7, 3)
        .unwrap();
    let do_spec = spec.do_storage.expect("capnp spec must carry do_storage");
    assert_eq!(
        do_spec.worker_classes,
        std::collections::BTreeMap::from([("wdef".to_string(), vec![wf_ukey.clone()])]),
        "keep-set must key the workflow ukey by the defining worker"
    );
    // The dir workerd opens (the `do-storage-wdef` disk path) exists;
    // the declarer — which declares no storage of its own — got none.
    assert!(
        do_spec.tenant_dir.join("wdef").is_dir(),
        "defining worker storage dir must be created: {:?}",
        do_spec.tenant_dir
    );
    assert!(
        !do_spec.tenant_dir.join("wdecl").exists(),
        "declarer must not get a storage dir for a foreign workflow"
    );
    let capnp = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(
        capnp.contains("durableObjectStorage = (localDisk = \"do-storage-wdef\")"),
        "engine storage must point at the defining worker: {capnp}"
    );
    assert!(
        capnp.contains(&format!(
            "name = \"do-storage-wdef\", disk = (path = \"{}/wdef\"",
            do_spec.tenant_dir.display()
        )),
        "disk service path must be the created defining dir: {capnp}"
    );
    assert!(
        !capnp.contains("do-storage-wdecl"),
        "declarer must have no do-storage service: {capnp}"
    );
    // Wfops follows the same defining-worker attribution: capnp
    // binds `wdef-wfops.sock` and keys tokens by `wdef`.
    assert_eq!(
        spec.wfops_endpoints.keys().cloned().collect::<Vec<_>>(),
        vec!["wdef".to_string()],
        "wfops endpoint must be keyed by the defining worker"
    );
    assert!(
        spec.wfop_tokens.contains_key("wdef") && !spec.wfop_tokens.contains_key("wdecl"),
        "wfop tokens must be keyed by the defining worker: {:?}",
        spec.wfop_tokens.keys().collect::<Vec<_>>()
    );
}

/// Issue #551: a workflow-defining worker with id `..` and no DO
/// classes must fail assembly closed WITHOUT the host touching the
/// shared DO storage root. Pre-fix, the render-time `workerId.doPath`
/// check only covered DO-declaring workers, so `prepare_do_storage`
/// joined `tenant_dir.join("..")` and `ensure_secure_dir` +
/// `chown_gen_dir` retitled the shared root (second tenant's storage
/// becomes unreachable; in production the root is chowned to the
/// attacking tenant's uid). The root is seeded at the sanctioned
/// alternate mode `0711` so any secure-dir self-heal chmod to `0700`
/// is observable.
#[test]
fn capnp_dotdot_workflow_worker_never_touches_do_storage_root() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-04-03",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");
    let params = assemble_test_params(sys_digest);
    let do_root = fx.dir.path().join("do");
    mkdir700(&do_root);
    std::fs::set_permissions(&do_root, std::fs::Permissions::from_mode(0o711)).unwrap();
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"), // not launched — materialization only
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_do_storage(do_root.clone());

    let mut attacker = worker("..", "a.test", bundle.digest());
    attacker.active_version.compatibility_date = "2024-04-03".to_string();
    attacker.workflows = vec![workflow_decl(None, "pipe", &"e".repeat(64))];
    let result = assembler.assemble(&tenant("t1", vec![attacker]), 1, 1);
    assert!(
        result.is_err(),
        "a `..` workflow-defining worker must fail assembly closed"
    );
    let mode = std::fs::metadata(&do_root).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o711, "the shared DO storage root must be untouched");
    assert!(
        !do_root.join("t1").exists(),
        "no tenant DO dir may be created for the refused assembly"
    );
    assert_eq!(
        std::fs::read_dir(&do_root).unwrap().count(),
        0,
        "nothing may be created inside the shared DO storage root"
    );
}

/// Issue #551 (stub mode): the stub spec feeds the same supervisor
/// placement/stat joins as the capnp spec, so it must refuse a
/// non-component storage-owner id too (no renderer runs in stub mode
/// to catch it first).
#[test]
fn stub_dotdot_workflow_worker_fails_assembly() {
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let mut attacker = worker("..", "a.test", &digest);
    attacker.workflows = vec![workflow_decl(None, "pipe", &"e".repeat(64))];
    let result = assembler.assemble(&tenant("t1", vec![attacker]), 1, 1);
    assert!(
        result.is_err(),
        "a `..` workflow-defining worker must fail stub assembly closed"
    );
}

#[test]
fn capnp_transfer_source_worker_id_is_validated_before_assembly() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-04-03",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");
    let params = assemble_test_params(sys_digest);
    let do_root = fx.dir.path().join("do");
    mkdir700(&do_root);
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"),
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_do_storage(do_root.clone());

    let key = "a".repeat(64);
    let mut target = worker("w2", "target.test", bundle.digest());
    target.active_version.compatibility_date = "2024-04-03".to_string();
    target.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: key.clone(),
        enable_sql: true,
        from_worker_id: Some("w1".into()),
    }];
    let source_worker = worker("w1", "source.test", bundle.digest());
    let spec = assembler
        .assemble(&tenant("t-valid", vec![source_worker, target]), 1, 1)
        .expect("a single-component transfer source worker must assemble");
    assert_eq!(
        spec.do_storage.as_ref().unwrap().transfer_sources,
        std::collections::BTreeMap::from([(("w2".to_string(), key), "w1".to_string())])
    );

    let mut bad_target = worker("w2", "bad-target.test", bundle.digest());
    bad_target.active_version.compatibility_date = "2024-04-03".to_string();
    bad_target.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: "b".repeat(64),
        enable_sql: true,
        from_worker_id: Some("../t-victim/w1".into()),
    }];
    let bad_source = worker("w1", "bad-source.test", bundle.digest());
    let result = assembler.assemble(&tenant("t-invalid", vec![bad_source, bad_target]), 1, 1);
    let error = result
        .expect_err("a non-component transfer source worker must fail assembly closed")
        .to_string();
    assert!(
        error.contains("durable object transfer source worker id is not a single path component"),
        "unexpected assembly error: {error}"
    );
    assert!(
        !do_root.join("t-invalid").exists(),
        "no tenant DO dir may be created for the refused assembly"
    );
}

#[test]
fn stub_transfer_source_worker_id_is_validated_before_assembly() {
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let mut target = worker("w2", "target.test", &digest);
    target.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: "a".repeat(64),
        enable_sql: true,
        from_worker_id: Some("../t-victim/w1".into()),
    }];
    let source_worker = worker("w1", "source.test", &digest);
    let result = assembler.assemble(&tenant("t1", vec![source_worker, target]), 1, 1);
    let error = result
        .expect_err("a non-component transfer source worker must fail stub assembly closed")
        .to_string();
    assert!(
        error.contains("durable object transfer source worker id is not a single path component"),
        "unexpected stub assembly error: {error}"
    );
}

#[test]
fn capnp_assembly_renders_and_materializes_embeds() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    // One bundle for the tenant worker + one system module artifact.
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_bytes = b"export default class { fetch() { return new Response('sys') } }";
    let sys_digest = source.insert(sys_bytes);

    let params = assemble_test_params(sys_digest.clone());

    let assembler = Assembler::new(
        PathBuf::from("/bin/true"), // not launched — materialization only
        fx.work_root(),
        cache.clone(),
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    let desired = tenant("t1", vec![worker("w1", "a.test", bundle.digest())]);
    let spec = assembler.assemble(&desired, 7, 3).unwrap();
    assert!(spec.config_path.ends_with("config.capnp"));
    let capnp = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(capnp.contains("sock-w1"), "capnp: {capnp}");
    // Embeds materialized under the gen dir + verified.
    assert!(spec
        .work_dir
        .join(format!("bundles/{}/main.js", bundle.digest()))
        .exists());
    assert!(spec.work_dir.join(format!("sys/{sys_digest}")).exists());
    assert!(matches!(
        spec.worker_endpoints["w1"],
        WorkerEndpoint::Unix(_)
    ));

    // Missing bundle → assembly fails closed.
    let missing = "f".repeat(64);
    let tenant2 = tenant("t2", vec![worker("w1", "c.test", &missing)]);
    assert!(assembler.assemble(&tenant2, 7, 1).is_err());
}

/// Regression for the duplicateBundle tenant wedge: two workers in one
/// tenant running the SAME code share an artifact digest. Assembly must
/// fetch that bundle once and still render — before the dedupe, the
/// bundle list carried the digest twice, `match_bundles` failed closed
/// on duplicateBundle, and every render for the tenant wedged: no
/// hostname, var or deployment change ever materialized (observed live
/// after deploying identical code to a second worker).
#[test]
fn capnp_assembly_dedupes_shared_worker_digests() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");
    let params = assemble_test_params(sys_digest);
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"),
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    );
    // Same digest twice in one tenant: the pre-fix wedge case.
    let shared = tenant(
        "t-shared",
        vec![
            worker("w1", "a.test", bundle.digest()),
            worker("w2", "b.test", bundle.digest()),
        ],
    );
    let spec = assembler
        .assemble(&shared, 7, 3)
        .expect("shared digest across workers must assemble");
    assert!(spec.worker_endpoints.contains_key("w1"));
    assert!(spec.worker_endpoints.contains_key("w2"));
    // And the control case still fails closed: a digest listed in the
    // bundle set with no matching worker is a corrupted envelope, not
    // something to tolerate. (Covered by the missing-bundle case above;
    // duplicate detection itself stays in of-config's render tests.)
}

#[test]
fn capnp_container_agent_paths_are_derived_per_tenant() {
    use snapshot_protocol::compute_desired::{
        ContainerDesired, ContainerSchedulingPolicy, DoClassDesired,
    };

    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");
    let mut params = assemble_test_params(sys_digest);
    params.container_egress_interceptor_image =
        format!("registry.example.com/of/proxy@sha256:{}", "e".repeat(64));

    let agent_dir = fx.dir.path().join("container-agents");
    mkdir700(&agent_dir);
    let do_root = fx.dir.path().join("do");
    mkdir700(&do_root);
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"),
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_container_agent_dir(agent_dir.clone())
    .with_do_storage(do_root);

    let mut w = worker("w1", "a.test", bundle.digest());
    w.durable_object_classes = vec![DoClassDesired {
        class_name: "Counter".into(),
        unique_key: "a".repeat(64),
        enable_sql: true,
        from_worker_id: None,
    }];
    w.containers = vec![ContainerDesired {
        class_name: "Counter".into(),
        scheduling_policy: ContainerSchedulingPolicy::Default,
        instance: None,
        max_instances: None,
        image_name: Some(format!(
            "registry.example.com/of/app@sha256:{}",
            "c".repeat(64)
        )),
        image_credential_ref: None,
        named_images: vec![],
    }];
    let spec = assembler.assemble(&tenant("ta", vec![w]), 7, 3).unwrap();
    let capnp = std::fs::read_to_string(&spec.config_path).unwrap();
    let expected_socket = of_securefs::socket_path(&agent_dir, "ta");
    assert!(
        capnp.contains(&format!(
            "socketPath = \"unix:{}\"",
            expected_socket.to_string_lossy()
        )),
        "per-tenant agent socket missing: {capnp}"
    );
    assert!(
        capnp.contains(&format!(
            "sessionId = \"{}\"",
            of_config::session_id_for_tenant("ta")
        )),
        "per-tenant session missing: {capnp}"
    );
    assert!(
        capnp.contains("privileges = (capabilities = [], devices = [], securityOpt = [])"),
        "empty platform privileges missing: {capnp}"
    );
}

// ------------------------------------------------------------------
// T13/M2 — per-tenant uid/gid isolation policy
// ------------------------------------------------------------------

#[test]
fn isolation_uid_is_deterministic_per_tenant() {
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_isolation(of_host::assemble::IsolationPolicy {
        base: 60_000,
        span: 2_000,
        uid_registry: fx.dir.path().join("uids/registry"),
    });
    // H5-r2: converge syncs the desired set before any assembly —
    // assembly under a policy that was never synced fails closed.
    let desired = tenant("t-iso", vec![worker("w1", "a.test", &digest)]);
    assert!(assembler.assemble(&desired, 1, 1).is_err());
    assembler.sync_desired_tenants(&["t-iso".to_string()]);
    let a = assembler.assemble(&desired, 1, 1).unwrap();
    let b = assembler.assemble(&desired, 1, 2).unwrap();
    // Same tenant → identical uid across generations.
    assert_eq!(a.isolation, b.isolation);
    let iso = a.isolation.expect("isolation must be populated");
    assert!(iso.uid >= 60_000 && iso.uid < 62_000);
    assert_eq!(iso.gid, iso.uid);
}

fn iso_assembler(fx: &Fixture, source: Arc<MemoryBundleSource>, base: u32, span: u32) -> Assembler {
    Assembler::new(
        stub_binary(),
        fx.work_root(),
        Arc::new(BundleCache::new(fx.dir.path().join("cache"))),
        source,
        EmitMode::StubJson,
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_isolation(of_host::assemble::IsolationPolicy {
        base,
        span,
        uid_registry: fx.dir.path().join("uids/registry"),
    })
}

fn assembled_uid(
    assembler: &Assembler,
    spec: &snapshot_protocol::compute_desired::TenantDesired,
    generation: u64,
) -> u32 {
    assembler
        .assemble(spec, 1, generation)
        .unwrap()
        .isolation
        .expect("isolation must be populated")
        .uid
}

#[test]
fn isolation_full_uid_range_fails_closed() {
    // span=1 holds exactly one uid: the first tenant registered keeps
    // it, every later tenant is refused (never handed a shared uid) —
    // and a tenant leaving the set does NOT free its uid for another.
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = iso_assembler(&fx, source, 60_000, 1);
    let ta = tenant("ta", vec![worker("w1", "a.test", &digest)]);
    let tb = tenant("tb", vec![worker("w1", "b.test", &digest)]);

    assembler.sync_desired_tenants(&["ta".to_string()]);
    assert_eq!(assembled_uid(&assembler, &ta, 1), 60_000);

    assembler.sync_desired_tenants(&["ta".to_string(), "tb".to_string()]);
    assert_eq!(assembled_uid(&assembler, &ta, 2), 60_000);
    let err = assembler.assemble(&tb, 1, 1).unwrap_err();
    assert!(format!("{err}").contains("range full"), "{err}");

    // ta leaves: its uid stays reserved, tb is still refused.
    assembler.sync_desired_tenants(&["tb".to_string()]);
    assert!(assembler.assemble(&tb, 1, 2).is_err());
}

#[test]
fn isolation_colliding_tenant_ids_get_distinct_uids() {
    // A real FNV collision pair in a production-sized range: both
    // tenants launch, each under its own uid; the incumbent keeps the
    // uid it already held and bystanders are unaffected.
    let fx = Fixture::new();
    let (source, digest) = seeded_bundle();
    let assembler = iso_assembler(&fx, source.clone(), 60_000, 2_000);
    let (a, b) = {
        let mut seen = std::collections::HashMap::new();
        let mut hit = None;
        for i in 0..8_000u64 {
            let t = format!("tenant-{i}");
            let uid = of_securefs::tenant_uid(60_000, 2_000, &t);
            if let Some(other) = seen.insert(uid, t.clone()) {
                hit = Some((other, t));
                break;
            }
        }
        hit.expect("a collision inside span 2000 must exist")
    };
    let hashed = of_securefs::tenant_uid(60_000, 2_000, &a);
    let bystander = tenant("bystander", vec![worker("w1", "c.test", &digest)]);
    let ta = tenant(&a, vec![worker("w1", "a.test", &digest)]);
    let tb = tenant(&b, vec![worker("w1", "b.test", &digest)]);

    // b is the incumbent: it already runs under the hashed uid.
    assembler.sync_desired_tenants(&[b.clone(), "bystander".to_string()]);
    assert_eq!(assembled_uid(&assembler, &tb, 1), hashed);
    let bystander_uid = assembled_uid(&assembler, &bystander, 1);
    assert_eq!(
        bystander_uid,
        of_securefs::tenant_uid(60_000, 2_000, "bystander")
    );

    // a arrives with the same hashed uid: it is given another one.
    assembler.sync_desired_tenants(&[a.clone(), "bystander".to_string(), b.clone()]);
    let a_uid = assembled_uid(&assembler, &ta, 1);
    assert_ne!(a_uid, hashed);
    assert_ne!(a_uid, bystander_uid);
    assert_eq!(assembled_uid(&assembler, &tb, 2), hashed);
    assert_eq!(assembled_uid(&assembler, &bystander, 2), bystander_uid);

    // A restarted host (fresh assembler, same registry file) hands
    // every tenant the same uid again.
    let restarted = iso_assembler(&fx, source, 60_000, 2_000);
    restarted.sync_desired_tenants(&[b.clone(), a.clone(), "bystander".to_string()]);
    assert_eq!(assembled_uid(&restarted, &ta, 3), a_uid);
    assert_eq!(assembled_uid(&restarted, &tb, 3), hashed);
    assert_eq!(assembled_uid(&restarted, &bystander, 3), bystander_uid);
}

#[cfg(unix)]
#[tokio::test]
async fn isolation_launch_requires_root() {
    // Non-root host + isolation demand → launch fails closed before
    // spawn. (CI/dev hosts are not euid 0; the assertion documents the
    // contract rather than the ambient environment.)
    let euid0 = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);
    if euid0 {
        return; // running as root — the drop would succeed; skip.
    }
    let mut fx = Fixture::new();
    let mut spec = fx.stub_spec("t-iso", &["w1"], &[]);
    spec.isolation = Some(of_host::spec::TenantIsolation {
        uid: 60_001,
        gid: 60_001,
    });
    let launcher = of_host::launch::ProcessWorkerdLauncher::default();
    match of_host::launch::WorkerdLauncher::launch(&launcher, &spec).await {
        Err(e) => assert!(format!("{e}").contains("euid 0"), "{e}"),
        Ok(_) => panic!("isolation launch must fail closed on non-root host"),
    }
}

// ------------------------------------------------------------------
// T31d/R0 — real-manifest assembly of an assets-first tenant
// ------------------------------------------------------------------

/// Reproduces the real-standalone regression: a worker with
/// `assetsFirst` emits `router-<workerId>` embeds whose `service_name`
/// must resolve inside `params.system_workers` — assembly keys the
/// lookup on the MANIFEST name (`facade-router`). With the rendered
/// `router-<id>` name every embed returned `artifact missing` and the
/// whole tenant generation failed, taking down even assets-free
/// workers.
#[test]
fn assets_first_tenant_assembles_with_real_manifest() {
    use snapshot_protocol::compute_desired::{AssetsBinding, BindingDesired, BindingPermissions};
    use std::path::Path;

    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    // Real manifest → real system_workers (includes facade-router).
    let facade_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../facade");
    let raw = std::fs::read_to_string(facade_dir.join("manifest.json")).unwrap();
    let manifest = of_config::parse_facade_manifest(&raw).unwrap();
    assert!(manifest
        .system_workers
        .iter()
        .any(|w| w.service_name == "facade-router"));

    // Seed module bytes exactly as standalone `seed_system_modules`
    // does: wire `dist` path bytes → objects/<sha256>.
    let wire: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for worker in &manifest.system_workers {
        let modules = wire["workers"][&worker.service_name]["modules"]
            .as_array()
            .unwrap();
        for m in modules {
            let name = m["name"].as_str().unwrap();
            let bytes = std::fs::read(facade_dir.join("dist").join(name)).unwrap();
            let digest = sha256_hex(&bytes);
            assert_eq!(digest, m["sha256"].as_str().unwrap());
            source.insert_aliased(&digest, &bytes);
        }
    }

    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());

    let params = of_config::RuntimeParams {
        socket_dir: String::new(),
        binding_backend_socket: "/tmp/binding.sock".to_string(),
        egress: manifest.egress.clone(),
        egress_policy: of_config::EgressPolicy::default(),
        deny_outbound: manifest.deny_outbound.clone(),
        facades: manifest.facades.clone(),
        system_workers: manifest.system_workers.clone(),
        disk_services: of_config::resolve_disk_paths(&facade_dir, &manifest.disk_services).unwrap(),
        system_compat_date: "2024-01-01".to_string(),
        system_compat_flags: vec![],
        vars: Default::default(),
        secrets: Default::default(),
        do_storage_dir: String::new(),
        wfop_pepper: "assemble-test-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
    };
    // Assets binding requires a materialized manifest in the shared
    // store (assemble.rs:340 fails closed without a configured sync).
    let (mdigest, mbytes) = {
        let m = serde_json::json!({
            "files": [{
                "mime": "text/html", "path": "/index.html",
                "sha256": sha256_hex(b"hi"), "size": 2,
            }],
            "htmlHandling": "auto-trailing-slash",
            "notFoundHandling": "none",
            "schemaVersion": 1,
        });
        let bytes = serde_json::to_vec(&m).unwrap();
        (sha256_hex(&bytes), bytes)
    };
    struct FakeSrc {
        manifests: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
        objects: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }
    impl of_host::asset_sync::AssetSource for FakeSrc {
        fn fetch_manifest(&self, d: &str) -> Result<Option<Vec<u8>>, ArtifactError> {
            Ok(self.manifests.lock().unwrap().get(d).cloned())
        }
        fn fetch_object(&self, d: &str) -> Result<Option<Vec<u8>>, ArtifactError> {
            Ok(self.objects.lock().unwrap().get(d).cloned())
        }
    }
    let asset_source = Arc::new(FakeSrc {
        manifests: std::sync::Mutex::new([(mdigest.clone(), mbytes)].into_iter().collect()),
        objects: std::sync::Mutex::new([(sha256_hex(b"hi"), b"hi".to_vec())].into_iter().collect()),
    });
    let asset_root = fx.dir.path().join("assets-store");
    std::fs::create_dir_all(&asset_root).unwrap();
    let asset_sync = Arc::new(of_host::asset_sync::AssetSync::new(
        of_provider::assets::AssetStore::open(&asset_root).unwrap(),
        asset_source,
    ));
    let assembler = Assembler::new_with_assets(
        PathBuf::from("/bin/true"),
        fx.work_root(),
        cache,
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
        Some(asset_sync),
    );

    let mut w = worker("w1", "a.test", bundle.digest());
    w.bindings.push(BindingDesired::Assets(AssetsBinding {
        name: "ASSETS".to_string(),
        manifest_digest: mdigest,
        permissions: BindingPermissions {
            read: true,
            write: false,
        },
        assets_first: Some(true),
        run_worker_first: None,
        base_path: None,
    }));
    let spec = assembler
        .assemble(&tenant("t-r", vec![w]), 1, 1)
        .expect("assembly must succeed — all embeds seeded");
    let capnp = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(capnp.contains("router-w1"), "capnp: {capnp}");
    // Every facade-router module was materialized under sys/.
    let router = manifest
        .system_workers
        .iter()
        .find(|s| s.service_name == "facade-router")
        .unwrap();
    for m in &router.modules {
        assert!(
            spec.work_dir.join("sys").join(&m.digest).exists(),
            "missing sys embed {}",
            m.digest
        );
    }
}

// ------------------------------------------------------------------
// T31g/G1.4 — `experimental` compat flag requires --experimental argv
// ------------------------------------------------------------------

/// Render params with an `experimental` compat flag — the renderer
/// will emit it into every system worker's compatibilityFlags, which
/// bare `workerd serve` refuses without `--experimental`.
fn experimental_params(sys_digest: &str) -> of_config::RuntimeParams {
    let endpoint = || of_config::ServiceEndpoint {
        service: "sys".into(),
        entrypoint: "Entrypoint".into(),
    };
    of_config::RuntimeParams {
        socket_dir: String::new(),
        binding_backend_socket: "/tmp/binding.sock".to_string(),
        egress: endpoint(),
        egress_policy: of_config::EgressPolicy::default(),
        deny_outbound: endpoint(),
        facades: of_config::FacadeRefs {
            kv: endpoint(),
            r2: endpoint(),
            assets: endpoint(),
            pg: endpoint(),
            d1: endpoint(),
            queue: of_config::ServiceEndpoint {
                service: "facade-queue".into(),
                entrypoint: "QueueFacade".into(),
            },
            k2: endpoint(),
            ratelimit: endpoint(),
            email: endpoint(),
            images: endpoint(),
            vectorize: endpoint(),
            browser: endpoint(),
            ai: endpoint(),
            mtls: endpoint(),
        },
        system_workers: vec![of_config::SystemWorkerRef {
            service_name: "sys".to_string(),
            main_module: "sys.js".to_string(),
            modules: vec![of_config::SystemModuleRef {
                name: "sys.js".to_string(),
                digest: sys_digest.to_string(),
                module_type: of_config::ModuleType::EsModule,
            }],
            needs_binding_backend: false,
            compatibility_flags: vec![],
            compatibility_date: None,
            bindings: vec![],
            outbound: of_config::SystemOutbound::Deny,
            cpu_ms: 0,
            memory_mb: 0,
            sub_requests: 0,
        }],
        disk_services: vec![],
        system_compat_date: "2024-01-01".to_string(),
        system_compat_flags: vec!["experimental".to_string()],
        vars: Default::default(),
        secrets: Default::default(),
        do_storage_dir: String::new(),
        wfop_pepper: "assemble-test-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
    }
}

#[test]
fn experimental_flag_without_arg_fails_closed_at_assemble() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_bytes = b"export default class { fetch() { return new Response('sys') } }";
    let sys_digest = source.insert(sys_bytes);

    let mk = |extra: Vec<String>| {
        Assembler::new(
            PathBuf::from("/bin/true"),
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp {
                params: experimental_params(&sys_digest),
            },
            Default::default(),
            Default::default(),
            extra,
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        )
    };
    let desired = tenant("t-exp", vec![worker("w1", "a.test", bundle.digest())]);

    // Missing --experimental: fail closed with a typed LaunchArgs
    // error — workerd would refuse the emitted compat flag anyway.
    let err = mk(vec![]).assemble(&desired, 7, 1).unwrap_err();
    assert!(
        matches!(err, of_host::assemble::AssembleError::LaunchArgs(_)),
        "expected LaunchArgs, got {err:?}"
    );
    assert!(err.to_string().contains("--experimental"), "{err}");

    // With the flag present the same assembly succeeds.
    let spec = mk(vec!["--experimental".to_string()])
        .assemble(&desired, 7, 2)
        .expect("with --experimental, assembly must succeed");
    assert!(spec.extra_args.iter().any(|a| a == "--experimental"));
}

// T37b-r2 — `--experimental` argv is DERIVED from the emitted config
// ------------------------------------------------------------------

/// Params like `experimental_params` but with caller-chosen system
/// flags — the argv-derivation cases need `service_binding_extra_handlers`
/// configured without the `experimental` catch-all.
fn params_with_flags(sys_digest: &str, flags: &[&str]) -> of_config::RuntimeParams {
    let mut p = experimental_params(sys_digest);
    p.system_compat_flags = flags.iter().map(|f| f.to_string()).collect();
    // The qconsumer emit resolves `facade-qconsumer` among system
    // workers (its modules are template-embedded per worker).
    p.system_workers.push(of_config::SystemWorkerRef {
        service_name: "facade-qconsumer".to_string(),
        main_module: "qc.js".to_string(),
        modules: vec![of_config::SystemModuleRef {
            name: "qc.js".to_string(),
            digest: sys_digest.to_string(),
            module_type: of_config::ModuleType::EsModule,
        }],
        needs_binding_backend: false,
        compatibility_flags: vec![],
        compatibility_date: None,
        bindings: vec![],
        outbound: of_config::SystemOutbound::Deny,
        cpu_ms: 0,
        memory_mb: 0,
        sub_requests: 0,
    });
    p
}

/// A tenant whose worker consumes a queue — the emit forces
/// `service_binding_extra_handlers` ($experimental) into the qconsumer
/// worker, so assemble must put `--experimental` in spec.extra_args
/// WITHOUT any operator-supplied arg. A consumer-free tenant keeps the
/// minimal argv (no flag) — least-privilege argv per generation.
#[test]
fn queue_consumer_derives_experimental_argv() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_bytes = b"export default class { fetch() { return new Response('sys') } }";
    let sys_digest = source.insert(sys_bytes);

    let mk = |extra: Vec<String>| {
        Assembler::new(
            PathBuf::from("/bin/true"),
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp {
                params: params_with_flags(&sys_digest, &[]),
            },
            Default::default(),
            Default::default(),
            extra,
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        )
    };

    // No consumers → argv still carries --experimental because every
    // active worker materializes the loopback cron facade for manual
    // ad hoc runs (service_binding_extra_handlers is experimental).
    let plain = tenant("t-plain", vec![worker("w1", "a.test", bundle.digest())]);
    let spec = mk(vec![]).assemble(&plain, 7, 1).unwrap();
    assert!(
        spec.extra_args.iter().any(|a| a == "--experimental"),
        "consumer-free tenant needs --experimental for its cron facade: {:?}",
        spec.extra_args
    );

    // With a consumer → assemble derives --experimental itself.
    let mut consumer_worker = worker("w1", "a.test", bundle.digest());
    consumer_worker.queue_consumers.push(
        snapshot_protocol::compute_desired::QueueConsumerDesired {
            queue_id: "q".repeat(26),
            queue_name: "jobs".to_string(),
            dead_letter_queue_id: None,
            max_batch_size: None,
            max_batch_timeout_secs: None,
            max_retries: None,
            retry_delay_secs: None,
            max_concurrency: None,
        },
    );
    let consuming = tenant("t-cons", vec![consumer_worker]);
    let spec = mk(vec![]).assemble(&consuming, 7, 2).unwrap();
    assert!(
        spec.extra_args.iter().any(|a| a == "--experimental"),
        "consumer tenant must derive --experimental: {:?}",
        spec.extra_args
    );

    // An experimental SYSTEM flag (not the catch-all) also derives argv.
    let mk_exp_sys = |extra: Vec<String>| {
        Assembler::new(
            PathBuf::from("/bin/true"),
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp {
                params: params_with_flags(&sys_digest, &["service_binding_extra_handlers"]),
            },
            Default::default(),
            Default::default(),
            extra,
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        )
    };
    let spec = mk_exp_sys(vec![]).assemble(&plain, 7, 3).unwrap();
    assert!(
        spec.extra_args.iter().any(|a| a == "--experimental"),
        "experimental system flag must derive --experimental: {:?}",
        spec.extra_args
    );
}

// ---------------------------------------------------------------------------
// H5-r1: binding-backend per-tenant socket derivation
// ---------------------------------------------------------------------------

/// Two tenants on one cell MUST get different binding-backend
/// external-addrs, each byte-identical to the provider's bound
/// `<dir>/<seg(tenant)>.sock` — derived with the same
/// `of_securefs::socket_path` helper. A verbatim shared socket
/// would route every tenant through ONE tenant's listener
/// (cross-tenant authorization — the socket name is the tenant
/// authority on the provider side).
#[test]
fn binding_backend_dir_derives_per_tenant_socket() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest =
        source.insert(b"export default class { fetch() { return new Response('sys') } }");

    let params = of_config::RuntimeParams {
        socket_dir: String::new(),
        // The params-level socket is only a transport placeholder in
        // dir mode — assemble MUST rewrite it per tenant.
        binding_backend_socket: "/transport-placeholder.sock".to_string(),
        egress: of_config::ServiceEndpoint {
            service: "sys".to_string(),
            entrypoint: "Entrypoint".to_string(),
        },
        egress_policy: of_config::EgressPolicy::default(),
        deny_outbound: of_config::ServiceEndpoint {
            service: "sys".to_string(),
            entrypoint: "Entrypoint".to_string(),
        },
        facades: of_config::FacadeRefs {
            kv: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            r2: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            assets: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            pg: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            d1: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            queue: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            k2: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            ratelimit: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            email: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            images: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            vectorize: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            browser: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            ai: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
            mtls: of_config::ServiceEndpoint {
                service: "sys".into(),
                entrypoint: "Entrypoint".into(),
            },
        },
        system_workers: vec![of_config::SystemWorkerRef {
            service_name: "sys".to_string(),
            main_module: "sys.js".to_string(),
            modules: vec![of_config::SystemModuleRef {
                name: "sys.js".to_string(),
                digest: sys_digest.clone(),
                module_type: of_config::ModuleType::EsModule,
            }],
            // Emits the binding-backend external addr.
            needs_binding_backend: true,
            compatibility_flags: vec![],
            compatibility_date: None,
            bindings: vec![],
            outbound: of_config::SystemOutbound::Deny,
            cpu_ms: 0,
            memory_mb: 0,
            sub_requests: 0,
        }],
        disk_services: vec![],
        system_compat_date: "2024-01-01".to_string(),
        system_compat_flags: vec![],
        vars: Default::default(),
        secrets: Default::default(),
        do_storage_dir: String::new(),
        wfop_pepper: "assemble-test-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
    };

    let backend_dir = fx.dir.path().join("provider-listeners");
    let assembler = Assembler::new(
        PathBuf::from("/bin/true"),
        fx.work_root(),
        cache.clone(),
        source,
        EmitMode::Capnp { params },
        Default::default(),
        Default::default(),
        vec![],
        std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
            Default::default(),
        )),
    )
    .with_binding_backend_dir(backend_dir.clone());

    let mut addrs = Vec::new();
    for tid in ["tenant-alpha", "tenant-beta"] {
        let spec = assembler
            .assemble(
                &tenant(tid, vec![worker("w1", "a.test", bundle.digest())]),
                7,
                3,
            )
            .unwrap_or_else(|e| panic!("assemble {tid}: {e}"));
        let addr = spec
            .external_addrs
            .iter()
            .find(|a| a.service == of_config::BINDING_BACKEND_SERVICE)
            .unwrap_or_else(|| {
                panic!(
                    "{tid}: no binding-backend addr in {:?}",
                    spec.external_addrs
                )
            });
        // The SAME helper the provider binds with — byte-identical.
        let expected = format!(
            "unix:{}",
            of_securefs::socket_path(&backend_dir, tid)
                .to_str()
                .unwrap()
        );
        assert_eq!(addr.address, expected, "{tid} backend addr");
        addrs.push(addr.address.clone());
    }
    assert_ne!(addrs[0], addrs[1], "tenants must not share a socket");
    // Neither may carry the verbatim transport placeholder.
    for a in &addrs {
        assert!(!a.contains("transport-placeholder"), "{a}");
    }
}

/// The dir is part of the params fingerprint — swapping it must
/// rekey the render digest or a moved provider would reuse a stale
/// generation pointing at the old location.
#[test]
fn binding_backend_dir_rekeys_fingerprint() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    let mk = |dir: Option<PathBuf>| {
        let mut a = Assembler::new(
            PathBuf::from("/bin/true"),
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp {
                params: of_config::RuntimeParams {
                    socket_dir: String::new(),
                    binding_backend_socket: "/placeholder.sock".to_string(),
                    egress: of_config::ServiceEndpoint {
                        service: "sys".to_string(),
                        entrypoint: "Entrypoint".to_string(),
                    },
                    egress_policy: of_config::EgressPolicy::default(),
                    deny_outbound: of_config::ServiceEndpoint {
                        service: "sys".to_string(),
                        entrypoint: "Entrypoint".to_string(),
                    },
                    facades: of_config::FacadeRefs {
                        kv: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        r2: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        assets: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        pg: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        d1: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        queue: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        k2: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        ratelimit: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        email: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        images: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        vectorize: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        browser: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        ai: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                        mtls: of_config::ServiceEndpoint {
                            service: "sys".into(),
                            entrypoint: "Entrypoint".into(),
                        },
                    },
                    system_workers: vec![],
                    disk_services: vec![],
                    system_compat_date: "2024-01-01".to_string(),
                    system_compat_flags: vec![],
                    vars: Default::default(),
                    secrets: Default::default(),
                    do_storage_dir: String::new(),
                    wfop_pepper: "x".into(),
                    wf_delete_addr: String::new(),
                    cache_addr: String::new(),
                    ae_addr: String::new(),
                    heartbeat_socket: String::new(),
                    waituntil_socket: String::new(),
                    container_agent_socket: String::new(),
                    container_egress_interceptor_image: String::new(),
                    container_session_id: String::new(),
                    container_runtime_dir: String::new(),
                    log_tail: of_config::LogTailParams::default(),
                },
            },
            Default::default(),
            Default::default(),
            vec![],
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        );
        if let Some(d) = dir {
            a = a.with_binding_backend_dir(d);
        }
        a
    };
    let none = mk(None).params_fingerprint().unwrap();
    let a = mk(Some(fx.dir.path().join("listeners-a")))
        .params_fingerprint()
        .unwrap();
    let b = mk(Some(fx.dir.path().join("listeners-b")))
        .params_fingerprint()
        .unwrap();
    assert_ne!(none, a);
    assert_ne!(a, b, "binding-backend dir must rekey the fingerprint");
}

/// `cpu_ms`/`memory_mb`/`sub_requests` render into `limits = (...)` —
/// a manifest change that touches ONLY a system worker's budget must
/// still rekey the fingerprint, or the stale generation keeps serving
/// the old one.
#[test]
fn system_worker_cpu_ms_rekeys_fingerprint() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));

    let mk = |cpu_ms: u32, memory_mb: u32, sub_requests: u32| {
        let mut p = experimental_params("b".repeat(64).as_str());
        p.system_workers[0].cpu_ms = cpu_ms;
        p.system_workers[0].memory_mb = memory_mb;
        p.system_workers[0].sub_requests = sub_requests;
        Assembler::new(
            PathBuf::from("/bin/true"),
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp { params: p },
            Default::default(),
            Default::default(),
            vec![],
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        )
    };
    let unlimited = mk(0, 0, 0).params_fingerprint().unwrap();
    let capped = mk(1_000, 0, 0).params_fingerprint().unwrap();
    let bigger = mk(10_000, 0, 0).params_fingerprint().unwrap();
    assert_ne!(unlimited, capped, "cpu_ms must rekey the fingerprint");
    assert_ne!(capped, bigger, "cpu_ms value must rekey the fingerprint");
    // memory_mb rekeys on its own — and independently of cpu_ms.
    assert_ne!(
        unlimited,
        mk(0, 128, 0).params_fingerprint().unwrap(),
        "memory_mb must rekey the fingerprint"
    );
    assert_ne!(
        capped,
        mk(1_000, 128, 0).params_fingerprint().unwrap(),
        "memory_mb rekeys beside a set cpu_ms"
    );
    // sub_requests rekeys the same way.
    assert_ne!(
        unlimited,
        mk(0, 0, 8).params_fingerprint().unwrap(),
        "sub_requests must rekey the fingerprint"
    );
}

/// A tenant declaring `[[worker_loaders]]` renders capnp `workerLoader`
/// bindings, which are `$experimental`-gated upstream: workerd refuses
/// to parse the config without `--experimental` in argv. The derive
/// must flip the flag for loader tenants — and only when needed.
#[test]
fn worker_loaders_enable_experimental_extra_arg() {
    let args = |loaders: bool| {
        of_host::assemble::experimental_extra_args(
            &[],
            of_host::assemble::ExperimentalNeeds {
                worker_loaders: loaders,
                ..Default::default()
            },
        )
    };
    assert!(args(true).iter().any(|a| a == "--experimental"));
    assert!(args(false).is_empty());
}

/// `analyticsEngine` bindings are `$experimental`-gated upstream too
/// (`experimental_feature("AnalyticsEngine")` in workerd's
/// bindings.rs) — a tenant declaring `[[analytics_engine_datasets]]`
/// must get `--experimental` in argv or workerd refuses the config.
#[test]
fn analytics_engine_enable_experimental_extra_arg() {
    let args = |ae: bool| {
        of_host::assemble::experimental_extra_args(
            &[],
            of_host::assemble::ExperimentalNeeds {
                analytics_engine: ae,
                ..Default::default()
            },
        )
    };
    assert!(args(true).iter().any(|a| a == "--experimental"));
    assert!(args(false).is_empty());
}

/// Per-worker quotas: the host renders `limits` for a declared quota,
/// and a host whose workerd cannot enforce it refuses the generation
/// instead of running the worker unlimited (`render.quotas = false`).
#[test]
fn quotas_capability_off_fails_closed() {
    let fx = Fixture::new();
    let source = Arc::new(MemoryBundleSource::default());
    let cache = Arc::new(BundleCache::new(fx.dir.path().join("cache")));
    let bundle = of_config::VersionBundle::from_pack(&serde_json::json!({
        "mainModule": "main.js",
        "modules": { "main.js": "export default { fetch() { return new Response('ok') } }" },
        "compatibilityDate": "2024-01-01",
    }))
    .unwrap();
    source.insert_aliased(bundle.digest(), bundle.stored_document());
    let sys_digest = source.insert(b"export default class {}");
    let params = assemble_test_params(sys_digest);
    let build = |quotas: bool| {
        Assembler::new(
            PathBuf::from("/bin/true"), // not launched — materialization only
            fx.work_root(),
            cache.clone(),
            source.clone(),
            EmitMode::Capnp {
                params: params.clone(),
            },
            Default::default(),
            Default::default(),
            vec![],
            std::sync::Arc::new(of_host::render_inputs::StaticRenderInputs(
                Default::default(),
            )),
        )
        .with_quotas(quotas)
    };
    let mut desired = tenant("t1", vec![worker("w1", "a.test", bundle.digest())]);
    desired.workers[0].quotas.cpu_ms = 900;

    let spec = build(true).assemble(&desired, 7, 1).unwrap();
    let capnp = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(
        capnp.contains("limits = (cpuMs = 900)"),
        "declared quota must render: {capnp}"
    );

    // Capability off: same tenant is refused before anything is written.
    let err = build(false).assemble(&desired, 7, 2).unwrap_err();
    assert!(
        err.to_string().contains("CONFIG_QUOTA_UNSUPPORTED")
            || matches!(
                err,
                of_host::assemble::AssembleError::Render(of_config::ConfigError::Quotas("cpuMs"))
            ),
        "unexpected error: {err}"
    );
    assert!(
        !fx.work_root().join("t1").join("gen-2").exists(),
        "a refused generation must not be materialized"
    );
}
