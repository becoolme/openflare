//! Traffic-split assembly: every alternate version gets its own endpoint.

mod common;

use common::*;
use of_host::artifact::{BundleCache, MemoryBundleSource};
use of_host::assemble::{Assembler, EmitMode};
use of_host::supervisor::TenantAssembler;
use std::sync::Arc;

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
fn stub_assembly_expands_traffic_split_versions_into_endpoints() {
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
    let mut w = worker("w1", "a.test", &digest);
    w.traffic_split = vec![
        snapshot_protocol::compute_desired::TrafficSplitDesired {
            version_id: "v-w1".into(),
            artifact_digest: digest.clone(),
            percentage: 50,
        },
        snapshot_protocol::compute_desired::TrafficSplitDesired {
            version_id: "v-w1-next".into(),
            artifact_digest: digest.clone(),
            percentage: 50,
        },
    ];
    let desired = tenant("t1", vec![w]);
    let spec = assembler.assemble(&desired, 1, 1).unwrap();
    let synthetic = snapshot_protocol::traffic_split::traffic_split_instance_id("w1", "v-w1-next");
    assert!(spec.worker_endpoints.contains_key("w1"));
    assert!(
        spec.worker_endpoints.contains_key(&synthetic),
        "alternate traffic-split version must have its own endpoint"
    );
    let config = std::fs::read_to_string(&spec.config_path).unwrap();
    assert!(config.contains("sock-w1"));
    assert!(config.contains(&format!("sock-{synthetic}")));
    // Same desired state -> stable synthetic id and spec digest.
    let spec2 = assembler.assemble(&desired, 1, 2).unwrap();
    assert_eq!(spec.config_digest, spec2.config_digest);
    assert_eq!(
        snapshot_protocol::traffic_split::traffic_split_instance_id("w1", "v-w1-next"),
        synthetic
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingress_routes_split_requests_across_version_endpoints() {
    init_logs();
    let mut fx = Fixture::new();
    let rec = fx.dir.path().join("rec");
    std::fs::create_dir_all(&rec).unwrap();
    let rec_s = rec.to_str().unwrap().to_string();
    let synthetic = snapshot_protocol::traffic_split::traffic_split_instance_id("w1", "v2");
    let spec = fx.stub_spec(
        "t1",
        &["w1", synthetic.as_str()],
        &[("OF_STUB_RECORD_DIR", rec_s.as_str())],
    );
    let rt = of_host::supervisor::TenantRuntime::new("t1");
    let handle = spawn(&rt, spec);
    wait_state(
        &rt,
        of_host::state::TenantState::Ready,
        std::time::Duration::from_secs(8),
    )
    .await;

    let registry = of_host::supervisor::TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let mut w = worker("w1", "api.example.com", &"a".repeat(64));
    w.active_version.version_id = "v1".into();
    w.traffic_split = vec![
        snapshot_protocol::compute_desired::TrafficSplitDesired {
            version_id: "v1".into(),
            artifact_digest: "a".repeat(64),
            percentage: 50,
        },
        snapshot_protocol::compute_desired::TrafficSplitDesired {
            version_id: "v2".into(),
            artifact_digest: "b".repeat(64),
            percentage: 50,
        },
    ];
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![w])],
        deletions: vec![],
    };
    let state = of_host::ingress::IngressState::new(
        registry,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_millis(500),
        1024,
    );
    state.set_routes(of_host::route::RouteTable::from_desired(&desired));
    let ig = start_ingress(&state).await;

    let mut total = 0;
    for _ in 0..80 {
        let (status, _, body) = http_get(ig.addr, "api.example.com", "/", &[]).await;
        assert_eq!(status, 200);
        assert!(body.contains("hdr x-of-worker-id=w1"), "body: {body}");
        total += 1;
    }
    let hits = |worker: &str| -> usize {
        std::fs::read_to_string(rec.join(format!("sock-{worker}.log")))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };
    let primary_hits = hits("w1");
    let alternate_hits = hits(&synthetic);
    assert_eq!(primary_hits + alternate_hits, total);
    assert!(
        primary_hits > 0 && alternate_hits > 0,
        "both versions must receive traffic: primary={primary_hits} alternate={alternate_hits}"
    );

    drop(ig);
    handle.send(of_host::supervisor::SupervisorCmd::Stop).await;
    wait_state(
        &rt,
        of_host::state::TenantState::Stopped,
        std::time::Duration::from_secs(8),
    )
    .await;
    handle.join().await;
}
