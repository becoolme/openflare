//! Weighted version split rendering: one workerd worker service per
//! listed version, single-version output unchanged.
mod common;

use common::*;
use of_config::{expand_traffic_split_tenant, render_tenant_config};
use serde_json::json;
use snapshot_protocol::compute_desired::TenantDesired;
use snapshot_protocol::traffic_split::traffic_split_instance_id;

fn split_tenant() -> TenantDesired {
    serde_json::from_value(json!({
        "tenantId": "team-alpha",
        "workers": [{
            "workerId": "w-alpha-1",
            "name": "api",
            "activeVersion": {
                "versionId": "v-1",
                "artifactDigest": bundle_main().digest(),
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": ["nodejs_compat"]
            },
            "bindings": [
                {"type": "kv", "name": "KV", "namespaceId": "kvns-01",
                 "permissions": {"read": true, "write": false}}
            ],
            "routes": [{"hostname": "api.example.com"}],
            "crons": [],
            "trafficSplit": [
                {"versionId": "v-1", "artifactDigest": bundle_main().digest(), "percentage": 80},
                {"versionId": "v-2", "artifactDigest": bundle_aux().digest(), "percentage": 20}
            ],
            "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .expect("valid split tenant")
}

#[test]
fn split_renders_one_service_per_version_and_keeps_production_side_effects() {
    let tenant = split_tenant();
    let expanded = expand_traffic_split_tenant(&tenant);
    assert_eq!(expanded.workers.len(), 2);
    let synthetic = traffic_split_instance_id("w-alpha-1", "v-2");
    let instance = expanded
        .workers
        .iter()
        .find(|w| w.worker_id == synthetic)
        .expect("synthetic version worker");
    assert_eq!(instance.active_version.version_id, "v-2");
    assert_eq!(
        instance.active_version.artifact_digest,
        bundle_aux().digest()
    );
    assert!(instance.routes.is_empty());
    assert!(instance.crons.is_empty());
    assert!(instance.queue_consumers.is_empty());
    assert!(instance.durable_object_classes.is_empty());
    assert!(instance.traffic_split.is_empty());
    // Idempotent: expanding an already expanded tenant adds nothing.
    assert_eq!(
        expand_traffic_split_tenant(&expanded).workers.len(),
        expanded.workers.len()
    );

    let bs = [bundle_main(), bundle_aux()];
    let params = runtime_params();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(rendered.contains("(name = \"worker-w-alpha-1\", worker ="));
    assert!(rendered.contains(&format!("(name = \"worker-{synthetic}\", worker =")));
    assert!(rendered.contains(&format!("bundles/{}/", bundle_main().digest())));
    assert!(rendered.contains(&format!("bundles/{}/", bundle_aux().digest())));
    // The production worker keeps its own cron facade pointing at the
    // production service.
    assert_eq!(
        rendered
            .matches("(name = \"facade-cron-w-alpha-1\"")
            .count(),
        1
    );
}

#[test]
fn single_version_render_has_no_synthetic_service() {
    let mut tenant = split_tenant();
    tenant.workers[0].traffic_split.clear();
    let expanded = expand_traffic_split_tenant(&tenant);
    assert_eq!(expanded.workers.len(), 1);
    let bs = [bundle_main()];
    let params = runtime_params();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(rendered.contains("(name = \"worker-w-alpha-1\", worker ="));
    assert!(!rendered.contains("worker-ofv-"));
}

#[test]
fn malformed_split_fails_closed_at_render() {
    let mut tenant = split_tenant();
    tenant.workers[0].traffic_split[0].percentage = 40;
    let bs = [bundle_main(), bundle_aux()];
    let params = runtime_params();
    assert!(render_tenant_config(&input(&tenant, &bs, &params)).is_err());
}

#[test]
fn synthetic_version_shares_the_production_cache_scope() {
    let mut tenant = split_tenant();
    tenant.workers[0].cache = Some(serde_json::from_value(json!({"enabled": true})).unwrap());
    let synthetic = traffic_split_instance_id("w-alpha-1", "v-2");
    assert_eq!(expand_traffic_split_tenant(&tenant).workers.len(), 2);
    let bs = [bundle_main(), bundle_aux()];
    let params = runtime_params();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    // The cache-control shim for the synthetic worker reports the
    // production worker id so purges match the ingress cache key.
    let shim_block = rendered
        .split(&format!("(name = \"of-cachectl-{synthetic}\""))
        .nth(1)
        .expect("synthetic cache shim");
    let scope = shim_block
        .split("(name = \"OF_CACHE_SCOPE\", json =")
        .nth(1)
        .expect("scope binding");
    let scope = &scope[..scope.len().min(400)];
    assert!(
        scope.contains("workerId") && scope.contains("w-alpha-1") && !scope.contains("ofv-"),
        "synthetic cache scope must name the production worker: {scope}"
    );
}

#[test]
fn synthetic_version_keeps_do_binding_on_the_production_declarer() {
    let mut tenant = split_tenant();
    let w = &mut tenant.workers[0];
    w.durable_object_classes = vec![snapshot_protocol::compute_desired::DoClassDesired {
        class_name: "Counter".into(),
        unique_key: "d".repeat(64),
        enable_sql: true,
        from_worker_id: None,
    }];
    w.bindings.push(
        serde_json::from_value(json!({
            "type": "durableObject",
            "name": "COUNTER",
            "className": "Counter"
        }))
        .unwrap(),
    );
    let synthetic = traffic_split_instance_id("w-alpha-1", "v-2");
    assert_eq!(
        expand_traffic_split_tenant(&tenant).workers[1].worker_id,
        synthetic
    );
    let bs = [bundle_main(), bundle_aux()];
    let mut params = runtime_params();
    params.do_storage_dir = "/of-data/do/team-alpha".into();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    let synthetic_block = rendered
        .split(&format!("(name = \"worker-{synthetic}\","))
        .nth(1)
        .expect("synthetic worker service");
    let binding = synthetic_block
        .split("durableObjectNamespace")
        .nth(1)
        .expect("DO binding emitted");
    assert!(
        binding[..200].contains("serviceName = \"worker-w-alpha-1\""),
        "synthetic DO binding must point at the declaring production worker: {binding}"
    );
}
