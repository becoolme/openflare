//! The runtime security suite renders a slim workerd config itself; this
//! test keeps that shape honest against the production renderer.
//!
//! `conformance/security/sandbox.json` is the single source of the egress
//! policy and quota rule. The Node harness renders it for each CVE
//! reproduction, and this test asks `render_tenant_config` for a tenant with
//! the same declaration and asserts the production document carries exactly
//! the same sandbox lines. If `of-config` changes either, this fails before
//! the security suite can run against a sandbox that no longer matches what
//! we ship.

mod common;

use common::*;
use of_config::{render_tenant_config, DeployManifest, TenantRenderInput, VersionBundle};
use serde_json::{json, Value};
use snapshot_protocol::compute_desired::TenantDesired;

const SANDBOX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../conformance/security/sandbox.json"
);

fn sandbox() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(SANDBOX).unwrap_or_else(|e| panic!("read {SANDBOX}: {e}")),
    )
    .expect("sandbox.json parses")
}

/// Cap'n Proto text literal: JSON string escaping is a valid subset.
fn capnp_string(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

fn string_list(values: &Value) -> String {
    values
        .as_array()
        .expect("string array")
        .iter()
        .map(|v| capnp_string(v.as_str().expect("string")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn quota_dims(quotas: &Value) -> String {
    let mut dims = Vec::new();
    let add = |dims: &mut Vec<String>, key: &str, name: &str, default: u64| {
        let value = quotas.get(key).and_then(Value::as_u64).unwrap_or(0);
        if value > 0 && value != default {
            dims.push(format!("{name} = {value}"));
        }
    };
    // Same order and platform defaults as
    // `of_config::capnp::emit_worker_limits`.
    add(&mut dims, "cpuMs", "cpuMs", 50);
    add(&mut dims, "memoryMb", "memoryMb", 128);
    add(&mut dims, "subrequests", "subRequests", 50);
    add(&mut dims, "outboundConnections", "outboundConnections", 16);
    dims.join(", ")
}

#[test]
fn production_render_carries_the_security_sandbox_policy() {
    let sandbox = sandbox();
    assert_eq!(sandbox["schemaVersion"], 1);
    let network = &sandbox["network"];
    let worker = &sandbox["worker"];
    let date = worker["compatibilityDate"]
        .as_str()
        .expect("compatibilityDate");
    let flags: Vec<&str> = worker["compatibilityFlags"]
        .as_array()
        .expect("compatibilityFlags")
        .iter()
        .map(|v| v.as_str().expect("flag"))
        .collect();
    let quotas = &worker["quotas"];

    let bundle = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "worker.js",
            "modules": {
                "worker.js": "export default { fetch() { return new Response('ok') } }"
            },
            "compatibilityDate": date,
            "compatibilityFlags": flags,
        }))
        .unwrap(),
    )
    .unwrap();

    let tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "security-suite",
        "workers": [{
            "workerId": "w-security",
            "name": "security",
            "activeVersion": {
                "versionId": "v-security",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": date,
                "compatibilityFlags": flags,
            },
            "bindings": [],
            "routes": [],
            "crons": [],
            "quotas": {
                "cpuMs": quotas["cpuMs"],
                "memoryMb": quotas["memoryMb"],
                "subrequests": quotas["subrequests"],
                "outboundConnections": quotas["outboundConnections"],
            }
        }]
    }))
    .unwrap();

    let params = runtime_params();
    let text = render_tenant_config(&TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: std::slice::from_ref(&bundle),
        params: &params,
    })
    .expect("security tenant renders")
    .text;

    let service = network["service"].as_str().unwrap();
    let expected_network = format!(
        "    (name = {}, network = (\n      allow = [{}],\n      deny = [{}],\n      tlsOptions = (trustBrowserCas = true),\n    )),\n",
        capnp_string(service),
        string_list(&network["allow"]),
        string_list(&network["deny"]),
    );
    assert!(
        text.contains(&expected_network),
        "production render does not carry the conformance/security sandbox network policy:\n{expected_network}"
    );

    let dims = quota_dims(quotas);
    assert!(
        !dims.is_empty(),
        "sandbox quotas must declare at least one non-default dimension"
    );
    let expected_limits = format!("      limits = ({dims}),\n");
    assert!(
        text.contains(&expected_limits),
        "production render does not emit the security suite's quota limits: {expected_limits}"
    );
    assert!(text.contains(&format!("compatibilityDate = {}", capnp_string(date))));

    // Fail closed if the production sandbox ever grows a wildcard allow or
    // an eval binding: the reproductions assume neither is reachable.
    assert!(!text.contains("allow = [\"*\"]"));
    assert!(!text.contains("unsafeEval"));
}
