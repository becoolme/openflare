//! P3c-1: durable-object emit — `durableObjectNamespaces`,
//! `durableObjectStorage.localDisk`, per-worker `disk` services, and
//! `durableObjectNamespace` bindings (self + cross-worker serviceName).
mod common;

use common::*;
use of_config::*;
use serde_json::json;
use snapshot_protocol::compute_desired::TenantDesired;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

fn tenant_with_do() -> TenantDesired {
    let mut value = serde_json::to_value(tenant()).unwrap();
    // w-alpha-1 declares Counter (sqlite) + binds it; w-alpha-2 declares
    // Shared (kv surface) — bound cross-worker from w-alpha-1.
    value["workers"][0]["durableObjectClasses"] = json!([{
        "className": "Counter",
        "uniqueKey": "a".repeat(64),
        "enableSql": true
    }]);
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"durableObject","name":"COUNTER","className":"Counter"}));
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"durableObject","name":"SHARED","className":"Shared",
            "serviceWorkerId":"w-alpha-2"
        }));
    value["workers"][1]["durableObjectClasses"] = json!([{
        "className": "Shared",
        "uniqueKey": "b".repeat(64),
        "enableSql": false
    }]);
    serde_json::from_value(value).unwrap()
}

#[test]
fn emit_do_namespaces_and_storage() {
    let tenant = tenant_with_do();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;

    // Namespaces: className + uniqueKey + enableSql per class, sorted.
    assert!(out.contains("durableObjectNamespaces = ["), "{out}");
    assert!(out.contains("className = \"Counter\""));
    assert!(out.contains(&format!("uniqueKey = \"{}\"", "a".repeat(64))));
    assert!(out.contains("enableSql = true"));
    assert!(out.contains("className = \"Shared\""));
    assert!(out.contains(&format!("uniqueKey = \"{}\"", "b".repeat(64))));
    assert!(out.contains("enableSql = false"));

    // localDisk storage per declaring worker, pointing at a disk service.
    assert!(out.contains("durableObjectStorage = (localDisk ="));

    // Per-worker DiskDirectory services under the tenant DO root.
    assert!(out.contains("disk = (path = "));
    assert!(out.contains("/of-data/do/team-alpha"));
    assert!(out.contains("w-alpha-1"));
    assert!(out.contains("writable = true"));

    // Bindings: self → className only; cross-worker → serviceName.
    assert!(out.contains("durableObjectNamespace = (className = \"Counter\")"));
    assert!(out.contains("durableObjectNamespace = (className = \"Shared\", serviceName = "));
}

#[test]
fn emit_do_binding_to_undeclared_class_fails() {
    let mut value = serde_json::to_value(tenant()).unwrap();
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"durableObject","name":"C","className":"Ghost"}));
    let tenant: TenantDesired = serde_json::from_value(value).unwrap();
    let params = runtime_params();
    assert!(render_tenant_config(&input(&tenant, &bs(), &params)).is_err());
}

#[test]
fn emit_do_cross_tenant_service_fails() {
    let mut value = serde_json::to_value(tenant()).unwrap();
    value["workers"][0]["durableObjectClasses"] = json!([{
        "className": "Counter", "uniqueKey": "a".repeat(64), "enableSql": true
    }]);
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"durableObject","name":"C","className":"Counter",
            "serviceWorkerId":"w-foreign-tenant"
        }));
    let tenant: TenantDesired = serde_json::from_value(value).unwrap();
    let params = runtime_params();
    assert!(render_tenant_config(&input(&tenant, &bs(), &params)).is_err());
}

/// MIG-13-r2: the `of-switch` swap-completion marker exists ONLY
/// when the waitUntil probe socket exists — it binds the probe
/// service in the probe's own private dir. The r1 regression emitted
/// `unix:<socket_dir>/of-switch.sock` for every DO render (relative
/// `socket_dir` + missing dir → workerd bind loop) and fell back to
/// `workers[0]` when no probe socket was configured.
#[test]
fn switch_marker_requires_waituntil_socket() {
    let tenant = tenant_with_do();
    let mut params = runtime_params();

    // Empty waituntil_socket -> NO marker at all.
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(out.contains("durableObjectNamespaces"), "{out}");
    assert!(
        !out.contains("of-switch"),
        "marker without a probe socket: {out}"
    );

    // Probe socket set -> marker lives in the SAME dir, bound to the
    // aggregate probe service — never a tenant worker service.
    params.waituntil_socket = "sock/of-wu.sock".into();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"of-switch\", address = \"unix:sock/of-sw.sock\", http = (), service = \"of-wu-probe\")"
        ),
        "{out}"
    );
    // No worker-service fallback may appear anywhere.
    assert!(
        !out.contains("of-sw.sock\", http = (), service = \"worker-"),
        "marker bound to a tenant worker: {out}"
    );
    // The probe carries emit-site budgets: thin cpu/mem and a
    // subRequests bound at 2× the tenant-worker fan-out.
    let probe = out
        .split("(name = \"of-wu-probe\", worker = (")
        .nth(1)
        .unwrap_or_else(|| panic!("probe worker missing:\n{out}"));
    let probe_block = probe.split("    )),").next().unwrap();
    assert!(
        probe_block.contains("limits = (cpuMs = 2000, memoryMb = 128, subRequests = "),
        "probe carries the fan-out dispatch tier:\n{probe_block}"
    );
}

/// The marker's dir tracks the probe socket's dir exactly — a nested
/// probe dir yields the marker beside it, never at `socket_dir`.
#[test]
fn switch_marker_shares_probe_dir() {
    let tenant = tenant_with_do();
    let mut params = runtime_params();
    params.waituntil_socket = "gen-9/sock/of-wu.sock".into();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(
        out.contains("unix:gen-9/sock/of-sw.sock"),
        "marker must live in the probe dir: {out}"
    );
    assert!(
        !out.contains("unix:sock/of-sw.sock"),
        "marker must not use socket_dir: {out}"
    );
}

/// #462: the platform wrapper (DO usage metering + waitUntil
/// accounting) is emitted for any worker declaring DO classes, even
/// when no waitUntil probe socket is configured (empty
/// `waituntil_socket`, no cache). A worker with no DO classes and no
/// probe/cache keeps the byte-identical legacy (unwrapped) render.
#[test]
fn wrapper_emitted_for_do_classes_without_probe_socket() {
    let tenant_do = tenant_with_do();
    let params = runtime_params();
    assert!(params.waituntil_socket.is_empty());
    let out = render_tenant_config(&input(&tenant_do, &bs(), &params))
        .unwrap()
        .text;
    assert!(out.contains("of-wu-entry.mjs"), "{out}");
    assert!(out.contains("of-wu-prelude.mjs"), "{out}");
    // DO usage metering hooks ride along in the prelude/entry.
    assert!(out.contains("sqlRowsRead"), "{out}");
    assert!(out.contains("kvRowsReadEstimated"), "{out}");
    assert!(out.contains("__doUsage"), "{out}");
    assert!(out.contains("__doRpcNames"), "{out}");

    // No DO classes, no probe socket, no cache => no wrapper modules.
    let plain = tenant();
    let out = render_tenant_config(&input(&plain, &bs(), &params))
        .unwrap()
        .text;
    assert!(!out.contains("of-wu-entry.mjs"), "{out}");
    assert!(!out.contains("of-wu-prelude.mjs"), "{out}");
}

/// #462: with a probe socket the aggregate `of-wu-probe` worker
/// serves `/of/do-usage`, keyed by the real worker ids.
#[test]
fn do_usage_probe_path_in_aggregate() {
    let tenant = tenant_with_do();
    let mut params = runtime_params();
    params.waituntil_socket = "sock/of-wu.sock".into();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(out.contains("/of/do-usage"), "{out}");
    assert!(out.contains("w-alpha-1"), "{out}");
    assert!(out.contains("w-alpha-2"), "{out}");
}

/// #592: the per-tenant DO-usage token is rendered only into the
/// aggregate probe's service-binding props (one per wrapped
/// worker) -- never into tenant-reachable module source, where
/// `Function.prototype.toString()` could extract it. The entry
/// carries only the token's SHA-256 hex.
#[test]
fn do_usage_token_only_in_probe_binding_props() {
    let tenant = tenant_with_do();
    let mut params = runtime_params();
    params.waituntil_socket = "sock/of-wu.sock".into();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    let token = of_config::waituntil::do_usage_token("of-config-test-pepper", &tenant.tenant_id);
    // Exactly one occurrence per probe binding (two workers); any
    // further occurrence would mean a tenant module embeds it.
    assert_eq!(
        out.matches(&token).count(),
        tenant.workers.len(),
        "token must appear only in probe binding props:\n{out}"
    );
    let hash = of_config::waituntil::do_usage_token_hash(&token);
    assert_ne!(token, hash);
    assert!(
        out.contains(&hash),
        "entry must carry the token hash:\n{out}"
    );
    assert!(
        out.contains(of_config::waituntil::DO_USAGE_PROPS_KEY),
        "probe bindings must carry the token under the props key:\n{out}"
    );
    assert!(
        !out.contains("x-of-do-usage"),
        "no token header may remain in the render:\n{out}"
    );
}

/// #463: the rendered wrapper carries the per-class
/// `activeSeconds` / `complete` metering hooks.
#[test]
fn do_active_seconds_hooks_in_render() {
    let tenant = tenant_with_do();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(out.contains("activeSeconds"), "{out}");
    assert!(out.contains("__doActiveStart"), "{out}");
    assert!(out.contains("webSocketClose"), "{out}");
}

/// #462: tenant code that literally imports the reserved platform
/// wrapper modules is excluded fail-closed (per-worker fault
/// isolation: the offending worker is skipped, siblings serve) —
/// the prelude counters must not be reachable from tenant code
/// by name.
#[test]
fn tenant_import_of_platform_prelude_excludes_worker() {
    let manifest = DeployManifest::from_pack(&json!({
        "mainModule": "index.js",
        "modules": {
            "index.js": "import { __doUsage } from \"./of-wu-prelude.mjs\";\nexport default { fetch() { return Response.json(__doUsage()); } }"
        },
        "compatibilityDate": "2026-11-01",
        "compatibilityFlags": ["nodejs_compat"]
    }))
    .unwrap();
    let evil = VersionBundle::build(manifest).unwrap();
    let mut value = serde_json::to_value(tenant_with_do()).unwrap();
    value["workers"][0]["activeVersion"]["artifactDigest"] = json!(evil.digest());
    let tenant_evil: TenantDesired = serde_json::from_value(value).unwrap();
    let params = runtime_params();
    let bundles = vec![evil, bundle_aux()];
    let rendered = render_tenant_config(&input(&tenant_evil, &bundles, &params)).unwrap();
    assert_eq!(
        rendered.skipped_workers,
        vec!["w-alpha-1".to_string()],
        "literal prelude import must exclude the worker fail-closed: {}",
        rendered.text
    );
    assert!(
        !rendered.embeds.iter().any(|e| matches!(
            &e.kind,
            EmbedKind::BundleModule { worker_id, .. } if worker_id == "w-alpha-1"
        )),
        "excluded worker must embed nothing"
    );
}

/// MIG-13-r4: the marker file name must never be longer than the
/// probe socket file name — both live in the same private dir, so
/// "probe fits the AF_UNIX sun_path budget ⇒ marker fits" holds by
/// construction (compile-time twin: the const assert next to
/// `SWITCH_MARKER_FILE`; `of-switch.sock` was 4 bytes longer than
/// `of-wu.sock` and failed deploys the probe still passed).
#[test]
fn switch_marker_file_not_longer_than_probe_file() {
    // The probe file is `<enc(PROBE_SOCKET_NAME)>.sock` — for
    // "of-wu" the segment encoder is the identity, so this bound is
    // exact, not a lower bound.
    let probe_file = format!("{}.sock", of_config::waituntil::PROBE_SOCKET_NAME);
    assert!(
        of_config::capnp::SWITCH_MARKER_FILE.len() <= probe_file.len(),
        "marker file {} longer than probe file {probe_file}",
        of_config::capnp::SWITCH_MARKER_FILE
    );
}
