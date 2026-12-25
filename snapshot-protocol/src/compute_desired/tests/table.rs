//! Table-driven validation coverage for the whole payload and for Durable Object classes, capacity bounds, strict decoding, and the cache wire shape.

use super::*;

#[test]
fn placement_generation_wire_shape() {
    // Absent stays absent: snapshots without placement generations remain
    // byte-identical, and the default falls back to expiry-based lease
    // handover.
    let mut p = valid_payload();
    assert!(p["tenants"][0]["workers"][0]
        .get("placementGeneration")
        .is_none());
    let d = desired(&p).unwrap();
    assert_eq!(d.tenants[0].workers[0].placement_generation, 0);
    let back = serde_json::to_value(&d).unwrap();
    assert!(back["tenants"][0]["workers"][0]
        .get("placementGeneration")
        .is_none());

    // A present generation round-trips under its camelCase wire name.
    p["tenants"][0]["workers"][0]["placementGeneration"] = json!(42);
    let d = desired(&p).unwrap();
    assert_eq!(d.tenants[0].workers[0].placement_generation, 42);
    let back = serde_json::to_value(&d).unwrap();
    assert_eq!(back["tenants"][0]["workers"][0]["placementGeneration"], 42);
}

#[test]
fn cache_wire_shape() {
    // Absent stays absent: cache-off snapshots remain byte-identical
    // (skip_serializing_if), so a control plane not yet emitting the
    // field keeps producing the same bytes.
    let mut p = valid_payload();
    assert!(p["tenants"][0]["workers"][0].get("cache").is_none());
    let d = desired(&p).unwrap();
    assert!(d.tenants[0].workers[0].cache.is_none());
    let back = serde_json::to_value(&d).unwrap();
    assert!(back["tenants"][0]["workers"][0].get("cache").is_none());

    // Enabled config roundtrips with both fields.
    p["tenants"][0]["workers"][0]["cache"] = json!({"enabled": true, "crossVersionCache": true});
    let d = desired(&p).unwrap();
    let c = d.tenants[0].workers[0].cache.as_ref().expect("cache");
    assert!(c.enabled);
    assert!(c.cross_version_cache);
    let back = serde_json::to_value(&d).unwrap();
    assert_eq!(
        back["tenants"][0]["workers"][0]["cache"],
        json!({"enabled": true, "crossVersionCache": true})
    );

    // Fail closed on unknown members: never silently ignore cache
    // semantics from a newer control plane or a typo.
    p["tenants"][0]["workers"][0]["cache"] = json!({"enabled": true, "bogus": 1});
    assert!(desired(&p).is_err());

    // crossVersionCache defaults to false when omitted.
    p["tenants"][0]["workers"][0]["cache"] = json!({"enabled": true});
    let d = desired(&p).unwrap();
    assert!(
        !d.tenants[0].workers[0]
            .cache
            .as_ref()
            .unwrap()
            .cross_version_cache
    );
}

/// Table-driven invalid payloads: (id, mutator, expected error code).
#[test]
fn validate_table_driven() {
    let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>, &'static str)> = vec![
        ("valid", Box::new(|_| {}), ""),
        (
            "schema-version",
            Box::new(|v| v["schemaVersion"] = json!(2)),
            "DESIRED_SCHEMA_VERSION",
        ),
        (
            "revision-zero",
            Box::new(|v| v["revision"] = json!(0)),
            "DESIRED_INVALID_REVISION",
        ),
        (
            "bad-cell-id",
            Box::new(|v| v["cellId"] = json!("bad cell!")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "dup-tenant",
            Box::new(|v| {
                let t = v["tenants"][0].clone();
                v["tenants"].as_array_mut().unwrap().push(t);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "dup-worker-global",
            Box::new(|v| {
                let w = v["tenants"][0]["workers"][0].clone();
                v["tenants"].as_array_mut().unwrap().push(json!({
                    "tenantId": "team-beta",
                    "workers": [w]
                }));
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "dup-worker-name",
            Box::new(|v| {
                let mut w = v["tenants"][0]["workers"][1].clone();
                w["workerId"] = json!("w-alpha-3");
                w["name"] = json!("api");
                v["tenants"][0]["workers"].as_array_mut().unwrap().push(w);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "bad-worker-name-upper",
            Box::new(|v| v["tenants"][0]["workers"][0]["name"] = json!("Api")),
            "DESIRED_INVALID_WORKER_NAME",
        ),
        (
            "bad-worker-name-doubledash",
            Box::new(|v| v["tenants"][0]["workers"][0]["name"] = json!("a--b")),
            "DESIRED_INVALID_WORKER_NAME",
        ),
        (
            "bad-worker-name-dash",
            Box::new(|v| v["tenants"][0]["workers"][0]["name"] = json!("-api")),
            "DESIRED_INVALID_WORKER_NAME",
        ),
        (
            "placement-generation-max",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["placementGeneration"] =
                    json!(9_007_199_254_740_991u64)
            }),
            "",
        ),
        (
            "placement-generation-over-safe-integer",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["placementGeneration"] =
                    json!(9_007_199_254_740_992u64)
            }),
            "DESIRED_INVALID_PLACEMENT_GENERATION",
        ),
        (
            "bad-digest-short",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["artifactDigest"] = json!("ab12")
            }),
            "DESIRED_INVALID_DIGEST",
        ),
        (
            "bad-digest-uppercase",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["artifactDigest"] =
                    json!("A".repeat(64))
            }),
            "DESIRED_INVALID_DIGEST",
        ),
        (
            "bad-digest-nonhex",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["artifactDigest"] =
                    json!("g".repeat(64))
            }),
            "DESIRED_INVALID_DIGEST",
        ),
        (
            "bad-compat-date",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["compatibilityDate"] =
                    json!("2026-13-40")
            }),
            "DESIRED_INVALID_COMPATIBILITY_DATE",
        ),
        (
            "bad-compat-date-format",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["compatibilityDate"] =
                    json!("2026-1-1")
            }),
            "DESIRED_INVALID_COMPATIBILITY_DATE",
        ),
        (
            "bad-compat-flag",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["activeVersion"]["compatibilityFlags"] =
                    json!(["bad flag!"])
            }),
            "DESIRED_INVALID_COMPATIBILITY_FLAG",
        ),
        (
            "dup-binding-name",
            Box::new(|v| {
                let b = v["tenants"][0]["workers"][0]["bindings"][0].clone();
                v["tenants"][0]["workers"][0]["bindings"]
                    .as_array_mut()
                    .unwrap()
                    .push(b);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "bad-binding-name",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][0]["name"] = json!("1BAD")),
            "DESIRED_INVALID_BINDING_NAME",
        ),
        (
            "secret-empty-ref",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][1]["secretRef"] = json!("")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-cross-tenant",
            Box::new(|v| {
                let av = v["tenants"][0]["workers"][0]["activeVersion"].clone();
                let q = v["tenants"][0]["workers"][0]["quotas"].clone();
                v["tenants"].as_array_mut().unwrap().push(json!({
                    "tenantId": "team-beta",
                    "workers": [{
                        "workerId": "w-beta-1",
                        "name": "beta",
                        "activeVersion": av,
                        "bindings": [],
                        "routes": [],
                        "crons": [],
                        "quotas": q
                    }]
                }));
                v["tenants"][0]["workers"][0]["bindings"][5]["workerId"] = json!("w-beta-1");
            }),
            "DESIRED_SERVICE_TARGET_SCOPE",
        ),
        (
            "service-missing-target",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["workerId"] = json!("w-nope")
            }),
            "DESIRED_SERVICE_TARGET_SCOPE",
        ),
        (
            "service-cycle-ab-a",
            Box::new(|v| {
                v["tenants"][0]["workers"][1]["bindings"] =
                    json!([{"type": "service", "name": "BACK", "workerId": "w-alpha-1"}])
            }),
            "DESIRED_SERVICE_CYCLE",
        ),
        // Self-binding is inside the same tenant and therefore allowed;
        // recursion is bounded by the subrequest quota, not schema.
        (
            "service-self-same-tenant",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["workerId"] = json!("w-alpha-1")
            }),
            "",
        ),
        ("service-ok-same-tenant", Box::new(|_| {}), ""),
        (
            "service-props-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["props"] =
                    json!({"region": "eu", "nested": {"n": 1}})
            }),
            "",
        ),
        (
            "service-props-with-entrypoint-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("Greeter");
                v["tenants"][0]["workers"][0]["bindings"][5]["props"] = json!({"a": true});
            }),
            "",
        ),
        (
            "service-props-not-object",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][5]["props"] = json!([1, 2])),
            "DESIRED_SERVICE_PROPS",
        ),
        (
            "service-props-null",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][5]["props"] = json!(null)),
            "DESIRED_SERVICE_PROPS",
        ),
        (
            "service-props-too-large",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["props"] =
                    json!({"padding": "x".repeat(MAX_SERVICE_PROPS_BYTES)})
            }),
            "DESIRED_SERVICE_PROPS",
        ),
        (
            "tail-consumer-ok-same-tenant",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "w-alpha-2"}])
            }),
            "",
        ),
        (
            "tail-consumer-self",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "w-alpha-1"}])
            }),
            "DESIRED_TAIL_CONSUMER_SCOPE",
        ),
        (
            "tail-consumer-missing",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "w-nope"}])
            }),
            "DESIRED_TAIL_CONSUMER_SCOPE",
        ),
        (
            "tail-consumer-cross-tenant",
            Box::new(|v| {
                let av = v["tenants"][0]["workers"][0]["activeVersion"].clone();
                let q = v["tenants"][0]["workers"][0]["quotas"].clone();
                v["tenants"].as_array_mut().unwrap().push(json!({
                    "tenantId": "team-beta",
                    "workers": [{
                        "workerId": "w-beta-9",
                        "name": "beta-nine",
                        "activeVersion": av,
                        "bindings": [],
                        "routes": [],
                        "crons": [],
                        "quotas": q
                    }]
                }));
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "w-beta-9"}]);
            }),
            "DESIRED_TAIL_CONSUMER_SCOPE",
        ),
        (
            "tail-consumer-duplicate",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] =
                    json!([{"workerId": "w-alpha-2"}, {"workerId": "w-alpha-2"}]);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "tail-consumer-bad-id",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "bad id"}]);
            }),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-named-entrypoint-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("Greeter")
            }),
            "",
        ),
        (
            "service-entrypoint-not-identifier",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("a-b")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-entrypoint-empty",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-entrypoint-default",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("default")
            }),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        // `[observability]` — the rate is the only bound-checked
        // field (booleans carry no range semantics).
        (
            "observability-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": false,
                    "headSamplingRatePpm": 250000
                })
            }),
            "",
        ),
        (
            "observability-rate-high",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": true,
                    "headSamplingRatePpm": 1500000
                })
            }),
            "DESIRED_OBSERVABILITY_BOUNDS",
        ),
        (
            "observability-rate-negative",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": true,
                    "headSamplingRatePpm": 1000001
                })
            }),
            "DESIRED_OBSERVABILITY_BOUNDS",
        ),
        (
            "observability-reqbody-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": true,
                    "headSamplingRatePpm": 1000000,
                    "requestBodyCapture": true,
                    "requestBodyMaxBytes": 16384,
                    "requestBodyMaskContact": false
                })
            }),
            "",
        ),
        (
            "observability-reqbody-max-zero",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": true,
                    "headSamplingRatePpm": 1000000,
                    "requestBodyCapture": true,
                    "requestBodyMaxBytes": 0
                })
            }),
            "DESIRED_OBSERVABILITY_BOUNDS",
        ),
        (
            "observability-reqbody-max-over-hard",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["observability"] = json!({
                    "enabled": true,
                    "logsEnabled": true,
                    "invocationLogs": true,
                    "headSamplingRatePpm": 1000000,
                    "requestBodyCapture": true,
                    "requestBodyMaxBytes": 16385
                })
            }),
            "DESIRED_OBSERVABILITY_BOUNDS",
        ),
        (
            "service-entrypoint-reserved-probe",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] =
                    json!("OfWaituntilProbe")
            }),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-entrypoint-reserved-lower",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] = json!("ofX")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "service-entrypoint-too-long",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][5]["entrypoint"] =
                    json!("E".repeat(MAX_BINDING_NAME_LEN + 1))
            }),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        // `streamingTailConsumers` — identical same-tenant and
        // uniqueness rules as `tail_consumers` (one shared target
        // set, so the same worker cannot appear on both channels).
        (
            "streaming-tail-ok",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["streamingTailConsumers"] =
                    json!([{"workerId": "w-alpha-2"}])
            }),
            "",
        ),
        (
            "streaming-tail-missing-target",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["streamingTailConsumers"] =
                    json!([{"workerId": "w-nope"}])
            }),
            "DESIRED_TAIL_CONSUMER_SCOPE",
        ),
        (
            "streaming-tail-self-reference",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["streamingTailConsumers"] =
                    json!([{"workerId": "w-alpha-1"}])
            }),
            "DESIRED_TAIL_CONSUMER_SCOPE",
        ),
        (
            "tail-same-consumer-on-both-channels",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["tailConsumers"] = json!([{"workerId": "w-alpha-2"}]);
                v["tenants"][0]["workers"][0]["streamingTailConsumers"] =
                    json!([{"workerId": "w-alpha-2"}]);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "bad-assets-digest",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["bindings"][6]["manifestDigest"] = json!("zz")
            }),
            "DESIRED_INVALID_DIGEST",
        ),
        (
            "bad-bucket",
            Box::new(|v| v["tenants"][0]["workers"][0]["bindings"][3]["bucket"] = json!("ab")),
            "DESIRED_INVALID_IDENTIFIER",
        ),
        (
            "dup-hostname",
            Box::new(|v| {
                v["tenants"][0]["workers"][1]["routes"] =
                    json!([{"hostname": "api--team-alpha.example.app"}]);
            }),
            "DESIRED_DUPLICATE",
        ),
        (
            "bad-hostname-wildcard",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["routes"][0]["hostname"] = json!("*.example.app")
            }),
            "DESIRED_INVALID_HOSTNAME",
        ),
        (
            "bad-hostname-upper",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["routes"][0]["hostname"] =
                    json!("API--team-alpha.example.app")
            }),
            "DESIRED_INVALID_HOSTNAME",
        ),
        (
            "bad-hostname-single-label",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["routes"][0]["hostname"] = json!("localhost")
            }),
            "DESIRED_INVALID_HOSTNAME",
        ),
        (
            "bad-cron-fields",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["crons"][0]["expression"] = json!("* * * *")
            }),
            "DESIRED_INVALID_CRON_EXPRESSION",
        ),
        (
            "bad-cron-range",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["crons"][0]["expression"] = json!("61 * * * *")
            }),
            "DESIRED_INVALID_CRON_EXPRESSION",
        ),
        (
            "bad-cron-step",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["crons"][0]["expression"] = json!("*/0 * * * *")
            }),
            "DESIRED_INVALID_CRON_EXPRESSION",
        ),
        (
            "bad-cron-reversed-range",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["crons"][0]["expression"] = json!("30-10 * * * *")
            }),
            "DESIRED_INVALID_CRON_EXPRESSION",
        ),
        (
            "quota-cpu-zero",
            Box::new(|v| v["tenants"][0]["workers"][0]["quotas"]["cpuMs"] = json!(0)),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            "quota-cpu-high",
            Box::new(|v| v["tenants"][0]["workers"][0]["quotas"]["cpuMs"] = json!(300_001)),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            "quota-mem-zero",
            Box::new(|v| v["tenants"][0]["workers"][0]["quotas"]["memoryMb"] = json!(0)),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            "quota-mem-high",
            Box::new(|v| v["tenants"][0]["workers"][0]["quotas"]["memoryMb"] = json!(4097)),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            "quota-subreq-high",
            Box::new(|v| v["tenants"][0]["workers"][0]["quotas"]["subrequests"] = json!(10_001)),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            "quota-conns-high",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["quotas"]["outboundConnections"] = json!(1001)
            }),
            "DESIRED_QUOTA_BOUNDS",
        ),
        (
            // workerd's hard cap — the exact boundary must validate.
            "quota-conns-at-workerd-max",
            Box::new(|v| {
                v["tenants"][0]["workers"][0]["quotas"]["outboundConnections"] = json!(1000)
            }),
            "",
        ),
    ];
    for (id, mutate, expected) in cases {
        let mut value = valid_payload();
        mutate(&mut value);
        let parsed = desired(&value).unwrap_or_else(|e| panic!("{id}: decode failed: {e}"));
        let result = parsed.validate();
        if expected.is_empty() {
            assert!(result.is_ok(), "{id}: {result:?}");
        } else {
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{id}: expected {expected}"));
            assert_eq!(err.code(), expected, "{id}");
        }
    }
}

/// P3c-1: DO declarations + bindings — fail-closed vectors.
#[test]
fn durable_objects_table_driven() {
    let key64 = "d".repeat(64);
    // Helper closures: declare classes / add a DO binding on worker idx.
    let declare = |v: &mut serde_json::Value, w: usize, name: &str| {
        let worker = &mut v["tenants"][0]["workers"][w];
        if worker["durableObjectClasses"].is_null() {
            worker["durableObjectClasses"] = json!([]);
        }
        worker["durableObjectClasses"]
            .as_array_mut()
            .unwrap()
            .push(json!({"className": name, "uniqueKey": "d".repeat(64), "enableSql": true}));
    };
    let bind = |v: &mut serde_json::Value, w: usize, b: serde_json::Value| {
        v["tenants"][0]["workers"][w]["bindings"]
            .as_array_mut()
            .unwrap()
            .push(b);
    };

    // 1. valid: self-declared class + binding.
    let mut v = valid_payload();
    declare(&mut v, 0, "Counter");
    bind(
        &mut v,
        0,
        json!({"type":"durableObject","name":"COUNTER","className":"Counter"}),
    );
    assert!(desired(&v).unwrap().validate().is_ok());

    // 2. valid: same-tenant cross-worker binding (script_name resolved).
    let mut v = valid_payload();
    declare(&mut v, 1, "Counter");
    bind(
        &mut v,
        0,
        json!({"type":"durableObject","name":"C","className":"Counter","serviceWorkerId":"w-alpha-2"}),
    );
    assert!(desired(&v).unwrap().validate().is_ok());

    // 3. binding to a class nobody declares → fail closed.
    let mut v = valid_payload();
    bind(
        &mut v,
        0,
        json!({"type":"durableObject","name":"C","className":"Ghost"}),
    );
    assert_eq!(desired(&v).unwrap().validate(), Err(DesiredError::DoClass));

    // 4. foreign worker declares it, tenant does not → fail.
    let mut v = valid_payload();
    declare(&mut v, 0, "Counter");
    bind(
        &mut v,
        0,
        json!({"type":"durableObject","name":"C","className":"Counter","serviceWorkerId":"w-other-tenant"}),
    );
    assert_eq!(desired(&v).unwrap().validate(), Err(DesiredError::DoClass));

    // 5. invalid class name on declaration.
    let mut v = valid_payload();
    v["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"1Bad","uniqueKey":key64,"enableSql":true}]);
    assert_eq!(
        desired(&v).unwrap().validate(),
        Err(DesiredError::Identifier("durableObjectClasses.className"))
    );

    // 6. duplicate class names.
    let mut v = valid_payload();
    v["tenants"][0]["workers"][0]["durableObjectClasses"] = json!([
        {"className":"C","uniqueKey":key64,"enableSql":true},
        {"className":"C","uniqueKey":"e".repeat(64),"enableSql":false}
    ]);
    assert_eq!(
        desired(&v).unwrap().validate(),
        Err(DesiredError::Duplicate("durableObjectClasses.className"))
    );

    // 7. non-64-hex / uppercase uniqueKey — storage id is
    // server-minted, never client-shaped.
    for bad in ["f".repeat(32), "D".repeat(64), "g".repeat(64)] {
        let mut v = valid_payload();
        v["tenants"][0]["workers"][0]["durableObjectClasses"] =
            json!([{"className":"C","uniqueKey":bad,"enableSql":true}]);
        assert_eq!(
            desired(&v).unwrap().validate(),
            Err(DesiredError::Digest("durableObjectClasses.uniqueKey"))
        );
    }

    // 8. duplicate uniqueKeys under distinct class names — two
    // classes would share one storage directory (cross-class data
    // exposure), so the key must be unique per worker just like
    // the class name.
    let mut v = valid_payload();
    v["tenants"][0]["workers"][0]["durableObjectClasses"] = json!([
        {"className":"C","uniqueKey":key64,"enableSql":true},
        {"className":"D","uniqueKey":key64,"enableSql":false}
    ]);
    assert_eq!(
        desired(&v).unwrap().validate(),
        Err(DesiredError::Duplicate("durableObjectClasses.uniqueKey"))
    );

    // 9. binding className malformed.
    let mut v = valid_payload();
    declare(&mut v, 0, "Counter");
    bind(
        &mut v,
        0,
        json!({"type":"durableObject","name":"C","className":"bad name"}),
    );
    assert!(desired(&v).unwrap().validate().is_err());
}

#[test]
fn capacity_bounds() {
    let mut value = valid_payload();
    value["tenants"] = json!((0..=MAX_TENANTS)
        .map(|i| json!({
            "tenantId": format!("t{i}"), "workers": []
        }))
        .collect::<Vec<_>>());
    assert_eq!(
        desired(&value).unwrap().validate(),
        Err(DesiredError::Capacity("tenants"))
    );

    let mut value = valid_payload();
    for i in 0..=MAX_BINDINGS_PER_WORKER {
        value["tenants"][0]["workers"][0]["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"var","name":format!("V{i}"),"varRef":"r"}));
    }
    assert_eq!(
        desired(&value).unwrap().validate(),
        Err(DesiredError::Capacity("bindings"))
    );
}

#[test]
fn unknown_and_missing_fields_fail_closed() {
    // Unknown payload field → decode error (deny_unknown_fields).
    let mut value = valid_payload();
    value["unexpected"] = json!(1);
    assert!(desired(&value).is_err());
    let mut value = valid_payload();
    value["tenants"][0]["workers"][0]["bindings"][0]["extra"] = json!(1);
    assert!(desired(&value).is_err());
    // Missing required field → decode error.
    let mut value = valid_payload();
    value["tenants"][0]["workers"][0]
        .as_object_mut()
        .unwrap()
        .remove("quotas");
    assert!(desired(&value).is_err());
    // Unknown binding type → decode error.
    let mut value = valid_payload();
    value["tenants"][0]["workers"][0]["bindings"][0]["type"] = json!("d1");
    assert!(desired(&value).is_err());
}
