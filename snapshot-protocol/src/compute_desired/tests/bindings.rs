//! Binding wire shapes and validation: secrets, rate limits, assets, service entrypoints and props, queue delivery delay, JSON, worker loader, unsafe eval and Flagship.

use super::*;

fn bind_rl(v: &mut serde_json::Value, b: serde_json::Value) {
    v["tenants"][0]["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(b);
}

#[test]
fn tenant_secret_binding_predicate_covers_both_variants() {
    // The one definition every preview gate shares: both variants
    // that resolve the tenant secret map, and nothing else.
    let secret = BindingDesired::Secret(SecretBinding {
        name: "API_TOKEN".into(),
        secret_ref: "sec:tok".into(),
    });
    let store = BindingDesired::SecretsStore(SecretsStoreBinding {
        name: "STORE_TOKEN".into(),
        store_id: "default".into(),
        secret_name: "api-key".into(),
        secret_ref: secrets_store_secret_ref("default", "api-key"),
    });
    let var = BindingDesired::Var(VarBinding {
        name: "LOG_LEVEL".into(),
        var_ref: "var:log".into(),
    });
    assert!(secret.delivers_tenant_secret());
    assert!(store.delivers_tenant_secret());
    assert!(!var.delivers_tenant_secret());
}

#[test]
fn ratelimit_binding_validation_fails_closed() {
    let ok = json!({"type":"ratelimit","name":"RL","namespaceId":"1001","limit":40,"period":60});
    let mut v = valid_payload();
    bind_rl(&mut v, ok.clone());
    assert_eq!(desired(&v).unwrap().validate(), Ok(()));
    let mut v10 = ok.clone();
    v10["period"] = json!(10);
    let mut v = valid_payload();
    bind_rl(&mut v, v10);
    assert_eq!(desired(&v).unwrap().validate(), Ok(()));

    let mut cases: Vec<(&str, serde_json::Value, &str)> = Vec::new();
    for (field, val, what) in [
        ("period", json!(30), "bindings.period"),
        ("period", json!(0), "bindings.period"),
        ("limit", json!(0), "bindings.limit"),
        ("limit", json!(1_000_001), "bindings.limit"),
        ("namespaceId", json!(""), "bindings.namespaceId"),
        ("namespaceId", json!("12a"), "bindings.namespaceId"),
        ("namespaceId", json!("1".repeat(33)), "bindings.namespaceId"),
    ] {
        let mut b = ok.clone();
        b[field] = val;
        cases.push((field, b, what));
    }
    for (_, b, what) in cases {
        let mut v = valid_payload();
        bind_rl(&mut v, b);
        assert_eq!(
            desired(&v).unwrap().validate(),
            Err(DesiredError::Identifier(what))
        );
    }
    // Unknown field is rejected (deny_unknown_fields), not ignored.
    let mut b = ok.clone();
    b["burst"] = json!(5);
    let mut v = valid_payload();
    bind_rl(&mut v, b);
    assert!(desired(&v).is_err());
    // Per-worker count cap.
    let mut v = valid_payload();
    for i in 0..=MAX_RATELIMIT_BINDINGS_PER_WORKER {
        bind_rl(
            &mut v,
            json!({"type":"ratelimit","name":format!("RL{i}"),"namespaceId":"1","limit":1,"period":10}),
        );
    }
    assert_eq!(
        desired(&v).unwrap().validate(),
        Err(DesiredError::Capacity("ratelimitBindings"))
    );
}

// ---------------------------------------------------------------
// T31c: assets routing fields — serde + validation
// ---------------------------------------------------------------

fn assets_binding(extra: serde_json::Value) -> serde_json::Value {
    let mut b = serde_json::json!({
        "type": "assets", "name": "ASSETS",
        "manifestDigest": "b".repeat(64),
        "permissions": {"read": true, "write": false}
    });
    b.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    b
}

fn payload_with_binding(binding: serde_json::Value) -> serde_json::Value {
    let mut p = valid_payload();
    let workers = p["tenants"][0]["workers"].as_array_mut().unwrap();
    workers[0]["bindings"] = serde_json::json!([binding]);
    p
}

#[test]
fn legacy_assets_binding_parses_without_routing_fields() {
    // Manifests published before T31c carry no routing fields —
    // they must keep parsing and deserializing with absent values.
    let p = payload_with_binding(assets_binding(serde_json::json!({})));
    let d = desired(&p).unwrap();
    let w = &d.tenants[0].workers[0];
    let BindingDesired::Assets(a) = &w.bindings[0] else {
        panic!()
    };
    assert_eq!(a.assets_first, None);
    assert_eq!(a.run_worker_first, None);
    assert!(!a.assets_first_enabled());
}

#[test]
fn assets_first_and_run_worker_first_roundtrip() {
    for rwf in [
        serde_json::json!(true),
        serde_json::json!(["/api/*", "!/api/static/*"]),
    ] {
        let p = payload_with_binding(assets_binding(
            serde_json::json!({"assetsFirst": true, "runWorkerFirst": rwf}),
        ));
        let d = desired(&p).unwrap();
        let w = &d.tenants[0].workers[0];
        let BindingDesired::Assets(a) = &w.bindings[0] else {
            panic!()
        };
        assert!(a.assets_first_enabled());
        let d2 = desired(&serde_json::to_value(&d).unwrap()).unwrap();
        let BindingDesired::Assets(a2) = &d2.tenants[0].workers[0].bindings[0] else {
            panic!()
        };
        assert_eq!(a.run_worker_first, a2.run_worker_first);
    }
}

#[test]
fn service_entrypoint_wire_shape() {
    let legacy = serde_json::json!({"type": "service", "name": "AUTH", "workerId": "w-2"});
    let b: BindingDesired = serde_json::from_value(legacy.clone()).unwrap();
    let BindingDesired::Service(s) = &b else {
        panic!()
    };
    assert_eq!(s.entrypoint, None);
    // Absent stays absent: legacy snapshots keep their canonical bytes.
    assert_eq!(serde_json::to_value(&b).unwrap(), legacy);

    let named = serde_json::json!(
        {"type": "service", "name": "AUTH", "workerId": "w-2", "entrypoint": "Greeter"}
    );
    let b: BindingDesired = serde_json::from_value(named.clone()).unwrap();
    let BindingDesired::Service(s) = &b else {
        panic!()
    };
    assert_eq!(s.entrypoint.as_deref(), Some("Greeter"));
    assert_eq!(serde_json::to_value(&b).unwrap(), named);

    let unknown = serde_json::json!(
        {"type": "service", "name": "AUTH", "workerId": "w-2", "ns": "other"}
    );
    assert!(serde_json::from_value::<BindingDesired>(unknown).is_err());
}

#[test]
fn service_props_wire_shape() {
    let legacy = serde_json::json!({"type": "service", "name": "AUTH", "workerId": "w-2"});
    let b: BindingDesired = serde_json::from_value(legacy.clone()).unwrap();
    let BindingDesired::Service(s) = &b else {
        panic!()
    };
    assert_eq!(s.props, None);
    // Absent stays absent: byte-identical to the pre-props wire form.
    assert_eq!(
        serde_json::to_string(&b).unwrap(),
        r#"{"type":"service","name":"AUTH","workerId":"w-2"}"#
    );

    let with_props = serde_json::json!({
        "type": "service", "name": "AUTH", "workerId": "w-2",
        "props": {"b": true, "a": {"n": 1}}
    });
    let b: BindingDesired = serde_json::from_value(with_props).unwrap();
    let BindingDesired::Service(s) = &b else {
        panic!()
    };
    assert_eq!(s.props, Some(serde_json::json!({"b": true, "a": {"n": 1}})));
    assert_eq!(
        serde_json::to_string(&b).unwrap(),
        r#"{"type":"service","name":"AUTH","workerId":"w-2","props":{"a":{"n":1},"b":true}}"#
    );

    // A sibling unknown field still fails closed even with props.
    let unknown = serde_json::json!(
        {"type": "service", "name": "AUTH", "workerId": "w-2", "props": {}, "ns": "other"}
    );
    assert!(serde_json::from_value::<BindingDesired>(unknown).is_err());

    // An explicit `null` decodes as a present value so validation can
    // reject it — it never silently degrades to "absent".
    let null_props =
        serde_json::json!({"type": "service", "name": "AUTH", "workerId": "w-2", "props": null});
    let b: BindingDesired = serde_json::from_value(null_props).unwrap();
    let BindingDesired::Service(s) = &b else {
        panic!()
    };
    assert_eq!(s.props, Some(serde_json::Value::Null));
}

#[test]
fn service_props_rules() {
    assert!(valid_service_props(&serde_json::json!({})));
    assert!(valid_service_props(&serde_json::json!({
        "a": [1, "x", null, {"b": true}]
    })));
    let at_limit = serde_json::json!({"padding": "x".repeat(MAX_SERVICE_PROPS_BYTES - 32)});
    assert!(valid_service_props(&at_limit));
    for bad in [
        serde_json::json!(null),
        serde_json::json!([]),
        serde_json::json!("s"),
        serde_json::json!(1),
        serde_json::json!({"padding": "x".repeat(MAX_SERVICE_PROPS_BYTES)}),
    ] {
        assert!(!valid_service_props(&bad), "{bad}");
    }
}

#[test]
fn service_entrypoint_rules() {
    for ok in [
        "Greeter",
        "_x",
        "$y",
        "Admin2",
        "OF",
        "offer",
        "Office",
        "OfficeHours",
        "often",
    ] {
        assert!(valid_service_entrypoint(ok), "{ok}");
    }
    for bad in [
        "",
        "default",
        "1A",
        "a-b",
        "a.b",
        "OfWaituntilProbe",
        "ofX",
        "Of",
        "of",
        "of_x",
        "Of2",
        "Of$",
    ] {
        assert!(!valid_service_entrypoint(bad), "{bad}");
    }
    assert!(!valid_service_entrypoint(
        &"E".repeat(MAX_BINDING_NAME_LEN + 1)
    ));
    assert!(valid_service_entrypoint(&"E".repeat(MAX_BINDING_NAME_LEN)));
}

#[test]
fn queue_delivery_delay_wire_shape_and_validation() {
    // Absent stays absent: legacy snapshots keep their canonical bytes.
    let legacy = serde_json::json!({
        "type": "queue", "name": "JOBS",
        "queueId": "qqqqqqqqqqqqqqqqqqqqqqqqqq",
        "queueName": "jobs",
        "permissions": {"read": true, "write": true}
    });
    let b: BindingDesired = serde_json::from_value(legacy.clone()).unwrap();
    let BindingDesired::Queue(q) = &b else {
        panic!()
    };
    assert_eq!(q.delivery_delay_seconds, None);
    assert_eq!(serde_json::to_value(&b).unwrap(), legacy);
    assert_eq!(
        serde_json::to_string(&b).unwrap(),
        r#"{"type":"queue","name":"JOBS","queueId":"qqqqqqqqqqqqqqqqqqqqqqqqqq","queueName":"jobs","permissions":{"read":true,"write":true}}"#
    );

    // Set round-trips; explicit 0 is a real value (present on the wire).
    for delay in [0u32, 5, MAX_QUEUE_DELIVERY_DELAY_SECS] {
        let with_delay = serde_json::json!({
            "type": "queue", "name": "JOBS",
            "queueId": "qqqqqqqqqqqqqqqqqqqqqqqqqq",
            "queueName": "jobs",
            "permissions": {"read": true, "write": true},
            "deliveryDelaySeconds": delay
        });
        let b: BindingDesired = serde_json::from_value(with_delay.clone()).unwrap();
        let BindingDesired::Queue(q) = &b else {
            panic!()
        };
        assert_eq!(q.delivery_delay_seconds, Some(delay));
        assert_eq!(serde_json::to_value(&b).unwrap(), with_delay);
    }

    // Unknown fields still fail closed.
    let unknown = serde_json::json!({
        "type": "queue", "name": "JOBS",
        "queueId": "qqqqqqqqqqqqqqqqqqqqqqqqqq",
        "queueName": "jobs",
        "permissions": {"read": true, "write": true},
        "deliveryDelay": 5
    });
    assert!(serde_json::from_value::<BindingDesired>(unknown).is_err());

    // Bounds: 0..=86400 accepted, 86401 rejected by semantic validate.
    let queue = |delay: Option<u32>| {
        serde_json::json!({
            "type": "queue", "name": "JOBS",
            "queueId": "qqqqqqqqqqqqqqqqqqqqqqqqqq",
            "queueName": "jobs",
            "permissions": {"read": true, "write": true},
            "deliveryDelaySeconds": delay
        })
    };
    let value = payload_with_binding(queue(None));
    assert!(desired(&value).unwrap().validate().is_ok());
    for delay in [Some(0u32), Some(MAX_QUEUE_DELIVERY_DELAY_SECS)] {
        let value = payload_with_binding(queue(delay));
        assert!(desired(&value).unwrap().validate().is_ok(), "{delay:?}");
    }
    let value = payload_with_binding(queue(Some(MAX_QUEUE_DELIVERY_DELAY_SECS + 1)));
    assert_eq!(
        desired(&value).unwrap().validate(),
        Err(DesiredError::Identifier("bindings.deliveryDelaySeconds"))
    );
}

#[test]
fn run_worker_first_rule_validation() {
    assert!(valid_run_worker_first_rules(&[
        "/api/*".into(),
        "!/a".into()
    ]));
    assert!(!valid_run_worker_first_rules(&[]));
    assert!(!valid_run_worker_first_rules(&["!/a".into(), "!/b".into()]));
    assert!(!valid_run_worker_first_rules(&["/a".into(), "/a".into()]));
    assert!(!valid_run_worker_first_rules(&["x".repeat(101)]));
    let many: Vec<String> = (0..101).map(|i| format!("/{i}")).collect();
    assert!(!valid_run_worker_first_rules(&many));
}

#[test]
fn base_path_canonical_form_validation() {
    // Canonical: exactly `/`, or `/seg/…/seg/` with non-empty,
    // non-dot segments. The desired protocol stores normalized
    // OUTPUT — anything else is a corrupt snapshot.
    for ok in ["/", "/blog/", "/a/b/", "/cdn-cgi/", "/é/"] {
        assert!(valid_base_path(ok), "{ok}");
    }
    for bad in [
        "", "/blog", "blog/", "//", "/a//b/", "/./a/", "/a/../", "/a?b/", "/a#b/", "/a%20b/",
        "\\a\\", "/a\\b/", "/a\tb/",
    ] {
        assert!(!valid_base_path(bad), "{bad}");
    }
    assert!(!valid_base_path(&format!("/{}/", "x".repeat(1023))));
    // Non-canonical but harmless-looking forms are still corrupt —
    // normalization happens upstream of this contract.
    for noncanonical in ["relative/", "/trailing//", "/A/.."] {
        assert!(!valid_base_path(noncanonical), "{noncanonical}");
    }
    // The validator feeds the desired check: a non-canonical wire
    // `basePath` fails the whole snapshot.
    let p = payload_with_binding(serde_json::json!({
        "type": "assets", "name": "ASSETS",
        "manifestDigest": "b".repeat(64),
        "permissions": {"read": true, "write": false},
        "basePath": "blog/"
    }));
    assert_eq!(
        desired(&p).unwrap().validate(),
        Err(DesiredError::Identifier("bindings.basePath"))
    );
    // Canonical + absent both pass; `basePath` round-trips camel.
    for val in [serde_json::json!("/blog/"), serde_json::Value::Null] {
        let ok = payload_with_binding(serde_json::json!({
            "type": "assets", "name": "ASSETS",
            "manifestDigest": "b".repeat(64),
            "permissions": {"read": true, "write": false},
            "basePath": val
        }));
        assert!(desired(&ok).unwrap().validate().is_ok(), "{val}");
    }
    let b: BindingDesired = serde_json::from_value(serde_json::json!({
        "type": "assets", "name": "A", "manifestDigest": "b".repeat(64),
        "permissions": {"read": true, "write": false}, "basePath": "/x/"
    }))
    .unwrap();
    assert_eq!(serde_json::to_value(&b).unwrap()["basePath"], json!("/x/"));
}

#[test]
fn json_binding_wire_shape_and_validation() {
    // `{"type":"json","name":"N","value":"42"}` is the signed shape
    // the control plane emits for typed non-string wrangler `[vars]`.
    let doc = serde_json::json!({"type": "json", "name": "N", "value": "42"});
    let b: BindingDesired = serde_json::from_value(doc.clone()).unwrap();
    let BindingDesired::Json(j) = &b else {
        panic!()
    };
    assert_eq!(j.name, "N");
    assert_eq!(j.value, "42");
    assert_eq!(serde_json::to_value(&b).unwrap(), doc);
    assert!(desired(&payload_with_binding(doc))
        .unwrap()
        .validate()
        .is_ok());

    // Objects, arrays, booleans and null are valid JSON values too.
    for value in ["true", "null", "[1,2]", "{\"nested\":1.5}"] {
        let p = payload_with_binding(serde_json::json!({
            "type": "json", "name": "N", "value": value
        }));
        assert!(desired(&p).unwrap().validate().is_ok(), "{value}");
    }

    // Unknown fields fail closed at typed decode.
    let with_extra = serde_json::json!({
        "type": "json", "name": "N", "value": "42", "varRef": "var:x"
    });
    assert!(serde_json::from_value::<BindingDesired>(with_extra).is_err());

    // The value must be valid JSON text within the 16 KiB contract
    // bound. Bounds are byte lengths; the closing quote accounts for
    // two bytes of a JSON string literal.
    let malformed = payload_with_binding(serde_json::json!({
        "type": "json", "name": "N", "value": "{"
    }));
    assert_eq!(
        desired(&malformed).unwrap().validate(),
        Err(DesiredError::JsonBinding("valueJson"))
    );
    let at_limit = format!("\"{}\"", "x".repeat(MAX_JSON_BINDING_BYTES - 2));
    assert_eq!(at_limit.len(), MAX_JSON_BINDING_BYTES);
    let over_limit = format!("\"{}x\"", "x".repeat(MAX_JSON_BINDING_BYTES - 2));
    assert_eq!(over_limit.len(), MAX_JSON_BINDING_BYTES + 1);
    for (value, expected) in [
        (at_limit, Ok(())),
        (over_limit, Err(DesiredError::JsonBinding("valueBytes"))),
    ] {
        let p = payload_with_binding(serde_json::json!({
            "type": "json", "name": "N", "value": value
        }));
        assert_eq!(desired(&p).unwrap().validate(), expected);
    }

    // JSON vars share the single env namespace with text vars and
    // every other binding type.
    let mut dup = valid_payload();
    dup["tenants"][0]["workers"][0]["bindings"] = serde_json::json!([
        {"type": "var", "name": "N", "varRef": "var:w-alpha-1:n"},
        {"type": "json", "name": "N", "value": "42"},
    ]);
    assert_eq!(
        desired(&dup).unwrap().validate(),
        Err(DesiredError::Duplicate("bindingName"))
    );
}

#[test]
fn worker_loader_wire_shape_and_validation() {
    // `{"type":"workerLoader","name":...}` is the signed desired
    // snapshot shape emitted by the control plane.
    let doc = serde_json::json!({"type": "workerLoader", "name": "LOADER"});
    let b: BindingDesired = serde_json::from_value(doc.clone()).unwrap();
    let BindingDesired::WorkerLoader(l) = &b else {
        panic!()
    };
    assert_eq!(l.name, "LOADER");
    assert_eq!(serde_json::to_value(&b).unwrap(), doc);

    // deny_unknown_fields: a resource ref is not part of the
    // contract and must not be silently accepted.
    let with_id = serde_json::json!({"type": "workerLoader", "name": "L", "id": "x"});
    assert!(serde_json::from_value::<BindingDesired>(with_id).is_err());

    // The loader name flows through the shared binding-name
    // checks: JS identifier required, duplicates rejected.
    for (name, err) in [
        ("1bad", DesiredError::BindingName),
        ("has-dash", DesiredError::BindingName),
    ] {
        let p = payload_with_binding(serde_json::json!({"type": "workerLoader", "name": name}));
        assert_eq!(desired(&p).unwrap().validate(), Err(err));
    }
    let dup = {
        let mut p = valid_payload();
        let workers = p["tenants"][0]["workers"].as_array_mut().unwrap();
        workers[0]["bindings"] = serde_json::json!([
            {"type": "workerLoader", "name": "L"},
            {"type": "workerLoader", "name": "L"},
        ]);
        p
    };
    assert_eq!(
        desired(&dup).unwrap().validate(),
        Err(DesiredError::Duplicate("bindingName"))
    );
    let ok = payload_with_binding(serde_json::json!({"type": "workerLoader", "name": "LOADER"}));
    assert!(desired(&ok).unwrap().validate().is_ok());
}

#[test]
fn unsafe_eval_wire_shape_and_validation() {
    // `{"type":"unsafeEval","name":...}` is the signed desired
    // snapshot shape emitted by the control plane (CF
    // `[[unsafe.bindings]] type="unsafe_eval"`).
    let doc = serde_json::json!({"type": "unsafeEval", "name": "UNSAFE_EVAL"});
    let b: BindingDesired = serde_json::from_value(doc.clone()).unwrap();
    let BindingDesired::UnsafeEval(u) = &b else {
        panic!()
    };
    assert_eq!(u.name, "UNSAFE_EVAL");
    assert_eq!(serde_json::to_value(&b).unwrap(), doc);

    // deny_unknown_fields: extra keys must not be silently
    // accepted — raw binding entries carry only a name.
    let with_extra = serde_json::json!({"type": "unsafeEval", "name": "E", "level": "full"});
    assert!(serde_json::from_value::<BindingDesired>(with_extra).is_err());

    // The binding name flows through the shared binding-name
    // checks: JS identifier required, duplicates rejected.
    for (name, err) in [
        ("1bad", DesiredError::BindingName),
        ("has-dash", DesiredError::BindingName),
    ] {
        let p = payload_with_binding(serde_json::json!({"type": "unsafeEval", "name": name}));
        assert_eq!(desired(&p).unwrap().validate(), Err(err));
    }
    let dup = {
        let mut p = valid_payload();
        let workers = p["tenants"][0]["workers"].as_array_mut().unwrap();
        workers[0]["bindings"] = serde_json::json!([
            {"type": "unsafeEval", "name": "E"},
            {"type": "unsafeEval", "name": "E"},
        ]);
        p
    };
    assert_eq!(
        desired(&dup).unwrap().validate(),
        Err(DesiredError::Duplicate("bindingName"))
    );
    let ok = payload_with_binding(serde_json::json!({"type": "unsafeEval", "name": "UNSAFE_EVAL"}));
    assert!(desired(&ok).unwrap().validate().is_ok());
}

#[test]
fn flagship_wire_shape_and_validation() {
    // `{"type":"flagship","appId":...}` — the version-scoped binding
    // declaration (CF `[[flagship]]`); flag content is tenant-level
    // `flagshipApps` data, never carried on the binding.
    let doc = serde_json::json!({"type": "flagship", "name": "FLAGS", "appId": "app-01"});
    let b: BindingDesired = serde_json::from_value(doc.clone()).unwrap();
    let BindingDesired::Flagship(f) = &b else {
        panic!()
    };
    assert_eq!(f.name, "FLAGS");
    assert_eq!(f.app_id, "app-01");
    assert_eq!(serde_json::to_value(&b).unwrap(), doc);
    // deny_unknown_fields on the binding AND tenant app entries.
    let with_extra =
        serde_json::json!({"type": "flagship", "name": "F", "appId": "a", "remote": true});
    assert!(serde_json::from_value::<BindingDesired>(with_extra).is_err());

    let app = serde_json::json!({
        "appId": "app-01",
        "config": "{\"appId\":\"app-01\",\"flags\":{\"f\":{\"enabled\":true,\"type\":\"boolean\",\"variants\":{\"on\":true,\"off\":false},\"defaultVariant\":\"off\"}}}"
    });
    let mut p = payload_with_binding(doc);
    p["tenants"][0]["flagshipApps"] = serde_json::json!([app.clone()]);
    assert!(desired(&p).unwrap().validate().is_ok());

    // A binding whose appId is absent from the tenant's
    // flagshipApps fails closed — the render would otherwise
    // silently evaluate defaults.
    let missing = {
        let mut p = payload_with_binding(
            serde_json::json!({"type": "flagship", "name": "F", "appId": "app-02"}),
        );
        p["tenants"][0]["flagshipApps"] = serde_json::json!([app.clone()]);
        p
    };
    assert_eq!(
        desired(&missing).unwrap().validate(),
        Err(DesiredError::FlagshipApp)
    );

    // Duplicate appIds and malformed configs fail closed.
    let dup_apps = {
        let mut p = valid_payload();
        p["tenants"][0]["flagshipApps"] = serde_json::json!([app.clone(), app.clone()]);
        p
    };
    assert_eq!(
        desired(&dup_apps).unwrap().validate(),
        Err(DesiredError::Duplicate("flagshipApps.appId"))
    );
    for cfg in ["not-json", "{}", "{\"flags\":[]}"] {
        let bad = {
            let mut a = app.clone();
            a["config"] = serde_json::json!(cfg);
            let mut p = valid_payload();
            p["tenants"][0]["flagshipApps"] = serde_json::json!([a]);
            p
        };
        assert!(desired(&bad).unwrap().validate().is_err(), "{cfg}");
    }
}
