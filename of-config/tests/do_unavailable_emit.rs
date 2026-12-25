//! Degraded launch: a DO class in `unavailable_do_classes` is left out
//! of `durableObjectNamespaces` and every binding that targets it
//! renders as a `wrapped` stand-in over the internal
//! `openflare:do-unavailable` module. Other classes render unchanged.
mod common;

use common::*;
use of_config::*;
use serde_json::json;
use snapshot_protocol::compute_desired::TenantDesired;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

/// w-alpha-1 declares Counter and binds it plus w-alpha-2's Shared;
/// w-alpha-2 declares Shared and binds it locally.
fn tenant_with_do() -> TenantDesired {
    let mut value = serde_json::to_value(tenant()).unwrap();
    value["workers"][0]["durableObjectClasses"] = json!([{
        "className": "Counter", "uniqueKey": "a".repeat(64), "enableSql": true
    }]);
    let w1 = value["workers"][0]["bindings"].as_array_mut().unwrap();
    w1.push(json!({"type":"durableObject","name":"COUNTER","className":"Counter"}));
    w1.push(json!({
        "type":"durableObject","name":"SHARED","className":"Shared",
        "serviceWorkerId":"w-alpha-2"
    }));
    value["workers"][1]["durableObjectClasses"] = json!([{
        "className": "Shared", "uniqueKey": "b".repeat(64), "enableSql": false
    }]);
    value["workers"][1]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"durableObject","name":"LOCAL","className":"Shared"}));
    serde_json::from_value(value).unwrap()
}

fn render_with(unavailable: &[String]) -> Result<String, ConfigError> {
    let tenant = tenant_with_do();
    let mut params = runtime_params();
    params.unavailable_do_classes = unavailable.iter().cloned().collect();
    render_tenant_config(&input(&tenant, &bs(), &params)).map(|r| r.text)
}

fn stand_in(name: &str, class: &str, unique_key: &str) -> String {
    format!(
        "(name = \"{name}\", wrapped = (moduleName = \"{}\", innerBindings = [\n            (name = \"className\", text = \"{class}\"),\n            (name = \"uniqueKey\", text = \"{unique_key}\"),",
        do_unavailable::MODULE_NAME
    )
}

#[test]
fn full_launch_renders_no_stand_in() {
    let out = render_with(&[]).unwrap();
    assert!(!out.contains(do_unavailable::MODULE_NAME), "{out}");
    assert!(out.contains(&format!("uniqueKey = \"{}\"", "a".repeat(64))));
    assert!(out.contains(&format!("uniqueKey = \"{}\"", "b".repeat(64))));
}

#[test]
fn unavailable_class_is_left_out_and_its_bindings_are_stand_ins() {
    let out = render_with(&["b".repeat(64)]).unwrap();

    // Shared is gone from w-alpha-2's namespaces; Counter stays.
    assert!(
        !out.contains(&format!("uniqueKey = \"{}\"", "b".repeat(64))),
        "{out}"
    );
    assert!(!out.contains("className = \"Shared\", uniqueKey"), "{out}");
    assert!(
        out.contains(&format!("uniqueKey = \"{}\"", "a".repeat(64))),
        "{out}"
    );
    assert!(out.contains("durableObjectNamespace = (className = \"Counter\")"));

    // Both the cross-worker and the same-worker binding to Shared are
    // stand-ins; neither is a real namespace binding any more.
    assert!(
        out.contains(&stand_in("SHARED", "Shared", &"b".repeat(64))),
        "{out}"
    );
    assert!(
        out.contains(&stand_in("LOCAL", "Shared", &"b".repeat(64))),
        "{out}"
    );
    assert!(
        !out.contains("durableObjectNamespace = (className = \"Shared\""),
        "{out}"
    );

    // w-alpha-2 declares nothing else, so it gets no storage either.
    assert_eq!(
        out.matches("durableObjectStorage = (localDisk =").count(),
        1,
        "{out}"
    );

    // The stand-in module is an internal extension module.
    assert!(
        out.contains(&format!(
            "(name = \"{}\", internal = true, esModule = ",
            do_unavailable::MODULE_NAME
        )),
        "{out}"
    );
    assert_eq!(out.matches("extensions = [").count(), 1, "{out}");
    // The fetch boundary maps uncaught stand-in errors to 503 + Retry-After.
    assert!(out.contains("status: 503"), "{out}");
    assert!(out.contains("__doUnavailableResponse"), "{out}");
    assert!(out.contains("retry-after"), "{out}");
}

/// A worker whose only DO surface is a binding still gets the entry
/// wrapper so an uncaught `do_class_unavailable` maps to 503.
#[test]
fn binding_only_worker_gets_entry_wrapper_for_503_mapping() {
    let mut value = serde_json::to_value(tenant()).unwrap();
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type": "durableObject",
            "name": "SHARED",
            "className": "Shared",
            "serviceWorkerId": "w-alpha-2"
        }));
    value["workers"][1]["durableObjectClasses"] = json!([{
        "className": "Shared", "uniqueKey": "b".repeat(64), "enableSql": false
    }]);
    let tenant: TenantDesired = serde_json::from_value(value).unwrap();
    let mut params = runtime_params();
    params.unavailable_do_classes = ["b".repeat(64)].into_iter().collect();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert_eq!(
        out.matches("(name = \"of-wu-entry.mjs\"").count(),
        2,
        "both the declaring worker and the binding-only worker are wrapped: {out}"
    );
}

#[test]
fn every_class_unavailable_still_renders() {
    let out = render_with(&["a".repeat(64), "b".repeat(64)]).unwrap();
    assert!(!out.contains("durableObjectNamespaces = ["), "{out}");
    assert!(!out.contains("durableObjectStorage ="), "{out}");
    assert!(
        out.contains(&stand_in("COUNTER", "Counter", &"a".repeat(64))),
        "{out}"
    );
    assert!(
        out.contains(&stand_in("SHARED", "Shared", &"b".repeat(64))),
        "{out}"
    );
    assert!(
        out.contains(&stand_in("LOCAL", "Shared", &"b".repeat(64))),
        "{out}"
    );
}

/// A key that names no user DO class (a workflow Engine key, a stale
/// key from another desired state) fails the render closed.
#[test]
fn undeclared_unavailable_key_fails_closed() {
    let err = render_with(&["c".repeat(64)]).unwrap_err();
    assert!(
        matches!(err, ConfigError::ServiceReference("unavailableDoClasses")),
        "{err:?}"
    );
}

#[test]
fn stand_in_module_rejects_calls_as_retryable() {
    let js = do_unavailable::MODULE_JS;
    assert!(js.contains("export default function makeBinding(env)"));
    assert!(js.contains("err.retryable = true"));
    assert!(js.contains("do_class_unavailable"));
    for method in [
        "idFromName",
        "idFromString",
        "newUniqueId",
        "getByName",
        "jurisdiction",
    ] {
        assert!(js.contains(&format!("{method}(")), "{method}");
    }
}
