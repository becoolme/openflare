//! Wrangler `vars` keep their JSON types on standalone deploys, and
//! `--var` overrides stay strings.

use of_local::worker_pkg::{self, DeployOverrides, DeployUpload, PackedWorker};
use of_local::LocalError;
use snapshot_protocol::compute_desired::BindingDesired;
use std::collections::BTreeMap;
use std::path::Path;

fn project(config: &str, vars: serde_json::Value) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let config_value = serde_json::json!({
        "name": "w",
        "main": "main.js",
        "compatibility_date": "2025-01-01",
        "vars": vars,
    });
    std::fs::write(dir.path().join(config), config_value.to_string()).unwrap();
    std::fs::write(dir.path().join("main.js"), "export default {}\n").unwrap();
    dir
}

fn pack(dir: &Path, vars: &[(&str, &str)]) -> Result<PackedWorker, LocalError> {
    let overrides = DeployOverrides {
        vars: vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..Default::default()
    };
    worker_pkg::pack(dir, &overrides, "local")
}

/// Binding name -> `text:<value>` or `json:<value>`.
fn rendered(pkg: &PackedWorker) -> BTreeMap<String, String> {
    pkg.bindings
        .iter()
        .map(|binding| match binding {
            BindingDesired::Var(var) => (
                var.name.clone(),
                format!("text:{}", pkg.var_values[&var.var_ref]),
            ),
            BindingDesired::Json(json) => (json.name.clone(), format!("json:{}", json.value)),
            other => panic!("unexpected binding {}", other.name()),
        })
        .collect()
}

fn expected(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn mixed_vars() -> serde_json::Value {
    serde_json::json!({
        "TEXT": "42",
        "NUM": 42,
        "OFF": false,
        "NONE": null,
        "LIST": [1, "two"],
        "OBJ": {"nested": {"ok": true}},
    })
}

const MIXED: &[(&str, &str)] = &[
    ("TEXT", "text:42"),
    ("NUM", "json:42"),
    ("OFF", "json:false"),
    ("NONE", "json:null"),
    ("LIST", "json:[1,\"two\"]"),
    ("OBJ", "json:{\"nested\":{\"ok\":true}}"),
];

#[test]
fn non_string_vars_become_json_bindings() {
    let dir = project("wrangler.json", mixed_vars());
    let pkg = pack(dir.path(), &[]).unwrap();
    assert_eq!(rendered(&pkg), expected(MIXED));
    assert_eq!(pkg.var_values.len(), 1, "typed vars stay out of vars.json");
}

#[test]
fn var_overrides_replace_typed_vars_with_strings() {
    let dir = project(
        "wrangler.json",
        serde_json::json!({"NUM": 42, "OFF": false}),
    );
    let pkg = pack(dir.path(), &[("NUM", "7"), ("NEW", "true")]).unwrap();
    assert_eq!(
        rendered(&pkg),
        expected(&[
            ("NUM", "text:7"),
            ("OFF", "json:false"),
            ("NEW", "text:true")
        ])
    );
}

#[test]
fn oversized_typed_var_names_the_var() {
    let dir = project(
        "wrangler.json",
        serde_json::json!({"BIG": ["x".repeat(16 * 1024)]}),
    );
    let error = pack(dir.path(), &[]).map(|_| ()).unwrap_err().to_string();
    assert!(error.contains("vars.BIG"), "{error}");
    // The same bytes as a string are not a JSON binding.
    pack(dir.path(), &[("BIG", &"x".repeat(17 * 1024))]).unwrap();
}

/// `of deploy --url` sends the normalized config as JSON; the server has to
/// read the typed values back.
#[test]
fn typed_vars_survive_a_remote_upload() {
    let dir = project("wrangler.json", mixed_vars());
    let gathered = worker_pkg::gather_dir(dir.path()).unwrap();
    let wire = serde_json::json!({
        "meta": serde_json::to_value(&gathered.meta).unwrap(),
        "modules": {"main.js": "ZXhwb3J0IGRlZmF1bHQge30K"},
    });
    let assemble = |wire: serde_json::Value| {
        let upload: DeployUpload = serde_json::from_value(wire).unwrap();
        worker_pkg::assemble(
            worker_pkg::gathered_from_upload(&upload).unwrap(),
            &DeployOverrides::default(),
            "local",
            &|_| None,
            None,
        )
    };
    assert_eq!(rendered(&assemble(wire.clone()).unwrap()), expected(MIXED));

    let mut orphan = wire;
    orphan["meta"]["jsonVars"]["ONLY_TYPED"] = serde_json::json!(1);
    assert!(assemble(orphan).is_err());
}

#[test]
fn queue_consumer_type_accepts_only_worker() {
    let load = |kind: &str| {
        let dir = project("wrangler.json", serde_json::json!({}));
        let path = dir.path().join("wrangler.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        config["queues"] = serde_json::json!({"consumers": [{"queue": "jobs", "type": kind}]});
        std::fs::write(&path, config.to_string()).unwrap();
        pack(dir.path(), &[]).map(|pkg| pkg.queue_consumers.len())
    };
    assert_eq!(load("worker").unwrap(), 1);
    let error = load("http_pull").unwrap_err().to_string();
    assert!(error.contains("queues.consumers[0].type"), "{error}");
}
