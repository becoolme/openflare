//! `of check` — offline deploy gate: runs the identical
//! gather→assemble→`ComputeDesired::validate` pipeline a real deploy
//! runs, without state, a cell, or deployment side effects. A declared
//! wrangler custom build still runs first and may write files.

use std::fs;
use std::path::Path;

use of_local::check::check_worker;
use of_local::worker_pkg::DeployOverrides;

fn worker(dir: &Path, toml: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("wrangler.toml"), toml).unwrap();
    fs::write(
        dir.join("index.js"),
        "export default { fetch() { return new Response(\"ok\"); } }\n",
    )
    .unwrap();
}

#[test]
fn check_reports_bindings_files_and_version_id() {
    let dir = std::env::temp_dir().join(format!("of-check-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "ok"
main = "index.js"
compatibility_date = "2026-01-01"
[vars]
GREETING = "hi"
"#,
    );
    let r = check_worker(&dir, &DeployOverrides::default()).unwrap();
    assert!(r.ok);
    assert!(
        r.bindings.contains(&"var:GREETING".to_string()),
        "{:?}",
        r.bindings
    );
    assert_eq!(r.files, 1);
    assert!(r.version_id.starts_with("of_"), "{}", r.version_id);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn placement_is_accepted_without_changing_the_checked_artifact() {
    let baseline_dir = tempfile::tempdir().unwrap();
    let placement_dir = tempfile::tempdir().unwrap();
    let shared = r#"name = "placement"
main = "index.js"
compatibility_date = "2026-01-01"
no_bundle = true
"#;
    worker(baseline_dir.path(), shared);
    let with_placement = format!("{shared}[placement]\nmode = \"smart\"\n");
    worker(placement_dir.path(), &with_placement);
    let baseline = check_worker(baseline_dir.path(), &DeployOverrides::default()).unwrap();
    let placement = check_worker(placement_dir.path(), &DeployOverrides::default()).unwrap();
    assert_eq!(baseline.version_id, placement.version_id);
    assert_eq!(baseline.bundle_digest, placement.bundle_digest);
}

fn container_worker(dir: &Path, toml: &str) {
    worker(dir, toml);
    fs::write(
        dir.join("index.js"),
        "export class ContainerActor {}\nexport default { fetch() { return new Response(\"ok\"); } }\n",
    )
    .unwrap();
}

#[test]
fn check_accepts_strict_container_declaration_and_versions_it() {
    let baseline_dir = tempfile::tempdir().unwrap();
    let container_dir = tempfile::tempdir().unwrap();
    let shared = r#"name = "container-check"
main = "index.js"
compatibility_date = "2026-04-01"
no_bundle = true

[durable_objects]
bindings = [{ name = "CONTAINER_ACTOR", class_name = "ContainerActor" }]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["ContainerActor"]
"#;
    container_worker(baseline_dir.path(), shared);
    let with_container = format!(
        "{shared}\n[[containers]]\nclass_name = \"ContainerActor\"\nimage = \"nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae\"\n"
    );
    container_worker(container_dir.path(), &with_container);
    let baseline = check_worker(baseline_dir.path(), &DeployOverrides::default()).unwrap();
    let container = check_worker(container_dir.path(), &DeployOverrides::default()).unwrap();
    assert!(
        container
            .bindings
            .iter()
            .any(|b| b.contains("CONTAINER_ACTOR")),
        "{:?}",
        container.bindings
    );
    assert_ne!(
        baseline.version_id, container.version_id,
        "a normalized container declaration must enter worker-version identity"
    );
}

#[test]
fn check_runs_wrangler_custom_build_command() {
    let dir = tempfile::tempdir().unwrap();
    worker(
        dir.path(),
        r#"name = "custom-build"
main = "index.js"
compatibility_date = "2026-01-01"
no_bundle = true

[build]
command = 'printf ran > build-proof.txt'
"#,
    );
    let config_home = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_of"))
        .arg("check")
        .arg(dir.path())
        .env("OF_CONFIG_HOME", config_home.path())
        .output()
        .expect("run of check");
    assert!(
        out.status.success(),
        "of check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("build-proof.txt")).unwrap(),
        "ran"
    );
}

#[test]
fn check_accepts_durable_objects_with_synthetic_context() {
    let dir = std::env::temp_dir().join(format!("of-check-do-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "do-worker"
main = "index.js"
compatibility_date = "2026-01-01"

[[durable_objects.bindings]]
name = "COUNTER"
class_name = "Counter"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["Counter"]
"#,
    );
    // Before the synthetic context, this failed with "Durable Objects
    // and Workflows need a deploy target" — check is exactly the
    // first-deploy validation the empty prior class set models.
    let r = check_worker(&dir, &DeployOverrides::default()).unwrap();
    assert!(r.ok);
    assert!(
        r.bindings.iter().any(|b| b.contains("COUNTER")),
        "{:?}",
        r.bindings
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_rejects_orphan_do_rename_offline() {
    let dir = std::env::temp_dir().join(format!("of-check-do-rename-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "do-worker"
main = "index.js"
compatibility_date = "2026-01-01"

[[durable_objects.bindings]]
name = "COUNTER"
class_name = "New"

[[migrations]]
tag = "v2"
renamed_classes = [{ from = "Old", to = "New" }]
"#,
    );
    // Offline there is no deployed lineage: a rename `from` a class
    // nothing declares must fail — dev/deploy re-validate against
    // live state.
    let err = check_worker(&dir, &DeployOverrides::default()).unwrap_err();
    assert!(err.to_string().contains("does not exist"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_fails_closed_on_unsupported_key() {
    let dir = std::env::temp_dir().join(format!("of-check-bad-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "bad"
main = "index.js"
compatibility_date = "2026-01-01"

[[mtls_certificates]]
binding = "C"
certificate_id = "x"
"#,
    );
    let e = check_worker(&dir, &DeployOverrides::default()).unwrap_err();
    assert!(e.to_string().contains("OF_CONFIG_UNSUPPORTED_FIELD"), "{e}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_runs_cell_validate_not_just_parse() {
    // A config that parses fine but violates desired-state semantics
    // (binding name with characters outside the JS-identifier-ish
    // charset) must fail at the validate stage, not slip through.
    let dir = std::env::temp_dir().join(format!("of-check-validate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        "name = \"w\"\nmain = \"index.js\"\ncompatibility_date = \"2026-01-01\"\n[vars]\n\"bad name!\" = \"x\"\n",
    );
    let e = check_worker(&dir, &DeployOverrides::default()).unwrap_err();
    assert!(!e.to_string().is_empty());
    let _ = fs::remove_dir_all(&dir);
}
