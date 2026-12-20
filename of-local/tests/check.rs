//! `of check` — offline deploy gate: runs the identical
//! gather→assemble→`ComputeDesired::validate` pipeline a real deploy
//! runs, without state, a cell, or deployment side effects. A declared
//! wrangler custom build still runs first and may write files.

use std::fs;
use std::path::{Path, PathBuf};

use of_local::check::check_worker;
use of_local::worker_pkg::{gather_dir, DeployOverrides};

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

[[pipelines]]
binding = "C"
pipeline = "x"
"#,
    );
    let e = check_worker(&dir, &DeployOverrides::default()).unwrap_err();
    assert!(e.to_string().contains("OF_CONFIG_UNSUPPORTED_FIELD"), "{e}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_accepts_mtls_certificate_bindings() {
    let dir = std::env::temp_dir().join(format!("of-check-mtls-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "mtls"
main = "index.js"
compatibility_date = "2026-01-01"

[[mtls_certificates]]
binding = "MTLS"
certificate_id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
    );
    check_worker(&dir, &DeployOverrides::default()).expect("mtls certificate binding is supported");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_rejects_mtls_certificate_unknown_entry_key() {
    let dir = std::env::temp_dir().join(format!("of-check-mtls-bad-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    worker(
        &dir,
        r#"name = "mtls-bad"
main = "index.js"
compatibility_date = "2026-01-01"

[[mtls_certificates]]
binding = "MTLS"
certificate_id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
private_key_pem = "-----BEGIN PRIVATE KEY-----"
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

fn copy_module_alias_fixture() -> tempfile::TempDir {
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/module-alias");
    let dir = tempfile::tempdir().unwrap();
    copy_tree(&source, dir.path());
    dir
}

fn write_alias_config(dir: &Path, main: &str, alias: Option<&str>, no_bundle: bool) {
    let mut fields = vec![
        "\"name\": \"alias-check\"".to_string(),
        format!("\"main\": \"{main}\""),
        "\"compatibility_date\": \"2025-01-01\"".to_string(),
    ];
    if no_bundle {
        fields.push("\"no_bundle\": true".to_string());
    }
    if let Some(alias) = alias {
        fields.push(format!("\"alias\": {alias}"));
    }
    fs::write(
        dir.join("wrangler.json"),
        format!("{{\n  {}\n}}\n", fields.join(",\n  ")),
    )
    .unwrap();
}

#[test]
fn module_alias_replaces_direct_and_transitive_imports() {
    // Both the original dependency and the replacement file exist in
    // the fixture; the alias must select the replacement for a direct
    // import and for an import reached through a local module.
    for (entry, alias_target) in [
        ("src/direct.js", "./replacement.js"),
        ("src/transitive.js", "./replacement"),
    ] {
        let dir = copy_module_alias_fixture();
        let alias = format!("{{\"demo-lib\": \"{alias_target}\"}}");
        write_alias_config(dir.path(), entry, Some(&alias), false);
        let aliased = gather_dir(dir.path()).unwrap();
        let aliased_source = std::str::from_utf8(aliased.files.get(entry).unwrap()).unwrap();
        assert!(
            aliased_source.contains("alias-replacement"),
            "{entry}: {aliased_source}"
        );
        assert!(
            !aliased_source.contains("demo-original"),
            "{entry}: {aliased_source}"
        );
        let aliased_report = check_worker(dir.path(), &DeployOverrides::default()).unwrap();
        let deploy = std::process::Command::new(env!("CARGO_BIN_EXE_of"))
            .args(["deploy", "--root", "/nonexistent-of-root", "--dry-run"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(
            deploy.status.success(),
            "of deploy --dry-run failed: {}",
            String::from_utf8_lossy(&deploy.stderr)
        );
        let summary: serde_json::Value = serde_json::from_slice(&deploy.stdout).unwrap();
        assert_eq!(
            summary["bundleDigest"], aliased_report.bundle_digest,
            "{entry}: deploy dry-run must bundle the alias replacement"
        );

        // Without `alias` the same project still bundles the original
        // dependency byte-for-byte on the unchanged code path.
        write_alias_config(dir.path(), entry, None, false);
        let baseline = gather_dir(dir.path()).unwrap();
        let baseline_source = std::str::from_utf8(baseline.files.get(entry).unwrap()).unwrap();
        assert!(
            baseline_source.contains("demo-original"),
            "{entry}: {baseline_source}"
        );
        assert!(
            !baseline_source.contains("alias-replacement"),
            "{entry}: {baseline_source}"
        );
        let baseline_report = check_worker(dir.path(), &DeployOverrides::default()).unwrap();
        assert_ne!(
            aliased_report.bundle_digest, baseline_report.bundle_digest,
            "{entry}: alias must change the emitted bundle"
        );
    }
}

#[test]
fn module_alias_invalid_targets_are_field_specific() {
    let dir = copy_module_alias_fixture();
    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"./missing.js\"}"),
        false,
    );
    let missing = check_worker(dir.path(), &DeployOverrides::default())
        .unwrap_err()
        .to_string();
    assert!(missing.contains("OF_CONFIG_INVALID"), "{missing}");
    assert!(missing.contains("alias.demo-lib"), "{missing}");

    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"../outside.js\"}"),
        false,
    );
    let escape = check_worker(dir.path(), &DeployOverrides::default())
        .unwrap_err()
        .to_string();
    assert!(escape.contains("OF_CONFIG_INVALID"), "{escape}");
    assert!(escape.contains("alias.demo-lib"), "{escape}");

    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"./replacement.js\"}"),
        true,
    );
    let disabled = check_worker(dir.path(), &DeployOverrides::default())
        .unwrap_err()
        .to_string();
    assert!(disabled.contains("OF_CONFIG_INVALID"), "{disabled}");
    assert!(disabled.contains("no_bundle"), "{disabled}");
    assert!(disabled.contains("alias"), "{disabled}");

    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"./.git/config\"}"),
        false,
    );
    let hidden = check_worker(dir.path(), &DeployOverrides::default())
        .unwrap_err()
        .to_string();
    assert!(hidden.contains("alias.demo-lib"), "{hidden}");
    assert!(hidden.contains("hidden"), "{hidden}");
}

#[cfg(unix)]
#[test]
fn module_alias_rejects_symlink_targets() {
    let dir = copy_module_alias_fixture();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.js");
    fs::write(&secret, "export default 'outside';\n").unwrap();
    let link = dir.path().join("node_modules/alias-link.js");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"./node_modules/alias-link.js\"}"),
        false,
    );
    let err = check_worker(dir.path(), &DeployOverrides::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("alias.demo-lib"), "{err}");
    assert!(err.contains("symlink"), "{err}");
}

#[test]
fn check_json_alias_diagnostic_has_code_and_field() {
    let dir = copy_module_alias_fixture();
    write_alias_config(
        dir.path(),
        "src/direct.js",
        Some("{\"demo-lib\": \"./missing.js\"}"),
        false,
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_of"))
        .args(["check", "--json"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let error: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("structured error on stderr");
    assert_eq!(error["error"]["code"], "OF_CONFIG_INVALID", "{error}");
    assert_eq!(
        error["error"]["details"]["field"], "alias.demo-lib",
        "{error}"
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("missing.js")),
        "{error}"
    );
}
