//! `of build --format openflare-artifact`: schema, determinism,
//! validation and atomic publication behavior.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use of_config::canonical::{canonical_bytes, utf16_cmp};
use of_local::artifact::{
    build_openflare_artifact, verify_openflare_artifact, ArtifactManifest, ARTIFACT_FORMAT,
};
use of_local::worker_pkg::DeployOverrides;
use serde_json::Value;
use sha2::Digest;

fn write_native_worker(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("of.toml"),
        r#"name = "artifact-test"
mainModule = "index.js"
compatibilityDate = "2026-01-01"

[vars]
GREETING = "hello"

[secrets]
API_KEY = "local-secret-ref-do-not-ship"
"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        "export default { fetch() { return new Response(\"ok\") } }\n",
    )
    .unwrap();
}

fn manifest(artifact: &Path) -> Value {
    serde_json::from_slice(&fs::read(artifact.join("manifest.json")).unwrap()).unwrap()
}

fn build(worker: &Path, output: &Path) -> of_local::artifact::ArtifactBuildReport {
    build_openflare_artifact(worker, output, &DeployOverrides::default()).unwrap()
}

#[test]
fn artifact_schema_verifies_and_never_contains_secret_refs_or_values() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);

    assert_eq!(report.format, ARTIFACT_FORMAT);
    assert_eq!(report.worker, "artifact-test");
    assert!(out.join("manifest.json").is_file());
    assert!(out
        .join(format!("bundle/{}", report.bundle_digest))
        .is_file());
    verify_openflare_artifact(&out).unwrap();

    let raw = fs::read_to_string(out.join("manifest.json")).unwrap();
    assert!(!raw.contains("local-secret-ref-do-not-ship"));
    assert!(!raw.contains("secret-value"));
    assert!(!raw.contains("varValues"));
    let m = manifest(&out);
    assert_eq!(m["format"], ARTIFACT_FORMAT);
    assert_eq!(m["schemaVersion"], 1);
    assert_eq!(m["worker"]["name"], "artifact-test");
    assert_eq!(m["mainModule"], "index.js");
    assert_eq!(m["deployment"]["vars"]["GREETING"], "hello");
    assert_eq!(
        m["deployment"]["secretBindings"],
        serde_json::json!(["API_KEY"])
    );
    assert_eq!(m["modules"].as_array().unwrap().len(), 1);
    assert_eq!(m["modules"][0]["name"], "index.js");
    assert_eq!(m["modules"][0]["type"], "esModule");
    assert!(m["producer"]["tool"] == "of");
    assert!(m["producer"]["revision"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(m["integrity"]["artifact"].as_str().unwrap().len() == 64);
}

#[test]
fn artifact_build_is_byte_deterministic() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out1 = tmp.path().join("one");
    let out2 = tmp.path().join("two");
    let r1 = build(&worker, &out1);
    let r2 = build(&worker, &out2);
    assert_eq!(r1.artifact_digest, r2.artifact_digest);
    assert_eq!(r1.bundle_digest, r2.bundle_digest);
    assert_eq!(
        fs::read(out1.join("manifest.json")).unwrap(),
        fs::read(out2.join("manifest.json")).unwrap()
    );
    assert_eq!(
        fs::read(out1.join(format!("bundle/{}", r1.bundle_digest))).unwrap(),
        fs::read(out2.join(format!("bundle/{}", r2.bundle_digest))).unwrap()
    );
}

#[test]
fn artifact_file_modes_are_fixed() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(out.join("manifest.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(out.join(format!("bundle/{}", report.bundle_digest)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}

#[test]
fn wrangler_typed_vars_and_queue_service_metadata_survive() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("wrangler.toml"),
        r#"name = "typed-artifact"
main = "index.js"
compatibility_date = "2026-01-01"
no_bundle = true
kv_namespaces = [{ binding = "CACHE", id = "cache-namespace" }]

[vars]
STR = "hello"
NUM = 123
BOOL = true
OBJ = { x = 1, y = "z" }

[queues]
producers = [{ binding = "Q", queue = "jobs" }]
consumers = [{ queue = "jobs", max_batch_size = 10, max_batch_timeout = 2 }]
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();
    let m = manifest(&out);
    assert_eq!(m["deployment"]["vars"]["STR"], "hello");
    assert_eq!(m["deployment"]["vars"]["NUM"], 123);
    assert_eq!(m["deployment"]["vars"]["BOOL"], true);
    assert_eq!(m["deployment"]["vars"]["OBJ"]["x"], 1);
    assert_eq!(
        m["deployment"]["bindings"]["kv"]["CACHE"],
        "cache-namespace"
    );
    assert_eq!(
        m["deployment"]["resolution"]["bindings"],
        "plane-resources-unresolved"
    );
    assert_eq!(m["deployment"]["queueConsumers"][0]["queue"], "jobs");
}

#[test]
fn wrangler_auto_provision_markers_survive_the_artifact_schema() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("wrangler.toml"),
        r#"name = "auto-artifact"
main = "index.js"
compatibility_date = "2026-01-01"
no_bundle = true
kv_namespaces = [{ binding = "CACHE" }]
r2_buckets = [{ binding = "media" }]
d1_databases = [{ binding = "DB", database_name = "artifact-db" }]
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();

    let m = manifest(&out);
    for (family, binding) in [("kv", "CACHE"), ("r2", "media"), ("d1", "DB")] {
        assert_eq!(
            m["deployment"]["bindings"][family][binding],
            serde_json::json!({"autoProvision": true}),
            "{family}.{binding}"
        );
    }
}

#[test]
fn resealed_malformed_auto_provision_markers_fail_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("wrangler.toml"),
        r#"name = "bad-auto-artifact"
main = "index.js"
compatibility_date = "2026-01-01"
no_bundle = true
kv_namespaces = [{ binding = "CACHE" }]
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);

    for (label, target) in [
        ("false-marker", serde_json::json!({"autoProvision": false})),
        (
            "extra-field",
            serde_json::json!({"autoProvision": true, "target": "other"}),
        ),
    ] {
        let invalid = tmp.path().join(label);
        copy_dir(&out, &invalid);
        let mut manifest: ArtifactManifest =
            serde_json::from_slice(&fs::read(invalid.join("manifest.json")).unwrap()).unwrap();
        manifest.deployment.bindings["kv"]["CACHE"] = target;
        reseal_manifest(&invalid, &mut manifest);
        let err = verify_openflare_artifact(&invalid).unwrap_err();
        assert!(
            err.contains("does not match the normalized binding schema"),
            "{label}: {err}"
        );
    }
}

#[test]
fn logical_service_and_tail_references_verify_without_emitting_synthetic_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "artifact-test"
mainModule = "index.js"
compatibilityDate = "2026-01-01"
[bindings]
service = { AUTH = "auth-worker", AUDIT = "audit-worker" }
[[tailConsumers]]
service = "tail-worker"
[[streamingTailConsumers]]
service = "stream-worker"
"#,
    )
    .unwrap();
    fs::write(
        worker.join("index.js"),
        "export default {}
",
    )
    .unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();
    let raw = fs::read_to_string(out.join("manifest.json")).unwrap();
    assert!(!raw.contains("artifact-ref-"));
    assert!(!raw.contains("w_"));
    let m = manifest(&out);
    assert_eq!(
        m["deployment"]["bindings"]["service"]["AUTH"],
        "auth-worker"
    );
    assert_eq!(
        m["deployment"]["tailConsumers"][0]["service"],
        "tail-worker"
    );
    assert_eq!(
        m["deployment"]["resolution"]["tailConsumers"],
        "worker-names-unresolved"
    );
}

#[test]
fn invalid_service_target_name_fails_before_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "artifact-test"
mainModule = "index.js"
compatibilityDate = "2026-01-01"
[bindings]
service = { AUTH = "Auth_Worker" }
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    let out = tmp.path().join("artifact");
    let err = build_openflare_artifact(&worker, &out, &DeployOverrides::default()).unwrap_err();
    assert!(err.contains("valid control-plane worker name"), "{err}");
    assert!(!out.exists());
}

#[test]
fn assets_are_content_addressed_deduplicated_and_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(worker.join("public/img")).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "assets-artifact"
mainModule = "index.js"
compatibilityDate = "2026-01-01"

[assets]
dir = "public"
binding = "SITE"
assetsFirst = true
runWorkerFirst = ["/api/*", "!/api/static/*"]
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    fs::write(worker.join("public/index.html"), "<h1>hi</h1>\n").unwrap();
    fs::write(worker.join("public/a.txt"), b"same").unwrap();
    fs::write(worker.join("public/img/b.txt"), b"same").unwrap();

    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);
    assert_eq!(report.asset_objects, 2);
    verify_openflare_artifact(&out).unwrap();
    let m = manifest(&out);
    assert_eq!(m["assets"]["binding"], "SITE");
    assert_eq!(m["assets"]["manifest"]["files"], 3);
    assert_eq!(m["assets"]["objects"].as_array().unwrap().len(), 2);
    assert_eq!(m["deployment"]["assetsRouting"], "ASSETS_FIRST");
    assert_eq!(
        m["deployment"]["assetsRunWorkerFirst"],
        serde_json::json!(["/api/*", "!/api/static/*"])
    );
    let object_rows = m["assets"]["objects"].as_array().unwrap();
    for object in object_rows {
        let path = object["path"].as_str().unwrap();
        assert!(out.join(path).is_file());
        assert_eq!(
            fs::metadata(out.join(path)).unwrap().len(),
            object["size"].as_u64().unwrap()
        );
    }
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn verifier_rejects_extra_modified_missing_and_symlinked_files() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let good = tmp.path().join("good");
    let report = build(&worker, &good);
    verify_openflare_artifact(&good).unwrap();

    let extra = tmp.path().join("extra");
    copy_dir(&good, &extra);
    fs::write(extra.join("unexpected"), b"x").unwrap();
    assert!(verify_openflare_artifact(&extra).is_err());

    let modified = tmp.path().join("modified");
    copy_dir(&good, &modified);
    let bundle = modified.join(format!("bundle/{}", report.bundle_digest));
    let mut bytes = fs::read(&bundle).unwrap();
    bytes[0] ^= 1;
    fs::write(&bundle, bytes).unwrap();
    assert!(verify_openflare_artifact(&modified).is_err());

    let missing = tmp.path().join("missing");
    copy_dir(&good, &missing);
    fs::remove_file(missing.join(format!("bundle/{}", report.bundle_digest))).unwrap();
    assert!(verify_openflare_artifact(&missing).is_err());

    let linked = tmp.path().join("linked");
    copy_dir(&good, &linked);
    let target = linked.join(format!("bundle/{}", report.bundle_digest));
    fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(
        good.join(format!("bundle/{}", report.bundle_digest)),
        &target,
    )
    .unwrap();
    assert!(verify_openflare_artifact(&linked).is_err());
}

#[test]
fn verifier_rejects_oversized_files_before_reading_them() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let good = tmp.path().join("good");
    let report = build(&worker, &good);

    fn sparse(path: &Path, len: u64) {
        let file = fs::File::create(path).unwrap();
        file.set_len(len).unwrap();
    }

    // A sparse manifest far above the per-file cap must be rejected from its
    // metadata, not read into memory first.
    let huge_manifest = tmp.path().join("huge-manifest");
    copy_dir(&good, &huge_manifest);
    sparse(&huge_manifest.join("manifest.json"), 2 * 1024 * 1024 * 1024);
    let err = verify_openflare_artifact(&huge_manifest).unwrap_err();
    assert!(err.contains("96 MiB"), "{err}");

    // Just over the manifest limit is still rejected by the capped read.
    let over_manifest = tmp.path().join("over-manifest");
    copy_dir(&good, &over_manifest);
    sparse(&over_manifest.join("manifest.json"), 1024 * 1024 + 1);
    let err = verify_openflare_artifact(&over_manifest).unwrap_err();
    assert!(
        err.contains("manifest.json exceeds the 1 MiB format limit"),
        "{err}"
    );

    // The bundle has the same metadata-first bound.
    let huge_bundle = tmp.path().join("huge-bundle");
    copy_dir(&good, &huge_bundle);
    sparse(
        &huge_bundle.join(format!("bundle/{}", report.bundle_digest)),
        2 * 1024 * 1024 * 1024,
    );
    let err = verify_openflare_artifact(&huge_bundle).unwrap_err();
    assert!(err.contains("96 MiB"), "{err}");

    // Asset manifests carry their own 1 MiB cap, independent of the
    // attacker-declared size in the artifact manifest.
    let asset_worker = tmp.path().join("asset-worker");
    fs::create_dir_all(asset_worker.join("public")).unwrap();
    fs::write(
        asset_worker.join("of.toml"),
        r#"name = "assets-artifact"
mainModule = "index.js"
compatibilityDate = "2026-01-01"

[assets]
dir = "public"
binding = "SITE"
"#,
    )
    .unwrap();
    fs::write(asset_worker.join("index.js"), "export default {}\n").unwrap();
    fs::write(asset_worker.join("public/index.html"), "<h1>hi</h1>\n").unwrap();
    let assets = tmp.path().join("assets");
    build(&asset_worker, &assets);
    let mut asset_manifest: ArtifactManifest =
        serde_json::from_slice(&fs::read(assets.join("manifest.json")).unwrap()).unwrap();
    let oversized = 1024 * 1024 + 1;
    let old_path = asset_manifest
        .assets
        .as_ref()
        .unwrap()
        .manifest
        .path
        .clone();
    fs::remove_file(assets.join(&old_path)).unwrap();
    // A sparse file reads back as zeros, so its digest is the digest of
    // `oversized` zero bytes.
    let digest = hex::encode(sha2::Sha256::digest(vec![0u8; oversized as usize]));
    let new_path = format!("assets/manifests/{digest}");
    sparse(&assets.join(&new_path), oversized);
    let am = &mut asset_manifest.assets.as_mut().unwrap().manifest;
    am.path = new_path;
    am.sha256 = digest;
    am.size = oversized;
    reseal_manifest(&assets, &mut asset_manifest);
    let err = verify_openflare_artifact(&assets).unwrap_err();
    assert!(
        err.contains("asset manifest exceeds the plane 1 MiB ingress limit"),
        "{err}"
    );
}

#[test]
fn publication_rejects_non_empty_output_and_accepts_empty_output_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);

    let non_empty = tmp.path().join("non-empty");
    fs::create_dir(&non_empty).unwrap();
    fs::write(non_empty.join("sentinel"), b"keep").unwrap();
    let err =
        build_openflare_artifact(&worker, &non_empty, &DeployOverrides::default()).unwrap_err();
    assert!(err.contains("not empty"), "{err}");
    assert_eq!(fs::read(non_empty.join("sentinel")).unwrap(), b"keep");
    assert!(!non_empty.join("manifest.json").exists());

    let file = tmp.path().join("file-output");
    fs::write(&file, b"keep").unwrap();
    assert!(build_openflare_artifact(&worker, &file, &DeployOverrides::default()).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"keep");

    let real_empty = tmp.path().join("real-empty");
    fs::create_dir(&real_empty).unwrap();
    let symlink_output = tmp.path().join("symlink-output");
    std::os::unix::fs::symlink(&real_empty, &symlink_output).unwrap();
    assert!(
        build_openflare_artifact(&worker, &symlink_output, &DeployOverrides::default()).is_err()
    );
    assert!(!real_empty.join("manifest.json").exists());

    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    build(&worker, &empty);
    verify_openflare_artifact(&empty).unwrap();
}

#[test]
fn unreprepresentable_programmatic_overrides_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);

    let mut preview = DeployOverrides::default();
    preview.is_preview = true;
    let err = build_openflare_artifact(&worker, &tmp.path().join("preview"), &preview).unwrap_err();
    assert!(err.contains("preview"), "{err}");

    let mut hostname = DeployOverrides::default();
    hostname.hostnames.push("example.com".to_string());
    let err = build_openflare_artifact(&worker, &tmp.path().join("host"), &hostname).unwrap_err();
    assert!(err.contains("extra bindings or hostnames"), "{err}");
}

#[test]
fn artifact_rejects_containers_until_the_schema_can_represent_them() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("index.js"),
        "export class ContainerActor {}\nexport default { fetch() { return new Response(\"ok\") } }\n",
    )
    .unwrap();
    fs::write(
        worker.join("wrangler.toml"),
        r#"name = "container-artifact"
main = "index.js"
compatibility_date = "2026-04-01"
no_bundle = true

[durable_objects]
bindings = [{ name = "CONTAINER_ACTOR", class_name = "ContainerActor" }]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["ContainerActor"]

[[containers]]
class_name = "ContainerActor"
image = "nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae"
"#,
    )
    .unwrap();
    let err = build_openflare_artifact(
        &worker,
        &tmp.path().join("artifact"),
        &DeployOverrides::default(),
    )
    .unwrap_err();
    assert!(err.contains("container declarations"), "{err}");
    assert!(!tmp.path().join("artifact").exists());
}

#[test]
fn control_plane_deployable_features_are_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(&worker).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "artifact-test"
mainModule = "index.js"
compatibilityDate = "2026-01-01"
hostnames = ["api.example.com"]

[bindings]
k2 = { STREAM = "stream-name" }
pg = { DB = "db-01" }
hyperdrive = { HD = "tenant-prod" }
secretsStore = { SS = { storeId = "default", secretName = "api-key" } }
vectorize = { VECTOR = { index_name = "idx", dimensions = 3, metric = "cosine" } }
flagship = { FLAGS = "app-01" }

[[durableObjectBindings]]
name = "COUNTER"
className = "Counter"

[[durableObjectMigrations]]
tag = "v1"
newSqliteClasses = ["Counter"]

[[workflows]]
name = "wf"
binding = "WF"
className = "OrderFlow"
"#,
    )
    .unwrap();
    fs::write(
        worker.join("index.js"),
        "import { WorkflowEntrypoint } from \"cloudflare:workers\";\nexport class Counter {}\nexport class OrderFlow extends WorkflowEntrypoint {}\nexport default {}\n",
    )
    .unwrap();
    fs::write(
        worker.join("flagship.json"),
        r#"{"app-01":{"flags":{"new-checkout":{"enabled":true,"type":"boolean","variants":{"on":true,"off":false},"defaultVariant":"off"}}}}"#,
    )
    .unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();
    let m = manifest(&out);
    assert_eq!(
        m["deployment"]["hostnames"]["hostnames"],
        serde_json::json!(["api.example.com"])
    );
    assert_eq!(m["deployment"]["bindings"]["k2"]["STREAM"], "stream-name");
    assert_eq!(m["deployment"]["bindings"]["pg"]["DB"], "db-01");
    assert_eq!(
        m["deployment"]["bindings"]["hyperdrive"]["HD"],
        "tenant-prod"
    );
    assert_eq!(
        m["deployment"]["durableObjectBindings"][0]["className"],
        "Counter"
    );
    assert_eq!(
        m["deployment"]["durableObjectMigrations"][0]["newSqliteClasses"][0],
        "Counter"
    );
    assert_eq!(m["deployment"]["workflows"][0]["name"], "wf");
    assert_eq!(m["deployment"]["flagshipApps"][0]["appId"], "app-01");
}

fn payload_rows(root: &Path) -> Vec<(String, String, u64)> {
    fn walk(base: &Path, dir: &Path, rows: &mut Vec<(String, String, u64)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(base, &path, rows);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if rel != "manifest.json" {
                    let bytes = fs::read(&path).unwrap();
                    rows.push((
                        rel,
                        hex::encode(sha2::Sha256::digest(&bytes)),
                        bytes.len() as u64,
                    ));
                }
            }
        }
    }
    let mut rows = Vec::new();
    walk(root, root, &mut rows);
    rows.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
    rows
}

/// Recompute a schema-v1 artifact digest after mutating the typed manifest.
/// This lets the semantic-validation test distinguish "rejected because the
/// content is invalid" from "rejected only because the old digest no longer
/// matches".
fn reseal_manifest(dir: &Path, manifest: &mut ArtifactManifest) {
    let files = payload_rows(dir)
        .iter()
        .map(|(path, sha256, size)| serde_json::json!({"path":path,"sha256":sha256,"size":size}))
        .collect::<Vec<_>>();
    manifest.integrity.artifact = "0".repeat(64);
    let preimage = serde_json::json!({
        "algorithm": "openflare-artifact-sha256-v1",
        "manifest": manifest,
        "payloads": files,
    });
    let digest = hex::encode(sha2::Sha256::digest(canonical_bytes(&preimage)));
    manifest.integrity.artifact = digest;
    let encoded = serde_json::to_value(&manifest).unwrap();
    fs::write(dir.join("manifest.json"), canonical_bytes(&encoded)).unwrap();
}

#[test]
fn resealed_valid_manifest_passes_and_resealed_nondeployable_metadata_fails_semantics() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    build(&worker, &out);

    let unchanged = tmp.path().join("unchanged");
    copy_dir(&out, &unchanged);
    let mut valid: ArtifactManifest =
        serde_json::from_slice(&fs::read(unchanged.join("manifest.json")).unwrap()).unwrap();
    reseal_manifest(&unchanged, &mut valid);
    verify_openflare_artifact(&unchanged).unwrap();

    let unsupported = tmp.path().join("unsupported");
    copy_dir(&out, &unsupported);
    let mut invalid: ArtifactManifest =
        serde_json::from_slice(&fs::read(unsupported.join("manifest.json")).unwrap()).unwrap();
    invalid.deployment.durable_object_migrations = vec![serde_json::json!({
        "tag": "rename",
        "renamedClasses": [{"from": "OldCounter", "to": "Counter"}]
    })];
    reseal_manifest(&unsupported, &mut invalid);
    let err = verify_openflare_artifact(&unsupported).unwrap_err();
    assert!(
        err.contains("additive durable-object migrations only"),
        "{err}"
    );
}

#[test]
fn resealed_invalid_producer_identity_fails_before_output_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    let invalid = tmp.path().join("invalid-producer");
    copy_dir(&out, &invalid);
    let mut manifest: ArtifactManifest =
        serde_json::from_slice(&fs::read(invalid.join("manifest.json")).unwrap()).unwrap();
    manifest.producer.revision = "x".repeat(2048);
    reseal_manifest(&invalid, &mut manifest);
    let err = verify_openflare_artifact(&invalid).unwrap_err();
    assert!(err.contains("producer identity"), "{err}");

    let output = cli(&["artifact", "verify", "--json", invalid.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("producer identity"));
}

// Admission must apply the same cron grammar and length bound the signed
// desired state enforces, so a resealed artifact cannot smuggle an expression
// the scheduler later rejects or interprets. Each case rebuilds the artifact
// from a local dummy worker; no deployed endpoint or identity is involved.
#[test]
fn resealed_cron_expressions_must_match_the_desired_state_grammar() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    let manifest_bytes = fs::read(out.join("manifest.json")).unwrap();

    let accepted = tmp.path().join("accepted-cron");
    copy_dir(&out, &accepted);
    let mut manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    manifest.deployment.crons = vec![serde_json::json!({
        "scheduleId": "cron:artifact-test:0",
        "expression": "*/15 * * * *"
    })];
    reseal_manifest(&accepted, &mut manifest);
    verify_openflare_artifact(&accepted).unwrap();

    // A five-field expression whose minute list alone exceeds the desired
    // state length bound, so only the cap rejects it.
    let oversized = format!("{} * * * *", vec!["0"; 70].join(","));
    assert!(oversized.len() > snapshot_protocol::compute_desired::MAX_CRON_EXPR_LEN);

    for (case, expression) in [
        ("wrong-field-count", "not a cron".to_string()),
        ("oversized", oversized),
        ("bad-minute", "60 * * * *".to_string()),
        ("non-ascii", "*/15 * * * \u{6708}".to_string()),
    ] {
        let invalid = tmp.path().join(format!("invalid-cron-{case}"));
        copy_dir(&out, &invalid);
        let mut manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        manifest.deployment.crons = vec![serde_json::json!({
            "scheduleId": "cron:artifact-test:0",
            "expression": expression
        })];
        reseal_manifest(&invalid, &mut manifest);
        let err = verify_openflare_artifact(&invalid).unwrap_err();
        assert!(
            err.contains("deployment.crons[0].expression invalid"),
            "{case}: {err}"
        );
    }
}

// Admission must apply the same htmlHandling/notFoundHandling allowed sets
// the producer and the plane pre-upload validator enforce. The untrusted
// producer controls both the asset manifest bytes and the typed copies in
// manifest.json, so equality between them is not sufficient: each case
// below rewrites both copies consistently and reseals the artifact, leaving
// set membership as the only reason to refuse. Each case rebuilds the
// artifact from a local dummy worker; no deployed endpoint or identity is
// involved.
#[test]
fn resealed_asset_handling_values_must_be_in_the_allowed_sets() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(worker.join("public")).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "assets-artifact"
mainModule = "index.js"
compatibilityDate = "2026-01-01"

[assets]
dir = "public"
binding = "SITE"
"#,
    )
    .unwrap();
    fs::write(worker.join("index.js"), "export default {}\n").unwrap();
    fs::write(worker.join("public/index.html"), "<h1>hi</h1>\n").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();

    let manifest_bytes = fs::read(out.join("manifest.json")).unwrap();
    let original: ArtifactManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let original_asset_path = original.assets.as_ref().unwrap().manifest.path.clone();
    let original_asset_bytes = fs::read(out.join(&original_asset_path)).unwrap();

    for (case, html_handling, not_found_handling, expected_error) in [
        (
            "accepted-non-default",
            "drop-trailing-slash",
            "404-page",
            None,
        ),
        (
            "invalid-html-handling",
            "bogus-mode",
            "none",
            Some("asset manifest htmlHandling is invalid"),
        ),
        (
            "uppercase-html-handling",
            "AUTO-TRAILING-SLASH",
            "none",
            Some("asset manifest htmlHandling is invalid"),
        ),
        (
            "empty-html-handling",
            "",
            "none",
            Some("asset manifest htmlHandling is invalid"),
        ),
        (
            "invalid-not-found-handling",
            "none",
            "bogus-mode",
            Some("asset manifest notFoundHandling is invalid"),
        ),
        (
            "empty-not-found-handling",
            "none",
            "",
            Some("asset manifest notFoundHandling is invalid"),
        ),
    ] {
        let dir = tmp.path().join(case);
        copy_dir(&out, &dir);
        let mut manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        let mut asset_value: Value = serde_json::from_slice(&original_asset_bytes).unwrap();
        asset_value["htmlHandling"] = serde_json::json!(html_handling);
        asset_value["notFoundHandling"] = serde_json::json!(not_found_handling);
        let asset_bytes = canonical_bytes(&asset_value);
        let digest = hex::encode(sha2::Sha256::digest(&asset_bytes));
        fs::remove_file(dir.join(&original_asset_path)).unwrap();
        let new_path = format!("assets/manifests/{digest}");
        fs::write(dir.join(&new_path), &asset_bytes).unwrap();
        let am = &mut manifest.assets.as_mut().unwrap().manifest;
        am.path = new_path;
        am.sha256 = digest;
        am.size = asset_bytes.len() as u64;
        am.html_handling = html_handling.to_string();
        am.not_found_handling = not_found_handling.to_string();
        reseal_manifest(&dir, &mut manifest);

        match expected_error {
            None => {
                verify_openflare_artifact(&dir)
                    .unwrap_or_else(|e| panic!("{case}: valid handling values rejected: {e}"));
            }
            Some(expected) => {
                let err = verify_openflare_artifact(&dir).unwrap_err();
                assert!(err.contains(expected), "{case}: {err}");
            }
        }
    }
}

#[test]
fn wrangler_default_bundling_produces_one_canonical_bundle_when_bundler_is_available() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let helper = std::env::var("OF_BUNDLER")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo.join("of-bundler/target/debug/of-bundler"));
    if !helper.is_file() {
        eprintln!(
            "skipping bundler integration: {} is not built",
            helper.display()
        );
        return;
    }
    let worker = tmp.path().join("worker");
    fs::create_dir_all(worker.join("src")).unwrap();
    fs::write(
        worker.join("wrangler.toml"),
        r#"name = "bundle-artifact"
main = "src/index.js"
compatibility_date = "2026-01-01"
"#,
    )
    .unwrap();
    fs::write(
        worker.join("src/index.js"),
        "import { msg } from './dep.js'\nexport default { fetch() { return new Response(msg) } }\n",
    )
    .unwrap();
    fs::write(worker.join("src/dep.js"), "export const msg = 'ok'\n").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    verify_openflare_artifact(&out).unwrap();
    let m = manifest(&out);
    assert_eq!(m["modules"].as_array().unwrap().len(), 1);
    assert_eq!(m["mainModule"], "src/index.js");
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_of"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn cli_build_preserves_check_default_and_validates_format_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let w = worker.to_str().unwrap();

    let check = cli(&["build", "--json", w]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["ok"], true);

    let bad = cli(&["build", "--format", "zip", w]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown build format"));

    let missing_output = cli(&["build", "--format", "openflare-artifact", w]);
    assert!(!missing_output.status.success());
    assert!(String::from_utf8_lossy(&missing_output.stderr).contains("--output"));

    let output_without_format = cli(&["build", "--output", "x", w]);
    assert!(!output_without_format.status.success());
    assert!(String::from_utf8_lossy(&output_without_format.stderr).contains("requires --format"));
}

#[test]
fn cli_build_writes_openflare_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let output = cli(&[
        "build",
        "--format",
        "openflare-artifact",
        "--output",
        out.to_str().unwrap(),
        worker.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["format"], ARTIFACT_FORMAT);
    assert!(report["artifactDigest"].as_str().unwrap().len() == 64);
    verify_openflare_artifact(&out).unwrap();
}

#[test]
fn cli_artifact_verify_valid_artifact_prints_concise_safe_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);

    let output = cli(&["artifact", "verify", out.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ok=true\n"));
    assert!(stdout.contains("format=openflare-artifact\n"));
    assert!(stdout.contains("schemaVersion=1\n"));
    assert!(stdout.contains(&format!("artifactDigest={}\n", report.artifact_digest)));
    assert!(stdout.contains(&format!("bundleDigest={}\n", report.bundle_digest)));
    assert!(stdout.contains("worker=artifact-test\n"));
    assert!(stdout.contains("modules=1\n"));
    assert!(stdout.contains("assetManifest=none\n"));
    assert_eq!(stdout.lines().count(), 9, "{stdout}");
    assert!(!stdout.contains("GREETING"));
    assert!(!stdout.contains("hello"));
    assert!(!stdout.contains("local-secret-ref"));
}

#[test]
fn cli_artifact_verify_json_is_parseable_digest_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);

    let output = cli(&["artifact", "verify", "--json", out.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["format"], ARTIFACT_FORMAT);
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["artifactDigest"], report.artifact_digest);
    assert_eq!(json["bundle"]["digest"], report.bundle_digest);
    assert_eq!(json["worker"]["name"], "artifact-test");
    assert_eq!(json["modules"]["moduleCount"], 1);
    assert_eq!(json["deployment"]["varCount"], 1);
    assert_eq!(json["deployment"]["secretBindingCount"], 1);
    assert_eq!(json["deployment"]["resourceBindingCount"], 0);
    assert_eq!(json["assets"], Value::Null);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("hello"));
    assert!(!stdout.contains("GREETING"));
    assert!(!stdout.contains("local-secret-ref"));
}

#[test]
fn cli_artifact_verify_json_summarizes_assets_without_paths_or_binding_names() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    fs::create_dir_all(worker.join("public/img")).unwrap();
    fs::write(
        worker.join("of.toml"),
        r#"name = "assets-artifact"
mainModule = "index.js"
compatibilityDate = "2026-01-01"

[assets]
dir = "public"
binding = "SITE"
assetsFirst = true
runWorkerFirst = ["/api/*"]
"#,
    )
    .unwrap();
    fs::write(
        worker.join("index.js"),
        "export default {}
",
    )
    .unwrap();
    fs::write(
        worker.join("public/index.html"),
        "<h1>hi</h1>
",
    )
    .unwrap();
    fs::write(worker.join("public/a.txt"), b"same").unwrap();
    fs::write(worker.join("public/img/b.txt"), b"same").unwrap();
    let out = tmp.path().join("artifact");
    build(&worker, &out);

    let output = cli(&["artifact", "verify", out.to_str().unwrap(), "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["deployment"]["resourceBindingCount"], 1);
    assert_eq!(json["deployment"]["assetsRouting"], "ASSETS_FIRST");
    assert_eq!(json["deployment"]["assetsRunWorkerFirstRuleCount"], 1);
    assert_eq!(json["assets"]["fileCount"], 3);
    assert_eq!(json["assets"]["objectCount"], 2);
    assert_eq!(json["assets"]["objectBytes"], 16);
    assert!(json["assets"]["manifestSha256"].as_str().unwrap().len() == 64);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("SITE"));
    assert!(!stdout.contains("index.html"));
    assert!(!stdout.contains("/api/*"));
}

#[test]
fn cli_artifact_verify_rejects_tampered_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    let report = build(&worker, &out);

    let manifest_path = out.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let mut replacement = report.artifact_digest.clone();
    let first = if replacement.starts_with('0') {
        '1'
    } else {
        '0'
    };
    replacement.replace_range(..1, &first.to_string());
    fs::write(
        &manifest_path,
        raw.replace(&report.artifact_digest, &replacement),
    )
    .unwrap();

    let output = cli(&["artifact", "verify", out.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("artifact digest mismatch"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!stderr.contains("hello"));
    assert!(!stderr.contains("local-secret-ref"));
}

#[test]
fn cli_artifact_verify_rejects_extra_symlinked_and_missing_files() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let good = tmp.path().join("good");
    let report = build(&worker, &good);

    let extra = tmp.path().join("extra");
    copy_dir(&good, &extra);
    fs::write(extra.join("unexpected"), b"x").unwrap();
    let output = cli(&["artifact", "verify", extra.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("artifact"));

    let linked = tmp.path().join("linked");
    copy_dir(&good, &linked);
    let bundle = linked.join(format!("bundle/{}", report.bundle_digest));
    fs::remove_file(&bundle).unwrap();
    std::os::unix::fs::symlink(
        good.join(format!("bundle/{}", report.bundle_digest)),
        &bundle,
    )
    .unwrap();
    let output = cli(&["artifact", "verify", linked.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("symlink"));

    let control = tmp.path().join("control");
    copy_dir(&good, &control);
    std::os::unix::fs::symlink(
        good.join(format!("bundle/{}", report.bundle_digest)),
        control.join("bad\nname"),
    )
    .unwrap();
    let output = cli(&["artifact", "verify", control.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("bad\\nname"), "{stderr}");

    let missing = tmp.path().join("missing");
    copy_dir(&good, &missing);
    fs::remove_file(missing.join(format!("bundle/{}", report.bundle_digest))).unwrap();
    let output = cli(&["artifact", "verify", missing.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("artifact"));
}

#[test]
fn cli_artifact_verify_rejects_invalid_args() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = tmp.path().join("worker");
    write_native_worker(&worker);
    let out = tmp.path().join("artifact");
    build(&worker, &out);
    let dir = out.to_str().unwrap();

    for args in [
        vec!["artifact"],
        vec!["artifact", "verify"],
        vec!["artifact", "verify", "--bogus", dir],
        vec!["artifact", "verify", "--json=true", dir],
        vec!["artifact", "verify", "--json", "--json", dir],
        vec!["artifact", "verify", dir, "extra"],
    ] {
        let output = cli(&args);
        assert!(
            !output.status.success(),
            "args unexpectedly accepted: {args:?}"
        );
        assert!(output.stdout.is_empty(), "args {args:?} wrote stdout");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("of artifact verify"),
            "args {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn cli_artifact_rejects_unknown_subcommand() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_str().unwrap();
    let output = cli(&["artifact", "inspect", dir]);
    assert!(!output.status.success(), "unknown subcommand accepted");
    assert!(output.stdout.is_empty(), "unknown subcommand wrote stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown artifact subcommand 'inspect'") && stderr.contains("verify"),
        "{stderr}"
    );
}
