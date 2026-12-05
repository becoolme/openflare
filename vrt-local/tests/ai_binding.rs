//! Regression: a Worker that declares `ai` (Workers AI) must still check,
//! build and deploy — the binding is dropped with one warning, never a
//! hard `[VRT_CONFIG_UNSUPPORTED_FIELD] ai` error.

use std::path::Path;
use std::process::{Command, Output};

const JSONC: &str = r#"{
  // Workers AI is not available on OpenFlare
  "name": "ai-app",
  "main": "src/index.js",
  "compatibility_date": "2024-09-23",
  "ai": { "binding": "AI" },
  "kv_namespaces": [{ "binding": "KV", "id": "kv1" }]
}"#;

const TOML: &str = r#"name = "ai-app"
main = "src/index.js"
compatibility_date = "2024-09-23"

[ai]
binding = "AI"

[[kv_namespaces]]
binding = "KV"
id = "kv1"
"#;

fn project(config_name: &str, body: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/index.js"),
        "export default { fetch() { return new Response('ok') } }\n",
    )
    .unwrap();
    std::fs::write(dir.path().join(config_name), body).unwrap();
    dir
}

fn of(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_of"))
        .current_dir(cwd)
        .args(args)
        .env("HOME", cwd) // no real profile leaks in
        .env_remove("OF_PROFILE")
        .output()
        .unwrap()
}

fn assert_ai_skipped(what: &str, out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!stderr.contains("not supported"), "{what}: {stderr}");
    assert_eq!(
        stderr.matches("env.AI (Workers AI)").count(),
        1,
        "{what} should warn about env.AI exactly once: {stderr}"
    );
}

#[test]
fn ai_binding_is_skipped_by_gather() {
    for (file, body) in [("wrangler.jsonc", JSONC), ("wrangler.toml", TOML)] {
        let dir = project(file, body);
        let g = vrt_local::worker_pkg::gather_dir(dir.path())
            .unwrap_or_else(|e| panic!("{file}: gather failed: {e}"));
        let s = vrt_local::worker_pkg::summarize(&g, &Default::default()).unwrap();
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains("KV"), "{file}: {text}");
        assert!(
            !text.contains("\"AI\"") && !text.contains("ai:AI"),
            "{file}: {text}"
        );
    }
}

#[test]
fn ai_binding_does_not_block_check_build_or_deploy() {
    for (file, body) in [("wrangler.jsonc", JSONC), ("wrangler.toml", TOML)] {
        let dir = project(file, body);
        let p = dir.path();

        let out = of(p, &["check"]);
        assert_ai_skipped(&format!("{file}: of check"), &out);
        assert!(String::from_utf8_lossy(&out.stdout).contains("ai-app is ready to deploy"));

        assert_ai_skipped(
            &format!("{file}: of check --json"),
            &of(p, &["check", "--json"]),
        );
        assert_ai_skipped(&format!("{file}: of build ."), &of(p, &["build", "."]));
        assert_ai_skipped(
            &format!("{file}: of deploy --root --dry-run"),
            &of(
                p,
                &["deploy", "--root", "/nonexistent-of-root", "--dry-run", "."],
            ),
        );
        std::fs::write(p.join("token"), "x".repeat(40)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p.join("token"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert_ai_skipped(
            &format!("{file}: of deploy (plane) --dry-run"),
            &of(
                p,
                &[
                    "deploy",
                    "--site",
                    "https://plane.example.test",
                    "--token-file",
                    "token",
                    "--cell",
                    "c1",
                    "--team",
                    "t1",
                    "--dry-run",
                    ".",
                ],
            ),
        );
    }
}
