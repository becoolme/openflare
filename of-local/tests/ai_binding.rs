//! Regression: a Worker that declares `[ai]` (Workers AI) checks, builds
//! and deploys — the binding normalizes into the pack shape and the
//! control-plane deploy payload, never a hard
//! `[OF_CONFIG_UNSUPPORTED_FIELD] ai` error and never a skip warning.

use std::path::Path;
use std::process::{Command, Output};

const JSONC: &str = r#"{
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

fn assert_ai_deploys(what: &str, out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!stderr.contains("not supported"), "{what}: {stderr}");
    assert!(
        !stderr.contains("env.AI (Workers AI)"),
        "{what}: ai must not be skip-warned any more: {stderr}"
    );
}

#[test]
fn ai_binding_normalizes_into_pack_shape() {
    for (file, body) in [("wrangler.jsonc", JSONC), ("wrangler.toml", TOML)] {
        let dir = project(file, body);
        let g = of_local::worker_pkg::gather_dir(dir.path())
            .unwrap_or_else(|e| panic!("{file}: gather failed: {e}"));
        let s = of_local::worker_pkg::summarize(&g, &Default::default()).unwrap();
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains("KV"), "{file}: {text}");
        assert!(text.contains("AI"), "{file}: {text}");
    }
}

#[test]
fn ai_binding_accepts_and_ignores_remote() {
    let dir = project(
        "wrangler.toml",
        "name = \"ai-app\"\nmain = \"src/index.js\"\ncompatibility_date = \"2024-09-23\"\n\n[ai]\nbinding = \"AI\"\nremote = true\n",
    );
    let out = of(dir.path(), &["check"]);
    assert_ai_deploys("wrangler.toml remote=true: of check", &out);

    let dir = project(
        "wrangler.toml",
        "name = \"ai-app\"\nmain = \"src/index.js\"\ncompatibility_date = \"2024-09-23\"\n\n[ai]\nbinding = \"AI\"\nremote = \"yes\"\n",
    );
    let out = of(dir.path(), &["check"]);
    assert!(
        !out.status.success(),
        "non-boolean remote must fail: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ai_binding_unknown_key_is_unsupported() {
    let dir = project(
        "wrangler.toml",
        "name = \"ai-app\"\nmain = \"src/index.js\"\ncompatibility_date = \"2024-09-23\"\n\n[ai]\nbinding = \"AI\"\nupstream = \"openrouter\"\n",
    );
    let out = of(dir.path(), &["check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("ai.upstream"),
        "unknown key must fail typed: {stderr}"
    );
}

#[test]
fn ai_binding_flows_through_check_build_and_deploy() {
    for (file, body) in [("wrangler.jsonc", JSONC), ("wrangler.toml", TOML)] {
        let dir = project(file, body);
        let p = dir.path();

        let out = of(p, &["check"]);
        assert_ai_deploys(&format!("{file}: of check"), &out);
        assert!(String::from_utf8_lossy(&out.stdout).contains("ai-app is ready to deploy"));

        assert_ai_deploys(
            &format!("{file}: of check --json"),
            &of(p, &["check", "--json"]),
        );
        assert_ai_deploys(&format!("{file}: of build ."), &of(p, &["build", "."]));
        assert_ai_deploys(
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
        assert_ai_deploys(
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
