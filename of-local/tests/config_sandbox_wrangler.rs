//! Node-mode behavior for executable `wrangler.config.ts` / `.js` configs:
//! explicit Node evaluation keeps working, and every Node evaluation emits
//! the unsandboxed-execution warning naming the config file. Worker-sandbox
//! isolation for this format is covered by `config_sandbox.rs`.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct Fixture {
    root: tempfile::TempDir,
    project: PathBuf,
    loader: PathBuf,
    node_wrapper: PathBuf,
    bundler: PathBuf,
    loader_calls: PathBuf,
}

fn fixture_without_build_script(config_file: &str) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("src.js"), "export default {}\n").unwrap();
    std::fs::write(
        project.join(config_file),
        "export default { name: \"w\", main: \"./src.js\", compatibility_date: \"2025-01-01\" };\n",
    )
    .unwrap();

    let loader_calls = root.path().join("node-config-loader-calls");
    let loader_calls_js =
        serde_json::to_string(&loader_calls.to_string_lossy().into_owned()).unwrap();
    let loader = root.path().join("record-node-config-loader.mjs");
    std::fs::write(
        &loader,
        format!(
            "import {{ appendFileSync }} from \"node:fs\";\n\
             appendFileSync({loader_calls_js}, \"called\\n\");\n\
             process.stdout.write(JSON.stringify({{ raw: {{ name: \"w\", main: \"./src.js\", compatibility_date: \"2025-01-01\" }} }}) + \"\\n\");\n"
        ),
    )
    .unwrap();
    assert!(loader.is_file(), "test double loader missing");

    // Wrap Node so a test can prove the Node loader path ran when it should.
    let node_wrapper = root.path().join("record-node");
    std::fs::write(&node_wrapper, "#!/bin/sh\nexec node \"$@\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Validation normally shells out to the real bundler. That is outside
    // this regression's scope, so these tests use a protocol-shaped double
    // which consumes the spec and returns the minimal entry module.
    let bundler = root.path().join("record-bundler");
    std::fs::write(
        &bundler,
        r#"#!/bin/sh
cat >/dev/null
printf '%s\n' '{"ok":{"main_source":"export default {}","chunks":[],"externals":[]}}'
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bundler, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    Fixture {
        root,
        project,
        loader,
        node_wrapper,
        bundler,
        loader_calls,
    }
}

fn run_of(fixture: &Fixture, args: &[String]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_of"))
        .args(args)
        .current_dir(fixture.root.path())
        .env("OF_WRANGLER_CONFIG_LOADER", &fixture.loader)
        .env("OF_BUNDLER", &fixture.bundler)
        .env("OF_NODE_BIN", &fixture.node_wrapper)
        .env("HOME", fixture.root.path())
        .env_remove("OF_PROFILE")
        .output()
        .expect("spawn of")
}

fn token_file(dir: &Path) -> PathBuf {
    let token = dir.join("deploy-token");
    std::fs::write(&token, "a".repeat(64)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    token
}

fn mock_deploy_target() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            seen.fetch_add(1, Ordering::Relaxed);
            let body = br#"{"versionId":"mock"}"#;
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(body);
        }
    });
    (url, hits)
}

fn node_supports_programmatic_configs() -> bool {
    let version = std::process::Command::new("node")
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok());
    version
        .as_deref()
        .map(|v| {
            let mut parts = v.trim().trim_start_matches('v').split('.');
            let major = parts
                .next()
                .and_then(|p| p.parse::<u32>().ok())
                .unwrap_or(0);
            let minor = parts
                .next()
                .and_then(|p| p.parse::<u32>().ok())
                .unwrap_or(0);
            major > 22 || (major == 22 && minor >= 6)
        })
        .unwrap_or(false)
}

fn assert_node_warning(stderr: &str, config_file: &str) {
    assert!(
        stderr.contains("warning:"),
        "missing executable-config warning: {stderr}"
    );
    assert!(
        stderr.contains(config_file),
        "warning does not name {config_file}: {stderr}"
    );
    assert!(
        stderr.contains("executable configuration"),
        "warning does not say the config is executable: {stderr}"
    );
    assert!(
        stderr.contains("files and network"),
        "warning does not mention files and network access: {stderr}"
    );
    assert!(
        stderr.contains("invoking user"),
        "warning does not mention the invoking user's privileges: {stderr}"
    );
    assert!(
        stderr.contains("--config-sandbox=worker"),
        "warning does not point at the sandboxed mode: {stderr}"
    );
}

fn assert_node_mode_invokes_loader(
    fixture: &Fixture,
    args: &[String],
    command: &str,
    config_file: &str,
) {
    let out = run_of(fixture, args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{command} failed in explicit Node mode:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        fixture.loader_calls.exists(),
        "{command} did not evaluate the programmatic config in explicit Node mode"
    );
    assert_node_warning(&stderr, config_file);
}

#[test]
fn explicit_node_mode_still_evaluates_wrangler_programmatic_configs() {
    if !node_supports_programmatic_configs() {
        eprintln!("skipping explicit Node control: node is unavailable or too old");
        return;
    }
    for config_file in ["wrangler.config.ts", "wrangler.config.js"] {
        // No project build hook here: the marker can only come from the
        // command's real configuration load, not the vite output probe.
        let check_fixture = fixture_without_build_script(config_file);
        assert_node_mode_invokes_loader(
            &check_fixture,
            &[
                "check".to_string(),
                "--config-sandbox=node".to_string(),
                check_fixture.project.to_string_lossy().into_owned(),
            ],
            "check",
            config_file,
        );

        let build_fixture = fixture_without_build_script(config_file);
        assert_node_mode_invokes_loader(
            &build_fixture,
            &[
                "build".to_string(),
                "--config-sandbox=node".to_string(),
                build_fixture.project.to_string_lossy().into_owned(),
            ],
            "build",
            config_file,
        );

        let deploy_fixture = fixture_without_build_script(config_file);
        let token = token_file(deploy_fixture.root.path());
        let (url, hits) = mock_deploy_target();
        assert_node_mode_invokes_loader(
            &deploy_fixture,
            &[
                "deploy".to_string(),
                "--url".to_string(),
                url,
                "--token-file".to_string(),
                token.to_string_lossy().into_owned(),
                "--dry-run".to_string(),
                "--config-sandbox=node".to_string(),
                deploy_fixture.project.to_string_lossy().into_owned(),
            ],
            "deploy",
            config_file,
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "deploy --dry-run unexpectedly reached the mock target"
        );
    }
}

#[test]
fn node_mode_warning_is_emitted_for_cloudflare_programmatic_configs() {
    if !node_supports_programmatic_configs() {
        eprintln!("skipping cloudflare warning test: node is unavailable or too old");
        return;
    }
    let fixture = fixture_without_build_script("cloudflare.config.ts");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_of"))
        .args([
            "check",
            "--config-sandbox=node",
            fixture.project.to_string_lossy().as_ref(),
        ])
        .current_dir(fixture.root.path())
        .env("OF_CF_CONFIG_LOADER", &fixture.loader)
        .env("OF_BUNDLER", &fixture.bundler)
        .env("OF_NODE_BIN", &fixture.node_wrapper)
        .env("HOME", fixture.root.path())
        .env_remove("OF_PROFILE")
        .env_remove("OF_WRANGLER_CONFIG_LOADER")
        .output()
        .expect("spawn of");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "cloudflare config check failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_node_warning(&stderr, "cloudflare.config.ts");
}

#[test]
fn embedded_loader_works_when_tmpdir_is_relative() {
    if !node_supports_programmatic_configs() {
        eprintln!("skipping relative TMPDIR embedded-loader test: node is unavailable or too old");
        return;
    }
    let fixture = fixture_without_build_script("wrangler.config.ts");
    let cwd = fixture.root.path().join("cwd");
    std::fs::create_dir(&cwd).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_of"))
        .arg("check")
        .arg("--config-sandbox=node")
        .arg(&fixture.project)
        .current_dir(&cwd)
        .env("TMPDIR", "relative-cache")
        .env("OF_BUNDLER", &fixture.bundler)
        .env("HOME", fixture.root.path())
        .env_remove("OF_PROFILE")
        .env_remove("OF_WRANGLER_CONFIG_LOADER")
        .env_remove("OF_NODE_BIN")
        .output()
        .expect("spawn of");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "embedded loader must remain absolute when TMPDIR is relative:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        cwd.join("relative-cache").is_dir(),
        "the relative TMPDIR cache was not created below the invocation directory"
    );
    assert_node_warning(&stderr, "wrangler.config.ts");
}
