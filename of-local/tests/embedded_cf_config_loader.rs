//! Standalone-install regression test for the embedded `cloudflare.config.*`
//! Node loader. The `of` binary is copied into a directory containing nothing
//! but the binary, all loader overrides are cleared, and the project carries
//! its own minimal `@cloudflare/config` implementation. The test exercises the
//! same resolution contract a single-file install relies on without depending
//! on a checkout or on the npm dependency tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn node_version() -> Option<(u32, u32)> {
    let out = Command::new("node").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut parts = text.trim().trim_start_matches('v').split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn node_supports_cloudflare_configs() -> bool {
    node_version().is_some_and(|(major, minor)| {
        major >= 24 || (major == 23 && minor >= 6) || (major == 22 && minor >= 18)
    })
}

fn write_project(project: &Path) {
    fs::create_dir_all(project.join("node_modules/@cloudflare/config")).unwrap();
    fs::write(
        project.join("src.js"),
        "export default { fetch() { return new Response(\"ok\"); } }\n",
    )
    .unwrap();
    fs::write(
        project.join("node_modules/@cloudflare/config/package.json"),
        concat!(
            "{\"name\":\"@cloudflare/config\",\"version\":\"0.0.0-test\",\"type\":\"module\",",
            "\"exports\":{\".\":{\"types\":\"./index.d.mts\",\"import\":\"./index.mjs\"}}}\n"
        ),
    )
    .unwrap();
    fs::write(
        project.join("node_modules/@cloudflare/config/index.mjs"),
        r#"import { pathToFileURL } from "node:url";

export function defineConfig(factory) {
  return factory;
}

export function registerConfigHooks() {}

export async function loadAndParseConfig(configPath, options = {}) {
  const mod = await import(pathToFileURL(configPath).href);
  let config = mod.default;
  if (typeof config === "function") config = await config(options);
  return { config, dependencies: [configPath] };
}

export function convertToWranglerConfig(config) {
  if (config.marker !== "embedded-cf-loader-test") {
    throw new Error("the project-local package was not used");
  }
  return {
    name: config.mode === "staging" ? "embedded-cf-smoke" : "embedded-cf-wrong-mode",
    main: config.main,
    compatibility_date: config.compatibilityDate,
    no_bundle: true,
  };
}
"#,
    )
    .unwrap();
    fs::write(
        project.join("cloudflare.config.ts"),
        r#"import { defineConfig } from "@cloudflare/config";

export default defineConfig(({ mode }) => ({
  marker: "embedded-cf-loader-test",
  main: "./src.js",
  compatibilityDate: "2025-01-01",
  mode,
}));
"#,
    )
    .unwrap();
}

fn run_of(binary: &Path, project: &Path, command: &str, home: &Path, tmp: &Path) -> Output {
    let mut cmd = Command::new(binary);
    cmd.args([command, "--env", "staging", "--config-sandbox=node"])
        .arg(project)
        // Start from an empty environment so development overrides cannot
        // leak into the standalone-install exercise. PATH is still required
        // for the config evaluator's `node` lookup.
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").expect("PATH is required to find node"),
        )
        .env("HOME", home)
        .env("OF_CONFIG_HOME", home.join("of-config"))
        // Isolate the embedded-resource cache as well as the user's home.
        // The loader cache file appearing here is what proves the copied
        // binary materialized its own helper instead of resolving one from
        // the checkout that built it.
        .env("TMPDIR", tmp)
        .env("TMP", tmp)
        .env("TEMP", tmp)
        .env_remove("OF_CF_CONFIG_LOADER")
        .env_remove("OF_NODE_BIN")
        .env_remove("OF_PROFILE");
    cmd.output().expect("spawn copied of binary")
}

fn embedded_loader_files(tmp: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(tmp).unwrap() {
        let cache_dir = entry.unwrap().path();
        if !cache_dir.is_dir()
            || !cache_dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("openflare-"))
        {
            continue;
        }
        for entry in fs::read_dir(cache_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("of-cloudflare-config-loader-") && n.ends_with(".mjs")
            }) {
                files.push(path);
            }
        }
    }
    files
}

fn copy_of_binary(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let source = PathBuf::from(env!("CARGO_BIN_EXE_of"));
    let file_name = source.file_name().expect("of binary file name");
    let copied = dir.join(file_name);
    fs::copy(&source, &copied).unwrap();
    copied
}

#[test]
fn copied_binary_loads_cloudflare_config_through_the_embedded_loader() {
    if !node_supports_cloudflare_configs() {
        eprintln!(
            "skipping embedded cloudflare loader test: node is unavailable or lacks TypeScript type stripping"
        );
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let binary = copy_of_binary(&root.path().join("binary"));
    let project = root.path().join("project");
    let home = root.path().join("home");
    let tmp = root.path().join("tmp");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&tmp).unwrap();
    write_project(&project);

    assert_eq!(
        fs::read_dir(binary.parent().unwrap()).unwrap().count(),
        1,
        "the copied binary must be the only file in its install directory"
    );
    for command in ["check", "build"] {
        let out = run_of(&binary, &project, command, &home, &tmp);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "copied of {command} failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("embedded-cf-smoke"),
            "copied of {command} did not evaluate the staging branch:\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("executable configuration"),
            "copied of {command} did not use the Node config-evaluation path:\nstdout: {stdout}\nstderr: {stderr}"
        );

        let loaders = embedded_loader_files(&tmp);
        assert_eq!(
            loaders.len(),
            1,
            "copied of {command} must materialize exactly one embedded cloudflare loader in the isolated temp dir"
        );
        assert_eq!(
            fs::read(&loaders[0]).unwrap(),
            fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/load-cloudflare-config.mjs"),
            )
            .unwrap(),
            "the materialized loader must be byte-exact"
        );
    }
}
