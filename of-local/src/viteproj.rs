//! `@cloudflare/vite-plugin` project orchestration for `of dev`.
//!
//! Framework templates (react/astro/remix/react-router …) develop
//! through the vite plugin rather than `wrangler dev`: their
//! `wrangler.json` carries no `assets.directory` — the plugin injects
//! it at runtime — so a plain boot cannot resolve the assets. The
//! plugin's `vite build` output, however, is self-describing:
//!
//! ```text
//! dist/<worker_name>/wrangler.json   fully-resolved config
//! dist/<worker_name>/index.js        pre-bundled worker (no_bundle)
//! dist/client/                       static assets
//! ```
//!
//! `of dev` therefore does not reimplement the plugin's runtime; it
//! orchestrates the build and consumes the emitted config. v1 builds
//! once at boot — source edits require a restart (no HMR, no
//! rebuild-on-change yet).

use crate::LocalError;
use std::path::{Path, PathBuf};

/// Detect a vite-plugin project: a vite config plus the plugin in
/// `package.json` dependencies/devDependencies. Both must hold —
/// plenty of workers use vite for a frontend without the plugin.
pub fn detect(project_dir: &Path) -> bool {
    let has_vite_config = [
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mts",
        "vite.config.mjs",
    ]
    .iter()
    .any(|c| project_dir.join(c).exists());
    if !has_vite_config {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(project_dir.join("package.json")) else {
        return false;
    };
    let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    ["dependencies", "devDependencies"].iter().any(|section| {
        pkg.get(section)
            .and_then(|d| d.as_object())
            .is_some_and(|d| d.contains_key("@cloudflare/vite-plugin"))
    })
}

/// If `project_dir` is a vite-plugin project, run the build and return
/// the directory holding the emitted `wrangler.json`
/// (`dist/<worker_name>/`). Non-vite projects return `None` and the
/// caller proceeds unchanged.
pub fn prepare(project_dir: &Path) -> Result<Option<PathBuf>, LocalError> {
    if !detect(project_dir) {
        return Ok(None);
    }
    run_build(project_dir)?;
    locate_emitted_config(project_dir)
}

/// `<root>/{dist,build}/*/wrangler.json` — exactly one emitted worker
/// config must exist across the candidate output roots (`dist` for
/// plain vite builds, `build` for react-router). Zero means the build
/// shape was unexpected, multiple is a multi-worker project this
/// orchestration does not cover yet.
fn locate_emitted_config(project_dir: &Path) -> Result<Option<PathBuf>, LocalError> {
    let mut found: Vec<PathBuf> = Vec::new();
    for candidate in ["dist", "build"] {
        let root = project_dir.join(candidate);
        if let Ok(entries) = std::fs::read_dir(&root) {
            for e in entries.flatten() {
                if e.path().join("wrangler.json").is_file() {
                    found.push(e.path());
                }
            }
        }
    }
    found.sort();
    match found.len() {
        0 => Err(LocalError::Op(
            "dev",
            "vite build produced no {dist,build}/<worker>/wrangler.json — is @cloudflare/vite-plugin current?".into(),
        )),
        1 => {
            let worker_dir = found.into_iter().next().unwrap();
            let out_root = worker_dir.parent().unwrap().to_path_buf();
            hoist_emitted_config(&out_root, &worker_dir)?;
            Ok(Some(out_root))
        }
        _ => Err(LocalError::Op(
            "dev",
            "multi-worker vite output is not supported by of dev yet".into(),
        )),
    }
}

/// Consume the emitted `dist/<worker>/wrangler.json` and write a
/// hoisted `dist/wrangler.json` the strict translation layer accepts.
/// Two normalizations happen here — in the vite layer, not in
/// translation — because they are properties of machine-generated
/// output, not of hand-written configs:
///
/// 1. **Boilerplate stripping.** The plugin dumps the full config
///    schema into the emitted file, including empty arrays for every
///    product family (`"agent_memory":[]`, `"logfwdr":{"bindings":[]}`)
///    and unconditional python packaging keys. Translation deliberately
///    fails closed on unsupported families even when empty — that
///    strictness is for hand-written configs, where an unsupported key
///    signals user intent. Here the keys are unconditional boilerplate,
///    so recursively-empty collections and python packaging keys are
///    dropped. Non-empty (user-declared) values are never touched.
///
/// 2. **Path rebasing.** The vite output layout makes assets a SIBLING
///    of the worker bundle (`assets.directory = "../client"`), which
///    violates the packer's confinement invariant (assets must live
///    inside the worker directory). Hoisting the config up one level
///    into `dist/` — with `main` rebased to `<worker>/<main>` and
///    `assets.directory` rebased likewise (`../client` → `client`) —
///    confines everything under one root without copying a byte.
///
/// The emitted file is regenerated on every build, so deriving from it
/// is safe; the original is left untouched for debugging.
fn hoist_emitted_config(dist: &Path, worker_dir: &Path) -> Result<(), LocalError> {
    let config_path = worker_dir.join("wrangler.json");
    let raw = std::fs::read_to_string(&config_path)
        .map_err(|e| LocalError::Op("dev", format!("read emitted wrangler.json: {e}")))?;
    let mut doc: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&raw)
        .map_err(|_| LocalError::Op("dev", "emitted wrangler.json is not valid json".into()))?;

    fn declares_nothing(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Array(a) => a.iter().all(declares_nothing),
            serde_json::Value::Object(o) => o.values().all(declares_nothing),
            _ => false,
        }
    }

    let vacuous: Vec<String> = doc
        .iter()
        .filter(|(_, v)| declares_nothing(v))
        .map(|(k, _)| k.clone())
        .collect();
    for k in vacuous {
        doc.remove(&k);
    }
    // Python packaging detail the plugin emits unconditionally;
    // meaningless without a python worker (itself unsupported here).
    doc.remove("python_modules");

    // The worker directory's name under dist/ — path rebasing is
    // expressed relative to it.
    let worker_name = worker_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| LocalError::Op("dev", "emitted worker dir has no name".into()))?;

    /// Lexically resolve `rel` (config-relative to `dist/<worker>/`)
    /// and re-express it relative to `dist/`. `None` when the result
    /// escapes `dist/` — the assets would live outside the pack root.
    fn rebase(worker_name: &str, rel: &str) -> Option<String> {
        let mut stack: Vec<&str> = vec![worker_name];
        for comp in rel.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    stack.pop()?;
                }
                c => stack.push(c),
            }
        }
        Some(stack.join("/"))
    }

    if let Some(main) = doc.get("main").and_then(|m| m.as_str()) {
        let rebased = rebase(&worker_name, main)
            .ok_or_else(|| LocalError::Op("dev", format!("emitted main {main:?} escapes dist/")))?;
        doc.insert("main".into(), serde_json::Value::from(rebased));
    }
    if let Some(assets) = doc.get_mut("assets").and_then(|a| a.as_object_mut()) {
        if let Some(dir) = assets.get("directory").and_then(|d| d.as_str()) {
            let rebased = rebase(&worker_name, dir).ok_or_else(|| {
                LocalError::Op(
                    "dev",
                    format!("emitted assets.directory {dir:?} escapes dist/ — non-standard vite output layout"),
                )
            })?;
            assets.insert("directory".into(), serde_json::Value::from(rebased));
        }
    }

    // Framework builds mirror client assets into the server output
    // (react-router's `server/assets/*.svg,css`) next to real lazy
    // chunks. Wrangler's no_bundle module collection only gathers
    // files matching rule globs and silently skips the rest; the
    // strict packer instead types every file it scans and rejects the
    // untypable. Nothing in pre-bundled output imports these mirrors
    // as modules — imports were resolved at build time — so a trailing
    // catch-all `Data` rule types the strays as inert binary modules:
    // they upload but are never referenced. Emitted rules keep
    // precedence (first match wins), so real `.js` chunks still type
    // as ESModule.
    if let Some(rules) = doc.get("rules").and_then(|r| r.as_array()) {
        let mut rules = rules.clone();
        rules.push(serde_json::json!({"type": "Data", "globs": ["**/*"]}));
        doc.insert("rules".into(), serde_json::Value::Array(rules));
    }

    let out = serde_json::to_string(&serde_json::Value::Object(doc))
        .map_err(|_| LocalError::Op("dev", "re-encode emitted wrangler.json".into()))?;
    std::fs::write(dist.join("wrangler.json"), out)
        .map_err(|e| LocalError::Op("dev", format!("write hoisted wrangler.json: {e}")))?;
    Ok(())
}

/// Run the project's own build script (`npm run build`). The script is
/// canonical — framework CLIs (react-router, astro, next) wrap the
/// underlying bundler with required extra steps. Shared by vite-plugin
/// orchestration and the build-output retry path.
pub fn run_build(project_dir: &Path) -> Result<(), LocalError> {
    let pm = package_manager(project_dir);
    let out = std::process::Command::new(pm)
        .arg("run")
        .arg("build")
        .arg("--silent")
        .current_dir(project_dir)
        .output()
        .map_err(|e| LocalError::Op("build", format!("cannot run {pm}: {e}")))?;
    if !out.status.success() {
        let tail = String::from_utf8_lossy(&out.stderr);
        let tail = tail.lines().last().unwrap_or("build failed");
        return Err(LocalError::Op(
            "build",
            format!(
                "project build failed ({pm} run build): {}",
                &tail[..tail.len().min(200)]
            ),
        ));
    }
    Ok(())
}

/// The package manager the project uses, detected from its lockfile.
/// `npm` is the fallback — including the no-lockfile case, where any
/// pm would do. All four accept `<pm> run build`.
pub fn package_manager(project_dir: &Path) -> &'static str {
    if project_dir.join("pnpm-lock.yaml").exists() {
        "pnpm"
    } else if project_dir.join("yarn.lock").exists() {
        "yarn"
    } else if project_dir.join("bun.lock").exists() || project_dir.join("bun.lockb").exists() {
        "bun"
    } else {
        "npm"
    }
}

/// `package.json` declares a `build` script.
pub fn has_build_script(project_dir: &Path) -> bool {
    std::fs::read_to_string(project_dir.join("package.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|pkg| pkg.get("scripts")?.get("build").map(|_| ()))
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_requires_both_plugin_dep_and_vite_config() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!detect(dir.path()));
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"devDependencies":{"@cloudflare/vite-plugin":"^1"}}"#,
        )
        .unwrap();
        assert!(!detect(dir.path()), "no vite.config yet");
        std::fs::write(dir.path().join("vite.config.ts"), "export default {}").unwrap();
        assert!(detect(dir.path()));
    }

    #[test]
    fn detect_ignores_plain_vite_frontend() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vite.config.ts"), "export default {}").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"devDependencies":{"vite":"^6"}}"#,
        )
        .unwrap();
        assert!(!detect(dir.path()));
    }

    #[test]
    fn locate_single_emitted_worker_config() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("dist/my_worker");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("wrangler.json"), "{}").unwrap();
        let got = locate_emitted_config(dir.path()).unwrap();
        assert_eq!(got, Some(dir.path().join("dist")));
    }

    #[test]
    fn hoist_rebases_paths_and_strips_boilerplate() {
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        let worker = dist.join("my_worker");
        std::fs::create_dir_all(&worker).unwrap();
        std::fs::write(
            worker.join("wrangler.json"),
            r#"{
                "name": "my-worker",
                "main": "index.js",
                "assets": {"directory": "../client", "binding": "ASSETS"},
                "agent_memory": [],
                "logfwdr": {"bindings": []},
                "python_modules": {"exclude": ["**/*.pyc"]},
                "kv_namespaces": [{"binding": "KV", "id": "abc"}]
            }"#,
        )
        .unwrap();
        hoist_emitted_config(&dist, &worker).unwrap();
        let hoisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dist.join("wrangler.json")).unwrap())
                .unwrap();
        assert_eq!(hoisted["main"], "my_worker/index.js");
        assert_eq!(hoisted["assets"]["directory"], "client");
        assert_eq!(hoisted["assets"]["binding"], "ASSETS");
        assert!(hoisted.get("agent_memory").is_none());
        assert!(hoisted.get("logfwdr").is_none());
        assert!(hoisted.get("python_modules").is_none());
        assert!(
            hoisted["kv_namespaces"]
                .as_array()
                .is_some_and(|a| a.len() == 1),
            "non-empty user-declared bindings are preserved"
        );
    }
}
