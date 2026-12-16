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

/// Conventional top-level directories framework adapters build into.
pub const OUTPUT_DIRS: &[&str] = &["dist", "build", "out", ".output", ".open-next"];

/// Largest `main` source scanned for build-output imports — a shim is
/// a few lines; anything this big is a bundle, not a shim.
const SHIM_SCAN_MAX: u64 = 256 * 1024;

/// The top-level build-output directory a framework-adapter project's
/// deploy input comes from, if any:
///
/// * `main` itself lives there (opennext `.open-next/worker.js`, astro
///   `dist/_worker.js/index.js`), or
/// * `main` is a source shim importing from there (remix
///   `server.ts` → `import * as build from "./build/server"`).
///
/// Structural only — whether the output currently exists is
/// [`build_output_missing`]'s question.
pub fn build_output_dir(project_dir: &Path, main_module: &str) -> Option<String> {
    let main_module = main_module.strip_prefix("./").unwrap_or(main_module);
    let top = main_module.split('/').next().unwrap_or("");
    if main_module.contains('/') && OUTPUT_DIRS.contains(&top) {
        return Some(top.to_string());
    }
    shim_output_imports(project_dir, main_module)
        .into_iter()
        .next()
        .map(|(dir, _)| dir)
}

/// True when the deploy input is not there yet: `main` is missing, or
/// `main` imports a build-output path that does not resolve. Either
/// way a pack would fail before the project's own build has run.
pub fn build_output_missing(project_dir: &Path, main_module: &str) -> bool {
    let main_module = main_module.strip_prefix("./").unwrap_or(main_module);
    if main_module == crate::worker_pkg::ASSETS_ONLY_MAIN {
        return false;
    }
    if !project_dir.join(main_module).is_file() {
        return true;
    }
    shim_output_imports(project_dir, main_module)
        .iter()
        .any(|(_, target)| !resolves(target))
}

/// Shared by `of dev` boot and `of check`/`build`/`deploy`: when the
/// project has a build script and its deploy input is missing (fresh
/// checkout of an opennext/astro/remix project), run the build once so
/// the pack sees real output — what `wrangler deploy` users get from
/// their framework's deploy script. Returns true when a build ran.
pub fn build_if_output_missing(
    project_dir: &Path,
    main_module: &str,
    who: &str,
) -> Result<bool, LocalError> {
    if !has_build_script(project_dir) || !build_output_missing(project_dir, main_module) {
        return Ok(false);
    }
    eprintln!(
        "{who}: build output not found — running project build ({} run build)",
        package_manager(project_dir)
    );
    run_build(project_dir)?;
    Ok(true)
}

/// [`build_if_output_missing`] for a worker dir whose meta is not loaded
/// yet (`of check`/`build`/`deploy`). A config that does not load is
/// left for the real pack to report — this only ever adds a build.
pub fn build_if_output_missing_for(
    project_dir: &Path,
    env_name: Option<&str>,
    sandbox: crate::project_cfg::ConfigSandbox,
    who: &str,
) -> Result<bool, LocalError> {
    if !has_build_script(project_dir) {
        return Ok(false);
    }
    let Ok((meta, _)) = crate::project_cfg::load_worker_meta_for_env_preview_sandbox(
        project_dir,
        env_name,
        false,
        sandbox,
    ) else {
        return Ok(false);
    };
    build_if_output_missing(project_dir, &meta.main_module, who)
}

/// Relative imports in the `main` source that land in a conventional
/// output dir: `(output dir, resolved target path)` pairs.
fn shim_output_imports(project_dir: &Path, main_module: &str) -> Vec<(String, PathBuf)> {
    let main = project_dir.join(main_module);
    let small = std::fs::metadata(&main).is_ok_and(|m| m.is_file() && m.len() <= SHIM_SCAN_MAX);
    if !small {
        return Vec::new();
    }
    let Ok(src) = std::fs::read_to_string(&main) else {
        return Vec::new();
    };
    let main_dir = Path::new(main_module).parent().unwrap_or(Path::new(""));
    let mut out = Vec::new();
    for spec in relative_import_specifiers(&src) {
        let Some(rel) = normalize_rel(&main_dir.join(&spec)) else {
            continue;
        };
        let Some(first) = rel.components().next() else {
            continue;
        };
        let first = first.as_os_str().to_string_lossy().into_owned();
        if rel.components().count() > 1 && OUTPUT_DIRS.contains(&first.as_str()) {
            out.push((first, project_dir.join(&rel)));
        }
    }
    out
}

/// `./x` / `../x` specifiers of static imports, re-exports, dynamic
/// `import()` and `require()` — a lexical scan, enough for shims.
fn relative_import_specifiers(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q != b'"' && q != b'\'' {
            i += 1;
            continue;
        }
        let Some(len) = src[i + 1..].find(q as char) else {
            break;
        };
        let lit = &src[i + 1..i + 1 + len];
        let before = src[..i].trim_end();
        let is_import = before.ends_with("from")
            || before.ends_with("import")
            || before.ends_with("import(")
            || before.ends_with("require(");
        if is_import && (lit.starts_with("./") || lit.starts_with("../")) && !lit.contains('\n') {
            out.push(lit.to_string());
        }
        i += len + 2;
    }
    out
}

/// Lexically normalize a project-relative path; `None` when it escapes
/// the project root.
fn normalize_rel(p: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(s) => out.push(s),
            _ => return None,
        }
    }
    Some(out)
}

/// Bundler-style resolution of an extensionless import target.
fn resolves(target: &Path) -> bool {
    if target.is_file() {
        return true;
    }
    const EXTS: &[&str] = &["js", "mjs", "cjs", "ts", "mts", "jsx", "tsx"];
    let with_ext = |base: &Path| {
        EXTS.iter().any(|e| {
            let mut s = base.as_os_str().to_os_string();
            s.push(".");
            s.push(e);
            Path::new(&s).is_file()
        })
    };
    with_ext(target) || (target.is_dir() && with_ext(&target.join("index")))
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

    fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn output_dir_from_main_location() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert_eq!(
            build_output_dir(d, ".open-next/worker.js").as_deref(),
            Some(".open-next")
        );
        assert_eq!(
            build_output_dir(d, "dist/_worker.js/index.js").as_deref(),
            Some("dist")
        );
        assert_eq!(
            build_output_dir(d, "./.open-next/worker.js").as_deref(),
            Some(".open-next")
        );
        assert_eq!(build_output_dir(d, "src/index.ts"), None);
        // A bare file literally named like an output dir is not one.
        assert_eq!(build_output_dir(d, "build"), None);
    }

    #[test]
    fn opennext_missing_main_is_missing_output() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert!(build_output_missing(d, ".open-next/worker.js"));
        write(d, ".open-next/worker.js", "export default {}");
        assert!(!build_output_missing(d, ".open-next/worker.js"));
        assert!(!build_output_missing(
            d,
            crate::worker_pkg::ASSETS_ONLY_MAIN
        ));
    }

    #[test]
    fn remix_shim_import_detected_and_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(
            d,
            "server.ts",
            "import { createRequestHandler } from \"@remix-run/cloudflare\";\n\
             // @ts-ignore\n\
             import * as build from \"./build/server\";\n\
             export default { fetch: createRequestHandler(build) };\n",
        );
        assert_eq!(build_output_dir(d, "server.ts").as_deref(), Some("build"));
        assert!(build_output_missing(d, "server.ts"));
        write(d, "build/server/index.js", "export const x = 1;");
        assert!(
            !build_output_missing(d, "server.ts"),
            "dir/index.js resolves"
        );
    }

    #[test]
    fn shim_scan_handles_nested_main_and_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(
            d,
            "app/worker.mjs",
            "export { default } from '../dist/server.mjs';\nconst m = await import('./local.js');\n",
        );
        assert_eq!(
            build_output_dir(d, "app/worker.mjs").as_deref(),
            Some("dist")
        );
        assert!(build_output_missing(d, "app/worker.mjs"));
        write(d, "dist/server.mjs", "export default {}");
        assert!(!build_output_missing(d, "app/worker.mjs"));
    }

    #[test]
    fn plain_source_worker_is_not_a_build_project() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(
            d,
            "src/index.ts",
            "import { h } from './util';\nconst s = \"./build/x\";\nexport default { fetch() { return new Response(s) } };\n",
        );
        assert_eq!(
            build_output_dir(d, "src/index.ts"),
            None,
            "string literal is not an import"
        );
        assert!(!build_output_missing(d, "src/index.ts"));
        // Escaping the project root is ignored rather than resolved.
        write(d, "w.js", "import x from '../../build/y';");
        assert_eq!(build_output_dir(d, "w.js"), None);
    }

    #[test]
    fn build_skipped_without_build_script() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, "package.json", r#"{"scripts":{"dev":"x"}}"#);
        assert!(!build_if_output_missing(d, ".open-next/worker.js", "of").unwrap());
    }
}
