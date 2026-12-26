//! `of` bundling helper: reads one `BundleSpec` JSON object on stdin,
//! runs rolldown on `entry` inside `root`, writes one `BundleOutcome`
//! JSON object on stdout. Lives in its own cargo workspace so
//! rolldown's serde_json feature flags cannot leak into the main
//! workspace — see `of-local/src/bundle_spec.rs` for why.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rolldown::{
    Bundler, BundlerOptions, BundlerTransformOptions, ChunkFilenamesOutputOption, InputItem,
    IsExternal, OutputFormat, Platform, RawMinifyOptions, ResolveOptions, TypeScriptOptions,
};
use rolldown::plugin::{
    HookLoadArgs, HookLoadOutput, HookLoadReturn, HookResolveIdArgs, HookResolveIdOutput,
    HookResolveIdReturn, HookTransformArgs, HookTransformOutput, HookTransformReturn, HookUsage,
    Plugin, PluginContext, SharedLoadPluginContext, SharedTransformPluginContext,
};
use rolldown_common::{ImportKind, ModuleType, Output, ResolvedExternal, SourceMapType};

#[path = "../../of-local/src/bundle_spec.rs"]
mod spec;
#[path = "../../of-local/src/glob.rs"]
mod glob;
#[path = "../../of-local/src/module_path.rs"]
mod module_path;
mod unenv;

use spec::{BundleSpec, BundledSpec, BundleOutcome};

/// Rolldown resolves `input` like an import specifier, so a project-
/// relative entry under a dot-dir (`.output/server/index.mjs`,
/// `.open-next/worker.js`) would read as a bare package name. Anchor
/// relative entries with `./`.
fn entry_import(entry: &str) -> String {
    if Path::new(entry).is_absolute() || entry.starts_with("./") || entry.starts_with("../") {
        entry.to_string()
    } else {
        format!("./{entry}")
    }
}

fn main() {
    let mut input = String::new();
    let outcome = std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())
        .and_then(|_| serde_json::from_str::<BundleSpec>(&input).map_err(|e| e.to_string()))
        .and_then(|spec| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(run(&spec))
        });
    let out = match outcome {
        Ok(ok) => BundleOutcome {
            ok: Some(ok),
            err: None,
        },
        Err(err) => BundleOutcome { ok: None, err: Some(err) },
    };
    let bytes = serde_json::to_vec(&out).unwrap_or_else(|_| {
        br#"{"err":"outcome serialization failed"}"#.to_vec()
    });
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(&bytes);
    let _ = stdout.flush();
}

/// Normalize `p` to a `/`-separated relative path (no `.` segments —
/// the bundle format forbids them). `None` when the path escapes the
/// worker dir.
fn rel_norm(base: &Path, joined: &Path) -> Option<String> {
    let rel = joined.strip_prefix(base).ok().unwrap_or(joined);
    let mut out: Vec<String> = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => out.push(s.to_string_lossy().replace('\\', "/")),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if out.pop().is_none() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(out.join("/"))
}

/// `(specifier → project-rel file)` recorded while marking externals,
/// plus the emitted-specifier → module-name mapping applied after
/// generate. Bare specifiers (`pkg/a.txt`) keep their written name —
/// workerd matches bare specifiers by exact module name.
struct ExtTracker {
    by_spec: Mutex<BTreeMap<String, String>>,
}

impl ExtTracker {
    fn record(&self, spec: &str, rel: String) {
        self.by_spec.lock().unwrap().insert(spec.to_string(), rel);
    }
}

/// Id prefix of the virtual CJS facade a `require(<builtin>)` resolves
/// to. `\0` keeps it out of the file graph (no `dependencies` entry).
const BUILTIN_REQUIRE_PREFIX: &str = "\0of-node-builtin-require:";
/// Virtual module the entry imports first: unenv global injects
/// (`process`, `console`) and side-effect polyfills (`performance`).
const UNENV_PRELUDE_ID: &str = "\0of-unenv-prelude";
/// Id prefix of the CJS facade a `require()` of an unenv `npm/`/`mock/`
/// module resolves to (wrangler `handleUnenvAliasedPackages`).
const UNENV_CJS_PREFIX: &str = "\0of-unenv-cjs:";

/// `node:x` / `cloudflare:x` / (with `nodejs_compat`) bare Node
/// built-in — a runtime-provided module, never a file.
fn is_runtime_builtin(spec: &str, nodejs: bool) -> bool {
    spec.starts_with("node:")
        || spec.starts_with("cloudflare:")
        || (nodejs
            && nodejs_built_in_modules::BUILTINS
                .contains(&spec.split('/').next().unwrap_or(spec)))
}

/// Runtime built-ins, wrangler `nodejs-compat` plugin semantics:
/// `import`/`import()` stay external under their written specifier;
/// a CJS `require(<builtin>)` resolves to a virtual CJS module that
/// static-imports `node:<builtin>` and assigns it to `module.exports`.
/// Without this, rolldown's ESM output routes the call through its
/// `__require` shim, which throws in workerd ("Calling `require` for
/// \"fs\" in an environment that doesn't expose the `require`
/// function") — every CJS dependency touching a Node built-in breaks.
///
/// With nodejs_compat v2 and a compat date, `unenv` additionally routes
/// built-ins workerd lacks at that date to vendored polyfills.
#[derive(Debug)]
struct RuntimeBuiltins {
    nodejs: bool,
    unenv: Option<UnenvCtx>,
}

#[derive(Debug)]
struct UnenvCtx {
    env: unenv::UnenvEnv,
    /// Materialized vendor dir (holds `node_modules/unenv`, ...).
    root: PathBuf,
    /// Canonical entry file — receives the prelude import.
    entry: PathBuf,
}

impl UnenvCtx {
    fn needs_prelude(&self) -> bool {
        !self.env.inject.is_empty() || !self.env.polyfill.is_empty()
    }

    fn file(&self, module: &str) -> anyhow::Result<PathBuf> {
        unenv::module_file(&self.root, module)
            .ok_or_else(|| anyhow::anyhow!("unenv: no vendored module {module}"))
    }

    fn prelude(&self) -> anyhow::Result<String> {
        let mut code = String::new();
        for p in &self.env.polyfill {
            let lit = serde_json::to_string(&self.file(p)?.to_string_lossy())?;
            code.push_str(&format!("import {lit};\n"));
        }
        for (i, inj) in self.env.inject.iter().enumerate() {
            let lit = serde_json::to_string(&self.file(&inj.module)?.to_string_lossy())?;
            let export = inj.export.as_deref().unwrap_or("default");
            let export = serde_json::to_string(export)?;
            let global = serde_json::to_string(&inj.global)?;
            code.push_str(&format!(
                "import {{ {export} as __of_inject{i} }} from {lit};\nglobalThis[{global}] = __of_inject{i};\n"
            ));
        }
        Ok(code)
    }
}


impl Plugin for RuntimeBuiltins {
    fn name(&self) -> std::borrow::Cow<'static, str> {
        "of:runtime-builtins".into()
    }

    fn register_hook_usage(&self) -> HookUsage {
        HookUsage::ResolveId | HookUsage::Load | HookUsage::Transform
    }

    async fn resolve_id(
        &self,
        _ctx: &PluginContext,
        args: &HookResolveIdArgs<'_>,
    ) -> HookResolveIdReturn {
        let spec = args.specifier;
        if let Some(u) = &self.unenv {
            if spec == UNENV_PRELUDE_ID {
                return Ok(Some(HookResolveIdOutput::from_id(spec)));
            }
            if let Some(unenv::Alias::Module(module)) = u.env.lookup(spec) {
                let file = u.file(module)?;
                // A `require()` of an ESM shim/mock needs its exports
                // spread onto `module.exports` (wrangler's CJS wrapper).
                if matches!(args.kind, ImportKind::Require)
                    && (module.starts_with("unenv/npm/") || module.starts_with("unenv/mock/"))
                {
                    return Ok(Some(HookResolveIdOutput::from_id(format!(
                        "{UNENV_CJS_PREFIX}{}",
                        file.to_string_lossy()
                    ))));
                }
                return Ok(Some(HookResolveIdOutput::from_id(
                    file.to_string_lossy().into_owned(),
                )));
            }
        }
        if !is_runtime_builtin(spec, self.nodejs) {
            return Ok(None);
        }
        if matches!(args.kind, ImportKind::Require) && !spec.starts_with("cloudflare:") {
            let name = spec.strip_prefix("node:").unwrap_or(spec);
            return Ok(Some(HookResolveIdOutput::from_id(format!(
                "{BUILTIN_REQUIRE_PREFIX}{name}"
            ))));
        }
        Ok(Some(HookResolveIdOutput {
            id: spec.into(),
            external: Some(ResolvedExternal::Bool(true)),
            normalize_external_id: Some(false),
            ..Default::default()
        }))
    }

    async fn load(&self, _ctx: SharedLoadPluginContext, args: &HookLoadArgs<'_>) -> HookLoadReturn {
        if let Some(u) = &self.unenv {
            let code = if args.id == UNENV_PRELUDE_ID {
                Some(u.prelude()?)
            } else if let Some(file) = args.id.strip_prefix(UNENV_CJS_PREFIX) {
                let lit = serde_json::to_string(file)?;
                Some(format!(
                    "import * as esm from {lit};\nmodule.exports = Object.entries(esm).filter(([k]) => k !== \"default\").reduce((cjs, [k, value]) => Object.defineProperty(cjs, k, {{ value, enumerable: true }}), \"default\" in esm ? esm.default : {{}});\n"
                ))
            } else {
                None
            };
            if let Some(code) = code {
                return Ok(Some(HookLoadOutput {
                    code: code.into(),
                    module_type: Some(ModuleType::Js),
                    ..Default::default()
                }));
            }
        }
        let Some(name) = args.id.strip_prefix(BUILTIN_REQUIRE_PREFIX) else {
            return Ok(None);
        };
        // `name` passed `is_runtime_builtin`, so it is a plain module
        // path; JSON-quote it anyway so it can never break out of the
        // string literal. `default ?? namespace` covers a built-in
        // without a default export.
        let lit = serde_json::to_string(&format!("node:{name}"))?;
        Ok(Some(HookLoadOutput {
            code: format!(
                "import * as ns from {lit};\nmodule.exports = ns.default ?? ns;\n"
            )
            .into(),
            module_type: Some(ModuleType::Js),
            ..Default::default()
        }))
    }

    /// Prepend the unenv prelude to the entry so injected globals exist
    /// before any user module evaluates (esbuild `inject` in wrangler).
    async fn transform(
        &self,
        _ctx: SharedTransformPluginContext,
        args: &HookTransformArgs<'_>,
    ) -> HookTransformReturn {
        let Some(u) = &self.unenv else {
            return Ok(None);
        };
        if !u.needs_prelude() || Path::new(args.id) != u.entry {
            return Ok(None);
        }
        let lit = serde_json::to_string(UNENV_PRELUDE_ID)?;
        Ok(Some(HookTransformOutput {
            code: Some(format!("import {lit};\n{}", args.code)),
            ..Default::default()
        }))
    }
}

async fn run(spec: &BundleSpec) -> Result<BundledSpec, String> {
    let root = PathBuf::from(&spec.root);
    let root_c = root.canonicalize().unwrap_or(root);
    let tracker = Arc::new(ExtTracker {
        by_spec: Mutex::new(BTreeMap::new()),
    });
    let tr = tracker.clone();
    let rule_prefix = spec.rule_prefix.clone();
    let rule_globs: Arc<Vec<String>> = Arc::new(spec.rule_globs.clone());
    let globs = rule_globs.clone();
    let dot_roots: Arc<Vec<String>> = Arc::new(module_path::dot_roots_for_main(&spec.entry));
    let date = spec.opts.compatibility_date.as_str();
    let flags = &spec.opts.compatibility_flags;
    let (nodejs_by_date, nodejs_v2) = unenv::nodejs_compat(date, flags);
    let nodejs = spec.opts.nodejs_compat || nodejs_by_date;
    // Polyfills need a compat date to pick from; callers without one
    // keep the plain externalize-every-built-in behavior.
    let unenv_ctx = if nodejs_v2 && !date.is_empty() {
        let entry_abs = root_c.join(spec.entry.as_str());
        Some(UnenvCtx {
            env: unenv::cloudflare_env(date, flags),
            root: unenv::vendor_root()?,
            entry: entry_abs.canonicalize().unwrap_or(entry_abs),
        })
    } else {
        None
    };
    let vendor_dir = unenv_ctx.as_ref().map(|u| u.root.clone());
    let root_cb = root_c.clone();
    let dot_roots_cb = dot_roots.clone();
    let is_rule = move |rel: &str| -> bool {
        // Rule globs evaluate the module-root-relative path, but a
        // rule file can escape the module root (`../index_bg.wasm`
        // from an entry in a subdirectory — the workers-rs layout).
        // Falling back to the full project-relative path keeps such
        // files external; `**/` globs match either spelling the same.
        let eval = rel.strip_prefix(&rule_prefix).unwrap_or(rel);
        globs
            .iter()
            .any(|g| glob::glob_match(g, eval) || glob::glob_match(g, rel))
    };
    let rule = Arc::new(is_rule);
    let external = IsExternal::Fn(Some(Arc::new(move |spec, importer, is_resolved| {
        let spec = spec.to_string();
        let importer = importer.map(|s| s.to_string());
        let tr = tr.clone();
        let rule = rule.clone();
        let root_cb = root_cb.clone();
        let dot_roots = dot_roots_cb.clone();
        Box::pin(async move {
            // Runtime built-ins are decided by `RuntimeBuiltins`,
            // which sees the import kind (this hook does not).
            if is_runtime_builtin(&spec, nodejs) {
                return Ok(false);
            }
            // Rule-typed file? Resolve the specifier to a project-rel
            // path, then let the caller's rule table decide. Rolldown
            // calls this hook again after resolution with the absolute
            // id; handle that spelling explicitly because package
            // exports or symlinks can make it differ from the source
            // specifier.
            let spec_path = Path::new(&spec);
            let resolved = if spec_path.is_absolute() {
                // Before resolution an absolute specifier already names
                // the file; after resolution this is the resolved id.
                (is_resolved || spec_path.is_file()).then(|| spec_path.to_path_buf())
            } else if spec.starts_with("./") || spec.starts_with("../") {
                importer
                    .as_deref()
                    .map(Path::new)
                    .and_then(|imp| imp.parent())
                    .map(|d| d.join(&spec))
            } else {
                // Bare specifier — resolve through node_modules chains
                // walking up from the importer's directory.
                importer
                    .as_deref()
                    .map(Path::new)
                    .and_then(|imp| imp.parent())
                    .map(|start| {
                        let mut dir = Some(start.to_path_buf());
                        loop {
                            let d = dir?;
                            let cand = d.join("node_modules").join(&spec);
                            if cand.is_file() {
                                return Some(cand);
                            }
                            dir = d.parent().map(|p| p.to_path_buf());
                            if !d.starts_with(&root_cb) {
                                return None;
                            }
                        }
                    })
                    .flatten()
            };
            let Some(abs) = resolved else {
                return Ok(false);
            };
            let Some(rel) = rel_norm(&root_cb, &abs) else {
                return Ok(false);
            };
            // The module scan never enters hidden trees outside the
            // framework root `main` opened. Fail instead of returning
            // `Ok(false)`: non-external would let rolldown read and
            // inline the same file.
            if !module_path::dot_file_path_allowed(&rel, dot_roots.as_slice()) {
                return Err(anyhow::anyhow!("hidden module path forbidden"));
            }
            if !rule(&rel) {
                return Ok(false);
            }
            tr.record(&spec, rel);
            Ok(true)
        })
    })));

    let mut transform = BundlerTransformOptions::default();
    if spec.opts.jsx_factory.is_some() || spec.opts.jsx_fragment.is_some() {
        // Wrangler `jsx_factory`/`jsx_fragment` = esbuild classic
        // pragma — no auto-runtime import.
        transform.jsx = Some(rolldown::Either::Right(rolldown::JsxOptions {
            runtime: Some("classic".into()),
            pragma: spec.opts.jsx_factory.clone(),
            pragma_frag: spec.opts.jsx_fragment.clone(),
            ..Default::default()
        }));
        transform.typescript = Some(TypeScriptOptions {
            jsx_pragma: spec.opts.jsx_factory.clone(),
            jsx_pragma_frag: spec.opts.jsx_fragment.clone(),
            ..Default::default()
        });
    }

    let entry = spec.entry.as_str();
    let main_dir = spec.main_dir.as_str();
    let opts_rolldown = BundlerOptions {
        input: Some(vec![InputItem {
            name: None,
            import: entry_import(entry),
        }]),
        cwd: Some(root_c.clone()),
        external: Some(external),
        platform: Some(Platform::Neutral),
        format: Some(OutputFormat::Esm),
        keep_names: Some(spec.opts.keep_names.unwrap_or(true)),
        // Logical location of every emitted chunk = the main module's
        // dir — emitted external specifiers come out relative to it,
        // matching how workerd resolves them against the module name.
        dir: Some(if main_dir.is_empty() {
            ".".to_string()
        } else {
            main_dir.to_string()
        }),
        // Emit the entry under its own basename so a lazy chunk's
        // `import("./index.ts")` resolves back to the main module name.
        entry_filenames: Some(ChunkFilenamesOutputOption::String(
            Path::new(entry)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.to_string()),
        )),
        minify: spec.opts.minify.map(RawMinifyOptions::Bool),
        // Hidden keeps `//# sourceMappingURL` out of the worker module:
        // the map travels out of band in the control-plane version
        // upload rather than as a publicly fetchable `.map` asset.
        sourcemap: spec.opts.source_map.then_some(SourceMapType::Hidden),
        define: Some(
            spec.opts
                .define
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        transform: Some(transform),
        resolve: Some(ResolveOptions {
            extensions: Some(vec![
                ".js".into(),
                ".mjs".into(),
                ".ts".into(),
                ".mts".into(),
                ".jsx".into(),
                ".tsx".into(),
                ".cjs".into(),
                ".json".into(),
            ]),
            // `import './x.js'` resolving `./x.ts` — the TS-ecosystem
            // convention wrangler follows.
            extension_alias: Some(vec![
                (
                    ".js".into(),
                    vec![".ts".into(), ".tsx".into(), ".js".into(), ".jsx".into()],
                ),
                (".mjs".into(), vec![".mts".into(), ".mjs".into()]),
                (".cjs".into(), vec![".cts".into(), ".cjs".into()]),
            ]),
            // No `import`/`require` here: rolldown adds the right one per
            // import kind. Listing `import` made `require()` of a dual
            // package resolve to its ESM build (not callable from CJS).
            condition_names: Some(vec![
                "workerd".into(),
                "worker".into(),
                "browser".into(),
                "module".into(),
                "default".into(),
            ]),
            main_fields: Some(vec!["browser".into(), "module".into(), "main".into()]),
            // Opt-in specifier rewrites (empty for every deploy path).
            // BTreeMap keeps the emitted order deterministic.
            alias: if spec.opts.alias.is_empty() {
                None
            } else {
                Some(
                    spec.opts
                        .alias
                        .iter()
                        .map(|(k, v)| (k.clone(), vec![Some(v.clone())]))
                        .collect(),
                )
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut bundler = Bundler::with_plugins(
        opts_rolldown,
        vec![RuntimeBuiltins::new_shared(RuntimeBuiltins {
            nodejs,
            unenv: unenv_ctx,
        })],
    )
    .map_err(|e| format!("bundle init: {e}"))?;
    let out = bundler
        .generate()
        .await
        .map_err(|e| format!("bundle: {e}"))?;
    bundler.close().await.ok();

    // Module names every emitted chunk occupies — inter-chunk edges
    // resolve to these, so they must not be mistaken for file externals.
    let mut emitted = BTreeSet::new();
    let mut main_source = None;
    let mut source_map = None;
    let mut chunks = Vec::new();
    // Every file-backed module in the graph (entry, relative imports,
    // JSON modules, `node_modules` packages) — the `dependencies` the
    // config sandbox reports to its caller.
    let mut dependencies = BTreeSet::new();
    let entry_name =
        rel_norm(Path::new("/"), Path::new(entry)).ok_or("module escapes worker dir")?;
    for asset in out.assets.iter() {
        let Output::Chunk(chunk) = asset else {
            continue;
        };
        for id in chunk.module_ids.iter().chain(chunk.modules.keys.iter()) {
            let raw = id.raw_id();
            // Virtual modules (`\0...`) and builtins are not files the
            // caller can watch or reload.
            if raw.starts_with('\0') || !Path::new(raw).is_absolute() {
                continue;
            }
            // Vendored polyfills are part of `of`, not the project.
            if vendor_dir.as_ref().is_some_and(|v| Path::new(raw).starts_with(v)) {
                continue;
            }
            dependencies.insert(raw.to_string());
        }
        if chunk.is_entry {
            if spec.opts.source_map {
                source_map = Some(
                    chunk
                        .map
                        .as_ref()
                        .ok_or("entry source map missing")?
                        .to_json_string(),
                );
            }
            main_source = Some(chunk.code.clone());
            emitted.insert(entry_name.clone());
        } else {
            let name = rel_norm(
                Path::new("/"),
                &Path::new(main_dir).join(chunk.filename.as_str()),
            )
            .ok_or("module escapes worker dir")?;
            emitted.insert(name.clone());
            chunks.push((name, chunk.code.clone()));
        }
    }
    let Some(main_source) = main_source else {
        return Err("bundle output".into());
    };

    let map = tracker.by_spec.lock().unwrap();
    let mut externals: BTreeMap<String, String> = BTreeMap::new();
    for asset in out.assets.iter() {
        let Output::Chunk(chunk) = asset else {
            continue;
        };
        for spec in chunk.imports.iter().chain(chunk.dynamic_imports.iter()) {
            let s = spec.as_str();
            if s.starts_with("node:") || s.starts_with("cloudflare:") {
                continue;
            }
            // Normalize the specifier to the module name it resolves to
            // from main_dir; an emitted-chunk name is an internal edge.
            let cand = rel_norm(Path::new("/"), &Path::new(main_dir).join(s));
            if cand.as_ref().is_some_and(|c| emitted.contains(c)) || emitted.contains(s) {
                continue;
            }
            if s.starts_with("./") || s.starts_with("../") {
                let Some(name) = cand else {
                    return Err("module escapes worker dir".into());
                };
                let rel = map.get(s).cloned().unwrap_or_else(|| name.clone());
                externals.entry(name).or_insert(rel);
                continue;
            }
            // Bare specifier: a recorded rule-typed file → wire module
            // under the emitted name (rolldown may emit a same-dir
            // `./x` import as bare `x`; the tracker keys on the source
            // spelling).
            // A rule file imported from inside a package (`./lib/x.wasm`
            // in node_modules) comes back as its project-relative path,
            // so also match on the resolved file itself.
            let rel = map
                .get(s)
                .or_else(|| map.get(&format!("./{s}")))
                .or_else(|| map.get(&format!("../{s}")))
                .or_else(|| cand.as_ref().and_then(|c| map.values().find(|r| *r == c)));
            if let Some(rel) = rel {
                // workerd resolves the emitted import text: `./x` in
                // the chunk resolves against `main_dir`, a bare name
                // is an absolute module name. Rolldown can report a
                // same-dir emitted `./x` import as bare `x` in chunk
                // metadata while the emitted text keeps `./x` — when
                // the `main_dir` resolution lands exactly on the
                // recorded file, key the module by that resolution so
                // workerd's lookup hits.
                let key = match &cand {
                    Some(c) if c == rel => c.clone(),
                    _ => s.to_string(),
                };
                externals.entry(key).or_insert(rel.clone());
                continue;
            }
            if nodejs
                && nodejs_built_in_modules::BUILTINS.contains(&s.split('/').next().unwrap_or(s))
            {
                continue;
            }
            return Err(format!("unresolved import: {s}"));
        }
    }

    Ok(BundledSpec {
        main_source,
        source_map,
        chunks,
        externals: externals.into_iter().collect(),
        dependencies: dependencies.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::BundleOptsSpec;
    use oxc_allocator::Allocator;
    use oxc_ast::ast::{BindingIdentifier, CallExpression, Expression, IdentifierReference};
    use oxc_ast_visit::Visit;
    use oxc_parser::Parser;
    use oxc_span::SourceType;
    use std::fs;

    /// Exact identifiers that matter for workerd's missing `require`:
    /// rolldown's `__require` shim declaration/call and bare `require()`
    /// calls. Longer identifiers such as the locally defined
    /// `__requireESM` helper are unrelated.
    #[derive(Default)]
    struct RequireUsage {
        shim_identifier: bool,
        shim_call: bool,
        require_call: bool,
    }

    impl<'a> Visit<'a> for RequireUsage {
        fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
            if it.name == "__require" {
                self.shim_identifier = true;
            }
            oxc_ast_visit::walk::walk_binding_identifier(self, it);
        }

        fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
            if it.name == "__require" {
                self.shim_identifier = true;
            }
            oxc_ast_visit::walk::walk_identifier_reference(self, it);
        }

        fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
            if let Expression::Identifier(callee) = &it.callee {
                if callee.name == "__require" {
                    self.shim_call = true;
                } else if callee.name == "require" {
                    self.require_call = true;
                }
            }
            oxc_ast_visit::walk::walk_call_expression(self, it);
        }
    }

    fn require_usage(src: &str) -> RequireUsage {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, src, SourceType::mjs()).parse();
        assert!(
            parsed.diagnostics.is_empty(),
            "generated bundle did not parse: {:?}\n{src}",
            parsed.diagnostics
        );
        let mut usage = RequireUsage::default();
        usage.visit_program(&parsed.program);
        usage
    }

    fn run_spec(dir: &Path, entry: &str, main_dir: &str, globs: &[&str]) -> BundledSpec {
        run_spec_with(dir, entry, main_dir, globs, BundleOptsSpec::default())
    }

    fn run_spec_with(
        dir: &Path,
        entry: &str,
        main_dir: &str,
        globs: &[&str],
        opts: BundleOptsSpec,
    ) -> BundledSpec {
        let spec = BundleSpec {
            root: dir.to_string_lossy().into_owned(),
            entry: entry.into(),
            main_dir: main_dir.into(),
            rule_prefix: String::new(),
            rule_globs: globs.iter().map(|s| s.to_string()).collect(),
            opts,
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&spec))
            .unwrap()
    }

    #[test]
    fn ts_dep_bundled_externals_kept() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("helper.ts"),
            "export function helper(x: number): number { return x + 1; }",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.ts"),
            "import { helper } from './helper.ts';\nimport { connect } from 'cloudflare:sockets';\nimport crypto from 'node:crypto';\nexport default { fetch() { return new Response(String(helper(1) + typeof connect + typeof crypto.randomUUID)) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.ts", "", &[]);
        assert!(b.main_source.contains("node:crypto"));
        assert!(b.main_source.contains("cloudflare:sockets"));
        assert!(b.externals.is_empty());
        // Both project files are reported as dependencies (absolute,
        // sorted) — the sandbox needs them for cache invalidation.
        let root = dir.path().canonicalize().unwrap();
        let this = root.join("index.ts");
        let helper = root.join("helper.ts");
        assert!(
            b.dependencies
                .contains(&this.to_string_lossy().into_owned()),
            "{:?}",
            b.dependencies
        );
        assert!(
            b.dependencies
                .contains(&helper.to_string_lossy().into_owned()),
            "{:?}",
            b.dependencies
        );
    }

    #[test]
    fn minified_entry_emits_hidden_source_map_when_requested() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("helper.ts"),
            "export function helper(x: number): number {\n  return x + 1;\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.ts"),
            "import { helper } from './helper.ts';\nexport default {\n  fetch() { return new Response(String(helper(1))) }\n};\n",
        )
        .unwrap();
        let opts = BundleOptsSpec {
            minify: Some(true),
            source_map: true,
            ..Default::default()
        };
        let b = run_spec_with(dir.path(), "index.ts", "", &[], opts);
        assert!(
            !b.main_source.contains("sourceMappingURL"),
            "{}",
            b.main_source
        );
        let text = b.source_map.expect("entry source map");
        let map: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(map["version"], 3);
        assert_eq!(map["file"], "index.ts");
        assert!(map.get("sections").is_none());
        assert!(map["mappings"].as_str().is_some_and(|m| !m.is_empty()));
        let sources: Vec<&str> = map["sources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str())
            .collect();
        assert!(sources.iter().any(|s| s.ends_with("index.ts")), "{sources:?}");
        assert!(
            sources.iter().any(|s| s.ends_with("helper.ts")),
            "{sources:?}"
        );

        let plain = run_spec(dir.path(), "index.ts", "", &[]);
        assert_eq!(plain.source_map, None);
    }

    #[test]
    fn rule_externals_map_to_module_names() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("a.txt"), "hi").unwrap();
        fs::write(
            dir.path().join("src/index.ts"),
            "import t from '../a.txt';\nexport default { fetch() { return new Response(t) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "src/index.ts", "src", &["*.txt", "**/*.txt"]);
        assert_eq!(
            b.externals,
            vec![("a.txt".to_string(), "a.txt".to_string())]
        );
        assert!(b.main_source.contains("../a.txt"));
    }

    #[test]
    fn package_relative_wasm_import_is_a_rule_external() {
        // `@cf-wasm/photon`'s workerd build does
        // `import m from "./lib/photon_rs_bg.wasm"` inside the package;
        // rolldown re-emits that external as a project-relative bare
        // path, which must still map to the recorded rule file.
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("node_modules/pkg");
        fs::create_dir_all(pkg.join("dist/lib")).unwrap();
        fs::write(pkg.join("dist/lib/x.wasm"), [0u8, 97, 115, 109]).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"pkg","exports":{".":{"workerd":"./dist/index.js","default":"./dist/index.js"}}}"#,
        )
        .unwrap();
        fs::write(
            pkg.join("dist/index.js"),
            "import m from './lib/x.wasm';\nexport const mod = m;",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import { mod } from 'pkg';\nexport default { fetch() { return new Response(String(mod)) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &["**/*.wasm"]);
        assert_eq!(b.externals.len(), 1, "{:?}", b.externals);
        let (name, rel) = &b.externals[0];
        assert_eq!(rel, "node_modules/pkg/dist/lib/x.wasm");
        assert!(b.main_source.contains(name.as_str()), "{}", b.main_source);
    }

    #[test]
    fn escaping_wasm_external_keyed_by_chunk_resolution() {
        // workers-rs layout: entry `build/worker/shim.mjs` re-exports
        // `../index.js`, which imports `./index_bg.wasm` — a rule file
        // OUTSIDE the entry's module root (`build/worker/`). The
        // emitted chunk re-relativizes the import to `../index_bg.wasm`,
        // which workerd resolves to `build/index_bg.wasm` — the module
        // must be keyed by exactly that, not the bare metadata specifier.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("build/worker")).unwrap();
        fs::write(dir.path().join("build/index_bg.wasm"), [0u8, 97, 115, 109]).unwrap();
        fs::write(
            dir.path().join("build/index.js"),
            "import m from './index_bg.wasm';\nexport default { fetch() { return new Response('ok') } };\nexport { m };",
        )
        .unwrap();
        fs::write(
            dir.path().join("build/worker/shim.mjs"),
            "export * from '../index.js';\nexport { default } from '../index.js';",
        )
        .unwrap();
        let spec = BundleSpec {
            root: dir.path().to_string_lossy().into_owned(),
            entry: "build/worker/shim.mjs".into(),
            main_dir: "build/worker".into(),
            rule_prefix: "build/worker/".into(),
            rule_globs: vec!["**/*.wasm".to_string()],
            opts: BundleOptsSpec::default(),
        };
        let b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&spec))
            .unwrap();
        assert_eq!(b.externals.len(), 1, "{:?}", b.externals);
        let (name, rel) = &b.externals[0];
        assert_eq!(rel, "build/index_bg.wasm");
        // `../index_bg.wasm` from `build/worker/shim.mjs` resolves here.
        assert_eq!(name, "build/index_bg.wasm", "{}", b.main_source);
    }

    #[test]
    fn require_picks_the_require_export_condition() {
        // `markdown-it` ships `exports: {import: index.mjs, require:
        // index.cjs.js}`; a CommonJS `require()` must get the CJS build
        // (callable `module.exports`), an ESM `import` the ESM one.
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("node_modules/pkg");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"pkg","exports":{".":{"import":"./index.mjs","require":"./index.cjs"}}}"#,
        )
        .unwrap();
        fs::write(pkg.join("index.mjs"), "export default () => 'esm-marker';").unwrap();
        fs::write(pkg.join("index.cjs"), "module.exports = () => 'cjs-marker';").unwrap();
        fs::write(
            dir.path().join("lib.cjs"),
            "const f = require('pkg');\nmodule.exports = f();",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import v from './lib.cjs';\nexport default { fetch() { return new Response(v) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &[]);
        assert!(b.main_source.contains("cjs-marker"), "{}", b.main_source);
        assert!(!b.main_source.contains("esm-marker"), "{}", b.main_source);

        fs::write(
            dir.path().join("index.js"),
            "import f from 'pkg';\nexport default { fetch() { return new Response(f()) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &[]);
        assert!(b.main_source.contains("esm-marker"), "{}", b.main_source);
    }

    #[test]
    fn dynamic_import_emits_lazy_chunk() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/lazy.ts"), "export const tag = 'lazy';").unwrap();
        fs::write(
            dir.path().join("src/index.ts"),
            "export default { async fetch() { const m = await import('./lazy.ts'); return new Response(m.tag) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "src/index.ts", "src", &[]);
        // A lazy chunk rides under src/ as an esModule — the dynamic
        // edge must not appear among file externals.
        assert_eq!(b.chunks.len(), 1);
        assert!(b.chunks[0].0.starts_with("src/"));
        assert!(b.chunks[0].0.ends_with(".js"));
        assert!(b.main_source.contains("import("));
        assert!(b.externals.is_empty());
    }

    #[test]
    fn alias_rewrites_bare_specifier() {
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("shim-public.js");
        fs::write(&shim, "export const marker = 'from-public-shim';").unwrap();
        fs::write(
            dir.path().join("index.ts"),
            "import { marker } from '@cloudflare/config';\nexport default { fetch() { return new Response(marker) } };",
        )
        .unwrap();
        let mut alias = BTreeMap::new();
        alias.insert(
            "@cloudflare/config$".to_string(),
            shim.to_string_lossy().into_owned(),
        );
        let b = run_spec_with(
            dir.path(),
            "index.ts",
            "",
            &[],
            BundleOptsSpec {
                alias,
                ..Default::default()
            },
        );
        assert!(b.main_source.contains("from-public-shim"));
        assert!(!b.main_source.contains("@cloudflare/config"));
        assert!(b.externals.is_empty());
    }

    #[test]
    fn alias_rewrites_relative_specifier() {
        // `with { type: "cf-worker" }` entrypoints are a specifier, not a
        // module; aliasing the relative import to a shim exporting the
        // absolute path mirrors the Node loader's synthetic module.
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("entrypoint-shim.js");
        fs::write(&shim, "export default '/project/src/index.js';").unwrap();
        fs::write(
            dir.path().join("index.ts"),
            "import * as entrypoint from './src/index.js';\nexport default { fetch() { return new Response(entrypoint.default) } };",
        )
        .unwrap();
        let mut alias = BTreeMap::new();
        alias.insert(
            "./src/index.js$".to_string(),
            shim.to_string_lossy().into_owned(),
        );
        let b = run_spec_with(
            dir.path(),
            "index.ts",
            "",
            &[],
            BundleOptsSpec {
                alias,
                ..Default::default()
            },
        );
        assert!(b.main_source.contains("/project/src/index.js"));
        assert!(b.externals.is_empty());
    }

    #[test]
    fn entry_under_dot_dir_resolves_as_relative() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".output/server/chunks")).unwrap();
        fs::write(
            dir.path().join(".output/server/chunks/a.mjs"),
            "export const a = 'dot-chunk';\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".output/server/index.mjs"),
            "import { a } from './chunks/a.mjs';\nexport default { fetch() { return new Response(a) } };\n",
        )
        .unwrap();
        let out = run_spec(dir.path(), ".output/server/index.mjs", ".output/server", &[]);
        assert!(out.main_source.contains("dot-chunk"), "{}", out.main_source);
    }

    #[test]
    fn cjs_require_of_builtins_becomes_static_import() {
        // A CJS dependency calling `require(<builtin>)` (OpenNext's
        // server handler, most Node-era npm packages) must not go
        // through rolldown's throwing `__require` shim.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("node_modules/legacy")).unwrap();
        fs::write(
            dir.path().join("node_modules/legacy/package.json"),
            r#"{"name":"legacy","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("node_modules/legacy/index.js"),
            "const fs = require('fs');\nconst { createHash } = require('node:crypto');\nconst EventEmitter = require('events');\nmodule.exports = () => typeof fs.readFileSync + createHash('sha256').update('x').digest('hex') + typeof new EventEmitter().on;\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import legacy from 'legacy';\nimport path from 'node:path';\nexport default { async fetch() { const os = await import('os'); return new Response(legacy() + path.sep + typeof os) } };",
        )
        .unwrap();
        let b = run_spec_with(
            dir.path(),
            "index.js",
            "",
            &[],
            BundleOptsSpec {
                nodejs_compat: true,
                ..Default::default()
            },
        );
        let src = &b.main_source;
        let usage = require_usage(src);
        assert!(!usage.shim_identifier, "{src}");
        assert!(!usage.require_call, "{src}");
        for m in ["\"node:fs\"", "\"node:crypto\"", "\"node:events\"", "\"node:path\""] {
            assert!(src.contains(m), "missing {m}: {src}");
        }
        // `import()` of a bare built-in keeps its written specifier.
        assert!(src.contains("import(\"os\")"), "{src}");
        assert!(b.externals.is_empty(), "{:?}", b.externals);
        assert!(b.dependencies.iter().all(|d| !d.contains("of-node-builtin")));
    }

    #[test]
    fn require_of_node_prefixed_builtin_without_nodejs_compat() {
        // `node:` specifiers are runtime modules regardless of the flag
        // (workerd ships a subset unflagged) — `require` must not throw.
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("dep.cjs"), "module.exports = require('node:buffer').Buffer;\n").unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import B from './dep.cjs';\nexport default { fetch() { return new Response(String(typeof B)) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &[]);
        assert!(
            !require_usage(&b.main_source).shim_identifier,
            "{}",
            b.main_source
        );
        assert!(b.main_source.contains("\"node:buffer\""), "{}", b.main_source);
    }

    #[test]
    fn dynamic_require_shim_is_detected() {
        // Negative control: a genuinely dynamic `require(name)` stays a
        // runtime call through rolldown's throwing `__require` shim; the
        // guard used by the built-in tests must still catch it.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("dep.cjs"),
            "module.exports = (name) => require(name);\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import dep from './dep.cjs';\nexport default { fetch() { return new Response(typeof dep) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &[]);
        let usage = require_usage(&b.main_source);
        assert!(usage.shim_identifier, "{}", b.main_source);
        assert!(usage.shim_call, "{}", b.main_source);

        // The bare-call guard used by the built-in test still sees a
        // direct `require()` that was not rewritten to the shim.
        assert!(require_usage("export default require(name);").require_call);
    }

    #[test]
    fn require_guard_ignores_longer_identifiers_and_strings() {
        let src = r#"
// __require and require(x) in comments
const message = "__require require(x)";
const __requireESM = (mod) => mod;
export default __requireESM(message);
"#;
        let usage = require_usage(src);
        assert!(!usage.shim_identifier, "{src}");
        assert!(!usage.shim_call, "{src}");
        assert!(!usage.require_call, "{src}");
    }

    fn unenv_fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("node_modules/legacy")).unwrap();
        fs::write(
            dir.path().join("node_modules/legacy/package.json"),
            r#"{"name":"legacy","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("node_modules/legacy/index.js"),
            "const inspector = require('inspector');\nconst fetch = require('node-fetch');\nmodule.exports = () => typeof inspector.url + typeof fetch;\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import legacy from 'legacy';\nimport { readFileSync } from 'node:fs';\nimport { createHash } from 'crypto';\nexport default { fetch() { return new Response(legacy() + typeof readFileSync + typeof createHash + process.version) } };",
        )
        .unwrap();
        dir
    }

    fn unenv_opts(date: &str) -> BundleOptsSpec {
        BundleOptsSpec {
            nodejs_compat: true,
            compatibility_date: date.into(),
            compatibility_flags: vec!["nodejs_compat".into()],
            ..Default::default()
        }
    }

    #[test]
    fn unenv_polyfills_builtins_missing_at_compat_date() {
        let dir = unenv_fixture();
        let b = run_spec_with(dir.path(), "index.js", "", &[], unenv_opts("2025-09-01"));
        let src = &b.main_source;
        // fs / inspector are not in workerd before 2025-09-15 /
        // 2026-01-29: bundled from unenv, never imported.
        for m in ["\"node:fs\"", "\"fs\"", "\"inspector\"", "\"node:inspector\"", "node-fetch"] {
            assert!(!src.contains(&format!("from {m}")), "{m} imported: {src}");
        }
        assert!(!require_usage(src).shim_identifier, "{}", src);
        // crypto is native: still external.
        assert!(src.contains("from \"crypto\""), "{src}");
        // Injected globals run before user code.
        assert!(src.contains("globalThis[\"process\"]"), "{src}");
        assert!(src.contains("globalThis[\"console\"]"), "{src}");
        assert!(b.externals.is_empty(), "{:?}", b.externals);
        assert!(
            b.dependencies.iter().all(|d| !d.contains("of-unenv-")),
            "{:?}",
            b.dependencies
        );
    }

    #[test]
    fn unenv_keeps_native_builtins_external_at_recent_date() {
        let dir = unenv_fixture();
        let b = run_spec_with(dir.path(), "index.js", "", &[], unenv_opts("2026-11-01"));
        let src = &b.main_source;
        assert!(src.contains("from \"node:fs\""), "{src}");
        assert!(src.contains("\"node:inspector\""), "{src}");
        assert!(!src.contains("globalThis[\"process\"]"), "{src}");
        // npm shims apply regardless of date (wrangler parity).
        assert!(!src.contains("from \"node-fetch\""), "{src}");
    }

    #[test]
    fn main_dot_root_can_use_hidden_build_modules() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".open-next/.build")).unwrap();
        fs::write(dir.path().join(".open-next/.build/data.txt"), "framework data").unwrap();
        fs::write(
            dir.path().join(".open-next/worker.js"),
            "import text from './.build/data.txt';\nexport default { fetch() { return new Response(text) } };",
        )
        .unwrap();
        let spec = BundleSpec {
            root: dir.path().to_string_lossy().into_owned(),
            entry: ".open-next/worker.js".into(),
            main_dir: ".open-next".into(),
            rule_prefix: ".open-next/".into(),
            rule_globs: vec!["**/*.txt".to_string()],
            opts: BundleOptsSpec::default(),
        };
        let b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&spec))
            .unwrap();
        assert!(
            b.externals
                .iter()
                .any(|(_, rel)| rel == ".open-next/.build/data.txt"),
            "{:?}",
            b.externals
        );
    }

    #[cfg(unix)]
    #[test]
    fn pnpm_store_dependencies_still_bundle() {
        // pnpm links node_modules/<pkg> into node_modules/.pnpm/...; the
        // resolver reports the real path, so the store must not count as
        // a hidden tree.
        let dir = tempfile::tempdir().unwrap();
        let store = dir
            .path()
            .join("node_modules/.pnpm/pkg@1.0.0/node_modules/pkg");
        fs::create_dir_all(&store).unwrap();
        fs::write(
            store.join("package.json"),
            r#"{"name":"pkg","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            store.join("index.js"),
            "import data from './data.txt';\nexport default data;\n",
        )
        .unwrap();
        fs::write(store.join("data.txt"), "hello").unwrap();
        std::os::unix::fs::symlink(
            "./.pnpm/pkg@1.0.0/node_modules/pkg",
            dir.path().join("node_modules/pkg"),
        )
        .unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import data from 'pkg';\nexport default { fetch() { return new Response(data) } };",
        )
        .unwrap();
        let b = run_spec(dir.path(), "index.js", "", &["**/*.txt"]);
        assert!(
            b.externals
                .iter()
                .any(|(_, rel)| rel == "node_modules/.pnpm/pkg@1.0.0/node_modules/pkg/data.txt"),
            "{:?}",
            b.externals
        );
    }

    #[test]
    fn resolved_hidden_package_module_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("node_modules/pkg");
        fs::create_dir_all(pkg.join(".of")).unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"pkg","exports":{".":"./.of/index.js"}}"#,
        )
        .unwrap();
        fs::write(pkg.join(".of/index.js"), "export default 'hidden';\n").unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import hidden from 'pkg';\nexport default { fetch() { return new Response(hidden) } };",
        )
        .unwrap();
        let spec = BundleSpec {
            root: dir.path().to_string_lossy().into_owned(),
            entry: "index.js".into(),
            main_dir: "".into(),
            rule_prefix: String::new(),
            rule_globs: Vec::new(),
            opts: BundleOptsSpec::default(),
        };
        let err = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&spec))
            .err()
            .expect("a resolver-hidden module must fail closed");
        assert!(err.contains("hidden module path"), "{err}");
    }

    #[test]
    fn hidden_rule_external_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".of/keys")).unwrap();
        fs::write(dir.path().join(".of/keys/signing.seed"), b"ED25519-SEED").unwrap();
        fs::write(
            dir.path().join("index.js"),
            "import seed from './.of/keys/signing.seed';\nexport default { fetch() { return new Response(seed) } };",
        )
        .unwrap();
        let spec = BundleSpec {
            root: dir.path().to_string_lossy().into_owned(),
            entry: "index.js".into(),
            main_dir: "".into(),
            rule_prefix: String::new(),
            rule_globs: vec!["**/*.seed".to_string()],
            opts: BundleOptsSpec::default(),
        };
        let err = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&spec))
            .err()
            .expect("a hidden rule-typed import must fail closed");
        assert!(err.contains("hidden module path"), "{err}");
    }
}
