//! Wire types for the `of` → `of-bundler` subprocess protocol —
//! `#[path]`-included by the helper so both sides serialize the same
//! shape. The helper lives in its own cargo workspace on purpose:
//! rolldown's dep tree enables serde_json `preserve_order` +
//! `arbitrary_precision`, and cargo feature unification would leak
//! those semantics into every crate in this workspace that shares a
//! build graph with of-local (signed desired-state docs, wire
//! shapes, golden fixtures).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Everything the bundler subprocess needs for one `bundle` call.
#[derive(Debug, Serialize, Deserialize)]
pub struct BundleSpec {
    /// Worker project root (cwd for resolution).
    pub root: String,
    /// Entry specifier, project-relative (`main` after normalization).
    pub entry: String,
    /// Dirname of `entry` (`""` for root) — emitted chunk dir.
    pub main_dir: String,
    /// `module_root` + `/` prefix (`""` at root): rule globs evaluate
    /// the path with this prefix stripped.
    pub rule_prefix: String,
    /// Flattened rule globs — a path under `rule_prefix` matching ANY
    /// of these is a rule-typed module and stays external.
    pub rule_globs: Vec<String>,
    pub opts: BundleOptsSpec,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct BundleOptsSpec {
    pub minify: Option<bool>,
    pub keep_names: Option<bool>,
    #[serde(default)]
    pub define: BTreeMap<String, String>,
    pub jsx_factory: Option<String>,
    pub jsx_fragment: Option<String>,
    #[serde(default)]
    pub nodejs_compat: bool,
    /// Worker `compatibility_date` / `compatibility_flags`. With Node.js
    /// compat (v2), built-ins workerd lacks at this date are aliased to
    /// the bundler's vendored unenv polyfills, as wrangler does. Empty
    /// date = no polyfills (older callers).
    #[serde(default)]
    pub compatibility_date: String,
    #[serde(default)]
    pub compatibility_flags: Vec<String>,
    /// Specifier rewrites applied before resolution: exact key when it
    /// ends in `$`, otherwise a prefix match (rolldown/oxc
    /// `resolve.alias` semantics). Values are absolute file paths — the
    /// config sandbox uses this to swap `@cloudflare/config` for a
    /// Workers-safe `./public` shim; wrangler module aliases are
    /// likewise resolved to exact `$` keys at pack time.
    #[serde(default)]
    pub alias: BTreeMap<String, String>,
    /// Emit a hidden source map for the entry chunk. Deploy-time
    /// bundling enables this unless the project opts out; config
    /// evaluation leaves it off because it only needs executable code.
    #[serde(default)]
    pub source_map: bool,
}

/// Stdout payload — exactly one of `ok` / `err` is set.
#[derive(Debug, Serialize, Deserialize)]
pub struct BundleOutcome {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<BundledSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BundledSpec {
    /// Bundled ESM source for `mainModule`.
    pub main_source: String,
    /// Source-map v3 JSON text for the entry chunk when requested.
    /// Lazy non-entry chunks do not have a representation in the
    /// control-plane upload contract, so only the entry map crosses
    /// this protocol boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map: Option<String>,
    /// `(module name, code)` non-entry chunks from dynamic `import()`.
    #[serde(default)]
    pub chunks: Vec<(String, String)>,
    /// `(module name, project-relative file)` rule-typed externals.
    #[serde(default)]
    pub externals: Vec<(String, String)>,
    /// Absolute paths of every file-backed module rolldown pulled into
    /// the graph (entry, relative imports, JSON modules and
    /// `node_modules` packages). Virtual modules are omitted. Sorted and
    /// deduped so callers get a deterministic list; the config sandbox
    /// reports it as the evaluation's `dependencies` (the Node loader
    /// contract).
    #[serde(default)]
    pub dependencies: Vec<String>,
}
