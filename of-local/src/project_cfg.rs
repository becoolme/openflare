//! T31/C4 — wrangler.toml / wrangler.json / wrangler.jsonc → normalized
//! `WorkerProjectConfig`, mirroring `server/src/services/workerProjectConfig/
//! wranglerSource.ts` field-for-field (same candidate order, same env-merge
//! semantics as @wdl-dev/cli `resolveWranglerConfig`, same ignore-list,
//! same typed error codes). Cross-language parity is locked by the shared
//! golden vectors in `shared/of-project-config-vectors.json`.
//!
//! Standalone extras vs the platform path:
//!   * `of.toml` (the legacy native standalone manifest) is still read,
//!     but only when no Wrangler/Cloudflare config is present;
//!   * `cloudflare.config.ts` / `.js` (the `cf` CLI programmatic format) are
//!     evaluated by Cloudflare's official `@cloudflare/config` loader in a
//!     restricted Node child process (`scripts/load-cloudflare-config.mjs`),
//!     converted to the wrangler shape, then normalized by the exact same
//!     path as a wrangler file — no second mapping table;
//!   * `wrangler.config.ts` / `.js` (Wrangler's own programmatic format) are
//!     evaluated by an embedded copy of `scripts/load-wrangler-config.mjs`
//!     in the same restricted Node child process (or in the workerd worker
//!     sandbox when `--config-sandbox=worker` is selected) and then
//!     normalized by the exact same path as a wrangler file;
//!   * a wrangler `service` entrypoint is validated and omitted KV/R2/D1
//!     resource identifiers keep an explicit auto-provisioning marker at the
//!     WorkerToml conversion boundary (documented).

#[cfg(test)]
use serde::Deserialize;
use serde_json::{Map, Value};
#[cfg(test)]
use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;

mod project_cfg_util;
use crate::worker_pkg::WorkerToml;
use crate::LocalError;

/// Deploy-config candidates, in selection order — shared with tests and
/// e2e assertions so the candidate set has a single source of truth.
pub const WRANGLER_CANDIDATES: [&str; 3] = ["wrangler.json", "wrangler.jsonc", "wrangler.toml"];
const CANDIDATES: [&str; 3] = WRANGLER_CANDIDATES;
/// Cloudflare's programmatic config (`cf` CLI format), in selection order.
/// These are evaluated, never parsed as JSON/TOML, and take precedence over
/// the wrangler family when both are present.
pub const CLOUDFLARE_CONFIG_CANDIDATES: [&str; 2] =
    ["cloudflare.config.ts", "cloudflare.config.js"];
/// Wrangler's own programmatic config format, evaluated by the Node loader
/// below and normalized through the same wrangler path as TOML/JSON files.
const WRANGLER_TS_CANDIDATES: [&str; 2] = ["wrangler.config.ts", "wrangler.config.js"];
/// Node helper that evaluates a `wrangler.config.*` and prints `{raw}`.
/// The exact source file is embedded at compile time, so an installed or
/// upgraded binary always carries the matching loader. Development can still
/// point `OF_WRANGLER_CONFIG_LOADER` at another file explicitly.
const WRANGLER_CONFIG_LOADER_EMBEDDED: &[u8] =
    include_bytes!("../../scripts/load-wrangler-config.mjs");
const WRANGLER_CONFIG_LOADER_ENV: &str = "OF_WRANGLER_CONFIG_LOADER";
/// Oldest Node runtime accepted for a programmatic wrangler config. Type
/// stripping first appeared behind `--experimental-strip-types` in 22.6;
/// from 22.18 / 23.6 it is enabled without the flag.
const WRANGLER_MIN_NODE: (u32, u32) = (22, 6);
/// Legacy native standalone manifest. Still read, but only when no
/// Wrangler/Cloudflare config is present — Wrangler is the format users
/// are told about.
const OF_TOML: &str = "of.toml";

/// True when `dir` holds any file the meta loader would act on (including
/// the formats it rejects with a specific message).
pub fn has_worker_config(dir: &Path) -> bool {
    CANDIDATES
        .iter()
        .chain(CLOUDFLARE_CONFIG_CANDIDATES.iter())
        .chain(WRANGLER_TS_CANDIDATES.iter())
        .chain(std::iter::once(&OF_TOML))
        .any(|n| dir.join(n).is_file())
}

/// Subdirectories (relative to `dir`, at most `max_depth` levels down)
/// that hold a Worker config — the "did you mean" list for a missing
/// config. Skips dependency/build/hidden directories and stops at `limit`.
pub fn find_nested_worker_configs(dir: &Path, max_depth: usize, limit: usize) -> Vec<PathBuf> {
    fn walk(
        root: &Path,
        cur: &Path,
        depth: usize,
        max: usize,
        limit: usize,
        out: &mut Vec<PathBuf>,
    ) {
        if depth > max || out.len() >= limit {
            return;
        }
        let Ok(rd) = std::fs::read_dir(cur) else {
            return;
        };
        let mut dirs: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                !n.starts_with('.')
                    && !matches!(
                        n.as_ref(),
                        "node_modules" | "target" | "dist" | "build" | "out" | "vendor"
                    )
            })
            .map(|e| e.path())
            .collect();
        dirs.sort();
        for d in dirs {
            if out.len() >= limit {
                return;
            }
            if has_worker_config(&d) {
                if let Ok(rel) = d.strip_prefix(root) {
                    out.push(rel.to_path_buf());
                }
            }
            walk(root, &d, depth + 1, max, limit, out);
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, 1, max_depth, limit, &mut out);
    out
}

/// The "no Worker config" message, modelled on wrangler's: say what was
/// looked for, point at a nested Worker if there is one, and show a
/// minimal `wrangler.jsonc` to create. `cmd` (e.g. `"of check"`) makes
/// the subdirectory hint copy-pasteable.
pub fn missing_config_message(dir: &Path, cmd: Option<&str>) -> String {
    use std::fmt::Write as _;
    let shown = if dir.as_os_str().is_empty() || dir == Path::new(".") {
        "the current directory".to_string()
    } else {
        dir.display().to_string()
    };
    let mut m = format!(
        "no Worker config found in {shown}\n\n\
         of looks for cloudflare.config.ts/js, wrangler.config.ts/js, wrangler.json, wrangler.jsonc or wrangler.toml.\n"
    );
    let nested = find_nested_worker_configs(dir, 3, 5);
    if !nested.is_empty() {
        let _ = writeln!(m, "\nFound a Worker in a subdirectory — pass its path:");
        for rel in &nested {
            let path = if dir == Path::new(".") || dir.as_os_str().is_empty() {
                rel.clone()
            } else {
                dir.join(rel)
            };
            match cmd {
                Some(c) => {
                    let _ = writeln!(m, "  {c} {}", path.display());
                }
                None => {
                    let _ = writeln!(m, "  {}", path.display());
                }
            }
        }
    }
    let date = chrono::Utc::now().format("%Y-%m-%d");
    let _ = write!(
        m,
        "\n{} create wrangler.jsonc here:\n\n  \
         {{\n    \"name\": \"worker-name\",\n    \"compatibility_date\": \"{date}\",\n    \"main\": \"src/index.ts\"\n  }}\n\n\
         or, for a static site, point assets at the build output:\n\n  \
         {{\n    \"name\": \"worker-name\",\n    \"compatibility_date\": \"{date}\",\n    \"assets\": {{ \"directory\": \"./dist\" }}\n  }}",
        if nested.is_empty() { "To deploy code from here," } else { "Or, to deploy from here," },
    );
    m
}
/// Node helper that evaluates a `cloudflare.config.*` through the official
/// loader and prints `{raw, dependencies}`. Resolved next to the `of`
/// executable (repo `target/<profile>/of` → repo root) or overridden with
/// `OF_CF_CONFIG_LOADER`.
const CF_CONFIG_LOADER_SCRIPT: &str = "scripts/load-cloudflare-config.mjs";
const CF_CONFIG_LOADER_ENV: &str = "OF_CF_CONFIG_LOADER";
const CF_NODE_ENV: &str = "OF_NODE_BIN";
/// Test/ops knob for the child-process deadline (bounded; default 60 s).
const CF_CONFIG_LOADER_TIMEOUT_ENV: &str = "OF_CF_CONFIG_LOADER_TIMEOUT_MS";
const CF_CONFIG_LOADER_TIMEOUT_MS: u64 = 60_000;
const CF_CONFIG_LOADER_TIMEOUT_RANGE_MS: std::ops::RangeInclusive<u64> = 100..=600_000;
/// Node helper for the `--config-sandbox=worker` path: bundles the config,
/// evaluates it in a workerd dynamic worker, validates and converts on the
/// trusted side. Same stdout/stderr contract as the Node loader.
const CF_CONFIG_SANDBOX_LOADER_SCRIPT: &str = "scripts/load-cloudflare-config-worker.mjs";
const CF_CONFIG_SANDBOX_LOADER_ENV: &str = "OF_CF_CONFIG_SANDBOX_LOADER";
/// Wall-clock deadline for ONE dynamic-worker evaluation (bounded; default
/// 5 s). The child-process deadline above still bounds the whole helper
/// (bundle + startup + eval); the sandbox value must stay below it.
const CF_CONFIG_SANDBOX_TIMEOUT_ENV: &str = "OF_CF_CONFIG_SANDBOX_TIMEOUT_MS";
const CF_CONFIG_SANDBOX_TIMEOUT_MS: u64 = 5_000;
const CF_CONFIG_SANDBOX_TIMEOUT_RANGE_MS: std::ops::RangeInclusive<u64> = 100..=30_000;
/// Where the sandbox finds workerd. The runtime is already pinned for every
/// `of serve` deployment; the sandbox reuses the same binary.
const CF_CONFIG_SANDBOX_WORKERD_ENV: [&str; 1] = ["OF_WORKERD_BIN"];
/// Hard caps on what the helper may hand back — the raw config itself is
/// capped at `MAX_CONFIG_BYTES`, the converted JSON is a small multiple.
const CF_CONFIG_MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const CF_CONFIG_MAX_STDERR_BYTES: usize = 64 * 1024;
/// Environment variables a `cloudflare.config.*` may rely on in the child.
/// Everything else — `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`,
/// cloud credentials, `OF_*` — is cleared, so the loader cannot be
/// redirected into arbitrary code or inherited secrets.
const CF_CHILD_ENV_ALLOW: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CACHE_HOME",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
];
const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Mirrors IGNORED_TOP_LEVEL in wranglerSource.ts.
const IGNORED_TOP_LEVEL: &[&str] = &[
    "account_id",
    "workers_dev",
    "send_metrics",
    "build",
    "tsconfig",
    // `preserve_file_names` is an upload-detail knob: additional
    // modules keep their project-relative names in the wire table
    // (deterministic, content-addressed already) — accepted and ignored.
    "preserve_file_names",
    "cwd",
    "config",
    // MIG-14: wrangler `[placement]` (CF Smart Placement / region
    // hints) — dropped; the runtime has no placement semantics.
    "placement",
    // `$schema` is the standard JSON-Schema annotation wrangler.jsonc
    // files carry (`"$schema": "node_modules/wrangler/config-schema.json"`)
    // — editor metadata, not config.
    "$schema",
    // Emitted-config bookkeeping the vite plugin writes into
    // `dist/<worker>/wrangler.json` — wrangler-internal metadata about
    // where the config came from, with no runtime semantics.
    "configPath",
    "userConfigPath",
    "topLevelName",
    "definedEnvironments",
];
/// Mirrors @wdl-dev/cli NON_INHERITABLE_ENV_KEYS — env blocks REPLACE
/// these keys wholesale instead of merging the top-level value.
const NON_INHERITABLE_ENV_KEYS: &[&str] = &[
    "analytics_engine_datasets",
    "flagship",
    "define",
    "vars",
    "d1_databases",
    "durable_objects",
    "hyperdrive",
    "ratelimits",
    "kv_namespaces",
    "r2_buckets",
    "ai_search_namespaces",
    "ai_search",
    "vectorize",
    "services",
    "queues",
    "k2",
    "send_email",
    "workflows",
    "tail_consumers",
    "streaming_tail_consumers",
    "secrets",
    "secrets_store_secrets",
    "version_metadata",
    "worker_loaders",
    "browser",
    "mtls_certificates",
];
/// Mirrors @wdl-dev/cli TOP_LEVEL_ONLY_ENV_KEYS.
const TOP_LEVEL_ONLY_ENV_KEYS: &[&str] = &["name", "keep_vars", "send_metrics"];

/// Bindings `of dev` leaves out instead of failing the session: neither
/// has a local implementation, and one missing binding should not stop
/// the whole worker from running. Deploy keeps its own verdict (`[ai]`
/// is refused there; Analytics Engine needs the platform's ingest).
pub(crate) const LOCAL_DEV_SKIPPED: &[(&str, &str)] =
    &[("analytics_engine_datasets", "Analytics Engine")];

/// Bindings `check`/`build`/`deploy` leave out with a warning. Empty
/// since Workers AI gained a provider-backed implementation; the
/// plumbing stays for the next not-yet-implemented surface.
pub(crate) const DEPLOY_SKIPPED: &[(&str, &str)] = &[];

/// Strip [`DEPLOY_SKIPPED`] keys and print one warning per binding (once
/// per process — a command may load the config more than once).
fn skip_deploy_unsupported(resolved: &mut Value) {
    static WARNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    for line in skip_unsupported(resolved, DEPLOY_SKIPPED, "on OpenFlare") {
        let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
        if !warned.contains(&line) {
            eprintln!("of: warning: {line}");
            warned.push(line);
        }
    }
}

/// Drop [`LOCAL_DEV_SKIPPED`] keys from an env-resolved raw config and
/// describe each one (`env.AI ([ai]): …`).
fn skip_local_dev_unsupported(resolved: &mut Value) -> Vec<String> {
    skip_unsupported(resolved, LOCAL_DEV_SKIPPED, "in `of dev`")
}

fn skip_unsupported(resolved: &mut Value, table: &[(&str, &str)], place: &str) -> Vec<String> {
    let Some(obj) = resolved.as_object_mut() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, why) in table {
        let Some(v) = obj.remove(*key) else {
            continue;
        };
        let entries: Vec<&Value> = match &v {
            Value::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        let names: Vec<String> = entries
            .iter()
            .filter_map(|e| e.get("binding").and_then(Value::as_str))
            .map(|n| format!("env.{n}"))
            .collect();
        let line = if names.is_empty() {
            format!("{why} is not available {place}; its bindings are left undefined")
        } else {
            format!(
                "{} ({why}) is not available {place} and will be undefined",
                names.join(", ")
            )
        };
        out.push(line);
    }
    out
}

#[derive(Debug)]
pub struct ProjectConfigError {
    pub code: &'static str,
    pub message: String,
    pub field: Option<String>,
}
impl std::fmt::Display for ProjectConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.field {
            Some(field) => write!(f, "[{}] {} ({})", self.code, self.message, field),
            None => write!(f, "[{}] {}", self.code, self.message),
        }
    }
}
impl std::error::Error for ProjectConfigError {}

fn unsupported(field: &str, what: Option<&str>) -> ProjectConfigError {
    ProjectConfigError {
        code: "OF_CONFIG_UNSUPPORTED_FIELD",
        message: format!(
            "{field}{} is not supported by the OF runtime",
            what.map(|w| format!(" ({w})")).unwrap_or_default()
        ),
        field: Some(field.into()),
    }
}
fn invalid(field: &str, what: &str) -> ProjectConfigError {
    ProjectConfigError {
        code: "OF_CONFIG_INVALID",
        message: format!("{field}: {what}"),
        field: Some(field.into()),
    }
}
fn invalid_code(code: &'static str, field: &str, what: &str) -> ProjectConfigError {
    ProjectConfigError {
        code,
        message: format!("{field}: {what}"),
        field: Some(field.into()),
    }
}

/// Emit an unmistakable stderr warning before an executable config is
/// evaluated by the unsandboxed Node child. The child is a restricted
/// process, not a security boundary: the config still runs with the
/// invoking user's filesystem and network rights.
fn warn_node_config_evaluation(config_file: &str) {
    eprintln!(
        "of: warning: {config_file} is executable configuration; evaluating it with Node runs project code under the invoking user's privileges, and project code can access files and network. Use --config-sandbox=worker to evaluate it in the workerd sandbox, and never run `of check` or `of deploy` on untrusted projects or pull requests in Node mode."
    );
}

/// Which executable config format the worker sandbox driver evaluates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxConfigFormat {
    Cloudflare,
    Wrangler,
}

impl SandboxConfigFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Wrangler => "wrangler",
        }
    }
}

/// Which config source produced the meta — surfaced for observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaSource {
    OfToml,
    Wrangler(String),
    /// A `cloudflare.config.ts`/`.js` evaluated by the official loader.
    CfConfig(String),
}

/// Where a `cloudflare.config.*` is evaluated.
///
/// `Node` is the historical default: Cloudflare's own loader runs in a
/// restricted (but unsandboxed) Node child process. `Worker` runs the same
/// loader contract inside a workerd dynamic worker (no host filesystem, no
/// outbound network) and keeps validation/conversion on the trusted side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConfigSandbox {
    /// `scripts/load-cloudflare-config.mjs` (default; unchanged behaviour).
    #[default]
    Node,
    /// `scripts/load-cloudflare-config-worker.mjs` + workerd.
    Worker,
}

impl ConfigSandbox {
    /// CLI/env spelling: `node` or `worker`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "node" => Some(Self::Node),
            "worker" => Some(Self::Worker),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Worker => "worker",
        }
    }
}

/// Load the worker meta for `worker_dir`: Cloudflare's programmatic
/// `cloudflare.config.*` first; then `wrangler.config.*` (evaluated);
/// then the wrangler family in packer order; the legacy `of.toml` only
/// when none of those exist.
pub fn load_worker_meta(worker_dir: &Path) -> Result<(WorkerToml, MetaSource), LocalError> {
    load_worker_meta_for_env(worker_dir, None)
}

/// Load worker meta from `of.toml`, `cloudflare.config.*`, or a wrangler
/// config. `--env` selects a wrangler named environment, and doubles as the
/// evaluation `mode` for `cloudflare.config.*` (that format has no env
/// blocks — the mode is its environment selector). `of.toml` has no
/// environment blocks and rejects an explicit selection.
///
/// This is the production (non-preview) entry point: it never sets
/// `isPreview`, so a config's preview branch can only be reached through
/// [`load_worker_meta_for_env_preview`] with `is_preview = true`.
pub fn load_worker_meta_for_env(
    worker_dir: &Path,
    env_name: Option<&str>,
) -> Result<(WorkerToml, MetaSource), LocalError> {
    load_worker_meta_for_env_preview(worker_dir, env_name, false)
}

/// [`load_worker_meta_for_env`] plus the `isPreview` branch: only a
/// `cloudflare.config.*` evaluation can observe it (`--preview` on the
/// loader child). Wrangler files and `of.toml` have no preview branch,
/// so they ignore the flag.
pub fn load_worker_meta_for_env_preview(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
) -> Result<(WorkerToml, MetaSource), LocalError> {
    load_worker_meta_for_env_preview_sandbox(worker_dir, env_name, is_preview, ConfigSandbox::Node)
}

/// [`load_worker_meta_for_env_preview`] with an explicit config-evaluation
/// sandbox. Both `cloudflare.config.*` and programmatic `wrangler.config.*`
/// are evaluated in the selected sandbox; static wrangler files and `of.toml`
/// are read rather than evaluated, so the sandbox choice does not affect
/// them.
pub fn load_worker_meta_for_env_preview_sandbox(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: ConfigSandbox,
) -> Result<(WorkerToml, MetaSource), LocalError> {
    load_worker_meta_with(worker_dir, env_name, is_preview, sandbox, None)
}

/// `of dev`'s meta load: like [`load_worker_meta_for_env`], but bindings
/// that have no local implementation (see [`LOCAL_DEV_SKIPPED`]) are
/// dropped instead of failing the whole session. Returns one line per
/// dropped binding so the caller can say what was left out.
pub fn load_worker_meta_for_local_dev(
    worker_dir: &Path,
    env_name: Option<&str>,
) -> Result<(WorkerToml, MetaSource, Vec<String>), LocalError> {
    let mut skipped = Vec::new();
    let (meta, src) = load_worker_meta_with(
        worker_dir,
        env_name,
        false,
        ConfigSandbox::Node,
        Some(&mut skipped),
    )?;
    Ok((meta, src, skipped))
}

/// The one meta loader. `local_dev_skipped: Some(_)` is the `of dev`
/// profile (see [`load_worker_meta_for_local_dev`]); `None` is the strict
/// deploy profile every other path uses.
pub(crate) fn load_worker_meta_with(
    worker_dir: &Path,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: ConfigSandbox,
    mut local_dev_skipped: Option<&mut Vec<String>>,
) -> Result<(WorkerToml, MetaSource), LocalError> {
    if let Some(cf) = CLOUDFLARE_CONFIG_CANDIDATES
        .iter()
        .copied()
        .find(|c| worker_dir.join(c).exists())
    {
        let (config, resolved, _shadowed) = load_cf_project_config_inner(
            worker_dir,
            cf,
            env_name,
            is_preview,
            sandbox,
            local_dev_skipped.as_deref_mut(),
        )
        .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
        let mut meta = wrangler_config_to_worker_toml(&config)
            .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
        meta.keep_vars = resolved_keep_vars(&resolved);
        return Ok((meta, MetaSource::CfConfig(cf.to_string())));
    }

    for programmatic in WRANGLER_TS_CANDIDATES {
        if worker_dir.join(programmatic).exists() {
            let (config, resolved, _shadowed) = load_wrangler_ts_project_config_inner(
                worker_dir,
                programmatic,
                env_name,
                sandbox,
                local_dev_skipped.as_deref_mut(),
            )
            .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
            let mut meta = wrangler_config_to_worker_toml(&config)
                .map_err(|e| LocalError::WorkerOwned(e.to_string()))?;
            meta.keep_vars = resolved_keep_vars(&resolved);
            return Ok((meta, MetaSource::Wrangler(programmatic.to_string())));
        }
    }

    let found: Vec<&str> = CANDIDATES
        .iter()
        .copied()
        .filter(|c| worker_dir.join(c).exists())
        .collect();
    match found.first() {
        None => {
            let of_path = worker_dir.join(OF_TOML);
            if of_path.exists() {
                return load_of_toml(&of_path, env_name);
            }
            Err(LocalError::NoWorkerConfig(worker_dir.to_path_buf()))
        }
        Some(&file) => {
            let (config, resolved, _shadowed) = load_wrangler_project_config_inner(
                worker_dir,
                None,
                env_name,
                local_dev_skipped.as_deref_mut(),
            )
            .map_err(|e| LocalError::Worker(Box::leak(e.to_string().into_boxed_str())))?;
            let mut meta = wrangler_config_to_worker_toml(&config)
                .map_err(|e| LocalError::Worker(Box::leak(e.to_string().into_boxed_str())))?;
            meta.keep_vars = resolved_keep_vars(&resolved);
            let _ = file;
            Ok((meta, MetaSource::Wrangler(found[0].to_string())))
        }
    }
}

/// Legacy native `of.toml` — read only when no Wrangler/Cloudflare
/// config exists in the directory.
fn load_of_toml(
    of_path: &Path,
    env_name: Option<&str>,
) -> Result<(WorkerToml, MetaSource), LocalError> {
    if env_name.is_some() {
        return Err(LocalError::WorkerOwned(
            "[OF_CONFIG_INVALID] --env only selects Wrangler named environments; of.toml has no env blocks".into(),
        ));
    }
    let raw = std::fs::read_to_string(of_path)
        .map_err(|e| LocalError::WorkerOwned(format!("cannot read of.toml: {e}")))?;
    if raw.len() > 64 * 1024 {
        return Err(LocalError::WorkerOwned(
            "of.toml is larger than 64 KiB".into(),
        ));
    }
    let meta: WorkerToml = toml::from_str(&raw).map_err(|e| {
        // Surface the offending span + key path so the operator can
        // fix of.toml without a guessing game — but never echo raw
        // values (vars/secrets may sit on the same lines): toml
        // renders keys in backticks and values as Debug-style double
        //-quoted spans, so only the latter are redacted (see
        // `redact_toml_message` for the escape rules).
        let msg =
            redact_toml_message(e.message()).unwrap_or_else(|| "<message redacted>".to_string());
        let where_ = e
            .span()
            .map(|r| {
                let line = raw[..r.start].matches('\n').count() + 1;
                let col = r.start - raw[..r.start].rfind('\n').map(|i| i + 1).unwrap_or(0) + 1;
                format!(" at {line}:{col}")
            })
            .unwrap_or_default();
        LocalError::WorkerOwned(format!("of.toml parse{where_}: {msg}"))
    })?;
    if !meta.route_hostnames.is_empty() || !meta.custom_domains.is_empty() {
        return Err(LocalError::WorkerOwned(
            "[OF_CONFIG_UNSUPPORTED_FIELD] of.toml does not support routeHostnames/customDomains; use hostnames for control-plane-claimable hostnames or a wrangler config for route provenance".into(),
        ));
    }
    Ok((meta, MetaSource::OfToml))
}

/// Config-file basenames that are never worker modules (module scan).
pub fn is_config_basename(name: &str) -> bool {
    name == "of.toml"
        || name == "flagship.json"
        || CANDIDATES.contains(&name)
        || matches!(
            name,
            "cloudflare.config.ts"
                | "wrangler.config.ts"
                | "cloudflare.config.js"
                | "wrangler.config.js"
        )
}

// ── cloudflare.config.ts/.js (cf CLI programmatic format) ─────────────
//
// The config is JavaScript/TypeScript, so it has to be evaluated. Instead
// of shipping an evaluator, `of` runs Cloudflare's own loader
// (`@cloudflare/config`) in a restricted Node child process and consumes
// the wrangler-shaped document it prints. From there the value takes the
// exact same `resolve_env` → `normalize_wrangler_config` path as a
// wrangler file, so there is one mapping table, not two.
//
// Security posture (documented in docs/wrangler-config.md): the child has
// a fixed cwd, a cleared environment (allowlist below), a wall-clock
// deadline, and bounded stdout/stderr. It is NOT a sandbox — the config
// executes arbitrary Node code with the invoking user's filesystem and
// network access. A real sandbox is tracked as follow-up work; nothing
// here claims otherwise.

/// Resolve the loader script: `OF_CF_CONFIG_LOADER` override, then a
/// `scripts/` directory found by walking up from the `of` executable
/// (repo `target/<profile>/of` → repo root), then the crate's own repo
/// root (works when the loader is driven from tests).
fn cf_config_loader_script() -> Result<PathBuf, ProjectConfigError> {
    if let Ok(v) = std::env::var(CF_CONFIG_LOADER_ENV) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Ok(p);
        }
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            "configLoader",
            &format!("{} does not point at a file", CF_CONFIG_LOADER_ENV),
        ));
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            let cand = anc.join(CF_CONFIG_LOADER_SCRIPT);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let cand = repo.join(CF_CONFIG_LOADER_SCRIPT);
    if cand.is_file() {
        return Ok(cand);
    }
    Err(invalid_code(
        "OF_CONFIG_LOADER_FAILED",
        "configLoader",
        &format!(
            "cannot find {CF_CONFIG_LOADER_SCRIPT} next to the of executable — install it or set {CF_CONFIG_LOADER_ENV}"
        ),
    ))
}

/// Node binary: `OF_NODE_BIN` override (must be a file), else `node` from
/// the child's allowlisted `PATH`.
fn cf_node_bin() -> Result<std::ffi::OsString, ProjectConfigError> {
    if let Ok(v) = std::env::var(CF_NODE_ENV) {
        if v.is_empty() {
            return Err(invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                "nodeBin",
                &format!("{CF_NODE_ENV} is empty"),
            ));
        }
        let p = PathBuf::from(&v);
        if !p.is_file() {
            return Err(invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                "nodeBin",
                &format!(
                    "{CF_NODE_ENV} does not point at a file - install Node.js or correct {CF_NODE_ENV}"
                ),
            ));
        }
        // Like the loader override, this path is interpreted before the
        // child is moved into the worker project directory. Absolutize it
        // without resolving symlinks: version-manager shims can depend on
        // the symlink path the operator selected.
        let p = std::path::absolute(&p).map_err(|e| {
            invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                "nodeBin",
                &format!("cannot make {CF_NODE_ENV} absolute: {e}"),
            )
        })?;
        return Ok(p.into_os_string());
    }
    Ok(std::ffi::OsString::from("node"))
}

fn parse_node_version(stdout: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut parts = text.trim().trim_start_matches('v').split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn node_at_least(version: (u32, u32), minimum: (u32, u32)) -> bool {
    version.0 > minimum.0 || (version.0 == minimum.0 && version.1 >= minimum.1)
}

fn node_type_stripping_default(version: (u32, u32)) -> bool {
    version.0 >= 24 || (version.0 == 23 && version.1 >= 6) || (version.0 == 22 && version.1 >= 18)
}

/// Probe the exact Node binary before evaluating a programmatic wrangler
/// config. Without this check an old runtime dies on the type-stripping
/// flag before the helper can print its own diagnostic, leaving users with
/// Node's raw option parser error instead of the dependency they need to
/// fix. The probe runs in the project directory because the evaluation does:
/// version-manager shims may select a different runtime by working directory.
fn ensure_wrangler_node_runtime(
    node: &std::ffi::OsString,
    project_dir: &Path,
    config_file: &str,
) -> Result<(u32, u32), ProjectConfigError> {
    const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let action = format!("install Node.js 24+ or set {CF_NODE_ENV} to a supported Node.js runtime");
    let mut cmd = std::process::Command::new(node);
    cmd.arg("--version").current_dir(project_dir);
    let probe = run_cf_loader_child(cmd, config_file, PROBE_TIMEOUT).map_err(|e| {
        if e.code == "OF_CONFIG_LOADER_TIMEOUT" {
            invalid_code(
                "OF_CONFIG_LOADER_TIMEOUT",
                config_file,
                &format!(
                    "probing the Node.js version needed to evaluate {config_file} exceeded {} ms - {action}",
                    PROBE_TIMEOUT.as_millis()
                ),
            )
        } else {
            e
        }
    });
    let (status, stdout, _stderr, _truncated) = probe?;
    if !status.success() {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!("cannot run Node.js to evaluate {config_file} - {action}"),
        ));
    }
    let Some(version) = parse_node_version(&stdout) else {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!(
                "cannot determine the Node.js version needed to evaluate {config_file} - {action}"
            ),
        ));
    };
    if !node_at_least(version, WRANGLER_MIN_NODE) {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!(
                "wrangler config evaluation requires Node.js >= {}.{} (found v{}.{}) - {}",
                WRANGLER_MIN_NODE.0, WRANGLER_MIN_NODE.1, version.0, version.1, action
            ),
        ));
    }
    Ok(version)
}

fn cf_config_loader_timeout() -> std::time::Duration {
    let ms = std::env::var(CF_CONFIG_LOADER_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| CF_CONFIG_LOADER_TIMEOUT_RANGE_MS.contains(ms))
        .unwrap_or(CF_CONFIG_LOADER_TIMEOUT_MS);
    std::time::Duration::from_millis(ms)
}

/// Put the child in its own session/process group so a deadline kill takes
/// the whole config-evaluation tree, not just the `node` process. The config
/// may spawn helpers of its own; without this a killed `node` can leave them
/// behind (and keep the pipes open).
#[cfg(unix)]
fn cf_child_new_process_group(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `setsid` is async-signal-safe and runs in the forked child
    // between fork and exec; it only changes that child's session. Returning
    // an error here aborts the spawn instead of exec'ing the helper.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn cf_child_new_process_group(_cmd: &mut std::process::Command) {}

/// Kill the child's process group (Unix) and reap the direct child.
fn cf_kill_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        // SAFETY: `pid` is the child we just spawned as its own session
        // leader, so `-pid` names exactly that new group; killing it cannot
        // reach the parent's group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Read at most `cap` bytes; `true` when the source had more to give.
/// The reader is dropped after the cap so an oversized helper cannot
/// fill the pipe (it gets EPIPE instead of blocking the parent).
fn read_capped<R: std::io::Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > cap {
                    buf.extend_from_slice(&chunk[..cap - buf.len()]);
                    truncated = true;
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

/// The helper writes one JSON payload line to stdout, but a config may
/// `console.log()` while it is evaluated (it runs in the same process), so
/// the payload is the last parseable JSON object line rather than the whole
/// stream. User output is never interpreted: only `raw`/`dependencies` are
/// read, and the value still goes through the wrangler normalization.
fn cf_loader_payload(stdout: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines().rev() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    None
}

/// The helper's stable stderr contract: `{error, message, issues?}` on a
/// single line. Falls back to the (bounded, whitespace-collapsed) text.
fn cf_helper_failure(stderr: &[u8]) -> (Option<String>, String) {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().rev().find(|l| !l.trim().is_empty());
    if let Some(line) = line {
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            let code = v.get("error").and_then(|e| e.as_str()).map(str::to_string);
            let msg = v
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("config evaluation failed");
            return (code, msg.to_string());
        }
        let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            return (None, collapsed.chars().take(512).collect());
        }
    }
    (None, "config evaluation failed without a diagnostic".into())
}

/// Map a helper exit status + its typed stderr code onto the public error
/// codes. The helper's own code is only honoured for the three codes this
/// module defines — anything else is a generic loader failure.
fn cf_error_code(status: std::process::ExitStatus, helper_code: Option<&str>) -> &'static str {
    // Exit 2 is the helper's "zod rejected the config" contract (both
    // helpers use it).
    if status.code() == Some(2) {
        return "OF_CONFIG_INVALID";
    }
    match helper_code {
        Some("OF_CONFIG_LOADER_TIMEOUT") => "OF_CONFIG_LOADER_TIMEOUT",
        Some("OF_CONFIG_INVALID") => "OF_CONFIG_INVALID",
        _ => "OF_CONFIG_LOADER_FAILED",
    }
}

/// Spawn a config-loader child in its own process group, drain stdout/stderr
/// with caps, and enforce the child-process deadline. Shared by the Node
/// loader and the worker sandbox so their timeout/kill behaviour is one
/// implementation.
fn run_cf_loader_child(
    mut cmd: std::process::Command,
    config_file: &str,
    timeout: std::time::Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>, bool), ProjectConfigError> {
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for key in CF_CHILD_ENV_ALLOW {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    cf_child_new_process_group(&mut cmd);

    let mut child = cmd.spawn().map_err(|e| {
        invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!(
                "cannot start node ({e}) — Node.js is required to evaluate {config_file}; install Node and/or set {CF_NODE_ENV}"
            ),
        )
    })?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "loader stdout unavailable",
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "loader stderr unavailable",
        ));
    };
    // Readers drain both pipes concurrently (a full stderr pipe would
    // otherwise block the child) and report over a channel: results are
    // awaited with a bound, so a config that leaks an inherited pipe cannot
    // hang `of deploy`.
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = out_tx.send(read_capped(stdout_pipe, CF_CONFIG_MAX_STDOUT_BYTES));
    });
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = err_tx.send(read_capped(stderr_pipe, CF_CONFIG_MAX_STDERR_BYTES));
    });
    let pipe_drain_timeout = std::time::Duration::from_secs(5);

    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    cf_kill_child(&mut child);
                    return Err(invalid_code(
                        "OF_CONFIG_LOADER_TIMEOUT",
                        config_file,
                        &format!(
                            "evaluating {} exceeded {} ms — set {CF_CONFIG_LOADER_TIMEOUT_ENV} to raise the deadline",
                            config_file,
                            timeout.as_millis()
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                cf_kill_child(&mut child);
                return Err(invalid_code(
                    "OF_CONFIG_LOADER_FAILED",
                    config_file,
                    &format!("cannot wait for the config loader: {e}"),
                ));
            }
        }
    };
    let (stdout, stdout_truncated) = out_rx.recv_timeout(pipe_drain_timeout).map_err(|_| {
        invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "loader stdout did not close — a spawned process may be holding it",
        )
    })?;
    // stderr is diagnostic only; a drain timeout there must not mask the
    // exit status we already have.
    let stderr = err_rx
        .recv_timeout(pipe_drain_timeout)
        .map(|(bytes, _)| bytes)
        .unwrap_or_default();
    Ok((status, stdout, stderr, stdout_truncated))
}

/// Parse `{raw, dependencies}` from a helper's stdout, enforcing the wire
/// shape both helpers share.
fn cf_loader_document(stdout: &[u8], config_file: &str) -> Result<Value, ProjectConfigError> {
    let doc: Value = cf_loader_payload(stdout).ok_or_else(|| {
        invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "loader produced invalid JSON: no JSON object line on stdout",
        )
    })?;
    let raw = doc
        .get("raw")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                config_file,
                "loader output has no `raw` object",
            )
        })?;
    if let Some(deps) = doc.get("dependencies") {
        if !deps
            .as_array()
            .map(|a| a.iter().all(|d| d.as_str().is_some()))
            .unwrap_or(false)
        {
            return Err(invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                config_file,
                "loader `dependencies` must be an array of strings",
            ));
        }
    }
    if !is_json_value(&raw) {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "loader output is not representable as JSON",
        ));
    }
    Ok(raw)
}

/// Fail a helper invocation with the helper's typed diagnostic.
fn cf_loader_status_error(
    status: std::process::ExitStatus,
    stderr: &[u8],
    config_file: &str,
) -> ProjectConfigError {
    let (helper_code, message) = cf_helper_failure(stderr);
    let code = cf_error_code(status, helper_code.as_deref());
    let status_text = status
        .code()
        .map(|c| format!("exit {c}"))
        .unwrap_or_else(|| "killed by signal".into());
    invalid_code(code, config_file, &format!("{message} ({status_text})"))
}

/// Run the Node helper for `config_file` inside `project_dir` and return
/// the raw (wrangler-shaped) config object. `is_preview` maps onto the
/// helper's `--preview` flag (the `isPreview` argument Cloudflare's own
/// loader hands to `defineConfig`); it is only ever `true` for
/// `of deploy --preview`.
fn run_cf_config_loader(
    project_dir: &Path,
    config_file: &str,
    env_name: Option<&str>,
    is_preview: bool,
) -> Result<Value, ProjectConfigError> {
    let config_path = std::fs::canonicalize(project_dir.join(config_file)).map_err(|_| {
        invalid_code(
            "OF_CONFIG_NOT_FOUND",
            config_file,
            "cannot resolve config file path",
        )
    })?;
    let script = cf_config_loader_script()?;
    let node = cf_node_bin()?;
    warn_node_config_evaluation(config_file);

    let mut cmd = std::process::Command::new(&node);
    cmd.arg(&script).arg(&config_path);
    if let Some(name) = env_name {
        cmd.arg("--mode").arg(name);
    }
    if is_preview {
        // `defineConfig(({ isPreview }) => …)` — the production deploy
        // never passes this, so its branch can never be selected by
        // accident (the helper's flag is additive, not a default).
        cmd.arg("--preview");
    }
    cmd.current_dir(project_dir);

    let (status, stdout, stderr, truncated) =
        run_cf_loader_child(cmd, config_file, cf_config_loader_timeout())?;
    if truncated {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!("loader output exceeds {CF_CONFIG_MAX_STDOUT_BYTES} bytes"),
        ));
    }
    if !status.success() {
        return Err(cf_loader_status_error(status, &stderr, config_file));
    }
    cf_loader_document(&stdout, config_file)
}

/// Run the worker sandbox helper. It bundles the config, evaluates it in a
/// workerd dynamic worker, and returns the same `{raw, dependencies}`
/// document the Node helper prints; validation and conversion happen in the
/// helper's trusted process, never inside the dynamic worker.
fn run_config_sandbox(
    project_dir: &Path,
    config_file: &str,
    env_name: Option<&str>,
    is_preview: bool,
    format: SandboxConfigFormat,
) -> Result<Value, ProjectConfigError> {
    let config_path = std::fs::canonicalize(project_dir.join(config_file)).map_err(|_| {
        invalid_code(
            "OF_CONFIG_NOT_FOUND",
            config_file,
            "cannot resolve config file path",
        )
    })?;
    let size = std::fs::metadata(&config_path)
        .map(|m| m.len())
        .unwrap_or(0);
    if size as usize > MAX_CONFIG_BYTES {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!("config file exceeds {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    let script = cf_sandbox_loader_script()?;
    let node = cf_node_bin()?;
    let bundler = crate::bundle::bundler_path().map_err(|_| {
        invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            "of-bundler helper not found (set OF_BUNDLER or install a release build)",
        )
    })?;
    let workerd = cf_sandbox_workerd()?;
    let timeout = cf_sandbox_timeout();

    let mut cmd = std::process::Command::new(&node);
    cmd.arg(&script).arg(&config_path);
    if format != SandboxConfigFormat::Cloudflare {
        cmd.arg("--format").arg(format.as_str());
    }
    if let Some(name) = env_name {
        cmd.arg("--mode").arg(name);
    }
    if is_preview {
        cmd.arg("--preview");
    }
    cmd.arg("--timeout-ms").arg(timeout.as_millis().to_string());
    cmd.arg("--bundler").arg(&bundler);
    cmd.arg("--workerd").arg(&workerd);
    cmd.current_dir(project_dir);

    // The bundle (<=30 s), workerd startup (<=15 s) and the evaluation
    // deadline are phases inside this child; keep the outer deadline above
    // their sum unless the operator set a larger one explicitly.
    let outer = cf_config_loader_timeout().max(timeout + std::time::Duration::from_millis(45_000));
    let (status, stdout, stderr, truncated) = run_cf_loader_child(cmd, config_file, outer)?;
    if truncated {
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            config_file,
            &format!("loader output exceeds {CF_CONFIG_MAX_STDOUT_BYTES} bytes"),
        ));
    }
    if !status.success() {
        return Err(cf_loader_status_error(status, &stderr, config_file));
    }
    cf_loader_document(&stdout, config_file)
}

fn cf_sandbox_loader_script() -> Result<PathBuf, ProjectConfigError> {
    if let Ok(v) = std::env::var(CF_CONFIG_SANDBOX_LOADER_ENV) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Ok(p);
        }
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            "configSandboxLoader",
            &format!("{CF_CONFIG_SANDBOX_LOADER_ENV} does not point at a file"),
        ));
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            let cand = anc.join(CF_CONFIG_SANDBOX_LOADER_SCRIPT);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    let cand = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(CF_CONFIG_SANDBOX_LOADER_SCRIPT);
    if cand.is_file() {
        return Ok(cand);
    }
    Err(invalid_code(
        "OF_CONFIG_LOADER_FAILED",
        "configSandboxLoader",
        &format!(
            "cannot find {CF_CONFIG_SANDBOX_LOADER_SCRIPT} next to the of executable — install it or set {CF_CONFIG_SANDBOX_LOADER_ENV}"
        ),
    ))
}

fn cf_sandbox_timeout() -> std::time::Duration {
    let ms = std::env::var(CF_CONFIG_SANDBOX_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| CF_CONFIG_SANDBOX_TIMEOUT_RANGE_MS.contains(ms))
        .unwrap_or(CF_CONFIG_SANDBOX_TIMEOUT_MS);
    std::time::Duration::from_millis(ms)
}

fn cf_sandbox_workerd() -> Result<PathBuf, ProjectConfigError> {
    for name in CF_CONFIG_SANDBOX_WORKERD_ENV {
        if let Ok(v) = std::env::var(name) {
            let p = PathBuf::from(v);
            if p.is_file() {
                return Ok(p);
            }
            return Err(invalid_code(
                "OF_CONFIG_LOADER_FAILED",
                "configSandboxWorkerd",
                &format!("{name} does not point at a file"),
            ));
        }
    }
    // The pinned workerd `of dev` fetched into the cache works here too.
    if let Ok(Some(pin)) = crate::workerd_fetch::pinned_for_host(crate::dev::WORKERD_LOCK) {
        if let Some(c) = crate::workerd_fetch::cached_path(&pin) {
            if c.is_file() {
                return Ok(c);
            }
        }
    }
    Err(invalid_code(
        "OF_CONFIG_LOADER_FAILED",
        "configSandboxWorkerd",
        &format!(
            "the worker config sandbox needs workerd — set {} (or use --config-sandbox=node)",
            CF_CONFIG_SANDBOX_WORKERD_ENV[0]
        ),
    ))
}

/// `convertToWranglerConfig` reports `cf-worker` entrypoints as absolute
/// paths anchored at the config file. The packer works in project-relative
/// paths, so rebase `main` onto the worker directory and fail closed on
/// anything that resolves outside it (a symlink or `../` must not widen
/// what a config can package).
fn rebase_cf_main(
    raw: &mut Value,
    project_dir: &Path,
    config_file: &str,
) -> Result<(), ProjectConfigError> {
    let Some(main) = raw.get("main").and_then(|m| m.as_str()) else {
        return Ok(());
    };
    let main = main.trim().to_string();
    if main.is_empty() {
        // normalize_wrangler_config reports the empty `main`.
        return Ok(());
    }
    let resolved = Path::new(&main);
    let relative = if resolved.is_absolute() {
        let canonical = std::fs::canonicalize(resolved).map_err(|_| {
            invalid(
                "main",
                "entrypoint does not exist or cannot be resolved (see `worker.entrypoint`)",
            )
        })?;
        let root = std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
        let rel = canonical.strip_prefix(&root).map_err(|_| {
            unsupported(
                "main",
                Some("worker.entrypoint must resolve inside the worker directory"),
            )
        })?;
        rel.to_string_lossy().replace('\\', "/")
    } else {
        main.strip_prefix("./").unwrap_or(&main).to_string()
    };
    if relative.is_empty()
        || relative.starts_with('/')
        || relative
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(invalid(
            "main",
            &format!("{config_file}: worker.entrypoint must be a project-relative file path"),
        ));
    }
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("main".into(), Value::from(relative));
    }
    Ok(())
}

/// Evaluate a `cloudflare.config.*` and run it through the shared wrangler
/// normalization. `env_name` is passed to the loader as `--mode`; the
/// format has no `[env.*]` blocks, so env resolution runs in pass-through
/// mode. `is_preview` is passed as `--preview`, so
/// `defineConfig(({ isPreview }) => …)` takes its preview branch ONLY for
/// `of deploy --preview`. Returns (normalized config, resolved raw
/// object, shadowed files).
pub fn load_cf_project_config(
    project_dir: &Path,
    config_file: &str,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: ConfigSandbox,
) -> Result<(Value, Value, Vec<String>), ProjectConfigError> {
    load_cf_project_config_inner(
        project_dir,
        config_file,
        env_name,
        is_preview,
        sandbox,
        None,
    )
}

fn load_cf_project_config_inner(
    project_dir: &Path,
    config_file: &str,
    env_name: Option<&str>,
    is_preview: bool,
    sandbox: ConfigSandbox,
    local_dev_skipped: Option<&mut Vec<String>>,
) -> Result<(Value, Value, Vec<String>), ProjectConfigError> {
    if !CLOUDFLARE_CONFIG_CANDIDATES.contains(&config_file) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "configFile",
            &format!(
                "expected one of {} (got '{config_file}')",
                CLOUDFLARE_CONFIG_CANDIDATES.join(", ")
            ),
        ));
    }
    if !project_dir.join(config_file).exists() {
        return Err(invalid_code(
            "OF_CONFIG_NOT_FOUND",
            "configFile",
            &format!("config file not found in project: {config_file}"),
        ));
    }
    let mut raw = match sandbox {
        ConfigSandbox::Node => {
            run_cf_config_loader(project_dir, config_file, env_name, is_preview)?
        }
        ConfigSandbox::Worker => run_config_sandbox(
            project_dir,
            config_file,
            env_name,
            is_preview,
            SandboxConfigFormat::Cloudflare,
        )?,
    };
    rebase_cf_main(&mut raw, project_dir, config_file)?;
    let mut resolved = resolve_env(&raw, None, config_file)?;
    match local_dev_skipped {
        Some(skipped) => skipped.extend(skip_local_dev_unsupported(&mut resolved)),
        None => skip_deploy_unsupported(&mut resolved),
    }
    let config = normalize_wrangler_config(&resolved, config_file)?;
    let shadowed = CANDIDATES
        .iter()
        .filter(|c| project_dir.join(c).exists())
        .map(|s| s.to_string())
        .collect();
    Ok((config, resolved, shadowed))
}

fn wrangler_config_loader_script() -> Result<PathBuf, ProjectConfigError> {
    if let Ok(v) = std::env::var(WRANGLER_CONFIG_LOADER_ENV) {
        let p = PathBuf::from(v);
        if p.is_file() {
            // The child runs with the worker project as its cwd, so resolve
            // a relative override against the parent's cwd now. Do not
            // canonicalize away symlinks: an override is the exact file the
            // developer selected.
            return std::path::absolute(&p).map_err(|e| {
                invalid_code(
                    "OF_CONFIG_LOADER_FAILED",
                    "configLoader",
                    &format!("cannot make {WRANGLER_CONFIG_LOADER_ENV} absolute: {e}"),
                )
            });
        }
        return Err(invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            "configLoader",
            &format!("{WRANGLER_CONFIG_LOADER_ENV} does not point at a file"),
        ));
    }
    crate::embedded_resource::materialize(
        "of-wrangler-config-loader",
        WRANGLER_CONFIG_LOADER_EMBEDDED,
        0o600,
        "mjs",
    )
    .map_err(|e| {
        invalid_code(
            "OF_CONFIG_LOADER_FAILED",
            "configLoader",
            &format!("cannot materialize the embedded wrangler config loader: {e}"),
        )
    })
}

/// Evaluate a `wrangler.config.ts`/`.js` in the selected sandbox and
/// normalize the result exactly like a wrangler TOML/JSON file. Node mode
/// uses the embedded restricted child loader (with an explicit warning);
/// worker mode runs the workerd sandbox driver without invoking the Node
/// config loader.
fn load_wrangler_ts_project_config_inner(
    project_dir: &Path,
    config_file: &str,
    env_name: Option<&str>,
    sandbox: ConfigSandbox,
    local_dev_skipped: Option<&mut Vec<String>>,
) -> Result<(Value, Value, Vec<String>), ProjectConfigError> {
    if !WRANGLER_TS_CANDIDATES.contains(&config_file) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "configFile",
            &format!(
                "expected one of {} (got '{config_file}')",
                WRANGLER_TS_CANDIDATES.join(", ")
            ),
        ));
    }
    let raw = match sandbox {
        ConfigSandbox::Worker => run_config_sandbox(
            project_dir,
            config_file,
            None,
            false,
            SandboxConfigFormat::Wrangler,
        )?,
        ConfigSandbox::Node => {
            let config_path =
                std::fs::canonicalize(project_dir.join(config_file)).map_err(|_| {
                    invalid_code(
                        "OF_CONFIG_NOT_FOUND",
                        config_file,
                        "config file not found in project",
                    )
                })?;
            let size = std::fs::metadata(&config_path)
                .map(|m| m.len())
                .unwrap_or(0);
            if size as usize > MAX_CONFIG_BYTES {
                return Err(invalid_code(
                    "OF_CONFIG_LOADER_FAILED",
                    config_file,
                    &format!("config file exceeds {MAX_CONFIG_BYTES} bytes"),
                ));
            }
            let script = wrangler_config_loader_script()?;
            let node = cf_node_bin()?;
            let node_version = ensure_wrangler_node_runtime(&node, project_dir, config_file)?;
            warn_node_config_evaluation(config_file);
            let mut cmd = std::process::Command::new(&node);
            if !node_type_stripping_default(node_version) {
                cmd.arg("--experimental-strip-types");
            }
            cmd.arg(&script).arg(&config_path);
            cmd.current_dir(project_dir);
            let (status, stdout, stderr, truncated) =
                run_cf_loader_child(cmd, config_file, cf_config_loader_timeout())?;
            if truncated {
                return Err(invalid_code(
                    "OF_CONFIG_LOADER_FAILED",
                    config_file,
                    &format!("loader output exceeds {CF_CONFIG_MAX_STDOUT_BYTES} bytes"),
                ));
            }
            if !status.success() {
                return Err(cf_loader_status_error(status, &stderr, config_file));
            }
            cf_loader_document(&stdout, config_file)?
        }
    };
    let mut resolved = resolve_env(&raw, env_name, config_file)?;
    match local_dev_skipped {
        Some(skipped) => skipped.extend(skip_local_dev_unsupported(&mut resolved)),
        None => skip_deploy_unsupported(&mut resolved),
    }
    let config = normalize_wrangler_config(&resolved, config_file)?;
    let shadowed = CANDIDATES
        .iter()
        .filter(|c| project_dir.join(c).exists())
        .map(|s| s.to_string())
        .collect();
    Ok((config, resolved, shadowed))
}

// ── parsing ──────────────────────────────────────────────────────────

/// Minimal JSONC → JSON: strips a UTF-8 BOM, `//` and `/* */` comments
/// outside strings, and trailing commas (wrangler's `allowTrailingComma`).
/// Two passes — comment stripping first so the comma lookahead only ever
/// sees structural characters.
/// `custombuild` reuses the jsonc scrubber for its independent read
/// of the `[build]` table.
pub(crate) fn jsonc_to_json_pub(src: &str) -> Result<String, String> {
    jsonc_to_json(src).map_err(|e| e.to_string())
}

fn jsonc_to_json(src: &str) -> Result<String, ProjectConfigError> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    // pass 1: comments
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '/' => match chars.peek() {
                Some('/') => {
                    for n in chars.by_ref() {
                        if n == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    let mut closed = false;
                    let mut last = '\0';
                    for n in chars.by_ref() {
                        if last == '*' && n == '/' {
                            closed = true;
                            break;
                        }
                        if n == '\n' {
                            out.push('\n');
                        }
                        last = n;
                    }
                    if !closed {
                        return Err(invalid_code(
                            "OF_CONFIG_INVALID",
                            "jsonc",
                            "unterminated block comment",
                        ));
                    }
                }
                _ => out.push(c),
            },
            _ => out.push(c),
        }
    }
    if in_string {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "jsonc",
            "unterminated string",
        ));
    }
    // pass 2: trailing commas (comments are gone — lookahead only sees
    // whitespace between `,` and the next structural char).
    let stripped = out;
    let mut final_out = String::with_capacity(stripped.len());
    let mut it = stripped.chars().peekable();
    let mut in_string = false;
    while let Some(c) = it.next() {
        if in_string {
            final_out.push(c);
            if c == '\\' {
                if let Some(n) = it.next() {
                    final_out.push(n);
                }
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                final_out.push(c);
            }
            ',' => {
                let mut lookahead = it.clone();
                let mut trailing = false;
                while let Some(n) = lookahead.next() {
                    match n {
                        ' ' | '\t' | '\n' | '\r' => continue,
                        ']' | '}' => {
                            trailing = true;
                            break;
                        }
                        _ => break,
                    }
                }
                if !trailing {
                    final_out.push(',');
                } else {
                    final_out.push(' ');
                }
            }
            _ => final_out.push(c),
        }
    }
    Ok(final_out)
}

fn toml_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        toml::Value::Boolean(b) => Value::from(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => Value::Object(
            t.iter()
                .map(|(k, v)| (k.clone(), toml_to_json(v)))
                .collect(),
        ),
    }
}

fn parse_config_file(path: &Path, name: &str) -> Result<Value, ProjectConfigError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|_| invalid_code("OF_CONFIG_NOT_FOUND", name, "cannot read config file"))?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(invalid_code("OF_CONFIG_INVALID", name, "exceeds 256 KiB"));
    }
    if name.ends_with(".toml") {
        let v: toml::Value = toml::from_str(&raw)
            .map_err(|e| invalid_code("OF_CONFIG_INVALID", name, &e.to_string()))?;
        Ok(toml_to_json(&v))
    } else {
        let json = jsonc_to_json(&raw)?;
        serde_json::from_str(&json)
            .map_err(|e| invalid_code("OF_CONFIG_INVALID", name, &e.to_string()))
    }
}

// ── env resolution (mirrors @wdl-dev/cli resolveWranglerConfig) ───────

fn named_envs(cfg: &Map<String, Value>) -> Vec<String> {
    cfg.get("env")
        .and_then(|e| e.as_object())
        .map(|e| e.keys().cloned().collect())
        .unwrap_or_default()
}

pub fn resolve_env(
    cfg: &Value,
    env_name: Option<&str>,
    file: &str,
) -> Result<Value, ProjectConfigError> {
    let cfg_obj = cfg
        .as_object()
        .ok_or_else(|| invalid_code("OF_CONFIG_INVALID", file, "config must be an object"))?;
    let envs = named_envs(cfg_obj);
    if env_name.is_none() {
        if !envs.is_empty() {
            // Wrangler semantics: without `--env` the top-level config
            // IS the default environment — the env blocks stay dormant
            // rather than erroring. Strip `env` like the selected path.
            let mut resolved = Map::new();
            for (k, v) in cfg_obj {
                if k != "env" {
                    resolved.insert(k.clone(), v.clone());
                }
            }
            return Ok(Value::Object(resolved));
        }
        return Ok(cfg.clone());
    }
    let name = env_name.unwrap();
    if envs.is_empty() {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "env",
            &format!("environment \"{name}\" requested but no [env] config exists"),
        ));
    }
    let env_table = cfg_obj.get("env").and_then(|e| e.as_object()).unwrap();
    let env_cfg = env_table
        .get(name)
        .ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "env",
                &format!(
                    "environment \"{name}\" not found (available: {})",
                    envs.join(", ")
                ),
            )
        })?
        .as_object()
        .ok_or_else(|| invalid_code("OF_CONFIG_INVALID", "env", "env must be an object"))?;
    for key in env_cfg.keys() {
        if TOP_LEVEL_ONLY_ENV_KEYS.contains(&key.as_str()) {
            return Err(invalid_code(
                "OF_CONFIG_INVALID",
                "env",
                &format!("env.{name}.{key} is top-level only"),
            ));
        }
    }
    let mut resolved = Map::new();
    for (k, v) in cfg_obj {
        if k == "env" || k == "__proto__" || NON_INHERITABLE_ENV_KEYS.contains(&k.as_str()) {
            continue;
        }
        resolved.insert(k.clone(), v.clone());
    }
    for (k, v) in env_cfg {
        if k == "__proto__" {
            continue;
        }
        // `observability` is an inherited table, not a replace-only
        // list: an env block that only tunes e.g.
        // `logs.head_sampling_rate` must not silently reset the
        // top-level `enabled = false` back to the default `true`
        // (fail-open on a privacy/collection gate). Deep-merge the
        // table (and its `logs` sub-table) so the env value overrides
        // exactly the keys it declares.
        if k == "observability" {
            if let (Some(base), Some(over)) =
                (resolved.get(k).and_then(Value::as_object), v.as_object())
            {
                let mut merged = base.clone();
                for (ok, ov) in over {
                    if ok == "logs" {
                        if let (Some(b), Some(o)) =
                            (merged.get(ok).and_then(Value::as_object), ov.as_object())
                        {
                            let mut logs = b.clone();
                            for (lk, lv) in o {
                                logs.insert(lk.clone(), lv.clone());
                            }
                            merged.insert(ok.clone(), Value::Object(logs));
                            continue;
                        }
                    }
                    merged.insert(ok.clone(), ov.clone());
                }
                resolved.insert(k.clone(), Value::Object(merged));
                continue;
            }
        }
        resolved.insert(k.clone(), v.clone());
    }
    Ok(Value::Object(resolved))
}

// ── normalization (mirrors normalizeWranglerConfig) ──────────────────

fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str, ProjectConfigError> {
    match v.as_str().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(s) => Ok(s),
        None => Err(invalid(field, "must be a non-empty string")),
    }
}
fn req_bool(v: &Value, field: &str) -> Result<bool, ProjectConfigError> {
    v.as_bool()
        .ok_or_else(|| invalid(field, "must be a boolean"))
}
fn resolved_keep_vars(resolved: &Value) -> bool {
    resolved
        .get("keep_vars")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
fn opt_str<'a>(v: Option<&'a Value>, field: &str) -> Result<Option<&'a str>, ProjectConfigError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(req_str(v, field)?)),
    }
}
fn opt_str_list<'a>(v: Option<&'a Value>, field: &str) -> Result<Vec<&'a str>, ProjectConfigError> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| req_str(i, field))
            .collect::<Result<Vec<_>, _>>(),
        Some(_) => Err(invalid(field, "must be an array of strings")),
    }
}

/// Same restrictive shape as snapshot-protocol `valid_email`: one `@`,
/// non-empty local/domain, dotted domain, RFC size caps, limited
/// ASCII. Normalize-time fail closed mirrors desired-state validation.
pub(crate) fn valid_email(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && !domain.is_empty()
        && domain.len() <= 253
        && addr.len() <= 254
        && domain.contains('.')
        && addr.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+' | b'%')
        })
}

fn opt_u64(v: Option<&Value>, field: &str) -> Result<Option<u64>, ProjectConfigError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) => Ok(Some(n)),
            None => Err(invalid(field, "must be a non-negative integer")),
        },
    }
}
fn opt_bool(v: Option<&Value>, field: &str) -> Result<Option<bool>, ProjectConfigError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| invalid(field, "must be a boolean")),
    }
}
fn opt_rate(v: Option<&Value>, field: &str) -> Result<Option<f64>, ProjectConfigError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_f64().filter(|f| f.is_finite()) {
            Some(f) => Ok(Some(f)),
            None => Err(invalid(field, "must be a finite number")),
        },
    }
}
fn table_list<'a>(
    v: &'a Value,
    field: &str,
) -> Result<Vec<&'a Map<String, Value>>, ProjectConfigError> {
    let arr = v
        .as_array()
        .ok_or_else(|| invalid(field, "must be an array of tables"))?;
    arr.iter()
        .enumerate()
        .map(|(i, e)| {
            e.as_object()
                .ok_or_else(|| invalid(&format!("{field}[{i}]"), "must be a table"))
        })
        .collect()
}
/// TOML/JSONC values are JSON-representable by construction — the only
/// non-JSON shape a TOML parser can yield is an empty/heterogeneous
/// weirdness; numbers must be finite.
fn is_json_value(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_f64().map(|f| f.is_finite()).unwrap_or(true),
        Value::Array(a) => a.iter().all(is_json_value),
        Value::Object(o) => o.values().all(is_json_value),
        _ => true,
    }
}

/// CF `custom_domain` route: `pattern` is the hostname itself — a bare
/// lowercase FQDN (>=2 labels), no wildcard, no path, no port. The same
/// strict rule `snapshot-protocol` applies to wire `hostnames`, so a
/// config that would be rejected downstream fails here instead.
fn validate_custom_domain(pattern: &str, field: &str) -> Result<String, ProjectConfigError> {
    let h = pattern.trim().to_lowercase();
    if h.contains('*') {
        return Err(unsupported(
            field,
            Some("wildcard custom domains are not supported"),
        ));
    }
    if !snapshot_protocol::compute_desired::valid_hostname(&h) {
        return Err(invalid(
            field,
            "custom_domain must be a bare hostname (no path, port, or wildcard)",
        ));
    }
    Ok(h)
}

/// wrangler `base_dir` — the directory rule globs are evaluated
/// against (CF `moduleRoot`; the pack defaults it to the `main`
/// directory). A tenant-controlled path: fail closed unless it is a
/// clean relative directory inside the project — no absolute/drive
/// roots, `\`, NUL, `:` or `.`/`..`/empty segments.
fn validate_base_dir(value: &str, field: &str) -> Result<String, ProjectConfigError> {
    let bad = || {
        invalid(
            field,
            "must be a clean relative directory inside the project",
        )
    };
    if value.is_empty()
        || value.len() > 1024
        || value.starts_with('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.contains(':')
        || value.ends_with('/')
    {
        return Err(bad());
    }
    if value
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(bad());
    }
    Ok(value.to_string())
}

/// CF `rules` — ordered `{type, globs, fallthrough?}` module-typing
/// rules (wrangler `Rule` shape, `additionalProperties: false`). The
/// five supported types map onto wire module types at pack time;
/// `PythonModule`/`PythonRequirement` exist in the wrangler schema but
/// OF has no Python runtime, so they fail closed.
fn normalize_module_rules(value: &Value) -> Result<Value, ProjectConfigError> {
    const MODULE_RULE_TYPES: [&str; 5] = ["ESModule", "CommonJS", "CompiledWasm", "Text", "Data"];
    const PYTHON_RULE_TYPES: [&str; 2] = ["PythonModule", "PythonRequirement"];
    let arr = value
        .as_array()
        .ok_or_else(|| invalid("rules", "must be an array"))?;
    if arr.len() > 64 {
        return Err(invalid("rules", "must declare at most 64 rules"));
    }
    let mut out_arr = Vec::with_capacity(arr.len());
    for (i, e) in arr.iter().enumerate() {
        let field = format!("rules[{i}]");
        let o = e
            .as_object()
            .ok_or_else(|| invalid(&field, "must be a { type, globs, fallthrough? } object"))?;
        for k in o.keys() {
            match k.as_str() {
                "type" | "globs" | "fallthrough" => {}
                _ => return Err(unsupported(&format!("{field}.{k}"), None)),
            }
        }
        let ty = req_str(
            o.get("type").unwrap_or(&Value::Null),
            &format!("{field}.type"),
        )?;
        if PYTHON_RULE_TYPES.contains(&ty) {
            return Err(unsupported(
                &format!("{field}.type"),
                Some(&format!(
                    "'{ty}' requires the Python runtime — not supported on OF"
                )),
            ));
        }
        if !MODULE_RULE_TYPES.contains(&ty) {
            return Err(invalid(
                &format!("{field}.type"),
                &format!("must be one of {}", MODULE_RULE_TYPES.join(", ")),
            ));
        }
        let globs_arr = o
            .get("globs")
            .ok_or_else(|| invalid(&format!("{field}.globs"), "is required"))?
            .as_array()
            .ok_or_else(|| invalid(&format!("{field}.globs"), "must be an array"))?;
        let mut globs = Vec::with_capacity(globs_arr.len());
        for (j, g) in globs_arr.iter().enumerate() {
            globs.push(Value::from(req_str(g, &format!("{field}.globs[{j}]"))?));
        }
        let mut m = Map::new();
        m.insert("type".into(), Value::from(ty));
        m.insert("globs".into(), Value::Array(globs));
        if let Some(ft) = o.get("fallthrough") {
            if !ft.is_boolean() {
                return Err(invalid(
                    &format!("{field}.fallthrough"),
                    "must be a boolean",
                ));
            }
            m.insert("fallthrough".into(), ft.clone());
        }
        out_arr.push(Value::Object(m));
    }
    Ok(Value::Array(out_arr))
}

fn route_to_hostname(pattern: &str, field: &str) -> Result<String, ProjectConfigError> {
    let mut p = pattern.trim().to_lowercase();
    if let Some(stripped) = p.strip_suffix("/*") {
        p = stripped.to_string();
    }
    if p.contains('*') || p.contains('/') || p.contains(':') {
        return Err(unsupported(
            field,
            Some(&format!(
                "route '{pattern}' — only plain hostnames or <fqdn>/* are supported"
            )),
        ));
    }
    Ok(p)
}

pub fn normalize_wrangler_config(cfg: &Value, file: &str) -> Result<Value, ProjectConfigError> {
    let obj = cfg
        .as_object()
        .ok_or_else(|| invalid_code("OF_CONFIG_INVALID", file, "config must be an object"))?;
    let mut out = Map::new();
    out.insert("schemaVersion".into(), Value::from(1));
    let mut bindings: Vec<Value> = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
    let mut custom_domains: Vec<String> = Vec::new();
    let mut routes_seen = false;
    let mut route_seen = false;
    // Wrangler bundler knobs fold into one normalized `bundle` doc —
    // wrangler's default is bundling ON (`no_bundle` absent), so the
    // doc is always emitted for wrangler sources.
    let mut bundle: Map<String, Value> = Map::new();

    for (key, value) in obj {
        match key.as_str() {
            "name" => {
                out.insert("name".into(), Value::from(req_str(value, "name")?));
            }
            "keep_vars" => {
                // Validated for wrangler compatibility but omitted from the
                // normalized bundle input; deploy reads the raw resolved
                // boolean for control-plane `keepVars`.
                req_bool(value, "keep_vars")?;
            }
            "main" => {
                // Wrangler accepts `main = "./x.js"` and normalizes the
                // leading `./`; the signed bundle forbids a `.` path
                // segment, so fold it here rather than fail at pack.
                let mut main = req_str(value, "main")?;
                while let Some(rest) = main.strip_prefix("./") {
                    main = rest;
                }
                let main = main.to_string();
                out.insert("main".into(), Value::from(main));
            }
            "compatibility_date" => {
                out.insert(
                    "compatibilityDate".into(),
                    Value::from(req_str(value, "compatibility_date")?),
                );
            }
            "compatibility_flags" => {
                let arr = value
                    .as_array()
                    .ok_or_else(|| invalid("compatibility_flags", "must be an array"))?;
                let flags: Result<Vec<Value>, _> = arr
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        req_str(v, &format!("compatibility_flags[{i}]")).map(|s| Value::from(s))
                    })
                    .collect();
                out.insert("compatibilityFlags".into(), Value::Array(flags?));
            }
            "limits" => {
                out.insert("quotas".into(), normalize_limits(value)?);
            }
            // CF `[dev]` — wrangler dev-server settings, session-local
            // and never part of a deployment: accepted and dropped
            // here (mirroring the TS ignore list) so a config `wrangler
            // deploy` accepts stays deployable — `ip = "0.0.0.0"` or an
            // `inspector_port` must not fail `of deploy`. `of dev`
            // re-validates it strictly at session start via
            // `parse_dev_table` on the env-resolved config.
            "dev" => {}
            "vars" => {
                let vars = value
                    .as_object()
                    .ok_or_else(|| invalid("vars", "must be a table"))?;
                let mut out_vars = Map::new();
                for (k, v) in vars {
                    if !is_json_value(v) {
                        return Err(invalid(&format!("vars.{k}"), "must be a JSON value"));
                    }
                    out_vars.insert(k.clone(), v.clone());
                }
                out.insert("vars".into(), Value::Object(out_vars));
            }
            "kv_namespaces" => {
                for (i, e) in table_list(value, "kv_namespaces")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "id" | "preview_id" | "remote" => {}
                            _ => return Err(unsupported(&format!("kv_namespaces[{i}].{k}"), None)),
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("kv"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("kv_namespaces[{i}].binding"),
                        )?),
                    );
                    if let Some(id) = opt_str(e.get("id"), &format!("kv_namespaces[{i}].id"))? {
                        b.insert("id".into(), Value::from(id));
                    }
                    bindings.push(Value::Object(b));
                }
            }
            "d1_databases" => {
                for (i, e) in table_list(value, "d1_databases")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            // database_id is a USER-side identifier only;
                            // the server mints the real databaseId.
                            "binding"
                            | "database_name"
                            | "database_id"
                            | "preview_database_id"
                            | "migrations_dir"
                            | "migrations_pattern"
                            | "remote" => {}
                            _ => return Err(unsupported(&format!("d1_databases[{i}].{k}"), None)),
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("d1"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("d1_databases[{i}].binding"),
                        )?),
                    );
                    if let Some(id) = opt_str(
                        e.get("database_id"),
                        &format!("d1_databases[{i}].database_id"),
                    )? {
                        b.insert("databaseId".into(), Value::from(id));
                    }
                    if let Some(n) = opt_str(
                        e.get("database_name"),
                        &format!("d1_databases[{i}].database_name"),
                    )? {
                        b.insert("databaseName".into(), Value::from(n));
                    }
                    bindings.push(Value::Object(b));
                }
            }
            "hyperdrive" => {
                // MIG-15: mirrors wranglerSource.ts exactly — `id` is
                // type-checked then ignored (never an identity);
                // `localConnectionString`/`remote` are dev-only keys
                // dropped silently; `database_tenant` is REQUIRED and
                // names a of DatabaseTenant resolved server-side in
                // the deploy team's scope. Any other key fails closed.
                for (i, e) in table_list(value, "hyperdrive")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "id" | "database_tenant" => {}
                            "localConnectionString" | "remote" => {}
                            _ => return Err(unsupported(&format!("hyperdrive[{i}].{k}"), None)),
                        }
                    }
                    // Type-check only — the value is never used.
                    opt_str(e.get("id"), &format!("hyperdrive[{i}].id"))?;
                    let tenant = req_str(
                        e.get("database_tenant").unwrap_or(&Value::Null),
                        &format!("hyperdrive[{i}].database_tenant"),
                    )?;
                    {
                        let ok = !tenant.is_empty()
                            && tenant.len() <= 63
                            && tenant
                                .bytes()
                                .next()
                                .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                                .unwrap_or(false)
                            && tenant.bytes().all(|c| {
                                c.is_ascii_lowercase()
                                    || c.is_ascii_digit()
                                    || c == b'-'
                                    || c == b'_'
                            });
                        if !ok {
                            return Err(invalid(
                                &format!("hyperdrive[{i}].database_tenant"),
                                "must be a of database tenant name (lowercase letters, digits, '-' or '_', max 63)",
                            ));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("hyperdrive"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("hyperdrive[{i}].binding"),
                        )?),
                    );
                    b.insert("databaseTenant".into(), Value::from(tenant));
                    bindings.push(Value::Object(b));
                }
            }
            "ratelimits" => {
                // MIG-16: mirrors wranglerSource.ts exactly — name,
                // namespace_id (1..32 decimal digits, STRING), simple =
                // { limit 1..=1_000_000, period 10|60 }; <= 16 entries;
                // unknown keys fail closed.
                let entries = table_list(value, "ratelimits")?;
                if entries.len() > 16 {
                    return Err(invalid("ratelimits", "at most 16 entries per worker"));
                }
                for (i, e) in entries.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "name" | "namespace_id" | "simple" => {}
                            _ => return Err(unsupported(&format!("ratelimits[{i}].{k}"), None)),
                        }
                    }
                    let name = req_str(
                        e.get("name").unwrap_or(&Value::Null),
                        &format!("ratelimits[{i}].name"),
                    )?;
                    let ns = match e.get("namespace_id").and_then(|v| v.as_str()) {
                        Some(s)
                            if !s.is_empty()
                                && s.len() <= 32
                                && s.bytes().all(|c| c.is_ascii_digit()) =>
                        {
                            s
                        }
                        _ => {
                            return Err(invalid(
                                &format!("ratelimits[{i}].namespace_id"),
                                "must be a decimal-digit string of 1..32 digits",
                            ))
                        }
                    };
                    let simple = e.get("simple").and_then(|v| v.as_object()).ok_or_else(|| {
                        invalid(&format!("ratelimits[{i}].simple"), "must be a table")
                    })?;
                    for k in simple.keys() {
                        match k.as_str() {
                            "limit" | "period" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("ratelimits[{i}].simple.{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let limit = match simple.get("limit").and_then(|v| v.as_u64()) {
                        Some(n) if (1..=1_000_000).contains(&n) => n,
                        _ => {
                            return Err(invalid(
                                &format!("ratelimits[{i}].simple.limit"),
                                "must be an integer in 1..1000000",
                            ))
                        }
                    };
                    let period = match simple.get("period").and_then(|v| v.as_u64()) {
                        Some(n) if n == 10 || n == 60 => n,
                        _ => {
                            return Err(invalid(
                                &format!("ratelimits[{i}].simple.period"),
                                "must be 10 or 60",
                            ))
                        }
                    };
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("ratelimit"));
                    b.insert("name".into(), Value::from(name));
                    b.insert("namespaceId".into(), Value::from(ns));
                    b.insert("limit".into(), Value::from(limit));
                    b.insert("period".into(), Value::from(period));
                    bindings.push(Value::Object(b));
                }
            }
            "r2_buckets" => {
                for (i, e) in table_list(value, "r2_buckets")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "bucket_name" => {}
                            // Remote-preview-only naming; local emulation
                            // keys on `bucket_name`, so accept and ignore.
                            "preview_bucket_name" => {}
                            _ => return Err(unsupported(&format!("r2_buckets[{i}].{k}"), None)),
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("r2"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("r2_buckets[{i}].binding"),
                        )?),
                    );
                    // `bucket_name` is optional: without it the deploy
                    // provisions a collision-resistant automatic bucket
                    // (Wrangler automatic provisioning). The pack layer carries
                    // that omission explicitly so the plane translator never
                    // confuses it with a bucket named after the binding.
                    if let Some(bucket) = opt_str(
                        e.get("bucket_name"),
                        &format!("r2_buckets[{i}].bucket_name"),
                    )? {
                        b.insert("bucketName".into(), Value::from(bucket));
                    }
                    bindings.push(Value::Object(b));
                }
            }
            "services" => {
                for (i, e) in table_list(value, "services")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "service" | "entrypoint" | "props" => {}
                            _ => return Err(unsupported(&format!("services[{i}].{k}"), None)),
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("service"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("services[{i}].binding"),
                        )?),
                    );
                    b.insert(
                        "service".into(),
                        Value::from(req_str(
                            e.get("service").unwrap_or(&Value::Null),
                            &format!("services[{i}].service"),
                        )?),
                    );
                    if let Some(ep) =
                        opt_str(e.get("entrypoint"), &format!("services[{i}].entrypoint"))?
                    {
                        b.insert("entrypoint".into(), Value::from(ep));
                    }
                    if let Some(props) = e.get("props") {
                        if !snapshot_protocol::compute_desired::valid_service_props(props) {
                            return Err(invalid(
                                &format!("services[{i}].props"),
                                "must be a JSON object of at most 8 KiB",
                            ));
                        }
                        b.insert("props".into(), props.clone());
                    }
                    bindings.push(Value::Object(b));
                }
            }
            "analytics_engine_datasets" => {
                // `[[analytics_engine_datasets]]` → analyticsEngine
                // bindings. `dataset` defaults to the binding name
                // (mirrors CF wrangler). `version` is rejected —
                // upstream only ever shipped v1/v2 and now treats the
                // key as deprecated; fail closed on unknown keys.
                for (i, e) in table_list(value, "analytics_engine_datasets")?
                    .iter()
                    .enumerate()
                {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "dataset" | "remote" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("analytics_engine_datasets[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let binding = req_str(
                        e.get("binding").unwrap_or(&Value::Null),
                        &format!("analytics_engine_datasets[{i}].binding"),
                    )?;
                    let dataset = opt_str(
                        e.get("dataset"),
                        &format!("analytics_engine_datasets[{i}].dataset"),
                    )?
                    .unwrap_or(binding);
                    if dataset.is_empty()
                        || dataset.len() > 256
                        || !dataset
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(invalid(
                            &format!("analytics_engine_datasets[{i}].dataset"),
                            "must match [A-Za-z0-9_]{1,256}",
                        ));
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("analyticsEngine"));
                    b.insert("name".into(), Value::from(binding));
                    b.insert("dataset".into(), Value::from(dataset));
                    bindings.push(Value::Object(b));
                }
            }
            "flagship" => {
                // CF `[[flagship]] {binding, app_id}` — the Flagship
                // feature-flag app binding; `env.<binding>` is the
                // async evaluation API. `remote` is a CF local-dev
                // knob (evaluate against the remote app instead of the
                // local flag store): OF has no remote/local split —
                // evaluation always uses the propagated config — so it
                // is accepted and ignored, same as AE's `remote`.
                for (i, e) in table_list(value, "flagship")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "app_id" | "remote" => {}
                            _ => return Err(unsupported(&format!("flagship[{i}].{k}"), None)),
                        }
                    }
                    let binding = req_str(
                        e.get("binding").unwrap_or(&Value::Null),
                        &format!("flagship[{i}].binding"),
                    )?;
                    let app_id = req_str(
                        e.get("app_id").unwrap_or(&Value::Null),
                        &format!("flagship[{i}].app_id"),
                    )?;
                    if app_id.len() > 128 {
                        return Err(invalid(
                            &format!("flagship[{i}].app_id"),
                            "must be at most 128 chars",
                        ));
                    }
                    if let Some(v) = e.get("remote") {
                        if !v.is_boolean() {
                            return Err(invalid(
                                &format!("flagship[{i}].remote"),
                                "must be a boolean",
                            ));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("flagship"));
                    b.insert("name".into(), Value::from(binding));
                    b.insert("appId".into(), Value::from(app_id));
                    bindings.push(Value::Object(b));
                }
            }
            "k2" => {
                // CF `[[k2]] {binding, stream}` — the K2 durable event
                // log produce binding; `env.<binding>.send(records)`
                // resolves `{success}|{error}` (never throws). `stream`
                // is the user-side stream name; the 32-hex streamId is
                // derived at pack time (`of-k2:{tenant}:{name}`, same
                // derivation rule as queueId). `remote` is a CF
                // local-dev knob accepted and ignored (flagship/AE
                // precedent).
                for (i, e) in table_list(value, "k2")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "stream" | "remote" => {}
                            _ => return Err(unsupported(&format!("k2[{i}].{k}"), None)),
                        }
                    }
                    let binding = req_str(
                        e.get("binding").unwrap_or(&Value::Null),
                        &format!("k2[{i}].binding"),
                    )?;
                    let stream = req_str(
                        e.get("stream").unwrap_or(&Value::Null),
                        &format!("k2[{i}].stream"),
                    )?;
                    // Same charset derive_stream_id enforces
                    // ([A-Za-z0-9_-]{1,256}) — reject at normalize so
                    // the pack path never sees an underivable name
                    // (identical rule on the hosted control plane's wranglerSource arm).
                    if stream.is_empty()
                        || stream.len() > 256
                        || !stream
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        return Err(invalid(
                            &format!("k2[{i}].stream"),
                            "must match [A-Za-z0-9_-]{1,256}",
                        ));
                    }
                    if let Some(v) = e.get("remote") {
                        if !v.is_boolean() {
                            return Err(invalid(&format!("k2[{i}].remote"), "must be a boolean"));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("k2"));
                    b.insert("name".into(), Value::from(binding));
                    b.insert("stream".into(), Value::from(stream));
                    bindings.push(Value::Object(b));
                }
            }
            "send_email" => {
                // CF `[[send_email]] {name, destination_address?,
                // allowed_destination_addresses?,
                // allowed_sender_addresses?}` — Email Service send
                // binding. `destination_address` pins every send;
                // `allowed_*` are allowlists (pin vs list are mutually
                // exclusive per CF send-bindings).
                for (i, e) in table_list(value, "send_email")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "name"
                            | "destination_address"
                            | "allowed_destination_addresses"
                            | "allowed_sender_addresses" => {}
                            _ => return Err(unsupported(&format!("send_email[{i}].{k}"), None)),
                        }
                    }
                    let name = req_str(
                        e.get("name").unwrap_or(&Value::Null),
                        &format!("send_email[{i}].name"),
                    )?;
                    let destination = opt_str(
                        e.get("destination_address"),
                        &format!("send_email[{i}].destination_address"),
                    )?;
                    let allowed_dest = opt_str_list(
                        e.get("allowed_destination_addresses"),
                        &format!("send_email[{i}].allowed_destination_addresses"),
                    )?;
                    let allowed_senders = opt_str_list(
                        e.get("allowed_sender_addresses"),
                        &format!("send_email[{i}].allowed_sender_addresses"),
                    )?;
                    if destination.is_some() && !allowed_dest.is_empty() {
                        return Err(invalid(
                            &format!("send_email[{i}]"),
                            "destination_address and allowed_destination_addresses are mutually exclusive",
                        ));
                    }
                    for addr in destination
                        .iter()
                        .chain(allowed_dest.iter())
                        .chain(allowed_senders.iter())
                    {
                        if !valid_email(addr) {
                            return Err(invalid(
                                &format!("send_email[{i}]"),
                                "invalid email address",
                            ));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("send_email"));
                    b.insert("name".into(), Value::from(name));
                    if let Some(d) = destination {
                        b.insert("destinationAddress".into(), Value::from(d));
                    }
                    if !allowed_dest.is_empty() {
                        b.insert(
                            "allowedDestinationAddresses".into(),
                            Value::Array(allowed_dest.into_iter().map(Value::from).collect()),
                        );
                    }
                    if !allowed_senders.is_empty() {
                        b.insert(
                            "allowedSenderAddresses".into(),
                            Value::Array(allowed_senders.into_iter().map(Value::from).collect()),
                        );
                    }
                    bindings.push(Value::Object(b));
                }
            }
            "secrets_store_secrets" => {
                // CF `[[secrets_store_secrets]] {binding, store_id?,
                // secret_name}` — Secrets Store binding; `env.<binding>`
                // is a read-only `SecretsStoreSecret` stub (`.get()`).
                // `store_id` defaults to `"default"` per CF; `remote`
                // does not exist for this binding. The value resolves
                // from the tenant secret map under the derived
                // `secrets-store:{store_id}:{secret_name}` ref.
                for (i, e) in table_list(value, "secrets_store_secrets")?
                    .iter()
                    .enumerate()
                {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "store_id" | "secret_name" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("secrets_store_secrets[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let binding = req_str(
                        e.get("binding").unwrap_or(&Value::Null),
                        &format!("secrets_store_secrets[{i}].binding"),
                    )?;
                    let secret_name = req_str(
                        e.get("secret_name").unwrap_or(&Value::Null),
                        &format!("secrets_store_secrets[{i}].secret_name"),
                    )?;
                    let store_id = opt_str(
                        e.get("store_id"),
                        &format!("secrets_store_secrets[{i}].store_id"),
                    )?
                    .unwrap_or("default");
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("secrets_store"));
                    b.insert("name".into(), Value::from(binding));
                    b.insert("storeId".into(), Value::from(store_id));
                    b.insert("secretName".into(), Value::from(secret_name));
                    bindings.push(Value::Object(b));
                }
            }
            "ai" => {
                // CF `[ai] {binding}` — Workers AI (`env.<binding>`
                // is the `Ai` class: `.run(model, inputs)`). Inference
                // relays through facade-ai to the provider's
                // operator-configured upstream (AI Gateway /
                // OpenRouter / any OpenAI-compatible API); which
                // upstream is never part of the worker's config.
                // `remote` is a CF local-dev knob accepted and
                // ignored (images precedent).
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("ai", "must be a table"))?;
                for k in t.keys() {
                    match k.as_str() {
                        "binding" | "remote" => {}
                        _ => return Err(unsupported(&format!("ai.{k}"), None)),
                    }
                }
                let binding = req_str(t.get("binding").unwrap_or(&Value::Null), "ai.binding")?;
                if let Some(v) = t.get("remote") {
                    if !v.is_boolean() {
                        return Err(invalid("ai.remote", "must be a boolean"));
                    }
                }
                let mut b = Map::new();
                b.insert("type".into(), Value::from("ai"));
                b.insert("name".into(), Value::from(binding));
                bindings.push(Value::Object(b));
            }
            "images" => {
                // CF `[images] {binding}` — the Images binding
                // (`env.<binding>.info()`/`.input().transform().output()`);
                // transforms run inside the facade-images worker on the
                // vendored WASM engine. `remote` is a CF local-dev knob
                // accepted and ignored (k2/flagship/AE precedent).
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("images", "must be a table"))?;
                for k in t.keys() {
                    match k.as_str() {
                        "binding" | "remote" => {}
                        _ => return Err(unsupported(&format!("images.{k}"), None)),
                    }
                }
                let binding = req_str(t.get("binding").unwrap_or(&Value::Null), "images.binding")?;
                if let Some(v) = t.get("remote") {
                    if !v.is_boolean() {
                        return Err(invalid("images.remote", "must be a boolean"));
                    }
                }
                let mut b = Map::new();
                b.insert("type".into(), Value::from("images"));
                b.insert("name".into(), Value::from(binding));
                bindings.push(Value::Object(b));
            }
            "browser" => {
                // CF `[browser] {binding}` — Browser Rendering
                // (`env.<binding>` is the Fetcher @cloudflare/puppeteer
                // drives: `/v1/devtools/browser` acquire/attach +
                // `/v1/sessions|history|limits`). Rendered as a service
                // binding to facade-browser → the vendored kitesurf
                // engine. `remote` is a CF local-dev knob accepted and
                // ignored (images precedent).
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("browser", "must be a table"))?;
                for k in t.keys() {
                    match k.as_str() {
                        "binding" | "remote" => {}
                        _ => return Err(unsupported(&format!("browser.{k}"), None)),
                    }
                }
                let binding = req_str(t.get("binding").unwrap_or(&Value::Null), "browser.binding")?;
                if let Some(v) = t.get("remote") {
                    if !v.is_boolean() {
                        return Err(invalid("browser.remote", "must be a boolean"));
                    }
                }
                let mut b = Map::new();
                b.insert("type".into(), Value::from("browser"));
                b.insert("name".into(), Value::from(binding));
                bindings.push(Value::Object(b));
            }
            "version_metadata" => {
                // CF `[version_metadata] {binding}` — `env.<binding>`
                // is `{id, tag, timestamp}` of the worker's active
                // version (`WorkerVersionMetadata`). One binding only;
                // `tag`/`timestamp` are version-scoped (deploy `--tag`
                // + record creation), not config keys.
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("version_metadata", "must be a table"))?;
                for k in t.keys() {
                    match k.as_str() {
                        "binding" => {}
                        _ => return Err(unsupported(&format!("version_metadata.{k}"), None)),
                    }
                }
                let binding = req_str(
                    t.get("binding").unwrap_or(&Value::Null),
                    "version_metadata.binding",
                )?;
                let mut b = Map::new();
                b.insert("type".into(), Value::from("versionMetadata"));
                b.insert("name".into(), Value::from(binding));
                bindings.push(Value::Object(b));
            }
            "vectorize" => {
                // CF `[[vectorize]] {binding, index_name}` — the
                // Vectorize binding (v2 GA wire). CF carries
                // dimensions/metric on the provisioned index; the OF
                // spec is signed at deploy so both keys are REQUIRED
                // here (documented deviation — there is no separate
                // index-provisioning API surface).
                for (i, e) in table_list(value, "vectorize")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "index_name" | "dimensions" | "metric" | "remote" => {}
                            _ => return Err(unsupported(&format!("vectorize[{i}].{k}"), None)),
                        }
                    }
                    let binding = req_str(
                        e.get("binding").unwrap_or(&Value::Null),
                        &format!("vectorize[{i}].binding"),
                    )?;
                    let index_name = req_str(
                        e.get("index_name").unwrap_or(&Value::Null),
                        &format!("vectorize[{i}].index_name"),
                    )?;
                    if index_name.is_empty()
                        || index_name.len() > 64
                        || !index_name
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                        || index_name.starts_with('-')
                        || index_name.ends_with('-')
                    {
                        return Err(invalid(
                            &format!("vectorize[{i}].index_name"),
                            "must be 1-64 chars of lowercase kebab-case",
                        ));
                    }
                    let dimensions = e
                        .get("dimensions")
                        .and_then(|v| v.as_u64())
                        .filter(|d| (1..=1536).contains(d))
                        .ok_or_else(|| {
                            invalid(
                                &format!("vectorize[{i}].dimensions"),
                                "must be an integer in 1..=1536",
                            )
                        })?;
                    let metric = e
                        .get("metric")
                        .and_then(|v| v.as_str())
                        .filter(|m| matches!(*m, "cosine" | "euclidean" | "dot-product"))
                        .ok_or_else(|| {
                            invalid(
                                &format!("vectorize[{i}].metric"),
                                "must be cosine, euclidean or dot-product",
                            )
                        })?;
                    if let Some(v) = e.get("remote") {
                        if !v.is_boolean() {
                            return Err(invalid(
                                &format!("vectorize[{i}].remote"),
                                "must be a boolean",
                            ));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("vectorize"));
                    b.insert("name".into(), Value::from(binding));
                    b.insert("index_name".into(), Value::from(index_name));
                    b.insert("dimensions".into(), Value::from(dimensions));
                    b.insert("metric".into(), Value::from(metric));
                    bindings.push(Value::Object(b));
                }
            }
            "streaming_tail_consumers" => {
                // CF `streaming_tail_consumers = [{service = "..."}]` —
                // same-table shape as `tail_consumers` (worker-level,
                // same-tenant consumer referenced by name) but the
                // consumer receives TailStream events via its
                // `tailStream()` handler instead of batched `tail()`
                // calls — workerd `streamingTails` designators.
                // `{service}` is the only key CF's schema accepts.
                let mut consumers: Vec<Value> = Vec::new();
                for (i, e) in table_list(value, "streaming_tail_consumers")?
                    .iter()
                    .enumerate()
                {
                    for k in e.keys() {
                        if k.as_str() != "service" {
                            return Err(unsupported(
                                &format!("streaming_tail_consumers[{i}].{k}"),
                                None,
                            ));
                        }
                    }
                    let service = req_str(
                        e.get("service").unwrap_or(&Value::Null),
                        &format!("streaming_tail_consumers[{i}].service"),
                    )?;
                    let mut c = Map::new();
                    c.insert("service".into(), Value::from(service));
                    consumers.push(Value::Object(c));
                }
                out.insert("streamingTailConsumers".into(), Value::Array(consumers));
            }
            "worker_loaders" => {
                // Dynamic Workers (CF `[[worker_loaders]]`): a loader
                // carries only a binding name — the tenant supplies code
                // at runtime via `env.<binding>.get()/.load()`. Any
                // other key fails closed.
                for (i, e) in table_list(value, "worker_loaders")?.iter().enumerate() {
                    for k in e.keys() {
                        if k != "binding" {
                            return Err(unsupported(&format!("worker_loaders[{i}].{k}"), None));
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("workerLoader"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("worker_loaders[{i}].binding"),
                        )?),
                    );
                    bindings.push(Value::Object(b));
                }
            }
            "observability" => {
                // CF `[observability]` — Worker Logs gates + head
                // sampling, enforced by the platform `of-tail`
                // collector per worker. `enabled`/`logs.enabled`
                // false => the cell renders NO collector (nothing is
                // collected); `logs.head_sampling_rate` (or the
                // deprecated top-level alias) keeps that fraction of
                // INVOCATIONS whole — a dropped invocation keeps none
                // of its records; `logs.invocation_logs` gates just
                // the outcome record. `traces`/`persist`/`destinations`
                // have no counterpart here and fail closed.
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("observability", "must be a table"))?;
                let mut enabled = None;
                let mut rate_top = None;
                let mut rate_logs = None;
                let mut logs_enabled = None;
                let mut invocation_logs = None;
                let mut reqbody_capture = None;
                let mut reqbody_max_bytes = None;
                let mut reqbody_mask_contact = None;
                let mut traffic_collect_paths = None;
                for (k, v) in t {
                    match k.as_str() {
                        "enabled" => enabled = opt_bool(Some(v), "observability.enabled")?,
                        "head_sampling_rate" => {
                            rate_top = opt_rate(Some(v), "observability.head_sampling_rate")?
                        }
                        "traffic_analytics" => {
                            let tt = v.as_object().ok_or_else(|| {
                                invalid("observability.traffic_analytics", "must be a table")
                            })?;
                            for (tk, tv) in tt {
                                match tk.as_str() {
                                    "collect_paths" => {
                                        traffic_collect_paths = opt_bool(
                                            Some(tv),
                                            "observability.traffic_analytics.collect_paths",
                                        )?
                                    }
                                    _ => {
                                        return Err(unsupported(
                                            &format!("observability.traffic_analytics.{tk}"),
                                            None,
                                        ))
                                    }
                                }
                            }
                        }
                        "logs" => {
                            let lt = v
                                .as_object()
                                .ok_or_else(|| invalid("observability.logs", "must be a table"))?;
                            for (lk, lv) in lt {
                                match lk.as_str() {
                                    "enabled" => {
                                        logs_enabled =
                                            opt_bool(Some(lv), "observability.logs.enabled")?
                                    }
                                    "head_sampling_rate" => {
                                        rate_logs = opt_rate(
                                            Some(lv),
                                            "observability.logs.head_sampling_rate",
                                        )?
                                    }
                                    "invocation_logs" => {
                                        invocation_logs = opt_bool(
                                            Some(lv),
                                            "observability.logs.invocation_logs",
                                        )?
                                    }
                                    // #478: opt-in masked request body
                                    // capture (default off).
                                    "request_body_capture" => {
                                        reqbody_capture = opt_bool(
                                            Some(lv),
                                            "observability.logs.request_body_capture",
                                        )?
                                    }
                                    "request_body_max_bytes" => {
                                        let n = lv.as_u64().ok_or_else(|| {
                                            invalid(
                                                "observability.logs.request_body_max_bytes",
                                                "must be an integer in [1,16384]",
                                            )
                                        })?;
                                        if !(1..=16384).contains(&n) {
                                            return Err(invalid(
                                                "observability.logs.request_body_max_bytes",
                                                "must be an integer in [1,16384]",
                                            ));
                                        }
                                        reqbody_max_bytes = Some(n);
                                    }
                                    "request_body_mask_contact" => {
                                        reqbody_mask_contact = opt_bool(
                                            Some(lv),
                                            "observability.logs.request_body_mask_contact",
                                        )?
                                    }
                                    _ => {
                                        return Err(unsupported(
                                            &format!("observability.logs.{lk}"),
                                            None,
                                        ))
                                    }
                                }
                            }
                        }
                        _ => return Err(unsupported(&format!("observability.{k}"), None)),
                    }
                }
                // When both the modern `logs.head_sampling_rate` and the
                // deprecated top-level alias are present, `logs.*` wins
                // (CF treats it as authoritative) — refusing the pair
                // would reject a valid, unambiguous CF config. The
                // alias is only a fallback for configs that predate the
                // nested table.
                let rate = rate_logs.or(rate_top).unwrap_or(1.0);
                if !(0.0..=1.0).contains(&rate) {
                    return Err(invalid(
                        "observability.head_sampling_rate",
                        "must be in [0,1]",
                    ));
                }
                // PPM integer — the signed wire's canonical JSON is
                // safe-integer-only (deterministic across Rust/TS).
                let ppm = (rate * 1_000_000.0).round() as u64;
                let mut o = Map::new();
                o.insert("enabled".into(), Value::from(enabled.unwrap_or(true)));
                o.insert(
                    "logsEnabled".into(),
                    Value::from(logs_enabled.unwrap_or(true)),
                );
                o.insert(
                    "invocationLogs".into(),
                    Value::from(invocation_logs.unwrap_or(true)),
                );
                o.insert("headSamplingRatePpm".into(), Value::from(ppm));
                // #478: only non-default capture keys ride the wire,
                // keeping pre-#478 normalized documents unchanged.
                if reqbody_capture == Some(true) {
                    o.insert("requestBodyCapture".into(), Value::from(true));
                }
                if let Some(n) = reqbody_max_bytes {
                    o.insert("requestBodyMaxBytes".into(), Value::from(n));
                }
                if reqbody_mask_contact == Some(false) {
                    o.insert("requestBodyMaskContact".into(), Value::from(false));
                }
                if let Some(collect_paths) = traffic_collect_paths {
                    let mut traffic = Map::new();
                    traffic.insert("collectPaths".into(), Value::from(collect_paths));
                    o.insert("trafficAnalytics".into(), Value::Object(traffic));
                }
                out.insert("observability".into(), Value::Object(o));
            }
            "unsafe" => {
                // CF `[unsafe]` — raw-binding escape hatch
                // (`[[unsafe.bindings]] {name, type}`): the entry is
                // forwarded verbatim into upload metadata, so `type`
                // may name any binding kind. `unsafe_eval` is the ONE
                // type with no proper wrangler key that workerd runs
                // (native `unsafeEval` capability object —
                // eval/newFunction/newWasmModule); every other type has
                // a first-class key
                // in this surface or no runtime support, so it fails
                // closed with guidance. `unsafe.capnp`/`unsafe.metadata`
                // and friends inject raw workerd/upload structures —
                // rejected: there is no faithful platform projection.
                let table = value
                    .as_object()
                    .ok_or_else(|| unsupported("unsafe", Some("table")))?;
                for (k, v) in table {
                    if k != "bindings" {
                        return Err(unsupported(
                            &format!("unsafe.{k}"),
                            Some("only [[unsafe.bindings]] is supported"),
                        ));
                    }
                    for (i, et) in table_list(v, "unsafe.bindings")?.iter().enumerate() {
                        for k in et.keys() {
                            match k.as_str() {
                                "name" | "type" => {}
                                _ => {
                                    return Err(unsupported(
                                        &format!("unsafe.bindings[{i}].{k}"),
                                        None,
                                    ))
                                }
                            }
                        }
                        let name = req_str(
                            et.get("name").unwrap_or(&Value::Null),
                            &format!("unsafe.bindings[{i}].name"),
                        )?;
                        let ty = req_str(
                            et.get("type").unwrap_or(&Value::Null),
                            &format!("unsafe.bindings[{i}].type"),
                        )?;
                        if ty != "unsafe_eval" {
                            return Err(unsupported(
                                &format!("unsafe.bindings[{i}].type"),
                                Some(&format!(
                                    "`{ty}` has no unsafe-bindings support — use the first-class \
                                     key for this binding type (only `unsafe_eval` is supported)"
                                )),
                            ));
                        }
                        let mut b = Map::new();
                        b.insert("type".into(), Value::from("unsafeEval"));
                        b.insert("name".into(), Value::from(name));
                        bindings.push(Value::Object(b));
                    }
                }
            }
            "pg" => {
                // P1: `[[pg]] binding = "DB", id = "<logical tenant>"
                // — credentials NEVER in toml (secrets/pg-credentials.json).
                for (i, e) in table_list(value, "pg")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "id" | "endpoint" | "tenant_slug" | "read_only" => {}
                            _ => return Err(unsupported(&format!("pg[{i}].{k}"), None)),
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("pg"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("pg[{i}].binding"),
                        )?),
                    );
                    b.insert(
                        "id".into(),
                        Value::from(req_str(
                            e.get("id").unwrap_or(&Value::Null),
                            &format!("pg[{i}].id"),
                        )?),
                    );
                    bindings.push(Value::Object(b));
                }
            }
            "mtls_certificates" => {
                // CF `[[mtls_certificates]] binding = "MTLS",
                // certificate_id = "<26 lowercase alnum>" — key
                // material NEVER in toml (secrets/mtls-certificates.json
                // in standalone; the render-inputs channel in the
                // platform).
                for (i, e) in table_list(value, "mtls_certificates")?.iter().enumerate() {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "certificate_id" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("mtls_certificates[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("mtlsCertificate"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("mtls_certificates[{i}].binding"),
                        )?),
                    );
                    b.insert(
                        "certificateId".into(),
                        Value::from(req_str(
                            e.get("certificate_id").unwrap_or(&Value::Null),
                            &format!("mtls_certificates[{i}].certificate_id"),
                        )?),
                    );
                    bindings.push(Value::Object(b));
                }
            }
            "queues" => {
                // T37: `queues.producers[]` → queue bindings.
                // T37b: `queues.consumers[]` -> `queueConsumers` (normalized
                // camelCase, field allowlist aligned with the CF wrangler schema;
                // `queue`/`dead_letter_queue` are display names, queueId is
                // derived at pack time from of-q:{tenant}:{name}). Other keys fail
                // closed.
                let q = value
                    .as_object()
                    .ok_or_else(|| invalid("queues", "must be a table"))?;
                for k in q.keys() {
                    if k != "producers" && k != "consumers" {
                        return Err(unsupported(&format!("queues.{k}"), None));
                    }
                }
                for (i, e) in table_list(
                    q.get("producers").unwrap_or(&Value::Array(vec![])),
                    "queues.producers",
                )?
                .iter()
                .enumerate()
                {
                    for k in e.keys() {
                        match k.as_str() {
                            "binding" | "queue" | "delivery_delay" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("queues.producers[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let mut b = Map::new();
                    b.insert("type".into(), Value::from("queue"));
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("queues.producers[{i}].binding"),
                        )?),
                    );
                    b.insert(
                        "queue".into(),
                        Value::from(req_str(
                            e.get("queue").unwrap_or(&Value::Null),
                            &format!("queues.producers[{i}].queue"),
                        )?),
                    );
                    // Cloudflare `delivery_delay`: queue-level default
                    // send delay in seconds. Preserved on the normalized
                    // binding so the standalone packer can carry it into
                    // the signed snapshot.
                    if let Some(n) = opt_u64(
                        e.get("delivery_delay"),
                        &format!("queues.producers[{i}].delivery_delay"),
                    )? {
                        if n > 86_400 {
                            return Err(invalid(
                                &format!("queues.producers[{i}].delivery_delay"),
                                "must be in 0..=86400 seconds",
                            ));
                        }
                        b.insert("deliveryDelaySeconds".into(), Value::from(n));
                    }
                    bindings.push(Value::Object(b));
                }
                let mut consumers = Vec::new();
                for (i, e) in table_list(
                    q.get("consumers").unwrap_or(&Value::Array(vec![])),
                    "queues.consumers",
                )?
                .iter()
                .enumerate()
                {
                    for k in e.keys() {
                        match k.as_str() {
                            "queue" | "max_batch_size" | "max_batch_timeout" | "max_retries"
                            | "dead_letter_queue" | "retry_delay" | "max_concurrency" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("queues.consumers[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let mut c = Map::new();
                    c.insert(
                        "queue".into(),
                        Value::from(req_str(
                            e.get("queue").unwrap_or(&Value::Null),
                            &format!("queues.consumers[{i}].queue"),
                        )?),
                    );
                    for (snake, camel) in [
                        ("max_batch_size", "maxBatchSize"),
                        ("max_retries", "maxRetries"),
                        ("max_concurrency", "maxConcurrency"),
                    ] {
                        if let Some(n) =
                            opt_u64(e.get(snake), &format!("queues.consumers[{i}].{snake}"))?
                        {
                            c.insert(camel.into(), Value::from(n));
                        }
                    }
                    // seconds -> milliseconds / same-name field -- the normalized schema matches TS
                    // (maxBatchTimeoutMs / retryDelaySeconds).
                    if let Some(n) = opt_u64(
                        e.get("max_batch_timeout"),
                        &format!("queues.consumers[{i}].max_batch_timeout"),
                    )? {
                        if n > 60 {
                            return Err(invalid(
                                &format!("queues.consumers[{i}].max_batch_timeout"),
                                "must be in 0..=60 seconds",
                            ));
                        }
                        c.insert("maxBatchTimeoutMs".into(), Value::from(n * 1000));
                    }
                    if let Some(n) = opt_u64(
                        e.get("retry_delay"),
                        &format!("queues.consumers[{i}].retry_delay"),
                    )? {
                        if n > 86_400 {
                            return Err(invalid(
                                &format!("queues.consumers[{i}].retry_delay"),
                                "must be in 0..=86400 seconds",
                            ));
                        }
                        c.insert("retryDelaySeconds".into(), Value::from(n));
                    }
                    if let Some(dlq) = opt_str(
                        e.get("dead_letter_queue"),
                        &format!("queues.consumers[{i}].dead_letter_queue"),
                    )? {
                        c.insert("deadLetterQueue".into(), Value::from(dlq));
                    }
                    consumers.push(Value::Object(c));
                }
                if !consumers.is_empty() {
                    out.insert("queueConsumers".into(), Value::Array(consumers));
                }
            }
            "containers" => {
                // Strict container subset: registry references must already be
                // digest-pinned at pack time. Default-policy static sizing is
                // normalized here; build contexts/vars, rollout and mutable
                // operational semantics are meaningful CF intent but have no
                // truthful runtime implementation yet, so they fail closed
                // here rather than being silently dropped.
                let entries = table_list(value, "containers")?;
                let mut arr = Vec::new();
                for (i, e) in entries.iter().enumerate() {
                    let field = format!("containers[{i}]");
                    for k in e.keys() {
                        match k.as_str() {
                            "class_name" | "scheduling_policy" | "image" | "instance_type"
                            | "max_instances" | "images" => {}
                            "name"
                            | "image_build_context"
                            | "image_vars"
                            | "rollout"
                            | "constraints"
                            | "ssh" => {
                                return Err(unsupported(
                                    &format!("{field}.{k}"),
                                    Some("container build/sizing/rollout is not implemented"),
                                ));
                            }
                            _ => return Err(unsupported(&format!("{field}.{k}"), None)),
                        }
                    }
                    let mut c = Map::new();
                    c.insert(
                        "className".into(),
                        Value::from(req_str(
                            e.get("class_name").unwrap_or(&Value::Null),
                            &format!("{field}.class_name"),
                        )?),
                    );
                    if let Some(policy) = opt_str(
                        e.get("scheduling_policy"),
                        &format!("{field}.scheduling_policy"),
                    )? {
                        if policy != "default" && policy != "durable_object" {
                            return Err(invalid(
                                &format!("{field}.scheduling_policy"),
                                "must be default or durable_object",
                            ));
                        }
                        c.insert("schedulingPolicy".into(), Value::from(policy));
                    }
                    if let Some(image) = opt_str(e.get("image"), &format!("{field}.image"))? {
                        c.insert("image".into(), Value::from(image));
                    }
                    if let Some(max_instances) = e.get("max_instances") {
                        let max = max_instances
                            .as_u64()
                            .filter(|value| *value <= 1024)
                            .ok_or_else(|| {
                                invalid(
                                    &format!("{field}.max_instances"),
                                    "must be an integer in 0..=1024",
                                )
                            })?;
                        c.insert("maxInstances".into(), Value::from(max));
                    }
                    if let Some(instance_type) = e.get("instance_type") {
                        let instance_field = format!("{field}.instance_type");
                        match instance_type {
                            Value::String(name) => {
                                if ![
                                    "lite",
                                    "dev",
                                    "basic",
                                    "standard",
                                    "standard-1",
                                    "standard-2",
                                    "standard-3",
                                    "standard-4",
                                ]
                                .contains(&name.as_str())
                                {
                                    return Err(invalid(&instance_field, "unknown instance type"));
                                }
                                c.insert("instanceType".into(), Value::from(name.clone()));
                            }
                            Value::Object(custom) => {
                                for key in custom.keys() {
                                    if !["vcpu", "memory_mib", "disk_mb"].contains(&key.as_str()) {
                                        return Err(unsupported(
                                            &format!("{instance_field}.{key}"),
                                            None,
                                        ));
                                    }
                                }
                                let vcpu = custom
                                    .get("vcpu")
                                    .and_then(Value::as_f64)
                                    .filter(|value| value.is_finite())
                                    .ok_or_else(|| {
                                        invalid(
                                            &format!("{instance_field}.vcpu"),
                                            "must be a finite number",
                                        )
                                    })?;
                                let memory_mib = custom
                                    .get("memory_mib")
                                    .and_then(Value::as_u64)
                                    .ok_or_else(|| {
                                    invalid(
                                        &format!("{instance_field}.memory_mib"),
                                        "must be an integer",
                                    )
                                })?;
                                let disk_mb = custom
                                    .get("disk_mb")
                                    .and_then(Value::as_u64)
                                    .ok_or_else(|| {
                                        invalid(
                                            &format!("{instance_field}.disk_mb"),
                                            "must be an integer",
                                        )
                                    })?;
                                if !(0.0625..=4.0).contains(&vcpu)
                                    || !(256..=12_288).contains(&memory_mib)
                                    || !(2_000..=20_000).contains(&disk_mb)
                                {
                                    return Err(invalid(
                                        &instance_field,
                                        "outside platform bounds (max standard-4)",
                                    ));
                                }
                                c.insert(
                                    "instanceType".into(),
                                    serde_json::json!({
                                        "vcpu": vcpu,
                                        "memoryMib": memory_mib,
                                        "diskMb": disk_mb,
                                    }),
                                );
                            }
                            _ => {
                                return Err(invalid(
                                    &instance_field,
                                    "must be a named type or a table",
                                ));
                            }
                        }
                    }
                    if let Some(images) = e.get("images") {
                        let table = images.as_object().ok_or_else(|| {
                            invalid(&format!("{field}.images"), "must be a table")
                        })?;
                        let mut out_images = Map::new();
                        for (name, raw) in table {
                            let image_field = format!("{field}.images.{name}");
                            let rec = raw
                                .as_object()
                                .ok_or_else(|| invalid(&image_field, "must be a table"))?;
                            for key in rec.keys() {
                                match key.as_str() {
                                    "image" => {}
                                    "dockerfile" | "build_context" | "build_vars" => {
                                        return Err(unsupported(
                                            &format!("{image_field}.{key}"),
                                            Some("container build/pinning is not implemented"),
                                        ));
                                    }
                                    _ => {
                                        return Err(unsupported(
                                            &format!("{image_field}.{key}"),
                                            None,
                                        ));
                                    }
                                }
                            }
                            out_images.insert(
                                name.clone(),
                                Value::from(req_str(
                                    rec.get("image").unwrap_or(&Value::Null),
                                    &format!("{image_field}.image"),
                                )?),
                            );
                        }
                        c.insert("images".into(), Value::Object(out_images));
                    }
                    arr.push(Value::Object(c));
                }
                if !arr.is_empty() {
                    out.insert("containers".into(), Value::Array(arr));
                }
            }
            "durable_objects" => {
                // P3c-1: `durable_objects.bindings[]` →
                // `durableObjectBindings` (camelCase normalization; allowlist aligned with
                // the CF wrangler schema -- fields such as `environment`/`experimental_
                // version` are out of scope this round -> unsupported).
                let d = value
                    .as_object()
                    .ok_or_else(|| invalid("durable_objects", "must be a table"))?;
                for k in d.keys() {
                    if k != "bindings" {
                        return Err(unsupported(&format!("durable_objects.{k}"), None));
                    }
                }
                let mut arr = Vec::new();
                for (i, e) in table_list(
                    d.get("bindings").unwrap_or(&Value::Array(vec![])),
                    "durable_objects.bindings",
                )?
                .iter()
                .enumerate()
                {
                    for k in e.keys() {
                        match k.as_str() {
                            "name" | "class_name" | "script_name" => {}
                            _ => {
                                return Err(unsupported(
                                    &format!("durable_objects.bindings[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let mut b = Map::new();
                    b.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("name").unwrap_or(&Value::Null),
                            &format!("durable_objects.bindings[{i}].name"),
                        )?),
                    );
                    b.insert(
                        "className".into(),
                        Value::from(req_str(
                            e.get("class_name").unwrap_or(&Value::Null),
                            &format!("durable_objects.bindings[{i}].class_name"),
                        )?),
                    );
                    if let Some(sn) = opt_str(
                        e.get("script_name"),
                        &format!("durable_objects.bindings[{i}].script_name"),
                    )? {
                        b.insert("scriptName".into(), Value::from(sn));
                    }
                    arr.push(Value::Object(b));
                }
                if !arr.is_empty() {
                    out.insert("durableObjectBindings".into(), Value::Array(arr));
                }
            }
            "migrations" => {
                // P3c-1: `[[migrations]]` -> `durableObjectMigrations`.
                // CF's cumulative migration semantics are evaluated in pack.
                // DO1 standalone decision: `transferred_classes` stays
                // REJECTED here — standalone mints uniqueKey as
                // HMAC(tenant:worker:class), so a transfer would
                // silently swap the storage identity onto a fresh
                // dir (data left under the source's segment). The
                // platform runtime carries `transferFromWorkerId`
                // lineage in the signed desired; standalone has no
                // control plane to mint it → explicit unsupported,
                // never a silent wrong key. Other keys fail closed.
                let arr = value
                    .as_array()
                    .ok_or_else(|| invalid("migrations", "must be an array of tables"))?;
                let mut out_arr = Vec::with_capacity(arr.len());
                for (i, e) in arr.iter().enumerate() {
                    let e = e
                        .as_object()
                        .ok_or_else(|| invalid(&format!("migrations[{i}]"), "must be a table"))?;
                    for k in e.keys() {
                        match k.as_str() {
                            "tag"
                            | "new_classes"
                            | "new_sqlite_classes"
                            | "renamed_classes"
                            | "deleted_classes" => {}
                            "transferred_classes" => {
                                return Err(unsupported(
                                    &format!("migrations[{i}].transferred_classes"),
                                    Some(
                                        "cross-worker DO transfer needs the platform control plane's uniqueKey lineage; standalone derives keys from (tenant,worker,class) — deploy via the platform or use renamed_classes within one worker",
                                    ),
                                ))
                            }
                            _ => {
                                return Err(unsupported(
                                    &format!("migrations[{i}].{k}"),
                                    None,
                                ))
                            }
                        }
                    }
                    let mut m = Map::new();
                    if let Some(tag) = opt_str(e.get("tag"), &format!("migrations[{i}].tag"))? {
                        m.insert("tag".into(), Value::from(tag));
                    }
                    for (snake, camel) in [
                        ("new_classes", "newClasses"),
                        ("new_sqlite_classes", "newSqliteClasses"),
                        ("deleted_classes", "deletedClasses"),
                    ] {
                        if let Some(list) = e.get(snake) {
                            let names: Result<Vec<Value>, _> = list
                                .as_array()
                                .ok_or_else(|| {
                                    invalid(
                                        &format!("migrations[{i}].{snake}"),
                                        "must be an array of class names",
                                    )
                                })?
                                .iter()
                                .enumerate()
                                .map(|(j, v)| {
                                    req_str(v, &format!("migrations[{i}].{snake}[{j}]"))
                                        .map(Value::from)
                                })
                                .collect();
                            m.insert(camel.into(), Value::Array(names?));
                        }
                    }
                    if let Some(list) = e.get("renamed_classes") {
                        let mut renames = Vec::new();
                        for (j, r) in list
                            .as_array()
                            .ok_or_else(|| {
                                invalid(
                                    &format!("migrations[{i}].renamed_classes"),
                                    "must be an array of {from,to}",
                                )
                            })?
                            .iter()
                            .enumerate()
                        {
                            let r = r.as_object().ok_or_else(|| {
                                invalid(
                                    &format!("migrations[{i}].renamed_classes[{j}]"),
                                    "must be a table",
                                )
                            })?;
                            for k in r.keys() {
                                if k != "from" && k != "to" {
                                    return Err(unsupported(
                                        &format!("migrations[{i}].renamed_classes[{j}].{k}"),
                                        None,
                                    ));
                                }
                            }
                            renames.push(serde_json::json!({
                                "from": req_str(
                                    r.get("from").unwrap_or(&Value::Null),
                                    &format!("migrations[{i}].renamed_classes[{j}].from"),
                                )?,
                                "to": req_str(
                                    r.get("to").unwrap_or(&Value::Null),
                                    &format!("migrations[{i}].renamed_classes[{j}].to"),
                                )?,
                            }));
                        }
                        m.insert("renamedClasses".into(), Value::Array(renames));
                    }
                    out_arr.push(Value::Object(m));
                }
                if !out_arr.is_empty() {
                    out.insert("durableObjectMigrations".into(), Value::Array(out_arr));
                }
            }
            "triggers" => {
                let t = value
                    .as_object()
                    .ok_or_else(|| invalid("triggers", "must be a table"))?;
                for k in t.keys() {
                    if k != "crons" {
                        return Err(unsupported(&format!("triggers.{k}"), None));
                    }
                }
                if let Some(crons) = t.get("crons") {
                    let arr = crons
                        .as_array()
                        .ok_or_else(|| invalid("triggers.crons", "must be an array"))?;
                    let v: Result<Vec<Value>, _> = arr
                        .iter()
                        .enumerate()
                        .map(|(i, x)| {
                            req_str(x, &format!("triggers.crons[{i}]")).map(|s| Value::from(s))
                        })
                        .collect();
                    out.insert("crons".into(), Value::Array(v?));
                }
            }
            "route" | "routes" => {
                if key == "route" {
                    route_seen = true;
                } else {
                    routes_seen = true;
                }
                if route_seen && routes_seen {
                    return Err(invalid(
                        "route(s)",
                        "specify either \"route\" or \"routes\", not both",
                    ));
                }
                let entries: Vec<Value> = if key == "route" {
                    vec![value.clone()]
                } else {
                    value
                        .as_array()
                        .ok_or_else(|| invalid("routes", "must be an array"))?
                        .clone()
                };
                for (i, e) in entries.iter().enumerate() {
                    let field = format!("{key}[{i}]");
                    let pattern = match e {
                        Value::Object(o) => {
                            // Booleans first — they decide which CF route
                            // shape this entry is (`custom_domain: true` →
                            // CustomDomainRoute, else zone/pattern route).
                            for flag in ["custom_domain", "enabled", "previews_enabled"] {
                                if let Some(v) = o.get(flag) {
                                    if !v.is_boolean() {
                                        return Err(invalid(
                                            &format!("{field}.{flag}"),
                                            "must be a boolean",
                                        ));
                                    }
                                }
                            }
                            let is_custom = o
                                .get("custom_domain")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let enabled =
                                o.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                            // CF route-shape whitelist: zone refs are
                            // accepted and ignored (OF has no zone
                            // registry); `enabled`/`previews_enabled` exist
                            // only on the CustomDomainRoute shape.
                            for k in o.keys() {
                                match k.as_str() {
                                    "pattern" | "custom_domain" | "zone_id" | "zone_name" => {}
                                    "enabled" | "previews_enabled" if is_custom => {}
                                    _ => return Err(unsupported(&format!("{field}.{k}"), None)),
                                }
                            }
                            let p = opt_str(o.get("pattern"), &format!("{field}.pattern"))?
                                .ok_or_else(|| {
                                    invalid(&field, "must be a pattern string or { pattern }")
                                })?;
                            if is_custom {
                                if enabled {
                                    // Custom domain: `pattern` IS the
                                    // hostname — no wildcard/suffix.
                                    custom_domains.push(validate_custom_domain(
                                        p,
                                        &format!("{field}.pattern"),
                                    )?);
                                }
                            } else {
                                hostnames.push(route_to_hostname(p, &field)?);
                            }
                            continue;
                        }
                        Value::String(_) => Some(e.as_str().unwrap()),
                        _ => {
                            return Err(invalid(&field, "must be a pattern string or { pattern }"))
                        }
                    }
                    .ok_or_else(|| invalid(&field, "must be a pattern string or { pattern }"))?;
                    hostnames.push(route_to_hostname(pattern, &field)?);
                }
            }
            "assets" => {
                let a = value
                    .as_object()
                    .ok_or_else(|| invalid("assets", "must be a table"))?;
                for k in a.keys() {
                    match k.as_str() {
                        "directory" | "binding" | "html_handling" | "not_found_handling"
                        | "run_worker_first" | "base_path" => {}
                        _ => return Err(unsupported(&format!("assets.{k}"), None)),
                    }
                }
                let mut assets = Map::new();
                assets.insert(
                    "directory".into(),
                    Value::from(req_str(
                        a.get("directory").unwrap_or(&Value::Null),
                        "assets.directory",
                    )?),
                );
                if let Some(b) = opt_str(a.get("binding"), "assets.binding")? {
                    assets.insert("binding".into(), Value::from(b));
                }
                if let Some(h) = opt_str(a.get("html_handling"), "assets.html_handling")? {
                    assets.insert("htmlHandling".into(), Value::from(h));
                }
                if let Some(n) = opt_str(a.get("not_found_handling"), "assets.not_found_handling")?
                {
                    assets.insert("notFoundHandling".into(), Value::from(n));
                }
                if let Some(r) = a.get("run_worker_first") {
                    assets.insert("runWorkerFirst".into(), normalize_run_worker_first(r)?);
                }
                if let Some(b) = a.get("base_path") {
                    assets.insert(
                        "basePath".into(),
                        Value::from(normalize_base_path(b, "assets.base_path")?),
                    );
                }
                out.insert("assets".into(), Value::Object(assets));
            }
            "workflows" => {
                // W1: `[[workflows]]` → `workflows` normalized entries.
                // Allowed keys per entry: name/binding/class_name/
                // script_name/limits{steps}; anything else fails closed
                // (same policy as durable_objects/migrations).
                let arr = value
                    .as_array()
                    .ok_or_else(|| invalid("workflows", "must be an array of tables"))?;
                let mut out_arr = Vec::with_capacity(arr.len());
                for (i, e) in arr.iter().enumerate() {
                    let e = e
                        .as_object()
                        .ok_or_else(|| invalid(&format!("workflows[{i}]"), "must be a table"))?;
                    for k in e.keys() {
                        match k.as_str() {
                            "name" | "binding" | "class_name" | "script_name" | "limits" => {}
                            _ => return Err(unsupported(&format!("workflows[{i}].{k}"), None)),
                        }
                    }
                    let mut w = Map::new();
                    w.insert(
                        "name".into(),
                        Value::from(req_str(
                            e.get("name").unwrap_or(&Value::Null),
                            &format!("workflows[{i}].name"),
                        )?),
                    );
                    w.insert(
                        "binding".into(),
                        Value::from(req_str(
                            e.get("binding").unwrap_or(&Value::Null),
                            &format!("workflows[{i}].binding"),
                        )?),
                    );
                    w.insert(
                        "className".into(),
                        Value::from(req_str(
                            e.get("class_name").unwrap_or(&Value::Null),
                            &format!("workflows[{i}].class_name"),
                        )?),
                    );
                    if let Some(sn) =
                        opt_str(e.get("script_name"), &format!("workflows[{i}].script_name"))?
                    {
                        w.insert("scriptName".into(), Value::from(sn));
                    }
                    if let Some(lim) = e.get("limits") {
                        let lim = lim.as_object().ok_or_else(|| {
                            invalid(&format!("workflows[{i}].limits"), "must be a table")
                        })?;
                        for k in lim.keys() {
                            if k.as_str() != "steps" {
                                return Err(unsupported(
                                    &format!("workflows[{i}].limits.{k}"),
                                    None,
                                ));
                            }
                        }
                        if let Some(steps) = lim.get("steps") {
                            let steps = steps.as_i64().ok_or_else(|| {
                                invalid(
                                    &format!("workflows[{i}].limits.steps"),
                                    "must be a positive integer",
                                )
                            })?;
                            if steps <= 0 || steps > 100_000 {
                                return Err(invalid(
                                    &format!("workflows[{i}].limits.steps"),
                                    "must be in 1..=100000",
                                ));
                            }
                            w.insert("limitsSteps".into(), Value::from(steps));
                        }
                    }
                    out_arr.push(Value::Object(w));
                }
                if !out_arr.is_empty() {
                    out.insert("workflows".into(), Value::Array(out_arr));
                }
            }
            "tail_consumers" => {
                // CF semantics: a list of Tail Workers receiving this
                // worker's invocation events. Both the documented
                // `[{ service = "name" }]` form and the legacy string
                // array are accepted; only `service` is meaningful in
                // wrangler (no environment/namespace support here).
                // Duplicates collapse to the first occurrence so the
                // rendered `tails` list is stable, and an empty list is
                // valid CF config meaning "no consumers" (no wire key).
                let arr = value
                    .as_array()
                    .ok_or_else(|| invalid("tail_consumers", "must be an array"))?;
                let mut out_arr: Vec<Value> = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                for (i, entry) in arr.iter().enumerate() {
                    let field = format!("tail_consumers[{i}]");
                    let service = match entry {
                        Value::String(_) => req_str(entry, &field)?,
                        Value::Object(obj) => {
                            for k in obj.keys() {
                                if k != "service" {
                                    return Err(unsupported(&format!("{field}.{k}"), None));
                                }
                            }
                            req_str(
                                obj.get("service").unwrap_or(&Value::Null),
                                &format!("{field}.service"),
                            )?
                        }
                        _ => return Err(invalid(&field, "must be a service name or { service }")),
                    };
                    if seen.insert(service.to_string()) {
                        out_arr.push(serde_json::json!({ "service": service }));
                    }
                }
                if out_arr.len() > snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER
                {
                    return Err(invalid(
                        "tail_consumers",
                        &format!(
                            "at most {} consumers per worker",
                            snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER
                        ),
                    ));
                }
                if !out_arr.is_empty() {
                    out.insert("tailConsumers".into(), Value::Array(out_arr));
                }
            }
            // Wrangler build-step knobs → one `bundle` doc. Semantics
            // per CF docs: `no_bundle` flips `enabled` off; the rest
            // pass through to the rolldown step at pack time.
            "no_bundle" => {
                bundle.insert(
                    "enabled".into(),
                    Value::Bool(!req_bool(value, "no_bundle")?),
                );
            }
            "find_additional_modules" => {
                bundle.insert(
                    "findAdditionalModules".into(),
                    Value::Bool(req_bool(value, "find_additional_modules")?),
                );
            }
            "minify" => {
                bundle.insert("minify".into(), Value::Bool(req_bool(value, "minify")?));
            }
            // Client-side upload policy, not a bundler transform knob:
            // false omits the generated map from control-plane version
            // uploads; absent/true keeps the default upload behavior.
            "upload_source_maps" => {
                out.insert(
                    "uploadSourceMaps".into(),
                    Value::Bool(req_bool(value, "upload_source_maps")?),
                );
            }
            "keep_names" => {
                bundle.insert(
                    "keepNames".into(),
                    Value::Bool(req_bool(value, "keep_names")?),
                );
            }
            "jsx_factory" => {
                bundle.insert(
                    "jsxFactory".into(),
                    Value::from(req_str(value, "jsx_factory")?),
                );
            }
            "jsx_fragment" => {
                bundle.insert(
                    "jsxFragment".into(),
                    Value::from(req_str(value, "jsx_fragment")?),
                );
            }
            // CF `define` — `{IDENT: "<js expression>"}` identifier
            // replacement at bundle time. Values are code snippets
            // (`"\"production\""`, `"42"`), never secrets.
            "define" => {
                let defs = value
                    .as_object()
                    .ok_or_else(|| invalid("define", "must be a table of name → value"))?;
                if defs.len() > 64 {
                    return Err(invalid("define", "must declare at most 64 entries"));
                }
                let mut out_defs = Map::new();
                for (k, v) in defs {
                    if k.is_empty()
                        || k.len() > 256
                        || !k.bytes().all(|b| b.is_ascii() && b != b'\0')
                    {
                        return Err(invalid("define", "invalid identifier"));
                    }
                    let s = req_str(v, &format!("define.{k}"))?;
                    if s.len() > 8192 {
                        return Err(invalid("define", "value too long"));
                    }
                    out_defs.insert(k.clone(), Value::from(s));
                }
                bundle.insert("define".into(), Value::Object(out_defs));
            }
            "rules" => {
                out.insert("moduleRules".into(), normalize_module_rules(value)?);
            }
            "base_dir" => {
                let d = req_str(value, "base_dir")?;
                out.insert(
                    "baseDir".into(),
                    Value::from(validate_base_dir(d, "base_dir")?),
                );
            }
            "env" => {
                return Err(invalid(
                    "env",
                    "internal error — resolve environments before normalize",
                ))
            }
            "alias" => crate::worker_pkg::bundle_files::apply_alias(obj, &mut bundle)?,
            _ => {
                if !IGNORED_TOP_LEVEL.contains(&key.as_str()) {
                    return Err(unsupported(key, None));
                }
            }
        }
    }

    if !bindings.is_empty() {
        out.insert("bindings".into(), Value::Array(bindings));
    }
    if !hostnames.is_empty() {
        let dedup: Vec<Value> = {
            let mut seen = std::collections::BTreeSet::new();
            hostnames
                .into_iter()
                .filter(|h| seen.insert(h.clone()))
                .map(Value::from)
                .collect()
        };
        // MIG-1: wrangler `route`/`routes` keep their provenance — on the
        // control plane they must name ALREADY-claimed hostnames (they
        // never auto-claim, unlike the native `hostnames` field).
        out.insert("routeHostnames".into(), Value::Array(dedup));
    }
    if !custom_domains.is_empty() {
        let dedup: Vec<Value> = {
            let mut seen = std::collections::BTreeSet::new();
            custom_domains
                .into_iter()
                .filter(|h| seen.insert(h.clone()))
                .map(Value::from)
                .collect()
        };
        // CF `custom_domain` routes attach the whole hostname to the
        // worker — the control plane auto-claims them (idempotent
        // ofHostname claim + async verify), unlike `routeHostnames`
        // which must name already-claimed hostnames.
        out.insert("customDomains".into(), Value::Array(dedup));
    }
    // `bundle` materializes only when the config declares a bundler
    // knob (`no_bundle`, `minify`, …) — the normalized doc then stays
    // field-for-field identical to the TypeScript normalizer. The
    // bundle-by-default decision lives with the meta SOURCE at pack:
    // wrangler → on, of.toml → off (`no_bundle` flips it explicitly).
    if !bundle.is_empty() {
        out.insert("bundle".into(), Value::Object(bundle));
    }
    Ok(Value::Object(out))
}

/// Normalize wrangler `[limits]` into the internal `quotas` doc.
///
/// Cloudflare's `Limits` type exposes `cpu_ms` and `subrequests`; both
/// map onto the signed snapshot's `WorkerQuotas`. Unspecified dimensions
/// keep the platform default (never rendered as a `limits` entry), so a
/// worker that only declares `cpu_ms` behaves exactly like today for
/// memory/subrequests. Unknown keys and out-of-bounds values are
/// rejected with the failing path — never silently clamped.
fn normalize_limits(value: &Value) -> Result<Value, ProjectConfigError> {
    use snapshot_protocol::compute_desired::{
        DEFAULT_CPU_MS, DEFAULT_MEMORY_MB, DEFAULT_OUTBOUND_CONNECTIONS, DEFAULT_SUBREQUESTS,
        MAX_CPU_MS, MAX_SUBREQUESTS, MIN_CPU_MS,
    };
    let table = value
        .as_object()
        .ok_or_else(|| invalid("limits", "must be a table"))?;
    let mut cpu_ms = DEFAULT_CPU_MS;
    let mut subrequests = DEFAULT_SUBREQUESTS;
    for (k, v) in table {
        match k.as_str() {
            "cpu_ms" => {
                let n = v
                    .as_u64()
                    .ok_or_else(|| invalid("limits.cpu_ms", "must be an integer"))?;
                if !(u64::from(MIN_CPU_MS)..=u64::from(MAX_CPU_MS)).contains(&n) {
                    return Err(invalid(
                        "limits.cpu_ms",
                        &format!("must be within {MIN_CPU_MS}..={MAX_CPU_MS} milliseconds"),
                    ));
                }
                cpu_ms = n as u32;
            }
            "subrequests" => {
                let n = v
                    .as_u64()
                    .ok_or_else(|| invalid("limits.subrequests", "must be an integer"))?;
                // The platform cap is far below Cloudflare's paid
                // 10M: of rejects what it cannot account for instead
                // of accepting a limit it will never reach.
                if n > u64::from(MAX_SUBREQUESTS) {
                    return Err(invalid(
                        "limits.subrequests",
                        &format!("must be <= {MAX_SUBREQUESTS} on the OF runtime"),
                    ));
                }
                subrequests = n as u32;
            }
            other => return Err(unsupported(&format!("limits.{other}"), None)),
        }
    }
    Ok(serde_json::json!({
        "cpuMs": cpu_ms,
        "memoryMb": DEFAULT_MEMORY_MB,
        "subrequests": subrequests,
        "outboundConnections": DEFAULT_OUTBOUND_CONNECTIONS,
    }))
}

/// CF `[dev]` — wrangler dev-server settings, strictly validated for
/// `of dev` at session start (deploy accepts and drops the table on
/// the shared normalize path, so this runs only on the dev entry).
/// `ip`/`port` pick the loopback ingress listen (CLI `--listen` still
/// wins); `host` registers an extra hostname for the session and must
/// satisfy the same hostname rule a desired-state route does, so a
/// bad value fails here instead of at publish. Keys that declare dev
/// behavior the standalone does not implement — non-http `upstream_protocol`,
/// `inspector_*` and `remote`/`experimental_remote` — fail closed.
/// `enable_containers`, `container_engine` and `generate_types` are accepted
/// as no-ops; `local_protocol` is a no-op only when `http` (the sole dev mode).
pub(crate) fn parse_dev_table(
    value: &Value,
) -> Result<crate::worker_pkg::DevToml, ProjectConfigError> {
    let table = value
        .as_object()
        .ok_or_else(|| invalid("dev", "must be a table"))?;
    let mut out = crate::worker_pkg::DevToml::default();
    for (k, v) in table {
        match k.as_str() {
            "ip" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid("dev.ip", "must be a string"))?;
                // `localhost` — CF's default — resolves to IPv4
                // loopback (DevPorts::alloc enforces loopback for
                // `--listen` too; a public bind is refused either way).
                let ip: std::net::IpAddr = if s == "localhost" {
                    std::net::IpAddr::from([127, 0, 0, 1])
                } else {
                    s.parse()
                        .map_err(|_| invalid("dev.ip", "must be an IP address or 'localhost'"))?
                };
                if !ip.is_loopback() {
                    return Err(invalid("dev.ip", "of dev binds loopback only"));
                }
                out.ip = Some(ip.to_string());
            }
            "port" => {
                let n = v
                    .as_u64()
                    .ok_or_else(|| invalid("dev.port", "must be an integer"))?;
                if !(1..=65535).contains(&n) {
                    return Err(invalid("dev.port", "must be within 1..=65535"));
                }
                out.port = Some(n as u16);
            }
            "host" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid("dev.host", "must be a string"))?;
                if !snapshot_protocol::compute_desired::valid_hostname(s) {
                    return Err(invalid(
                        "dev.host",
                        "must be a lowercase hostname with at least two labels",
                    ));
                }
                out.host = Some(s.to_string());
            }
            "local_protocol" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid("dev.local_protocol", "must be a string"))?;
                if s != "http" {
                    return Err(unsupported(
                        "dev.local_protocol",
                        Some("of dev serves http only"),
                    ));
                }
            }
            // Machine-generated defaults rather than divergent intent:
            // the vite plugin emits `enable_containers`/`generate_types`
            // boilerplate into every build's `dev` table. Neither selects
            // behavior here: `of dev` never wires the container data plane,
            // typegen is an editor side effect, and there is no
            // container-engine choice.
            "enable_containers" | "container_engine" | "generate_types" => {}
            "upstream_protocol" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid("dev.upstream_protocol", "must be a string"))?;
                // `http` is the sole mode of dev serves — a no-op, same
                // as `local_protocol`; anything else declares divergent
                // behavior and still fails closed.
                if s != "http" {
                    return Err(unsupported(
                        "dev.upstream_protocol",
                        Some("of dev serves http only"),
                    ));
                }
            }
            other => return Err(unsupported(&format!("dev.{other}"), None)),
        }
    }
    Ok(out)
}

/// Read the env-resolved `[dev]` table of a wrangler project for
/// `of dev` — strict validation, applied only on the dev entry so a
/// deploy never rejects session-only config it would drop anyway.
/// `None` when the project has no `[dev]` (or has no wrangler file — a
/// `of.toml` carries `dev` inside `WorkerToml` instead).
pub(crate) fn load_dev_table_for_env(
    worker_dir: &Path,
    env_name: Option<&str>,
) -> Result<Option<crate::worker_pkg::DevToml>, LocalError> {
    // `of.toml` carries `dev` inside `WorkerToml`; it is the source only
    // when no wrangler file exists (wrangler wins when both are present).
    if !CANDIDATES.iter().any(|c| worker_dir.join(c).exists()) {
        return Ok(None);
    }
    // `cloudflare.config.*` has no `[dev]` table (the `cf` format keeps dev
    // settings elsewhere); there is nothing to parse for `of dev`.
    if CLOUDFLARE_CONFIG_CANDIDATES
        .iter()
        .any(|c| worker_dir.join(c).exists())
    {
        return Ok(None);
    }
    // Dev-only reader, so the local-dev profile: an `[ai]` block must
    // not fail the `[dev]` read the meta load already let through.
    let (_config, resolved, _shadowed) =
        load_wrangler_project_config_inner(worker_dir, None, env_name, Some(&mut Vec::new()))
            .map_err(|e| LocalError::Worker(Box::leak(e.to_string().into_boxed_str())))?;
    resolved
        .get("dev")
        .map(parse_dev_table)
        .transpose()
        .map_err(|e| LocalError::WorkerOwned(e.to_string()))
}

/// T31c: normalize `run_worker_first` — Wrangler semantics:
/// boolean, or a list of `/`-prefixed globs with `!`-prefixed
/// asset-first exclusions. Bounds and rule syntax mirror
/// `valid_run_worker_first_rules` (snapshot-protocol, the desired-side
/// validator) — both sides reject the same malformed input.
fn normalize_run_worker_first(value: &Value) -> Result<Value, ProjectConfigError> {
    match value {
        Value::Bool(_) => Ok(value.clone()),
        Value::Array(rules) => {
            let mut out = Vec::with_capacity(rules.len());
            for (i, rule) in rules.iter().enumerate() {
                let Some(text) = rule.as_str() else {
                    return Err(invalid(
                        &format!("assets.run_worker_first[{i}]"),
                        "must be a pattern string",
                    ));
                };
                out.push(text.to_string());
            }
            if !snapshot_protocol::compute_desired::valid_run_worker_first_rules(&out) {
                return Err(invalid(
                    "assets.run_worker_first",
                    "rules must start '/' or '!/', contain no duplicates, keep at least one non-'!' rule, and stay within the 100-rule / 100-byte limits",
                ));
            }
            Ok(Value::Array(out.into_iter().map(Value::from).collect()))
        }
        _ => Err(invalid(
            "assets.run_worker_first",
            "must be a boolean or an array of pattern strings",
        )),
    }
}

/// `assets.base_path` (Wrangler 4.148+) — port of workers-shared
/// `utils/base-path.ts::normalizeBasePath`. Canonical form: `/` or an
/// absolute pathname with leading AND trailing slashes (`/subpath/`).
/// Relative and absolute inputs are accepted; `.`/`..`/empty segments
/// resolve before slashes are applied. URL-shaped values, `?`/`#`,
/// backslashes, control characters, `%` escapes and empty input are
/// rejected; unicode pathname characters are allowed.
pub(crate) fn normalize_base_path(v: &Value, field: &str) -> Result<String, ProjectConfigError> {
    let raw = match v {
        Value::String(s) if s == "/" => return Ok("/".to_string()),
        Value::String(s) => s.as_str(),
        _ => return Err(invalid(field, "must be a string")),
    };
    if raw.is_empty() {
        return Err(invalid(field, "must not be empty"));
    }
    // `//host` or `scheme:` — a URL, not a pathname.
    if raw.starts_with("//") || project_cfg_util::is_url_scheme(raw) {
        return Err(invalid(field, "must be a pathname, not a URL"));
    }
    if raw.contains('\\') {
        return Err(invalid(field, "must not contain backslashes"));
    }
    // Upstream's CONTROL_CHARACTER is U+0000..U+001F + U+007F
    // exactly -- C1 controls (U+0080..U+009F) are NOT rejected.
    if raw.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}') {
        return Err(invalid(field, "must not contain control characters"));
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(invalid(
            field,
            "must not contain query strings or fragments",
        ));
    }
    if raw.contains('%') {
        return Err(invalid(field, "must not contain percent-encoded sequences"));
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            _ => segs.push(seg),
        }
    }
    Ok(if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}/", segs.join("/"))
    })
}

/// CF D1 migration discovery after wrangler normalization. `migrations_dir`
/// is the canonicalized directory inside the project; `relative_pattern` is
/// the glob rewritten relative to that directory.
#[derive(Debug)]
pub struct D1MigrationsConfig {
    pub migrations_dir: PathBuf,
    pub pattern: String,
    pub relative_pattern: String,
}

#[derive(Debug)]
pub struct D1MigrationFile {
    pub name: String,
    pub path: PathBuf,
}

fn normalize_relative_path(raw: &str) -> String {
    let forward = raw.replace('\\', "/");
    let absolute = forward.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in forward.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if segments.last().is_some_and(|last| *last != "..") {
                    segments.pop();
                } else if !absolute {
                    segments.push("..");
                }
            }
            value => segments.push(value),
        }
    }
    let joined = segments.join("/");
    if absolute {
        if joined.is_empty() {
            "/".into()
        } else {
            format!("/{joined}")
        }
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

fn strip_migrations_dir_prefix(pattern: &str, dir: &str) -> Result<String, ProjectConfigError> {
    if dir == "." {
        return Ok(pattern.to_string());
    }
    let prefix = format!("{dir}/");
    pattern
        .strip_prefix(&prefix)
        .map(str::to_string)
        .ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_pattern",
                &format!(
                    "migrations_pattern '{pattern}' must start with '{prefix}' to match migrations_dir '{dir}'"
                ),
            )
        })
}

/// Resolve the migrations directory and glob for `db` (matched by
/// `database_name`, then `binding`) from the env-resolved raw wrangler object.
/// Resolution is fail-closed because collecting the wrong files would apply a
/// foreign schema to the database.
pub fn resolve_d1_migrations_config(
    project_dir: &Path,
    resolved: &Value,
    db: &str,
) -> Result<D1MigrationsConfig, ProjectConfigError> {
    resolve_d1_migrations_config_inner(project_dir, resolved, db, false)
}

/// Create-command variant: accepts a missing migrations directory after
/// proving the path would stay inside the canonical project root. The caller
/// creates it only after the new migration name passes the pattern gate.
pub fn resolve_d1_migrations_config_for_create(
    project_dir: &Path,
    resolved: &Value,
    db: &str,
) -> Result<D1MigrationsConfig, ProjectConfigError> {
    resolve_d1_migrations_config_inner(project_dir, resolved, db, true)
}

fn resolve_d1_migrations_config_inner(
    project_dir: &Path,
    resolved: &Value,
    db: &str,
    create_missing_dir: bool,
) -> Result<D1MigrationsConfig, ProjectConfigError> {
    let entries = resolved
        .get("d1_databases")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases",
                "no d1_databases entries found — pass --file or --migration explicitly",
            )
        })?;
    let entry = entries
        .iter()
        .filter_map(Value::as_object)
        .find(|entry| entry.get("database_name").and_then(Value::as_str) == Some(db))
        .or_else(|| {
            entries
                .iter()
                .filter_map(Value::as_object)
                .find(|entry| entry.get("binding").and_then(Value::as_str) == Some(db))
        })
        .ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases",
                &format!(
                    "no d1_databases entry matching '{db}' — pass --file or --migration explicitly"
                ),
            )
        })?;
    let raw_dir = match entry.get("migrations_dir") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_str().ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_dir",
                "migrations_dir must be a string",
            )
        })?),
    };
    let raw_pattern = match entry.get("migrations_pattern") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_str().ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_pattern",
                "migrations_pattern must be a string",
            )
        })?),
    };
    if raw_dir.is_some_and(str::is_empty) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_dir",
            "migrations_dir must not be empty",
        ));
    }
    if raw_pattern.is_some_and(str::is_empty) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_pattern",
            "migrations_pattern must not be empty",
        ));
    }
    if raw_pattern.is_some() && raw_dir.is_none() {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_pattern",
            "migrations_pattern requires migrations_dir to be set explicitly",
        ));
    }
    let dir = normalize_relative_path(raw_dir.unwrap_or("migrations"));
    if dir.is_empty() {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_dir",
            "migrations_dir must not be empty",
        ));
    }
    let pattern = normalize_relative_path(
        raw_pattern
            .map(str::to_string)
            .unwrap_or_else(|| format!("{dir}/*.sql"))
            .as_str(),
    );
    if pattern.is_empty() {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_pattern",
            "migrations_pattern must not be empty",
        ));
    }
    let relative_pattern = strip_migrations_dir_prefix(&pattern, &dir)?;
    crate::minimatch::Minimatch::compile(&relative_pattern).map_err(|reason| {
        invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_pattern",
            &reason,
        )
    })?;

    let dir_path = Path::new(&dir);
    let candidate = if dir_path.is_absolute() {
        dir_path.to_path_buf()
    } else {
        project_dir.join(&dir)
    };
    let root = std::fs::canonicalize(project_dir).map_err(|e| {
        invalid_code(
            "OF_CONFIG_NOT_FOUND",
            "configFile",
            &format!("project directory cannot be resolved: {e}"),
        )
    })?;
    let (abs, missing_create_target) = match std::fs::canonicalize(&candidate) {
        Ok(path) => (path, false),
        Err(err) if create_missing_dir && err.kind() == std::io::ErrorKind::NotFound => {
            let target = ensure_missing_dir_can_stay_in_project(&root, &candidate)?;
            (target, true)
        }
        Err(_) => {
            return Err(invalid_code(
                "OF_CONFIG_NOT_FOUND",
                "d1_databases.migrations_dir",
                &format!("migrations_dir '{dir}' is not a directory"),
            ))
        }
    };
    if !missing_create_target && !abs.is_dir() {
        return Err(invalid_code(
            "OF_CONFIG_NOT_FOUND",
            "d1_databases.migrations_dir",
            &format!("migrations_dir '{dir}' is not a directory"),
        ));
    }
    if !missing_create_target && !abs.starts_with(&root) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_dir",
            &format!("migrations_dir '{dir}' escapes the project"),
        ));
    }
    Ok(D1MigrationsConfig {
        migrations_dir: abs,
        pattern,
        relative_pattern,
    })
}

/// Before recursively creating a missing migrations directory, canonicalize
/// its nearest existing ancestor and verify that the logical target remains
/// inside the canonical project root. This catches `..` and symlinked parent
/// components before any directory is created.
fn ensure_missing_dir_can_stay_in_project(
    root: &Path,
    candidate: &Path,
) -> Result<PathBuf, ProjectConfigError> {
    let mut missing = Vec::new();
    let mut existing = candidate.to_path_buf();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|v| v.to_os_string()) else {
            return Err(invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_dir",
                "migrations_dir has no creatable path component",
            ));
        };
        missing.push(name);
        existing = existing.parent().map(Path::to_path_buf).ok_or_else(|| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_dir",
                "migrations_dir escapes the project",
            )
        })?;
    }
    let canonical_existing = std::fs::canonicalize(&existing).map_err(|e| {
        invalid_code(
            "OF_CONFIG_IO",
            "d1_databases.migrations_dir",
            &format!(
                "cannot resolve migrations_dir parent '{}': {e}",
                existing.display()
            ),
        )
    })?;
    if !canonical_existing.starts_with(root) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_dir",
            "migrations_dir escapes the project",
        ));
    }
    let target = missing
        .iter()
        .rev()
        .fold(canonical_existing, |path, component| path.join(component));
    if !target.starts_with(root) {
        return Err(invalid_code(
            "OF_CONFIG_INVALID",
            "d1_databases.migrations_dir",
            "migrations_dir escapes the project",
        ));
    }
    Ok(target)
}

/// Leading run of ASCII digits as an arbitrary-precision unsigned magnitude:
/// leading zeros are stripped and the remaining digit string is compared by
/// (length, lexicographic), which is exact at any width — unlike a float or a
/// fixed-width integer parse, neither of which survives absurdly long numeric
/// prefixes. The sign prefix is honoured separately so "-2" sorts before "1".
fn leading_migration_number(segment: &str) -> Option<(bool, &str)> {
    let trimmed = segment.trim_start();
    let (negative, rest) = if let Some(after) = trimmed.strip_prefix('-') {
        (true, after)
    } else if let Some(after) = trimmed.strip_prefix('+') {
        (false, after)
    } else {
        (false, trimmed)
    };
    let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let digits = &rest[..digit_len];
    let magnitude = digits.trim_start_matches('0');
    Some((negative, if magnitude.is_empty() { "0" } else { magnitude }))
}

fn compare_migration_numbers(a: &str, b: &str) -> std::cmp::Ordering {
    // both magnitudes are zero-stripped digit strings: longer is larger,
    // equal length compares lexicographically — exact at any width
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn compare_migration_segments(a: &str, b: &str) -> std::cmp::Ordering {
    let a_num = leading_migration_number(a);
    let b_num = leading_migration_number(b);
    match (a_num, b_num) {
        (Some((a_neg, a_mag)), Some((b_neg, b_mag))) => {
            if a_neg != b_neg {
                return if a_neg {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                };
            }
            let mag = compare_migration_numbers(a_mag, b_mag);
            let cmp = if a_neg { mag.reverse() } else { mag };
            if cmp != std::cmp::Ordering::Equal {
                return cmp;
            }
        }
        (Some(_), None) => return std::cmp::Ordering::Less,
        (None, Some(_)) => return std::cmp::Ordering::Greater,
        (None, None) => {}
    }
    a.cmp(b)
}

/// CF migration ordering: numeric order on each leading path segment, falling
/// back to lexicographic order; numbered paths sort before unnumbered ones.
fn compare_migration_paths(a: &str, b: &str) -> std::cmp::Ordering {
    let a_segments: Vec<&str> = a.split('/').collect();
    let b_segments: Vec<&str> = b.split('/').collect();
    for i in 0..a_segments.len().min(b_segments.len()) {
        let cmp = compare_migration_segments(a_segments[i], b_segments[i]);
        if cmp != std::cmp::Ordering::Equal {
            return cmp;
        }
    }
    a_segments.len().cmp(&b_segments.len())
}

/// Next migration number using CF semantics: the highest numeric prefix
/// among files matching the configured pattern, plus one; unnumbered files do
/// not participate and numbering starts at 1.
pub fn next_d1_migration_number(files: &[D1MigrationFile]) -> u64 {
    // magnitudes are zero-stripped digit strings: exact u64 parse up to twenty
    // digits, saturating beyond — a migration number that wide is already an
    // operator-error signal, and the +1 overflow guard below keeps the result
    // deterministic rather than wrapping
    let highest = files
        .iter()
        .filter_map(|file| {
            leading_migration_number(file.name.split('/').next().unwrap_or(&file.name))
        })
        .filter(|(negative, _)| !negative)
        .map(|(_, magnitude)| magnitude.parse::<u64>().unwrap_or(u64::MAX))
        .max()
        .unwrap_or(0);
    if highest < 1 {
        1
    } else if highest == u64::MAX {
        u64::MAX
    } else {
        highest + 1
    }
}

/// Whether a top-level file created directly inside `migrations_dir` would be
/// picked up by the configured migration glob.
pub fn d1_migration_create_matches(config: &D1MigrationsConfig, file_name: &str) -> bool {
    crate::minimatch::Minimatch::compile(&config.relative_pattern)
        .map(|matcher| matcher.is_match(file_name))
        .unwrap_or(false)
}

/// Recursively discover files matching the migrations glob. The recursion
/// depth is bounded by the pattern shape unless a globstar is present; matched
/// names are forward-slash paths relative to `migrations_dir`, exactly what CF
/// records in its migrations table.
pub fn discover_d1_migration_files(
    config: &D1MigrationsConfig,
) -> Result<Vec<D1MigrationFile>, ProjectConfigError> {
    let matcher =
        crate::minimatch::Minimatch::compile(&config.relative_pattern).map_err(|reason| {
            invalid_code(
                "OF_CONFIG_INVALID",
                "d1_databases.migrations_pattern",
                &reason,
            )
        })?;
    let max_depth = matcher.max_depth().unwrap_or(usize::MAX);
    let mut out = Vec::new();
    let mut visited = 0usize;
    fn walk(
        dir: &Path,
        rel: &str,
        depth: usize,
        max_depth: usize,
        matcher: &crate::minimatch::Minimatch,
        out: &mut Vec<D1MigrationFile>,
        visited: &mut usize,
    ) -> Result<(), ProjectConfigError> {
        let entries = std::fs::read_dir(dir).map_err(|e| {
            invalid_code(
                "OF_CONFIG_IO",
                "d1_databases.migrations_dir",
                &format!("cannot read migrations directory '{}': {e}", dir.display()),
            )
        })?;
        for entry in entries {
            *visited += 1;
            if *visited > 100_000 {
                return Err(invalid_code(
                    "OF_CONFIG_INVALID",
                    "d1_databases.migrations_dir",
                    "migrations directory exceeds the 100000-entry scan bound",
                ));
            }
            let entry = entry.map_err(|e| {
                invalid_code(
                    "OF_CONFIG_IO",
                    "d1_databases.migrations_dir",
                    &format!("cannot read migrations directory '{}': {e}", dir.display()),
                )
            })?;
            let name = entry.file_name().into_string().map_err(|_| {
                invalid_code(
                    "OF_CONFIG_INVALID",
                    "d1_databases.migrations_dir",
                    "migration filename is not valid UTF-8",
                )
            })?;
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let file_type = entry.file_type().map_err(|e| {
                invalid_code(
                    "OF_CONFIG_IO",
                    "d1_databases.migrations_dir",
                    &format!("cannot stat migration entry '{}': {e}", child_rel),
                )
            })?;
            if file_type.is_dir() {
                if depth + 1 < max_depth {
                    walk(
                        &entry.path(),
                        &child_rel,
                        depth + 1,
                        max_depth,
                        matcher,
                        out,
                        visited,
                    )?;
                }
            } else if file_type.is_file() && matcher.is_match(&child_rel) {
                out.push(D1MigrationFile {
                    name: child_rel,
                    path: entry.path(),
                });
            }
        }
        Ok(())
    }
    if !config.migrations_dir.exists() {
        return Ok(out);
    }
    walk(
        &config.migrations_dir,
        "",
        0,
        max_depth,
        &matcher,
        &mut out,
        &mut visited,
    )?;
    out.sort_by(|a, b| compare_migration_paths(&a.name, &b.name));
    Ok(out)
}

/// File selection + parse + env-resolve + normalize — the wrangler path.
/// Returns (normalized config, resolved raw object, shadowed files).
pub fn load_wrangler_project_config(
    project_dir: &Path,
    config_file: Option<&str>,
    env_name: Option<&str>,
) -> Result<(Value, Value, Vec<String>), ProjectConfigError> {
    load_wrangler_project_config_inner(project_dir, config_file, env_name, None)
}

fn load_wrangler_project_config_inner(
    project_dir: &Path,
    config_file: Option<&str>,
    env_name: Option<&str>,
    local_dev_skipped: Option<&mut Vec<String>>,
) -> Result<(Value, Value, Vec<String>), ProjectConfigError> {
    let (selected, shadowed) = match config_file {
        Some(name) => {
            if !CANDIDATES.contains(&name) {
                return Err(invalid_code(
                    "OF_CONFIG_INVALID",
                    "configFile",
                    &format!(
                        "--config must name one of {} (got '{name}')",
                        CANDIDATES.join(", ")
                    ),
                ));
            }
            if !project_dir.join(name).exists() {
                return Err(invalid_code(
                    "OF_CONFIG_NOT_FOUND",
                    "configFile",
                    &format!("config file not found in project: {name}"),
                ));
            }
            (
                name.to_string(),
                CANDIDATES
                    .iter()
                    .filter(|&&c| c != name && project_dir.join(c).exists())
                    .map(|s| s.to_string())
                    .collect(),
            )
        }
        None => {
            let found: Vec<String> = CANDIDATES
                .iter()
                .filter(|c| project_dir.join(c).exists())
                .map(|s| s.to_string())
                .collect();
            if found.is_empty() {
                return Err(invalid_code(
                    "OF_CONFIG_NOT_FOUND",
                    "configFile",
                    "no wrangler config selected",
                ));
            }
            (found[0].clone(), found[1..].to_vec())
        }
    };
    let parsed = parse_config_file(&project_dir.join(&selected), &selected)?;
    let mut resolved = resolve_env(&parsed, env_name, &selected)?;
    match local_dev_skipped {
        Some(skipped) => skipped.extend(skip_local_dev_unsupported(&mut resolved)),
        None => skip_deploy_unsupported(&mut resolved),
    }
    let config = normalize_wrangler_config(&resolved, &selected)?;
    Ok((config, resolved, shadowed))
}

// ── WorkerToml conversion (standalone runtime shape) ─────────────────

/// Normalized config → `of.toml` wire shape for the packer.
/// Standalone derivations (documented in workers-runtime-project-config.md):
///   * omitted KV/R2/D1 resource identifiers carry `{"autoProvision": true}`;
///     standalone assembly still derives the local resource from the binding
///     name (the local store treats declaration as creation), while the
///     control-plane translator provisions a deterministic resource;
///   * service `entrypoint`/`props` → `{ service, entrypoint, props }`
///     table (validated);
///   * crons get deterministic `scheduleId`s (`cfg:{name}:{i}`);
///   * non-string vars are JSON-encoded (of vars are string→string).
fn wrangler_config_to_worker_toml(config: &Value) -> Result<WorkerToml, ProjectConfigError> {
    let obj = config.as_object().unwrap();
    let mut wire = Map::new();
    // Verbatim scalar/array sections whose normalized key is already the
    // wire key — including `uploadSourceMaps`, the client-side upload
    // policy honored by control-plane deploy rather than the bundle.
    for key in [
        "name",
        "compatibilityDate",
        "compatibilityFlags",
        "uploadSourceMaps",
        "queueConsumers",
        "streamingTailConsumers",
        "durableObjectBindings",
        "durableObjectMigrations",
        "containers",
        "workflows",
        "tailConsumers",
        "observability",
    ] {
        if let Some(v) = obj.get(key) {
            wire.insert(key.into(), v.clone());
        }
    }
    if let Some(v) = obj.get("main") {
        wire.insert("mainModule".into(), v.clone());
    }
    // Per-worker quotas: the wrangler `[limits]` block was normalized
    // into the internal `quotas` shape (all four dimensions, defaults
    // filled) — project it verbatim into the pack-time document.
    if let Some(v) = obj.get("quotas") {
        wire.insert("quotas".into(), v.clone());
    }
    // `[dev]` — dev-server settings, verbatim (consumed by `of dev`,
    // never by the desired-state path).
    if let Some(v) = obj.get("dev") {
        wire.insert("dev".into(), v.clone());
    }
    // `bundle` — bundler knobs, consumed by `gather_bundled` at pack.
    if let Some(v) = obj.get("bundle") {
        wire.insert("bundle".into(), v.clone());
    }
    // `rules`/`base_dir` — module-typing rules + the rule-eval root,
    // consumed by `build_pack_json` (already shape-proven above).
    if let Some(v) = obj.get("moduleRules") {
        wire.insert("moduleRules".into(), v.clone());
    }
    if let Some(v) = obj.get("baseDir") {
        wire.insert("baseDir".into(), v.clone());
    }
    if let Some(Value::Object(vars)) = obj.get("vars") {
        let mut out_vars = Map::new();
        for (k, v) in vars {
            let s = match v {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other)
                    .map_err(|_| invalid(&format!("vars.{k}"), "cannot encode"))?,
            };
            out_vars.insert(k.clone(), Value::from(s));
        }
        wire.insert("vars".into(), Value::Object(out_vars));
    }
    if let Some(Value::Object(assets)) = obj.get("assets") {
        let mut a = Map::new();
        a.insert(
            "dir".into(),
            assets.get("directory").cloned().unwrap_or(Value::Null),
        );
        if let Some(v) = assets.get("binding") {
            a.insert("binding".into(), v.clone());
        }
        if let Some(v) = assets.get("htmlHandling") {
            a.insert("htmlHandling".into(), v.clone());
        }
        if let Some(v) = assets.get("notFoundHandling") {
            a.insert("notFoundHandling".into(), v.clone());
        }
        // T31c: wrangler/cloudflare.config.ts sources carry Cloudflare
        // semantics — assets-first is the default, `run_worker_first`
        // overrides it. Native `of.toml` leaves `assetsFirst` unset
        // (worker-first), documented in workers-runtime-standalone.md.
        a.insert("assetsFirst".into(), Value::Bool(true));
        if let Some(v) = assets.get("runWorkerFirst") {
            a.insert("runWorkerFirst".into(), v.clone());
        }
        wire.insert("assets".into(), Value::Object(a));
    }
    {
        // MIG-1: standalone/remote wire keeps the historical merged
        // `hostnames` shape. Route/custom-domain arrays are also carried
        // in the in-memory WorkerToml as serde-skipped provenance for
        // control-plane deploy; they never change remote upload bytes.
        let mut merged: Vec<Value> = Vec::new();
        for key in ["hostnames", "routeHostnames", "customDomains"] {
            if let Some(Value::Array(list)) = obj.get(key) {
                for v in list {
                    if !merged.contains(v) {
                        merged.push(v.clone());
                    }
                }
            }
        }
        if !merged.is_empty() {
            wire.insert("hostnames".into(), Value::Array(merged));
        }
        for key in ["routeHostnames", "customDomains"] {
            if let Some(v @ Value::Array(_)) = obj.get(key) {
                wire.insert(key.into(), v.clone());
            }
        }
    }
    if let Some(Value::Array(crons)) = obj.get("crons") {
        let name = obj.get("name").and_then(|n| n.as_str()).unwrap_or("worker");
        let arr: Vec<Value> = crons
            .iter()
            .enumerate()
            .map(|(i, expr)| {
                serde_json::json!({
                    "scheduleId": format!("cfg:{name}:{i}"),
                    "expression": expr.as_str().unwrap_or_default(),
                })
            })
            .collect();
        wire.insert("crons".into(), Value::Array(arr));
    }
    // W1-r1: STRUCTURAL anti-drop — every normalized top-level key
    // must reach the wire (or be an explicitly documented
    // non-carrying key). Anything else means the projection forgot a
    // section — fail closed instead of silently dropping a declared
    // capability (this is exactly how `workflows` was lost).
    const CARRIED: &[&str] = &[
        "name",
        "main",
        "compatibilityDate",
        "compatibilityFlags",
        "uploadSourceMaps",
        "vars",
        "assets",
        "hostnames",
        "routeHostnames",
        "customDomains",
        "crons",
        "queueConsumers",
        "observability",
        "streamingTailConsumers",
        "durableObjectBindings",
        "durableObjectMigrations",
        "containers",
        "workflows",
        "tailConsumers",
        "quotas",
        "dev",
        "moduleRules",
        "baseDir",
        "bundle",
        "bindings",
    ];
    // Normalized-internal keys that legitimately do not carry to the
    // wire document — everything else must project or the deploy is
    // rejected (see comment above).
    const INTERNAL_NON_CARRIED: &[&str] = &["schemaVersion"];
    for k in obj.keys() {
        if !CARRIED.contains(&k.as_str()) && !INTERNAL_NON_CARRIED.contains(&k.as_str()) {
            return Err(unsupported(
                &format!("{k}"),
                Some(
                    "normalized key has no wire projection — update wrangler_config_to_worker_toml",
                ),
            ));
        }
    }
    if let Some(Value::Array(bindings)) = obj.get("bindings") {
        let mut kv = Map::new();
        let mut r2 = Map::new();
        let mut d1 = Map::new();
        let mut queue = Map::new();
        let mut service = Map::new();
        let mut pg = Map::new();
        let mut mtls_certificates = Map::new();
        let mut hyperdrive = Map::new();
        let mut ratelimit = Map::new();
        let mut worker_loaders = Vec::new();
        let mut unsafe_evals = Vec::new();
        let mut images = Vec::new();
        let mut browser = Vec::new();
        let mut ai: Vec<Value> = Vec::new();
        let mut analytics_engine = Map::new();
        let mut flagship = Map::new();
        let mut k2 = Map::new();
        let mut send_email = Map::new();
        let mut secrets_store = Map::new();
        let mut version_metadata: Option<String> = None;
        let mut vectorize = Map::new();
        let auto_provision_wire = || {
            serde_json::to_value(crate::worker_pkg::ResourceTargetToml::auto_provision())
                .expect("auto-provision marker serializes")
        };
        for b in bindings {
            let ty = b.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let name = b.get("name").and_then(|n| n.as_str()).unwrap_or("");
            match ty {
                "kv" => {
                    let target = match b.get("id").and_then(|i| i.as_str()) {
                        Some(id) => Value::from(id),
                        None => auto_provision_wire(),
                    };
                    kv.insert(name.into(), target);
                }
                "r2" => {
                    let target = match b.get("bucketName").and_then(|i| i.as_str()) {
                        Some(bucket) => Value::from(bucket),
                        None => auto_provision_wire(),
                    };
                    r2.insert(name.into(), target);
                }
                "d1" => {
                    // User-side identifier; the real databaseId is derived
                    // server-side at pack time. An omitted identifier keeps
                    // an explicit automatic-provisioning marker instead of
                    // masquerading as an explicit target named after the binding.
                    let target = match b.get("databaseId").and_then(|i| i.as_str()) {
                        Some(id) => Value::from(id),
                        None => auto_provision_wire(),
                    };
                    d1.insert(name.into(), target);
                }
                "service" => {
                    let target = b
                        .get("service")
                        .and_then(|s| s.as_str())
                        .unwrap_or_default();
                    let entrypoint = match b.get("entrypoint") {
                        None => None,
                        Some(ep) => {
                            let ep = ep.as_str().unwrap_or_default();
                            if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep) {
                                return Err(unsupported(
                                    &format!("bindings.{name}.entrypoint"),
                                    Some(
                                        "entrypoint must be a JS identifier of at most 64 chars, \
                                         not `default` and not starting with `Of`/`of`",
                                    ),
                                ));
                            }
                            Some(ep)
                        }
                    };
                    let props = b.get("props").cloned();
                    if entrypoint.is_none() && props.is_none() {
                        // Legacy plain-string wire shape when neither a
                        // named entrypoint nor props are declared.
                        service.insert(name.into(), Value::from(target));
                    } else {
                        let mut t = Map::new();
                        t.insert("service".into(), Value::from(target));
                        if let Some(ep) = entrypoint {
                            t.insert("entrypoint".into(), Value::from(ep));
                        }
                        if let Some(props) = props {
                            t.insert("props".into(), props);
                        }
                        service.insert(name.into(), Value::Object(t));
                    }
                }
                "queue" => {
                    // User-side queue name (wrangler `queue`); the real queueId
                    // is derived at pack time from of-q:{tenant}:{name}.
                    let qn = b.get("queue").and_then(|i| i.as_str()).unwrap_or(name);
                    match b.get("deliveryDelaySeconds") {
                        // Legacy plain-string wire shape when no queue-level
                        // default is declared — existing packages keep their bytes.
                        None => {
                            queue.insert(name.into(), Value::from(qn));
                        }
                        Some(delay) => {
                            let mut q = Map::new();
                            q.insert("queue".into(), Value::from(qn));
                            q.insert("deliveryDelaySeconds".into(), delay.clone());
                            queue.insert(name.into(), Value::Object(q));
                        }
                    }
                }
                "pg" => {
                    // P1: `id` is the logical tenant id — credentials
                    // live in secrets/pg-credentials.json keyed
                    // `ofpgcred:<id>` (provider-side, never bundled).
                    let id = b.get("id").and_then(|i| i.as_str()).unwrap_or(name);
                    pg.insert(name.into(), Value::from(id));
                }
                "mtls_certificate" | "mtlsCertificate" => {
                    // `certificateId` is the server-minted (platform) or
                    // operator-minted (standalone) certificate reference
                    // — material lives in mtls-certificates.json,
                    // never in the bundle.
                    let id = b
                        .get("certificateId")
                        .and_then(|i| i.as_str())
                        .unwrap_or_default();
                    mtls_certificates.insert(name.into(), Value::from(id));
                }
                "hyperdrive" => {
                    let database_tenant = b
                        .get("databaseTenant")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    hyperdrive.insert(name.into(), Value::from(database_tenant));
                }
                "ratelimit" => {
                    let mut config = Map::new();
                    for key in ["namespaceId", "limit", "period"] {
                        if let Some(value) = b.get(key) {
                            config.insert(key.into(), value.clone());
                        }
                    }
                    ratelimit.insert(name.into(), Value::Object(config));
                }
                "workerLoader" => {
                    worker_loaders.push(Value::from(name));
                }
                "unsafeEval" => {
                    unsafe_evals.push(Value::from(name));
                }
                "flagship" => {
                    let app_id = b.get("appId").and_then(|i| i.as_str()).unwrap_or(name);
                    flagship.insert(name.into(), Value::from(app_id));
                }
                "k2" => {
                    // User-side stream name; the real streamId is
                    // derived at pack time from of-k2:{tenant}:{name}.
                    let sn = b.get("stream").and_then(|i| i.as_str()).unwrap_or(name);
                    k2.insert(name.into(), Value::from(sn));
                }
                "send_email" => {
                    // CF send-bindings restriction set — normalized
                    // record already validated the shape; pass it
                    // through to the pack wire as the camelCase object
                    // BindingsToml::SendEmailToml expects.
                    let mut r = Map::new();
                    if let Some(d) = b.get("destinationAddress") {
                        r.insert("destinationAddress".into(), d.clone());
                    }
                    if let Some(l) = b.get("allowedDestinationAddresses") {
                        r.insert("allowedDestinationAddresses".into(), l.clone());
                    }
                    if let Some(l) = b.get("allowedSenderAddresses") {
                        r.insert("allowedSenderAddresses".into(), l.clone());
                    }
                    send_email.insert(name.into(), Value::Object(r));
                }
                "secrets_store" => {
                    // `[[secrets_store_secrets]]` normalized target —
                    // pass `{storeId, secretName}` through to
                    // BindingsToml::SecretsStoreToml.
                    let mut s = Map::new();
                    if let Some(v) = b.get("storeId") {
                        s.insert("storeId".into(), v.clone());
                    }
                    s.insert(
                        "secretName".into(),
                        b.get("secretName").cloned().unwrap_or(Value::Null),
                    );
                    secrets_store.insert(name.into(), Value::Object(s));
                }
                "versionMetadata" => {
                    // `[version_metadata]` normalized target — a single
                    // binding name → `versionMetadata: "<name>"`.
                    version_metadata = Some(name.to_string());
                }
                "images" => {
                    // `[images] {binding}` — name list only (like
                    // workerLoaders): no resource reference.
                    images.push(Value::from(name));
                }
                "browser" => {
                    // `[browser] {binding}` — name list only: sessions
                    // are tenant-scoped via props, no resource reference.
                    browser.push(Value::from(name));
                }
                "ai" => {
                    // `[ai] {binding}` — name list only (images
                    // precedent): the upstream is operator-level
                    // provider config, never a deploy-time resource.
                    ai.push(Value::from(name));
                }
                "analyticsEngine" => {
                    // `[[analytics_engine_datasets]]` — binding name to
                    // logical dataset. The dataset is validated during
                    // normalization and again by desired-state validation.
                    let dataset = b.get("dataset").and_then(|v| v.as_str()).unwrap_or(name);
                    analytics_engine.insert(name.into(), Value::from(dataset));
                }
                "vectorize" => {
                    // `{type:"vectorize", index_name, dimensions,
                    // metric}` → `[bindings].vectorize.<name>`; the
                    // real indexId is derived at pack time
                    // (`of-vx:{tenant}:{index_name}`).
                    let mut v = Map::new();
                    v.insert(
                        "index_name".into(),
                        b.get("index_name").cloned().unwrap_or(Value::Null),
                    );
                    v.insert(
                        "dimensions".into(),
                        b.get("dimensions").cloned().unwrap_or(Value::Null),
                    );
                    v.insert(
                        "metric".into(),
                        b.get("metric").cloned().unwrap_or(Value::Null),
                    );
                    vectorize.insert(name.into(), Value::Object(v));
                }
                "secret" => {
                    // wrangler files never declare secrets — defensive
                    return Err(unsupported(
                        &format!("bindings.{name}"),
                        Some("secrets are declared via [secrets] in of.toml or `of secret put`"),
                    ));
                }
                // W1-r1: a binding type that survives normalize but has
                // no projection must not vanish — fail closed.
                _ => {
                    return Err(unsupported(
                        &format!("bindings.{name}.type"),
                        Some(&format!("unknown binding type {ty:?}")),
                    ))
                }
            }
        }
        let mut bind = Map::new();
        if !kv.is_empty() {
            bind.insert("kv".into(), Value::Object(kv));
        }
        if !r2.is_empty() {
            bind.insert("r2".into(), Value::Object(r2));
        }
        if !d1.is_empty() {
            bind.insert("d1".into(), Value::Object(d1));
        }
        if !queue.is_empty() {
            bind.insert("queue".into(), Value::Object(queue));
        }
        if !service.is_empty() {
            bind.insert("service".into(), Value::Object(service));
        }
        if !pg.is_empty() {
            bind.insert("pg".into(), Value::Object(pg));
        }
        if !mtls_certificates.is_empty() {
            bind.insert(
                "mtlsCertificates".into(),
                Value::Object(mtls_certificates),
            );
        }
        if !hyperdrive.is_empty() {
            bind.insert("hyperdrive".into(), Value::Object(hyperdrive));
        }
        if !ratelimit.is_empty() {
            bind.insert("ratelimit".into(), Value::Object(ratelimit));
        }
        if !worker_loaders.is_empty() {
            bind.insert("workerLoaders".into(), Value::Array(worker_loaders));
        }
        if !images.is_empty() {
            bind.insert("images".into(), Value::Array(images));
        }
        if !unsafe_evals.is_empty() {
            bind.insert("unsafeEvals".into(), Value::Array(unsafe_evals));
        }
        if !flagship.is_empty() {
            bind.insert("flagship".into(), Value::Object(flagship));
        }
        if !k2.is_empty() {
            bind.insert("k2".into(), Value::Object(k2));
        }
        if !send_email.is_empty() {
            bind.insert("sendEmail".into(), Value::Object(send_email));
        }
        if !secrets_store.is_empty() {
            bind.insert("secretsStore".into(), Value::Object(secrets_store));
        }
        if let Some(vm) = version_metadata {
            bind.insert("versionMetadata".into(), Value::from(vm));
        }
        if !vectorize.is_empty() {
            bind.insert("vectorize".into(), Value::Object(vectorize));
        }
        if !browser.is_empty() {
            bind.insert("browser".into(), Value::Array(browser));
        }
        if !ai.is_empty() {
            bind.insert("ai".into(), Value::Array(ai));
        }
        if !analytics_engine.is_empty() {
            bind.insert("analyticsEngine".into(), Value::Object(analytics_engine));
        }
        if !bind.is_empty() {
            wire.insert("bindings".into(), Value::Object(bind));
        }
    }

    // WorkerToml requires name + mainModule + compatibilityDate — with
    // one Cloudflare-semantics exception: an assets-only worker has no
    // `main` at all. The router serves it assets-first and falls back
    // to the user worker on a miss, so a synthesized terminal-404 module
    // stands in for the user worker exactly as Cloudflare's assets
    // infrastructure terminates the miss.
    for req in ["name", "compatibilityDate"] {
        if !wire.contains_key(req) {
            return Err(invalid_code(
                "OF_CONFIG_INVALID",
                req,
                "required — wrangler config must declare name, main and compatibility_date",
            ));
        }
    }
    if !wire.contains_key("mainModule") {
        if wire.contains_key("assets") {
            wire.insert(
                "mainModule".into(),
                Value::String(crate::worker_pkg::ASSETS_ONLY_MAIN.into()),
            );
        } else {
            return Err(invalid_code(
                "OF_CONFIG_INVALID",
                "mainModule",
                "required — wrangler config must declare name, main and compatibility_date",
            ));
        }
    }
    let mut meta = serde_json::from_value::<WorkerToml>(Value::Object(wire))
        .map_err(|e| invalid_code("OF_CONFIG_INVALID", "config", &e.to_string()))?;
    if let Some(Value::Object(vars)) = obj.get("vars") {
        for (key, value) in vars {
            if !value.is_string() {
                meta.json_vars.insert(key.clone(), value.clone());
            }
        }
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    mod write_executable {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-support/write_executable.rs"
        ));
    }
    use write_executable::write_executable_script;

    #[test]
    fn config_sandbox_defaults_to_node_and_parses_cli_values() {
        assert_eq!(ConfigSandbox::default(), ConfigSandbox::Node);
        assert_eq!(ConfigSandbox::parse("node"), Some(ConfigSandbox::Node));
        assert_eq!(ConfigSandbox::parse("worker"), Some(ConfigSandbox::Worker));
        assert_eq!(
            ConfigSandbox::parse(" worker "),
            Some(ConfigSandbox::Worker)
        );
        assert_eq!(ConfigSandbox::parse("wasm"), None);
        assert_eq!(ConfigSandbox::parse(""), None);
        assert_eq!(ConfigSandbox::Node.as_str(), "node");
        assert_eq!(ConfigSandbox::Worker.as_str(), "worker");
    }

    #[derive(Deserialize)]
    struct VectorsFile {
        vectors: Vec<Vector>,
    }
    #[derive(Deserialize)]
    struct Vector {
        name: String,
        files: BTreeMap<String, String>,
        #[serde(rename = "envName")]
        env_name: Option<String>,
        #[serde(rename = "configFile")]
        config_file: Option<String>,
        expect: Expectation,
        /// T34: the platform TS normalization layer temporarily rejects d1 (the resource API belongs to T35); standalone
        /// Rust side accepts it -- a vector may carry `rustExpect` to override `expect`.
        #[serde(rename = "rustExpect", default)]
        rust_expect: Option<Expectation>,
    }
    #[derive(Deserialize)]
    struct Expectation {
        ok: bool,
        config: Option<Value>,
        code: Option<String>,
        field: Option<String>,
    }

    fn vectors_path() -> PathBuf {
        // of-local → workers-runtime → server → repo root
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../shared/of-project-config-vectors.json")
    }

    #[test]
    fn golden_vectors_match_typescript() {
        let raw = fs::read_to_string(vectors_path()).expect("vectors file");
        let vf: VectorsFile = serde_json::from_str(&raw).expect("vectors parse");
        assert!(vf.vectors.len() >= 15, "expected >=15 vectors");
        for v in &vf.vectors {
            let dir = tempfile::tempdir().unwrap();
            for (name, content) in &v.files {
                fs::write(dir.path().join(name), content).unwrap();
            }
            let result = load_wrangler_project_config(
                dir.path(),
                v.config_file.as_deref(),
                v.env_name.as_deref(),
            );
            let expect = v.rust_expect.as_ref().unwrap_or(&v.expect);
            if expect.ok {
                let (config, _resolved, _shadowed) = result
                    .unwrap_or_else(|e| panic!("vector '{}': expected ok, got {e:?}", v.name));
                let expected = expect.config.as_ref().unwrap();
                assert_eq!(
                    &config, expected,
                    "vector '{}' normalized config mismatch",
                    v.name
                );
            } else {
                let err =
                    result.expect_err(&format!("vector '{}': expected error, got ok", v.name));
                assert_eq!(
                    err.code,
                    expect.code.as_deref().unwrap_or_default(),
                    "vector '{}' error code",
                    v.name
                );
                if let Some(field) = &expect.field {
                    assert_eq!(
                        err.field.as_deref().unwrap_or_default(),
                        field.as_str(),
                        "vector '{}' error field",
                        v.name
                    );
                }
            }
        }
    }

    #[test]
    fn containers_normalize_to_strict_camel_case_shape() {
        let cfg = serde_json::json!({
            "name": "w",
            "main": "index.mjs",
            "compatibility_date": "2025-01-01",
            "containers": [{
                "class_name": "Counter",
                "image": "registry.example/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "instance_type": "dev"
            }, {
                "class_name": "Actor",
                "scheduling_policy": "durable_object",
                "images": {
                    "web": {"image": "registry.example/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                }
            }]
        });
        let out = normalize_wrangler_config(&cfg, "wrangler.toml").unwrap();
        let containers = out["containers"].as_array().unwrap();
        assert_eq!(containers[0]["className"], "Counter");
        assert_eq!(containers[0]["instanceType"], "dev");
        assert!(containers[0]["schedulingPolicy"].is_null());
        assert_eq!(containers[1]["schedulingPolicy"], "durable_object");
        assert_eq!(
            containers[1]["images"]["web"],
            "registry.example/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
    }

    #[test]
    fn container_custom_instance_type_normalizes_to_camel_case() {
        let cfg = serde_json::json!({
            "name": "w",
            "main": "index.mjs",
            "compatibility_date": "2025-01-01",
            "containers": [{
                "class_name": "Counter",
                "image": "registry.example/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "instance_type": {"vcpu": 0.125, "memory_mib": 512, "disk_mb": 3000}
            }]
        });
        let out = normalize_wrangler_config(&cfg, "wrangler.toml").unwrap();
        assert_eq!(
            out["containers"][0]["instanceType"],
            serde_json::json!({"vcpu": 0.125, "memoryMib": 512, "diskMb": 3000})
        );

        for instance_type in [
            serde_json::json!({"vcpu": 5, "memory_mib": 512, "disk_mb": 3000}),
            serde_json::json!({"vcpu": 1, "memory_mib": 128, "disk_mb": 3000}),
            serde_json::json!({"vcpu": 1, "memory_mib": 512, "disk_mb": 1000}),
            serde_json::json!({"vcpu": 1, "memory_mib": 512, "disk_mb": 3000, "extra": true}),
        ] {
            let cfg = serde_json::json!({
                "name": "w",
                "main": "index.mjs",
                "compatibility_date": "2025-01-01",
                "containers": [{
                    "class_name": "Counter",
                    "image": "registry.example/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "instance_type": instance_type
                }]
            });
            assert!(normalize_wrangler_config(&cfg, "wrangler.toml").is_err());
        }
    }

    #[test]
    fn container_max_instances_normalizes_within_platform_bounds() {
        let mut cfg = serde_json::json!({
            "name": "w",
            "main": "index.mjs",
            "compatibility_date": "2025-01-01",
            "containers": [{
                "class_name": "Counter",
                "image": "registry.example/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }]
        });
        cfg["containers"][0]["max_instances"] = serde_json::json!(0);
        let out = normalize_wrangler_config(&cfg, "wrangler.toml").unwrap();
        assert_eq!(out["containers"][0]["maxInstances"], serde_json::json!(0));
        cfg["containers"][0]["max_instances"] = serde_json::json!(1025);
        assert!(normalize_wrangler_config(&cfg, "wrangler.toml").is_err());
    }

    #[test]
    fn container_build_and_unsupported_fields_fail_closed() {
        for extra in [
            serde_json::json!({"image_build_context": "."}),
            serde_json::json!({"name": "app"}),
        ] {
            let mut container = serde_json::json!({
                "class_name": "Counter",
                "image": "registry.example/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            });
            container
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let cfg = serde_json::json!({
                "name": "w",
                "main": "index.mjs",
                "compatibility_date": "2025-01-01",
                "containers": [container]
            });
            assert!(normalize_wrangler_config(&cfg, "wrangler.toml").is_err());
        }
    }

    #[test]
    fn jsonc_comments_and_commas() {
        let j = jsonc_to_json("{ // hi\n \"a\": 1, /* x */ \"b\": [1,2,], }").unwrap();
        let v: Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["b"][1], Value::from(2));
    }

    #[test]
    fn tail_consumers_normalize_and_fail_closed() {
        let normalized = |extra: Value| {
            let mut cfg = serde_json::json!({
                "name": "w",
                "main": "m.js",
                "compatibility_date": "2025-01-01"
            });
            cfg.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            normalize_wrangler_config(&cfg, "wrangler.json")
        };

        // Object and legacy string forms, first occurrence wins.
        let out = normalized(serde_json::json!({
            "tail_consumers": [
                {"service": "tail-a"},
                "tail-b",
                {"service": "tail-a"}
            ]
        }))
        .unwrap();
        assert_eq!(
            out["tailConsumers"],
            serde_json::json!([{"service": "tail-a"}, {"service": "tail-b"}])
        );

        // An empty list is valid CF config and leaves no wire key.
        let out = normalized(serde_json::json!({"tail_consumers": []})).unwrap();
        assert!(out.get("tailConsumers").is_none());

        // Unknown entry keys name the exact path.
        let err = normalized(serde_json::json!({
            "tail_consumers": [{"service": "tail-a", "environment": "staging"}]
        }))
        .unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_UNSUPPORTED_FIELD");
        assert_eq!(err.field.as_deref(), Some("tail_consumers[0].environment"));

        // Wrong shape / empty service are typed invalid-input errors.
        for entry in [serde_json::json!("tail-a"), serde_json::json!([42])] {
            let err = normalized(serde_json::json!({"tail_consumers": entry})).unwrap_err();
            assert_eq!(err.code, "OF_CONFIG_INVALID");
        }
        let err = normalized(serde_json::json!({
            "tail_consumers": [{"service": "  "}]
        }))
        .unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert_eq!(err.field.as_deref(), Some("tail_consumers[0].service"));
    }

    #[test]
    fn wrangler_wins_over_legacy_of_toml() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"a\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("wrangler.toml"),
            "name=\"b\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n",
        )
        .unwrap();
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::Wrangler("wrangler.toml".into()));
        assert_eq!(meta.name, "b");
    }

    #[test]
    fn of_toml_still_loads_alone() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"a\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\n",
        )
        .unwrap();
        let (_meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::OfToml);
    }

    #[test]
    fn missing_config_is_a_typed_error_with_a_wrangler_style_message() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("workers").join("api");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("wrangler.toml"), "name=\"api\"").unwrap();
        // dependency/hidden dirs are never suggested
        let nm = dir.path().join("node_modules").join("pkg");
        fs::create_dir_all(&nm).unwrap();
        fs::write(nm.join("wrangler.toml"), "name=\"x\"").unwrap();

        let err = load_worker_meta(dir.path()).unwrap_err();
        assert!(matches!(err, LocalError::NoWorkerConfig(_)), "{err:?}");
        let msg = missing_config_message(dir.path(), Some("of check"));
        assert!(msg.starts_with("no Worker config found in "), "{msg}");
        assert!(
            msg.contains(
                "cloudflare.config.ts/js, wrangler.config.ts/js, wrangler.json, wrangler.jsonc or wrangler.toml"
            ),
            "{msg}"
        );
        assert!(
            !msg.contains("of.toml"),
            "legacy format must not be advertised: {msg}"
        );
        let hint = format!("of check {}", dir.path().join("workers/api").display());
        assert!(msg.contains(&hint), "{msg}");
        assert!(!msg.contains("node_modules"), "{msg}");
        assert!(msg.contains("\"compatibility_date\""), "{msg}");
        assert_eq!(
            find_nested_worker_configs(dir.path(), 3, 5),
            vec![PathBuf::from("workers/api")]
        );
    }

    // ── cloudflare.config.ts/.js (loader-backed) ─────────────────────
    //
    // Every test here mutates process-global env vars (`OF_CF_CONFIG_LOADER`,
    // ...) that the loader resolution reads, so they serialize on one lock.
    // Tests that never create a `cloudflare.config.*` are unaffected by the
    // override.
    static CF_LOADER_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn cf_env_lock() -> std::sync::MutexGuard<'static, ()> {
        CF_LOADER_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn system_node_version() -> Option<(u32, u32)> {
        let out = std::process::Command::new("node")
            .arg("--version")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_node_version(&out.stdout)
    }

    /// A directory that looks like a `cf`-format project plus a stub helper
    /// standing in for `scripts/load-cloudflare-config.mjs`.
    fn cf_stub_project(body: &str) -> (tempfile::TempDir, EnvVarGuard) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("cloudflare.config.ts"),
            "export default {};\n",
        )
        .unwrap();
        let stub = dir.path().join("stub-loader.mjs");
        fs::write(&stub, body).unwrap();
        let guard = EnvVarGuard::set(CF_CONFIG_LOADER_ENV, stub.to_str().unwrap());
        (dir, guard)
    }

    /// The workspace Rust suite must not require Node for unrelated tests, so
    /// the loader tests skip (loudly) when no `node` is on PATH.
    fn require_node(test: &str) -> bool {
        let ok = std::process::Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            eprintln!("skipping {test}: node not found on PATH");
        }
        ok
    }

    fn raw_ok(raw: &Value) -> String {
        format!("process.stdout.write(JSON.stringify({{raw:{raw},dependencies:[]}}));\n")
    }

    #[test]
    fn cf_config_loader_matches_wrangler_normalization() {
        if !require_node("cf_config_loader_matches_wrangler_normalization") {
            return;
        }
        let _lock = cf_env_lock();
        // Same document the official `convertToWranglerConfig` emits for a
        // `defineConfig` worker (snake_case wrangler keys).
        let raw = serde_json::json!({
            "name": "w",
            "main": "m.js",
            "compatibility_date": "2025-01-01",
            "compatibility_flags": ["nodejs_compat"],
            "vars": {"A": "x", "N": 42},
            "kv_namespaces": [{"binding": "K", "id": "ns"}],
            "r2_buckets": [{"binding": "B", "bucket_name": "bucket"}],
            "observability": {"enabled": false, "logs": {"head_sampling_rate": 0.25}},
            "limits": {"cpu_ms": 50}
        });
        let (dir, _guard) = cf_stub_project(&raw_ok(&raw));
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::CfConfig("cloudflare.config.ts".into()));

        let wrangler_dir = tempfile::tempdir().unwrap();
        fs::write(
            wrangler_dir.path().join("wrangler.json"),
            serde_json::to_string(&raw).unwrap(),
        )
        .unwrap();
        let (wrangler_meta, _) = load_worker_meta(wrangler_dir.path()).unwrap();
        assert_eq!(
            serde_json::to_value(&meta).unwrap(),
            serde_json::to_value(&wrangler_meta).unwrap(),
            "cf config must normalize exactly like the equivalent wrangler file"
        );
        assert_eq!(meta.main_module, "m.js");
        assert_eq!(meta.vars.get("N").map(String::as_str), Some("42"));
        assert_eq!(meta.json_vars.get("N"), Some(&serde_json::json!(42)));
        assert!(!meta.json_vars.contains_key("A"));
    }

    #[test]
    fn cf_config_loader_passes_env_as_mode() {
        if !require_node("cf_config_loader_passes_env_as_mode") {
            return;
        }
        let _lock = cf_env_lock();
        let body = r#"
const args = process.argv.slice(2);
const i = args.indexOf("--mode");
const mode = i === -1 ? "none" : args[i + 1];
process.stdout.write(JSON.stringify({
  raw: {name: "w", main: "m.js", compatibility_date: "2025-01-01", vars: {MODE: mode}},
  dependencies: [],
}));
"#;
        let (dir, _guard) = cf_stub_project(body);
        let (meta, _) = load_worker_meta_for_env(dir.path(), Some("staging")).unwrap();
        assert_eq!(meta.vars.get("MODE").map(String::as_str), Some("staging"));
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.vars.get("MODE").map(String::as_str), Some("none"));
    }

    #[test]
    fn cf_config_loader_passes_preview_only_for_preview_deploys() {
        if !require_node("cf_config_loader_passes_preview_only_for_preview_deploys") {
            return;
        }
        let _lock = cf_env_lock();
        // The REAL helper maps `--preview` onto `loadAndParseConfig`'s
        // `isPreview`; this stub proves of's argv contract for it.
        let body = r#"
const args = process.argv.slice(2);
const preview = args.includes("--preview");
process.stdout.write(JSON.stringify({
  raw: {name: "w", main: "m.js", compatibility_date: "2025-01-01",
        vars: {IS_PREVIEW: preview ? "yes" : "no"}},
  dependencies: [],
}));
"#;
        let (dir, _guard) = cf_stub_project(body);
        // A production deploy never sets isPreview …
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.vars.get("IS_PREVIEW").map(String::as_str), Some("no"));
        // … and `--preview` is the ONLY way the branch is reached.
        let (meta, _) = load_worker_meta_for_env_preview(dir.path(), None, true).unwrap();
        assert_eq!(meta.vars.get("IS_PREVIEW").map(String::as_str), Some("yes"));
        // Leading `--mode` ordering is unchanged (both flags may coexist).
        let (meta, _) =
            load_worker_meta_for_env_preview(dir.path(), Some("staging"), true).unwrap();
        assert_eq!(meta.vars.get("IS_PREVIEW").map(String::as_str), Some("yes"));
    }

    #[test]
    fn cf_config_cf_worker_entrypoint_is_rebased() {
        if !require_node("cf_config_cf_worker_entrypoint_is_rebased") {
            return;
        }
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/index.js"), "export default {};\n").unwrap();
        fs::write(
            dir.path().join("cloudflare.config.ts"),
            "export default {};\n",
        )
        .unwrap();
        // `convertToWranglerConfig` returns an absolute `main` for a
        // `cf-worker` import; the stub mimics that.
        let body = r#"
import { fileURLToPath } from "node:url";
const here = fileURLToPath(new URL(".", import.meta.url));
process.stdout.write(JSON.stringify({
  raw: {name: "w", main: here + "src/index.js", compatibility_date: "2025-01-01"},
  dependencies: [here + "cloudflare.config.ts"],
}));
"#;
        let stub = dir.path().join("stub-loader.mjs");
        fs::write(&stub, body).unwrap();
        let _guard = EnvVarGuard::set(CF_CONFIG_LOADER_ENV, stub.to_str().unwrap());
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.main_module, "src/index.js");
    }

    #[test]
    fn cf_config_entrypoint_outside_project_is_rejected() {
        if !require_node("cf_config_entrypoint_outside_project_is_rejected") {
            return;
        }
        let _lock = cf_env_lock();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("index.js"), "export default {};\n").unwrap();
        let main = outside.path().join("index.js");
        let raw = serde_json::json!({
            "name": "w",
            "main": main.to_str().unwrap(),
            "compatibility_date": "2025-01-01"
        });
        let (dir, _guard) = cf_stub_project(&raw_ok(&raw));
        let err = load_worker_meta(dir.path()).expect_err("must fail closed");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_UNSUPPORTED_FIELD") && msg.contains("worker directory"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn cf_config_parse_failure_is_config_invalid() {
        if !require_node("cf_config_parse_failure_is_config_invalid") {
            return;
        }
        let _lock = cf_env_lock();
        let body = r#"
process.stderr.write(JSON.stringify({
  error: "OF_CONFIG_INVALID",
  message: "worker.name: Invalid input: expected string, received number",
}) + "\n");
process.exit(2);
"#;
        let (dir, _guard) = cf_stub_project(body);
        let err = load_worker_meta(dir.path()).expect_err("must fail");
        let msg = format!("{err}");
        assert!(msg.contains("OF_CONFIG_INVALID"), "unexpected error: {msg}");
        assert!(msg.contains("worker.name"), "unexpected error: {msg}");
    }

    #[test]
    fn cf_config_invalid_helper_json_fails_closed() {
        if !require_node("cf_config_invalid_helper_json_fails_closed") {
            return;
        }
        let _lock = cf_env_lock();
        let (dir, _guard) = cf_stub_project("process.stdout.write(\"not json\");\n");
        let err = load_worker_meta(dir.path()).expect_err("must fail");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_LOADER_FAILED") && msg.contains("invalid JSON"),
            "unexpected error: {msg}"
        );

        let (dir, _guard) = cf_stub_project("process.stdout.write(JSON.stringify({ok:true}));\n");
        let err = load_worker_meta(dir.path()).expect_err("must fail");
        assert!(format!("{err}").contains("no `raw` object"));
    }

    #[test]
    fn cf_config_loader_timeout_fails_closed() {
        if !require_node("cf_config_loader_timeout_fails_closed") {
            return;
        }
        let _lock = cf_env_lock();
        // The stub also leaks a child that inherits stdout/stderr: the
        // deadline must still return promptly and must not wait on a pipe
        // that another process is holding open.
        let body = r#"
import { spawn } from "node:child_process";
spawn("sleep", ["30"], { stdio: "inherit" });
setInterval(() => {}, 1000);
"#;
        let (dir, _guard) = cf_stub_project(body);
        let timeout = EnvVarGuard::set(CF_CONFIG_LOADER_TIMEOUT_ENV, "150");
        let started = std::time::Instant::now();
        let err = load_worker_meta(dir.path()).expect_err("must fail");
        drop(timeout);
        assert!(format!("{err}").contains("OF_CONFIG_LOADER_TIMEOUT"));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn cf_config_loader_child_env_is_cleared() {
        if !require_node("cf_config_loader_child_env_is_cleared") {
            return;
        }
        let _lock = cf_env_lock();
        let body = r#"
process.stdout.write(JSON.stringify({
  raw: {
    name: "w", main: "m.js", compatibility_date: "2025-01-01",
    vars: {
      NODE_OPTIONS: process.env.NODE_OPTIONS ?? "unset",
      NODE_PATH: process.env.NODE_PATH ?? "unset",
      CF_TEST_SECRET: process.env.CF_TEST_SECRET ?? "unset",
    },
  },
  dependencies: [],
}));
"#;
        let (dir, _guard) = cf_stub_project(body);
        let _node_options = EnvVarGuard::set("NODE_OPTIONS", "--require=/tmp/evil.js");
        let _node_path = EnvVarGuard::set("NODE_PATH", "/tmp/evil-modules");
        // A secret the parent has and the config evaluator must not inherit.
        let _secret = EnvVarGuard::set("CF_TEST_SECRET", "hunter2");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        for (key, value) in [
            ("NODE_OPTIONS", "unset"),
            ("NODE_PATH", "unset"),
            ("CF_TEST_SECRET", "unset"),
        ] {
            assert_eq!(
                meta.vars.get(key).map(String::as_str),
                Some(value),
                "{key} leaked into the config evaluator"
            );
        }
    }

    #[test]
    fn cf_config_loader_tolerates_config_stdout() {
        let _lock = cf_env_lock();
        // A config that logs while it is evaluated shares this process's
        // stdout; the payload is the last JSON object line, so the noise is
        // skipped rather than corrupting the contract.
        let body = r#"
console.log("cloudflare.config.ts loaded");
console.log(JSON.stringify({note: "not the payload"}));
process.stdout.write(JSON.stringify({
  raw: {name: "w", main: "m.js", compatibility_date: "2025-01-01"},
  dependencies: [],
}) + "\n");
console.log("after the payload");
"#;
        let (dir, _guard) = cf_stub_project(body);
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.name, "w");
    }

    #[test]
    fn cf_config_loader_script_missing_fails_closed() {
        if !require_node("cf_config_loader_script_missing_fails_closed") {
            return;
        }
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("cloudflare.config.ts"),
            "export default {};\n",
        )
        .unwrap();
        let _guard = EnvVarGuard::set(CF_CONFIG_LOADER_ENV, "/nonexistent/loader.mjs");
        let err = load_worker_meta(dir.path()).expect_err("must fail");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_LOADER_FAILED") && msg.contains("OF_CF_CONFIG_LOADER"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn cf_config_takes_precedence_over_wrangler_files() {
        if !require_node("cf_config_takes_precedence_over_wrangler_files") {
            return;
        }
        let _lock = cf_env_lock();
        let raw = serde_json::json!({
            "name": "from-cf",
            "main": "m.js",
            "compatibility_date": "2025-01-01"
        });
        let (dir, _guard) = cf_stub_project(&raw_ok(&raw));
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"from-wrangler","main":"m.js","compatibility_date":"2025-01-01"}"#,
        )
        .unwrap();
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::CfConfig("cloudflare.config.ts".into()));
        assert_eq!(meta.name, "from-cf");
    }

    /// Real-fixture test: skipped unless Node is new enough for
    /// `module.registerHooks` + TS type stripping and the workspace has
    /// `@cloudflare/config` installed (`pnpm install`). The stub tests
    /// above cover the wiring everywhere else.
    #[test]
    fn cf_config_real_fixture_loads() {
        let _lock = cf_env_lock();
        let package = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../node_modules/@cloudflare/config/package.json");
        let node_version = std::process::Command::new("node")
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok());
        let node_ok = node_version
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
                major > 22 || (major == 22 && minor >= 18)
            })
            .unwrap_or(false);
        if !package.is_file() || !node_ok {
            eprintln!(
                "skipping cf_config_real_fixture_loads: @cloudflare/config installed={} node={:?}",
                package.is_file(),
                node_version
            );
            return;
        }
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cf-config");

        let (meta, src) = load_worker_meta_for_env(&fixture, Some("staging")).unwrap();
        assert_eq!(src, MetaSource::CfConfig("cloudflare.config.ts".into()));
        assert_eq!(meta.name, "cf-config-fixture");
        // The `cf-worker` entrypoint is a synthetic specifier, so `main`
        // arrives absolute and is rebased onto the fixture directory.
        assert_eq!(meta.main_module, "src/index.js");
        assert_eq!(meta.compatibility_date, "2026-09-17");
        assert_eq!(meta.vars.get("GREETING").map(String::as_str), Some("hello"));
        assert_eq!(meta.vars.get("STAGE").map(String::as_str), Some("staging"));

        // Without `--env` the mode is undefined, so the branch is absent.
        let (meta, _) = load_worker_meta(&fixture).unwrap();
        assert!(!meta.vars.contains_key("STAGE"));

        // isPreview: the ordinary path takes the production branch …
        assert_eq!(
            meta.vars.get("PREVIEW").map(String::as_str),
            Some("production")
        );
        // … and only `--preview` takes the preview branch.
        let (preview_meta, _) = load_worker_meta_for_env_preview(&fixture, None, true).unwrap();
        assert_eq!(
            preview_meta.vars.get("PREVIEW").map(String::as_str),
            Some("preview")
        );

        // The whole pipeline packs each way: a preview deploy packs the
        // preview branch, a normal deploy packs production.
        let preview_overrides = crate::worker_pkg::DeployOverrides {
            is_preview: true,
            ..Default::default()
        };
        let preview_pkg = crate::worker_pkg::pack(&fixture, &preview_overrides, "tenant").unwrap();
        assert!(
            preview_pkg.var_values.values().any(|v| v == "preview"),
            "isPreview must reach the packed bundle"
        );
        assert!(
            !preview_pkg.var_values.values().any(|v| v == "production"),
            "a preview deploy must not also pack the production branch"
        );

        // And the whole pipeline packs: the fixture's entrypoint is a plain
        // `.js` module, so the cf-config worker is deployable as-is.
        let overrides = crate::worker_pkg::DeployOverrides {
            name: None,
            env_name: Some("staging".into()),
            bindings: Vec::new(),
            hostnames: Vec::new(),
            vars: BTreeMap::new(),
            tag: None,
            is_preview: false,
            config_sandbox: Default::default(),
            local_dev: false,
        };
        let pkg = crate::worker_pkg::pack(&fixture, &overrides, "tenant").unwrap();
        assert_eq!(pkg.name, "cf-config-fixture");
        assert_eq!(pkg.compatibility_date, "2026-09-17");
        assert!(
            pkg.var_values.values().any(|v| v == "hello"),
            "text bindings pack as vars"
        );

        // A project without `@cloudflare/config` installed fails with an
        // actionable loader error instead of a silent fallback.
        let bare = tempfile::tempdir().unwrap();
        fs::write(
            bare.path().join("cloudflare.config.ts"),
            "import { defineConfig } from \"@cloudflare/config\";\n\
             export default defineConfig({ worker: { name: \"w\", compatibilityDate: \"2026-01-01\" } });\n",
        )
        .unwrap();
        let err = load_worker_meta(bare.path()).expect_err("must fail closed");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_LOADER_FAILED") && msg.contains("@cloudflare/config"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn node_version_parsing_and_type_strip_flag_matrix() {
        assert_eq!(parse_node_version(b"v22.6.0\n"), Some((22, 6)));
        assert_eq!(parse_node_version(b"v22.18.0\n"), Some((22, 18)));
        assert_eq!(parse_node_version(b"v24.22.1\n"), Some((24, 22)));
        assert_eq!(parse_node_version(b"not-a-version"), None);
        assert!(node_at_least((22, 6), WRANGLER_MIN_NODE));
        assert!(!node_at_least((22, 5), WRANGLER_MIN_NODE));
        assert!(!node_type_stripping_default((22, 17)));
        assert!(node_type_stripping_default((22, 18)));
        assert!(!node_type_stripping_default((23, 5)));
        assert!(node_type_stripping_default((23, 6)));
        assert!(node_type_stripping_default((24, 0)));
    }

    #[test]
    fn wrangler_loader_is_embedded_and_materialized_exactly() {
        let _lock = cf_env_lock();
        let _override = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let path = wrangler_config_loader_script().unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            WRANGLER_CONFIG_LOADER_EMBEDDED,
            "the cache must contain the byte-exact embedded loader"
        );
        assert!(
            path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("of-wrangler-config-loader-") && n.ends_with(".mjs")
            }),
            "unexpected embedded loader path: {}",
            path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn wrangler_loader_override_still_wins() {
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("override-loader.mjs");
        fs::write(&stub, "// test override\n").unwrap();
        let _override = EnvVarGuard::set(WRANGLER_CONFIG_LOADER_ENV, stub.to_str().unwrap());
        assert_eq!(
            wrangler_config_loader_script().unwrap(),
            std::path::absolute(&stub).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn loader_override_symlink_path_is_preserved() {
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target-loader.mjs");
        let link = dir.path().join("linked-loader.mjs");
        fs::write(&target, "// test override\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let _loader = EnvVarGuard::set(WRANGLER_CONFIG_LOADER_ENV, link.to_str().unwrap());
        assert_eq!(
            wrangler_config_loader_script().unwrap(),
            std::path::absolute(&link).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_loader_and_node_overrides_are_absolutized() {
        fn relative_from_cwd(target: &Path) -> PathBuf {
            let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
            let target = target.canonicalize().unwrap();
            let cwd_parts: Vec<_> = cwd.components().collect();
            let target_parts: Vec<_> = target.components().collect();
            let shared = cwd_parts
                .iter()
                .zip(target_parts.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let mut rel = PathBuf::new();
            for _ in shared..cwd_parts.len() {
                rel.push("..");
            }
            for part in &target_parts[shared..] {
                rel.push(part.as_os_str());
            }
            rel
        }

        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("override-loader.mjs");
        fs::write(&target, "// test override\n").unwrap();
        let stub = relative_from_cwd(&target);
        assert!(
            stub.is_relative(),
            "test override must be relative: {stub:?}"
        );
        assert!(stub.is_file(), "test override path must resolve: {stub:?}");
        let stub = stub.to_str().unwrap();

        let _loader = EnvVarGuard::set(WRANGLER_CONFIG_LOADER_ENV, stub);
        assert_eq!(
            wrangler_config_loader_script().unwrap(),
            std::path::absolute(stub).unwrap()
        );

        let _node = EnvVarGuard::set(CF_NODE_ENV, stub);
        assert_eq!(
            cf_node_bin().unwrap(),
            std::path::absolute(stub).unwrap().into_os_string()
        );
    }

    #[cfg(unix)]
    fn fake_node_project(version: &str) -> (tempfile::TempDir, EnvVarGuard, EnvVarGuard) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("src.js"), "export default {}").unwrap();
        fs::write(
            dir.path().join("wrangler.config.ts"),
            "const cfg: Record<string, unknown> = { name: \"fake\", main: \"./src.js\", compatibility_date: \"2025-01-01\" };\nexport default cfg;\n",
        )
        .unwrap();
        let node = dir.path().join("fake-node");
        write_executable_script(
            &node,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo {version}\n  exit 0\nfi\nprintf '%s\\n' \"$@\" > node-args\nprintf '%s\\n' '{{\"raw\":{{\"name\":\"fake\",\"main\":\"src.js\",\"compatibility_date\":\"2025-01-01\",\"no_bundle\":true}}}}'\n"
            ),
            0o755,
        );
        let loader_guard = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let guard = EnvVarGuard::set(CF_NODE_ENV, node.to_str().unwrap());
        (dir, loader_guard, guard)
    }

    #[test]
    fn wrangler_config_missing_node_override_error_is_actionable() {
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("src.js"), "export default {}").unwrap();
        fs::write(
            dir.path().join("wrangler.config.js"),
            "export default { name: \"fake\", main: \"./src.js\", compatibility_date: \"2025-01-01\", no_bundle: true };\n",
        )
        .unwrap();
        let missing = dir.path().join("missing-node");
        let _loader = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let _node = EnvVarGuard::set(CF_NODE_ENV, missing.to_str().unwrap());
        let err = load_worker_meta(dir.path()).expect_err("missing node must fail closed");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_LOADER_FAILED"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains(CF_NODE_ENV), "unexpected error: {msg}");
        assert!(msg.contains("install Node.js"), "unexpected error: {msg}");
    }

    #[cfg(unix)]
    #[test]
    fn wrangler_config_unsupported_node_error_is_actionable() {
        let _lock = cf_env_lock();
        let (dir, _loader, _node) = fake_node_project("v20.11.0");
        let err = load_worker_meta(dir.path()).expect_err("old node must fail closed");
        let msg = format!("{err}");
        assert!(
            msg.contains("OF_CONFIG_LOADER_FAILED"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains("Node.js >= 22.6"), "unexpected error: {msg}");
        assert!(msg.contains("found v20.11"), "unexpected error: {msg}");
        assert!(
            msg.contains("install Node.js 24+"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains(CF_NODE_ENV), "unexpected error: {msg}");
        assert!(
            !dir.path().join("node-args").exists(),
            "unsupported Node must fail before config evaluation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrangler_config_node_probe_uses_the_project_working_directory() {
        let _lock = cf_env_lock();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("src.js"), "export default {}").unwrap();
        fs::write(dir.path().join(".probe-in-project"), "").unwrap();
        fs::write(
            dir.path().join("wrangler.config.ts"),
            r#"const cfg: Record<string, unknown> = { name: "cwd-probe", main: "./src.js", compatibility_date: "2025-01-01", no_bundle: true };
export default cfg;
"#,
        )
        .unwrap();
        let node = dir.path().join("cwd-shim-node");
        write_executable_script(
            &node,
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  if [ -f .probe-in-project ]; then
    echo v24.22.1
  else
    echo v20.11.0
  fi
  exit 0
fi
printf '%s\n' '{"raw":{"name":"cwd-probe","main":"src.js","compatibility_date":"2025-01-01","no_bundle":true}}'
"#,
            0o755,
        );
        let _loader = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let _node = EnvVarGuard::set(CF_NODE_ENV, node.to_str().unwrap());

        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.name, "cwd-probe");
    }

    #[cfg(unix)]
    #[test]
    fn wrangler_config_node_probe_selects_the_type_strip_flag() {
        let _lock = cf_env_lock();
        {
            let (dir, _loader, _node) = fake_node_project("v22.6.0");
            let (meta, _) = load_worker_meta(dir.path()).unwrap();
            assert_eq!(meta.name, "fake");
            let args = fs::read_to_string(dir.path().join("node-args")).unwrap();
            assert!(
                args.lines().next() == Some("--experimental-strip-types"),
                "Node 22.6 must receive the type-stripping flag; args: {args:?}"
            );
        }

        {
            let (dir, _loader, _node) = fake_node_project("v22.18.0");
            let (meta, _) = load_worker_meta(dir.path()).unwrap();
            assert_eq!(meta.name, "fake");
            let args = fs::read_to_string(dir.path().join("node-args")).unwrap();
            assert!(
                !args
                    .lines()
                    .any(|line| line == "--experimental-strip-types"),
                "Node 22.18+ strips types by default; args: {args:?}"
            );
        }
    }

    #[test]
    fn wrangler_config_ts_loads_via_node_loader() {
        let _lock = cf_env_lock();
        let _loader = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let _node = EnvVarGuard::remove(CF_NODE_ENV);
        let node_version = system_node_version();
        if !node_version.is_some_and(|v| node_at_least(v, WRANGLER_MIN_NODE)) {
            eprintln!("skipping wrangler_config_ts_loads_via_node_loader: node={node_version:?}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("src.js"), "export default {}").unwrap();
        fs::write(
            dir.path().join("wrangler.config.ts"),
            "const cfg: Record<string, unknown> = {\n  \
             name: \"ts-worker\",\n  main: \"./src.js\",\n  compatibility_date: \"2025-01-01\",\n  \
             vars: { MODE: \"base\" },\n  \
             env: { staging: { vars: { MODE: \"staging\" } } },\n};\n\
             export default cfg;\n",
        )
        .unwrap();
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::Wrangler("wrangler.config.ts".into()));
        assert_eq!(meta.name, "ts-worker");
        assert_eq!(meta.vars.get("MODE").map(String::as_str), Some("base"));
        let (staging, _) = load_worker_meta_for_env(dir.path(), Some("staging")).unwrap();
        assert_eq!(
            staging.vars.get("MODE").map(String::as_str),
            Some("staging")
        );
        let (explicit, explicit_src) =
            load_worker_meta_for_env_preview_sandbox(dir.path(), None, false, ConfigSandbox::Node)
                .unwrap();
        assert_eq!(explicit_src, src);
        assert_eq!(explicit.vars.get("MODE").map(String::as_str), Some("base"));
    }

    #[test]
    fn wrangler_config_ts_function_form_loads() {
        let _lock = cf_env_lock();
        let _loader = EnvVarGuard::remove(WRANGLER_CONFIG_LOADER_ENV);
        let _node = EnvVarGuard::remove(CF_NODE_ENV);
        let node_version = system_node_version();
        if !node_version.is_some_and(|v| node_at_least(v, WRANGLER_MIN_NODE)) {
            eprintln!("skipping wrangler_config_ts_function_form_loads: node={node_version:?}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("src.js"), "export default {}").unwrap();
        fs::write(
            dir.path().join("wrangler.config.js"),
            "export default async () => ({ name: \"fn-worker\", main: \"./src.js\", compatibility_date: \"2025-01-01\" });\n",
        )
        .unwrap();
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::Wrangler("wrangler.config.js".into()));
        assert_eq!(meta.name, "fn-worker");
    }

    #[test]
    fn static_wrangler_configs_still_load_in_worker_sandbox() {
        let cases = [
            (
                "wrangler.json",
                r#"{"name":"w","main":"src.js","compatibility_date":"2025-01-01"}"#,
            ),
            (
                "wrangler.jsonc",
                "// comment\n{\"name\":\"w\",\"main\":\"src.js\",\"compatibility_date\":\"2025-01-01\"}",
            ),
            (
                "wrangler.toml",
                "name = \"w\"\nmain = \"src.js\"\ncompatibility_date = \"2025-01-01\"\n",
            ),
        ];
        for (file, body) in cases {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("src.js"), "export default {}\n").unwrap();
            fs::write(dir.path().join(file), body).unwrap();
            let (meta, src) = load_worker_meta_for_env_preview_sandbox(
                dir.path(),
                None,
                false,
                ConfigSandbox::Worker,
            )
            .unwrap_or_else(|e| panic!("{file} must stay readable in worker mode: {e}"));
            assert_eq!(src, MetaSource::Wrangler(file.into()));
            assert_eq!(meta.name, "w");
        }
    }

    #[test]
    fn legacy_of_toml_still_loads_in_worker_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("m.js"), "export default {}\n").unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"w\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\n",
        )
        .unwrap();
        let (meta, src) = load_worker_meta_for_env_preview_sandbox(
            dir.path(),
            None,
            false,
            ConfigSandbox::Worker,
        )
        .unwrap();
        assert_eq!(src, MetaSource::OfToml);
        assert_eq!(meta.name, "w");
    }

    #[test]
    fn wrangler_named_environment_defaults_and_uses_selection() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"w","main":"m.js","compatibility_date":"2025-01-01",
               "vars":{"MODE":"base"},
               "env":{"staging":{"vars":{"MODE":"staging","ONLY_STAGING":"yes"}}}}"#,
        )
        .unwrap();

        // Wrangler semantics: no `--env` uses the top-level config as
        // the default environment; the env blocks stay dormant.
        let (base_meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(base_meta.vars.get("MODE").map(String::as_str), Some("base"));
        assert!(!base_meta.vars.contains_key("ONLY_STAGING"));

        let (meta, source) = load_worker_meta_for_env(dir.path(), Some("staging")).unwrap();
        assert_eq!(source, MetaSource::Wrangler("wrangler.json".into()));
        assert_eq!(meta.vars.get("MODE").map(String::as_str), Some("staging"));
        assert_eq!(
            meta.vars.get("ONLY_STAGING").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn wrangler_main_leading_dot_slash_normalizes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"w","main":"./sub/m.js","compatibility_date":"2025-01-01"}"#,
        )
        .unwrap();
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.main_module, "sub/m.js");
    }

    #[test]
    fn of_toml_rejects_wrangler_environment_selection() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"w\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\n",
        )
        .unwrap();
        let err = load_worker_meta_for_env(dir.path(), Some("staging"))
            .expect_err("of.toml cannot silently ignore --env");
        assert!(format!("{err:?}").contains("of.toml has no env blocks"));
    }

    #[test]
    fn wrangler_path_into_pack_shape() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"w","main":"m.js","compatibility_date":"2025-01-01",
               "vars":{"A":"x","N":42},"kv_namespaces":[{"binding":"K"}],
               "triggers":{"crons":["*/5 * * * *"]},"routes":["a.example.com/*"]}"#,
        )
        .unwrap();
        let (meta, src) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(src, MetaSource::Wrangler("wrangler.json".into()));
        assert_eq!(meta.name, "w");
        assert_eq!(meta.main_module, "m.js");
        assert_eq!(meta.vars.get("N").map(|s| s.as_str()), Some("42"));
        assert_eq!(meta.hostnames, vec!["a.example.com"]);
        assert_eq!(meta.route_hostnames, vec!["a.example.com"]);
        assert!(meta.custom_domains.is_empty());
        assert_eq!(meta.crons[0].expression, "*/5 * * * *");
        assert_eq!(meta.crons[0].schedule_id, "cfg:w:0");
        // A missing kv id keeps the automatic-provisioning marker; the
        // standalone fallback still derives its local resource from the binding.
        let bind = meta.bindings.unwrap();
        let target = bind.kv.get("K").unwrap();
        assert_eq!(target.explicit(), None);
        assert_eq!(target.local_target("K"), "K");
    }

    #[test]
    fn wrangler_resource_bindings_carry_the_omission_signal() {
        let meta = wrangler_meta(
            "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n\
             [[kv_namespaces]]\nbinding=\"CACHE\"\n\
             [[kv_namespaces]]\nbinding=\"EXPLICIT_CACHE\"\nid=\"EXPLICIT_CACHE\"\n\
             [[r2_buckets]]\nbinding=\"media\"\n\
             [[r2_buckets]]\nbinding=\"media_explicit\"\nbucket_name=\"media_explicit\"\n\
             [[d1_databases]]\nbinding=\"DB\"\ndatabase_name=\"primary-db\"\n\
             [[d1_databases]]\nbinding=\"EXPLICIT_DB\"\ndatabase_name=\"explicit-db\"\ndatabase_id=\"EXPLICIT_DB\"\n",
        )
        .unwrap();
        let bind = meta.bindings.unwrap();
        for (family, binding) in [(&bind.kv, "CACHE"), (&bind.r2, "media"), (&bind.d1, "DB")] {
            assert_eq!(family.get(binding).unwrap().explicit(), None, "{binding}");
        }
        for (family, binding) in [
            (&bind.kv, "EXPLICIT_CACHE"),
            (&bind.r2, "media_explicit"),
            (&bind.d1, "EXPLICIT_DB"),
        ] {
            assert_eq!(
                family.get(binding).unwrap().explicit(),
                Some(binding),
                "{binding}"
            );
        }

        let wire = serde_json::to_value(&bind).unwrap();
        assert_eq!(
            wire["kv"],
            serde_json::json!({
                "CACHE": {"autoProvision": true},
                "EXPLICIT_CACHE": "EXPLICIT_CACHE"
            })
        );
        assert_eq!(
            wire["r2"],
            serde_json::json!({
                "media": {"autoProvision": true},
                "media_explicit": "media_explicit"
            })
        );
        assert_eq!(
            wire["d1"],
            serde_json::json!({
                "DB": {"autoProvision": true},
                "EXPLICIT_DB": "EXPLICIT_DB"
            })
        );
    }

    fn wrangler_meta(toml: &str) -> Result<WorkerToml, LocalError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("wrangler.toml"), toml).unwrap();
        load_worker_meta(dir.path()).map(|(m, _)| m)
    }

    #[test]
    fn native_of_toml_rejects_route_provenance_fields() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"w\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\nrouteHostnames=[\"api.example.com\"]\n",
        )
        .unwrap();
        let err =
            load_worker_meta(dir.path()).expect_err("native route provenance must fail closed");
        assert!(format!("{err:?}").contains("OF_CONFIG_UNSUPPORTED_FIELD"));
    }

    #[test]
    fn wrangler_assets_only_worker_synthesizes_main() {
        // Cloudflare semantics: `[assets]` without `main` is a valid
        // assets-only worker. The translation synthesizes the reserved
        // terminal-404 module name instead of erroring — the pack layer
        // injects the final-form bytes.
        let meta = wrangler_meta(
            "name=\"w\"\ncompatibility_date=\"2025-01-01\"\nassets={directory=\"./public\"}\n",
        )
        .unwrap();
        assert_eq!(meta.main_module, crate::worker_pkg::ASSETS_ONLY_MAIN);
        assert!(meta.assets.is_some(), "assets declaration must survive");
    }

    #[test]
    fn wrangler_no_main_no_assets_still_rejected() {
        let err = wrangler_meta("name=\"w\"\ncompatibility_date=\"2025-01-01\"\n")
            .expect_err("mainless worker without assets must fail");
        assert!(
            format!("{err:?}").contains("mainModule"),
            "{err:?} must name the missing field"
        );
    }

    #[test]
    fn custom_domain_routes_into_hostnames() {
        // `{pattern, custom_domain = true}` — CF CustomDomainRoute: the
        // pattern IS the hostname (uppercase folds to lowercase; zone
        // refs are accepted and ignored, matching CF's anyOf shapes).
        let meta = wrangler_meta(
            "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n\
             routes=[{pattern=\"API.Example.com\",custom_domain=true},\n\
             {pattern=\"api.example.com/*\",zone_name=\"example.com\"}]\n",
        )
        .unwrap();
        // The compatibility wire field remains merged while provenance is
        // retained in memory for control-plane deploy.
        assert_eq!(meta.hostnames, vec!["api.example.com"]);
        assert_eq!(meta.route_hostnames, vec!["api.example.com"]);
        assert_eq!(meta.custom_domains, vec!["api.example.com"]);
        let wire = serde_json::to_value(&meta).unwrap();
        assert_eq!(wire["hostnames"], serde_json::json!(["api.example.com"]));
        assert!(wire.get("routeHostnames").is_none());
        assert!(wire.get("customDomains").is_none());

        // Multiple custom domains dedup to first-occurrence order (same
        // as `routeHostnames`).
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.toml"),
            "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n\
             routes=[{pattern=\"b.example.com\",custom_domain=true},\n\
             {pattern=\"a.example.com\",custom_domain=true},\n\
             {pattern=\"b.example.com\",custom_domain=true}]\n",
        )
        .unwrap();
        let (cfg, _, _) = load_wrangler_project_config(dir.path(), None, None).unwrap();
        assert_eq!(
            cfg["customDomains"],
            serde_json::json!(["b.example.com", "a.example.com"])
        );
        // Singular `route` form carries the same entry shape.
        let meta = wrangler_meta(
            "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n\
             route={pattern=\"one.example.com\",custom_domain=true}\n",
        )
        .unwrap();
        assert_eq!(meta.hostnames, vec!["one.example.com"]);
        assert!(meta.route_hostnames.is_empty());
        assert_eq!(meta.custom_domains, vec!["one.example.com"]);
    }

    #[test]
    fn custom_domain_disabled_and_false_are_not_claimed() {
        // `enabled = false` → not served, not claimed; `custom_domain
        // = false` on a zone route stays a plain pattern route.
        let meta = wrangler_meta(
            "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n\
             routes=[{pattern=\"off.example.com\",custom_domain=true,enabled=false},\n\
             {pattern=\"on.example.com/*\",zone_id=\"z1\",custom_domain=false}]\n",
        )
        .unwrap();
        assert_eq!(meta.hostnames, vec!["on.example.com"]);
        assert_eq!(meta.route_hostnames, vec!["on.example.com"]);
        assert!(meta.custom_domains.is_empty());
    }

    #[test]
    fn custom_domain_fail_closed() {
        let bad = [
            // wildcard custom domains are out of the claim model's scope
            (
                "routes=[{pattern=\"*.example.com\",custom_domain=true}]",
                "OF_CONFIG_UNSUPPORTED_FIELD",
            ),
            // a path/port is not a bare hostname
            (
                "routes=[{pattern=\"a.example.com/v1\",custom_domain=true}]",
                "OF_CONFIG_INVALID",
            ),
            (
                "routes=[{pattern=\"a.example.com:443\",custom_domain=true}]",
                "OF_CONFIG_INVALID",
            ),
            // single label is not a routable FQDN claim
            (
                "routes=[{pattern=\"localhost\",custom_domain=true}]",
                "OF_CONFIG_INVALID",
            ),
            // non-boolean custom_domain
            (
                "routes=[{pattern=\"a.example.com\",custom_domain=\"yes\"}]",
                "OF_CONFIG_INVALID",
            ),
            // `enabled` only exists on the custom-domain shape
            (
                "routes=[{pattern=\"a.example.com/*\",enabled=false}]",
                "OF_CONFIG_UNSUPPORTED_FIELD",
            ),
            // unknown keys fail closed (CF additionalProperties:false)
            (
                "routes=[{pattern=\"a.example.com\",custom_domain=true,ttl=60}]",
                "OF_CONFIG_UNSUPPORTED_FIELD",
            ),
        ];
        for (routes, code) in bad {
            let err = wrangler_meta(&format!(
                "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n{routes}\n"
            ))
            .expect_err(&format!("{routes} must fail"));
            assert!(
                format!("{err:?}").contains(code),
                "{routes} → {err:?}, want {code}"
            );
        }
    }

    #[test]
    fn module_rules_and_base_dir_normalize() {
        // `{type, globs, fallthrough?}` — CF Rule shape; `base_dir`
        // carries verbatim as the pack-time rule-eval root.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.toml"),
            "name=\"w\"\nmain=\"src/index.mjs\"\ncompatibility_date=\"2025-01-01\"\n\
             base_dir=\"src\"\n\
             rules=[{type=\"Text\",globs=[\"**/*.md\"],fallthrough=true},\n\
             {type=\"Data\",globs=[\"**/*.bin\"]}]\n",
        )
        .unwrap();
        let (cfg, _, _) = load_wrangler_project_config(dir.path(), None, None).unwrap();
        assert_eq!(cfg["baseDir"], serde_json::json!("src"));
        assert_eq!(
            cfg["moduleRules"],
            serde_json::json!([
                {"type": "Text", "globs": ["**/*.md"], "fallthrough": true},
                {"type": "Data", "globs": ["**/*.bin"]},
            ])
        );
        // The pack-time meta carries them through the wire shape.
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.base_dir.as_deref(), Some("src"));
        assert_eq!(meta.module_rules.len(), 2);
        assert_eq!(meta.module_rules[0].ty, "Text");
        assert_eq!(meta.module_rules[0].fallthrough, Some(true));
    }

    #[test]
    fn module_rules_fail_closed() {
        let bad = [
            // unknown type (CF enum)
            (
                "rules=[{type=\"Text2\",globs=[\"a\"]}]",
                "OF_CONFIG_INVALID",
            ),
            // Python types are schema-valid but runtime-less here
            (
                "rules=[{type=\"PythonModule\",globs=[\"**/*.py\"]}]",
                "OF_CONFIG_UNSUPPORTED_FIELD",
            ),
            // missing globs
            ("rules=[{type=\"Text\"}]", "OF_CONFIG_INVALID"),
            // non-array globs / non-string entries
            (
                "rules=[{type=\"Text\",globs=\"*.txt\"}]",
                "OF_CONFIG_INVALID",
            ),
            ("rules=[{type=\"Text\",globs=[42]}]", "OF_CONFIG_INVALID"),
            // unknown key — CF additionalProperties:false
            (
                "rules=[{type=\"Text\",globs=[\"a\"],x=1}]",
                "OF_CONFIG_UNSUPPORTED_FIELD",
            ),
            // non-boolean fallthrough
            (
                "rules=[{type=\"Text\",globs=[\"a\"],fallthrough=\"yes\"}]",
                "OF_CONFIG_INVALID",
            ),
            // not an array
            ("rules={type=\"Text\"}", "OF_CONFIG_INVALID"),
        ];
        for (rules, code) in bad {
            let err = wrangler_meta(&format!(
                "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n{rules}\n"
            ))
            .expect_err(&format!("{rules} must fail"));
            assert!(
                format!("{err:?}").contains(code),
                "{rules} → {err:?}, want {code}"
            );
        }
    }

    #[test]
    fn base_dir_fail_closed() {
        for (dir_value, code) in [
            // escapes the project
            ("base_dir=\"../x\"", "OF_CONFIG_INVALID"),
            ("base_dir=\"/abs\"", "OF_CONFIG_INVALID"),
            ("base_dir=\"a\\\\b\"", "OF_CONFIG_INVALID"),
            ("base_dir=\"a/../b\"", "OF_CONFIG_INVALID"),
            ("base_dir=\"./x\"", "OF_CONFIG_INVALID"),
            ("base_dir=\"x/\"", "OF_CONFIG_INVALID"),
            ("base_dir=42", "OF_CONFIG_INVALID"),
        ] {
            let err = wrangler_meta(&format!(
                "name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n{dir_value}\n"
            ))
            .expect_err(&format!("{dir_value} must fail"));
            assert!(
                format!("{err:?}").contains(code),
                "{dir_value} → {err:?}, want {code}"
            );
        }
    }

    #[test]
    fn hyperdrive_and_ratelimits_project_into_standalone_shape() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"w","main":"m.js","compatibility_date":"2025-01-01",
               "hyperdrive":[{"binding":"DB","database_tenant":"tenant-prod"}],
               "ratelimits":[{"name":"RL","namespace_id":"1001","simple":{"limit":1500,"period":60}}]}"#,
        )
        .unwrap();
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let bindings = meta.bindings.unwrap();
        assert_eq!(
            bindings.hyperdrive.get("DB").map(String::as_str),
            Some("tenant-prod")
        );
        let limiter = bindings.ratelimit.get("RL").expect("rate limit binding");
        assert_eq!(limiter.namespace_id, "1001");
        assert_eq!(limiter.limit, 1500);
        assert_eq!(limiter.period, 60);
    }

    fn wrangler_services(services: &str) -> Result<WorkerToml, LocalError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            format!(
                r#"{{"name":"w","main":"m.js","compatibility_date":"2025-01-01",
                   "services":{services}}}"#
            ),
        )
        .unwrap();
        load_worker_meta(dir.path()).map(|(meta, _)| meta)
    }

    #[test]
    fn service_entrypoint_into_pack_shape() {
        use crate::worker_pkg::ServiceTargetToml;
        let meta = wrangler_services(
            r#"[{"binding":"A","service":"t"},
                {"binding":"B","service":"t","entrypoint":"Greeter"},
                {"binding":"C","service":"t","props":{"a":1,"nested":{"b":true}}},
                {"binding":"D","service":"t","entrypoint":"Api","props":{"region":"eu"}}]"#,
        )
        .unwrap();
        let svc = meta.bindings.unwrap().service;
        // Default entrypoint keeps the original plain-string wire shape.
        assert_eq!(svc.get("A"), Some(&ServiceTargetToml::Worker("t".into())));
        let b = svc.get("B").unwrap();
        assert_eq!(b.service(), "t");
        assert_eq!(b.entrypoint(), Some("Greeter"));
        assert_eq!(b.props(), None);
        let c = svc.get("C").unwrap();
        assert_eq!(c.service(), "t");
        assert_eq!(c.entrypoint(), None);
        assert_eq!(
            c.props(),
            Some(&serde_json::json!({"a":1,"nested":{"b":true}}))
        );
        let d = svc.get("D").unwrap();
        assert_eq!(d.entrypoint(), Some("Api"));
        assert_eq!(d.props(), Some(&serde_json::json!({"region":"eu"})));
    }

    #[test]
    fn service_props_fail_closed() {
        // Non-object props are rejected at normalization with an exact field.
        let err = wrangler_services(r#"[{"binding":"B","service":"t","props":[1]}]"#)
            .expect_err("array props");
        assert!(format!("{err:?}").contains("OF_CONFIG_INVALID"), "{err:?}");
        assert!(format!("{err:?}").contains("services[0].props"), "{err:?}");

        // The serialized bound is enforced.
        let big = "x".repeat(snapshot_protocol::compute_desired::MAX_SERVICE_PROPS_BYTES);
        let err = wrangler_services(&format!(
            r#"[{{"binding":"B","service":"t","props":{{"padding":"{big}"}}}}]"#
        ))
        .expect_err("oversized props");
        assert!(format!("{err:?}").contains("OF_CONFIG_INVALID"), "{err:?}");
        assert!(format!("{err:?}").contains("services[0].props"), "{err:?}");
    }

    #[test]
    fn service_entrypoint_rules_fail_closed() {
        for ep in ["default", "OfWaituntilProbe", "ofX", "a-b", ""] {
            let err = wrangler_services(&format!(
                r#"[{{"binding":"B","service":"t","entrypoint":"{ep}"}}]"#
            ))
            .expect_err(ep);
            assert!(format!("{err:?}").contains("entrypoint"), "{ep}: {err:?}");
        }
    }

    #[test]
    fn of_toml_service_table_shape() {
        use crate::worker_pkg::{BindingsToml, ServiceTargetToml};
        let b: BindingsToml = toml::from_str(
            "[service]\nA = \"t\"\nB = { service = \"t\", entrypoint = \"Greeter\" }\nC = { service = \"t\", props = { a = 1, nested = { b = true } } }\nD = { service = \"t\", entrypoint = \"Api\", props = { region = \"eu\" } }\n",
        )
        .unwrap();
        assert_eq!(
            b.service.get("A"),
            Some(&ServiceTargetToml::Worker("t".into()))
        );
        assert_eq!(b.service.get("B").unwrap().entrypoint(), Some("Greeter"));
        let c = b.service.get("C").unwrap();
        assert_eq!(c.entrypoint(), None);
        assert_eq!(
            c.props(),
            Some(&serde_json::json!({"a":1,"nested":{"b":true}}))
        );
        let d = b.service.get("D").unwrap();
        assert_eq!(d.entrypoint(), Some("Api"));
        assert_eq!(d.props(), Some(&serde_json::json!({"region":"eu"})));
        // Unknown keys inside the table fail closed.
        assert!(toml::from_str::<BindingsToml>(
            "[service]\nB = { service = \"t\", entrypoint = \"G\", ns = \"x\" }\n"
        )
        .is_err());
        assert!(toml::from_str::<BindingsToml>(
            "[service]\nB = { service = \"t\", props = { a = 1 }, ns = \"x\" }\n"
        )
        .is_err());
        // Plain string serializes exactly as before.
        let json = serde_json::to_string(&b.service.get("A").unwrap()).unwrap();
        assert_eq!(json, "\"t\"");
        // The entrypoint-only table keeps its pre-props serialization.
        let json = serde_json::to_string(&b.service.get("B").unwrap()).unwrap();
        assert_eq!(json, r#"{"service":"t","entrypoint":"Greeter"}"#);
    }

    #[test]
    fn native_service_props_reach_pack_and_fail_closed() {
        use crate::worker_pkg::{pack_with_resolver, DeployOverrides};
        use snapshot_protocol::compute_desired::BindingDesired;

        let pack = |props: &str| {
            let dir = tempfile::tempdir().unwrap();
            fs::write(
                dir.path().join("of.toml"),
                format!(
                    "name = \"w\"\nmainModule = \"m.js\"\ncompatibilityDate = \"2025-01-01\"\n\n[bindings.service]\nS = {{ service = \"t\", {props} }}\n"
                ),
            )
            .unwrap();
            fs::write(dir.path().join("m.js"), "export default {}").unwrap();
            let overrides = DeployOverrides {
                name: None,
                env_name: None,
                bindings: vec![],
                hostnames: vec![],
                vars: BTreeMap::new(),
                tag: None,
                is_preview: false,
                config_sandbox: Default::default(),
                local_dev: false,
            };
            pack_with_resolver(dir.path(), &overrides, "tenant", &|_| {
                Some("w-target".into())
            })
        };

        let pkg = pack("props = { a = 1, nested = { b = true } }").unwrap();
        let service = pkg
            .bindings
            .iter()
            .find_map(|b| match b {
                BindingDesired::Service(s) => Some(s),
                _ => None,
            })
            .expect("service binding packed");
        assert_eq!(service.entrypoint, None);
        assert_eq!(
            service.props,
            Some(serde_json::json!({"a":1,"nested":{"b":true}}))
        );

        for bad in ["props = 1", "props = [1, 2]"] {
            let err = pack(bad).err().unwrap_or_else(|| panic!("{bad}"));
            assert!(
                format!("{err:?}").contains("service props"),
                "{bad}: {err:?}"
            );
        }
        let big = "x".repeat(snapshot_protocol::compute_desired::MAX_SERVICE_PROPS_BYTES);
        let err = pack(&format!("props = {{ padding = \"{big}\" }}"))
            .err()
            .expect("oversized");
        assert!(format!("{err:?}").contains("service props"), "{err:?}");
    }

    fn wrangler_loader_body(extra: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.toml"),
            format!("name=\"w\"\nmain=\"m.js\"\ncompatibility_date=\"2025-01-01\"\n{extra}"),
        )
        .unwrap();
        dir
    }

    #[test]
    fn worker_loaders_into_pack_shape() {
        let dir = wrangler_loader_body("[[worker_loaders]]\nbinding=\"LOADER\"\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(
            meta.bindings.unwrap().worker_loaders,
            vec!["LOADER".to_string()]
        );
    }

    #[test]
    fn worker_loaders_fail_closed() {
        // Unknown field under the array table.
        let dir = wrangler_loader_body("[[worker_loaders]]\nbinding=\"L\"\nid=\"x\"\n");
        let err = load_worker_meta(dir.path()).expect_err("unknown key must fail");
        assert!(
            format!("{err:?}").contains("worker_loaders[0].id"),
            "{err:?}"
        );
        // Missing binding.
        let dir = wrangler_loader_body("[[worker_loaders]]\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // Non-string binding.
        let dir = wrangler_loader_body("[[worker_loaders]]\nbinding=1\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // Not an array of tables.
        let dir = wrangler_loader_body("worker_loaders=\"L\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
    }

    #[test]
    fn native_of_toml_cannot_author_control_plane_json_vars() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("of.toml"),
            "name=\"w\"\nmainModule=\"m.js\"\ncompatibilityDate=\"2025-01-01\"\njsonVars={N=42}\n",
        )
        .unwrap();
        assert!(load_worker_meta(dir.path()).is_err());
    }

    /// `[ai]` and Analytics Engine have no local implementation: `of dev`
    /// leaves both out (and says so); deploy drops only `[ai]` (with a
    /// warning) and keeps Analytics Engine.
    #[test]
    fn local_dev_skips_bindings_without_a_local_implementation() {
        let dir = wrangler_loader_body(
            "[ai]\nbinding=\"AI\"\n\n[[analytics_engine_datasets]]\nbinding=\"STATS\"\n\n\
             [[kv_namespaces]]\nbinding=\"KV\"\n",
        );
        let (deployed, _) = load_worker_meta(dir.path()).unwrap();
        let db = deployed.bindings.unwrap();
        assert!(db.kv.contains_key("KV"));
        assert!(db.analytics_engine.contains_key("STATS"), "AE deploys");

        // `[ai]` deploys as a real binding now (provider-backed Workers AI).
        assert!(db.ai.iter().any(|n| n == "AI"), "ai deploys: {:?}", db.ai);

        let (meta, _, skipped) = load_worker_meta_for_local_dev(dir.path(), None).unwrap();
        let b = meta.bindings.unwrap();
        assert!(b.kv.contains_key("KV"), "other bindings stay");
        assert!(b.analytics_engine.is_empty());
        assert!(
            b.ai.iter().any(|n| n == "AI"),
            "ai has a local implementation"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("env.STATS (Analytics Engine)"),
            "{skipped:?}"
        );
        // The `[dev]` read on the same session must not trip on `[ai]`.
        assert!(load_dev_table_for_env(dir.path(), None).unwrap().is_none());

        // An env block's `[ai]` resolves after env resolution too.
        let env = wrangler_loader_body("[env.staging.ai]\nbinding=\"AI\"\n");
        let (meta, _, skipped) =
            load_worker_meta_for_local_dev(env.path(), Some("staging")).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(meta.bindings.unwrap().ai.iter().any(|n| n == "AI"));
    }

    #[test]
    fn analytics_engine_datasets_into_pack_shape() {
        let dir = wrangler_loader_body(
            "[[analytics_engine_datasets]]\nbinding=\"WEATHER\"\n\n[[analytics_engine_datasets]]\nbinding=\"METRICS\"\ndataset=\"metrics_dataset\"\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let analytics = meta.bindings.unwrap().analytics_engine;
        assert_eq!(
            analytics.get("WEATHER").map(String::as_str),
            Some("WEATHER")
        );
        assert_eq!(
            analytics.get("METRICS").map(String::as_str),
            Some("metrics_dataset")
        );
    }

    #[test]
    fn analytics_engine_datasets_fail_closed() {
        for toml in [
            "[[analytics_engine_datasets]]\nbinding=\"AE\"\ndataset=\"bad-set\"\n",
            "[[analytics_engine_datasets]]\nbinding=\"AE\"\nversion=2\n",
            "[[analytics_engine_datasets]]\ndataset=\"weather\"\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
    }

    #[test]
    fn unsafe_eval_bindings_into_pack_shape() {
        let dir = wrangler_loader_body(
            "[unsafe]\n[[unsafe.bindings]]\nname=\"UNSAFE_EVAL\"\ntype=\"unsafe_eval\"\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(
            meta.bindings.unwrap().unsafe_evals,
            vec!["UNSAFE_EVAL".to_string()]
        );
    }

    #[test]
    fn unsafe_eval_bindings_fail_closed() {
        // A raw binding type other than unsafe_eval is refused — every
        // other kind either has a first-class key or no runtime support.
        let dir =
            wrangler_loader_body("[unsafe]\n[[unsafe.bindings]]\nname=\"Q\"\ntype=\"queue\"\n");
        let err = load_worker_meta(dir.path()).expect_err("queue type must fail");
        assert!(
            format!("{err:?}").contains("unsafe.bindings[0].type"),
            "{err:?}"
        );
        // Other `[unsafe]` keys (capnp/metadata raw injection) refused.
        let dir = wrangler_loader_body("[unsafe]\ncapnp=\"x\"\n");
        let err = load_worker_meta(dir.path()).expect_err("unsafe.capnp must fail");
        assert!(format!("{err:?}").contains("unsafe.capnp"), "{err:?}");
        // Missing name.
        let dir = wrangler_loader_body("[unsafe]\n[[unsafe.bindings]]\ntype=\"unsafe_eval\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // Missing type.
        let dir = wrangler_loader_body("[unsafe]\n[[unsafe.bindings]]\nname=\"E\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // Non-string name.
        let dir =
            wrangler_loader_body("[unsafe]\n[[unsafe.bindings]]\nname=1\ntype=\"unsafe_eval\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // `unsafe` not a table.
        let dir = wrangler_loader_body("unsafe=\"x\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
        // `unsafe.bindings` not an array of tables.
        let dir = wrangler_loader_body("[unsafe]\nbindings=\"x\"\n");
        assert!(load_worker_meta(dir.path()).is_err());
    }

    #[test]
    fn streaming_tail_consumers_into_pack_shape() {
        // CF `streaming_tail_consumers = [{service}]` — same shape as
        // `tail_consumers`, projected to its own pack key.
        let dir = wrangler_loader_body(
            "streaming_tail_consumers = [{service=\"t1\"},{service=\"t2\"}]\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let services: Vec<&str> = meta
            .streaming_tail_consumers
            .iter()
            .map(|c| c.service.as_str())
            .collect();
        assert_eq!(services, ["t1", "t2"]);

        // Only `service` is accepted — unknown keys fail closed.
        for toml in [
            "streaming_tail_consumers = [{service=\"t1\",environment=\"prod\"}]\n",
            "streaming_tail_consumers = [{service=\"t1\",remote=true}]\n",
            "streaming_tail_consumers = [{namespace=\"ns\"}]\n",
            "streaming_tail_consumers = \"svc\"\n",
            "streaming_tail_consumers = [1]\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
    }

    #[test]
    fn observability_into_pack_shape() {
        let dir = wrangler_loader_body(
            "[observability]\nenabled=true\nhead_sampling_rate=0.3\n[observability.logs]\ninvocation_logs=false\n[observability.traffic_analytics]\ncollect_paths=true\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let obs = meta.observability.expect("observability parsed");
        assert!(obs.enabled);
        assert!(obs.logs_enabled);
        assert!(!obs.invocation_logs);
        assert_eq!(obs.head_sampling_rate_ppm, 300_000);
        assert!(obs
            .traffic_analytics
            .as_ref()
            .is_some_and(|traffic| traffic.collect_paths));
        // #478 capture defaults off when the keys are absent.
        assert!(!obs.request_body_capture);
        assert_eq!(obs.request_body_max_bytes, None);
        assert!(obs.request_body_mask_contact);
        // `logs.head_sampling_rate` is the modern slot; folded the same.
        let dir =
            wrangler_loader_body("[observability.logs]\nhead_sampling_rate=0.5\nenabled=false\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let obs = meta.observability.unwrap();
        assert_eq!(obs.head_sampling_rate_ppm, 500_000);
        assert!(!obs.logs_enabled);
        // #478: capture keys fold onto the same typed shape.
        let dir = wrangler_loader_body(
            "[observability.logs]\nrequest_body_capture=true\nrequest_body_max_bytes=4096\nrequest_body_mask_contact=false\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let obs = meta.observability.unwrap();
        assert!(obs.request_body_capture);
        assert_eq!(obs.request_body_max_bytes, Some(4096));
        assert!(!obs.request_body_mask_contact);
    }

    #[test]
    fn observability_defaults_and_fail_closed() {
        // An empty table folds to CF defaults: all gates on, rate 1.
        let dir = wrangler_loader_body("[observability]\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let obs = meta.observability.unwrap();
        assert_eq!(obs.head_sampling_rate_ppm, 1_000_000);
        assert!(obs.enabled && obs.logs_enabled && obs.invocation_logs);
        // Deprecated alias AND `logs.head_sampling_rate` together:
        // CF treats `logs.*` as authoritative, so the nested value wins
        // instead of rejecting an otherwise valid config.
        let dir = wrangler_loader_body(
            "[observability]\nhead_sampling_rate=0.5\n[observability.logs]\nhead_sampling_rate=0.25\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.observability.unwrap().head_sampling_rate_ppm, 250_000);
        // A named env that only tunes sampling must not reset inherited
        // gates to their defaults (top-level `enabled = false` is a
        // privacy gate; losing it here is fail-open).
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"w","main":"m.js","compatibility_date":"2025-01-01",
               "observability":{"enabled":false,"logs":{"invocation_logs":false}},
               "env":{"production":{"observability":{"head_sampling_rate":0.25}}}}"#,
        )
        .unwrap();
        let (meta, _) = load_worker_meta_for_env(dir.path(), Some("production")).unwrap();
        let obs = meta.observability.expect("env observability parsed");
        assert!(!obs.enabled, "inherited enabled=false must survive");
        assert!(!obs.invocation_logs, "inherited logs gate must survive");
        assert_eq!(obs.head_sampling_rate_ppm, 250_000);
        // Rate bounds.
        for toml in [
            "[observability.logs]\nhead_sampling_rate=1.5\n",
            "[observability]\nhead_sampling_rate=-0.1\n",
            "[observability]\nhead_sampling_rate=\"half\"\n",
            "[observability.logs]\nrequest_body_max_bytes=0\n",
            "[observability.logs]\nrequest_body_max_bytes=16385\n",
            "[observability.logs]\nrequest_body_max_bytes=\"8k\"\n",
            "[observability.logs]\nrequest_body_capture=\"yes\"\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
        // No counterpart in this pipeline — every one fails closed.
        for toml in [
            "[observability.traces]\nenabled=true\n",
            "[observability.logs]\npersist=true\n",
            "[observability.logs]\ndestinations=[\"x\"]\n",
            "[observability]\ninvocation_logs=false\n",
            "[observability]\nenabled=\"yes\"\n",
            "observability=\"x\"\n",
            "[observability]\nlogs=\"x\"\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
    }

    #[test]
    fn flagship_bindings_into_pack_shape() {
        // CF `[[flagship]] {binding, app_id}` → `{type:"flagship"}`
        // binding records + the pack-shape `flagship` map (name →
        // appId). Multiple apps bind to one worker (CF: one worker may
        // consume several Flagship apps).
        let dir = wrangler_loader_body(
            "[[flagship]]\nbinding=\"FLAGS_A\"\napp_id=\"app-a\"\n[[flagship]]\nbinding=\"FLAGS_B\"\napp_id=\"app-b\"\nremote=true\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        assert_eq!(b.flagship.get("FLAGS_A").map(String::as_str), Some("app-a"));
        assert_eq!(b.flagship.get("FLAGS_B").map(String::as_str), Some("app-b"));

        // Fail closed: missing binding/app_id, non-string values,
        // oversized appId, non-boolean `remote`, unknown keys.
        for toml in [
            "[[flagship]]\napp_id=\"app-a\"\n",
            "[[flagship]]\nbinding=\"F\"\n",
            "[[flagship]]\nbinding=1\napp_id=\"a\"\n",
            "[[flagship]]\nbinding=\"F\"\napp_id=7\n",
            "[[flagship]]\nbinding=\"F\"\napp_id=\"a\"\nremote=\"yes\"\n",
            "[[flagship]]\nbinding=\"F\"\napp_id=\"a\"\nextra=1\n",
            "flagship={binding=\"F\",app_id=\"a\"}\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
        // appId cap.
        let dir = wrangler_loader_body(&format!(
            "[[flagship]]\nbinding=\"F\"\napp_id=\"{}\"\n",
            "a".repeat(129)
        ));
        assert!(load_worker_meta(dir.path()).is_err());
    }

    #[test]
    fn k2_bindings_into_pack_shape() {
        // CF `[[k2]] {binding, stream}` → `{type:"k2"}` binding records
        // + the pack-shape `k2` map (name → stream). `remote` accepted
        // and ignored (local-dev knob, no local/remote split here).
        let dir = wrangler_loader_body(
            "[[k2]]\nbinding=\"EVENTS\"\nstream=\"audit\"\n[[k2]]\nbinding=\"METRICS\"\nstream=\"metrics\"\nremote=true\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        assert_eq!(b.k2.get("EVENTS").map(String::as_str), Some("audit"));
        assert_eq!(b.k2.get("METRICS").map(String::as_str), Some("metrics"));

        // Fail closed: missing binding/stream, non-string values,
        // oversized stream, non-boolean `remote`, unknown keys.
        for toml in [
            "[[k2]]\nstream=\"s\"\n",
            "[[k2]]\nbinding=\"B\"\n",
            "[[k2]]\nbinding=1\nstream=\"s\"\n",
            "[[k2]]\nbinding=\"B\"\nstream=7\n",
            "[[k2]]\nbinding=\"B\"\nstream=\"s\"\nremote=\"yes\"\n",
            "[[k2]]\nbinding=\"B\"\nstream=\"s\"\nextra=1\n",
            "k2={binding=\"B\",stream=\"s\"}\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
        // stream name cap.
        let dir = wrangler_loader_body(&format!(
            "[[k2]]\nbinding=\"B\"\nstream=\"{}\"\n",
            "s".repeat(257)
        ));
        assert!(load_worker_meta(dir.path()).is_err());
    }

    #[test]
    fn secrets_store_bindings_into_pack_shape() {
        // CF `[[secrets_store_secrets]] {binding, store_id?,
        // secret_name}` → `{type:"secrets_store"}` records + the
        // pack-shape `secretsStore` map (name → {storeId, secretName}).
        // `store_id` defaults to `"default"` per CF.
        let dir = wrangler_loader_body(
            "[[secrets_store_secrets]]\nbinding=\"SECRET\"\nsecret_name=\"api-key\"\n[[secrets_store_secrets]]\nbinding=\"PROD\"\nstore_id=\"prod-store\"\nsecret_name=\"db-pw\"\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        let s = b.secrets_store.get("SECRET").unwrap();
        assert_eq!(s.secret_name, "api-key");
        assert_eq!(s.store_id.as_deref(), Some("default"));
        let p = b.secrets_store.get("PROD").unwrap();
        assert_eq!(p.secret_name, "db-pw");
        assert_eq!(p.store_id.as_deref(), Some("prod-store"));

        // Fail closed: missing binding/secret_name, non-string values,
        // `remote` (does not exist for this binding), unknown keys,
        // non-table-list shape.
        for toml in [
            "[[secrets_store_secrets]]\nsecret_name=\"s\"\n",
            "[[secrets_store_secrets]]\nbinding=\"B\"\n",
            "[[secrets_store_secrets]]\nbinding=1\nsecret_name=\"s\"\n",
            "[[secrets_store_secrets]]\nbinding=\"B\"\nsecret_name=7\n",
            "[[secrets_store_secrets]]\nbinding=\"B\"\nsecret_name=\"s\"\nstore_id=3\n",
            "[[secrets_store_secrets]]\nbinding=\"B\"\nsecret_name=\"s\"\nremote=true\n",
            "[[secrets_store_secrets]]\nbinding=\"B\"\nsecret_name=\"s\"\nextra=1\n",
            "secrets_store_secrets={binding=\"B\",secret_name=\"s\"}\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
    }

    #[test]
    fn version_metadata_binding_into_pack_shape() {
        // CF `[version_metadata] {binding}` → `{type:"versionMetadata"}`
        // record + the pack-shape `versionMetadata` scalar. The values
        // are version-scoped (deploy --tag + record creation), never
        // config keys — `binding` is the only accepted field.
        let dir = wrangler_loader_body("[version_metadata]\nbinding=\"CF_VERSION_METADATA\"\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        assert_eq!(b.version_metadata.as_deref(), Some("CF_VERSION_METADATA"));

        // Fail closed: missing binding, non-string binding, unknown
        // keys (`tag`/`timestamp` are not config), non-table shape.
        for toml in [
            "[version_metadata]\n",
            "[version_metadata]\nbinding=1\n",
            "[version_metadata]\nbinding=\"V\"\ntag=\"v1\"\n",
            "[version_metadata]\nbinding=\"V\"\nextra=1\n",
            "version_metadata=\"V\"\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
        // The equivalent inline-table form is accepted (same TOML
        // table shape as `[version_metadata]`).
        let dir = wrangler_loader_body("version_metadata={binding=\"V_META\"}\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(
            meta.bindings.unwrap().version_metadata.as_deref(),
            Some("V_META")
        );
    }

    #[test]
    fn browser_binding_into_pack_shape() {
        // CF `[browser] {binding}` → `{type:"browser"}` record + the
        // pack-shape `browser` name list — sessions are tenant-scoped
        // via props, so the binding carries no resource reference.
        let dir = wrangler_loader_body("[browser]\nbinding=\"BROWSER\"\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        assert_eq!(b.browser, ["BROWSER"]);

        // `remote` is a CF local-dev knob — accepted (ignored) as a
        // boolean only.
        let dir = wrangler_loader_body("[browser]\nbinding=\"B\"\nremote=true\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.bindings.unwrap().browser, ["B"]);

        // Fail closed: missing binding, non-string binding, non-boolean
        // remote, unknown keys, non-table shape.
        for toml in [
            "[browser]\n",
            "[browser]\nbinding=1\n",
            "[browser]\nbinding=\"B\"\nremote=\"yes\"\n",
            "[browser]\nbinding=\"B\"\nextra=1\n",
            "browser={binding=1}\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
        // Inline-table form is accepted (same TOML table shape).
        let dir = wrangler_loader_body("browser={binding=\"B2\"}\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(meta.bindings.unwrap().browser, ["B2"]);
    }

    #[test]
    fn send_email_bindings_into_pack_shape() {
        // CF `[[send_email]] {name, destination_address?,
        // allowed_*}` → `{type:"send_email"}` records + the pack-shape
        // `sendEmail` map carrying the restriction set.
        let dir = wrangler_loader_body(
            "[[send_email]]\nname=\"EMAIL\"\nallowed_sender_addresses=[\"a@x.com\",\"b@x.com\"]\n[[send_email]]\nname=\"PIN\"\ndestination_address=\"t@x.com\"\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let b = meta.bindings.unwrap();
        let e = b.send_email.get("EMAIL").unwrap();
        assert_eq!(e.allowed_sender_addresses, ["a@x.com", "b@x.com"]);
        assert!(e.destination_address.is_none());
        let pin = b.send_email.get("PIN").unwrap();
        assert_eq!(pin.destination_address.as_deref(), Some("t@x.com"));

        // Fail closed: missing name, pin+list both set, invalid email,
        // non-array allowlist, unknown keys, non-table shape.
        for toml in [
            "[[send_email]]\ndestination_address=\"t@x.com\"\n",
            "[[send_email]]\nname=\"E\"\ndestination_address=\"t@x.com\"\nallowed_destination_addresses=[\"a@x.com\"]\n",
            "[[send_email]]\nname=\"E\"\ndestination_address=\"not-an-email\"\n",
            "[[send_email]]\nname=\"E\"\nallowed_sender_addresses=[\"no-at\"]\n",
            "[[send_email]]\nname=\"E\"\nallowed_sender_addresses=\"a@x.com\"\n",
            "[[send_email]]\nname=\"E\"\nextra=1\n",
            "send_email={name=\"E\"}\n",
        ] {
            let dir = wrangler_loader_body(toml);
            assert!(load_worker_meta(dir.path()).is_err(), "{toml}");
        }
    }

    /// wrangler `[limits]` → internal `quotas` — the CF surface maps onto
    /// the signed snapshot's `WorkerQuotas`; unspecified dimensions keep the
    /// platform default (never rendered as a workerd `limits` entry) and
    /// out-of-bounds / unknown keys are refused with the exact path.
    #[test]
    fn wrangler_limits_normalize_into_quotas() {
        let one =
            normalize_limits(&serde_json::json!({"cpu_ms": 300})).expect("partial limits accepted");
        assert_eq!(one["cpuMs"], 300);
        assert_eq!(
            one["memoryMb"],
            snapshot_protocol::compute_desired::DEFAULT_MEMORY_MB
        );
        assert_eq!(
            one["subrequests"],
            snapshot_protocol::compute_desired::DEFAULT_SUBREQUESTS
        );
        assert_eq!(
            one["outboundConnections"],
            snapshot_protocol::compute_desired::DEFAULT_OUTBOUND_CONNECTIONS
        );

        let both =
            normalize_limits(&serde_json::json!({"cpu_ms": 100, "subrequests": 150})).unwrap();
        assert_eq!(both["cpuMs"], 100);
        assert_eq!(both["subrequests"], 150);

        // Bounds: below the isolate minimum, above the 5-minute CPU cap, and
        // above the platform subrequest cap.
        for (input, path) in [
            (serde_json::json!({"cpu_ms": 0}), "limits.cpu_ms"),
            (serde_json::json!({"cpu_ms": 300_001}), "limits.cpu_ms"),
            (serde_json::json!({"cpu_ms": "100"}), "limits.cpu_ms"),
            (
                serde_json::json!({"subrequests": 10_001}),
                "limits.subrequests",
            ),
            (serde_json::json!({"subrequests": -1}), "limits.subrequests"),
        ] {
            let err = normalize_limits(&input).expect_err("out of bounds must fail");
            assert_eq!(err.code, "OF_CONFIG_INVALID", "{input}: {err:?}");
            assert_eq!(err.field.as_deref(), Some(path), "{input}: {err:?}");
        }
        // Unknown keys fail closed (CF `limits` has only cpu_ms/subrequests).
        let err = normalize_limits(&serde_json::json!({"memory_mb": 256}))
            .expect_err("unknown key must fail");
        assert_eq!(err.code, "OF_CONFIG_UNSUPPORTED_FIELD");
        assert_eq!(err.field.as_deref(), Some("limits.memory_mb"));
    }

    #[test]
    fn parse_dev_table_gates_and_fail_closed() {
        // The wrangler `[dev]` surface of dev consumes: ip/port/host.
        let full = parse_dev_table(&serde_json::json!({
            "ip": "localhost",
            "port": 9_000,
            "host": "dev.example.com",
        }))
        .expect("ip/port/host accepted");
        assert_eq!(full.ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(full.port, Some(9_000));
        assert_eq!(full.host.as_deref(), Some("dev.example.com"));

        // IPv6 loopback is accepted (DevPorts::alloc renders it as a
        // bracketed SocketAddr) and canonicalizes to `::1`.
        let v6 = parse_dev_table(&serde_json::json!({"ip": "::1"})).unwrap();
        assert_eq!(v6.ip.as_deref(), Some("::1"));

        // `local_protocol = "http"` is a no-op (the only mode).
        parse_dev_table(&serde_json::json!({"local_protocol": "http"})).unwrap();

        // Malformed values.
        for (input, path) in [
            (serde_json::json!(1), "dev"),
            (serde_json::json!({"ip": 1}), "dev.ip"),
            (serde_json::json!({"ip": "0.0.0.0"}), "dev.ip"),
            (serde_json::json!({"ip": "example.com"}), "dev.ip"),
            (serde_json::json!({"port": 0}), "dev.port"),
            (serde_json::json!({"port": 70000}), "dev.port"),
            (serde_json::json!({"port": "9000"}), "dev.port"),
            (serde_json::json!({"host": ""}), "dev.host"),
            (serde_json::json!({"host": "localhost"}), "dev.host"),
            (serde_json::json!({"host": "Dev.Example.com"}), "dev.host"),
            (serde_json::json!({"host": "*.example.com"}), "dev.host"),
        ] {
            let err = parse_dev_table(&input).expect_err("malformed must fail");
            assert_eq!(err.code, "OF_CONFIG_INVALID", "{input}: {err:?}");
            assert_eq!(err.field.as_deref(), Some(path), "{input}: {err:?}");
        }

        // Unimplemented dev semantics fail closed.
        for (input, path) in [
            (
                serde_json::json!({"local_protocol": "https"}),
                "dev.local_protocol",
            ),
            (
                serde_json::json!({"upstream_protocol": "https"}),
                "dev.upstream_protocol",
            ),
            (
                serde_json::json!({"inspector_port": 9229}),
                "dev.inspector_port",
            ),
            (serde_json::json!({"remote": true}), "dev.remote"),
        ] {
            let err = parse_dev_table(&input).expect_err("unsupported key must fail");
            assert_eq!(err.code, "OF_CONFIG_UNSUPPORTED_FIELD", "{input}: {err:?}");
            assert_eq!(err.field.as_deref(), Some(path), "{input}: {err:?}");
        }

        // Machine-generated vite-plugin defaults are accepted and
        // dropped: they select no behavior here (`of dev` never wires the
        // container data plane; typegen is an editor side effect;
        // `upstream_protocol = "http"` is the sole serve mode).
        for input in [
            serde_json::json!({"generate_types": false}),
            serde_json::json!({"enable_containers": true}),
            serde_json::json!({"container_engine": "docker"}),
            serde_json::json!({"upstream_protocol": "http"}),
        ] {
            parse_dev_table(&input).expect("boilerplate dev keys must pass");
        }
    }

    /// `of deploy` must accept every `[dev]` key `wrangler deploy` accepts:
    /// the shared normalize path drops the table instead of validating it,
    /// so `ip = "0.0.0.0"`, `inspector_port` and `remote` cannot fail a
    /// deploy. Only `of dev` re-validates strictly (`parse_dev_table`).
    #[test]
    fn deploy_projection_drops_dev_table() {
        let dir = wrangler_loader_body(
            "[dev]\nip = \"0.0.0.0\"\nport = 9000\nhost = \"dev.example.com\"\n\
             inspector_port = 9229\nremote = true\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert!(
            meta.dev.is_none(),
            "wrangler [dev] is session-local and must not enter the pack"
        );
        // The dev entry re-validates the same table strictly: a public
        // bind stays refused there even though deploy accepted it.
        assert!(
            load_dev_table_for_env(dir.path(), None).is_err(),
            "of dev must still refuse a non-loopback bind"
        );

        // A dev-acceptable table resolves on the dev entry.
        let loopback = wrangler_loader_body(
            "[dev]\nip = \"localhost\"\nport = 9000\nhost = \"dev.example.com\"\n",
        );
        let dev = load_dev_table_for_env(loopback.path(), None)
            .expect("dev entry resolves the table")
            .expect("table present");
        assert_eq!(dev.port, Some(9_000));
        assert_eq!(dev.host.as_deref(), Some("dev.example.com"));
    }

    /// The normalized `limits` block must survive the anti-drop projection
    /// (`CARRIED`) and deserialize into the pack-time `[quotas]` shape.
    #[test]
    fn wrangler_limits_reach_the_pack_shape() {
        let dir = wrangler_loader_body("[limits]\ncpu_ms = 250\nsubrequests = 120\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let quotas = meta.quotas.expect("quotas projected from limits");
        assert_eq!(quotas.cpu_ms, 250);
        assert_eq!(quotas.subrequests, 120);
        assert_eq!(
            quotas.memory_mb,
            snapshot_protocol::compute_desired::DEFAULT_MEMORY_MB
        );
    }

    /// Cloudflare `queues.producers[].delivery_delay`: accepted, bounded
    /// 0..=86400, and carried into the pack-time `[bindings.queue]` table
    /// form — the legacy string form stays byte-identical.
    #[test]
    fn wrangler_queue_delivery_delay_normalizes_and_validates() {
        use crate::worker_pkg::QueueTargetToml;

        let dir = wrangler_loader_body(
            "[[queues.producers]]\nbinding = \"Q\"\nqueue = \"q1\"\ndelivery_delay = 30\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let queue = meta.bindings.unwrap().queue;
        let target = queue.get("Q").expect("queue binding");
        assert_eq!(target.queue(), "q1");
        assert_eq!(target.delivery_delay_seconds(), Some(30));
        assert_eq!(
            serde_json::to_value(target).unwrap(),
            serde_json::json!({"queue": "q1", "deliveryDelaySeconds": 30})
        );

        // Upper bound is inclusive.
        let dir = wrangler_loader_body(
            "[[queues.producers]]\nbinding = \"Q\"\nqueue = \"q1\"\ndelivery_delay = 86400\n",
        );
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        assert_eq!(
            meta.bindings
                .unwrap()
                .queue
                .get("Q")
                .unwrap()
                .delivery_delay_seconds(),
            Some(86_400)
        );

        // Absent keeps the legacy plain-string wire shape.
        let dir = wrangler_loader_body("[[queues.producers]]\nbinding = \"Q\"\nqueue = \"q1\"\n");
        let (meta, _) = load_worker_meta(dir.path()).unwrap();
        let target = meta.bindings.unwrap().queue.remove("Q").unwrap();
        assert_eq!(target, QueueTargetToml::Name("q1".into()));
        assert_eq!(serde_json::to_string(&target).unwrap(), "\"q1\"");

        // Out-of-range / non-integer values are rejected with the field path.
        for (value, field) in [
            ("86401", "queues.producers[0].delivery_delay"),
            ("-1", "queues.producers[0].delivery_delay"),
            ("\"5\"", "queues.producers[0].delivery_delay"),
        ] {
            let dir = wrangler_loader_body(&format!(
                "[[queues.producers]]\nbinding = \"Q\"\nqueue = \"q1\"\ndelivery_delay = {value}\n"
            ));
            let err = load_worker_meta(dir.path()).expect_err("must fail closed");
            assert!(format!("{err:?}").contains(field), "value {value}: {err:?}");
        }
    }

    /// Native `of.toml` equivalent: `NAME = { queue, deliveryDelaySeconds }`
    /// (camelCase like the rest of the native shape). Unknown keys fail closed
    /// and the legacy string form keeps serializing as a string.
    #[test]
    fn of_toml_queue_delay_table_shape() {
        use crate::worker_pkg::{BindingsToml, QueueTargetToml};

        let b: BindingsToml = toml::from_str(
            "[queue]\nQ = \"q1\"\nR = { queue = \"q2\", deliveryDelaySeconds = 5 }\n",
        )
        .unwrap();
        assert_eq!(b.queue.get("Q"), Some(&QueueTargetToml::Name("q1".into())));
        let r = b.queue.get("R").unwrap();
        assert_eq!(r.queue(), "q2");
        assert_eq!(r.delivery_delay_seconds(), Some(5));

        // Decode accepts the raw u32; the 0..=86400 bound is enforced by
        // the packer (covered in local_ops) and the signed protocol.
        let over: BindingsToml =
            toml::from_str("[queue]\nR = { queue = \"q2\", deliveryDelaySeconds = 86401 }\n")
                .unwrap();
        assert_eq!(
            over.queue.get("R").unwrap().delivery_delay_seconds(),
            Some(86_401)
        );

        // Unknown / snake_case / negative fails closed at decode.
        for bad in [
            "[queue]\nR = { queue = \"q2\", deliveryDelay = 5 }\n",
            "[queue]\nR = { queue = \"q2\", delivery_delay = 5 }\n",
            "[queue]\nR = { queue = \"q2\", deliveryDelaySeconds = -1 }\n",
        ] {
            assert!(
                toml::from_str::<BindingsToml>(bad).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn d1_migrations_pattern_discovery_matches_cf_layout_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let migrations = dir.path().join("migrations");
        fs::create_dir_all(migrations.join("0001_first")).unwrap();
        fs::create_dir_all(migrations.join("9_mid")).unwrap();
        fs::create_dir_all(migrations.join("10_late")).unwrap();
        fs::write(migrations.join("0001_first/migration.sql"), "select 1;").unwrap();
        fs::write(migrations.join("9_mid/migration.sql"), "select 9;").unwrap();
        fs::write(migrations.join("10_late/migration.sql"), "select 10;").unwrap();
        fs::write(migrations.join("10_late/ignored.sql"), "select 0;").unwrap();
        fs::write(migrations.join("1_top.sql"), "select 1;").unwrap();
        fs::write(migrations.join("2_top.sql"), "select 2;").unwrap();
        fs::write(migrations.join("10_top.sql"), "select 10;").unwrap();
        // minimatch `dot: false` — wildcards never match dot segments, so
        // neither of these is discovered even though both end in `.sql` or
        // fit the nested layout shape.
        fs::write(migrations.join(".hidden.sql"), "select 0;").unwrap();
        fs::create_dir_all(migrations.join(".dotdir")).unwrap();
        fs::write(migrations.join(".dotdir/migration.sql"), "select 0;").unwrap();

        let nested = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "database_name": "db",
                "migrations_dir": "./migrations/",
                "migrations_pattern": "migrations/*/migration.sql"
            }]
        });
        let cfg = resolve_d1_migrations_config(dir.path(), &nested, "db").unwrap();
        assert_eq!(cfg.pattern, "migrations/*/migration.sql");
        assert_eq!(cfg.relative_pattern, "*/migration.sql");
        let names: Vec<String> = discover_d1_migration_files(&cfg)
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "0001_first/migration.sql".to_string(),
                "9_mid/migration.sql".to_string(),
                "10_late/migration.sql".to_string()
            ]
        );

        let default = serde_json::json!({
            "d1_databases": [{ "binding": "DB", "database_name": "db" }]
        });
        let cfg = resolve_d1_migrations_config(dir.path(), &default, "DB").unwrap();
        assert_eq!(cfg.relative_pattern, "*.sql");
        let names: Vec<String> = discover_d1_migration_files(&cfg)
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "1_top.sql".to_string(),
                "2_top.sql".to_string(),
                "10_top.sql".to_string()
            ]
        );

        // `?` and `{a,b}` are real wildcards under minimatch semantics
        // (they are literals in the `rules`-glob `glob-to-regexp` world).
        let globbed = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "database_name": "db",
                "migrations_dir": "migrations",
                "migrations_pattern": "migrations/{1,2}_to?.sql"
            }]
        });
        let cfg = resolve_d1_migrations_config(dir.path(), &globbed, "db").unwrap();
        let names: Vec<String> = discover_d1_migration_files(&cfg)
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        assert_eq!(
            names,
            vec!["1_top.sql".to_string(), "2_top.sql".to_string()]
        );

        let missing_dir = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "migrations_pattern": "migrations/*/migration.sql"
            }]
        });
        let err = resolve_d1_migrations_config(dir.path(), &missing_dir, "DB").unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert!(err.message.contains("requires migrations_dir"), "{err:?}");

        let outside = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "migrations_dir": "migrations",
                "migrations_pattern": "other/**/*.sql"
            }]
        });
        let err = resolve_d1_migrations_config(dir.path(), &outside, "DB").unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert!(
            err.message.contains("must start with 'migrations/'"),
            "{err:?}"
        );
    }

    #[test]
    fn d1_migration_ordering_is_numeric_exact_and_globstar_reaches_nested_layouts() {
        // comparator units: equal numeric prefixes fall back to lexicographic,
        // unpadded numbers order numerically, and magnitudes stay exact far
        // beyond integer/float widths
        assert_eq!(
            compare_migration_paths("9_a.sql", "10_b.sql"),
            std::cmp::Ordering::Less,
            "unpadded numeric prefixes must order numerically, not lexicographically"
        );
        assert_eq!(
            compare_migration_paths("0001_a.sql", "1_b.sql"),
            std::cmp::Ordering::Less,
            "numerically equal prefixes fall back to lexicographic ('0001' < '1')"
        );
        let wide_small = format!("{}9.sql", "9".repeat(40));
        let wide_large = format!("1{}.sql", "0".repeat(41));
        assert_eq!(
            compare_migration_paths(&wide_small, &wide_large),
            std::cmp::Ordering::Less,
            "42-digit magnitudes must compare exactly, not via float or saturating int"
        );
        assert_eq!(
            compare_migration_segments("-2_x.sql", "1_y.sql"),
            std::cmp::Ordering::Less,
            "negative numeric prefixes sort before positive ones"
        );

        // globstar discovery: ** crosses directory depth, plain * does not
        let dir = tempfile::tempdir().unwrap();
        let migrations = dir.path().join("migrations");
        fs::create_dir_all(migrations.join("0001_init")).unwrap();
        fs::create_dir_all(migrations.join("deep/nested/0002_second")).unwrap();
        fs::write(migrations.join("0001_init/migration.sql"), "select 1;").unwrap();
        fs::write(
            migrations.join("deep/nested/0002_second/migration.sql"),
            "select 2;",
        )
        .unwrap();
        fs::write(migrations.join("0_flat.sql"), "select 0;").unwrap();

        let cfg_json = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "database_name": "db",
                "migrations_dir": "migrations",
                "migrations_pattern": "migrations/**/migration.sql"
            }]
        });
        let cfg = resolve_d1_migrations_config(dir.path(), &cfg_json, "db").unwrap();
        let mut names: Vec<String> = discover_d1_migration_files(&cfg)
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "0001_init/migration.sql".to_string(),
                "deep/nested/0002_second/migration.sql".to_string()
            ],
            "globstar must reach arbitrary depth while the flat file stays unmatched"
        );
    }

    #[test]
    fn d1_migrations_create_helpers_follow_cf_numbering_and_safety() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "database_name": "db",
                "migrations_dir": "db/migrations"
            }]
        });
        let cfg = resolve_d1_migrations_config_for_create(dir.path(), &resolved, "db").unwrap();
        assert!(!cfg.migrations_dir.exists());
        assert!(cfg.migrations_dir.ends_with("db/migrations"));
        assert!(d1_migration_create_matches(&cfg, "0001_init.sql"));
        assert_eq!(next_d1_migration_number(&[]), 1);

        fs::create_dir_all(&cfg.migrations_dir).unwrap();
        fs::write(cfg.migrations_dir.join("0003_third.sql"), "select 3;").unwrap();
        fs::write(cfg.migrations_dir.join("0010_tenth.sql"), "select 10;").unwrap();
        fs::write(cfg.migrations_dir.join("unnumbered.sql"), "select 0;").unwrap();
        let files = discover_d1_migration_files(&cfg).unwrap();
        assert_eq!(next_d1_migration_number(&files), 11);

        let nested = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "database_name": "db",
                "migrations_dir": "db/migrations",
                "migrations_pattern": "db/migrations/*/migration.sql"
            }]
        });
        let cfg = resolve_d1_migrations_config_for_create(dir.path(), &nested, "DB").unwrap();
        assert!(!d1_migration_create_matches(&cfg, "0011_next.sql"));

        let escaping = serde_json::json!({
            "d1_databases": [{
                "binding": "DB",
                "migrations_dir": "../outside-migrations"
            }]
        });
        let err = resolve_d1_migrations_config_for_create(dir.path(), &escaping, "DB").unwrap_err();
        assert_eq!(err.code, "OF_CONFIG_INVALID");
        assert!(!dir
            .path()
            .parent()
            .unwrap()
            .join("outside-migrations")
            .exists());
    }

    /// `assets.base_path` normalize — canonical form `"/"` or
    /// `"/seg/…/"`; relative/absolute inputs resolve `.`/`..`/empty
    /// segments; URLs, backslashes, controls, `?`/`#`, `%` and empty
    /// input fail closed (workers-shared `normalizeBasePath` parity).
    #[test]
    fn normalize_base_path_cases() {
        let ok = |raw: &str| {
            normalize_base_path(&Value::from(raw), "assets.base_path")
                .unwrap_or_else(|e| panic!("{raw:?}: {e:?}"))
        };
        let err = |v: Value| normalize_base_path(&v, "assets.base_path").is_err();

        assert_eq!(ok("/"), "/");
        assert_eq!(ok("/blog"), "/blog/");
        assert_eq!(ok("/blog/"), "/blog/");
        assert_eq!(ok("blog"), "/blog/");
        assert_eq!(ok("blog/sub"), "/blog/sub/");
        // `.`/`..`/empty segments resolve before slashes are applied.
        assert_eq!(ok("/a/./b//c/"), "/a/b/c/");
        assert_eq!(ok("/a/../b"), "/b/");
        assert_eq!(ok("/.."), "/");
        assert_eq!(ok("/./"), "/");
        assert_eq!(ok("/a/../../b"), "/b/"); // leading `..` pops empty
                                             // Unicode pathname characters are allowed.
        assert_eq!(ok("/b\u{e9}ta"), "/b\u{e9}ta/");

        for bad in [
            "",
            "//host/x",
            "https://x/y",
            "a:b",
            "C:\\x",
            "/a\\b",
            "/a?x",
            "/a#f",
            "/a%20b",
            "/a\u{7}b",
            "/a\u{7f}b",
        ] {
            assert!(err(Value::from(bad)), "must reject {bad:?}");
        }
        // C1 controls are NOT upstream-rejected — they normalize.
        assert_eq!(ok("/a\u{85}b"), "/a\u{85}b/");
        assert!(err(Value::from(3.0)));
        assert!(err(Value::Bool(true)));
    }
}

/// Redact every double-quoted span of a toml error message: toml/serde
/// render offending keys in backticks (field names — safe to keep) and
/// values via `Debug` (double-quoted, `\\` escapes inside). A plain
/// quote-toggle would treat `\\"` as a closing quote and echo the
/// value's tail, so escapes are consumed with the next char. Returns
/// `None` when the message ends inside an unterminated quote — the
/// caller must then use a fixed phrase instead of risking a partial
/// leak.
fn redact_toml_message(msg: &str) -> Option<String> {
    let mut out = String::with_capacity(msg.len());
    let mut chars = msg.chars();
    let mut in_val = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push('"');
                if in_val {
                    in_val = false;
                } else {
                    in_val = true;
                    out.push_str("<redacted>");
                }
            }
            '\\' if in_val => {
                // Escaped char inside the value — swallow it whole so
                // \" cannot end the span early.
                chars.next();
            }
            '`' if !in_val => {
                // Backticks are ambiguous: toml renders field names in
                // them (`unknown field `x`` — safe to keep) AND typed
                // values (`invalid type: integer `5`` — a bare number
                // can still be a secret). Keep only spans that follow
                // a field/key/variant/enum keyword; redact the rest.
                let span: String = chars.by_ref().take_while(|&c| c != '`').collect();
                let tail: String = out
                    .chars()
                    .rev()
                    .take(9)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                let keep = ["field ", "key ", "variant ", "enum "]
                    .iter()
                    .any(|p| tail.ends_with(p));
                if keep {
                    out.push('`');
                    out.push_str(&span);
                    out.push('`');
                } else {
                    out.push_str("`<redacted>`");
                }
            }
            c if !in_val => out.push(c),
            _ => {}
        }
    }
    (!in_val).then_some(out)
}
