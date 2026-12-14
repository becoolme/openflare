//! Node.js compat polyfills, wrangler `nodejs_compat_v2` semantics.
//!
//! workerd implements Node built-ins progressively behind compat
//! dates/flags (`node:fs` from 2025-09-15, `node:inspector` from
//! 2026-01-29, ...). Wrangler bundles with `unenv` +
//! `@cloudflare/unenv-preset`: built-ins workerd provides stay external,
//! the rest are aliased to unenv polyfills, and a few globals
//! (`process`, `console`, `performance`) are injected. This module is a
//! port of that environment (unenv `defineEnv({ nodeCompat, npmShims,
//! presets: [getCloudflarePreset(..), { alias: { debug: "debug" } }] })`)
//! plus the vendored runtime it points at (`vendor/pkgs`, embedded by
//! build.rs and written to a content-addressed cache dir on first use).
//!
//! Pinned to unenv 2.0.0-rc.24 / @cloudflare/unenv-preset 2.16.2 —
//! bump the table below together with `vendor/update.sh`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod vendor {
    include!(concat!(env!("OUT_DIR"), "/unenv_vendor.rs"));
}

/// Built-ins workerd implements natively for every nodejs_compat date.
const DEFAULT_NATIVE: &[&str] = &[
    "_stream_duplex",
    "_stream_passthrough",
    "_stream_readable",
    "_stream_transform",
    "_stream_writable",
    "_tls_common",
    "_tls_wrap",
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "constants",
    "crypto",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "events",
    "net",
    "path",
    "path/posix",
    "path/win32",
    "querystring",
    "module",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "url",
    "util",
    "util/types",
    "zlib",
];

/// `(modules, enable date, flag stem)`: native once
/// `(enable_<stem> || date >= enable date) && !disable_<stem>`.
/// `getCloudflarePreset` overrides, minus the special cases handled in
/// [`cloudflare_env`] (http server, console, process, perf_hooks).
const DATED_NATIVE: &[(&[&str], &str, &str)] = &[
    (&["http2"], "2025-09-01", "nodejs_http2_module"),
    (&["os"], "2025-09-15", "nodejs_os_module"),
    (&["fs/promises", "fs"], "2025-09-15", "nodejs_fs_module"),
    (&["punycode"], "2025-12-04", "nodejs_punycode_module"),
    (&["cluster"], "2025-12-04", "nodejs_cluster_module"),
    (&["trace_events"], "2025-12-04", "nodejs_trace_events_module"),
    (&["domain"], "2025-12-04", "nodejs_domain_module"),
    (&["wasi"], "2025-12-04", "nodejs_wasi_module"),
    (&["vm"], "2025-10-01", "nodejs_vm_module"),
    (&["inspector/promises", "inspector"], "2026-01-29", "nodejs_inspector_module"),
    (&["sqlite"], "2026-01-29", "nodejs_sqlite_module"),
    (&["dgram"], "2026-01-29", "nodejs_dgram_module"),
    (&["_stream_wrap"], "2026-01-29", "nodejs_stream_wrap_module"),
    (&["repl"], "2026-03-17", "nodejs_repl_module"),
    (&["v8"], "2026-03-17", "nodejs_v8_module"),
    (&["tty"], "2026-03-17", "nodejs_tty_module"),
    (&["child_process"], "2026-03-17", "nodejs_child_process_module"),
    (&["worker_threads"], "2026-03-17", "nodejs_worker_threads_module"),
    (&["readline", "readline/promises"], "2026-03-17", "nodejs_readline_module"),
];

/// unenv base `nodeCompatAliases` (bare name → polyfill module); each
/// also applies to its `node:` form.
const BASE_ALIASES: &[(&str, &str)] = &[
    ("_http_agent", "unenv/mock/proxy-cjs"),
    ("_http_client", "unenv/mock/proxy-cjs"),
    ("_http_common", "unenv/mock/proxy-cjs"),
    ("_http_incoming", "unenv/mock/proxy-cjs"),
    ("_http_outgoing", "unenv/mock/proxy-cjs"),
    ("_http_server", "unenv/mock/proxy-cjs"),
    ("_stream_duplex", "unenv/mock/proxy-cjs"),
    ("_stream_passthrough", "unenv/mock/proxy-cjs"),
    ("_stream_readable", "unenv/mock/proxy-cjs"),
    ("_stream_transform", "unenv/mock/proxy-cjs"),
    ("_stream_wrap", "unenv/mock/proxy-cjs"),
    ("_stream_writable", "unenv/mock/proxy-cjs"),
    ("_tls_common", "unenv/mock/proxy-cjs"),
    ("_tls_wrap", "unenv/mock/proxy-cjs"),
    ("assert", "unenv/node/assert"),
    ("assert/strict", "unenv/node/assert/strict"),
    ("async_hooks", "unenv/node/async_hooks"),
    ("buffer", "unenv/node/buffer"),
    ("child_process", "unenv/node/child_process"),
    ("cluster", "unenv/node/cluster"),
    ("console", "unenv/node/console"),
    ("constants", "unenv/node/constants"),
    ("crypto", "unenv/node/crypto"),
    ("dgram", "unenv/node/dgram"),
    ("diagnostics_channel", "unenv/node/diagnostics_channel"),
    ("dns", "unenv/node/dns"),
    ("dns/promises", "unenv/node/dns/promises"),
    ("domain", "unenv/node/domain"),
    ("events", "unenv/node/events"),
    ("fs", "unenv/node/fs"),
    ("fs/promises", "unenv/node/fs/promises"),
    ("http", "unenv/node/http"),
    ("http2", "unenv/node/http2"),
    ("https", "unenv/node/https"),
    ("inspector", "unenv/node/inspector"),
    ("inspector/promises", "unenv/node/inspector/promises"),
    ("module", "unenv/node/module"),
    ("net", "unenv/node/net"),
    ("os", "unenv/node/os"),
    ("path", "unenv/node/path"),
    ("path/posix", "unenv/node/path"),
    ("path/win32", "unenv/node/path"),
    ("perf_hooks", "unenv/node/perf_hooks"),
    ("process", "unenv/node/process"),
    ("punycode", "unenv/node/punycode"),
    ("querystring", "unenv/node/querystring"),
    ("readline", "unenv/node/readline"),
    ("readline/promises", "unenv/node/readline/promises"),
    ("repl", "unenv/node/repl"),
    ("stream", "unenv/node/stream"),
    ("stream/consumers", "unenv/node/stream/consumers"),
    ("stream/promises", "unenv/node/stream/promises"),
    ("stream/web", "unenv/node/stream/web"),
    ("string_decoder", "unenv/node/string_decoder"),
    ("sys", "unenv/node/util"),
    ("timers", "unenv/node/timers"),
    ("timers/promises", "unenv/node/timers/promises"),
    ("tls", "unenv/node/tls"),
    ("trace_events", "unenv/node/trace_events"),
    ("tty", "unenv/node/tty"),
    ("url", "unenv/node/url"),
    ("util", "unenv/node/util"),
    ("util/types", "unenv/node/util/types"),
    ("v8", "unenv/node/v8"),
    ("vm", "unenv/node/vm"),
    ("wasi", "unenv/node/wasi"),
    ("worker_threads", "unenv/node/worker_threads"),
    ("zlib", "unenv/node/zlib"),
];

/// unenv `npmShims` (wrangler keeps `debug` as the real package).
const NPM_SHIMS: &[(&str, &str)] = &[
    ("cross-fetch", "unenv/npm/cross-fetch"),
    ("fsevents", "unenv/npm/fsevents"),
    ("inherits", "unenv/npm/inherits"),
    ("node-fetch", "unenv/npm/node-fetch"),
    ("node-fetch-native", "unenv/npm/node-fetch"),
    ("whatwg-url", "unenv/npm/whatwg-url/index"),
    ("whatwg-url/webidl2js-wrapper", "unenv/npm/whatwg-url/webidl2js-wrapper"),
    ("cross-fetch/polyfill", "unenv/mock/empty"),
    ("node-fetch-native/polyfill", "unenv/mock/empty"),
    ("isomorphic-fetch", "unenv/mock/empty"),
];

/// Where a specifier goes under the merged environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alias {
    /// Implemented by workerd: stays an external import.
    Native,
    /// Polyfilled: bundle this vendored module (`unenv/node/fs`, ...).
    Module(String),
}

/// `globalThis.<global> = (await import(<module>))[<export>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inject {
    pub global: String,
    pub module: String,
    /// `None` = default export.
    pub export: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UnenvEnv {
    pub alias: BTreeMap<String, Alias>,
    pub inject: Vec<Inject>,
    pub polyfill: Vec<String>,
}

impl UnenvEnv {
    pub fn lookup(&self, spec: &str) -> Option<&Alias> {
        self.alias.get(spec)
    }
}

fn has(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x == f)
}

/// workerd/wrangler `nodejs_compat` resolution: `(enabled, v2)`.
/// `nodejs_compat` is default-on from 2026-08-04; v2 (the unenv
/// hybrid mode) from 2024-09-23.
pub fn nodejs_compat(date: &str, flags: &[String]) -> (bool, bool) {
    let default_on = !date.is_empty() && date >= "2026-08-04";
    let enabled = has(flags, "nodejs_compat") || (default_on && !has(flags, "no_nodejs_compat"));
    let v2 = has(flags, "nodejs_compat_v2")
        || (!has(flags, "no_nodejs_compat_v2")
            && (default_on || (enabled && date >= "2024-09-23")));
    (enabled, v2)
}

fn enabled(date: &str, flags: &[String], on: &str, stem: &str) -> bool {
    (has(flags, &format!("enable_{stem}")) || date >= on) && !has(flags, &format!("disable_{stem}"))
}

/// `@cloudflare/unenv-preset` `hasFetchIterableFixes` — gates the
/// native `process` (v2) global.
fn has_fetch_iterable_fixes(date: &str, flags: &[String]) -> bool {
    let support = (date >= "2026-02-19" || has(flags, "fetch_iterable_type_support"))
        && !has(flags, "no_fetch_iterable_type_support");
    support
        && (has(flags, "fetch_iterable_type_support_override_adjustment") || date >= "2026-01-15")
        && !has(flags, "no_fetch_iterable_type_support_override_adjustment")
}

/// The merged wrangler environment for `date`/`flags`. Callers only
/// use it in nodejs_compat v2 mode.
pub fn cloudflare_env(date: &str, flags: &[String]) -> UnenvEnv {
    let mut native: Vec<&str> = DEFAULT_NATIVE.to_vec();
    let mut hybrid: Vec<&str> = Vec::new();
    // Base unenv injects, then the preset's overrides (`false` drops).
    let mut inject: BTreeMap<&str, (String, Option<String>)> = BTreeMap::new();
    inject.insert("process", ("unenv/node/process".into(), None));
    let mut polyfill = Vec::new();

    if enabled(date, flags, "2025-08-15", "nodejs_http_modules") {
        native.extend([
            "_http_agent",
            "_http_client",
            "_http_common",
            "_http_incoming",
            "_http_outgoing",
        ]);
        if enabled(date, flags, "2025-09-01", "nodejs_http_server_modules") {
            native.push("_http_server");
        }
        native.extend(["http", "https"]);
    }
    for (mods, on, stem) in DATED_NATIVE {
        if enabled(date, flags, on, stem) {
            native.extend(mods.iter().copied());
        }
    }
    if enabled(date, flags, "2025-09-21", "nodejs_console_module") {
        native.push("console");
    } else {
        hybrid.push("console");
        inject.insert("console", ("@cloudflare/unenv-preset/node/console".into(), None));
    }
    let process_v2 = has_fetch_iterable_fixes(date, flags)
        && (has(flags, "enable_nodejs_process_v2") || date >= "2025-09-15")
        && !has(flags, "disable_nodejs_process_v2");
    if process_v2 {
        native.push("process");
        inject.remove("process");
    } else {
        hybrid.push("process");
        inject.insert("process", ("@cloudflare/unenv-preset/node/process".into(), None));
    }
    if enabled(date, flags, "2026-03-17", "nodejs_perf_hooks_module") {
        native.push("perf_hooks");
    } else {
        polyfill.push("@cloudflare/unenv-preset/polyfill/performance".to_string());
    }

    let mut alias = BTreeMap::new();
    for (from, to) in BASE_ALIASES {
        alias.insert(from.to_string(), Alias::Module(to.to_string()));
        alias.insert(format!("node:{from}"), Alias::Module(to.to_string()));
    }
    alias.insert("node:sqlite".into(), Alias::Module("unenv/node/sqlite".into()));
    for (from, to) in NPM_SHIMS {
        alias.insert(from.to_string(), Alias::Module(to.to_string()));
    }
    for m in &native {
        alias.insert(m.to_string(), Alias::Native);
        alias.insert(format!("node:{m}"), Alias::Native);
    }
    for m in &hybrid {
        let to = format!("@cloudflare/unenv-preset/node/{m}");
        alias.insert(m.to_string(), Alias::Module(to.clone()));
        alias.insert(format!("node:{m}"), Alias::Module(to));
    }

    UnenvEnv {
        alias,
        inject: inject
            .into_iter()
            .map(|(global, (module, export))| Inject {
                global: global.to_string(),
                module,
                export,
            })
            .collect(),
        polyfill,
    }
}

/// Absolute file a vendored module specifier resolves to, following
/// the packages' `exports` maps (`./*` → `dist/runtime/*.mjs`).
pub fn module_file(root: &Path, spec: &str) -> Option<PathBuf> {
    let nm = root.join("node_modules");
    if spec == "unenv/mock/proxy-cjs" || spec.starts_with("unenv/mock/proxy-cjs/") {
        return Some(nm.join("unenv/lib/mock.cjs"));
    }
    let (pkg, sub) = if let Some(sub) = spec.strip_prefix("unenv/") {
        ("unenv", sub)
    } else if let Some(sub) = spec.strip_prefix("@cloudflare/unenv-preset/") {
        ("@cloudflare/unenv-preset", sub)
    } else {
        return None;
    };
    let p = nm.join(pkg).join("dist/runtime").join(format!("{sub}.mjs"));
    p.is_file().then_some(p)
}

/// Bumped whenever the on-disk layout or validity rules of the cache
/// change, so a tree written by an older `of` is never reused (the
/// content hash alone only covers the vendored bytes).
const CACHE_LAYOUT: u32 = 3;

/// Effective uid used to scope the cache directory to one user.
#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid(2) takes no arguments, cannot fail, and is safe
    // to call from any thread; it only reads the process uid.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn effective_uid() -> u32 {
    0
}

/// Directory holding `node_modules/{unenv,@cloudflare/unenv-preset,pathe}`
/// — the embedded runtime, written once per content hash (temp dir +
/// rename, so concurrent helpers never see a partial tree).
///
/// The base is scoped to the effective uid and created `0700`, so a
/// local user who shares `$TMPDIR` cannot plant a symlink or a tree in
/// the path we later trust.
pub fn vendor_root() -> Result<PathBuf, String> {
    let base = std::env::temp_dir().join(format!("openflare-{}", effective_uid()));
    materialize(&base).map_err(|e| format!("unenv cache: {e}"))
}

/// Creates `base` with mode `0700` when missing and verifies that it is
/// a real directory owned by the current user. A pre-existing symlink is
/// rejected instead of followed into attacker-chosen territory.
fn ensure_private_base(base: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(base) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        verify_private_dir(base, effective_uid())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(base)?;
        Ok(())
    }
}

#[cfg(unix)]
fn verify_private_dir(dir: &Path, uid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory owned by uid {uid}", dir.display()),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// True when `dir` is a real directory owned by the current user. Used
/// on the lock-free fast path so a planted symlink is never canonicalized
/// into the module root.
fn is_private_dir(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return false;
        }
    }
    true
}

/// True when `path` is a regular file (not a symlink) of `len` bytes,
/// owned by the current user on Unix.
fn is_private_file(path: &Path, len: u64) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != len {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return false;
        }
    }
    true
}

/// Ensures `base/of-unenv-v{layout}-{hash}` holds a complete copy of the
/// vendored files and returns its canonical path.
///
/// The tree lives under `$TMPDIR`, which the OS prunes behind our back
/// (macOS deletes files untouched for days but keeps the directories),
/// so an existing dir is only trusted when it is a real directory we
/// own, its stamp matches and every file is present with the right size.
/// Anything else is rebuilt: a fresh tree is extracted to a private temp
/// dir and renamed into place; a stale tree in the way is first renamed
/// aside, then deleted. Repairs run under an exclusive lock so racing
/// helpers never swap a tree out from under each other; the valid-cache
/// fast path is lock-free.
fn materialize(base: &Path) -> std::io::Result<PathBuf> {
    ensure_private_base(base)?;
    let name = format!("of-unenv-v{CACHE_LAYOUT}-{}", vendor::HASH);
    let dir = base.join(&name);
    // Canonical, so it compares equal to the ids rolldown's resolver
    // produces (macOS /var → /private/var).
    if is_complete(&dir) {
        return dir.canonicalize();
    }
    let lock = std::fs::File::create(base.join(format!(".{name}.lock")))?;
    lock.lock()?;
    // Another helper may have finished while we waited for the lock.
    if !is_complete(&dir) {
        let tmp = base.join(format!(".{name}-tmp-{}", unique()));
        let res = extract(&tmp).and_then(|()| install(&tmp, &dir, base, &name));
        let _ = std::fs::remove_dir_all(&tmp);
        res?;
    }
    drop(lock);
    dir.canonicalize()
}

/// Stamp file, written last: its content names the hash it vouches for.
const STAMP: &str = ".complete";

fn is_complete(dir: &Path) -> bool {
    if !is_private_dir(dir) {
        return false;
    }
    let stamp = dir.join(STAMP);
    let stamp_ok = is_private_file(&stamp, vendor::HASH.len() as u64)
        && std::fs::read(&stamp).is_ok_and(|s| s == vendor::HASH.as_bytes());
    stamp_ok
        && vendor::FILES.iter().all(|(rel, bytes)| {
            is_private_file(&dir.join("node_modules").join(rel), bytes.len() as u64)
        })
}

fn extract(tmp: &Path) -> std::io::Result<()> {
    let _ = std::fs::remove_dir_all(tmp);
    for (rel, bytes) in vendor::FILES {
        let p = tmp.join("node_modules").join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, bytes)?;
    }
    std::fs::write(tmp.join(STAMP), vendor::HASH)
}

/// Renames the freshly extracted `tmp` onto `dir`, moving an existing
/// (incomplete, pruned or untrusted) `dir` aside first. Caller holds the
/// lock.
fn install(tmp: &Path, dir: &Path, base: &Path, name: &str) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        let aside = base.join(format!(".{name}-stale-{}", unique()));
        std::fs::rename(dir, &aside)?;
        // `remove_dir_all` refuses a symlink; unlink it instead so a
        // planted link never survives in the private base.
        let _ = if meta.is_dir() {
            std::fs::remove_dir_all(&aside)
        } else {
            std::fs::remove_file(&aside)
        };
    }
    std::fs::rename(tmp, dir)
}

/// Per-call suffix for scratch dirs: pid + clock, so neither two
/// processes nor two calls in one process collide.
fn unique() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(f: &[&str]) -> Vec<String> {
        f.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn env_follows_compat_date() {
        let old = cloudflare_env("2025-09-01", &flags(&["nodejs_compat"]));
        assert_eq!(old.lookup("node:fs"), Some(&Alias::Module("unenv/node/fs".into())));
        assert_eq!(old.lookup("fs/promises"), Some(&Alias::Module("unenv/node/fs/promises".into())));
        assert_eq!(old.lookup("http"), Some(&Alias::Native));
        assert_eq!(old.lookup("crypto"), Some(&Alias::Native));
        assert_eq!(
            old.lookup("node:process"),
            Some(&Alias::Module("@cloudflare/unenv-preset/node/process".into()))
        );
        let globals: Vec<_> = old.inject.iter().map(|i| i.global.as_str()).collect();
        assert_eq!(globals, ["console", "process"]);
        assert_eq!(old.polyfill, ["@cloudflare/unenv-preset/polyfill/performance"]);

        let new = cloudflare_env("2026-11-01", &flags(&["nodejs_compat"]));
        for m in ["fs", "node:inspector", "process", "perf_hooks", "console"] {
            assert_eq!(new.lookup(m), Some(&Alias::Native), "{m}");
        }
        assert!(new.inject.is_empty());
        assert!(new.polyfill.is_empty());

        let flagged = cloudflare_env("2025-09-01", &flags(&["enable_nodejs_fs_module"]));
        assert_eq!(flagged.lookup("fs"), Some(&Alias::Native));
        let disabled = cloudflare_env("2026-11-01", &flags(&["disable_nodejs_fs_module"]));
        assert_eq!(disabled.lookup("fs"), Some(&Alias::Module("unenv/node/fs".into())));
    }

    #[test]
    fn nodejs_compat_modes() {
        assert_eq!(nodejs_compat("2025-09-01", &flags(&["nodejs_compat"])), (true, true));
        assert_eq!(nodejs_compat("2024-09-01", &flags(&["nodejs_compat"])), (true, false));
        assert_eq!(nodejs_compat("2025-09-01", &[]), (false, false));
        assert_eq!(nodejs_compat("2026-09-01", &[]), (true, true));
        assert_eq!(nodejs_compat("", &flags(&["nodejs_compat"])), (true, false));
    }

    #[test]
    fn every_alias_target_is_vendored() {
        let root = vendor_root().unwrap();
        let env = cloudflare_env("2000-01-01", &flags(&["nodejs_compat"]));
        for (from, a) in &env.alias {
            if let Alias::Module(m) = a {
                assert!(module_file(&root, m).is_some(), "{from} -> {m}");
            }
        }
        for i in &env.inject {
            assert!(module_file(&root, &i.module).is_some(), "{}", i.module);
        }
        for p in &env.polyfill {
            assert!(module_file(&root, p).is_some(), "{p}");
        }
    }

    fn cache_dir(base: &Path) -> PathBuf {
        base.join(format!("of-unenv-v{CACHE_LAYOUT}-{}", vendor::HASH))
    }

    /// What macOS's `$TMPDIR` pruning leaves behind: the directory
    /// skeleton with every file (stamp included) deleted. Used to fail
    /// with `Directory not empty` on the final rename.
    #[test]
    fn rebuilds_over_pruned_skeleton() {
        let base = tempfile::tempdir().unwrap();
        let dir = cache_dir(base.path());
        for (rel, _) in vendor::FILES {
            let p = dir.join("node_modules").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        let root = materialize(base.path()).unwrap();
        assert!(is_complete(&root));
        assert!(module_file(&root, "unenv/node/fs").is_some());
        // No scratch dirs left behind (only the dir and its lock file).
        let leftovers: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains("-tmp-") || n.contains("-stale-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A stamp that survived while files were pruned (or a truncated
    /// file) is not trusted.
    #[test]
    fn rebuilds_when_files_missing_despite_stamp() {
        let base = tempfile::tempdir().unwrap();
        let root = materialize(base.path()).unwrap();
        let (rel, _) = vendor::FILES[0];
        std::fs::remove_file(root.join("node_modules").join(rel)).unwrap();
        let (rel2, _) = vendor::FILES[1];
        std::fs::write(root.join("node_modules").join(rel2), b"").unwrap();
        assert!(!is_complete(&root));
        let again = materialize(base.path()).unwrap();
        assert_eq!(again, root);
        assert!(is_complete(&again));
    }

    /// An existing complete tree is a hit: not rewritten.
    #[test]
    fn reuses_complete_cache() {
        let base = tempfile::tempdir().unwrap();
        let root = materialize(base.path()).unwrap();
        let marker = root.join("keep-me");
        std::fs::write(&marker, b"").unwrap();
        assert_eq!(materialize(base.path()).unwrap(), root);
        assert!(marker.exists());
    }

    /// The production base is uid-scoped and private, so another local
    /// user cannot create entries in it in the first place.
    #[cfg(unix)]
    #[test]
    fn vendor_base_is_uid_scoped_and_private() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = vendor_root().unwrap();
        let base = root.parent().unwrap();
        assert_eq!(
            base.file_name().unwrap().to_str().unwrap(),
            format!("openflare-{}", effective_uid())
        );
        let meta = std::fs::symlink_metadata(base).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.uid(), effective_uid());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    /// The shared-`$TMPDIR` attack: another local user plants a symlink
    /// at the deterministic cache path, pointing at a forged tree whose
    /// stamp and file sizes match the vendored set. The fast path must
    /// reject the link and rebuild instead of canonicalizing into the
    /// attacker's directory.
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_cache_dir() {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let attacker = tempfile::tempdir().unwrap();
        let forged = attacker.path().join("forged");
        std::fs::create_dir_all(&forged).unwrap();
        for (rel, bytes) in vendor::FILES {
            let p = forged.join("node_modules").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            // Same size, attacker-controlled content: only the type and
            // ownership checks can tell this tree from ours.
            std::fs::write(&p, vec![b'x'; bytes.len()]).unwrap();
        }
        std::fs::write(forged.join(STAMP), vendor::HASH).unwrap();
        assert!(is_complete(&forged));
        symlink(&forged, cache_dir(base.path())).unwrap();

        let root = materialize(base.path()).unwrap();
        let meta = std::fs::symlink_metadata(&root).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert_eq!(root, cache_dir(base.path()).canonicalize().unwrap());
        // The module the bundler would load is the vendored one, not the
        // attacker's same-size placeholder.
        let (rel, bytes) = vendor::FILES[0];
        assert_eq!(
            std::fs::read(root.join("node_modules").join(rel)).unwrap(),
            bytes
        );
        assert!(forged.is_dir(), "attacker target must be left untouched");
        assert!(!std::fs::symlink_metadata(cache_dir(base.path()))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// A planted symlink replacing the cache base itself is rejected and
    /// never followed, so nothing is written into the attacker's dir.
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_cache_base() {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let base = parent.path().join("openflare");
        symlink(target.path(), &base).unwrap();
        let err = materialize(&base).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(std::fs::read_dir(target.path()).unwrap().next().is_none());
    }

    /// A symlinked vendored file (or stamp) inside an otherwise complete
    /// tree invalidates it, even when the link target has the right size.
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_vendored_file() {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let root = materialize(base.path()).unwrap();
        let (rel, bytes) = vendor::FILES[0];
        let p = root.join("node_modules").join(rel);
        let forged = base.path().join("forged.mjs");
        std::fs::write(&forged, vec![b'x'; bytes.len()]).unwrap();
        std::fs::remove_file(&p).unwrap();
        symlink(&forged, &p).unwrap();
        assert!(!is_complete(&root));

        let again = materialize(base.path()).unwrap();
        assert_eq!(again, root);
        assert!(is_complete(&again));
        assert_eq!(std::fs::read(&p).unwrap(), bytes);
    }

    /// Many helpers racing on a pruned skeleton all succeed and all
    /// see a complete tree.
    #[test]
    fn concurrent_materialize() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cache_dir(base.path()).join("node_modules/unenv")).unwrap();
        let roots: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8).map(|_| s.spawn(|| materialize(base.path()).unwrap())).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &roots {
            assert_eq!(r, &roots[0]);
        }
        assert!(is_complete(&roots[0]));
    }
}
