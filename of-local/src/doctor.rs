//! `of doctor` — environment and service diagnostics.
//!
//! Each check returns `{id, status, detail, hint, docs}` with a
//! stable shape for `--json` consumers. Statuses mirror the
//! OpenOrange doctor contract: `ok` (healthy), `action` (works but
//! needs a decision/fix), `fail` (broken). Exit code rules live in
//! [`Report::ok`]: any `fail` fails; `--strict` also fails on
//! `action`.
//!
//! Checks are read-only — doctor never mutates root, keys, or state.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::LocalError;

/// One diagnostic result. Field order is the wire contract.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Ok,
    Action,
    Fail,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Action => "action",
            Status::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub id: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docs: Option<String>,
}

impl Check {
    fn ok(id: &str, detail: impl Into<String>) -> Self {
        Self::new(id, Status::Ok, detail)
    }
    fn action(id: &str, detail: impl Into<String>, hint: &str) -> Self {
        let mut c = Self::new(id, Status::Action, detail);
        c.hint = Some(hint.to_string());
        c
    }
    fn fail(id: &str, detail: impl Into<String>, hint: &str) -> Self {
        let mut c = Self::new(id, Status::Fail, detail);
        c.hint = Some(hint.to_string());
        c
    }
    fn new(id: &str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            status: status.as_str().to_string(),
            detail: detail.into(),
            hint: None,
            docs: None,
        }
    }
    fn docs(mut self, d: &str) -> Self {
        self.docs = Some(d.to_string());
        self
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub root: String,
    pub checks: Vec<Check>,
    /// true = no `fail` (and no `action` under --strict — folded in
    /// by the caller via [`Report::status_for`]).
    pub ok: bool,
}

impl Report {
    /// Exit-code rule: `fail` always fails; `action` fails only under
    /// --strict.
    pub fn passing(&self, strict: bool) -> bool {
        self.checks.iter().all(|c| match c.status.as_str() {
            "fail" => false,
            "action" => !strict,
            _ => true,
        })
    }
}

/// Run every check. `root` is the `--root` state dir (may not exist —
/// the checks report that); `project_dir` is the directory whose
/// wrangler/of config gets the unsupported-keys check.
pub fn run(root: &Path, project_dir: &Path) -> Report {
    run_with_env(root, project_dir, None)
}

/// [`run`] with a Wrangler named environment selected for the project
/// configuration check.
pub fn run_with_env(root: &Path, project_dir: &Path, env_name: Option<&str>) -> Report {
    let checks = vec![
        check_workerd(),
        check_runtime_pack(),
        check_root(root),
        check_keys(root),
        check_disk(root),
        check_environment(),
        check_ports(root),
        check_facade(root),
        check_service_mgmt(root),
        check_service_host(root),
        check_service_provider(root),
        check_service_sql(root),
        check_project_for_env(project_dir, env_name),
    ];
    Report {
        root: root.display().to_string(),
        ok: true, // recomputed by caller against `strict`
        checks,
    }
}

/// --- workerd: resolvable + pinned to deploy/docker/workerd.lock ---
///
/// Mirrors `of dev`: an explicit `OF_WORKERD` must match the pin; with
/// none set, a pinned platform is fine whether the binary is already on
/// PATH, already cached, or will be fetched on the first `of dev`.
/// Release builds: is the `of dev` runtime pack cached yet? Source
/// builds have no pack and are covered by the facade check.
fn check_runtime_pack() -> Check {
    use crate::runtime_pack as rp;
    let id = "runtime";
    let Some(pin) = rp::pinned() else {
        return Check::ok(
            id,
            "source build — uses sibling of-* binaries and repo facade/",
        );
    };
    match (rp::cached(&pin), rp::cache_dir(&pin)) {
        (Some(p), _) => Check::ok(id, format!("{} (cached for {})", p.dir.display(), pin.tag)),
        (None, Some(d)) => Check::ok(
            id,
            format!(
                "{} runtime ({}) will be downloaded on first `of dev` → {}",
                pin.tag,
                pin.platform,
                d.display()
            ),
        ),
        (None, None) => Check::action(id, "no cache directory (HOME unset)", "set OF_CACHE_DIR"),
    }
}

fn check_workerd() -> Check {
    use crate::dev::PinStatus;
    use crate::workerd_fetch as wf;
    let id = "workerd";
    let explicit = std::env::var_os("OF_WORKERD")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let pin = match wf::pinned_for_host(crate::dev::WORKERD_LOCK) {
        Ok(p) => p,
        Err(e) => return Check::fail(id, format!("{e}"), "rebuild `of` from a valid checkout"),
    };
    if explicit.is_none() {
        if let Some(pin) = &pin {
            if let Some(local) = crate::dev::locate("workerd", "OF_WORKERD") {
                if wf::matches_pin(&local, pin) {
                    return Check::ok(id, format!("{} (pinned {})", local.display(), pin.version));
                }
            }
            return match wf::cached_path(pin) {
                Some(c) if wf::matches_pin(&c, pin) => Check::ok(
                    id,
                    format!("{} (pinned {}, cached)", c.display(), pin.version),
                ),
                Some(c) => Check::ok(
                    id,
                    format!(
                        "pinned {} ({}) will be downloaded on first `of dev` → {}",
                        pin.version,
                        pin.platform,
                        c.display()
                    ),
                ),
                None => Check::action(
                    id,
                    "no cache directory (HOME unset)",
                    "set OF_CACHE_DIR, or pass --workerd to dev/serve",
                ),
            };
        }
    }
    let path = explicit.or_else(|| crate::dev::locate("workerd", "OF_WORKERD"));
    let Some(path) = path else {
        return Check::action(
            id,
            "workerd.lock pins no workerd for this platform and none is on PATH",
            "install workerd and pass --allow-unpinned-workerd to dev, or use --stub \
             (of-stub-workerd) for local development",
        )
        .docs("deploy/standalone/README.md");
    };
    if !path.is_file() {
        return Check::fail(
            id,
            format!("{} missing", path.display()),
            "point OF_WORKERD at a real binary, or unset it to use the pinned download",
        );
    }
    // `--version` distinguishes a real workerd from the dev stub —
    // same probe `of dev` uses.
    let ver = std::process::Command::new(&path).arg("--version").output();
    let Ok(out) = ver else {
        return Check::fail(
            id,
            format!("{} is not executable", path.display()),
            "check the file mode or replace the binary",
        );
    };
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if text.contains("of-stub-workerd") {
        return Check::ok(id, format!("{} (of-stub-workerd)", path.display()));
    }
    match crate::dev::workerd_pin_status(&path) {
        Ok(PinStatus::Pinned) => Check::ok(id, format!("{} (pinned)", path.display())),
        Ok(PinStatus::NoPin) => Check::action(
            id,
            format!("{} — no pinned digest for this platform", path.display()),
            "the binary runs but is unverified; pin coverage lives in deploy/docker/workerd.lock",
        )
        .docs("deploy/standalone/README.md"),
        Ok(PinStatus::Mismatch { expected }) => Check::fail(
            id,
            format!(
                "{} does not match workerd.lock ({expected})",
                path.display()
            ),
            "unset OF_WORKERD so `of dev` fetches the pinned workerd",
        ),
        Err(e) => Check::fail(id, format!("digest check failed: {e}"), "check the file"),
    }
}

/// --- root: exists + 0700 + owned ---
fn check_root(root: &Path) -> Check {
    let id = "root";
    if !root.is_dir() {
        return Check::fail(
            id,
            format!("{} does not exist", root.display()),
            "run `of init --root <dir> --cell <id> --tenant <id>`",
        )
        .docs("deploy/standalone/README.md");
    }
    match of_securefs::validate_secure_dir(root) {
        Ok(()) => Check::ok(id, format!("{} (0700, owned)", root.display())),
        Err(e) => Check::fail(
            id,
            format!("{}: {e}", root.display()),
            "chmod 0700 the root and keep it owned by this user",
        ),
    }
}

/// --- keys: signing seed + mgmt token load under mode rules ---
fn check_keys(root: &Path) -> Check {
    let id = "keys";
    if !root.is_dir() {
        return Check::action(id, "root missing — nothing to check", "run of init first");
    }
    let mut bad: Vec<String> = Vec::new();
    if let Err(e) = crate::keys::load_signing_seed(root) {
        bad.push(format!("signing.seed ({e})"));
    }
    if let Err(e) = crate::keys::load_mgmt_token(root) {
        bad.push(format!("mgmt/token ({e})"));
    }
    if bad.is_empty() {
        Check::ok(id, "signing.seed + mgmt token (0600, owned)")
    } else {
        Check::fail(
            id,
            format!("unusable key material: {}", bad.join(", ")),
            "key files must be 0600 and owned by this user — re-init or restore permissions",
        )
    }
}

/// --- disk: free space on the root filesystem ---
fn check_disk(root: &Path) -> Check {
    let id = "disk";
    let target = if root.is_dir() {
        root.to_path_buf()
    } else {
        // `Path::parent` of a bare name is `""` — statvfs would fail
        // on the empty string, so fall back to ".".
        root.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let path = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).unwrap_or_default();
    // SAFETY: statvfs is plain old data; an all-zero value is a valid initializer.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: path is a valid NUL-terminated CString and the out-pointer is a live, correctly sized statvfs.
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Check::fail(id, "statvfs failed", "check the root filesystem");
    }
    let free = stat.f_bavail as u128 * stat.f_frsize as u128;
    let free_mb = free / (1024 * 1024);
    if free_mb < 64 {
        Check::fail(
            id,
            format!("{free_mb} MiB free on {}", target.display()),
            "free disk space — the object store and queue/do state grow",
        )
    } else if free_mb < 512 {
        Check::action(
            id,
            format!("{free_mb} MiB free on {}", target.display()),
            "below 512 MiB — clean objects or grow the volume",
        )
    } else {
        Check::ok(id, format!("{free_mb} MiB free"))
    }
}

/// --- environment: container vs host (informational) ---
fn check_environment() -> Check {
    let id = "environment";
    let in_container = Path::new("/.dockerenv").exists()
        || std::fs::read_to_string("/proc/1/cgroup")
            .map(|c| c.contains("docker") || c.contains("kubepods") || c.contains("containerd"))
            .unwrap_or(false);
    let detail = if in_container {
        "running inside a container"
    } else {
        "running on the host"
    };
    Check::ok(
        id,
        format!(
            "{detail} ({} {})",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    )
}

/// Minimal `key = "value"` line lookup in a toml-ish config file —
/// same convention as `logtail::control_listen_addr`.
fn toml_value(path: &Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(key) {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// GET <addr>/healthz over plain TCP → the status code (0 = connect
/// or protocol failure).
fn tcp_healthz(addr: &str) -> u16 {
    let sock: std::net::SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(_) => return 0,
    };
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&sock, std::time::Duration::from_secs(2))
    else {
        return 0;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let req = format!("GET /healthz HTTP/1.0\r\nhost: {addr}\r\n\r\n");
    if s.write_all(req.as_bytes()).is_err() {
        return 0;
    }
    let mut buf = vec![0u8; 4096];
    let n = match s.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return 0,
    };
    String::from_utf8_lossy(&buf[..n])
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// GET /healthz on the mgmt unix socket.
fn unix_healthz(sock: &Path) -> u16 {
    use std::os::unix::net::UnixStream;
    let Ok(mut s) = UnixStream::connect(sock) else {
        return 0;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    if s.write_all(b"GET /healthz HTTP/1.0\r\nhost: of\r\n\r\n")
        .is_err()
    {
        return 0;
    }
    let mut buf = vec![0u8; 4096];
    let n = match s.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return 0,
    };
    String::from_utf8_lossy(&buf[..n])
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// One listener line → check entry. `free` = bindable right now.
fn port_entry(name: &str, addr: &str) -> Option<Check> {
    let sa: std::net::SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(_) => {
            return Some(Check::fail(
                "ports",
                format!("{name} = {addr} — not a socket address"),
                "fix the config entry",
            ))
        }
    };
    match std::net::TcpListener::bind(sa) {
        Ok(_) => Some(Check::ok("ports", format!("{name} {addr} available"))),
        Err(_) => {
            // Busy — is it OUR stack answering /healthz, or a stranger?
            if tcp_healthz(addr) == 200 {
                Some(Check::ok(
                    "ports",
                    format!("{name} {addr} serving a live listener"),
                ))
            } else {
                Some(Check::action(
                    "ports",
                    format!("{name} {addr} is in use"),
                    "stop the process holding it or change the listen addr",
                ))
            }
        }
    }
}

/// --- ports: every configured listener is free-or-ours ---
fn check_ports(root: &Path) -> Check {
    let id = "ports";
    let cfg = root.join("config");
    if !cfg.is_dir() {
        return Check::action(id, "no config dir — nothing to check", "run of init first");
    }
    let mut seen: Vec<String> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    for (file, keys) in [
        (
            "of-host.toml",
            &["listen", "controlListen", "metricsListen"][..],
        ),
        ("of-provider.toml", &["metricsListen"][..]),
        ("of-sql.toml", &["listenTcp", "metricsListen"][..]),
    ] {
        let p = cfg.join(file);
        if !p.is_file() {
            continue;
        }
        for k in keys {
            let Some(addr) = toml_value(&p, k) else {
                continue;
            };
            // Only real ip:port listeners are probed — unix dirs and
            // placeholders are out of scope.
            if addr.parse::<std::net::SocketAddr>().is_err() {
                continue;
            }
            match port_entry(&format!("{file}:{k}"), &addr) {
                Some(c) if c.status == "ok" => seen.push(format!("{k} {addr}")),
                Some(c) => {
                    problems.push(format!("{file} {k} {addr}: {}", c.detail));
                    seen.push(c.detail);
                }
                None => {}
            }
        }
    }
    if problems.is_empty() {
        if seen.is_empty() {
            Check::ok(id, "no listeners configured")
        } else {
            Check::ok(id, format!("{} listeners checked", seen.len()))
        }
    } else {
        Check::action(
            id,
            format!("{} busy/conflict: {}", problems.len(), problems.join("; ")),
            "stop the processes holding the ports or change the listen addrs",
        )
    }
}

/// --- facade: seeded manifest parses + dist digests + objects ---
fn check_facade(root: &Path) -> Check {
    let id = "facade";
    let manifest_path = crate::layout::facade_manifest_path(root);
    if !manifest_path.is_file() {
        return Check::ok(id, "no facade manifest seeded (optional)");
    }
    let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
        return Check::fail(id, "manifest unreadable", "re-run of init --facade-dist");
    };
    let Ok(manifest) = of_config::parse_facade_manifest(&raw) else {
        return Check::fail(
            id,
            "manifest fails to parse",
            "re-run of init --facade-dist",
        );
    };
    let wire: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Check::fail(id, "manifest is not json", "re-run of init"),
    };
    let dist_root = manifest_path.parent().unwrap_or(root).join("dist");
    let mut checked = 0usize;
    for worker in &manifest.system_workers {
        let Some(w) = wire["workers"][&worker.service_name].as_object() else {
            return Check::fail(id, "manifest worker missing from wire form", "re-init");
        };
        let Some(modules) = w["modules"].as_array() else {
            return Check::fail(id, "manifest modules missing", "re-init");
        };
        for m in modules {
            let Some(name) = m["name"].as_str() else {
                continue;
            };
            let Some(declared) = m["sha256"].as_str() else {
                continue;
            };
            let rel = Path::new(name);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Check::fail(id, format!("module path unsafe: {name}"), "re-init");
            }
            let path = dist_root.join(rel);
            let Ok(bytes) = std::fs::read(&path) else {
                return Check::fail(
                    id,
                    format!("module missing: {name}"),
                    "restore facade/dist or re-init",
                );
            };
            use sha2::Digest as _;
            if hex::encode(sha2::Sha256::digest(&bytes)) != declared {
                return Check::fail(
                    id,
                    format!("module digest mismatch: {name}"),
                    "facade dist was modified — re-init from a clean dist",
                );
            }
            checked += 1;
        }
    }
    // `diskServices` payload trees must exist next to the manifest —
    // the host canonicalises the facade-relative path at render-params
    // time and a missing dir fails every tenant render.
    for disk in &manifest.disk_services {
        if !manifest_path
            .parent()
            .unwrap_or(root)
            .join(&disk.path)
            .is_dir()
        {
            return Check::fail(
                id,
                format!("diskServices payload missing: {}", disk.path),
                "restore the payload dir or re-init",
            );
        }
    }
    Check::ok(
        id,
        format!("manifest ok — {checked} system modules verified"),
    )
}

/// Shared service-check mapping: reachable 200 → ok; refused/timeout
/// → action (not running); anything else → fail.
fn service_check(id: &str, what: &str, status: u16, not_running_hint: &str) -> Check {
    match status {
        200 => Check::ok(id, format!("{what} healthy")),
        0 => Check::action(id, format!("{what} not reachable"), not_running_hint),
        s => Check::fail(
            id,
            format!("{what} answered {s}"),
            "the process is up but unhealthy — check its logs",
        ),
    }
}

fn check_service_mgmt(root: &Path) -> Check {
    if !root.is_dir() {
        return Check::action("service.mgmt", "root missing", "run of init first");
    }
    // Validate a relocated runtime base before dialling it: its
    // deterministic name in the shared /tmp can be squatted by
    // another local user, whose planted listener must not be able
    // to forge a healthy /healthz here (#599). A missing base is
    // the ordinary "serve is down" case; a present-but-unvalidated
    // one is a failure the operator must look at.
    let sock = match crate::mgmt::socket_path_checked(root) {
        Ok(sock) => sock,
        Err(LocalError::Op("socket runtime dir missing", _)) => {
            return Check::action(
                "service.mgmt",
                "mgmt socket not reachable",
                "start the control plane: of serve --root <dir>",
            );
        }
        Err(e) => {
            return Check::fail(
                "service.mgmt",
                format!("mgmt socket runtime dir untrusted: {e}"),
                "another local user may occupy the runtime socket dir -- do not \
                 trust it; report it, and restart `of serve` for this root",
            );
        }
    };
    service_check(
        "service.mgmt",
        "mgmt socket /healthz",
        unix_healthz(&sock),
        "start the control plane: of serve --root <dir>",
    )
}

fn check_service_host(root: &Path) -> Check {
    let id = "service.host";
    let cfg = root.join("config/of-host.toml");
    if !cfg.is_file() {
        return Check::action(id, "no of-host.toml", "run of init first");
    }
    let Some(addr) = toml_value(&cfg, "controlListen") else {
        return Check::action(
            id,
            "of-host.toml has no controlListen",
            "set controlListen so health probes and the log tail work",
        );
    };
    service_check(
        id,
        "of-host control /healthz",
        tcp_healthz(&addr),
        "of-host is not running (of serve --root <dir>)",
    )
}

fn check_service_provider(root: &Path) -> Check {
    let id = "service.provider";
    let cfg = root.join("config/of-provider.toml");
    if !cfg.is_file() {
        return Check::action(id, "no of-provider.toml", "run of init first");
    }
    let Some(addr) = toml_value(&cfg, "metricsListen") else {
        return Check::action(
            id,
            "of-provider.toml has no metricsListen",
            "set metricsListen so the provider health probe works",
        );
    };
    service_check(
        id,
        "of-provider /healthz",
        tcp_healthz(&addr),
        "of-provider is not running",
    )
}

fn check_service_sql(root: &Path) -> Check {
    let id = "service.sql";
    let cfg = root.join("config/of-sql.toml");
    if !cfg.is_file() {
        // SQL is optional in standalone — absence is not a problem.
        return Check::ok(id, "of-sql not configured (optional)");
    }
    let Some(addr) = toml_value(&cfg, "metricsListen") else {
        return Check::action(
            id,
            "of-sql.toml has no metricsListen",
            "set metricsListen so the sql health probe works",
        );
    };
    service_check(
        id,
        "of-sql /healthz",
        tcp_healthz(&addr),
        "of-sql is not running",
    )
}

/// --- project: wrangler/of config loads; unsupported keys surface ---
fn check_project_for_env(dir: &Path, env_name: Option<&str>) -> Check {
    let id = "project";
    let has_cfg = crate::project_cfg::has_worker_config(dir);
    if !has_cfg {
        return Check::ok(id, format!("no project config in {}", dir.display()));
    }
    match crate::project_cfg::load_worker_meta_for_env(dir, env_name) {
        Ok((meta, src)) => Check::ok(
            id,
            format!("{} loads — worker '{}' ({src:?})", dir.display(), meta.name),
        ),
        Err(LocalError::WorkerOwned(msg)) | Err(LocalError::Op(_, msg)) => {
            classify_project_err(&msg)
        }
        Err(e) => classify_project_err(&e.to_string()),
    }
}

/// Config error → status: "not supported" (and programmatic configs)
/// are actionable edits, not runtime failures; unreadable files are
/// hard failures.
fn classify_project_err(msg: &str) -> Check {
    let id = "project";
    if msg.contains("OF_CONFIG_LOADER_TIMEOUT") {
        Check::fail(
            id,
            format!("config evaluation timed out: {msg}"),
            "raise OF_CF_CONFIG_LOADER_TIMEOUT_MS or simplify cloudflare.config.ts",
        )
    } else if msg.contains("OF_CONFIG_LOADER_FAILED") {
        Check::action(
            id,
            format!("cloudflare.config loader unavailable: {msg}"),
            "install Node.js >= 22.15 and @cloudflare/config in the project, or set OF_CF_CONFIG_LOADER",
        )
        .docs("deploy/standalone/README.md")
    } else if msg.contains("not supported by the OF runtime") || msg.contains("programmatic config")
    {
        Check::action(
            id,
            format!("config issue: {msg}"),
            "edit the wrangler/of config — the key is unsupported in standalone",
        )
        .docs("deploy/standalone/README.md")
    } else if msg.contains("cannot read config file") {
        Check::fail(
            id,
            format!("config unreadable: {msg}"),
            "fix file permissions",
        )
    } else {
        Check::fail(
            id,
            format!("config invalid: {msg}"),
            "fix the config — deploy would reject it",
        )
    }
}

/// Control-plane diagnostics: inspect the selected profile, the plane's
/// reachability, and the credential (the same identity probe `of whoami`
/// uses). The report keeps the stable `{root, checks[]}` wire shape; here
/// `root` names the profile config file whose selected profile was checked.
pub async fn run_control_plane(config_path: &Path, explicit_profile: Option<&str>) -> Report {
    let (profile_check, profile) = match check_plane_profile(config_path, explicit_profile) {
        Ok((check, _name, profile)) => (check, profile),
        Err(check) => {
            return Report {
                root: config_path.display().to_string(),
                ok: true,
                checks: vec![check],
            };
        }
    };
    let mut checks = vec![profile_check];
    checks.extend(check_plane_and_credential(&profile).await);
    Report {
        root: config_path.display().to_string(),
        ok: true,
        checks,
    }
}

fn check_plane_profile(
    config_path: &Path,
    explicit_profile: Option<&str>,
) -> Result<(Check, String, crate::plane::PlaneProfile), Check> {
    let id = "profile";
    if !config_path.exists() {
        return Err(Check::action(
            id,
            "not signed in — no control-plane profile configured",
            &crate::plane::sign_in_hint(),
        ));
    }
    let cfg = crate::plane::load_config(config_path).map_err(|e| {
        Check::fail(
            id,
            crate::terminal_text::sanitize_terminal_text(&e),
            "fix the profile config file permissions or contents, or re-run `of login`",
        )
    })?;
    if cfg.profiles.is_empty() {
        return Err(Check::action(
            id,
            "not signed in — no control-plane profile configured",
            &crate::plane::sign_in_hint(),
        ));
    }
    let (name, profile) = crate::plane::resolve_profile(&cfg, explicit_profile).map_err(|e| {
        Check::fail(
            id,
            crate::terminal_text::sanitize_terminal_text(&e),
            "choose an existing profile with `of profiles`, or run `of login`",
        )
    })?;
    Ok((
        Check::ok(
            id,
            format!(
                "profile '{name}' ({}); credential file {} mode 0600",
                profile.url,
                config_path.display()
            ),
        ),
        name,
        profile.clone(),
    ))
}

async fn check_plane_and_credential(profile: &crate::plane::PlaneProfile) -> Vec<Check> {
    use crate::plane::PlaneClient;
    let client = match PlaneClient::new(profile) {
        Ok(client) => client,
        Err(e) => {
            return vec![
                Check::fail(
                    "plane",
                    format!(
                        "cannot initialize the plane client: {}",
                        crate::terminal_text::sanitize_terminal_text(&e)
                    ),
                    "fix the profile URL/token or run `of login` again",
                ),
                Check::action(
                    "credential",
                    "profile invalid — credential not checked",
                    "fix the profile or run `of login` again",
                ),
            ];
        }
    };
    let reachability = client.get_raw("/healthz").await;
    let plane_check = match reachability {
        Err(e) => {
            let detail = crate::terminal_text::sanitize_terminal_text(
                &crate::cli::plane::plane_unreachable_message(&profile.url, e),
            );
            let credential_check = Check::action(
                "credential",
                "plane unreachable — credential not checked",
                "start the plane and re-run `of doctor`",
            );
            return vec![
                Check::action(
                    "plane",
                    detail,
                    "start the plane or fix the profile URL with `of login`",
                ),
                credential_check,
            ];
        }
        Ok((200, _, _)) => Check::ok("plane", format!("{} healthy (HTTP 200)", profile.url)),
        Ok((status, _, _)) => Check::fail(
            "plane",
            format!("{} answered HTTP {status}", profile.url),
            "the plane is reachable but unhealthy — check its logs",
        ),
    };
    let credential_check = check_plane_credential(&client, profile).await;
    vec![plane_check, credential_check]
}

async fn check_plane_credential(
    client: &crate::plane::PlaneClient,
    profile: &crate::plane::PlaneProfile,
) -> Check {
    use crate::plane::{credential_kind, probe_identity, IdentityOutcome};
    let id = "credential";
    let probe = match probe_identity(client).await {
        Ok(outcome) => outcome,
        Err(e) => {
            let detail = crate::cli::plane::plane_unreachable_message(&profile.url, e);
            return Check::action(
                id,
                format!(
                    "could not verify the credential: {}",
                    crate::terminal_text::sanitize_terminal_text(&detail)
                ),
                "check connectivity and re-run `of doctor` or `of whoami`",
            );
        }
    };
    let kind = credential_kind(&probe, &profile.token);
    match &probe {
        IdentityOutcome::Identity(report) => Check::ok(
            id,
            format!(
                "credential valid — identity '{}' (kind {kind})",
                crate::terminal_text::sanitize_terminal_text(&report.login)
            ),
        ),
        IdentityOutcome::ScopeDenied => Check::ok(
            id,
            format!(
                "credential valid — introspection denied for this credential scope (kind {kind})"
            ),
        ),
        IdentityOutcome::Invalid => Check::fail(
            id,
            format!("credential rejected by plane {} (HTTP 401)", profile.url),
            crate::cli::plane::INVALID_CREDENTIAL_HINT,
        ),
        IdentityOutcome::Unavailable => {
            // Match `of whoami`: older planes without introspection fall
            // back to the cells listing as the validity witness.
            let cells = client.get_raw("/api/v1/cells").await;
            match cells {
                Ok((200, _, _)) => Check::ok(
                    id,
                    format!("credential valid — plane has no introspection endpoint (kind {kind})"),
                ),
                Ok((401, _, _)) => Check::fail(
                    id,
                    format!("credential rejected by plane {} (HTTP 401)", profile.url),
                    crate::cli::plane::INVALID_CREDENTIAL_HINT,
                ),
                Ok((status, _, _)) => Check::action(
                    id,
                    format!(
                        "could not verify the credential: no introspection endpoint and the cells listing answered HTTP {status}"
                    ),
                    "run `of whoami` to inspect the plane response",
                ),
                Err(e) => {
                    let detail = crate::cli::plane::plane_unreachable_message(&profile.url, e);
                    Check::action(
                        id,
                        format!(
                            "could not verify the credential: {}",
                            crate::terminal_text::sanitize_terminal_text(&detail)
                        ),
                        "check connectivity and re-run `of doctor` or `of whoami`",
                    )
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_passing_rules() {
        let mut r = Report {
            root: "x".into(),
            ok: true,
            checks: vec![Check::ok("a", "fine"), Check::action("b", "meh", "do it")],
        };
        assert!(r.passing(false));
        assert!(!r.passing(true));
        r.checks.push(Check::fail("c", "broken", "fix"));
        assert!(!r.passing(false));
        assert!(!r.passing(true));
    }

    #[test]
    fn root_check_flags_missing_and_bad_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // tempfile's mode is umask-dependent — pin the invariant we
        // are actually testing rather than the platform default.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing = dir.path().join("nope");
        assert_eq!(check_root(&missing).status, "fail");
        let ok = check_root(dir.path());
        assert_eq!(ok.status, "ok", "{ok:?}");
        // Loosen it → fail.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_root(dir.path()).status, "fail");
    }

    #[test]
    fn toml_value_finds_quoted_addr() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(&p, "listen = \"127.0.0.1:8080\" # trailing comment\n").unwrap();
        assert_eq!(toml_value(&p, "listen"), Some("127.0.0.1:8080".to_string()));
        assert_eq!(toml_value(&p, "metricsListen"), None);
    }

    #[test]
    fn port_entry_reports_free_busy_and_live() {
        // Free port → available. Releasing an ephemeral port and probing it
        // again races with every other test binding 127.0.0.1:0 in parallel,
        // so a single probe can land on a port another test just took. Retry
        // with a fresh port; a genuine regression fails every attempt.
        let free_ok = (0..20).any(|_| {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = free.local_addr().unwrap().to_string();
            drop(free);
            port_entry("x", &addr).unwrap().status == "ok"
        });
        assert!(free_ok, "a released port never reported as available");
        // Busy without /healthz → action.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = held.local_addr().unwrap().to_string();
        let c = port_entry("x", &busy).unwrap();
        assert_eq!(c.status, "action");
    }

    #[test]
    fn project_check_no_config_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(check_project_for_env(dir.path(), None).status, "ok");
    }

    #[test]
    fn project_check_selects_named_wrangler_environment() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("wrangler.json"),
            r#"{"name":"x","main":"index.js","compatibility_date":"2025-01-01",
               "env":{"staging":{"vars":{"MODE":"staging"}}}}"#,
        )
        .unwrap();
        let check = check_project_for_env(dir.path(), Some("staging"));
        assert_eq!(check.status, "ok", "{check:?}");
        assert!(check.detail.contains("worker 'x'"));
    }

    #[test]
    fn project_check_unsupported_is_action_invalid_is_fail() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("wrangler.toml"),
            "name = \"x\"\nmain = \"index.js\"\ncompatibility_date = \"2024-09-25\"\nobservability_unknown = true\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("index.js"), "export default {}\n").unwrap();
        let c = check_project_for_env(dir.path(), None);
        assert_eq!(c.status, "action", "unsupported key → action, got {c:?}");
        std::fs::write(dir.path().join("wrangler.toml"), "not = [valid\n").unwrap();
        let c = check_project_for_env(dir.path(), None);
        assert_eq!(c.status, "fail", "broken toml → fail, got {c:?}");
    }

    /// #599 regression: a squatted relocated runtime base (loose
    /// mode, no marker) must fail the mgmt check instead of being
    /// dialled and believed; an absent base stays the ordinary
    /// "not running" action.
    #[test]
    fn mgmt_check_refuses_unvalidated_relocated_base() {
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("of599doc") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let base = crate::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        // Absent base (serve never ran): action, not a failure.
        let check = check_service_mgmt(&root);
        assert_eq!(check.status, "action", "{check:?}");
        // Squatted base with a loose mode: fail, and the detail
        // names the untrusted runtime dir rather than a health
        // answer from whatever is planted there.
        std::fs::create_dir_all(base.join("m")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let check = check_service_mgmt(&root);
        assert_eq!(check.status, "fail", "{check:?}");
        assert!(check.detail.contains("untrusted"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn service_check_maps_statuses() {
        assert_eq!(service_check("s", "x", 200, "h").status, "ok");
        assert_eq!(service_check("s", "x", 0, "h").status, "action");
        assert_eq!(service_check("s", "x", 500, "h").status, "fail");
    }

    #[test]
    fn environment_is_informational_ok() {
        assert_eq!(check_environment().status, "ok");
    }

    /// The `--json` wire shape is a stable contract for tooling —
    /// field names, order, and the ok/status vocabulary must not
    /// drift silently.
    #[test]
    fn json_report_shape_is_stable() {
        let report = Report {
            root: "/r".into(),
            ok: false,
            checks: vec![
                Check::ok("workerd", "present"),
                Check::action("disk", "low", "free space"),
                Check::fail("keys", "bad mode", "chmod 0600").docs("deploy/standalone/README.md"),
            ],
        };
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["root"], "/r");
        assert_eq!(v["ok"], false);
        let arr = v["checks"].as_array().unwrap();
        assert_eq!(arr.len(), 3);
        let obj = arr[0].as_object().unwrap();
        // Exact key set — a new field must be a conscious wire change.
        let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, vec!["detail", "id", "status"]);
        assert_eq!(arr[0]["status"], "ok");
        assert_eq!(arr[1]["status"], "action");
        assert_eq!(arr[2]["status"], "fail");
        assert_eq!(arr[1]["hint"], "free space");
        assert_eq!(arr[2]["docs"], "deploy/standalone/README.md");
        // CamelCase naming on the report itself.
        assert!(v.as_object().unwrap().contains_key("checks"));
    }

    /// Every check id the command can emit — guards against silent
    /// id drift (JSON consumers key off these).
    #[test]
    fn check_ids_cover_the_spec() {
        let dir = tempfile::tempdir().unwrap();
        let r = run(&dir.path().join("missing-root"), dir.path());
        let ids: Vec<&str> = r.checks.iter().map(|c| c.id.as_str()).collect();
        for want in [
            "workerd",
            "root",
            "keys",
            "disk",
            "environment",
            "ports",
            "facade",
            "service.mgmt",
            "service.host",
            "service.provider",
            "service.sql",
            "project",
        ] {
            assert!(ids.contains(&want), "missing check {want} in {ids:?}");
        }
    }
}
