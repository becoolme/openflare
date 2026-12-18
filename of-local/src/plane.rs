//! Control-plane profiles and the small REST client used by `of`.
//!
//! The profile store deliberately mirrors the local-management token
//! rules: credentials live in one owner-only file under a 0700 config
//! directory, writes are atomic, and plaintext HTTP is accepted only
//! for loopback targets (the local all-in-one case). Remote targets
//! must use HTTPS or an SSH/TLS tunnel exposed on loopback.

use crate::project_cfg::valid_email;
use crate::terminal_text::sanitize_terminal_text;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const PROFILE_ENV: &str = "OF_PROFILE";
pub const CONFIG_HOME_ENV: &str = "OF_CONFIG_HOME";
/// Plane API address of the local all-in-one stack. Login uses this as its
/// default; first-run errors name it explicitly so the target is never a
/// surprise.
pub const LOCAL_ALL_IN_ONE_PLANE_URL: &str = "http://127.0.0.1:8787";

/// Sign-in guidance for a machine with no usable control-plane profile.
pub fn sign_in_hint() -> String {
    format!(
        "run `of login --site {LOCAL_ALL_IN_ONE_PLANE_URL}` for the local all-in-one plane, or `of login --site <plane-api>` for another plane"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlaneProfile {
    pub url: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlaneConfig {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, PlaneProfile>,
}

impl Default for PlaneConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            current_profile: None,
            profiles: BTreeMap::new(),
        }
    }
}

pub fn validate_profile_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphanumeric() || (i > 0 && matches!(b, b'.' | b'_' | b'-')));
    if ok {
        Ok(())
    } else {
        Err("profile name must be 1-63 chars: ASCII alphanumeric, then . _ -".into())
    }
}

pub fn validate_token(token: &str) -> Result<(), String> {
    if !(32..=256).contains(&token.len()) {
        return Err("plane token must be 32-256 characters".into());
    }
    if !token.bytes().all(|b| (33..=126).contains(&b)) {
        return Err("plane token must be printable ASCII without whitespace".into());
    }
    Ok(())
}

/// Whether a URL host names loopback: `localhost` or a `*.localhost`
/// name, or a loopback IP literal (IPv4 or IPv6).
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
        || host
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Whether a plane URL targets a loopback host. Loopback plane traffic
/// must go direct, never through a proxy (see `plane_http_builder`).
pub fn plane_url_is_loopback(raw: &str) -> bool {
    reqwest::Url::parse(raw)
        .map(|url| url.host_str().is_some_and(is_loopback_host))
        .unwrap_or(false)
}

/// Validate and normalize a control-plane base URL. HTTP is loopback-only;
/// HTTPS is required elsewhere so bearer credentials are never sent in
/// plaintext across a network boundary.
pub fn validate_plane_url(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid plane url: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("plane url scheme must be http or https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("plane url must not contain userinfo".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("plane url must not contain query or fragment".into());
    }
    if url.path() != "" && url.path() != "/" {
        return Err("plane url must be the API origin only (no path)".into());
    }
    if url.scheme() == "http" {
        let host = url.host_str().ok_or("plane url requires a host")?;
        if !is_loopback_host(host) {
            return Err(
                "plain http plane urls are loopback-only; use https or tunnel to 127.0.0.1".into(),
            );
        }
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

pub fn config_path() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os(CONFIG_HOME_ENV) {
        return Ok(PathBuf::from(dir).join("config.json"));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(dir).join("openflare").join("config.json"));
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set; use OF_CONFIG_HOME")?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("openflare")
        .join("config.json"))
}

fn check_private_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(format!(
            "credential file {} has mode {:03o}; chmod 600 it before use",
            path.display(),
            mode
        ));
    }
    Ok(())
}

/// Cross-process advisory lock for config read-modify-write cycles.
/// `atomic_write` alone is last-writer-wins; two concurrent `of login`
/// processes would otherwise silently drop one profile.
pub struct PlaneConfigLock {
    _file: std::fs::File,
}

pub fn lock_config(path: &Path) -> Result<PlaneConfigLock, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| "config path has no parent".to_string())?;
    of_securefs::ensure_secure_dir(dir).map_err(|e| format!("prepare {}: {e}", dir.display()))?;
    let lock_path = dir.join(".config.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    for attempt in 0..100 {
        // SAFETY: `file` owns a valid open fd; flock(2) only affects the
        // open file description and cannot invalidate memory. LOCK_NB keeps
        // a stuck peer from blocking this CLI forever.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(PlaneConfigLock { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) || attempt == 99 {
            return Err(format!("lock {}: {err}", lock_path.display()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    unreachable!()
}

pub fn load_config(path: &Path) -> Result<PlaneConfig, String> {
    if !path.exists() {
        return Ok(PlaneConfig::default());
    }
    check_private_file(path)?;
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let cfg: PlaneConfig =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(format!(
            "unsupported config schemaVersion {} (expected {CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        ));
    }
    for (name, profile) in &cfg.profiles {
        validate_profile_name(name)?;
        validate_token(&profile.token)?;
        validate_plane_url(&profile.url)?;
    }
    if let Some(cur) = &cfg.current_profile {
        if !cfg.profiles.contains_key(cur) {
            return Err(format!("current profile '{cur}' does not exist"));
        }
    }
    Ok(cfg)
}

pub fn save_config(path: &Path, cfg: &PlaneConfig) -> Result<(), String> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err("refusing to write unsupported config schema version".into());
    }
    for (name, profile) in &cfg.profiles {
        validate_profile_name(name)?;
        validate_token(&profile.token)?;
        validate_plane_url(&profile.url)?;
    }
    let dir = path
        .parent()
        .ok_or_else(|| "config path has no parent".to_string())?;
    of_securefs::ensure_secure_dir(dir).map_err(|e| format!("prepare {}: {e}", dir.display()))?;
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    of_securefs::atomic_write(path, &bytes, 0o600)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn upsert_profile(
    cfg: &mut PlaneConfig,
    name: &str,
    profile: PlaneProfile,
) -> Result<(), String> {
    validate_profile_name(name)?;
    validate_token(&profile.token)?;
    validate_plane_url(&profile.url)?;
    cfg.profiles.insert(name.to_string(), profile);
    if cfg.current_profile.is_none() {
        cfg.current_profile = Some(name.to_string());
    }
    Ok(())
}

pub fn remove_profile(cfg: &mut PlaneConfig, name: &str) -> Result<bool, String> {
    let removed = cfg.profiles.remove(name).is_some();
    if cfg.current_profile.as_deref() == Some(name) {
        cfg.current_profile = cfg.profiles.keys().next().cloned();
    }
    Ok(removed)
}

/// Profile selection precedence, pure for testability: an explicit
/// `--profile` flag beats the `OF_PROFILE` environment value, which beats
/// the config's current (default) profile. Empty strings count as unset —
/// an empty `OF_PROFILE=` export must not break shell sessions.
pub fn resolve_profile_with<'a>(
    cfg: &'a PlaneConfig,
    explicit: Option<&str>,
    env: Option<&str>,
) -> Result<(String, &'a PlaneProfile), String> {
    fn non_empty(value: Option<&str>) -> Option<&str> {
        value.filter(|v| !v.is_empty())
    }
    let name = non_empty(explicit)
        .or_else(|| non_empty(env))
        .map(str::to_string)
        .or_else(|| cfg.current_profile.clone())
        .ok_or_else(|| {
            if cfg.profiles.is_empty() {
                format!("not signed in; {}", sign_in_hint())
            } else {
                "no profile selected; pass --profile <name>, set OF_PROFILE, or run `of login`"
                    .to_string()
            }
        })?;
    let profile = cfg.profiles.get(&name).ok_or_else(|| {
        if cfg.profiles.is_empty() {
            format!(
                "profile '{name}' does not exist; not signed in; {}",
                sign_in_hint()
            )
        } else {
            format!(
                "profile '{name}' does not exist; choose one with `of profiles` or run `of login`"
            )
        }
    })?;
    Ok((name, profile))
}

pub fn resolve_profile<'a>(
    cfg: &'a PlaneConfig,
    explicit: Option<&str>,
) -> Result<(String, &'a PlaneProfile), String> {
    resolve_profile_with(cfg, explicit, std::env::var(PROFILE_ENV).ok().as_deref())
}

/// Explicit control-plane deploy target fields. Each field overrides the
/// same field on the selected profile; with all four fields present the
/// deploy can run without a stored profile at all. The token value is
/// already read by the caller so this resolver stays pure and testable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaneDeployOverrides {
    pub site: Option<String>,
    pub token: Option<String>,
    pub cell_id: Option<String>,
    pub team_id: Option<String>,
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.is_empty())
}

fn missing_deploy_target_error(overrides: &PlaneDeployOverrides) -> String {
    let mut missing = Vec::new();
    if non_empty(overrides.site.as_deref()).is_none() {
        missing.push("--site");
    }
    if non_empty(overrides.token.as_deref()).is_none() {
        missing.push("--token-file");
    }
    if non_empty(overrides.cell_id.as_deref()).is_none() {
        missing.push("--cell");
    }
    if non_empty(overrides.team_id.as_deref()).is_none() {
        missing.push("--team");
    }
    let flags = missing.join(", ");
    let verb = if missing.len() == 1 { "flag" } else { "flags" };
    let login_hint = if missing.len() == 4 {
        format!(
            "not signed in; run `of login` first (for the local all-in-one plane, `of login --site {LOCAL_ALL_IN_ONE_PLANE_URL}`)"
        )
    } else {
        "run `of login` first".to_string()
    };
    format!(
        "control-plane deploy target is incomplete (missing {verb} {flags}); {login_hint}, select a profile with --profile/OF_PROFILE, or pass the missing {verb}"
    )
}

/// Resolve the effective control-plane deploy profile.
///
/// Precedence is explicit field flags first, then the selected profile
/// (`--profile` > `OF_PROFILE` > current profile), then a hard error. A
/// fully explicit target (`--site`, `--token-file`, `--cell`, and
/// `--team`) may bypass an absent profile store, but an explicitly named
/// profile that cannot be resolved is never ignored.
pub fn resolve_deploy_profile_with(
    cfg: &PlaneConfig,
    explicit: Option<&str>,
    env: Option<&str>,
    overrides: &PlaneDeployOverrides,
) -> Result<(Option<String>, PlaneProfile), String> {
    let explicit_site = non_empty(overrides.site.as_deref());
    let explicit_token = non_empty(overrides.token.as_deref());
    let explicit_cell = non_empty(overrides.cell_id.as_deref());
    let explicit_team = non_empty(overrides.team_id.as_deref());
    let needs_profile = explicit_site.is_none()
        || explicit_token.is_none()
        || explicit_cell.is_none()
        || explicit_team.is_none();
    let selector_supplied = non_empty(explicit).is_some() || non_empty(env).is_some();

    let selected = match resolve_profile_with(cfg, explicit, env) {
        Ok((name, profile)) => Some((name, profile.clone())),
        Err(err) => {
            if selector_supplied {
                return Err(format!(
                    "{err}; choose an existing profile with `of profiles` or run `of login` first"
                ));
            }
            if needs_profile {
                return Err(missing_deploy_target_error(overrides));
            }
            None
        }
    };
    let (profile_name, mut profile) = match selected {
        Some((name, profile)) => (Some(name), profile),
        None => (
            None,
            PlaneProfile {
                url: String::new(),
                token: String::new(),
                cell_id: None,
                team_id: None,
            },
        ),
    };
    if let Some(site) = explicit_site {
        profile.url = site.to_string();
    }
    if let Some(token) = explicit_token {
        profile.token = token.to_string();
    }
    if let Some(cell) = explicit_cell {
        profile.cell_id = Some(cell.to_string());
    }
    if let Some(team) = explicit_team {
        profile.team_id = Some(team.to_string());
    }
    validate_plane_url(&profile.url)?;
    validate_token(&profile.token)?;
    if let Some(cell) = profile.cell_id.as_deref() {
        valid_plane_id("cell id", cell)?;
    }
    if let Some(team) = profile.team_id.as_deref() {
        valid_plane_id("team id", team)?;
    }
    Ok((profile_name, profile))
}

pub fn resolve_deploy_profile(
    cfg: &PlaneConfig,
    explicit: Option<&str>,
    overrides: &PlaneDeployOverrides,
) -> Result<(Option<String>, PlaneProfile), String> {
    resolve_deploy_profile_with(
        cfg,
        explicit,
        std::env::var(PROFILE_ENV).ok().as_deref(),
        overrides,
    )
}

#[derive(Debug, Clone)]
pub struct PlaneClient {
    base: String,
    token: String,
    http: reqwest::Client,
    stream_http: reqwest::Client,
}

/// Largest control-plane JSON response the CLI buffers. A large legitimate
/// response class is an R2_GET op result: a 4 MiB object inflates to roughly
/// 5.6 MiB of base64 inside the op envelope. Log snapshots can also be several
/// MiB, so 16 MiB leaves protocol headroom without letting a hostile plane
/// allocate memory at will.
const MAX_PLANE_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Largest artifact fetched through a signed plane URL. The D1 transfer
/// channel has a 1 GiB hard ceiling (deployments often configure a lower one),
/// so signed downloads use that protocol ceiling rather than the much smaller
/// JSON response cap. The caller still digest-checks the bytes before use.
const MAX_SIGNED_ARTIFACT_DOWNLOAD_BYTES: u64 = 1024 * 1024 * 1024;

/// Read one response body with both a declared-length precheck and a streaming
/// cap. `res.text()`/`res.bytes()` would buffer first and are unsafe for a
/// client authentication boundary that can be driven by a compromised plane or
/// plaintext-loopback peer. The initial allocation is capped independently of
/// the declared length so a header alone cannot reserve the whole budget.
async fn read_body_capped(
    mut res: reqwest::Response,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(declared) = res.content_length() {
        if declared > max_bytes {
            return Err(format!(
                "read {label}: content-length {declared} exceeds the {max_bytes}-byte cap"
            ));
        }
    }
    let initial_capacity = res.content_length().unwrap_or(0).min(64 * 1024) as usize;
    let mut out = Vec::with_capacity(initial_capacity);
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| format!("read {label}: {e}"))?
    {
        let used = out.len() as u64;
        if used.saturating_add(chunk.len() as u64) > max_bytes {
            return Err(format!(
                "read {label}: body exceeds the {max_bytes}-byte cap"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn read_text_capped(
    res: reqwest::Response,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    let bytes = read_body_capped(res, max_bytes, label).await?;
    Ok(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

/// Shared builder for both plane clients, so the proxy policy below
/// cannot drift between the REST client and the SSE client.
///
/// Loopback targets bypass system proxies entirely. Plaintext HTTP is
/// accepted for loopback only because that traffic never leaves the
/// machine; reqwest's default system-proxy selection would otherwise
/// send it, `Authorization: Bearer <token>` included, to whatever
/// `HTTP_PROXY`/`ALL_PROXY` selects when `NO_PROXY` does not cover the
/// loopback host, handing the token to the proxy in plaintext. A
/// loopback HTTPS endpoint (direct, or an SSH/TLS tunnel exposed on
/// loopback) likewise has no business traversing a proxy. Remote
/// HTTPS targets keep the system proxy: the CONNECT tunnel exposes
/// only the destination to the proxy, and TLS protects the bearer
/// token end to end.
fn plane_http_builder(bypass_proxy: bool) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("of/", env!("CARGO_PKG_VERSION")));
    if bypass_proxy {
        builder = builder.no_proxy();
    }
    builder
}

impl PlaneClient {
    pub fn new(profile: &PlaneProfile) -> Result<Self, String> {
        let base = validate_plane_url(&profile.url)?;
        validate_token(&profile.token)?;
        let bypass_proxy = plane_url_is_loopback(&base);
        let http = plane_http_builder(bypass_proxy)
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("build http client: {e}"))?;
        // SSE is a long-lived response by design. It must not inherit the
        // 60 second whole-request timeout used for ordinary REST calls.
        let stream_http = plane_http_builder(bypass_proxy)
            .build()
            .map_err(|e| format!("build streaming http client: {e}"))?;
        Ok(Self {
            base,
            token: profile.token.clone(),
            http,
            stream_http,
        })
    }

    pub async fn get(&self, path: &str) -> Result<serde_json::Value, String> {
        self.request(reqwest::Method::GET, path, None).await
    }

    pub async fn post(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(reqwest::Method::POST, path, Some(body)).await
    }

    /// POST JSON keeping the HTTP status, parsed body and raw text so a
    /// caller can branch on a specific failure such as 409 without losing
    /// the plane's error message.
    pub async fn post_status(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<(u16, serde_json::Value, String), String> {
        self.request_raw(reqwest::Method::POST, path, Some(body), &[])
            .await
    }

    /// POST an operation whose visible state transition is idempotent. A
    /// small bounded retry set rides over connect/timeout and gateway-style
    /// failures that otherwise force automation to guess whether the first
    /// submission crossed the plane boundary. Callers may use this only for
    /// operations where replaying the exact same body is state-safe.
    ///
    /// If every attempt fails, the error says the outcome is unknown: a
    /// timeout or a gateway response can occur after the plane accepted the
    /// original submission. Non-retryable plane validation errors are not
    /// retried or obscured.
    pub async fn post_idempotent(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        if !path.starts_with("/api/v1/") {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        const ATTEMPTS: usize = 3;
        fn retryable_status(status: u16) -> bool {
            matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
        }
        let url = format!("{}{path}", self.base);
        for attempt in 1..=ATTEMPTS {
            let res = self
                .http
                .request(reqwest::Method::POST, &url)
                .bearer_auth(&self.token)
                .header("accept", "application/json")
                .json(&body)
                .send()
                .await;
            match res {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if retryable_status(status) && attempt < ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(75 * attempt as u64)).await;
                        continue;
                    }
                    let parsed = parse_plane_response(response).await;
                    return match parsed {
                        Ok(value) => Ok(value),
                        Err(err) if retryable_status(status) => Err(format!(
                            "{err} (idempotent POST submission outcome unknown after {ATTEMPTS} attempts)"
                        )),
                        Err(err) => Err(err),
                    };
                }
                Err(err) => {
                    if attempt < ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(75 * attempt as u64)).await;
                        continue;
                    }
                    return Err(format!(
                        "plane request failed after {ATTEMPTS} idempotent POST attempts (submission outcome unknown): {err}"
                    ));
                }
            }
        }
        unreachable!("idempotent post loop always returns")
    }

    pub async fn patch(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(reqwest::Method::PATCH, path, Some(body)).await
    }

    pub async fn put(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(reqwest::Method::PUT, path, Some(body)).await
    }

    pub async fn put_bytes(
        &self,
        path: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> Result<serde_json::Value, String> {
        if !path.starts_with("/api/v1/") {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        let url = format!("{}{path}", self.base);
        let res = self
            .http
            .request(reqwest::Method::PUT, &url)
            .bearer_auth(&self.token)
            .header("accept", "application/json")
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| format!("plane request failed: {e}"))?;
        parse_plane_response(res).await
    }

    /// POST a raw byte body (transfer artifact upload). Same auth/error
    /// shape as the JSON verbs.
    pub async fn post_bytes(
        &self,
        path: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> Result<serde_json::Value, String> {
        if !path.starts_with("/api/v1/") {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        let url = format!("{}{path}", self.base);
        let res = self
            .http
            .request(reqwest::Method::POST, &url)
            .bearer_auth(&self.token)
            .header("accept", "application/json")
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| format!("plane request failed: {e}"))?;
        parse_plane_response(res).await
    }

    /// GET raw bytes from a signed download path. Signed transfer URLs
    /// deliberately live OUTSIDE `/api/v1` (the expiring signature is the
    /// credential, not the bearer token), so this is the one place the
    /// client may address `/api/` paths beyond the v1 surface. No auth
    /// header is sent — the signature must stand alone, and leaking the
    /// bearer token onto a path whose access control is not the member
    /// middleware would be a confused-deputy risk.
    pub async fn get_signed_bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        if !path.starts_with("/api/") || path.starts_with("/api/v1/") {
            return Err("internal error: signed download path must be /api/ outside v1".into());
        }
        let url = format!("{}{path}", self.base);
        let res = self
            .http
            .request(reqwest::Method::GET, &url)
            .send()
            .await
            .map_err(|e| format!("plane request failed: {e}"))?;
        if !res.status().is_success() {
            return Err(format!(
                "signed download failed: HTTP {}",
                res.status().as_u16()
            ));
        }
        read_body_capped(
            res,
            MAX_SIGNED_ARTIFACT_DOWNLOAD_BYTES,
            "signed download body",
        )
        .await
    }

    /// Open one Server-Sent Events response. The caller owns reconnects;
    /// `last_event_id` is sent through the standard `Last-Event-ID`
    /// header so the plane can resume without replaying already seen rows.
    pub async fn open_sse(
        &self,
        path: &str,
        last_event_id: Option<&str>,
    ) -> Result<reqwest::Response, String> {
        if !path.starts_with("/api/v1/") {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        let url = format!("{}{path}", self.base);
        let mut req = self
            .stream_http
            .request(reqwest::Method::GET, &url)
            .bearer_auth(&self.token)
            .header("accept", "text/event-stream");
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id);
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("plane SSE request failed: {e}"))?;
        if res.status().is_success() {
            return Ok(res);
        }
        let status = res.status().as_u16();
        let body = read_text_capped(res, MAX_PLANE_RESPONSE_BYTES, "plane response")
            .await
            .unwrap_or_else(|err| err);
        let detail = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.get("message").or_else(|| e.get("code")))
                    .and_then(|m| m.as_str().map(str::to_string))
                    .or_else(|| {
                        v.get("message")
                            .and_then(|m| m.as_str().map(str::to_string))
                    })
            })
            .unwrap_or_else(|| body.chars().take(200).collect());
        Err(format!(
            "plane SSE failed: HTTP {status}: {}",
            sanitize_terminal_text(&detail)
        ))
    }

    pub async fn delete(&self, path: &str) -> Result<serde_json::Value, String> {
        self.request(reqwest::Method::DELETE, path, None).await
    }

    /// GET that keeps the HTTP status and the raw parsed body instead of
    /// collapsing non-2xx into a string. Credential verification and
    /// scope-aware login discovery need the distinction between 401 (the
    /// plane rejected the credential), 403 (authenticated but not
    /// authorized for this surface), and 404 (an older plane without the
    /// endpoint) that the error string only half preserves.
    pub async fn get_raw(&self, path: &str) -> Result<(u16, serde_json::Value, String), String> {
        self.request_raw(reqwest::Method::GET, path, None, &[])
            .await
    }

    pub async fn request_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        headers: &[(&str, &str)],
    ) -> Result<(u16, serde_json::Value, String), String> {
        if !path.starts_with("/api/v1/") && path != "/healthz" {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        let url = format!("{}{path}", self.base);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(&self.token)
            .header("accept", "application/json");
        for (name, value) in headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| "internal error: invalid plane request header name".to_string())?;
            let value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| "plane revision header is not valid HTTP header text".to_string())?;
            req = req.header(name, value);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("plane request failed: {e}"))?;
        let status = res.status().as_u16();
        let text = read_text_capped(res, MAX_PLANE_RESPONSE_BYTES, "plane response").await?;
        let json: serde_json::Value =
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        Ok((status, json, text))
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        if !path.starts_with("/api/v1/") && path != "/healthz" {
            return Err("internal error: plane client path must stay under /api/v1/".into());
        }
        let url = format!("{}{path}", self.base);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(&self.token)
            .header("accept", "application/json");
        if let Some(body) = body {
            req = req.json(&body);
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("plane request failed: {e}"))?;
        parse_plane_response(res).await
    }
}

/// Render a non-2xx plane answer the way operators see it everywhere:
/// status, the plane's machine code when present, and its message.
/// Shared by the client's own error strings and by callers of `get_raw`
/// that decide a status is fatal after all.
pub fn plane_error_str(status: u16, json: &serde_json::Value, raw: &str) -> String {
    let code = json
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|v| v.as_str())
        .map(sanitize_terminal_text);
    let message = json
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|v| v.as_str())
        .map(sanitize_terminal_text)
        .unwrap_or_else(|| {
            sanitize_terminal_text(if raw.is_empty() {
                "empty error response"
            } else {
                raw
            })
        });
    let suffix = code.map(|c| format!(" [{c}]")).unwrap_or_default();
    format!("plane API HTTP {status}{suffix}: {message}")
}

async fn parse_plane_response(res: reqwest::Response) -> Result<serde_json::Value, String> {
    let status = res.status();
    let text = read_text_capped(res, MAX_PLANE_RESPONSE_BYTES, "plane response").await?;
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        return Ok(json.get("data").cloned().unwrap_or(json));
    }
    Err(plane_error_str(status.as_u16(), &json, &text))
}

/// What a bearer credential looks like, judged by shape alone. The plane
/// mints recognizable prefixes: `ofk_` scoped API keys, `ofm_` member
/// credentials, `ofw_` worker deploy tokens. Anything else is opaque —
/// in practice the operator-chosen master admin token, but shape alone
/// never proves that (only the plane's answer does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialShape {
    ApiKey,
    Member,
    WorkerToken,
    Opaque,
}

impl CredentialShape {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::Member => "member",
            Self::WorkerToken => "worker-token",
            Self::Opaque => "opaque",
        }
    }
}

pub fn credential_shape(token: &str) -> CredentialShape {
    let hex_of = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(rest) = token.strip_prefix("ofk_") {
        if rest.len() == 48 && hex_of(rest) {
            return CredentialShape::ApiKey;
        }
    }
    if let Some(rest) = token.strip_prefix("ofm_") {
        if rest.len() == 64 && hex_of(rest) {
            return CredentialShape::Member;
        }
    }
    if let Some(rest) = token.strip_prefix("ofw_") {
        if rest.len() == 64 && hex_of(rest) {
            return CredentialShape::WorkerToken;
        }
    }
    CredentialShape::Opaque
}

/// What the plane reports for an authenticated credential at
/// `/api/v1/identity`. `login` is always the display identity; `authType`
/// and `key` exist only on planes new enough to discriminate credential
/// kinds and introspect scoped API keys (openflare-control #228). Their
/// absence is the normal pre-introspection shape, not an error — consumers
/// render what is there, never guess at what is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityReport {
    pub login: String,
    pub auth_type: Option<String>,
    pub key: Option<KeyIntrospection>,
}

/// The key row the plane reports to a scoped-key caller — the key's own
/// metadata minus the hash. Every field is optional in the wire sense:
/// a proxy or a partial implementation may drop pieces, and honest
/// rendering beats refusing the whole report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyIntrospection {
    pub id: Option<String>,
    pub label: Option<String>,
    pub scopes: Vec<String>,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
}

fn string_field(object: &serde_json::Value, key: &str) -> Option<String> {
    object.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

fn parse_key_introspection(value: &serde_json::Value) -> Option<KeyIntrospection> {
    if !value.is_object() {
        return None;
    }
    let scopes = value
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(KeyIntrospection {
        id: string_field(value, "id"),
        label: string_field(value, "label"),
        scopes,
        created_at: string_field(value, "createdAt"),
        expires_at: string_field(value, "expiresAt"),
        last_used_at: string_field(value, "lastUsedAt"),
    })
}

/// Verdict of the `/api/v1/identity` probe. Planes with key introspection
/// answer 200 for scoped keys with the key's own metadata; older planes
/// authenticate the key and then refuse with 403 — which still proves the
/// credential valid, because authentication failures are 401. Planes old
/// enough to lack the route answer 404 and prove nothing either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityOutcome {
    /// 200 — the plane reported the login (`admin` for the master token,
    /// the member login, or the composite `api-key:<label>` for a scoped
    /// key on planes with key introspection) plus whatever credential
    /// metadata the plane version volunteers.
    Identity(IdentityReport),
    /// 403 — authenticated, but the credential may not use the
    /// introspection surface (scoped API keys on planes that predate key
    /// introspection, worker tokens outside their worker surface).
    ScopeDenied,
    /// 401 — the plane rejected the credential outright.
    Invalid,
    /// anything else (404 on older planes, redirects, odd statuses) —
    /// no introspection endpoint, nothing proven about the credential.
    Unavailable,
}

impl IdentityOutcome {
    /// A 403 means the plane's authentication middleware accepted the
    /// credential before authorization refused the surface; only 401 is
    /// an authentication failure.
    pub fn authenticated(&self) -> bool {
        matches!(self, Self::Identity(_) | Self::ScopeDenied)
    }
}

/// Credential kind label shared by `of whoami` and `of doctor`. The plane's
/// own credential-kind verdict wins when it is offered; the shape heuristic
/// is the fallback for planes that predate authType. Member logins can never
/// contain a colon, so the composite key identity is unambiguous even when
/// the heuristic has to decide.
pub fn credential_kind(outcome: &IdentityOutcome, token: &str) -> &'static str {
    match outcome {
        IdentityOutcome::Identity(report) => match report.auth_type.as_deref() {
            Some("master") => "master-token",
            Some("member") => "member",
            Some("api-key") => "api-key",
            _ if report.login == "admin" => "master-token",
            _ if report.login.starts_with("api-key:") => "api-key",
            _ => "member",
        },
        _ => credential_shape(token).as_str(),
    }
}

/// Verify the client's credential against the plane's introspection
/// endpoint. Network failures are Err (the plane is unreachable and
/// nothing can be verified); the outcome enum carries the verdict.
pub async fn probe_identity(client: &PlaneClient) -> Result<IdentityOutcome, String> {
    let (status, json, _) = client.get_raw("/api/v1/identity").await?;
    Ok(match status {
        200 => {
            let data = json.get("data").unwrap_or(&json);
            let login = data.get("login").and_then(|v| v.as_str()).unwrap_or("");
            if login.is_empty() {
                // A 200 without the documented shape is not evidence of
                // anything; treat it like any other unexpected answer.
                IdentityOutcome::Unavailable
            } else {
                // The metadata fields are additive on planes that have
                // them; anything malformed or absent degrades to None
                // rather than costing the credential its verdict.
                let auth_type = string_field(data, "authType");
                let key = data.get("key").and_then(parse_key_introspection);
                IdentityOutcome::Identity(IdentityReport {
                    login: login.to_string(),
                    auth_type,
                    key,
                })
            }
        }
        401 => IdentityOutcome::Invalid,
        403 => IdentityOutcome::ScopeDenied,
        _ => IdentityOutcome::Unavailable,
    })
}

/// Human-useful relative rendering of an expiry timestamp: `in 89 days`
/// while it runs, `expired 3 hours ago` once past. Returns None when the
/// text is not a parseable RFC3339 timestamp — callers still carry the
/// absolute string the plane sent, so an odd value degrades honestly
/// instead of failing the render. Largest-unit floor, like the relative
/// timestamps operators know from web consoles.
pub fn render_relative_expiry(
    expires_at: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<String> {
    let expiry = chrono::DateTime::parse_from_rfc3339(expires_at).ok()?;
    let seconds = expiry.timestamp() - now.timestamp();
    let magnitude = seconds.unsigned_abs();
    let (n, unit) = if magnitude >= 86_400 {
        (magnitude / 86_400, "day")
    } else if magnitude >= 3_600 {
        (magnitude / 3_600, "hour")
    } else if magnitude >= 60 {
        (magnitude / 60, "minute")
    } else {
        (magnitude, "second")
    };
    let plural = if n == 1 { "" } else { "s" };
    if seconds >= 0 {
        Some(format!("in {n} {unit}{plural}"))
    } else {
        Some(format!("expired {n} {unit}{plural} ago"))
    }
}

pub fn id_segment(raw: &str) -> Result<String, String> {
    let encoded = of_securefs::segment_encode(raw);
    if encoded.is_empty() || encoded.len() > 256 {
        return Err("resource identifier must be 1-256 characters".into());
    }
    Ok(encoded)
}

fn insert_secret_upload(
    uploads: &mut BTreeMap<String, String>,
    key: &str,
    value: &str,
) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("secret '{key}' has an empty value"));
    }
    if let Some(existing) = uploads.get(key) {
        if existing != value {
            return Err(format!(
                "secret inputs map conflicting values to binding '{key}'"
            ));
        }
    } else {
        uploads.insert(key.to_string(), value.to_string());
    }
    Ok(())
}

/// Plan the control-plane worker-secret writes for a deploy. OpenFlare's
/// standalone `[secrets]` table maps binding names to local secret refs,
/// while the control plane stores one encrypted value per worker binding
/// key and synthesizes the runtime binding from that key. A secrets-file
/// entry consumed as a configured ref is therefore written under the
/// binding name; every other entry is treated as a direct control-plane
/// binding key, matching wrangler's mental model.
pub fn secret_upload_plan(
    configured: Option<&serde_json::Value>,
    values: &std::collections::BTreeMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut uploads = BTreeMap::new();
    let mut consumed_refs = std::collections::BTreeSet::new();
    if let Some(map) = configured.and_then(|v| v.as_object()) {
        for (binding, raw_ref) in map {
            validate_binding_name(binding)?;
            let secret_ref = raw_ref
                .as_str()
                .ok_or("[secrets] values must be secret-ref strings")?;
            if secret_ref.is_empty() {
                return Err(format!(
                    "secret binding '{binding}' has an empty secret ref"
                ));
            }
            if let Some(value) = values.get(secret_ref) {
                consumed_refs.insert(secret_ref.to_string());
                insert_secret_upload(&mut uploads, binding, value)?;
            }
        }
    }
    for (key, value) in values {
        if consumed_refs.contains(key) {
            continue;
        }
        validate_binding_name(key).map_err(|e| {
            format!(
                "unreferenced secrets-file key '{key}' is not a valid control-plane binding key ({e}); \
                 either use binding-name keys or reference the key from [secrets]"
            )
        })?;
        insert_secret_upload(&mut uploads, key, value)?;
    }
    Ok(uploads)
}

/// Validate a hostname before putting it in a path segment. The plane
/// performs the authoritative DNS-shape validation; this client-side guard
/// rejects empty values, whitespace, slashes, and overlong input early.
pub fn validate_hostname_input(hostname: &str) -> Result<(), String> {
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && label
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let labels = hostname.split('.').collect::<Vec<_>>();
    let ok = !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.is_ascii()
        && labels.len() >= 2
        && labels.iter().all(|label| valid_label(label));
    if ok {
        Ok(())
    } else {
        Err(
            "hostname must be a lowercase FQDN with DNS labels of 1-63 letters, digits, or hyphens"
                .into(),
        )
    }
}

/// Validate the DNS-safe id shape shared by plane cells, teams and worker
/// names (`cellId`/`teamId`/worker `name` all use the same zod regex).
pub fn valid_plane_id(kind: &str, value: &str) -> Result<(), String> {
    let ok = !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{kind} '{value}' must match the plane id shape [a-z0-9][a-z0-9-]{{0,62}}"
        ))
    }
}

/// Hostname provenance preserved by project normalization. Native
/// `hostnames` and custom domains are claimable by deploy; wrangler
/// pattern routes only reference an already attached hostname unless the
/// same hostname is also explicitly claimable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaneHostnamePlan {
    pub auto_claim: Vec<String>,
    pub require_existing: Vec<String>,
    pub desired: std::collections::BTreeSet<String>,
}

fn validate_plane_hostname_list(values: &[String], field: &str) -> Result<(), String> {
    for (index, hostname) in values.iter().enumerate() {
        validate_hostname_input(hostname).map_err(|e| format!("{field}[{index}]: {e}"))?;
    }
    Ok(())
}

/// Build the control-plane hostname plan from process-local provenance.
/// `hostnames` must already have route-derived names removed by
/// `WorkerToml::control_plane_hostname_inputs`; custom domains remain
/// auto-claimable even when the same hostname is also a route.
pub fn plane_hostname_plan(
    hostnames: &[String],
    route_hostnames: &[String],
    custom_domains: &[String],
) -> Result<PlaneHostnamePlan, String> {
    validate_plane_hostname_list(hostnames, "hostnames")?;
    validate_plane_hostname_list(route_hostnames, "routeHostnames")?;
    validate_plane_hostname_list(custom_domains, "customDomains")?;
    let mut auto_claim = Vec::new();
    let mut auto_seen = std::collections::BTreeSet::new();
    for hostname in hostnames.iter().chain(custom_domains.iter()) {
        if auto_seen.insert(hostname.clone()) {
            auto_claim.push(hostname.clone());
        }
    }
    let mut require_existing = Vec::new();
    let mut required_seen = std::collections::BTreeSet::new();
    for hostname in route_hostnames {
        if auto_seen.contains(hostname) {
            continue;
        }
        if required_seen.insert(hostname.clone()) {
            require_existing.push(hostname.clone());
        }
    }
    let desired = auto_seen
        .iter()
        .cloned()
        .chain(required_seen.iter().cloned())
        .collect();
    Ok(PlaneHostnamePlan {
        auto_claim,
        require_existing,
        desired,
    })
}

pub fn reconcile_plane_hostnames(
    plan: &PlaneHostnamePlan,
    worker_exists: bool,
    rows: &[serde_json::Value],
) -> Result<Vec<String>, String> {
    let mut all = std::collections::BTreeSet::new();
    let mut verified = std::collections::BTreeSet::new();
    let mut custom = std::collections::BTreeSet::new();
    let mut status_by_hostname = std::collections::BTreeMap::new();
    for row in rows {
        let hostname = row
            .get("hostname")
            .and_then(|v| v.as_str())
            .ok_or("plane worker detail has a hostname row without a hostname")?;
        let status = row.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("CUSTOM");
        all.insert(hostname.to_string());
        status_by_hostname.insert(hostname.to_string(), status.to_string());
        if status == "VERIFIED" {
            verified.insert(hostname.to_string());
        }
        if kind != "MANAGED" {
            custom.insert(hostname.to_string());
        }
    }
    if !worker_exists && !plan.require_existing.is_empty() {
        return Err(format!(
            "route hostnames require an existing worker attachment; deploy once without routes, run `of hostnames add`, then restore the route config: {}",
            plan.require_existing.join(", ")
        ));
    }
    for hostname in &plan.require_existing {
        if !verified.contains(hostname) {
            return Err(format!(
                "route hostname '{hostname}' is not already attached and verified on this worker; run `of hostnames add --worker <name> {hostname}` first or declare it as a custom domain"
            ));
        }
    }
    for hostname in &plan.desired {
        if all.contains(hostname)
            && status_by_hostname.get(hostname).map(|s| s.as_str()) != Some("VERIFIED")
        {
            return Err(format!(
                "hostname '{hostname}' exists but is not VERIFIED; resolve or remove that row explicitly before deploying"
            ));
        }
    }
    let drift = custom
        .iter()
        .filter(|hostname| !plan.desired.contains(*hostname))
        .cloned()
        .collect::<Vec<_>>();
    if !drift.is_empty() {
        return Err(format!(
            "worker has custom hostnames not declared in config: {}; deploy does not delete or keep ambiguous manually-managed hostnames silently — remove them with `of hostnames rm` or declare them in config",
            drift.join(", ")
        ));
    }
    Ok(plan
        .auto_claim
        .iter()
        .filter(|hostname| !all.contains(*hostname))
        .cloned()
        .collect())
}

pub fn non_empty_config(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Array(rows) => !rows.is_empty(),
        serde_json::Value::Object(map) => map.values().any(non_empty_config),
        _ => true,
    }
}

pub fn module_type_for(path: &str, explicit: Option<&str>) -> Result<&'static str, String> {
    let ty = explicit.unwrap_or(match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some("js") | Some("mjs") => "esModule",
        Some("cjs") => "commonJs",
        _ => "unsupported",
    });
    match ty {
        "esModule" => Ok("esModule"),
        "commonJs" => Ok("commonJs"),
        other => Err(format!(
            "control-plane deploy currently supports only esModule/commonJs modules; '{path}' is {other}"
        )),
    }
}

/// Merge normalized `[vars]` with caller `--var` overrides in exactly the
/// shape the control-plane version API accepts. Wrangler typed values come
/// from the `jsonVars` sidecar (numbers/bools/objects stay typed); legacy
/// entries remain strings. Non-string values are capped at the plane's
/// 16 KiB JSON-binding ingress limit here so an artifact/deploy fails before
/// any upload side effect.
pub fn plane_vars_from_meta(
    meta: &serde_json::Value,
    overrides: &std::collections::BTreeMap<String, String>,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let mut vars = serde_json::Map::new();
    let typed_vars = meta.get("jsonVars").and_then(|v| v.as_object());
    if let Some(obj) = meta.get("vars").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            let value = typed_vars
                .and_then(|typed| typed.get(k))
                .cloned()
                .unwrap_or_else(|| v.clone());
            if !value.is_string() {
                let encoded = serde_json::to_vec(&value)
                    .map_err(|_| format!("vars.{k} cannot be encoded as JSON"))?;
                if encoded.len() > 16 * 1024 {
                    return Err(format!(
                        "vars.{k} exceeds the plane 16 KiB JSON binding limit"
                    ));
                }
            }
            vars.insert(k.clone(), value);
        }
    }
    for (k, v) in overrides {
        vars.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    Ok(vars)
}

fn object_entries(value: Option<&serde_json::Value>) -> Vec<(&str, &serde_json::Value)> {
    value
        .and_then(|v| v.as_object())
        .map(|obj| obj.iter().map(|(k, v)| (k.as_str(), v)).collect())
        .unwrap_or_default()
}

pub fn validate_binding_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let ok = matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "binding name '{name}' must be a valid env identifier"
        ))
    }
}

#[derive(Debug)]
pub struct PlaneAssetsConfig {
    pub binding: String,
    pub routing: Option<&'static str>,
    pub run_worker_first: Vec<String>,
    pub base_path: Option<String>,
}

/// Translate the normalized top-level `[assets]` declaration into the plane's
/// version-scoped routing fields. `basePath` is intentionally rejected because
/// the current plane version schema cannot carry it; accepting it would change
/// request routing silently.
pub fn plane_assets_config(
    value: Option<&serde_json::Value>,
) -> Result<Option<PlaneAssetsConfig>, String> {
    let Some(value) = value else { return Ok(None) };
    if value.is_null() {
        return Ok(None);
    }
    let object = value.as_object().ok_or("assets must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "dir"
                | "binding"
                | "htmlHandling"
                | "notFoundHandling"
                | "assetsFirst"
                | "runWorkerFirst"
                | "basePath"
        ) {
            return Err(format!("assets has unknown field '{key}'"));
        }
    }
    if !object
        .get("dir")
        .and_then(|v| v.as_str())
        .is_some_and(|v| !v.is_empty())
    {
        return Err("assets.dir must be a non-empty string".into());
    }
    let binding = object
        .get("binding")
        .and_then(|v| v.as_str())
        .ok_or("assets.binding must be a binding-name string")?;
    validate_binding_name(binding)?;
    for (key, allowed) in [
        (
            "htmlHandling",
            crate::worker_pkg::ALLOWED_HTML_HANDLING.as_slice(),
        ),
        (
            "notFoundHandling",
            crate::worker_pkg::ALLOWED_NOT_FOUND_HANDLING.as_slice(),
        ),
    ] {
        match object.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(value)) if allowed.contains(&value.as_str()) => {}
            _ => return Err(format!("assets.{key} is invalid")),
        }
    }
    let base_path = match object.get("basePath") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(base)) if base == "/" => None,
        Some(serde_json::Value::String(base))
            if snapshot_protocol::compute_desired::valid_base_path(base) =>
        {
            Some(base.clone())
        }
        _ => return Err("assets.basePath is not a canonical plane base path".into()),
    };
    let assets_first = object
        .get("assetsFirst")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if base_path.is_some() && !assets_first {
        return Err("assets.basePath requires assetsFirst = true on control-plane deploy".into());
    }
    let mut routing = assets_first.then_some("ASSETS_FIRST");
    let mut rules = Vec::new();
    match object.get("runWorkerFirst") {
        None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(false)) => {}
        Some(serde_json::Value::Bool(true)) => {
            if !assets_first {
                return Err("assets.runWorkerFirst requires assetsFirst = true".into());
            }
            routing = Some("WORKER_FIRST");
        }
        Some(serde_json::Value::Array(values)) => {
            if !assets_first {
                return Err("assets.runWorkerFirst requires assetsFirst = true".into());
            }
            for value in values {
                let rule = value
                    .as_str()
                    .ok_or("assets.runWorkerFirst rules must be strings")?;
                rules.push(rule.to_string());
            }
            if !snapshot_protocol::compute_desired::valid_run_worker_first_rules(&rules) {
                return Err("assets.runWorkerFirst rules are invalid".into());
            }
        }
        _ => return Err("assets.runWorkerFirst must be a boolean or string array".into()),
    }
    Ok(Some(PlaneAssetsConfig {
        binding: binding.to_string(),
        routing,
        run_worker_first: rules,
        base_path,
    }))
}

fn decode_plane_asset_path(value: &str) -> Option<String> {
    let input = value.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'%' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if i + 2 >= input.len() {
            return None;
        }
        let digits = &input[i + 1..i + 3];
        if !digits.iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let hex = std::str::from_utf8(digits).ok()?;
        out.push(u8::from_str_radix(hex, 16).ok()?);
        i += 3;
    }
    String::from_utf8(out).ok()
}

/// Mirror the plane's manifest path validation. This is stricter than the
/// local scan in one important way: the plane validates the
/// `decodeURIComponent` form, so a literal filename such as `%2e%2e` must be
/// rejected before upload rather than after all objects are written.
pub(crate) fn valid_plane_asset_path(value: &str) -> bool {
    if value.is_empty() || value.encode_utf16().count() > 2048 || !value.starts_with('/') {
        return false;
    }
    let Some(decoded) = decode_plane_asset_path(value) else {
        return false;
    };
    if decoded.contains('\\') || decoded.as_bytes().contains(&0) {
        return false;
    }
    let segments: Vec<&str> = decoded.split('/').collect();
    segments.first() == Some(&"")
        && segments[1..]
            .iter()
            .all(|segment| !segment.is_empty() && *segment != "." && *segment != "..")
}

/// Enforce the plane asset ingress limits before uploading. Standalone asset
/// limits are intentionally broader; the control plane currently accepts at
/// most 8 MiB per object, 8192 files per manifest, and a 1 MiB manifest body.
pub fn validate_plane_assets_payload(
    pending: &crate::worker_pkg::PendingAssets,
) -> Result<(), String> {
    const OBJECT_MAX: u64 = 8 * 1024 * 1024;
    const FILES_MAX: usize = 8192;
    const MANIFEST_MAX: usize = 1024 * 1024;
    const TOTAL_MAX: u64 = 512 * 1024 * 1024;
    if pending.manifest_bytes.len() > MANIFEST_MAX {
        return Err("asset manifest exceeds the plane 1 MiB ingress limit".into());
    }
    use sha2::Digest;
    if hex::encode(sha2::Sha256::digest(&pending.manifest_bytes)) != pending.manifest_digest {
        return Err("internal error: asset manifest digest does not match its bytes".into());
    }
    let manifest: serde_json::Value = serde_json::from_slice(&pending.manifest_bytes)
        .map_err(|_| "asset manifest is not valid JSON")?;
    let object = manifest
        .as_object()
        .ok_or("asset manifest must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "schemaVersion" | "htmlHandling" | "notFoundHandling" | "files"
        ) {
            return Err(format!("asset manifest has unknown field '{key}'"));
        }
    }
    if object.get("schemaVersion") != Some(&serde_json::json!(1)) {
        return Err("asset manifest schemaVersion must be 1".into());
    }
    for (key, allowed) in [
        (
            "htmlHandling",
            crate::worker_pkg::ALLOWED_HTML_HANDLING.as_slice(),
        ),
        (
            "notFoundHandling",
            crate::worker_pkg::ALLOWED_NOT_FOUND_HANDLING.as_slice(),
        ),
    ] {
        match object.get(key) {
            None => {}
            Some(serde_json::Value::String(value)) if allowed.contains(&value.as_str()) => {}
            _ => return Err(format!("asset manifest {key} is invalid")),
        }
    }
    let files = object
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or("asset manifest has no files array")?;
    if files.len() > FILES_MAX {
        return Err(format!(
            "asset manifest exceeds the plane {FILES_MAX}-file limit"
        ));
    }
    let mut total = 0_u64;
    let mut referenced = std::collections::BTreeSet::new();
    for file in files {
        let file = file
            .as_object()
            .ok_or("asset manifest file must be an object")?;
        for key in file.keys() {
            if !matches!(key.as_str(), "path" | "sha256" | "size" | "mime") {
                return Err(format!("asset manifest file has unknown field '{key}'"));
            }
        }
        let path = file
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or("asset manifest file has an invalid path")?;
        if !valid_plane_asset_path(path) {
            return Err(format!("asset path '{path}' is invalid for the plane"));
        }
        let digest = file
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or("asset manifest file has an invalid digest")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("asset manifest file digest must be lowercase sha256 hex".into());
        }
        let size = file
            .get("size")
            .and_then(|v| v.as_u64())
            .ok_or("asset manifest file has an invalid size")?;
        if size > OBJECT_MAX {
            return Err("asset file exceeds the plane 8 MiB object limit".into());
        }
        let mime = file
            .get("mime")
            .and_then(|v| v.as_str())
            .ok_or("asset manifest file has an invalid MIME type")?;
        if mime.is_empty() || mime.len() > 128 || !mime.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err("asset manifest file MIME type is invalid for the plane".into());
        }
        total = total
            .checked_add(size)
            .ok_or("asset manifest size overflow")?;
        referenced.insert(digest.to_string());
    }
    if total > TOTAL_MAX {
        return Err("assets exceed the plane 512 MiB team quota".into());
    }
    let mut shipped = std::collections::BTreeSet::new();
    for (digest, bytes) in &pending.objects {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("asset object digest must be lowercase sha256 hex".into());
        }
        if bytes.len() as u64 > OBJECT_MAX {
            return Err("asset object exceeds the plane 8 MiB object limit".into());
        }
        if hex::encode(sha2::Sha256::digest(bytes)) != *digest {
            return Err("internal error: asset object digest does not match its bytes".into());
        }
        shipped.insert(digest.clone());
    }
    if referenced != shipped {
        return Err("internal error: asset objects do not exactly match the manifest".into());
    }
    Ok(())
}

/// Validate normalized quotas before submitting them to the plane. The shape
/// is already default-filled by config deserialization; this guard owns the
/// control-plane client-side bounds instead of relying on a server 400.
pub fn validate_plane_quotas(value: &serde_json::Value) -> Result<(), String> {
    use snapshot_protocol::compute_desired::{
        MAX_CPU_MS, MAX_MEMORY_MB, MAX_OUTBOUND_CONNECTIONS, MAX_SUBREQUESTS, MIN_CPU_MS,
        MIN_MEMORY_MB,
    };
    if value.is_null() {
        return Ok(());
    }
    let object = value.as_object().ok_or("quotas must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "cpuMs" | "memoryMb" | "subrequests" | "outboundConnections"
        ) {
            return Err(format!("quotas has unknown field '{key}'"));
        }
    }
    let get = |key: &str| {
        object
            .get(key)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("quotas.{key} must be an integer"))
    };
    let cpu = get("cpuMs")?;
    if !(u64::from(MIN_CPU_MS)..=u64::from(MAX_CPU_MS)).contains(&cpu) {
        return Err(format!(
            "quotas.cpuMs must be within {MIN_CPU_MS}..={MAX_CPU_MS}"
        ));
    }
    let memory = get("memoryMb")?;
    if !(u64::from(MIN_MEMORY_MB)..=u64::from(MAX_MEMORY_MB)).contains(&memory) {
        return Err(format!(
            "quotas.memoryMb must be within {MIN_MEMORY_MB}..={MAX_MEMORY_MB}"
        ));
    }
    if get("subrequests")? > u64::from(MAX_SUBREQUESTS) {
        return Err(format!(
            "quotas.subrequests must be at most {MAX_SUBREQUESTS}"
        ));
    }
    if get("outboundConnections")? > u64::from(MAX_OUTBOUND_CONNECTIONS) {
        return Err(format!(
            "quotas.outboundConnections must be at most {MAX_OUTBOUND_CONNECTIONS}"
        ));
    }
    Ok(())
}

/// Validate the normalized observability document before submitting it as a
/// control-plane version field. Wrangler normalization enforces these bounds,
/// but native `of.toml` can author the typed shape directly and control-plane
/// deploy does not pass through standalone snapshot validation.
pub fn validate_plane_observability(value: &serde_json::Value) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    let object = value.as_object().ok_or("observability must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "enabled"
                | "logsEnabled"
                | "headSamplingRatePpm"
                | "invocationLogs"
                | "requestBodyCapture"
                | "requestBodyMaxBytes"
                | "requestBodyMaskContact"
        ) {
            return Err(format!("observability has unknown field '{key}'"));
        }
    }
    for key in ["enabled", "logsEnabled", "invocationLogs"] {
        if !object.get(key).is_some_and(|v| v.is_boolean()) {
            return Err(format!("observability.{key} must be a boolean"));
        }
    }
    // #478 capture keys are optional; validate only when present.
    for key in ["requestBodyCapture", "requestBodyMaskContact"] {
        if let Some(v) = object.get(key) {
            if !v.is_boolean() {
                return Err(format!("observability.{key} must be a boolean"));
            }
        }
    }
    if let Some(v) = object.get("requestBodyMaxBytes") {
        let n = v
            .as_u64()
            .ok_or("observability.requestBodyMaxBytes must be an integer")?;
        if !(1..=16384).contains(&n) {
            return Err("observability.requestBodyMaxBytes must be in [1,16384]".into());
        }
    }
    let ppm = object
        .get("headSamplingRatePpm")
        .and_then(|v| v.as_u64())
        .ok_or("observability.headSamplingRatePpm must be an integer")?;
    if ppm > 1_000_000 {
        return Err("observability.headSamplingRatePpm must be at most 1000000".into());
    }
    Ok(())
}

/// Extract the normalized `[version_metadata]` binding name. Unlike KV/R2/D1,
/// this is not a resource binding in the plane's `bindings` array: the plane
/// stores the env binding name in the version record and synthesizes the
/// runtime `{id, tag, timestamp}` object at render time.
pub fn plane_version_metadata(bindings: &serde_json::Value) -> Result<Option<String>, String> {
    match bindings.get("versionMetadata") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(name)) => {
            validate_binding_name(name)?;
            Ok(Some(name.clone()))
        }
        _ => Err("versionMetadata must be a binding-name string".into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneWorkflowDeclaration {
    pub name: String,
    pub binding: String,
    pub class_name: String,
    pub script_name: Option<String>,
    pub limits_steps: Option<u32>,
}

pub fn valid_plane_workflow_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate the normalized `[[workflows]]` array for the control-plane
/// resource API. The plane owns authoritative capability/cycle checks; this
/// local mirror exists so malformed config fails before any worker/resource
/// mutation.
pub fn plane_workflow_declarations(
    value: Option<&serde_json::Value>,
) -> Result<Vec<PlaneWorkflowDeclaration>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let entries = value
        .as_array()
        .ok_or("workflows must be an array of declaration objects")?;
    if entries.len() > 32 {
        return Err("control-plane deploy accepts at most 32 workflows per worker".into());
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut names = std::collections::BTreeSet::new();
    let mut bindings = std::collections::BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("workflows[{index}] must be an object"))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "name" | "binding" | "className" | "scriptName" | "limitsSteps"
            ) {
                return Err(format!("workflows[{index}] has unknown field '{key}'"));
            }
        }
        let name = object
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].name must be a string"))?;
        if !valid_plane_workflow_name(name) {
            return Err(format!(
                "workflows[{index}].name must match [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        let binding = object
            .get("binding")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].binding must be a string"))?;
        validate_binding_name(binding).map_err(|e| format!("workflows[{index}].binding: {e}"))?;
        let class_name = object
            .get("className")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].className must be a string"))?;
        validate_binding_name(class_name)
            .map_err(|e| format!("workflows[{index}].className: {e}"))?;
        let script_name = match object.get("scriptName") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => Some(value.clone()),
            _ => return Err(format!("workflows[{index}].scriptName must be a string")),
        };
        if let Some(script) = &script_name {
            if !valid_plane_worker_name(script) {
                return Err(format!(
                    "workflows[{index}].scriptName is not a valid control-plane worker name"
                ));
            }
        }
        let limits_steps = match object.get("limitsSteps") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => {
                let steps = value
                    .as_u64()
                    .ok_or_else(|| format!("workflows[{index}].limitsSteps must be an integer"))?;
                if !(1..=100_000).contains(&steps) {
                    return Err(format!(
                        "workflows[{index}].limitsSteps must be within 1..=100000"
                    ));
                }
                Some(u32::try_from(steps).expect("bounded by validation"))
            }
        };
        if !names.insert(name.to_string()) {
            return Err(format!("workflow name '{name}' is declared more than once"));
        }
        if !bindings.insert(binding.to_string()) {
            return Err(format!(
                "workflow binding '{binding}' is declared more than once"
            ));
        }
        out.push(PlaneWorkflowDeclaration {
            name: name.to_string(),
            binding: binding.to_string(),
            class_name: class_name.to_string(),
            script_name,
            limits_steps,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneDoClassDeclaration {
    pub class_name: String,
    pub enable_sql: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneDoTranslation {
    pub bindings: Vec<serde_json::Value>,
    pub classes: Vec<PlaneDoClassDeclaration>,
}

fn plane_do_class_name(value: &str, label: &str) -> Result<(), String> {
    validate_binding_name(value).map_err(|_| format!("{label} must be a valid JS identifier"))
}

fn plane_do_string_list(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    label: &str,
) -> Result<Vec<String>, String> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(rows)) => {
            rows.iter()
                .enumerate()
                .map(|(index, value)| {
                    value.as_str().map(str::to_string).ok_or_else(|| {
                        format!("{label}.{key}[{index}] must be a class-name string")
                    })
                })
                .collect()
        }
        _ => Err(format!("{label}.{key} must be an array")),
    }
}

fn parse_plane_do_migrations(
    value: Option<&serde_json::Value>,
) -> Result<Vec<PlaneDoClassDeclaration>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let entries = value
        .as_array()
        .ok_or("durableObjectMigrations must be an array")?;
    if entries.len() > 64 {
        return Err(
            "control-plane deploy accepts at most 64 durable-object migration entries".into(),
        );
    }
    let mut declared = BTreeMap::<String, bool>::new();
    for (index, entry) in entries.iter().enumerate() {
        let label = format!("durableObjectMigrations[{index}]");
        let object = entry
            .as_object()
            .ok_or_else(|| format!("{label} must be an object"))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "tag" | "newClasses" | "newSqliteClasses" | "renamedClasses" | "deletedClasses"
            ) {
                return Err(format!("{label} has unknown field '{key}'"));
            }
        }
        if let Some(tag) = object.get("tag") {
            if !tag.is_null() && !tag.is_string() {
                return Err(format!("{label}.tag must be a string"));
            }
        }
        for key in ["renamedClasses", "deletedClasses"] {
            let rows = match object.get(key) {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(serde_json::Value::Array(rows)) => rows.clone(),
                _ => return Err(format!("{label}.{key} must be an array")),
            };
            if !rows.is_empty() {
                return Err(format!(
                    "control-plane deploy supports additive durable-object migrations only; {label}.{key} requires explicit lifecycle ordering and is refused"
                ));
            }
        }
        for (key, enable_sql) in [("newClasses", false), ("newSqliteClasses", true)] {
            for class_name in plane_do_string_list(object, key, &label)? {
                plane_do_class_name(&class_name, &format!("{label}.{key} entry"))?;
                if declared.insert(class_name.clone(), enable_sql).is_some() {
                    return Err(format!(
                        "durable object class '{class_name}' is declared more than once"
                    ));
                }
            }
        }
    }
    if declared.len() > 64 {
        return Err(
            "control-plane deploy accepts at most 64 durable-object classes per worker".into(),
        );
    }
    Ok(declared
        .into_iter()
        .map(|(class_name, enable_sql)| PlaneDoClassDeclaration {
            class_name,
            enable_sql,
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlaneDoBindingInput {
    name: String,
    class_name: String,
    script_name: Option<String>,
}

fn parse_plane_do_bindings(
    value: Option<&serde_json::Value>,
) -> Result<Vec<PlaneDoBindingInput>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let entries = value
        .as_array()
        .ok_or("durableObjectBindings must be an array")?;
    if entries.len() > 64 {
        return Err("control-plane deploy accepts at most 64 durable-object bindings".into());
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut names = std::collections::BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let label = format!("durableObjectBindings[{index}]");
        let object = entry
            .as_object()
            .ok_or_else(|| format!("{label} must be an object"))?;
        for key in object.keys() {
            if !matches!(key.as_str(), "name" | "className" | "scriptName") {
                return Err(format!("{label} has unknown field '{key}'"));
            }
        }
        let name = object
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{label}.name must be a binding-name string"))?;
        validate_binding_name(name).map_err(|e| format!("{label}.name: {e}"))?;
        let class_name = object
            .get("className")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{label}.className must be a class-name string"))?;
        plane_do_class_name(class_name, &format!("{label}.className"))?;
        let script_name = match object.get("scriptName") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => Some(value.clone()),
            _ => return Err(format!("{label}.scriptName must be a worker-name string")),
        };
        if let Some(script) = &script_name {
            if !valid_plane_worker_name(script) {
                return Err(format!(
                    "{label}.scriptName is not a valid control-plane worker name"
                ));
            }
        }
        if !names.insert(name.to_string()) {
            return Err(format!(
                "durable object binding '{name}' is declared more than once"
            ));
        }
        out.push(PlaneDoBindingInput {
            name: name.to_string(),
            class_name: class_name.to_string(),
            script_name,
        });
    }
    Ok(out)
}

/// Validate Durable Object config without touching plane state. This is the
/// state-independent half of `translate_plane_durable_objects`: exact shapes,
/// additive-migration-only lifecycle ordering, class/binding uniqueness and
/// count bounds. Class existence and storage-mode reconciliation remain
/// trusted control-plane resolution steps.
pub fn validate_plane_durable_object_config(
    bindings_value: Option<&serde_json::Value>,
    migrations_value: Option<&serde_json::Value>,
) -> Result<(), String> {
    parse_plane_do_migrations(migrations_value)?;
    parse_plane_do_bindings(bindings_value)?;
    Ok(())
}

fn parse_plane_do_class_rows(
    value: &serde_json::Value,
    label: &str,
) -> Result<BTreeMap<String, bool>, String> {
    let rows = value
        .get("classes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("plane {label} response has no classes list"))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let class_name = row
            .get("className")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("plane {label} class row has no className"))?;
        plane_do_class_name(class_name, &format!("plane {label} className"))?;
        let enable_sql = row
            .get("enableSql")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| format!("plane {label} class row has invalid enableSql"))?;
        if out.insert(class_name.to_string(), enable_sql).is_some() {
            return Err(format!(
                "plane {label} response repeats class '{class_name}'"
            ));
        }
    }
    Ok(out)
}

/// Translate additive Durable Object config for control-plane deploy. The
/// plane owns the authoritative class rows; this function validates the whole
/// input before mutation, preflights existing storage modes, and emits the
/// version bindings plus additive declarations carried by deploy-source.
/// Rename/delete/transfer migrations remain explicit lifecycle operations and
/// are refused here rather than silently dropped or partially replayed.
pub async fn translate_plane_durable_objects(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker: &str,
    bindings_value: Option<&serde_json::Value>,
    migrations_value: Option<&serde_json::Value>,
) -> Result<PlaneDoTranslation, String> {
    let declarations = parse_plane_do_migrations(migrations_value)?;
    let inputs = parse_plane_do_bindings(bindings_value)?;
    if declarations.is_empty() && inputs.is_empty() {
        return Ok(PlaneDoTranslation {
            bindings: Vec::new(),
            classes: Vec::new(),
        });
    }

    let worker_segment = id_segment(worker)?;
    let own_path = format!(
        "/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/durable-object-classes"
    );
    let own_classes = match client.get(&own_path).await {
        Ok(value) => parse_plane_do_class_rows(&value, "durable-object-classes")?,
        Err(err) if err.contains("HTTP 404") => BTreeMap::new(),
        Err(err) => return Err(err),
    };
    for declaration in &declarations {
        if let Some(existing) = own_classes.get(&declaration.class_name) {
            if *existing != declaration.enable_sql {
                return Err(format!(
                    "durable object class '{}' already exists with enableSql={existing}; deploy will not mutate its storage mode",
                    declaration.class_name
                ));
            }
        }
    }
    let mut available_own = own_classes
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    for declaration in &declarations {
        available_own.insert(declaration.class_name.clone());
    }
    if available_own.len() > 64 {
        return Err(
            "control-plane deploy would exceed 64 durable-object classes per worker".into(),
        );
    }

    let mut external_targets = inputs
        .iter()
        .filter_map(|input| input.script_name.as_deref())
        .filter(|target| *target != worker)
        .collect::<std::collections::BTreeSet<_>>();
    let mut external_classes = BTreeMap::<String, BTreeMap<String, bool>>::new();
    for target in std::mem::take(&mut external_targets) {
        let target_segment = id_segment(target)?;
        let worker_path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{target_segment}");
        let detail = client.get(&worker_path).await.map_err(|err| {
            if err.contains("HTTP 404") {
                format!("durable object scriptName worker '{target}' not found")
            } else {
                err
            }
        })?;
        let active = detail.get("worker").is_some_and(|worker| {
            worker.get("status").and_then(|v| v.as_str()) == Some("ACTIVE")
                && worker
                    .get("activeVersionId")
                    .and_then(|v| v.as_str())
                    .is_some()
        });
        if !active {
            return Err(format!(
                "durable object scriptName worker '{target}' must be an ACTIVE control-plane worker with an active version"
            ));
        }
        let path = format!(
            "/api/v1/cells/{cell}/teams/{team}/workers/{target_segment}/durable-object-classes"
        );
        let value = client.get(&path).await?;
        external_classes.insert(
            target.to_string(),
            parse_plane_do_class_rows(&value, "target durable-object-classes")?,
        );
    }

    let mut bindings = Vec::with_capacity(inputs.len());
    for input in inputs {
        let target = input.script_name.as_deref().unwrap_or(worker);
        let declared = if target == worker {
            available_own.contains(&input.class_name)
        } else {
            external_classes
                .get(target)
                .is_some_and(|rows| rows.contains_key(&input.class_name))
        };
        if !declared {
            if target == worker {
                return Err(format!(
                    "durable object binding '{}' class '{}' is not declared by migrations or the existing plane worker",
                    input.name, input.class_name
                ));
            }
            return Err(format!(
                "durable object binding '{}' class '{}' is not declared by scriptName worker '{}'",
                input.name, input.class_name, target
            ));
        }
        bindings.push(serde_json::json!({
            "name": input.name,
            "type": "DO",
            "resourceId": format!("{team}:{target}:{}", input.class_name),
            "permissionRead": true,
            "permissionWrite": true,
        }));
    }
    Ok(PlaneDoTranslation {
        bindings,
        classes: declarations,
    })
}

/// Upsert workflow declarations through the plane's worker-scoped resource
/// API. Deploy deliberately never deletes rows absent from the config:
/// workflows own instance state, so removal is an explicit operator action.
pub async fn upsert_plane_workflows(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker: &str,
    declarations: &[PlaneWorkflowDeclaration],
) -> Result<usize, String> {
    let worker_segment = id_segment(worker)?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/workflows");
    for declaration in declarations {
        let mut body = serde_json::json!({
            "name": declaration.name,
            "className": declaration.class_name,
            "binding": declaration.binding,
        });
        if let Some(steps) = declaration.limits_steps {
            body["limitsSteps"] = serde_json::json!(steps);
        }
        if let Some(script) = &declaration.script_name {
            if script != worker {
                body["scriptName"] = serde_json::json!(script);
            }
        }
        client.post(&base, body).await?;
    }
    Ok(declarations.len())
}

fn valid_plane_secrets_store_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validate one Secrets Store target and derive its plane resource ref.
pub fn plane_secrets_store_target(store_id: &str, secret_name: &str) -> Result<String, String> {
    if !valid_plane_secrets_store_identifier(store_id) {
        return Err("Secrets Store storeId must match [A-Za-z0-9_.-]{1,100}".into());
    }
    if !valid_plane_secrets_store_identifier(secret_name) {
        return Err("Secrets Store secretName must match [A-Za-z0-9_.-]{1,100}".into());
    }
    let secret_ref = format!("secrets-store:{store_id}:{secret_name}");
    if secret_ref.len() > 256 {
        return Err("Secrets Store secretRef exceeds 256 characters".into());
    }
    Ok(secret_ref)
}

/// Plane Flagship app ids are stricter than standalone's generic identifier
/// rule because they render into wrapped-binding names plane-side.
pub fn valid_plane_flagship_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Extract normalized `[bindings].flagship` entries (`binding -> appId`) and
/// validate the plane app-id charset without touching network state.
pub fn plane_flagship_binding_apps(
    bindings: &serde_json::Value,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    match bindings.get("flagship") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(map)) => {
            for (name, value) in map {
                let app_id = value.as_str().ok_or_else(|| {
                    format!("[bindings].flagship.{name} must be an app-id string")
                })?;
                if !valid_plane_flagship_app_id(app_id) {
                    return Err(format!(
                        "flagship binding {name} appId must match [A-Za-z0-9_.:-]{{1,128}}"
                    ));
                }
                out.insert(name.clone(), app_id.to_string());
            }
        }
        _ => return Err("[bindings].flagship must be a binding-to-app-id object".into()),
    }
    Ok(out)
}

/// Return the bound Flagship apps that are neither declared by the deploying
/// project's `flagship.json` nor already present in the plane app store.
pub async fn missing_plane_flagship_apps(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    required: &std::collections::BTreeSet<String>,
    local: &std::collections::BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let unresolved: std::collections::BTreeSet<String> = required
        .iter()
        .filter(|id| !local.contains(*id))
        .cloned()
        .collect();
    if unresolved.is_empty() {
        return Ok(Vec::new());
    }
    let response = client
        .get(&format!("/api/v1/cells/{cell}/teams/{team}/flagship/apps"))
        .await?;
    let apps = response
        .get("apps")
        .and_then(|v| v.as_array())
        .ok_or("plane flagship app list response has an invalid shape")?;
    let mut existing = std::collections::BTreeSet::new();
    for app in apps {
        let app_id = app
            .get("appId")
            .and_then(|v| v.as_str())
            .ok_or("plane flagship app list response has an invalid appId")?;
        existing.insert(app_id.to_string());
    }
    Ok(unresolved
        .into_iter()
        .filter(|id| !existing.contains(id))
        .collect())
}

/// Upsert the explicitly file-provided Flagship apps. This mirrors the
/// standalone per-app merge semantics: named apps are overwritten, unnamed
/// apps are left untouched, and deploy never deletes store rows.
pub async fn upsert_plane_flagship_apps(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    apps: &[snapshot_protocol::compute_desired::FlagshipAppDesired],
) -> Result<usize, String> {
    for app in apps {
        if !valid_plane_flagship_app_id(&app.app_id) {
            return Err(format!(
                "flagship app '{}' does not match the plane app-id charset",
                app.app_id
            ));
        }
        let config: serde_json::Value = serde_json::from_str(&app.config).map_err(|_| {
            format!(
                "flagship app '{}' has invalid serialized config",
                app.app_id
            )
        })?;
        let segment = id_segment(&app.app_id)?;
        client
            .put(
                &format!("/api/v1/cells/{cell}/teams/{team}/flagship/apps/{segment}"),
                serde_json::json!({ "config": config }),
            )
            .await?;
    }
    Ok(apps.len())
}

/// Legacy deterministic name for an auto-provisioned resource:
/// `<worker>-<binding>` folded to the plane's id charset (lowercase
/// alphanumerics and hyphens, at most 63 chars). Binding names are JS
/// identifiers, so case folds and `_`/`$` become hyphens. This normalization
/// is not injective: different worker/binding pairs can fold to the same
/// name. Keep it only as the migration key for deployments created before
/// collision-resistant names existed.
fn legacy_generated_resource_name(worker: &str, binding: &str) -> String {
    let mut out = String::new();
    for c in format!("{worker}-{binding}").to_lowercase().chars() {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if c == '-' && out.ends_with('-') {
            continue;
        }
        out.push(c);
    }
    while out.starts_with('-') {
        out.remove(0);
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

/// Collision-resistant deterministic name for an auto-provisioned resource.
/// The readable prefix uses the legacy normalization, while the suffix is a
/// stable digest of the exact worker and binding strings with their boundary
/// preserved, separated by a double hyphen the legacy normalization cannot
/// emit. Retries of one logical binding therefore converge on the same
/// resource, but case, separator, boundary and truncation differences in the
/// original inputs do not.
fn generated_resource_name(worker: &str, binding: &str) -> String {
    generated_resource_name_with_scope(worker, binding, None)
}

/// Collision-resistant deterministic name for a newly auto-provisioned R2
/// bucket. R2 bucket names are globally unique in the plane, unlike KV and D1
/// resources whose names are scoped by team, so the digest also covers the
/// cell and team to keep two tenants deploying the same worker/binding pair
/// from deriving the same bucket name.
fn scoped_generated_resource_name(worker: &str, binding: &str, cell: &str, team: &str) -> String {
    generated_resource_name_with_scope(worker, binding, Some((cell, team)))
}

fn generated_resource_name_with_scope(
    worker: &str,
    binding: &str,
    scope: Option<(&str, &str)>,
) -> String {
    use sha2::Digest;

    const MAX_LEN: usize = 63;
    const SUFFIX_LEN: usize = 16;
    let mut base = legacy_generated_resource_name(worker, binding);
    let mut hasher = sha2::Sha256::new();
    hasher.update((worker.len() as u64).to_be_bytes());
    hasher.update(worker.as_bytes());
    if let Some((cell, team)) = scope {
        hasher.update(b"of-r2-team-scope");
        hasher.update((binding.len() as u64).to_be_bytes());
        hasher.update(binding.as_bytes());
        hasher.update((cell.len() as u64).to_be_bytes());
        hasher.update(cell.as_bytes());
        hasher.update((team.len() as u64).to_be_bytes());
        hasher.update(team.as_bytes());
    } else {
        hasher.update(binding.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    let suffix = &digest[..SUFFIX_LEN];
    let max_base_len = MAX_LEN - SUFFIX_LEN - 2;
    if base.len() > max_base_len {
        base.truncate(max_base_len);
        while base.ends_with('-') {
            base.pop();
        }
    }
    format!("{base}--{suffix}")
}

enum PlaneResourceTarget {
    Explicit(String),
    AutoProvision,
}

/// Parse the packed KV/R2/D1 target shape. Plain strings are explicit
/// user-facing names or ids; only the exact packed marker means the identifier
/// was omitted and automatic provisioning is allowed.
fn plane_resource_target(
    family: &str,
    target: &serde_json::Value,
    shape: &str,
) -> Result<PlaneResourceTarget, String> {
    match serde_json::from_value::<crate::worker_pkg::ResourceTargetToml>(target.clone()) {
        Ok(crate::worker_pkg::ResourceTargetToml::Explicit(target)) => {
            Ok(PlaneResourceTarget::Explicit(target))
        }
        Ok(crate::worker_pkg::ResourceTargetToml::AutoProvision(_)) => {
            Ok(PlaneResourceTarget::AutoProvision)
        }
        Err(_) => Err(format!(
            r#"[bindings.{family}] values must be {shape} or {{"autoProvision":true}}"#
        )),
    }
}

fn plane_resource_targets<'a>(
    family: &str,
    entries: &[(&'a str, &'a serde_json::Value)],
    shape: &str,
) -> Result<Vec<(&'a str, PlaneResourceTarget)>, String> {
    entries
        .iter()
        .map(|(name, target)| {
            plane_resource_target(family, target, shape).map(|parsed| (*name, parsed))
        })
        .collect()
}

fn worker_detail_active_bindings(detail: &serde_json::Value) -> Vec<&serde_json::Value> {
    if let Some(rows) = detail.get("bindings").and_then(|v| v.as_array()) {
        return rows.iter().collect();
    }
    let Some(versions) = detail.get("versions").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let active_id = detail
        .get("worker")
        .and_then(|worker| row_string(worker, "active_version_id", "activeVersionId"));
    if let Some(active_id) = active_id {
        if let Some(version) = versions
            .iter()
            .find(|version| row_string(version, "version_id", "versionId") == Some(active_id))
        {
            return version
                .get("bindings")
                .and_then(|v| v.as_array())
                .map(|rows| rows.iter().collect())
                .unwrap_or_default();
        }
    }
    versions
        .iter()
        .find(|version| {
            version
                .get("isActive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
        .and_then(|version| version.get("bindings"))
        .and_then(|v| v.as_array())
        .map(|rows| rows.iter().collect())
        .unwrap_or_default()
}

fn binding_resource_id(binding: &serde_json::Value) -> Option<&str> {
    binding
        .get("resourceId")
        .or_else(|| binding.get("resource_id"))
        .and_then(|v| v.as_str())
}

fn active_resource_id<'a>(
    detail: &'a serde_json::Value,
    resource_type: &str,
    binding_name: &str,
) -> Option<&'a str> {
    worker_detail_active_bindings(detail)
        .into_iter()
        .find(|binding| {
            binding.get("type").and_then(|v| v.as_str()) == Some(resource_type)
                && binding.get("name").and_then(|v| v.as_str()) == Some(binding_name)
        })
        .and_then(binding_resource_id)
}

fn resource_id_exists(
    list: &serde_json::Value,
    list_key: &str,
    id_key: &str,
    wanted: &str,
) -> Result<bool, String> {
    let rows = list
        .get(list_key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("plane response has no {list_key} list"))?;
    let camel_id = snake_to_camel(id_key);
    Ok(rows
        .iter()
        .any(|row| row_string(row, id_key, &camel_id) == Some(wanted)))
}

fn resource_name_for_id<'a>(
    list: &'a serde_json::Value,
    list_key: &str,
    id_key: &str,
    name_key: &str,
    wanted: &str,
) -> Result<Option<&'a str>, String> {
    let rows = list
        .get(list_key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("plane response has no {list_key} list"))?;
    let camel_id = snake_to_camel(id_key);
    let camel_name = snake_to_camel(name_key);
    Ok(rows
        .iter()
        .find(|row| row_string(row, id_key, &camel_id) == Some(wanted))
        .and_then(|row| row_string(row, name_key, &camel_name)))
}

async fn plane_worker_detail_if_exists(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker_name: &str,
) -> Result<Option<serde_json::Value>, String> {
    match client
        .get(&format!(
            "/api/v1/cells/{cell}/teams/{team}/workers/{worker_name}"
        ))
        .await
    {
        Ok(detail) => Ok(Some(detail)),
        Err(err) if err.contains("HTTP 404") => Ok(None),
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TeamResourceUse {
    worker_name: String,
    binding_name: String,
    resource_type: String,
    resource_id: String,
}

fn worker_detail_resource_evidence_bindings(detail: &serde_json::Value) -> Vec<&serde_json::Value> {
    let mut rows = worker_detail_active_bindings(detail);
    if let Some(versions) = detail.get("versions").and_then(|v| v.as_array()) {
        for version in versions {
            if let Some(bindings) = version.get("bindings").and_then(|v| v.as_array()) {
                rows.extend(bindings.iter());
            }
        }
    }
    rows
}

fn collect_resource_uses(
    users: &mut std::collections::BTreeSet<TeamResourceUse>,
    worker_name: &str,
    detail: &serde_json::Value,
) {
    for binding in worker_detail_resource_evidence_bindings(detail) {
        let Some(resource_type) = binding.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        if !matches!(resource_type, "KV" | "R2" | "D1") {
            continue;
        }
        let (Some(name), Some(resource_id)) = (
            binding.get("name").and_then(|v| v.as_str()),
            binding_resource_id(binding),
        ) else {
            continue;
        };
        users.insert(TeamResourceUse {
            worker_name: worker_name.to_string(),
            binding_name: name.to_string(),
            resource_type: resource_type.to_string(),
            resource_id: resource_id.to_string(),
        });
    }
}

/// Return every KV/R2/D1 worker/binding/resource reference the plane exposes
/// through the team's worker list and detail endpoints. Old automatic names
/// carried no ownership metadata, so these bindings are the only fleet-wide
/// ownership evidence an older plane exposes.
/// Active bindings are the primary evidence; returned inactive versions are
/// included too because they remain rollback or activation candidates. That
/// history is capped and can be pruned, so absence of a collision is not proof,
/// but a collision visible there must still fail closed.
async fn team_resource_uses(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker_name: &str,
    current_detail: &serde_json::Value,
) -> Result<std::collections::BTreeSet<TeamResourceUse>, String> {
    let mut users = std::collections::BTreeSet::new();
    collect_resource_uses(&mut users, worker_name, current_detail);
    let list = client
        .get(&format!("/api/v1/cells/{cell}/workers?teamId={team}"))
        .await?;
    let rows = list
        .get("workers")
        .and_then(|v| v.as_array())
        .ok_or("plane workers list response has no workers list")?;
    for row in rows {
        let name = row
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("plane workers list response has an invalid worker name")?;
        if name == worker_name || row.get("status").and_then(|v| v.as_str()) == Some("DELETED") {
            continue;
        }
        let detail = match plane_worker_detail_if_exists(client, cell, team, name).await? {
            Some(detail) => detail,
            None => continue,
        };
        collect_resource_uses(&mut users, name, &detail);
    }
    Ok(users)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InheritedAutoName {
    Stable,
    Legacy,
    Foreign,
}

fn inherited_auto_name(
    display: Option<&str>,
    generated: &str,
    previous_generated: Option<&str>,
    legacy_generated: &str,
) -> InheritedAutoName {
    match display {
        Some(display) if display == generated => InheritedAutoName::Stable,
        Some(display) if Some(display) == previous_generated => InheritedAutoName::Stable,
        Some(display) if display == legacy_generated => InheritedAutoName::Legacy,
        _ => InheritedAutoName::Foreign,
    }
}

fn foreign_inherited_auto_error(family: &str, binding_name: &str, resource_kind: &str) -> String {
    format!(
        "{family} binding {binding_name} is bound to a {resource_kind} that matches neither the legacy nor current automatic resource name; set an explicit target in the configuration to keep that {resource_kind} before deploying"
    )
}

fn validate_inherited_auto_resource(
    users: &std::collections::BTreeSet<TeamResourceUse>,
    worker_name: &str,
    family: &str,
    resource_type: &str,
    binding_name: &str,
    resource_kind: &str,
    resource_id: &str,
) -> Result<(), String> {
    let legacy_name = legacy_generated_resource_name(worker_name, binding_name);
    let conflicts: Vec<String> = users
        .iter()
        .filter(|use_| {
            use_.resource_type == resource_type
                && use_.resource_id == resource_id
                && (use_.worker_name != worker_name || use_.binding_name != binding_name)
                && legacy_generated_resource_name(&use_.worker_name, &use_.binding_name)
                    == legacy_name
        })
        .map(|use_| format!("{}/{}", use_.worker_name, use_.binding_name))
        .collect();
    if conflicts.is_empty() {
        return Ok(());
    }
    let mut shown: Vec<String> = conflicts.iter().take(3).cloned().collect();
    if conflicts.len() > shown.len() {
        shown.push(format!("and {} more", conflicts.len() - shown.len()));
    }
    Err(format!(
        "{family} binding {binding_name} is bound to a {resource_kind} also used by {}; automatic provisioning cannot prove which legacy binding owns it. Set an explicit target in the configuration to keep sharing it, or choose another {resource_kind} before deploying",
        shown.join(", ")
    ))
}

struct AutoResourcePlan {
    generated: String,
    prior_generated: Option<String>,
    inherited_id: Option<String>,
    inherited_name: Option<String>,
    ownership: Option<InheritedAutoName>,
}

impl AutoResourcePlan {
    /// Display name of the inherited resource, for the provisioning report.
    fn inherited_name(&self) -> &str {
        self.inherited_name.as_deref().unwrap_or(&self.generated)
    }
}

#[derive(Clone, Copy)]
struct AutoResourceFamily {
    family: &'static str,
    resource_type: &'static str,
    resource_kind: &'static str,
    inherited_label: &'static str,
    explicit_target: &'static str,
    list_key: &'static str,
    id_key: &'static str,
    name_key: &'static str,
}

const KV_AUTO_FAMILY: AutoResourceFamily = AutoResourceFamily {
    family: "KV",
    resource_type: "KV",
    resource_kind: "namespace",
    inherited_label: "namespace id",
    explicit_target: "namespace title or id",
    list_key: "namespaces",
    id_key: "namespace_id",
    name_key: "title",
};
const R2_AUTO_FAMILY: AutoResourceFamily = AutoResourceFamily {
    family: "R2",
    resource_type: "R2",
    resource_kind: "bucket",
    inherited_label: "bucket",
    explicit_target: "bucket name",
    list_key: "buckets",
    id_key: "bucket_name",
    name_key: "bucket_name",
};
const D1_AUTO_FAMILY: AutoResourceFamily = AutoResourceFamily {
    family: "D1",
    resource_type: "D1",
    resource_kind: "database",
    inherited_label: "database id",
    explicit_target: "database name or id",
    list_key: "databases",
    id_key: "database_id",
    name_key: "name",
};

fn plan_auto_resources(
    worker_name: &str,
    scope: Option<(&str, &str)>,
    current_detail: Option<&serde_json::Value>,
    targets: &[(&str, PlaneResourceTarget)],
    list: &serde_json::Value,
    family: AutoResourceFamily,
) -> Result<std::collections::BTreeMap<String, AutoResourcePlan>, String> {
    let mut plans = std::collections::BTreeMap::new();
    for (name, target) in targets {
        if !matches!(target, PlaneResourceTarget::AutoProvision) {
            continue;
        }
        let generated = match scope {
            Some((cell, team)) => scoped_generated_resource_name(worker_name, name, cell, team),
            None => generated_resource_name(worker_name, name),
        };
        // R2 resources created before team scoping used the unscoped digest
        // over worker/binding; keep accepting and reusing those names.
        let prior_generated = scope.map(|_| generated_resource_name(worker_name, name));
        let inherited = current_detail
            .and_then(|detail| active_resource_id(detail, family.resource_type, name))
            .map(str::to_string);
        let mut inherited_id = None;
        let mut ownership = None;
        let mut inherited_name = None;
        if let Some(bound) = inherited {
            if !resource_id_exists(list, family.list_key, family.id_key, &bound)? {
                return Err(format!(
                    "{} binding {name} is bound to {} '{bound}', but the plane no longer lists it; set an explicit {} before deploying",
                    family.family, family.inherited_label, family.explicit_target
                ));
            }
            let display = resource_name_for_id(
                list,
                family.list_key,
                family.id_key,
                family.name_key,
                &bound,
            )?;
            let own = inherited_auto_name(
                display,
                &generated,
                prior_generated.as_deref(),
                &legacy_generated_resource_name(worker_name, name),
            );
            if own == InheritedAutoName::Foreign {
                return Err(foreign_inherited_auto_error(
                    family.family,
                    name,
                    family.resource_kind,
                ));
            }
            inherited_name = display.map(str::to_string);
            inherited_id = Some(bound);
            ownership = Some(own);
        }
        plans.insert(
            (*name).to_string(),
            AutoResourcePlan {
                generated,
                prior_generated,
                inherited_id,
                inherited_name,
                ownership,
            },
        );
    }
    Ok(plans)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlannedResourceKind {
    KvNamespace,
    R2Bucket,
    D1Database,
    Queue,
}

impl PlannedResourceKind {
    fn label(self) -> &'static str {
        match self {
            Self::KvNamespace => "KV namespace",
            Self::R2Bucket => "R2 bucket",
            Self::D1Database => "D1 database",
            Self::Queue => "queue",
        }
    }
}

#[derive(Debug, Clone)]
struct PlannedResourceCreate {
    kind: PlannedResourceKind,
    name: String,
    delivery_delay_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
enum PlannedResourceRef {
    Resolved(String),
    Pending(usize),
}

impl PlannedResourceRef {
    fn placeholder_id(&self) -> String {
        match self {
            Self::Resolved(id) => id.clone(),
            Self::Pending(_) => String::new(),
        }
    }

    fn pending_index(&self) -> Option<usize> {
        match self {
            Self::Resolved(_) => None,
            Self::Pending(index) => Some(*index),
        }
    }
}

#[derive(Debug, Clone)]
struct PlannedPlaneBinding {
    value: serde_json::Value,
    pending_resource: Option<usize>,
}

#[derive(Debug, Clone)]
struct PlannedQueueConsumer {
    value: serde_json::Value,
    pending_queue: Option<usize>,
    pending_dead_letter_queue: Option<usize>,
}

/// Read-only resource translation plan for a control-plane deploy. Planning
/// performs list/detail reads and all config validation, then
/// [`execute_plane_resource_plan`] performs only the provision writes for
/// missing resources that the plan recorded.
#[derive(Debug, Clone, Default)]
pub struct PlaneResourcePlan {
    creates: Vec<PlannedResourceCreate>,
    bindings: Vec<PlannedPlaneBinding>,
    queue_consumers: Vec<PlannedQueueConsumer>,
    queue_list: Option<serde_json::Value>,
    pending_kv_namespaces: BTreeMap<String, usize>,
    pending_r2_buckets: BTreeMap<String, usize>,
    pending_d1_databases: BTreeMap<String, usize>,
    pending_queues: BTreeMap<String, usize>,
    reused: Vec<String>,
}

impl PlaneResourcePlan {
    fn schedule_create(
        &mut self,
        kind: PlannedResourceKind,
        name: &str,
        delivery_delay_seconds: Option<u64>,
    ) -> usize {
        let index = self.creates.len();
        self.creates.push(PlannedResourceCreate {
            kind,
            name: name.to_string(),
            delivery_delay_seconds,
        });
        index
    }

    fn record_reused(&mut self, description: String) {
        if !self.reused.contains(&description) {
            self.reused.push(description);
        }
    }

    /// Current binding rows. Before `execute_plane_resource_plan` runs, ids
    /// for resources still pending provisioning are empty placeholders; the
    /// names and types are final for validation.
    pub fn bindings(&self) -> Vec<serde_json::Value> {
        self.bindings
            .iter()
            .map(|entry| entry.value.clone())
            .collect()
    }

    /// Current translated queue-consumer rows, with pending queue ids filled
    /// once `execute_plane_resource_plan` runs.
    pub fn queue_consumers(&self) -> Vec<serde_json::Value> {
        self.queue_consumers
            .iter()
            .map(|entry| entry.value.clone())
            .collect()
    }
}

fn push_planned_binding(
    plan: &mut PlaneResourcePlan,
    names: &mut std::collections::BTreeSet<String>,
    binding: serde_json::Value,
    pending_resource: Option<usize>,
) -> Result<(), String> {
    let name = binding
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or("internal error: binding without name")?;
    validate_binding_name(name)?;
    if !names.insert(name.to_string()) {
        return Err(format!("binding name '{name}' is declared more than once"));
    }
    plan.bindings.push(PlannedPlaneBinding {
        value: binding,
        pending_resource,
    });
    Ok(())
}

struct PlannedQueueRef {
    identity: String,
    resource: PlannedResourceRef,
    name: String,
}

fn resolve_planned_queue(
    plan: &mut PlaneResourcePlan,
    list: &serde_json::Value,
    wanted: &str,
    delivery_delay_seconds: Option<u64>,
) -> Result<PlannedQueueRef, String> {
    if let Some((id, name)) = resolve_queue_row_opt(list, wanted)? {
        plan.record_reused(format!("queue '{name}' ({id})"));
        return Ok(PlannedQueueRef {
            identity: format!("id:{id}"),
            resource: PlannedResourceRef::Resolved(id),
            name,
        });
    }
    if let Some(&index) = plan.pending_queues.get(wanted) {
        if delivery_delay_seconds.is_some() && plan.creates[index].delivery_delay_seconds.is_none()
        {
            plan.creates[index].delivery_delay_seconds = delivery_delay_seconds;
        }
        return Ok(PlannedQueueRef {
            identity: format!("pending:{wanted}"),
            resource: PlannedResourceRef::Pending(index),
            name: wanted.to_string(),
        });
    }
    let index = plan.schedule_create(PlannedResourceKind::Queue, wanted, delivery_delay_seconds);
    plan.pending_queues.insert(wanted.to_string(), index);
    Ok(PlannedQueueRef {
        identity: format!("pending:{wanted}"),
        resource: PlannedResourceRef::Pending(index),
        name: wanted.to_string(),
    })
}

fn materialize_resource_plan(plan: &mut PlaneResourcePlan, ids: &[String]) {
    for binding in &mut plan.bindings {
        if let Some(index) = binding.pending_resource {
            binding.value["resourceId"] = serde_json::json!(ids[index]);
        }
    }
    for consumer in &mut plan.queue_consumers {
        if let Some(index) = consumer.pending_queue {
            consumer.value["queueId"] = serde_json::json!(ids[index]);
        }
        if let Some(index) = consumer.pending_dead_letter_queue {
            consumer.value["deadLetterQueueId"] = serde_json::json!(ids[index]);
        }
    }
}

async fn lookup_planned_resource_after_conflict(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    kind: PlannedResourceKind,
    name: &str,
) -> Result<Option<String>, String> {
    match kind {
        PlannedResourceKind::KvNamespace => {
            let list = client
                .get(&format!("/api/v1/cells/{cell}/kv/namespaces?teamId={team}"))
                .await?;
            resolve_named_resource_opt(&list, "namespaces", "namespace_id", "title", name)
        }
        PlannedResourceKind::R2Bucket => {
            let list = client
                .get(&format!("/api/v1/cells/{cell}/r2/buckets?teamId={team}"))
                .await?;
            let rows = list
                .get("buckets")
                .and_then(|v| v.as_array())
                .ok_or("plane response has no buckets list")?;
            let exists = rows.iter().any(|row| {
                row.get("bucket_name")
                    .or_else(|| row.get("bucketName"))
                    .and_then(|v| v.as_str())
                    == Some(name)
            });
            Ok(exists.then(|| name.to_string()))
        }
        PlannedResourceKind::D1Database => {
            let list = client
                .get(&format!("/api/v1/cells/{cell}/d1/databases?teamId={team}"))
                .await?;
            resolve_named_resource_opt(&list, "databases", "database_id", "name", name)
        }
        PlannedResourceKind::Queue => {
            let list = client
                .get(&format!("/api/v1/cells/{cell}/queues?teamId={team}"))
                .await?;
            Ok(resolve_queue_row_opt(&list, name)?.map(|(id, _)| id))
        }
    }
}

struct ExecutedPlannedResource {
    id: String,
    reused: bool,
}

async fn execute_planned_resource_create(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    create: &PlannedResourceCreate,
) -> Result<ExecutedPlannedResource, String> {
    let result = match create.kind {
        PlannedResourceKind::KvNamespace => {
            let created = client
                .post(
                    &format!("/api/v1/cells/{cell}/kv/namespaces"),
                    serde_json::json!({"teamId": team, "title": create.name}),
                )
                .await?;
            created_kv_namespace_id(&created)
                .map(str::to_string)
                .ok_or("plane kv create response has no namespace id")?
        }
        PlannedResourceKind::R2Bucket => {
            client
                .post(
                    &format!("/api/v1/cells/{cell}/r2/buckets"),
                    serde_json::json!({"teamId": team, "bucketName": create.name}),
                )
                .await?;
            create.name.clone()
        }
        PlannedResourceKind::D1Database => {
            let created = client
                .post(
                    &format!("/api/v1/cells/{cell}/d1/databases"),
                    serde_json::json!({"teamId": team, "name": create.name}),
                )
                .await?;
            let database = created
                .get("database")
                .ok_or("plane d1 create response has no database_id")?;
            row_string(database, "database_id", "databaseId")
                .map(str::to_string)
                .ok_or("plane d1 create response has no database_id")?
        }
        PlannedResourceKind::Queue => {
            let mut body = serde_json::json!({"teamId": team, "name": create.name});
            if let Some(delay) = create.delivery_delay_seconds {
                body["deliveryDelaySeconds"] = serde_json::json!(delay);
            }
            let created = client
                .post(&format!("/api/v1/cells/{cell}/queues"), body)
                .await?;
            let queue = created
                .get("queue")
                .ok_or("plane queue create response has no queue_id")?;
            row_string(queue, "queue_id", "queueId")
                .map(str::to_string)
                .ok_or("plane queue create response has no queue_id")?
        }
    };
    Ok(ExecutedPlannedResource {
        id: result,
        reused: false,
    })
}

fn provisioning_details(created: &[String], reused: &[String]) -> Option<String> {
    let mut details = Vec::new();
    if !created.is_empty() {
        details.push(format!("created this deploy: {}", created.join(", ")));
    }
    if !reused.is_empty() {
        details.push(format!("reused existing: {}", reused.join(", ")));
    }
    (!details.is_empty()).then(|| details.join("; "))
}

/// Provisioned resources from a deploy plan, reported on later deploy errors
/// so operators know what already exists before retrying.
#[derive(Debug, Clone, Default)]
pub struct PlaneProvisioningReport {
    created: Vec<String>,
    reused: Vec<String>,
}

impl PlaneProvisioningReport {
    /// Append the preserved-resource context to a later deploy failure.
    pub fn append_error_context(&self, err: String) -> String {
        match provisioning_details(&self.created, &self.reused) {
            Some(details) => format!(
                "{err}; {details}; existing resources were kept, retry the deploy to reuse them"
            ),
            None => err,
        }
    }
}

fn provisioning_error(action: &str, err: &str, created: &[String], reused: &[String]) -> String {
    let mut message = format!("plane resource provisioning failed while {action}: {err}");
    if let Some(details) = provisioning_details(created, reused) {
        message.push_str("; ");
        message.push_str(&details);
        message.push_str("; existing resources were kept, retry the deploy to reuse them");
    }
    message
}

/// Execute the missing-resource writes recorded by a read-only planning pass.
/// Existing or concurrently reused resources are never deleted.
pub async fn execute_plane_resource_plan(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    plan: &mut PlaneResourcePlan,
) -> Result<PlaneProvisioningReport, String> {
    let mut ids = Vec::with_capacity(plan.creates.len());
    let mut created = Vec::new();
    let mut reused = plan.reused.clone();
    for create in &plan.creates {
        let action = format!("creating {} '{}'", create.kind.label(), create.name);
        let outcome = match execute_planned_resource_create(client, cell, team, create).await {
            Ok(outcome) => outcome,
            Err(err) if err.contains("HTTP 409") => {
                match lookup_planned_resource_after_conflict(
                    client,
                    cell,
                    team,
                    create.kind,
                    &create.name,
                )
                .await
                {
                    Ok(Some(id)) => ExecutedPlannedResource { id, reused: true },
                    Ok(None) => return Err(provisioning_error(&action, &err, &created, &reused)),
                    Err(lookup_err) => {
                        let detail = format!("{err}; re-list after conflict failed: {lookup_err}");
                        return Err(provisioning_error(&action, &detail, &created, &reused));
                    }
                }
            }
            Err(err) => return Err(provisioning_error(&action, &err, &created, &reused)),
        };
        if outcome.reused {
            reused.push(format!(
                "{} '{}' ({})",
                create.kind.label(),
                create.name,
                outcome.id
            ));
        } else {
            created.push(format!(
                "{} '{}' ({})",
                create.kind.label(),
                create.name,
                outcome.id
            ));
        }
        ids.push(outcome.id);
    }
    materialize_resource_plan(plan, &ids);
    Ok(PlaneProvisioningReport { created, reused })
}

/// Plan the user-facing resource names in `[bindings]` into the plane's
/// server-minted ids without writing anything. KV/D1/queue accepts either
/// the display name or the id (ids win), while R2's wire resource id is the
/// bucket name.
///
/// Automatic provisioning mirrors Wrangler: when a binding carries the
/// packed `{"autoProvision": true}` omission marker, a missing KV/R2/D1
/// resource is planned for creation under a deterministic collision-resistant
/// name derived from the exact worker/binding pair (and, for R2 buckets whose
/// names are globally unique in the plane, the cell and team as well).
/// Re-deploys resolve that generated name directly instead of first trying a
/// same-named unrelated resource, and R2 also reuses buckets created under the
/// earlier unscoped worker/binding digest. A worker that already has an
/// automatic binding keeps its existing resource when ownership is unambiguous;
/// collision-prone legacy names shared by another automatic binding fail
/// closed for an explicit target. Inherited
/// ownership is classified with read-only lookups during planning, so those
/// failures happen before any resource is created. An explicitly declared
/// id/name that does not exist stays an error, even when it equals the
/// binding name, so typos still fail fast.
/// Queues are the exception: their wrangler `queue` name is the identity,
/// so a missing queue name is always planned for creation under that exact
/// name.
pub async fn plan_plane_bindings(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker_name: &str,
    bindings: &serde_json::Value,
) -> Result<PlaneResourcePlan, String> {
    let kv_cfg = object_entries(bindings.get("kv"));
    let r2_cfg = object_entries(bindings.get("r2"));
    let d1_cfg = object_entries(bindings.get("d1"));
    let queue_cfg = object_entries(bindings.get("queue"));
    let service_cfg = object_entries(bindings.get("service"));
    let secrets_store_cfg = match bindings.get("secretsStore") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].secretsStore must be a binding-to-config object".into()),
    };
    let vectorize_cfg = match bindings.get("vectorize") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].vectorize must be a binding-to-config object".into()),
    };
    let flagship_cfg = plane_flagship_binding_apps(bindings)?;
    let send_email_cfg = match bindings.get("sendEmail") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].sendEmail must be a binding-to-config object".into()),
    };
    let ratelimit_cfg = match bindings.get("ratelimit") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].ratelimit must be a binding-to-config object".into()),
    };
    let analytics_cfg = match bindings.get("analyticsEngine") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].analyticsEngine must be a binding-to-dataset object".into()),
    };
    let assets_cfg = match bindings.get("assets") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].assets must be a binding-to-manifest-digest object".into()),
    };
    let k2_cfg = match bindings.get("k2") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].k2 must be a binding-to-stream-name object".into()),
    };
    let hyperdrive_cfg = match bindings.get("hyperdrive") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].hyperdrive must be a binding-to-resource object".into()),
    };
    let pg_cfg = match bindings.get("pg") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            map.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>()
        }
        _ => return Err("[bindings].pg must be a binding-to-resource object".into()),
    };

    let kv_targets = plane_resource_targets("kv", &kv_cfg, "namespace titles or ids")?;
    let r2_targets = plane_resource_targets("r2", &r2_cfg, "bucket names")?;
    let d1_targets = plane_resource_targets("d1", &d1_cfg, "database names or ids")?;

    let has_auto_targets = kv_targets
        .iter()
        .chain(r2_targets.iter())
        .chain(d1_targets.iter())
        .any(|(_, target)| matches!(target, PlaneResourceTarget::AutoProvision));
    let current_worker_detail = if has_auto_targets {
        plane_worker_detail_if_exists(client, cell, team, worker_name).await?
    } else {
        None
    };

    let kv_list = if kv_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/kv/namespaces?teamId={team}"))
                .await?,
        )
    };
    let r2_list = if r2_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/r2/buckets?teamId={team}"))
                .await?,
        )
    };
    let d1_list = if d1_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/d1/databases?teamId={team}"))
                .await?,
        )
    };
    let queue_list = if queue_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/queues?teamId={team}"))
                .await?,
        )
    };
    let secrets_store_list = if secrets_store_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/teams/{team}/secrets-store"))
                .await?,
        )
    };
    let vectorize_list = if vectorize_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!(
                    "/api/v1/cells/{cell}/vectorize/indexes?teamId={team}"
                ))
                .await?,
        )
    };
    let k2_list = if k2_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/k2/streams?teamId={team}"))
                .await?,
        )
    };
    let hyperdrive_list = if hyperdrive_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/hyperdrive?teamId={team}"))
                .await?,
        )
    };
    let pg_list = if pg_cfg.is_empty() {
        None
    } else {
        Some(
            client
                .get(&format!("/api/v1/cells/{cell}/pg?teamId={team}"))
                .await?,
        )
    };

    let kv_auto_plans = match kv_list.as_ref() {
        Some(list) => plan_auto_resources(
            worker_name,
            None,
            current_worker_detail.as_ref(),
            &kv_targets,
            list,
            KV_AUTO_FAMILY,
        )?,
        None => std::collections::BTreeMap::new(),
    };
    let r2_auto_plans = match r2_list.as_ref() {
        Some(list) => plan_auto_resources(
            worker_name,
            Some((cell, team)),
            current_worker_detail.as_ref(),
            &r2_targets,
            list,
            R2_AUTO_FAMILY,
        )?,
        None => std::collections::BTreeMap::new(),
    };
    let d1_auto_plans = match d1_list.as_ref() {
        Some(list) => plan_auto_resources(
            worker_name,
            None,
            current_worker_detail.as_ref(),
            &d1_targets,
            list,
            D1_AUTO_FAMILY,
        )?,
        None => std::collections::BTreeMap::new(),
    };

    let all_auto_plans = [
        (&kv_auto_plans, KV_AUTO_FAMILY),
        (&r2_auto_plans, R2_AUTO_FAMILY),
        (&d1_auto_plans, D1_AUTO_FAMILY),
    ];
    let needs_team_scan = all_auto_plans
        .iter()
        .flat_map(|(plans, _)| plans.values())
        .any(|plan| plan.ownership == Some(InheritedAutoName::Legacy));
    if needs_team_scan {
        let users = team_resource_uses(
            client,
            cell,
            team,
            worker_name,
            current_worker_detail
                .as_ref()
                .expect("legacy inherited binding implies worker detail"),
        )
        .await?;
        for (plans, family) in all_auto_plans {
            for (binding_name, plan) in plans {
                if plan.ownership != Some(InheritedAutoName::Legacy) {
                    continue;
                }
                validate_inherited_auto_resource(
                    &users,
                    worker_name,
                    family.family,
                    family.resource_type,
                    binding_name,
                    family.resource_kind,
                    plan.inherited_id
                        .as_deref()
                        .expect("legacy ownership implies inherited resource"),
                )?;
            }
        }
    }

    let mut plan = PlaneResourcePlan {
        queue_list: queue_list.clone(),
        ..Default::default()
    };
    let mut names = std::collections::BTreeSet::new();
    macro_rules! push_binding {
        ($binding:expr) => {
            push_planned_binding(&mut plan, &mut names, $binding, None)
        };
    }

    for (name, target) in kv_targets {
        let list = kv_list
            .as_ref()
            .expect("kv list loaded when kv bindings exist");
        let resource = match target {
            PlaneResourceTarget::Explicit(wanted) => {
                match resolve_named_resource(list, "namespaces", "namespace_id", "title", &wanted) {
                    Ok(id) => {
                        plan.record_reused(format!("KV namespace '{wanted}' ({id})"));
                        PlannedResourceRef::Resolved(id)
                    }
                    Err(e) => {
                        return Err(format!(
                            "KV binding {name}: {e}; create it with `of kv namespace create`"
                        ));
                    }
                }
            }
            PlaneResourceTarget::AutoProvision => {
                // Inherited ownership was classified and validated read-only
                // above, before any resource is scheduled for creation.
                let auto = kv_auto_plans
                    .get(name)
                    .expect("automatic KV binding has a resource plan");
                if let Some(bound) = &auto.inherited_id {
                    plan.record_reused(format!(
                        "KV namespace '{}' ({bound})",
                        auto.inherited_name()
                    ));
                    PlannedResourceRef::Resolved(bound.clone())
                } else {
                    let generated = auto.generated.clone();
                    match resolve_named_resource_opt(
                        list,
                        "namespaces",
                        "namespace_id",
                        "title",
                        &generated,
                    ) {
                        Ok(Some(id)) => {
                            plan.record_reused(format!("KV namespace '{generated}' ({id})"));
                            PlannedResourceRef::Resolved(id)
                        }
                        Ok(None) => {
                            let index = match plan.pending_kv_namespaces.get(&generated) {
                                Some(&index) => index,
                                None => {
                                    let index = plan.schedule_create(
                                        PlannedResourceKind::KvNamespace,
                                        &generated,
                                        None,
                                    );
                                    plan.pending_kv_namespaces.insert(generated, index);
                                    index
                                }
                            };
                            PlannedResourceRef::Pending(index)
                        }
                        Err(e) => return Err(format!("KV binding {name}: {e}")),
                    }
                }
            }
        };
        let binding = serde_json::json!({
            "name": name,
            "type": "KV",
            "resourceId": resource.placeholder_id(),
        });
        push_planned_binding(&mut plan, &mut names, binding, resource.pending_index())?;
    }
    for (name, target) in r2_targets {
        let list = r2_list
            .as_ref()
            .expect("r2 list loaded when r2 bindings exist");
        let resource = match target {
            PlaneResourceTarget::Explicit(bucket) => {
                if resource_id_exists(list, "buckets", "bucket_name", &bucket)? {
                    plan.record_reused(format!("R2 bucket '{bucket}'"));
                    PlannedResourceRef::Resolved(bucket)
                } else {
                    return Err(format!(
                        "R2 binding {name}: bucket '{bucket}' not found; create it with `of r2 bucket create`"
                    ));
                }
            }
            PlaneResourceTarget::AutoProvision => {
                // Inherited ownership was classified and validated read-only
                // above, before any resource is scheduled for creation.
                let auto = r2_auto_plans
                    .get(name)
                    .expect("automatic R2 binding has a resource plan");
                if let Some(bound) = &auto.inherited_id {
                    plan.record_reused(format!("R2 bucket '{bound}'"));
                    PlannedResourceRef::Resolved(bound.clone())
                } else {
                    let existing =
                        if resource_id_exists(list, "buckets", "bucket_name", &auto.generated)? {
                            Some(auto.generated.clone())
                        } else if let Some(prior) = auto.prior_generated.as_deref() {
                            resource_id_exists(list, "buckets", "bucket_name", prior)?
                                .then(|| prior.to_string())
                        } else {
                            None
                        };
                    if let Some(existing) = existing {
                        plan.record_reused(format!("R2 bucket '{existing}'"));
                        PlannedResourceRef::Resolved(existing)
                    } else {
                        let generated = auto.generated.clone();
                        let index = match plan.pending_r2_buckets.get(&generated) {
                            Some(&index) => index,
                            None => {
                                let index = plan.schedule_create(
                                    PlannedResourceKind::R2Bucket,
                                    &generated,
                                    None,
                                );
                                plan.pending_r2_buckets.insert(generated, index);
                                index
                            }
                        };
                        PlannedResourceRef::Pending(index)
                    }
                }
            }
        };
        let binding = serde_json::json!({
            "name": name,
            "type": "R2",
            "resourceId": resource.placeholder_id(),
        });
        push_planned_binding(&mut plan, &mut names, binding, resource.pending_index())?;
    }
    for (name, target) in d1_targets {
        let list = d1_list
            .as_ref()
            .expect("d1 list loaded when d1 bindings exist");
        let resource = match target {
            PlaneResourceTarget::Explicit(wanted) => {
                match resolve_named_resource(list, "databases", "database_id", "name", &wanted) {
                    Ok(id) => {
                        plan.record_reused(format!("D1 database '{wanted}' ({id})"));
                        PlannedResourceRef::Resolved(id)
                    }
                    Err(e) => {
                        return Err(format!(
                            "D1 binding {name}: {e}; create it with `of d1 create`"
                        ));
                    }
                }
            }
            PlaneResourceTarget::AutoProvision => {
                // Inherited ownership was classified and validated read-only
                // above, before any resource is scheduled for creation.
                let auto = d1_auto_plans
                    .get(name)
                    .expect("automatic D1 binding has a resource plan");
                if let Some(bound) = &auto.inherited_id {
                    plan.record_reused(format!(
                        "D1 database '{}' ({bound})",
                        auto.inherited_name()
                    ));
                    PlannedResourceRef::Resolved(bound.clone())
                } else {
                    let generated = auto.generated.clone();
                    match resolve_named_resource_opt(
                        list,
                        "databases",
                        "database_id",
                        "name",
                        &generated,
                    ) {
                        Ok(Some(id)) => {
                            plan.record_reused(format!("D1 database '{generated}' ({id})"));
                            PlannedResourceRef::Resolved(id)
                        }
                        Ok(None) => {
                            let index = match plan.pending_d1_databases.get(&generated) {
                                Some(&index) => index,
                                None => {
                                    let index = plan.schedule_create(
                                        PlannedResourceKind::D1Database,
                                        &generated,
                                        None,
                                    );
                                    plan.pending_d1_databases.insert(generated, index);
                                    index
                                }
                            };
                            PlannedResourceRef::Pending(index)
                        }
                        Err(e) => return Err(format!("D1 binding {name}: {e}")),
                    }
                }
            }
        };
        let binding = serde_json::json!({
            "name": name,
            "type": "D1",
            "resourceId": resource.placeholder_id(),
        });
        push_planned_binding(&mut plan, &mut names, binding, resource.pending_index())?;
    }
    for (name, target) in queue_cfg {
        let (queue, delay) = match target {
            serde_json::Value::String(queue) => (queue.as_str(), None),
            serde_json::Value::Object(obj) => (
                obj.get("queue")
                    .and_then(|v| v.as_str())
                    .ok_or("[bindings.queue] table values require queue = \"name\"")?,
                obj.get("deliveryDelaySeconds").and_then(|v| v.as_u64()),
            ),
            _ => return Err("[bindings.queue] values must be queue names or tables".into()),
        };
        let list = queue_list
            .as_ref()
            .expect("queue list loaded when queue bindings exist");
        let resolved = resolve_planned_queue(&mut plan, list, queue, delay)?;
        let mut binding = serde_json::json!({
            "name": name,
            "type": "QUEUE",
            "resourceId": resolved.resource.placeholder_id(),
        });
        if let Some(delay) = delay {
            binding["deliveryDelaySeconds"] = serde_json::json!(delay);
        }
        push_planned_binding(
            &mut plan,
            &mut names,
            binding,
            resolved.resource.pending_index(),
        )?;
    }
    for (name, target) in service_cfg {
        let (service, entrypoint, props) = match target {
            serde_json::Value::String(service) => (service.as_str(), None, None),
            serde_json::Value::Object(obj) => {
                for key in obj.keys() {
                    if !matches!(key.as_str(), "service" | "entrypoint" | "props") {
                        return Err(format!("service binding {name} has unknown field '{key}'"));
                    }
                }
                let service = obj.get("service").and_then(|v| v.as_str()).ok_or_else(|| {
                    format!("service binding {name} requires service = \"worker-name\"")
                })?;
                let entrypoint = match obj.get("entrypoint") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(value)) => Some(value.as_str()),
                    _ => {
                        return Err(format!(
                            "service binding {name}.entrypoint must be a string"
                        ));
                    }
                };
                let props = match obj.get("props") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(value) => Some(value),
                };
                (service, entrypoint, props)
            }
            _ => return Err("service bindings must be worker names or tables".into()),
        };
        if !valid_plane_worker_name(service) {
            return Err(format!(
                "service binding {name} target is not a valid control-plane worker name"
            ));
        }
        let path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{service}");
        if let Err(err) = client.get(&path).await {
            if err.contains("HTTP 404") {
                return Err(format!(
                    "service binding {name} target worker '{service}' not found"
                ));
            }
            return Err(err);
        }
        if let Some(entrypoint) = entrypoint {
            if !snapshot_protocol::compute_desired::valid_service_entrypoint(entrypoint) {
                return Err(format!("service binding {name} has an invalid entrypoint"));
            }
        }
        let mut binding = serde_json::json!({
            "name": name,
            "type": "SERVICE",
            "resourceId": format!("{team}:{service}"),
        });
        if let Some(entrypoint) = entrypoint {
            binding["entrypoint"] = serde_json::json!(entrypoint);
        }
        if let Some(props) = props {
            if !snapshot_protocol::compute_desired::valid_service_props(props) {
                return Err(format!(
                    "service binding {name} props must be a JSON object of at most 8192 bytes"
                ));
            }
            let canonical = of_config::canonical::canonical_bytes(props);
            binding["props"] = serde_json::json!(String::from_utf8(canonical)
                .map_err(|_| "service props canonical JSON is not UTF-8")?);
        }
        push_binding!(binding)?;
    }
    for (name, config) in secrets_store_cfg {
        let object = config
            .as_object()
            .ok_or_else(|| format!("[bindings].secretsStore.{name} must be a config object"))?;
        for key in object.keys() {
            if !matches!(key.as_str(), "storeId" | "secretName") {
                return Err(format!(
                    "secrets-store binding {name} has unknown field '{key}'"
                ));
            }
        }
        let store_id = match object.get("storeId") {
            None | Some(serde_json::Value::Null) => "default",
            Some(serde_json::Value::String(value)) => value.as_str(),
            _ => {
                return Err(format!(
                    "secrets-store binding {name}.storeId must be a string"
                ));
            }
        };
        let secret_name = object
            .get("secretName")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("secrets-store binding {name}.secretName must be a string"))?;
        let secret_ref = plane_secrets_store_target(store_id, secret_name)
            .map_err(|e| format!("secrets-store binding {name}: {e}"))?;
        let list = secrets_store_list
            .as_ref()
            .expect("secrets-store list loaded when bindings exist");
        let rows = list
            .get("secrets")
            .and_then(|v| v.as_array())
            .ok_or("plane response has no secrets list")?;
        let exists = rows.iter().any(|row| {
            (row.get("store_id")
                .or_else(|| row.get("storeId"))
                .and_then(|v| v.as_str())
                == Some(store_id))
                && (row
                    .get("secret_name")
                    .or_else(|| row.get("secretName"))
                    .and_then(|v| v.as_str())
                    == Some(secret_name))
        });
        if !exists {
            return Err(format!(
                "secrets-store binding {name}: secret '{store_id}/{secret_name}' not found; create it with `of secrets-store put`"
            ));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "SECRETS_STORE",
            "resourceId": secret_ref,
            "storeId": store_id,
            "secretName": secret_name,
        }))?;
    }
    for (name, config) in vectorize_cfg {
        let object = config
            .as_object()
            .ok_or_else(|| format!("[bindings].vectorize.{name} must be a config object"))?;
        for key in object.keys() {
            if !matches!(key.as_str(), "index_name" | "dimensions" | "metric") {
                return Err(format!(
                    "vectorize binding {name} has unknown field '{key}'"
                ));
            }
        }
        let index_name = object
            .get("index_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("vectorize binding {name}.index_name must be a string"))?;
        if index_name.is_empty()
            || index_name.len() > 64
            || !index_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || index_name.starts_with('-')
            || index_name.ends_with('-')
        {
            return Err(format!(
                "vectorize binding {name}.index_name must be 1-64 lowercase kebab-case characters"
            ));
        }
        let dimensions = object
            .get("dimensions")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("vectorize binding {name}.dimensions must be an integer"))?;
        if !(1..=1536).contains(&dimensions) {
            return Err(format!(
                "vectorize binding {name}.dimensions must be within 1..=1536"
            ));
        }
        let metric = object
            .get("metric")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("vectorize binding {name}.metric must be a string"))?;
        if !matches!(metric, "cosine" | "euclidean" | "dot-product") {
            return Err(format!(
                "vectorize binding {name}.metric must be cosine, euclidean, or dot-product"
            ));
        }
        let list = vectorize_list
            .as_ref()
            .expect("vectorize list loaded when vectorize bindings exist");
        let rows = list
            .get("indexes")
            .and_then(|v| v.as_array())
            .ok_or("plane response has no indexes list")?;
        let index = rows
            .iter()
            .find(|row| row.get("name").and_then(|v| v.as_str()) == Some(index_name))
            .ok_or_else(|| {
                format!(
                    "vectorize binding {name}: index '{index_name}' not found; create it with `of vectorize create`"
                )
            })?;
        let index_id = index
            .get("index_id")
            .or_else(|| index.get("indexId"))
            .and_then(|v| v.as_str())
            .ok_or("plane vectorize index row has no index_id")?;
        let existing_dimensions = index
            .get("dimensions")
            .and_then(|v| v.as_u64())
            .ok_or("plane vectorize index row has invalid dimensions")?;
        let existing_metric = index
            .get("metric")
            .and_then(|v| v.as_str())
            .ok_or("plane vectorize index row has invalid metric")?;
        if existing_dimensions != dimensions || existing_metric != metric {
            return Err(format!(
                "vectorize binding {name}: index '{index_name}' has immutable dimensions/metric that do not match the config"
            ));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "VECTORIZE",
            "resourceId": index_id,
            "indexName": index_name,
            "dimensions": dimensions,
            "metric": metric,
        }))?;
    }
    for (name, target) in k2_cfg {
        let stream_name = target
            .as_str()
            .ok_or("[bindings].k2 values must be stream names")?;
        if !valid_plane_k2_stream_name(stream_name) {
            return Err(format!(
                "k2 binding {name}: stream '{stream_name}' must match [A-Za-z0-9_-]{{1,256}}"
            ));
        }
        let list = k2_list
            .as_ref()
            .expect("k2 list loaded when k2 bindings exist");
        let rows = list
            .get("streams")
            .and_then(|v| v.as_array())
            .ok_or("plane response has no streams list")?;
        let matches: Vec<&serde_json::Value> = rows
            .iter()
            .filter(|row| row.get("name").and_then(|v| v.as_str()) == Some(stream_name))
            .collect();
        let stream = match matches.as_slice() {
            [one] => *one,
            [] => {
                return Err(format!(
                    "k2 binding {name}: stream '{stream_name}' not found; create it with `of k2 create`"
                ));
            }
            _ => {
                return Err(format!(
                    "k2 binding {name}: stream name '{stream_name}' is ambiguous"
                ));
            }
        };
        let id = stream
            .get("stream_id")
            .or_else(|| stream.get("streamId"))
            .and_then(|v| v.as_str())
            .ok_or("plane k2 stream row has no stream_id")?;
        let segment = id_segment(id)?;
        let binding_info = client
            .get(&format!(
                "/api/v1/cells/{cell}/k2/streams/{segment}/binding"
            ))
            .await?;
        let resource_id = binding_info
            .get("binding")
            .and_then(|v| v.get("resourceId"))
            .and_then(|v| v.as_str())
            .ok_or("plane k2 binding response has no binding.resourceId")?;
        if resource_id != id {
            return Err(
                "plane k2 binding response resourceId does not match the resolved stream".into(),
            );
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "K2",
            "resourceId": resource_id,
            "permissionRead": true,
            "permissionWrite": true,
        }))?;
    }
    for (name, target) in hyperdrive_cfg {
        let wanted = target
            .as_str()
            .ok_or("[bindings].hyperdrive values must be hyperdrive names or ids")?;
        let list = hyperdrive_list
            .as_ref()
            .expect("hyperdrive list loaded when hyperdrive bindings exist");
        let id = resolve_named_resource(list, "hyperdrives", "hyperdrive_id", "name", wanted)
            .map_err(|e| {
                format!("hyperdrive binding {name}: {e}; create it with `of hyperdrive create`")
            })?;
        let segment = id_segment(&id)?;
        let binding_info = client
            .get(&format!(
                "/api/v1/cells/{cell}/hyperdrive/{segment}/binding"
            ))
            .await?;
        if binding_info
            .get("credentialConfigured")
            .and_then(|v| v.as_bool())
            != Some(true)
        {
            return Err(format!(
                "hyperdrive binding {name}: resource '{wanted}' has no credential; set it with `of hyperdrive credential` before deploying"
            ));
        }
        let resource_id = binding_info
            .get("binding")
            .and_then(|v| v.get("resourceId"))
            .and_then(|v| v.as_str())
            .ok_or("plane hyperdrive binding response has no binding.resourceId")?;
        let expected = format!("ofdb:{id}");
        if resource_id != expected {
            return Err(format!(
                "plane hyperdrive binding response resourceId does not match the resolved resource"
            ));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "HYPERDRIVE",
            "resourceId": resource_id,
            "permissionRead": true,
            "permissionWrite": true,
        }))?;
    }
    for (name, target) in pg_cfg {
        let wanted = target
            .as_str()
            .ok_or("[bindings].pg values must be PG tenant names or ids")?;
        let list = pg_list
            .as_ref()
            .expect("pg list loaded when pg bindings exist");
        let id = resolve_named_resource(list, "pgTenants", "pg_id", "name", wanted)
            .map_err(|e| format!("PG binding {name}: {e}; create it with `of pg create`"))?;
        let segment = id_segment(&id)?;
        let binding_info = client
            .get(&format!("/api/v1/cells/{cell}/pg/{segment}/binding"))
            .await?;
        if binding_info
            .get("credentialConfigured")
            .and_then(|v| v.as_bool())
            != Some(true)
        {
            return Err(format!(
                "PG binding {name}: tenant '{wanted}' has no credential; set it with `of pg credential` before deploying"
            ));
        }
        let resource_id = binding_info
            .get("binding")
            .and_then(|v| v.get("resourceId"))
            .and_then(|v| v.as_str())
            .ok_or("plane PG binding response has no binding.resourceId")?;
        let expected = format!("ofpg:{id}");
        if resource_id != expected {
            return Err(
                "plane PG binding response resourceId does not match the resolved tenant".into(),
            );
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "PG",
            "resourceId": resource_id,
            "permissionRead": true,
            "permissionWrite": true,
        }))?;
    }
    for (name, app_id) in flagship_cfg {
        push_binding!(serde_json::json!({
            "name": name,
            "type": "FLAGSHIP",
            "resourceId": app_id,
        }))?;
    }
    for (name, config) in send_email_cfg {
        let object = config
            .as_object()
            .ok_or_else(|| format!("[bindings].sendEmail.{name} must be a config object"))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "destinationAddress" | "allowedDestinationAddresses" | "allowedSenderAddresses"
            ) {
                return Err(format!(
                    "send-email binding {name} has unknown field '{key}'"
                ));
            }
        }
        let destination = match object.get("destinationAddress") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => Some(value.clone()),
            _ => {
                return Err(format!(
                    "send-email binding {name}.destinationAddress must be a string"
                ));
            }
        };
        let list = |key: &str| -> Result<Vec<String>, String> {
            match object.get(key) {
                None | Some(serde_json::Value::Null) => Ok(Vec::new()),
                Some(serde_json::Value::Array(values)) => values
                    .iter()
                    .map(|value| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            format!("send-email binding {name}.{key} entries must be strings")
                        })
                    })
                    .collect(),
                _ => Err(format!("send-email binding {name}.{key} must be an array")),
            }
        };
        let allowed_destinations = list("allowedDestinationAddresses")?;
        let allowed_senders = list("allowedSenderAddresses")?;
        if destination.is_some() && !allowed_destinations.is_empty() {
            return Err(format!(
                "send-email binding {name} cannot set both destinationAddress and allowedDestinationAddresses"
            ));
        }
        for address in destination
            .iter()
            .chain(allowed_destinations.iter())
            .chain(allowed_senders.iter())
        {
            if !valid_email(address) {
                return Err(format!(
                    "send-email binding {name} has an invalid email address"
                ));
            }
        }
        let mut out = serde_json::json!({
            "name": name,
            "type": "SEND_EMAIL",
            "resourceId": name,
        });
        if let Some(value) = destination {
            out["destinationAddress"] = serde_json::Value::String(value);
        }
        if !allowed_destinations.is_empty() {
            out["allowedDestinationAddresses"] = serde_json::json!(allowed_destinations);
        }
        if !allowed_senders.is_empty() {
            out["allowedSenderAddresses"] = serde_json::json!(allowed_senders);
        }
        push_binding!(out)?;
    }
    for (name, config) in ratelimit_cfg {
        let object = config
            .as_object()
            .ok_or_else(|| format!("[bindings].ratelimit.{name} must be a config object"))?;
        for key in object.keys() {
            if !matches!(key.as_str(), "namespaceId" | "limit" | "period") {
                return Err(format!(
                    "rate-limit binding {name} has unknown field '{key}'"
                ));
            }
        }
        let namespace_id = object
            .get("namespaceId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("rate-limit binding {name}.namespaceId must be a string"))?;
        if namespace_id.is_empty()
            || namespace_id.len() > 32
            || !namespace_id.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!(
                "rate-limit binding {name}.namespaceId must be 1..32 decimal digits"
            ));
        }
        let limit = object
            .get("limit")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("rate-limit binding {name}.limit must be an integer"))?;
        if !(1..=1_000_000).contains(&limit) {
            return Err(format!(
                "rate-limit binding {name}.limit must be within 1..=1000000"
            ));
        }
        let period = object
            .get("period")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("rate-limit binding {name}.period must be an integer"))?;
        if period != 10 && period != 60 {
            return Err(format!("rate-limit binding {name}.period must be 10 or 60"));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "RATELIMIT",
            "resourceId": format!("{namespace_id}:{limit}:{period}"),
        }))?;
    }
    for (name, dataset) in analytics_cfg {
        let dataset = dataset.as_str().ok_or_else(|| {
            format!("[bindings].analyticsEngine.{name} must be a dataset-name string")
        })?;
        if dataset.is_empty()
            || dataset.len() > 256
            || !dataset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!(
                "analytics engine binding {name} dataset must match [A-Za-z0-9_]{{1,256}}"
            ));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "ANALYTICS_ENGINE",
            "resourceId": dataset,
        }))?;
    }
    for (name, digest) in assets_cfg {
        let digest = digest.as_str().ok_or_else(|| {
            format!("[bindings].assets.{name} must be a lowercase hex sha256 manifest digest")
        })?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "asset binding {name} manifest digest must be 64 lowercase hex characters"
            ));
        }
        push_binding!(serde_json::json!({
            "name": name,
            "type": "ASSETS",
            "resourceId": digest,
            "permissionRead": true,
            "permissionWrite": false,
        }))?;
    }
    for (key, label, ty, resource_id) in [
        ("workerLoaders", "worker loader", "WORKER_LOADER", "loader"),
        ("unsafeEvals", "unsafe-eval", "UNSAFE_EVAL", "unsafe-eval"),
        ("images", "images", "IMAGES", "images"),
        ("browser", "browser", "BROWSER", "browser"),
        ("ai", "workers-ai", "AI", "ai"),
    ] {
        let Some(value) = bindings.get(key) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let rows = value
            .as_array()
            .ok_or_else(|| format!("[bindings].{key} must be an array of binding names"))?;
        for (index, row) in rows.iter().enumerate() {
            let name = row.as_str().ok_or_else(|| {
                format!("[bindings].{key}[{index}] must be a binding-name string")
            })?;
            validate_binding_name(name).map_err(|e| format!("{label} binding {name}: {e}"))?;
            push_binding!(serde_json::json!({
                "name": name,
                "type": ty,
                "resourceId": resource_id,
            }))?;
        }
    }
    if plan.bindings.len() > 64 {
        return Err("control-plane deploy accepts at most 64 resource bindings".into());
    }
    plan.bindings
        .sort_by(|a, b| a.value["name"].as_str().cmp(&b.value["name"].as_str()));
    Ok(plan)
}

/// Translate bindings and execute any planned provisioning writes in one step.
/// Deploy uses [`plan_plane_bindings`] plus a separate
/// [`execute_plane_resource_plan`] call after all deploy validation passes.
pub async fn translate_plane_bindings(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker_name: &str,
    bindings: &serde_json::Value,
) -> Result<Vec<serde_json::Value>, String> {
    let mut plan = plan_plane_bindings(client, cell, team, worker_name, bindings).await?;
    execute_plane_resource_plan(client, cell, team, &mut plan).await?;
    Ok(plan.bindings())
}

/// Plane version tags share the JavaScript/zod `.max(128)` length
/// semantics, which count UTF-16 code units rather than bytes or Unicode
/// scalar values.
pub fn validate_plane_version_tag(tag: &str) -> Result<(), String> {
    if tag.encode_utf16().count() > 128 {
        return Err("--tag must be at most 128 UTF-16 code units".into());
    }
    Ok(())
}

pub fn valid_plane_worker_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Resolve normalized tail-consumer entries (`{service = "worker-name"}`) to
/// control-plane worker ids. The plane's worker id is deterministic
/// (`team:name`), but the target is still fetched first so a typo cannot create
/// a dangling trace consumer.
pub async fn translate_plane_tail_consumers(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    current_worker: &str,
    value: Option<&serde_json::Value>,
    label: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let rows = value
        .as_array()
        .ok_or_else(|| format!("{label} must be an array"))?;
    if rows.len() > 16 {
        return Err(format!("{label} accepts at most 16 entries"));
    }
    let mut out = Vec::with_capacity(rows.len());
    let mut seen = std::collections::BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let object = row
            .as_object()
            .ok_or_else(|| format!("{label}[{index}] must be an object"))?;
        for key in object.keys() {
            if key != "service" {
                return Err(format!("{label}[{index}] has unknown field '{key}'"));
            }
        }
        let service = object
            .get("service")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{label}[{index}].service must be a worker name"))?;
        if !valid_plane_worker_name(service) {
            return Err(format!(
                "{label}[{index}].service is not a valid control-plane worker name"
            ));
        }
        if service == current_worker {
            return Err(format!(
                "{label}[{index}] cannot target the deploying worker itself"
            ));
        }
        let path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{service}");
        if let Err(err) = client.get(&path).await {
            if err.contains("HTTP 404") {
                return Err(format!(
                    "{label}[{index}] target worker '{service}' not found"
                ));
            }
            return Err(err);
        }
        let id = format!("{team}:{service}");
        if !seen.insert(id.clone()) {
            return Err(format!(
                "{label}[{index}] duplicates target worker '{service}'"
            ));
        }
        out.push(id);
    }
    Ok(out)
}

fn queue_row_identity(row: &serde_json::Value) -> Option<(String, String)> {
    let id = row_string(row, "queue_id", "queueId")?;
    let name = row.get("name").and_then(|v| v.as_str())?;
    Some((id.to_string(), name.to_string()))
}

fn resolve_queue_row_opt(
    list: &serde_json::Value,
    wanted: &str,
) -> Result<Option<(String, String)>, String> {
    let rows = list
        .get("queues")
        .and_then(|v| v.as_array())
        .ok_or("plane response has no queues list")?;
    let mut by_id: Option<(String, String)> = None;
    let mut by_name = Vec::new();
    for row in rows {
        let Some((id, name)) = queue_row_identity(row) else {
            continue;
        };
        if id == wanted {
            // A row whose name also equals the selector is the same row,
            // not a shadowing name match.
            if by_id.is_none() {
                by_id = Some((id, name));
            }
            continue;
        }
        if name == wanted {
            by_name.push((id, name));
        }
    }
    if let Some(found) = by_id {
        if by_name.is_empty() {
            return Ok(Some(found));
        }
        return Err(format!("queue name '{wanted}' is ambiguous; use its id"));
    }
    match by_name.as_slice() {
        [(id, name)] => Ok(Some((id.clone(), name.clone()))),
        [] => Ok(None),
        _ => Err(format!("queue name '{wanted}' is ambiguous; use its id")),
    }
}

#[cfg(test)]
fn resolve_queue_row(list: &serde_json::Value, wanted: &str) -> Result<(String, String), String> {
    resolve_queue_row_opt(list, wanted)?.ok_or_else(|| format!("queue '{wanted}' not found"))
}

fn queue_consumer_u64(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    index: usize,
    maximum: u64,
) -> Result<Option<u64>, String> {
    let Some(value) = object.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let number = value
        .as_u64()
        .ok_or_else(|| format!("queueConsumers[{index}].{key} must be an integer"))?;
    if number > maximum {
        return Err(format!(
            "queueConsumers[{index}].{key} must be at most {maximum}"
        ));
    }
    Ok(Some(number))
}

/// Plan normalized `queueConsumers` config into the plane's version schema.
/// Queue ids are server-minted, so names resolve against the listed set and
/// missing queues are only scheduled for creation; no write happens until the
/// whole deploy plan has been validated and executed.
pub async fn plan_plane_queue_consumers(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    value: Option<&serde_json::Value>,
    plan: &mut PlaneResourcePlan,
) -> Result<(), String> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let rows = value.as_array().ok_or("queueConsumers must be an array")?;
    if rows.len() > 100 {
        return Err("queueConsumers accepts at most 100 entries".into());
    }
    if rows.is_empty() {
        return Ok(());
    }
    let list = match &plan.queue_list {
        Some(list) => list.clone(),
        None => {
            let list = client
                .get(&format!("/api/v1/cells/{cell}/queues?teamId={team}"))
                .await?;
            plan.queue_list = Some(list.clone());
            list
        }
    };
    let mut seen = std::collections::BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let object = row
            .as_object()
            .ok_or_else(|| format!("queueConsumers[{index}] must be an object"))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "queue"
                    | "deadLetterQueue"
                    | "maxBatchSize"
                    | "maxBatchTimeoutMs"
                    | "maxRetries"
                    | "retryDelaySeconds"
                    | "maxConcurrency"
            ) {
                return Err(format!("queueConsumers[{index}] has unknown field '{key}'"));
            }
        }
        let wanted = object
            .get("queue")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("queueConsumers[{index}].queue must be a non-empty string"))?;
        let resolved = resolve_planned_queue(plan, &list, wanted, None)?;
        if !seen.insert(resolved.identity.clone()) {
            return Err(format!(
                "queueConsumers[{index}] duplicates queue '{}'",
                resolved.name
            ));
        }
        let dead_letter = match object.get("deadLetterQueue") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_str().filter(|v| !v.is_empty()).ok_or_else(|| {
                format!("queueConsumers[{index}].deadLetterQueue must be a non-empty string")
            })?),
        };
        let dead_letter = match dead_letter {
            None => None,
            Some(wanted) => Some(resolve_planned_queue(plan, &list, wanted, None)?),
        };
        if let Some(dead) = &dead_letter {
            if dead.identity == resolved.identity {
                return Err(format!(
                    "queueConsumers[{index}] deadLetterQueue must differ from queue"
                ));
            }
        }
        let max_batch_size = queue_consumer_u64(object, "maxBatchSize", index, 100)?
            .map(|v| {
                if v == 0 {
                    Err(format!(
                        "queueConsumers[{index}].maxBatchSize must be at least 1"
                    ))
                } else {
                    Ok(v)
                }
            })
            .transpose()?;
        let max_batch_timeout_ms = queue_consumer_u64(object, "maxBatchTimeoutMs", index, 60_000)?;
        if max_batch_timeout_ms.is_some_and(|v| v % 1000 != 0) {
            return Err(format!(
                "queueConsumers[{index}].maxBatchTimeoutMs must be whole seconds"
            ));
        }
        let max_retries = queue_consumer_u64(object, "maxRetries", index, 100)?;
        let retry_delay_seconds = queue_consumer_u64(object, "retryDelaySeconds", index, 86_400)?;
        let max_concurrency = queue_consumer_u64(object, "maxConcurrency", index, 1000)?
            .map(|v| {
                if v == 0 {
                    Err(format!(
                        "queueConsumers[{index}].maxConcurrency must be at least 1"
                    ))
                } else {
                    Ok(v)
                }
            })
            .transpose()?;
        let mut translated = serde_json::json!({
            "queueId": resolved.resource.placeholder_id(),
            "queueName": resolved.name,
        });
        if let Some(dead) = &dead_letter {
            translated["deadLetterQueueId"] = serde_json::json!(dead.resource.placeholder_id());
        }
        if let Some(v) = max_batch_size {
            translated["maxBatchSize"] = serde_json::json!(v);
        }
        if let Some(v) = max_batch_timeout_ms {
            translated["maxBatchTimeoutMs"] = serde_json::json!(v);
        }
        if let Some(v) = max_retries {
            translated["maxRetries"] = serde_json::json!(v);
        }
        if let Some(v) = retry_delay_seconds {
            translated["retryDelaySeconds"] = serde_json::json!(v);
        }
        if let Some(v) = max_concurrency {
            translated["maxConcurrency"] = serde_json::json!(v);
        }
        plan.queue_consumers.push(PlannedQueueConsumer {
            value: translated,
            pending_queue: resolved.resource.pending_index(),
            pending_dead_letter_queue: dead_letter
                .as_ref()
                .and_then(|dead| dead.resource.pending_index()),
        });
    }
    Ok(())
}

/// Translate queue consumers and immediately execute any planned provisioning.
pub async fn translate_plane_queue_consumers(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    value: Option<&serde_json::Value>,
) -> Result<Vec<serde_json::Value>, String> {
    let mut plan = PlaneResourcePlan::default();
    plan_plane_queue_consumers(client, cell, team, value, &mut plan).await?;
    execute_plane_resource_plan(client, cell, team, &mut plan).await?;
    Ok(plan.queue_consumers())
}

/// The namespace id in a plane `POST kv/namespaces` response. Older planes
/// return `namespace_id`; current ones return camelCase `namespaceId`.
fn created_kv_namespace_id(created: &serde_json::Value) -> Option<&str> {
    row_string(created.get("namespace")?, "namespace_id", "namespaceId")
}

fn row_string<'a>(row: &'a serde_json::Value, snake: &str, camel: &str) -> Option<&'a str> {
    row.get(snake)
        .or_else(|| row.get(camel))
        .and_then(|v| v.as_str())
}

pub fn snake_to_camel(raw: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for ch in raw.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn valid_plane_k2_stream_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Resolve a user-supplied resource selector that may be either the
/// server-minted id or the display name. Ambiguous display names fail
/// closed: deleting by a guessed duplicate would be irreversible. A
/// selector that is one row's id and a different row's display name is
/// likewise ambiguous and fails closed, so a shadowing display name
/// cannot redirect an operator to the id row.
fn resolve_named_resource_opt(
    list: &serde_json::Value,
    list_key: &str,
    id_key: &str,
    name_key: &str,
    wanted: &str,
) -> Result<Option<String>, String> {
    let rows = list
        .get(list_key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("plane response has no {list_key} list"))?;
    let camel_id = snake_to_camel(id_key);
    let camel_name = snake_to_camel(name_key);
    let mut by_id: Vec<usize> = Vec::new();
    let mut by_name: Vec<usize> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if row_string(row, id_key, &camel_id) == Some(wanted) {
            by_id.push(index);
        }
        if row_string(row, name_key, &camel_name) == Some(wanted) {
            by_name.push(index);
        }
    }
    if !by_id.is_empty() {
        if by_name.iter().any(|index| !by_id.contains(index)) {
            return Err(format!("resource name '{wanted}' is ambiguous; use its id"));
        }
        return Ok(Some(wanted.to_string()));
    }
    let matches: Vec<&str> = by_name
        .iter()
        .filter_map(|index| row_string(&rows[*index], id_key, &camel_id))
        .collect();
    match matches.as_slice() {
        [one] => Ok(Some((*one).to_string())),
        [] => Ok(None),
        _ => Err(format!("resource name '{wanted}' is ambiguous; use its id")),
    }
}

pub fn resolve_named_resource(
    list: &serde_json::Value,
    list_key: &str,
    id_key: &str,
    name_key: &str,
    wanted: &str,
) -> Result<String, String> {
    resolve_named_resource_opt(list, list_key, id_key, name_key, wanted)?
        .ok_or_else(|| format!("resource '{wanted}' not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> String {
        "a".repeat(64)
    }

    #[test]
    fn profile_name_validation() {
        validate_profile_name("local").unwrap();
        validate_profile_name("prod-1.example_com").unwrap();
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("-bad").is_err());
        assert!(validate_profile_name("bad/name").is_err());
        assert!(validate_profile_name("bad name").is_err());
    }

    #[test]
    fn token_validation() {
        validate_token(&token()).unwrap();
        assert!(validate_token("short").is_err());
        assert!(validate_token(&format!("{} ", token())).is_err());
        assert!(validate_token(&format!("{}\n", token())).is_err());
    }

    #[test]
    fn plane_error_text_never_reaches_the_terminal_as_control_bytes() {
        let json = serde_json::json!({
            "error": {
                "code": "BOOM\u{1b}]0;owned\u{7}",
                "message": "upstream said \u{9b}2J\u{7f}no",
            }
        });
        let rendered = plane_error_str(500, &json, "");
        assert!(
            !rendered
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "{rendered:?}"
        );
        assert!(rendered.contains("\\u{1b}]0;owned\\u{7}"), "{rendered}");
        assert!(rendered.contains("\\u{9b}2J\\u{7f}no"), "{rendered}");
    }

    #[test]
    fn non_json_error_bodies_are_escaped_too() {
        let rendered = plane_error_str(502, &serde_json::Value::Null, "bad \u{1b}[2J gateway");
        assert_eq!(rendered, "plane API HTTP 502: bad \\u{1b}[2J gateway");
        assert_eq!(
            plane_error_str(503, &serde_json::Value::Null, ""),
            "plane API HTTP 503: empty error response"
        );
    }

    #[test]
    fn url_validation_accepts_loopback_http_and_https() {
        assert_eq!(
            validate_plane_url("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            validate_plane_url("https://plane.example.com/").unwrap(),
            "https://plane.example.com"
        );
        assert!(validate_plane_url("http://plane.example.com").is_err());
        assert!(validate_plane_url("https://user@plane.example.com").is_err());
        assert!(validate_plane_url("https://plane.example.com/api").is_err());
        assert!(validate_plane_url("ftp://127.0.0.1").is_err());
    }

    #[test]
    fn plane_url_loopback_classification_covers_proxy_bypass() {
        // Loopback targets must bypass environment proxies (#552): any
        // of these shapes routed through HTTP_PROXY would expose the
        // bearer token to the proxy.
        for url in [
            "http://127.0.0.1:8787",
            "http://127.0.0.2:8787",
            "http://[::1]:8787",
            "http://localhost:8787",
            "http://app.localhost:8787",
            "https://127.0.0.1:8443",
            "https://localhost:8443",
        ] {
            assert!(plane_url_is_loopback(url), "{url} must bypass proxies");
        }
        for url in [
            "https://plane.example.com",
            "https://127.0.0.1.example.com",
            "http://plane.example.com",
            "not a url",
        ] {
            assert!(!plane_url_is_loopback(url), "{url} must keep proxy rules");
        }
    }

    #[test]
    fn created_kv_namespace_id_accepts_both_casings() {
        let snake =
            serde_json::json!({"namespace": {"namespace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa"}});
        let camel = serde_json::json!({"namespace": {"namespaceId": "bbbbbbbbbbbbbbbbbbbbbbbbbb"}});
        assert_eq!(
            created_kv_namespace_id(&snake),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            created_kv_namespace_id(&camel),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(
            created_kv_namespace_id(&serde_json::json!({"namespace": {}})),
            None
        );
        assert_eq!(created_kv_namespace_id(&serde_json::json!({})), None);
    }

    #[test]
    fn resolve_named_resource_by_id_or_unique_name() {
        let list = serde_json::json!({
            "databases": [
                {"database_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "one"},
                {"database_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "two"}
            ]
        });
        assert_eq!(
            resolve_named_resource(&list, "databases", "database_id", "name", "one").unwrap(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                "bbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
            .unwrap(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert!(
            resolve_named_resource(&list, "databases", "database_id", "name", "missing").is_err()
        );
    }

    #[test]
    fn resolve_named_resource_rejects_ambiguous_names() {
        let list = serde_json::json!({
            "queues": [
                {"queue_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "same"},
                {"queue_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "same"}
            ]
        });
        let err = resolve_named_resource(&list, "queues", "queue_id", "name", "same").unwrap_err();
        assert!(err.contains("ambiguous"));
    }

    #[test]
    fn resolve_named_resource_rejects_id_shadowed_by_other_rows_name() {
        // The selector is the first row's id and the second row's name:
        // it must fail closed in either row order.
        for list in [
            serde_json::json!({
                "databases": [
                    {"database_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "one"},
                    {"database_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"}
                ]
            }),
            serde_json::json!({
                "databases": [
                    {"database_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"},
                    {"database_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "one"}
                ]
            }),
        ] {
            let err = resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap_err();
            assert!(err.contains("ambiguous"), "{err}");
        }
    }

    #[test]
    fn resolve_named_resource_accepts_id_that_is_also_its_own_name() {
        let list = serde_json::json!({
            "databases": [
                {"database_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"database_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "two"}
            ]
        });
        assert_eq!(
            resolve_named_resource(
                &list,
                "databases",
                "database_id",
                "name",
                "aaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .unwrap(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn resolve_queue_row_rejects_id_shadowed_by_other_rows_name() {
        for list in [
            serde_json::json!({
                "queues": [
                    {"queue_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "one"},
                    {"queue_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"}
                ]
            }),
            serde_json::json!({
                "queues": [
                    {"queue_id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"},
                    {"queue_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "one"}
                ]
            }),
        ] {
            let err = resolve_queue_row(&list, "aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap_err();
            assert!(err.contains("ambiguous"), "{err}");
        }
        let list = serde_json::json!({
            "queues": [
                {"queue_id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "aaaaaaaaaaaaaaaaaaaaaaaaaa"}
            ]
        });
        assert_eq!(
            resolve_queue_row(&list, "aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()
            )
        );
    }

    #[test]
    fn module_type_inference_and_rejection() {
        assert_eq!(module_type_for("worker.js", None).unwrap(), "esModule");
        assert_eq!(module_type_for("worker.mjs", None).unwrap(), "esModule");
        assert_eq!(module_type_for("worker.cjs", None).unwrap(), "commonJs");
        assert_eq!(
            module_type_for("worker.dat", Some("esModule")).unwrap(),
            "esModule"
        );
        assert!(module_type_for("worker.json", None).is_err());
        assert!(module_type_for("worker.js", Some("text")).is_err());
    }

    async fn mock_plane_resources() -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut paths = Vec::new();
            for _ in 0..6 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                paths.push(path.clone());
                let body = if path.starts_with("/api/v1/cells/local/kv/namespaces") {
                    r#"{"data":{"namespaces":[{"namespace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","title":"cache-ns"}]}}"#
                } else if path.starts_with("/api/v1/cells/local/r2/buckets") {
                    r#"{"data":{"buckets":[{"bucket_name":"media"}]}}"#
                } else if path.starts_with("/api/v1/cells/local/d1/databases") {
                    r#"{"data":{"databases":[{"database_id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"maindb"}]}}"#
                } else if path.starts_with("/api/v1/cells/local/queues") {
                    r#"{"data":{"queues":[{"queue_id":"cccccccccccccccccccccccccc","name":"jobs"}]}}"#
                } else if path.starts_with(
                    "/api/v1/cells/local/k2/streams/dddddddddddddddddddddddddddddddd/binding",
                ) {
                    r#"{"data":{"binding":{"type":"K2","resourceId":"dddddddddddddddddddddddddddddddd","permissionRead":true,"permissionWrite":true}}}"#
                } else if path.starts_with("/api/v1/cells/local/k2/streams") {
                    r#"{"data":{"streams":[{"stream_id":"dddddddddddddddddddddddddddddddd","name":"events"}]}}"#
                } else {
                    r#"{"data":null,"error":{"code":"NOT_FOUND","message":"not found"}}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            paths
        });
        (format!("http://{addr}"), handle)
    }

    async fn one_shot_plane(body: &'static str) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            vec![format!("{method} {path}")]
        });
        (format!("http://{addr}"), server)
    }

    async fn scripted_plane(
        routes: Vec<(String, String, u16, String)>,
        expected_requests: usize,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut seen = Vec::new();
            for _ in 0..expected_requests {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (head, request_body) = read_http_request(&mut socket).await;
                let mut parts = head.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                if request_body.is_empty() {
                    seen.push(format!("{method} {path}"));
                } else {
                    seen.push(format!("{method} {path} {request_body}"));
                }
                let (status, body) = routes
                    .iter()
                    .find(|(route_method, route_path, _, _)| {
                        route_method == &method && path.starts_with(route_path)
                    })
                    .map(|(_, _, status, body)| (*status, body.clone()))
                    .unwrap_or_else(|| {
                        (
                            404,
                            r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
                        )
                    });
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            seen
        });
        (format!("http://{addr}"), server)
    }

    #[derive(Default)]
    struct MockPlaneState {
        kv: Vec<serde_json::Value>,
        buckets: Vec<serde_json::Value>,
        d1: Vec<serde_json::Value>,
        queues: Vec<serde_json::Value>,
        kv_conflict_once: bool,
        r2_fail_once: Option<u16>,
        r2_conflict_once: bool,
    }

    struct MockPlane {
        url: String,
        state: std::sync::Arc<std::sync::Mutex<MockPlaneState>>,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockPlane {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockPlane {
        async fn start(initial: MockPlaneState) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let state_for_task = state.clone();
            let requests_for_task = requests.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    let Some((method, path, body)) = read_mock_request(&mut socket).await else {
                        continue;
                    };
                    requests_for_task
                        .lock()
                        .unwrap()
                        .push(format!("{method} {path}"));
                    let (status, payload) = mock_plane_response(
                        &state_for_task,
                        &method,
                        &path,
                        body.as_deref().unwrap_or(&[]),
                    );
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    use tokio::io::AsyncWriteExt;
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            });
            Self {
                url: format!("http://{addr}"),
                state,
                requests,
                task,
            }
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn post_count(&self, prefix: &str) -> usize {
            let wanted = format!("POST {prefix}");
            self.requests()
                .iter()
                .filter(|request| request.as_str() == wanted)
                .count()
        }
    }

    async fn read_mock_request(
        socket: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, Option<Vec<u8>>)> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(index) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break index;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut parts = head.lines().next()?.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let body_start = head_end + 4;
        while buf.len() < body_start + content_length {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf
            .get(body_start..body_start + content_length)
            .map(|bytes| bytes.to_vec());
        Some((method, path, body))
    }

    fn mock_plane_response(
        state: &std::sync::Mutex<MockPlaneState>,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, String) {
        let body: serde_json::Value =
            serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        let mut state = state.lock().unwrap();
        let ok =
            |value: serde_json::Value| (200u16, serde_json::json!({"data": value}).to_string());
        let not_found = || {
            (
                404u16,
                r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.to_string(),
            )
        };
        if method == "GET" && path.starts_with("/api/v1/cells/local/kv/namespaces") {
            return ok(serde_json::json!({"namespaces": state.kv}));
        }
        if method == "POST" && path == "/api/v1/cells/local/kv/namespaces" {
            let title = body["title"].as_str().unwrap_or("").to_string();
            let row = serde_json::json!({
                "namespace_id": format!("kv-{title}"),
                "title": title,
            });
            if state.kv_conflict_once {
                state.kv_conflict_once = false;
                if !state.kv.iter().any(|row| row["title"] == title) {
                    state.kv.push(row);
                }
                return (
                    409,
                    r#"{"error":{"code":"CONFLICT","message":"namespace already exists"}}"#
                        .to_string(),
                );
            }
            if !state.kv.iter().any(|row| row["title"] == title) {
                state.kv.push(row.clone());
            }
            return (
                201,
                serde_json::json!({"data": {"namespace": row}}).to_string(),
            );
        }
        if method == "GET" && path.starts_with("/api/v1/cells/local/r2/buckets") {
            let team = query_param(path, "teamId").unwrap_or_default();
            let buckets: Vec<serde_json::Value> = state
                .buckets
                .iter()
                .filter(|row| {
                    row.get("team_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("local")
                        == team
                })
                .cloned()
                .collect();
            return ok(serde_json::json!({"buckets": buckets}));
        }
        if method == "POST" && path == "/api/v1/cells/local/r2/buckets" {
            if let Some(status) = state.r2_fail_once.take() {
                return (
                    status,
                    r#"{"error":{"code":"BOOM","message":"simulated create failure"}}"#.to_string(),
                );
            }
            let name = body["bucketName"].as_str().unwrap_or("").to_string();
            let team = body["teamId"].as_str().unwrap_or("").to_string();
            let row = serde_json::json!({"bucket_name": name, "team_id": team});
            if state.buckets.iter().any(|row| row["bucket_name"] == name) {
                return (
                    409,
                    r#"{"error":{"code":"CONFLICT","message":"Bucket name already in use"}}"#
                        .to_string(),
                );
            }
            state.buckets.push(row.clone());
            if state.r2_conflict_once {
                state.r2_conflict_once = false;
                return (
                    409,
                    r#"{"error":{"code":"CONFLICT","message":"bucket already exists"}}"#
                        .to_string(),
                );
            }
            return (
                201,
                serde_json::json!({"data": {"bucket": row}}).to_string(),
            );
        }
        if method == "GET" && path.starts_with("/api/v1/cells/local/d1/databases") {
            return ok(serde_json::json!({"databases": state.d1}));
        }
        if method == "POST" && path == "/api/v1/cells/local/d1/databases" {
            let name = body["name"].as_str().unwrap_or("").to_string();
            let row = serde_json::json!({
                "database_id": format!("d1-{name}"),
                "name": name,
            });
            if !state.d1.iter().any(|row| row["name"] == name) {
                state.d1.push(row.clone());
            }
            return (
                201,
                serde_json::json!({"data": {"database": row}}).to_string(),
            );
        }
        if method == "GET" && path.starts_with("/api/v1/cells/local/queues") {
            return ok(serde_json::json!({"queues": state.queues}));
        }
        if method == "POST" && path == "/api/v1/cells/local/queues" {
            let name = body["name"].as_str().unwrap_or("").to_string();
            let existing = state.queues.iter().find(|row| row["name"] == name).cloned();
            let row = existing.unwrap_or_else(|| {
                let row = serde_json::json!({
                    "queue_id": format!("q-{name}"),
                    "name": name,
                });
                state.queues.push(row.clone());
                row
            });
            return (200, serde_json::json!({"data": {"queue": row}}).to_string());
        }
        not_found()
    }

    fn query_param(path: &str, key: &str) -> Option<String> {
        let (_, query) = path.split_once('?')?;
        query.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name == key).then(|| value.to_string())
        })
    }

    fn local_client(url: String) -> PlaneClient {
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        PlaneClient::new(&profile).unwrap()
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> (String, String) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..head_end]);
                let len = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= head_end + 4 + len {
                    break;
                }
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let Some(head_end) = text.find("\r\n\r\n") else {
            return (text, String::new());
        };
        (
            text[..head_end].to_string(),
            text[head_end + 4..].to_string(),
        )
    }

    fn dummy_client(url: String) -> PlaneClient {
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: Some("dummy-cell".into()),
            team_id: Some("dummy-tenant".into()),
        };
        PlaneClient::new(&profile).unwrap()
    }

    #[tokio::test]
    async fn plane_json_reads_reject_oversized_content_length_before_body() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_http_request(&mut socket).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    MAX_PLANE_RESPONSE_BYTES + 1
                );
                let _ = socket.write_all(head.as_bytes()).await;
            }
        });
        let client = dummy_client(format!("http://{addr}"));
        let path = "/api/v1/cells/dummy-cell/teams/dummy-tenant/workers";

        let err = client.get(path).await.unwrap_err();
        assert!(
            err.contains("read plane response: content-length")
                && err.contains(&(MAX_PLANE_RESPONSE_BYTES + 1).to_string())
                && err.contains("exceeds"),
            "unexpected get error: {err}"
        );
        let err = client.get_raw(path).await.unwrap_err();
        assert!(
            err.contains("read plane response: content-length")
                && err.contains(&(MAX_PLANE_RESPONSE_BYTES + 1).to_string())
                && err.contains("exceeds"),
            "unexpected get_raw error: {err}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn plane_json_read_accepts_a_body_at_the_cap() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let core = r#"{"data":true}"#;
        let padding_len = MAX_PLANE_RESPONSE_BYTES as usize - core.len();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_http_request(&mut socket).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                MAX_PLANE_RESPONSE_BYTES
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(core.as_bytes()).await;
            let chunk = vec![b' '; 16 * 1024];
            let mut remaining = padding_len;
            while remaining > 0 {
                let n = chunk.len().min(remaining);
                if socket.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                remaining -= n;
            }
        });
        let client = dummy_client(format!("http://{addr}"));

        let value = client
            .get("/api/v1/cells/dummy-cell/teams/dummy-tenant/workers")
            .await
            .unwrap();
        assert_eq!(value, serde_json::Value::Bool(true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn plane_json_read_bounds_unannounced_streaming_body() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_http_request(&mut socket).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n",
                )
                .await;
            let chunk = vec![b'x'; 16 * 1024];
            let mut remaining = MAX_PLANE_RESPONSE_BYTES + 1;
            while remaining > 0 {
                let n = (chunk.len() as u64).min(remaining) as usize;
                if socket.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                remaining -= n as u64;
            }
        });
        let client = dummy_client(format!("http://{addr}"));

        let err = client
            .get("/api/v1/cells/dummy-cell/teams/dummy-tenant/workers")
            .await
            .unwrap_err();
        assert!(
            err.contains("read plane response: body exceeds")
                && err.contains(&MAX_PLANE_RESPONSE_BYTES.to_string()),
            "unexpected streaming error: {err}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn signed_download_uses_separate_cap_before_body() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_http_request(&mut socket).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                MAX_SIGNED_ARTIFACT_DOWNLOAD_BYTES + 1
            );
            let _ = socket.write_all(head.as_bytes()).await;

            let (mut socket, _) = listener.accept().await.unwrap();
            read_http_request(&mut socket).await;
            let body = b"small artifact";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
        let client = dummy_client(format!("http://{addr}"));

        let err = client
            .get_signed_bytes("/api/transfer/artifacts/dummy?signature=test")
            .await
            .unwrap_err();
        assert!(
            err.contains("read signed download body: content-length")
                && err.contains(&(MAX_SIGNED_ARTIFACT_DOWNLOAD_BYTES + 1).to_string())
                && err.contains("exceeds"),
            "unexpected signed download error: {err}"
        );
        let bytes = client
            .get_signed_bytes("/api/transfer/artifacts/dummy?signature=test")
            .await
            .unwrap();
        assert_eq!(bytes, b"small artifact");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn idempotent_post_retries_gateway_failure_once() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for status in [503, 202] {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_http_request(&mut socket).await;
                let body = if status == 503 {
                    r#"{"error":{"code":"E2E","message":"try again"}}"#
                } else {
                    r#"{"data":{"opId":"op-retry"}}"#
                };
                bodies.push(body);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            bodies.len()
        });
        let profile = PlaneProfile {
            url: format!("http://{addr}"),
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = client
            .post_idempotent(
                "/api/v1/cells/local/r2/buckets/media/ops",
                serde_json::json!({"k":"v"}),
            )
            .await
            .unwrap();
        assert_eq!(out["opId"], "op-retry");
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn translate_bindings_resolves_core_resources() {
        let (url, server) = mock_plane_resources().await;
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        let client = PlaneClient::new(&profile).unwrap();
        let bindings = serde_json::json!({
            "kv": {"CACHE": "cache-ns"},
            "r2": {"BUCKET": "media"},
            "d1": {"DB": "maindb"},
            "queue": {"JOBS": {"queue": "jobs", "deliveryDelaySeconds": 5}},
            "k2": {"STREAM": "events"}
        });
        let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name":"BUCKET","type":"R2","resourceId":"media"}),
                serde_json::json!({"name":"CACHE","type":"KV","resourceId":"aaaaaaaaaaaaaaaaaaaaaaaaaa"}),
                serde_json::json!({"name":"DB","type":"D1","resourceId":"bbbbbbbbbbbbbbbbbbbbbbbbbb"}),
                serde_json::json!({"name":"JOBS","type":"QUEUE","resourceId":"cccccccccccccccccccccccccc","deliveryDelaySeconds":5}),
                serde_json::json!({"name":"STREAM","type":"K2","resourceId":"dddddddddddddddddddddddddddddddd","permissionRead":true,"permissionWrite":true}),
            ]
        );
        let paths = server.await.unwrap();
        assert_eq!(paths.len(), 6);
        assert!(paths[..4].iter().all(|p| p.contains("teamId=local")));
        assert!(paths[4].contains("/k2/streams?teamId=local"));
        assert!(paths[5].contains("/k2/streams/dddddddddddddddddddddddddddddddd/binding"));
    }

    #[tokio::test]
    async fn translate_bindings_auto_provisions_missing_resources() {
        let kv_generated = generated_resource_name("hello", "CACHE");
        let r2_generated = scoped_generated_resource_name("hello", "BUCKET", "local", "local");
        let d1_generated = generated_resource_name("hello", "DB");
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    404,
                    r#"{"error":{"code":"OF_WORKER_NOT_FOUND","message":"Worker not found"}}"#
                        .into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    r#"{"data":{"namespaces":[]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/r2/buckets".into(),
                    200,
                    r#"{"data":{"buckets":[]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/d1/databases".into(),
                    200,
                    r#"{"data":{"databases":[]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/queues".into(),
                    200,
                    r#"{"data":{"queues":[]}}"#.into(),
                ),
                (
                    "POST".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    201,
                    r#"{"data":{"namespace":{"namespace_id":"eeeeeeeeeeeeeeeeeeeeeeeeee"}}}"#
                        .into(),
                ),
                (
                    "POST".into(),
                    "/api/v1/cells/local/r2/buckets".into(),
                    201,
                    r#"{"data":{"bucket":{}}}"#.into(),
                ),
                (
                    "POST".into(),
                    "/api/v1/cells/local/d1/databases".into(),
                    201,
                    r#"{"data":{"database":{"database_id":"ffffffffffffffffffffffffff"}}}"#.into(),
                ),
                (
                    "POST".into(),
                    "/api/v1/cells/local/queues".into(),
                    201,
                    r#"{"data":{"queue":{"queue_id":"11111111111111111111111111"}}}"#.into(),
                ),
            ],
            9,
        )
        .await;
        let client = plane_client(url);
        // Missing-id bindings carry the packed omission marker; the queue
        // name is its identity. All four are absent plane-side.
        let bindings = serde_json::json!({
            "kv": {"CACHE": {"autoProvision": true}},
            "r2": {"BUCKET": {"autoProvision": true}},
            "d1": {"DB": {"autoProvision": true}},
            "queue": {"JOBS": "jobs"}
        });
        let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name":"BUCKET","type":"R2","resourceId":r2_generated}),
                serde_json::json!({"name":"CACHE","type":"KV","resourceId":"eeeeeeeeeeeeeeeeeeeeeeeeee"}),
                serde_json::json!({"name":"DB","type":"D1","resourceId":"ffffffffffffffffffffffffff"}),
                serde_json::json!({"name":"JOBS","type":"QUEUE","resourceId":"11111111111111111111111111"}),
            ]
        );
        let seen = server.await.unwrap();
        let expected = [
            "GET /api/v1/cells/local/teams/local/workers/hello",
            "GET /api/v1/cells/local/kv/namespaces?teamId=local",
            "GET /api/v1/cells/local/r2/buckets?teamId=local",
            "GET /api/v1/cells/local/d1/databases?teamId=local",
            "GET /api/v1/cells/local/queues?teamId=local",
            "POST /api/v1/cells/local/kv/namespaces",
            "POST /api/v1/cells/local/r2/buckets",
            "POST /api/v1/cells/local/d1/databases",
            "POST /api/v1/cells/local/queues",
        ];
        assert_eq!(seen.len(), expected.len(), "{seen:?}");
        for (request, prefix) in seen.iter().zip(expected) {
            assert!(
                request.starts_with(prefix),
                "{request} must start with {prefix}"
            );
        }
        let body = |index: usize| {
            serde_json::from_str::<serde_json::Value>(
                seen[index].splitn(3, ' ').nth(2).expect("POST body"),
            )
            .unwrap()
        };
        assert_eq!(
            body(5),
            serde_json::json!({"teamId":"local","title":kv_generated})
        );
        assert_eq!(
            body(6),
            serde_json::json!({"teamId":"local","bucketName":r2_generated})
        );
        assert_eq!(
            body(7),
            serde_json::json!({"teamId":"local","name":d1_generated})
        );
        assert_eq!(body(8), serde_json::json!({"teamId":"local","name":"jobs"}));
    }

    #[tokio::test]
    async fn translate_bindings_auto_reuses_existing_collision_resistant_resources() {
        for (family, binding, resource_type, resource_id, list_path, list_body) in [
            (
                "kv",
                "CACHE",
                "KV",
                "ns-stable".to_string(),
                "/api/v1/cells/local/kv/namespaces",
                serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-stable","title":generated_resource_name("hello", "CACHE")}]}}).to_string(),
            ),
            (
                "r2",
                "BUCKET",
                "R2",
                scoped_generated_resource_name("hello", "BUCKET", "local", "local"),
                "/api/v1/cells/local/r2/buckets",
                serde_json::json!({"data":{"buckets":[{"bucket_name":scoped_generated_resource_name("hello", "BUCKET", "local", "local")}]}}).to_string(),
            ),
            (
                "d1",
                "DB",
                "D1",
                "db-stable".to_string(),
                "/api/v1/cells/local/d1/databases",
                serde_json::json!({"data":{"databases":[{"database_id":"db-stable","name":generated_resource_name("hello", "DB")}]}}).to_string(),
            ),
        ] {
            let (url, server) = scripted_plane(
                vec![
                    (
                        "GET".into(),
                        "/api/v1/cells/local/teams/local/workers/hello".into(),
                        404,
                        r#"{"error":{"code":"OF_WORKER_NOT_FOUND","message":"Worker not found"}}"#
                            .into(),
                    ),
                    ("GET".into(), list_path.into(), 200, list_body),
                ],
                2,
            )
            .await;
            let client = plane_client(url);
            let out = translate_plane_bindings(
                &client,
                "local",
                "local",
                "hello",
                &serde_json::json!({family: {binding: {"autoProvision": true}}}),
            )
            .await
            .unwrap();
            assert_eq!(out.len(), 1, "{family}");
            assert_eq!(out[0]["type"], serde_json::json!(resource_type), "{family}");
            assert_eq!(out[0]["resourceId"], serde_json::json!(resource_id), "{family}");
            let seen = server.await.unwrap();
            assert_eq!(seen.len(), 2, "{family}: {seen:?}");
            assert!(
                seen.iter().all(|path| path.starts_with("GET ")),
                "existing generated resource must be reused without a create: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_malformed_resource_lists_before_creating() {
        for (family, binding, list_path, list_key) in [
            (
                "kv",
                "CACHE",
                "/api/v1/cells/local/kv/namespaces",
                "namespaces",
            ),
            ("r2", "BUCKET", "/api/v1/cells/local/r2/buckets", "buckets"),
            ("d1", "DB", "/api/v1/cells/local/d1/databases", "databases"),
        ] {
            let (url, server) = scripted_plane(
                vec![
                    (
                        "GET".into(),
                        "/api/v1/cells/local/teams/local/workers/hello".into(),
                        404,
                        r#"{"error":{"code":"OF_WORKER_NOT_FOUND","message":"Worker not found"}}"#
                            .into(),
                    ),
                    ("GET".into(), list_path.into(), 200, r#"{"data":{}}"#.into()),
                ],
                2,
            )
            .await;
            let client = plane_client(url);
            let err = translate_plane_bindings(
                &client,
                "local",
                "local",
                "hello",
                &serde_json::json!({family: {binding: {"autoProvision": true}}}),
            )
            .await
            .unwrap_err();
            assert!(
                err.contains(&format!("plane response has no {list_key} list")),
                "{family}: {err}"
            );
            let seen = server.await.unwrap();
            assert_eq!(seen.len(), 2, "{family}: {seen:?}");
            assert!(
                seen.iter().all(|path| path.starts_with("GET ")),
                "{family}: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn mixed_binding_validation_failure_creates_nothing() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"CACHE": {"autoProvision": true}},
            "r2": {"FILES": "missing-bucket"}
        });
        let err = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap_err();
        assert!(err.contains("bucket 'missing-bucket' not found"), "{err}");
        let requests = plane.requests();
        assert!(
            requests.iter().all(|request| request.starts_with("GET ")),
            "validation failure issued a write: {requests:?}"
        );
        assert!(requests
            .iter()
            .any(|request| request.starts_with("GET /api/v1/cells/local/kv/namespaces")));
        assert!(requests
            .iter()
            .any(|request| request.starts_with("GET /api/v1/cells/local/r2/buckets")));
    }

    #[tokio::test]
    async fn duplicate_binding_names_fail_before_provisioning() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"SHARED": {"autoProvision": true}},
            "r2": {"SHARED": {"autoProvision": true}}
        });
        let err = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap_err();
        assert!(
            err.contains("binding name 'SHARED' is declared more than once"),
            "{err}"
        );
        let requests = plane.requests();
        assert!(
            requests.iter().all(|request| request.starts_with("GET ")),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn later_invalid_service_reference_fails_before_provisioning() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"CACHE": {"autoProvision": true}},
            "service": {"API": "missing-worker"}
        });
        let err = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap_err();
        assert!(
            err.contains("service binding API target worker 'missing-worker' not found"),
            "{err}"
        );
        let requests = plane.requests();
        assert!(
            requests.iter().all(|request| request.starts_with("GET ")),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn invalid_queue_consumers_fail_before_provisioning() {
        let client_plane = MockPlane::start(MockPlaneState::default()).await;
        let client = local_client(client_plane.url.clone());
        let duplicate = serde_json::json!([
            {"queue": "dup-queue"},
            {"queue": "dup-queue"}
        ]);
        let err = translate_plane_queue_consumers(&client, "local", "local", Some(&duplicate))
            .await
            .unwrap_err();
        assert!(err.contains("duplicates queue 'dup-queue'"), "{err}");
        let invalid = serde_json::json!([
            {"queue": "new-queue", "maxBatchTimeoutMs": 1500}
        ]);
        let err = translate_plane_queue_consumers(&client, "local", "local", Some(&invalid))
            .await
            .unwrap_err();
        assert!(
            err.contains("maxBatchTimeoutMs must be whole seconds"),
            "{err}"
        );
        let self_dead_letter = serde_json::json!([
            {"queue": "new-queue", "deadLetterQueue": "new-queue"}
        ]);
        let err =
            translate_plane_queue_consumers(&client, "local", "local", Some(&self_dead_letter))
                .await
                .unwrap_err();
        assert!(
            err.contains("deadLetterQueue must differ from queue"),
            "{err}"
        );
        let requests = client_plane.requests();
        assert!(
            requests.iter().all(|request| request.starts_with("GET ")),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn valid_bindings_create_only_missing_resources() {
        let auto_kv = generated_resource_name("hello", "AUTO");
        let db = generated_resource_name("hello", "DB");
        let uploads = scoped_generated_resource_name("hello", "UPLOADS", "local", "local");
        let mut initial = MockPlaneState::default();
        initial.kv.push(serde_json::json!({
            "namespace_id": "ns-existing",
            "title": "cache-ns"
        }));
        initial
            .buckets
            .push(serde_json::json!({"bucket_name": "media"}));
        initial.queues.push(serde_json::json!({
            "queue_id": "q-existing",
            "name": "jobs"
        }));
        let plane = MockPlane::start(initial).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"CACHE": "cache-ns", "AUTO": {"autoProvision": true}},
            "r2": {"BUCKET": "media", "UPLOADS": {"autoProvision": true}},
            "d1": {"DB": {"autoProvision": true}},
            "queue": {"JOBS": "jobs", "NEW": "new-q"}
        });
        let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name": "AUTO", "type": "KV", "resourceId": format!("kv-{auto_kv}")}),
                serde_json::json!({"name": "BUCKET", "type": "R2", "resourceId": "media"}),
                serde_json::json!({"name": "CACHE", "type": "KV", "resourceId": "ns-existing"}),
                serde_json::json!({"name": "DB", "type": "D1", "resourceId": format!("d1-{db}")}),
                serde_json::json!({"name": "JOBS", "type": "QUEUE", "resourceId": "q-existing"}),
                serde_json::json!({"name": "NEW", "type": "QUEUE", "resourceId": "q-new-q"}),
                serde_json::json!({"name": "UPLOADS", "type": "R2", "resourceId": uploads}),
            ]
        );
        let requests = plane.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            4,
            "{requests:?}"
        );
        assert_eq!(
            plane.post_count("/api/v1/cells/local/kv/namespaces"),
            1,
            "{requests:?}"
        );
        assert_eq!(
            plane.post_count("/api/v1/cells/local/r2/buckets"),
            1,
            "{requests:?}"
        );
        assert_eq!(
            plane.post_count("/api/v1/cells/local/d1/databases"),
            1,
            "{requests:?}"
        );
        assert_eq!(
            plane.post_count("/api/v1/cells/local/queues"),
            1,
            "{requests:?}"
        );
        let state = plane.state.lock().unwrap();
        assert_eq!(state.kv.len(), 2);
        assert!(state.kv.iter().any(|row| row["title"] == "cache-ns"));
        assert_eq!(state.buckets.len(), 2);
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == "media"));
        assert_eq!(state.d1.len(), 1);
        assert_eq!(state.queues.len(), 2);
    }

    #[tokio::test]
    async fn binding_and_consumer_share_one_pending_queue_create() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "queue": {"JOBS": "jobs"}
        });
        let mut plan = plan_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        let consumers = serde_json::json!([
            {"queue": "jobs", "deadLetterQueue": "dlq"}
        ]);
        plan_plane_queue_consumers(&client, "local", "local", Some(&consumers), &mut plan)
            .await
            .unwrap();
        execute_plane_resource_plan(&client, "local", "local", &mut plan)
            .await
            .unwrap();
        assert_eq!(
            plan.bindings(),
            vec![serde_json::json!({
                "name": "JOBS",
                "type": "QUEUE",
                "resourceId": "q-jobs"
            })]
        );
        assert_eq!(
            plan.queue_consumers(),
            vec![serde_json::json!({
                "queueId": "q-jobs",
                "queueName": "jobs",
                "deadLetterQueueId": "q-dlq"
            })]
        );
        assert_eq!(
            plane.post_count("/api/v1/cells/local/queues"),
            2,
            "{:?}",
            plane.requests()
        );
    }

    #[tokio::test]
    async fn partial_create_failure_reports_created_and_retry_reuses_them() {
        let cache = generated_resource_name("hello", "CACHE");
        let uploads = scoped_generated_resource_name("hello", "UPLOADS", "local", "local");
        let mut initial = MockPlaneState::default();
        initial
            .buckets
            .push(serde_json::json!({"bucket_name": "media"}));
        initial.r2_fail_once = Some(500);
        let plane = MockPlane::start(initial).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"CACHE": {"autoProvision": true}},
            "r2": {"MEDIA": "media", "UPLOADS": {"autoProvision": true}}
        });
        let err = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap_err();
        assert!(err.contains("plane API HTTP 500"), "{err}");
        assert!(err.contains(&format!("KV namespace '{cache}'")), "{err}");
        assert!(err.contains("R2 bucket 'media'"), "{err}");
        assert!(err.contains("retry the deploy"), "{err}");
        let first_requests = plane.requests();
        assert!(
            !first_requests
                .iter()
                .any(|request| request.starts_with("DELETE ")),
            "{first_requests:?}"
        );
        {
            let state = plane.state.lock().unwrap();
            assert_eq!(state.kv.len(), 1);
            assert!(state
                .buckets
                .iter()
                .any(|row| row["bucket_name"] == "media"));
            assert!(!state
                .buckets
                .iter()
                .any(|row| row["bucket_name"] == uploads));
        }
        let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name": "CACHE", "type": "KV", "resourceId": format!("kv-{cache}")}),
                serde_json::json!({"name": "MEDIA", "type": "R2", "resourceId": "media"}),
                serde_json::json!({"name": "UPLOADS", "type": "R2", "resourceId": uploads}),
            ]
        );
        let all_requests = plane.requests();
        assert_eq!(
            all_requests
                .iter()
                .filter(|request| { request.as_str() == "POST /api/v1/cells/local/kv/namespaces" })
                .count(),
            1,
            "{all_requests:?}"
        );
        assert_eq!(
            all_requests
                .iter()
                .filter(|request| request.as_str() == "POST /api/v1/cells/local/r2/buckets")
                .count(),
            2,
            "{all_requests:?}"
        );
        assert!(
            !all_requests
                .iter()
                .any(|request| request.starts_with("DELETE ")),
            "{all_requests:?}"
        );
        let state = plane.state.lock().unwrap();
        assert!(state.kv.iter().any(|row| row["title"] == cache));
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == "media"));
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == uploads));
    }

    #[tokio::test]
    async fn create_conflict_reuses_concurrently_created_resources() {
        let cache = generated_resource_name("hello", "CACHE");
        let uploads = scoped_generated_resource_name("hello", "UPLOADS", "local", "local");
        let mut initial = MockPlaneState::default();
        initial.kv_conflict_once = true;
        initial.r2_conflict_once = true;
        let plane = MockPlane::start(initial).await;
        let client = local_client(plane.url.clone());
        let bindings = serde_json::json!({
            "kv": {"CACHE": {"autoProvision": true}},
            "r2": {"UPLOADS": {"autoProvision": true}}
        });
        let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name": "CACHE", "type": "KV", "resourceId": format!("kv-{cache}")}),
                serde_json::json!({"name": "UPLOADS", "type": "R2", "resourceId": uploads}),
            ]
        );
        let requests = plane.requests();
        assert!(
            !requests
                .iter()
                .any(|request| request.starts_with("DELETE ")),
            "{requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| { request.as_str() == "POST /api/v1/cells/local/kv/namespaces" })
                .count(),
            1,
            "{requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.as_str() == "POST /api/v1/cells/local/r2/buckets")
                .count(),
            1,
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn translate_bindings_auto_r2_stays_on_the_generated_bucket() {
        let generated = scoped_generated_resource_name("hello", "media", "local", "local");
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    404,
                    r#"{"error":{"code":"OF_WORKER_NOT_FOUND","message":"Worker not found"}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/r2/buckets".into(),
                    200,
                    format!(
                        r#"{{"data":{{"buckets":[{{"bucket_name":"{generated}"}},{{"bucket_name":"media"}}]}}}}"#
                    ),
                ),
            ],
            2,
        )
        .await;
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"r2": {"media": {"autoProvision": true}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"media","type":"R2","resourceId":generated})]
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            seen[0].starts_with("GET /api/v1/cells/local/teams/local/workers/hello"),
            "{seen:?}"
        );
        assert!(
            seen[1].starts_with("GET /api/v1/cells/local/r2/buckets"),
            "{seen:?}"
        );
    }

    fn detail_with_active_binding(resource_type: &str, binding: &str, resource_id: &str) -> String {
        serde_json::json!({
            "data": {
                "worker": {"activeVersionId": "v1"},
                "bindings": [{
                    "name": binding,
                    "type": resource_type,
                    "resourceId": resource_id,
                }],
                "versions": [],
            }
        })
        .to_string()
    }

    fn plane_client(url: String) -> PlaneClient {
        PlaneClient::new(&PlaneProfile {
            url,
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn translate_bindings_auto_inherits_unshared_legacy_resources() {
        for (family, binding, resource_type, resource_id, list_path, list_body) in [
            (
                "kv",
                "CACHE",
                "KV",
                "ns-legacy",
                "/api/v1/cells/local/kv/namespaces",
                serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-legacy","title":"hello-cache"}]}}).to_string(),
            ),
            (
                "r2",
                "BUCKET",
                "R2",
                "hello-bucket",
                "/api/v1/cells/local/r2/buckets",
                serde_json::json!({"data":{"buckets":[{"bucket_name":"hello-bucket"}]}}).to_string(),
            ),
            (
                "d1",
                "DB",
                "D1",
                "db-legacy",
                "/api/v1/cells/local/d1/databases",
                serde_json::json!({"data":{"databases":[{"database_id":"db-legacy","name":"hello-db"}]}}).to_string(),
            ),
        ] {
            let (url, server) = scripted_plane(
                vec![
                    (
                        "GET".into(),
                        "/api/v1/cells/local/teams/local/workers/hello".into(),
                        200,
                        detail_with_active_binding(resource_type, binding, resource_id),
                    ),
                    ("GET".into(), list_path.into(), 200, list_body),
                    (
                        "GET".into(),
                        "/api/v1/cells/local/workers?teamId=local".into(),
                        200,
                        r#"{"data":{"workers":[{"name":"hello","status":"ACTIVE"}]}}"#.into(),
                    ),
                ],
                3,
            )
            .await;
            let client = plane_client(url);
            let bindings = serde_json::json!({family: {binding: {"autoProvision": true}}});
            let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
                .await
                .unwrap();
            assert_eq!(out.len(), 1, "{family}");
            assert_eq!(out[0]["resourceId"], serde_json::json!(resource_id), "{family}");
            let seen = server.await.unwrap();
            assert_eq!(seen.len(), 3, "{family}: {seen:?}");
            assert!(seen.iter().all(|path| path.starts_with("GET ")), "{family}: {seen:?}");
        }
    }

    #[tokio::test]
    async fn translate_bindings_auto_inherits_collision_resistant_resource_without_scan() {
        let generated = generated_resource_name("hello", "CACHE");
        let detail = serde_json::json!({
            "data": {
                "worker": {"activeVersionId": "v2"},
                "bindings": [{
                    "name": "CACHE",
                    "type": "KV",
                    "resourceId": "ns-current",
                }],
                "versions": [{
                    "versionId": "v1",
                    "isActive": false,
                    "bindings": [{
                        "name": "CACHE",
                        "type": "KV",
                        "resourceId": "ns-legacy",
                    }],
                }],
            }
        })
        .to_string();
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    200,
                    detail,
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-current","title":generated}]}}).to_string(),
                ),
            ],
            2,
        )
        .await;
        let client = plane_client(url);
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"kv": {"CACHE": {"autoProvision": true}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"CACHE","type":"KV","resourceId":"ns-current"})]
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            !seen.iter().any(|path| path.contains("/workers?teamId=")),
            "collision-resistant ownership must not scan the team: {seen:?}"
        );
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_shared_legacy_resource() {
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop-api".into(),
                    200,
                    detail_with_active_binding("KV", "DATA", "ns-legacy"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-legacy","title":"shop-api-data"}]}}).to_string(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/workers?teamId=local".into(),
                    200,
                    r#"{"data":{"workers":[{"name":"shop-api","status":"ACTIVE"},{"name":"shop","status":"ACTIVE"}]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop".into(),
                    200,
                    detail_with_active_binding("KV", "API_DATA", "ns-legacy"),
                ),
            ],
            4,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "shop-api",
            &serde_json::json!({"kv": {"DATA": {"autoProvision": true}}}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("shop/API_DATA"), "{err}");
        assert!(
            err.contains("cannot prove which legacy binding owns it"),
            "{err}"
        );
        assert!(err.contains("Set an explicit target"), "{err}");
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen.iter().all(|path| path.starts_with("GET ")), "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_inactive_shared_legacy_version() {
        let inactive_detail = serde_json::json!({
            "data": {
                "worker": {"activeVersionId": "v2"},
                "bindings": [],
                "versions": [{
                    "versionId": "v1",
                    "isActive": false,
                    "bindings": [{
                        "name": "API_DATA",
                        "type": "KV",
                        "resourceId": "ns-legacy",
                    }],
                }],
            }
        })
        .to_string();
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop-api".into(),
                    200,
                    detail_with_active_binding("KV", "DATA", "ns-legacy"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-legacy","title":"shop-api-data"}]}}).to_string(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/workers?teamId=local".into(),
                    200,
                    r#"{"data":{"workers":[{"name":"shop-api","status":"ACTIVE"},{"name":"shop","status":"ACTIVE"}]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop".into(),
                    200,
                    inactive_detail,
                ),
            ],
            4,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "shop-api",
            &serde_json::json!({"kv": {"DATA": {"autoProvision": true}}}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("shop/API_DATA"), "{err}");
        assert!(
            err.contains("cannot prove which legacy binding owns it"),
            "{err}"
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen.iter().all(|path| path.starts_with("GET ")), "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_case_colliding_legacy_binding_in_same_worker() {
        let detail = serde_json::json!({
            "data": {
                "worker": {"activeVersionId": "v1"},
                "bindings": [
                    {"name":"CACHE","type":"KV","resourceId":"ns-legacy"},
                    {"name":"cache","type":"KV","resourceId":"ns-legacy"}
                ],
                "versions": [],
            }
        })
        .to_string();
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    200,
                    detail,
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-legacy","title":"hello-cache"}]}}).to_string(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/workers?teamId=local".into(),
                    200,
                    r#"{"data":{"workers":[{"name":"hello","status":"ACTIVE"}]}}"#.into(),
                ),
            ],
            3,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"kv": {"CACHE": {"autoProvision": true}}}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("hello/cache"), "{err}");
        assert!(
            err.contains("cannot prove which legacy binding owns it"),
            "{err}"
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 3, "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_auto_checks_legacy_conflicts_before_creating_resources() {
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop-api".into(),
                    200,
                    detail_with_active_binding("D1", "DB", "db-legacy"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    r#"{"data":{"namespaces":[]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/d1/databases".into(),
                    200,
                    serde_json::json!({"data":{"databases":[{"database_id":"db-legacy","name":"shop-api-db"}]}}).to_string(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/workers?teamId=local".into(),
                    200,
                    r#"{"data":{"workers":[{"name":"shop-api","status":"ACTIVE"},{"name":"shop","status":"ACTIVE"}]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop".into(),
                    200,
                    detail_with_active_binding("D1", "API_DB", "db-legacy"),
                ),
            ],
            5,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "shop-api",
            &serde_json::json!({
                "kv": {"CACHE": {"autoProvision": true}},
                "d1": {"DB": {"autoProvision": true}}
            }),
        )
        .await
        .unwrap_err();
        assert!(err.contains("shop/API_DB"), "{err}");
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 5, "{seen:?}");
        assert!(
            seen.iter().all(|path| path.starts_with("GET ")),
            "conflict must be detected before resource creation: {seen:?}"
        );
    }

    #[tokio::test]
    async fn translate_bindings_auto_allows_explicit_sharing_of_legacy_resource() {
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/shop-api".into(),
                    200,
                    detail_with_active_binding("KV", "DATA", "ns-legacy"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-legacy","title":"shop-api-data"}]}}).to_string(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/workers?teamId=local".into(),
                    200,
                    r#"{"data":{"workers":[{"name":"shop-api","status":"ACTIVE"},{"name":"reports","status":"ACTIVE"}]}}"#.into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/reports".into(),
                    200,
                    detail_with_active_binding("KV", "SHARED", "ns-legacy"),
                ),
            ],
            4,
        )
        .await;
        let client = plane_client(url);
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "shop-api",
            &serde_json::json!({"kv": {"DATA": {"autoProvision": true}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"DATA","type":"KV","resourceId":"ns-legacy"})]
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_foreign_inherited_resource() {
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    200,
                    detail_with_active_binding("KV", "CACHE", "ns-custom"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    serde_json::json!({"data":{"namespaces":[{"namespace_id":"ns-custom","title":"custom"}]}}).to_string(),
                ),
            ],
            2,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"kv": {"CACHE": {"autoProvision": true}}}),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("matches neither the legacy nor current automatic resource name"),
            "{err}"
        );
        assert!(err.contains("explicit target"), "{err}");
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_auto_rejects_missing_inherited_resource() {
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    200,
                    detail_with_active_binding("KV", "CACHE", "ns-missing"),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/kv/namespaces".into(),
                    200,
                    r#"{"data":{"namespaces":[]}}"#.into(),
                ),
            ],
            2,
        )
        .await;
        let client = plane_client(url);
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"kv": {"CACHE": {"autoProvision": true}}}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("no longer lists it"), "{err}");
        assert!(err.contains("explicit namespace"), "{err}");
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
    }

    #[tokio::test]
    async fn translate_bindings_explicit_target_equal_to_binding_resolves_literal_target() {
        for (family, list, expected) in [
            (
                "kv",
                r#"{"data":{"namespaces":[{"namespace_id":"ns-generated","title":"hello-media"},{"namespace_id":"ns-literal","title":"media"}]}}"#,
                "ns-literal",
            ),
            (
                "r2",
                r#"{"data":{"buckets":[{"bucket_name":"hello-media"},{"bucket_name":"media"}]}}"#,
                "media",
            ),
            (
                "d1",
                r#"{"data":{"databases":[{"database_id":"db-generated","name":"hello-media"},{"database_id":"db-literal","name":"media"}]}}"#,
                "db-literal",
            ),
        ] {
            let (url, server) = one_shot_plane(list).await;
            let profile = PlaneProfile {
                url,
                token: token(),
                cell_id: Some("local".into()),
                team_id: Some("local".into()),
            };
            let client = PlaneClient::new(&profile).unwrap();
            let bindings: serde_json::Value =
                serde_json::from_str(&format!(r#"{{"{family}":{{"media":"media"}}}}"#)).unwrap();
            let out = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
                .await
                .unwrap();
            assert_eq!(
                out,
                vec![
                    serde_json::json!({"name":"media","type":family.to_uppercase(),"resourceId":expected})
                ]
            );
            let seen = server.await.unwrap();
            assert_eq!(seen.len(), 1, "{family}: {seen:?}");
            assert!(seen[0].starts_with("GET "), "{family}: {seen:?}");
        }
    }

    #[tokio::test]
    async fn translate_bindings_explicit_target_equal_to_binding_never_provisions() {
        for (bindings, empty_list, create_hint) in [
            (
                r#"{"kv":{"media":"media"}}"#,
                r#"{"data":{"namespaces":[]}}"#,
                "of kv namespace create",
            ),
            (
                r#"{"r2":{"media":"media"}}"#,
                r#"{"data":{"buckets":[]}}"#,
                "of r2 bucket create",
            ),
            (
                r#"{"d1":{"media":"media"}}"#,
                r#"{"data":{"databases":[]}}"#,
                "of d1 create",
            ),
        ] {
            let (url, server) = one_shot_plane(empty_list).await;
            let profile = PlaneProfile {
                url,
                token: token(),
                cell_id: Some("local".into()),
                team_id: Some("local".into()),
            };
            let client = PlaneClient::new(&profile).unwrap();
            let bindings: serde_json::Value = serde_json::from_str(bindings).unwrap();
            let err = translate_plane_bindings(&client, "local", "local", "hello", &bindings)
                .await
                .unwrap_err();
            assert!(err.contains(create_hint), "{err}");
            let seen = server.await.unwrap();
            assert_eq!(seen.len(), 1, "{seen:?}");
            assert!(seen[0].starts_with("GET "), "{seen:?}");
        }
    }

    #[tokio::test]
    async fn translate_bindings_explicit_missing_id_still_errors() {
        let (url, server) = mock_plane_resources().await;
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: Some("local".into()),
            team_id: Some("local".into()),
        };
        let client = PlaneClient::new(&profile).unwrap();
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"kv": {"CACHE": "no-such-namespace"}}),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("create it with `of kv namespace create`"),
            "{err}"
        );
        drop(server);
    }

    #[test]
    fn generated_resource_name_is_stable_distinct_and_bounded() {
        assert_eq!(
            generated_resource_name("hello", "CACHE"),
            "hello-cache--ada24349864c8a18"
        );
        assert_eq!(
            generated_resource_name("my_app", "my_bucket"),
            "my-app-my-bucket--1e3c0f67d2189160"
        );
        assert_eq!(generated_resource_name("w", "_x"), "w-x--1c71a17e86ab65ab");
        assert_eq!(
            generated_resource_name("hello", "CACHE"),
            generated_resource_name("hello", "CACHE")
        );
        // The double-hyphen separator keeps the new namespace disjoint from
        // every legacy folded name, even one whose binding text resembles a
        // digest suffix.
        let lookalike = legacy_generated_resource_name("hello", "cache_ada24349864c8a18");
        assert_eq!(lookalike, "hello-cache-ada24349864c8a18");
        assert_ne!(generated_resource_name("hello", "CACHE"), lookalike);

        for ((worker_a, binding_a), (worker_b, binding_b)) in [
            (("shop-api", "DATA"), ("shop", "API_DATA")),
            (("shop", "CACHE"), ("shop", "cache")),
            (("shop", "CACHE"), ("shop", "_CACHE")),
        ] {
            assert_eq!(
                legacy_generated_resource_name(worker_a, binding_a),
                legacy_generated_resource_name(worker_b, binding_b)
            );
            assert_ne!(
                generated_resource_name(worker_a, binding_a),
                generated_resource_name(worker_b, binding_b),
                "{worker_a}/{binding_a} vs {worker_b}/{binding_b}"
            );
        }

        let long_worker = "a".repeat(63);
        let long_upper = "B".repeat(64);
        let long_lower = "b".repeat(64);
        assert_eq!(
            legacy_generated_resource_name(&long_worker, &long_upper),
            legacy_generated_resource_name(&long_worker, &long_lower)
        );
        let long_a = generated_resource_name(&long_worker, &long_upper);
        let long_b = generated_resource_name(&long_worker, &long_lower);
        assert_eq!(long_a.len(), 63, "{long_a}");
        assert_eq!(long_b.len(), 63, "{long_b}");
        assert!(long_a
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
        assert!(!long_a.ends_with('-'));
        assert_ne!(long_a, long_b);
    }

    #[test]
    fn scoped_generated_resource_name_is_team_and_cell_scoped() {
        let scoped = scoped_generated_resource_name("api", "BUCKET", "cell-a", "team-a");
        assert_eq!(scoped, "api-bucket--dcbe2753552bce77");
        assert_eq!(
            scoped,
            scoped_generated_resource_name("api", "BUCKET", "cell-a", "team-a")
        );
        assert_ne!(
            scoped,
            scoped_generated_resource_name("api", "BUCKET", "cell-a", "team-b")
        );
        assert_ne!(
            scoped,
            scoped_generated_resource_name("api", "BUCKET", "cell-b", "team-a")
        );
        assert_ne!(
            scoped_generated_resource_name("api", "BUCKET", "cell-a", "team-bc"),
            scoped_generated_resource_name("api", "BUCKET", "cell-ab", "team-c")
        );
        assert_ne!(scoped, generated_resource_name("api", "BUCKET"));
        assert_ne!(scoped, legacy_generated_resource_name("api", "BUCKET"));
        assert!(scoped.starts_with("api-bucket--"), "{scoped}");

        let long = scoped_generated_resource_name(
            &"a".repeat(63),
            &"B".repeat(64),
            &"c".repeat(63),
            &"t".repeat(63),
        );
        assert_eq!(long.len(), 63, "{long}");
        assert!(long
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert!(!long.ends_with('-'));
    }

    async fn deploy_auto_r2(
        client: &PlaneClient,
        cell: &str,
        team: &str,
        worker: &str,
        binding: &str,
    ) -> Result<String, String> {
        let out = translate_plane_bindings(
            client,
            cell,
            team,
            worker,
            &serde_json::json!({"r2": {binding: {"autoProvision": true}}}),
        )
        .await?;
        out[0]["resourceId"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "R2 binding has no resourceId".to_string())
    }

    #[tokio::test]
    async fn auto_provisioned_r2_bucket_names_are_scoped_per_team_sequentially() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = plane_client(plane.url.clone());
        let team_a = deploy_auto_r2(&client, "local", "team-a", "api", "BUCKET")
            .await
            .unwrap();
        let team_b = deploy_auto_r2(&client, "local", "team-b", "api", "BUCKET")
            .await
            .unwrap();
        assert_eq!(
            team_a,
            scoped_generated_resource_name("api", "BUCKET", "local", "team-a")
        );
        assert_eq!(
            team_b,
            scoped_generated_resource_name("api", "BUCKET", "local", "team-b")
        );
        assert_ne!(team_a, team_b);
        assert_eq!(plane.post_count("/api/v1/cells/local/r2/buckets"), 2);
        let state = plane.state.lock().unwrap();
        assert_eq!(state.buckets.len(), 2);
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == team_a && row["team_id"] == "team-a"));
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == team_b && row["team_id"] == "team-b"));
    }

    #[tokio::test]
    async fn auto_provisioned_r2_bucket_names_are_scoped_per_team_concurrently() {
        let plane = MockPlane::start(MockPlaneState::default()).await;
        let client = plane_client(plane.url.clone());
        let (team_a, team_b) = tokio::join!(
            deploy_auto_r2(&client, "local", "team-a", "api", "BUCKET"),
            deploy_auto_r2(&client, "local", "team-b", "api", "BUCKET"),
        );
        let team_a = team_a.unwrap();
        let team_b = team_b.unwrap();
        assert_eq!(
            team_a,
            scoped_generated_resource_name("api", "BUCKET", "local", "team-a")
        );
        assert_eq!(
            team_b,
            scoped_generated_resource_name("api", "BUCKET", "local", "team-b")
        );
        assert_ne!(team_a, team_b);
        assert_eq!(plane.post_count("/api/v1/cells/local/r2/buckets"), 2);
        let state = plane.state.lock().unwrap();
        assert_eq!(state.buckets.len(), 2, "{:?}", state.buckets);
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == team_a && row["team_id"] == "team-a"));
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == team_b && row["team_id"] == "team-b"));
    }

    #[tokio::test]
    async fn precreated_r2_bucket_in_another_team_does_not_block_auto_provision() {
        let unscoped = generated_resource_name("api", "BUCKET");
        let team_a_scoped = scoped_generated_resource_name("api", "BUCKET", "local", "team-a");
        let mut initial = MockPlaneState::default();
        initial
            .buckets
            .push(serde_json::json!({"bucket_name": unscoped, "team_id": "team-a"}));
        initial
            .buckets
            .push(serde_json::json!({"bucket_name": team_a_scoped, "team_id": "team-a"}));
        let plane = MockPlane::start(initial).await;
        let client = plane_client(plane.url.clone());
        let team_b = deploy_auto_r2(&client, "local", "team-b", "api", "BUCKET")
            .await
            .unwrap();
        assert_eq!(
            team_b,
            scoped_generated_resource_name("api", "BUCKET", "local", "team-b")
        );
        assert_ne!(team_b, unscoped);
        assert_ne!(team_b, team_a_scoped);
        assert_eq!(plane.post_count("/api/v1/cells/local/r2/buckets"), 1);
        let state = plane.state.lock().unwrap();
        assert_eq!(state.buckets.len(), 3, "{:?}", state.buckets);
        assert!(state
            .buckets
            .iter()
            .any(|row| row["bucket_name"] == team_b && row["team_id"] == "team-b"));
    }

    #[tokio::test]
    async fn translate_bindings_auto_inherits_unscoped_r2_generated_bucket() {
        let prior = generated_resource_name("hello", "BUCKET");
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    200,
                    detail_with_active_binding("R2", "BUCKET", &prior),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/r2/buckets".into(),
                    200,
                    serde_json::json!({"data":{"buckets":[{"bucket_name":prior}]}}).to_string(),
                ),
            ],
            2,
        )
        .await;
        let client = plane_client(url);
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"r2": {"BUCKET": {"autoProvision": true}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"BUCKET","type":"R2","resourceId":prior})]
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen.iter().all(|path| path.starts_with("GET ")), "{seen:?}");
        assert!(
            !seen.iter().any(|path| path.contains("/workers?teamId=")),
            "unscoped generated bucket is unambiguous: {seen:?}"
        );
    }

    #[tokio::test]
    async fn translate_bindings_auto_reuses_unscoped_r2_bucket_from_list() {
        let prior = generated_resource_name("hello", "BUCKET");
        let (url, server) = scripted_plane(
            vec![
                (
                    "GET".into(),
                    "/api/v1/cells/local/teams/local/workers/hello".into(),
                    404,
                    r#"{"error":{"code":"OF_WORKER_NOT_FOUND","message":"Worker not found"}}"#
                        .into(),
                ),
                (
                    "GET".into(),
                    "/api/v1/cells/local/r2/buckets".into(),
                    200,
                    serde_json::json!({"data":{"buckets":[{"bucket_name":prior}]}}).to_string(),
                ),
            ],
            2,
        )
        .await;
        let client = plane_client(url);
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"r2": {"BUCKET": {"autoProvision": true}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"BUCKET","type":"R2","resourceId":prior})]
        );
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen.iter().all(|path| path.starts_with("GET ")), "{seen:?}");
    }

    #[tokio::test]
    async fn translate_capability_bindings_without_resource_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({
                "workerLoaders": ["LOADER"],
                "unsafeEvals": ["UNSAFE"],
                "images": ["IMAGES"],
                "browser": ["BROWSER"]
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![
                serde_json::json!({"name":"BROWSER","type":"BROWSER","resourceId":"browser"}),
                serde_json::json!({"name":"IMAGES","type":"IMAGES","resourceId":"images"}),
                serde_json::json!({"name":"LOADER","type":"WORKER_LOADER","resourceId":"loader"}),
                serde_json::json!({"name":"UNSAFE","type":"UNSAFE_EVAL","resourceId":"unsafe-eval"}),
            ]
        );
    }

    #[tokio::test]
    async fn precomputed_assets_translation_is_read_only_and_fail_closed() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let digest = "a".repeat(64);
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"assets": {"PRECOMPUTED": digest}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({
                "name":"PRECOMPUTED",
                "type":"ASSETS",
                "resourceId":digest,
                "permissionRead":true,
                "permissionWrite":false,
            })]
        );
        for value in [
            serde_json::json!({"assets": {"A": "A".repeat(64)}}),
            serde_json::json!({"assets": {"A": "abc"}}),
            serde_json::json!({"assets": {"A": {"digest": "a".repeat(64)}}}),
            serde_json::json!({"assets": ["a".repeat(64)]}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn hostname_plan_preserves_route_and_custom_domain_provenance() {
        let plan = plane_hostname_plan(
            &["native.example.com".to_string()],
            &[
                "route.example.com".to_string(),
                "shared.example.com".to_string(),
            ],
            &[
                "shared.example.com".to_string(),
                "custom.example.com".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(
            plan.auto_claim,
            vec![
                "native.example.com",
                "shared.example.com",
                "custom.example.com"
            ]
        );
        assert_eq!(plan.require_existing, vec!["route.example.com"]);
        assert!(plan.desired.contains("route.example.com"));
        for bad in [
            "localhost",
            "Bad.example.com",
            "-bad.example.com",
            "bad.example-.com",
        ] {
            assert!(validate_hostname_input(bad).is_err(), "{bad}");
        }
        assert!(validate_hostname_input(&format!("{}.com", "a".repeat(64))).is_err());
    }

    #[test]
    fn hostname_reconcile_fails_closed_on_preclaim_and_custom_drift() {
        let plan = plane_hostname_plan(
            &[],
            &["route.example.com".to_string()],
            &["custom.example.com".to_string()],
        )
        .unwrap();
        assert!(reconcile_plane_hostnames(&plan, false, &[]).is_err());
        assert!(reconcile_plane_hostnames(&plan, true, &[]).is_err());
        let rows = vec![
            serde_json::json!({"hostname":"route.example.com","status":"VERIFIED","kind":"CUSTOM"}),
            serde_json::json!({"hostname":"worker.managed.example.com","status":"VERIFIED","kind":"MANAGED"}),
        ];
        assert_eq!(
            reconcile_plane_hostnames(&plan, true, &rows).unwrap(),
            vec!["custom.example.com"]
        );
        let drifted = vec![
            serde_json::json!({"hostname":"route.example.com","status":"VERIFIED","kind":"CUSTOM"}),
            serde_json::json!({"hostname":"manual.example.com","status":"VERIFIED","kind":"CUSTOM"}),
        ];
        assert!(reconcile_plane_hostnames(&plan, true, &drifted).is_err());
    }

    #[test]
    fn durable_object_additive_inputs_are_fail_closed() {
        let migrations = serde_json::json!([
            {"tag":"v1","newSqliteClasses":["Counter"]},
            {"tag":"v2","newClasses":["KvCounter"]}
        ]);
        assert_eq!(
            parse_plane_do_migrations(Some(&migrations)).unwrap(),
            vec![
                PlaneDoClassDeclaration {
                    class_name: "Counter".into(),
                    enable_sql: true
                },
                PlaneDoClassDeclaration {
                    class_name: "KvCounter".into(),
                    enable_sql: false
                },
            ]
        );
        for value in [
            serde_json::json!([{"renamedClasses":[{"from":"A","to":"B"}]}]),
            serde_json::json!([{"deletedClasses":["A"]}]),
            serde_json::json!([{"newClasses":["A"]},{"newSqliteClasses":["A"]}]),
            serde_json::json!([{"newClasses":["bad class"]}]),
            serde_json::json!([{"newClasses":"A"}]),
            serde_json::json!([{"newClasses":["A"],"extra":true}]),
        ] {
            assert!(parse_plane_do_migrations(Some(&value)).is_err(), "{value}");
        }

        let bindings = serde_json::json!([
            {"name":"COUNTER","className":"Counter"},
            {"name":"PROVIDED","className":"ProvidedDO","scriptName":"do-provider"}
        ]);
        let parsed = parse_plane_do_bindings(Some(&bindings)).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].script_name.as_deref(), Some("do-provider"));
        for value in [
            serde_json::json!([{"name":"1BAD","className":"Counter"}]),
            serde_json::json!([{"name":"COUNTER","className":"bad class"}]),
            serde_json::json!([{"name":"COUNTER","className":"Counter","scriptName":"Bad_Worker"}]),
            serde_json::json!([{"name":"COUNTER","className":"Counter","extra":true}]),
            serde_json::json!([
                {"name":"COUNTER","className":"Counter"},
                {"name":"COUNTER","className":"Other"}
            ]),
        ] {
            assert!(parse_plane_do_bindings(Some(&value)).is_err(), "{value}");
        }
    }

    #[test]
    fn workflow_declaration_validation_is_fail_closed() {
        assert!(plane_workflow_declarations(None).unwrap().is_empty());
        let valid = serde_json::json!([
            {"name":"order-flow","binding":"WF","className":"OrderFlow","limitsSteps":10}
        ]);
        let parsed = plane_workflow_declarations(Some(&valid)).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].limits_steps, Some(10));
        for value in [
            serde_json::json!([{"name":"bad space","binding":"WF","className":"OrderFlow"}]),
            serde_json::json!([{"name":"wf","binding":"1WF","className":"OrderFlow"}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","limitsSteps":0}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","extra":true}]),
            serde_json::json!([
                {"name":"a","binding":"WF","className":"A"},
                {"name":"a","binding":"WF2","className":"A"}
            ]),
        ] {
            assert!(
                plane_workflow_declarations(Some(&value)).is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn secrets_store_translation_validates_shape_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        for value in [
            serde_json::json!({"secretsStore": {"S": {"storeId":"bad/store","secretName":"x"}}}),
            serde_json::json!({"secretsStore": {"S": {"secretName":"bad/name"}}}),
            serde_json::json!({"secretsStore": {"S": {"storeId":"default","secretName":"x","extra":true}}}),
            serde_json::json!({"secretsStore": {"S": "default/x"}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn vectorize_translation_validates_config_shape_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        for value in [
            serde_json::json!({"vectorize": {"V": {"index_name":"Bad","dimensions":3,"metric":"cosine"}}}),
            serde_json::json!({"vectorize": {"V": {"index_name":"docs","dimensions":0,"metric":"cosine"}}}),
            serde_json::json!({"vectorize": {"V": {"index_name":"docs","dimensions":3,"metric":"l2"}}}),
            serde_json::json!({"vectorize": {"V": {"index_name":"docs","dimensions":3,"metric":"cosine","extra":true}}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn flagship_translation_validates_app_id_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"flagship": {"FLAGS": "checkout"}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"FLAGS","type":"FLAGSHIP","resourceId":"checkout"})]
        );
        for value in [
            serde_json::json!({"flagship": {"FLAGS": "bad$app"}}),
            serde_json::json!({"flagship": {"FLAGS": 42}}),
            serde_json::json!({"flagship": ["checkout"]}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn send_email_translation_validates_restrictions_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"sendEmail": {"EMAIL": {
                "destinationAddress":"to@example.com",
                "allowedSenderAddresses":["from@example.com"]
            }}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({
                "name":"EMAIL",
                "type":"SEND_EMAIL",
                "resourceId":"EMAIL",
                "destinationAddress":"to@example.com",
                "allowedSenderAddresses":["from@example.com"]
            })]
        );
        for value in [
            serde_json::json!({"sendEmail": {"EMAIL": {"destinationAddress":"bad"}}}),
            serde_json::json!({"sendEmail": {"EMAIL": {"destinationAddress":"to@example.com","allowedDestinationAddresses":["x@example.com"]}}}),
            serde_json::json!({"sendEmail": {"EMAIL": {"allowedSenderAddresses":"from@example.com"}}}),
            serde_json::json!({"sendEmail": {"EMAIL": {"extra":true}}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn ratelimit_translation_validates_encoded_resource_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"ratelimit": {"RL": {"namespaceId":"1001","limit":1500,"period":60}}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"RL","type":"RATELIMIT","resourceId":"1001:1500:60"})]
        );
        for value in [
            serde_json::json!({"ratelimit": {"RL": {"namespaceId":"abc","limit":1,"period":60}}}),
            serde_json::json!({"ratelimit": {"RL": {"namespaceId":"1","limit":0,"period":60}}}),
            serde_json::json!({"ratelimit": {"RL": {"namespaceId":"1","limit":1,"period":30}}}),
            serde_json::json!({"ratelimit": {"RL": {"namespaceId":"1","limit":1,"period":60,"extra":true}}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn analytics_engine_translation_validates_dataset_without_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let out = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"analyticsEngine": {"AE": "weather"}}),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            vec![serde_json::json!({"name":"AE","type":"ANALYTICS_ENGINE","resourceId":"weather"})]
        );
        for value in [
            serde_json::json!({"analyticsEngine": ["AE"]}),
            serde_json::json!({"analyticsEngine": {"AE": 42}}),
            serde_json::json!({"analyticsEngine": {"AE": "bad-set"}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn capability_bindings_reject_malformed_shapes_before_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        for value in [
            serde_json::json!({"workerLoaders": {"LOADER": true}}),
            serde_json::json!({"unsafeEvals": [42]}),
            serde_json::json!({"images": ["1BAD"]}),
            serde_json::json!({"browser": ["BROWSER"], "workerLoaders": ["BROWSER"]}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn translate_bindings_rejects_unsupported_before_io() {
        let profile = PlaneProfile {
            url: "http://127.0.0.1:9".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let err = translate_plane_bindings(
            &client,
            "local",
            "local",
            "hello",
            &serde_json::json!({"pg": ["DB"]}),
        )
        .await
        .unwrap_err();
        assert!(err.contains("[bindings].pg must be a binding-to-resource object"));
        for value in [
            serde_json::json!({"k2": {"STREAM": 42}}),
            serde_json::json!({"k2": {"STREAM": "bad/name"}}),
        ] {
            assert!(
                translate_plane_bindings(&client, "local", "local", "hello", &value)
                    .await
                    .is_err(),
                "{value}"
            );
        }
        for (value, family) in [
            (
                serde_json::json!({"kv": {"CACHE": {"autoProvision": false}}}),
                "kv",
            ),
            (
                serde_json::json!({"r2": {"media": {"autoProvision": true, "target": "other"}}}),
                "r2",
            ),
            (serde_json::json!({"d1": {"DB": 42}}), "d1"),
        ] {
            let err = translate_plane_bindings(&client, "local", "local", "hello", &value)
                .await
                .unwrap_err();
            assert!(
                err.contains(&format!("[bindings.{family}] values must be")),
                "{family}: {err}"
            );
        }
    }

    #[test]
    fn config_round_trip_and_permissions() {
        let root = of_securefs::ShortRoot::new("of-plane-test").unwrap();
        let path = root.join("cfg").join("config.json");
        let mut cfg = PlaneConfig::default();
        upsert_profile(
            &mut cfg,
            "local",
            PlaneProfile {
                url: "http://127.0.0.1:8787".into(),
                token: token(),
                cell_id: Some("local".into()),
                team_id: Some("local".into()),
            },
        )
        .unwrap();
        save_config(&path, &cfg).unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded, cfg);
        let (name, profile) = resolve_profile(&loaded, None).unwrap();
        assert_eq!(name, "local");
        assert_eq!(profile.cell_id.as_deref(), Some("local"));
    }

    fn two_profile_config() -> PlaneConfig {
        let mut cfg = PlaneConfig::default();
        for (name, cell) in [("alpha", "cell-a"), ("beta", "cell-b")] {
            upsert_profile(
                &mut cfg,
                name,
                PlaneProfile {
                    url: "http://127.0.0.1:8787".into(),
                    token: token(),
                    cell_id: Some(cell.into()),
                    team_id: None,
                },
            )
            .unwrap();
        }
        cfg
    }

    #[test]
    fn resolve_profile_precedence_flag_then_env_then_current() {
        let mut cfg = two_profile_config();
        // First upsert becomes the current default: alpha.
        assert_eq!(cfg.current_profile.as_deref(), Some("alpha"));
        let (name, _) = resolve_profile_with(&cfg, None, None).unwrap();
        assert_eq!(name, "alpha");
        // Env beats the current default...
        let (name, _) = resolve_profile_with(&cfg, None, Some("beta")).unwrap();
        assert_eq!(name, "beta");
        // ...and the explicit flag beats env.
        let (name, _) = resolve_profile_with(&cfg, Some("alpha"), Some("beta")).unwrap();
        assert_eq!(name, "alpha");
        // Empty strings count as unset on both tiers.
        let (name, _) = resolve_profile_with(&cfg, Some(""), Some("beta")).unwrap();
        assert_eq!(name, "beta");
        let (name, _) = resolve_profile_with(&cfg, None, Some("")).unwrap();
        assert_eq!(name, "alpha");
        // Unknown names and an empty store fail closed. An empty store is a
        // first-run sign-in problem, not an implicit network probe target.
        assert!(resolve_profile_with(&cfg, Some("gamma"), None).is_err());
        cfg.current_profile = None;
        let unselected = resolve_profile_with(&cfg, None, None).unwrap_err();
        assert!(unselected.contains("no profile selected"), "{unselected}");
        let empty = resolve_profile_with(&PlaneConfig::default(), None, None).unwrap_err();
        assert!(empty.contains("not signed in"), "{empty}");
        assert!(
            empty.contains("of login --site http://127.0.0.1:8787"),
            "{empty}"
        );
        assert!(!empty.contains("error sending request"), "{empty}");
        let missing =
            resolve_profile_with(&PlaneConfig::default(), Some("default"), None).unwrap_err();
        assert!(
            missing.contains("profile 'default' does not exist"),
            "{missing}"
        );
        assert!(missing.contains("not signed in"), "{missing}");
        assert!(
            missing.contains("of login --site http://127.0.0.1:8787"),
            "{missing}"
        );
        let missing = resolve_profile_with(&two_profile_config(), Some("gamma"), None).unwrap_err();
        assert!(missing.contains("of profiles"), "{missing}");
    }

    #[test]
    fn deploy_resolution_merges_explicit_fields_over_the_selected_profile() {
        let mut cfg = two_profile_config();
        for profile in cfg.profiles.values_mut() {
            profile.team_id = Some("team-profile".into());
        }
        let overrides = PlaneDeployOverrides {
            site: Some("http://127.0.0.1:9999".into()),
            token: Some("c".repeat(64)),
            cell_id: Some("cell-explicit".into()),
            team_id: Some("team-explicit".into()),
        };
        let (name, profile) =
            resolve_deploy_profile_with(&cfg, Some("beta"), Some("alpha"), &overrides).unwrap();
        assert_eq!(name.as_deref(), Some("beta"));
        assert_eq!(profile.url, "http://127.0.0.1:9999");
        assert_eq!(profile.token, "c".repeat(64));
        assert_eq!(profile.cell_id.as_deref(), Some("cell-explicit"));
        assert_eq!(profile.team_id.as_deref(), Some("team-explicit"));
    }

    #[test]
    fn deploy_resolution_uses_profile_defaults_for_missing_explicit_fields() {
        let mut cfg = two_profile_config();
        cfg.profiles.get_mut("alpha").unwrap().team_id = Some("team-profile".into());
        let overrides = PlaneDeployOverrides {
            team_id: Some("team-explicit".into()),
            ..Default::default()
        };
        let (name, profile) =
            resolve_deploy_profile_with(&cfg, None, Some("alpha"), &overrides).unwrap();
        assert_eq!(name.as_deref(), Some("alpha"));
        assert_eq!(profile.url, "http://127.0.0.1:8787");
        assert_eq!(profile.cell_id.as_deref(), Some("cell-a"));
        assert_eq!(profile.team_id.as_deref(), Some("team-explicit"));
    }

    #[test]
    fn deploy_resolution_allows_a_fully_explicit_target_without_a_profile() {
        let overrides = PlaneDeployOverrides {
            site: Some("http://127.0.0.1:8787".into()),
            token: Some(token()),
            cell_id: Some("local".into()),
            team_id: Some("ci".into()),
        };
        let (name, profile) =
            resolve_deploy_profile_with(&PlaneConfig::default(), None, None, &overrides).unwrap();
        assert_eq!(name, None);
        assert_eq!(profile.url, "http://127.0.0.1:8787");
        assert_eq!(profile.cell_id.as_deref(), Some("local"));
        assert_eq!(profile.team_id.as_deref(), Some("ci"));
    }

    #[test]
    fn deploy_resolution_no_profile_error_names_login_and_missing_flags() {
        let err = resolve_deploy_profile_with(
            &PlaneConfig::default(),
            None,
            None,
            &PlaneDeployOverrides::default(),
        )
        .unwrap_err();
        assert!(err.contains("not signed in"), "{err}");
        assert!(err.contains("run `of login` first"), "{err}");
        assert!(
            err.contains("of login --site http://127.0.0.1:8787"),
            "{err}"
        );
        for flag in ["--site", "--token-file", "--cell", "--team"] {
            assert!(err.contains(flag), "{err} missing {flag}");
        }

        let overrides = PlaneDeployOverrides {
            site: Some("http://127.0.0.1:8787".into()),
            token: Some(token()),
            cell_id: Some("local".into()),
            team_id: Some(String::new()),
        };
        let err = resolve_deploy_profile_with(&PlaneConfig::default(), None, None, &overrides)
            .unwrap_err();
        assert!(err.contains("--team"), "{err}");
        assert!(!err.contains("--site"), "{err}");
    }

    #[test]
    fn deploy_resolution_never_ignores_an_explicitly_named_missing_profile() {
        let overrides = PlaneDeployOverrides {
            site: Some("http://127.0.0.1:8787".into()),
            token: Some(token()),
            cell_id: Some("local".into()),
            team_id: Some("ci".into()),
        };
        let err =
            resolve_deploy_profile_with(&PlaneConfig::default(), Some("missing"), None, &overrides)
                .unwrap_err();
        assert!(err.contains("profile 'missing' does not exist"), "{err}");
        assert!(err.contains("of login"), "{err}");
    }

    #[test]
    fn deploy_resolution_rejects_invalid_explicit_context_ids() {
        let mut overrides = PlaneDeployOverrides {
            site: Some("http://127.0.0.1:8787".into()),
            token: Some(token()),
            cell_id: Some("Bad_Cell".into()),
            team_id: Some("ci".into()),
        };
        assert!(
            resolve_deploy_profile_with(&PlaneConfig::default(), None, None, &overrides).is_err()
        );
        overrides.cell_id = Some("local".into());
        overrides.team_id = Some("bad_team".into());
        assert!(
            resolve_deploy_profile_with(&PlaneConfig::default(), None, None, &overrides).is_err()
        );
    }

    #[test]
    fn credential_shape_classification() {
        let key = format!("ofk_{}", "a".repeat(48));
        assert_eq!(credential_shape(&key), CredentialShape::ApiKey);
        let member = format!("ofm_{}", "b".repeat(64));
        assert_eq!(credential_shape(&member), CredentialShape::Member);
        let worker = format!("ofw_{}", "c".repeat(64));
        assert_eq!(credential_shape(&worker), CredentialShape::WorkerToken);
        // Wrong lengths, bad characters, and master-style opaque tokens
        // never classify as a minted shape.
        assert_eq!(credential_shape("ofk_short"), CredentialShape::Opaque);
        assert_eq!(
            credential_shape(&format!("ofk_{}", "z".repeat(48))),
            CredentialShape::Opaque
        );
        assert_eq!(credential_shape(&token()), CredentialShape::Opaque);
        assert_eq!(credential_shape(&key).as_str(), "api-key");
    }

    /// One-shot plane-shaped responder: every request gets the canned
    /// status/body pair for its path, anything else a 404. The probe only
    /// ever makes one request, so the server exits after it.
    async fn mock_identity_plane(
        identity_status: u16,
        identity_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let (status, body) = if identity_status == 0 {
                (
                    404,
                    r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#,
                )
            } else {
                (identity_status, identity_body)
            };
            let reason = match status {
                200 => "OK",
                401 => "Unauthorized",
                403 => "Forbidden",
                _ => "Not Found",
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    async fn probe_outcome(status: u16, body: &'static str) -> IdentityOutcome {
        let (url, server) = mock_identity_plane(status, body).await;
        let profile = PlaneProfile {
            url,
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        let outcome = probe_identity(&client).await.unwrap();
        server.abort();
        outcome
    }

    #[tokio::test]
    async fn probe_identity_reads_the_verdict_matrix() {
        // Pre-introspection planes answer the bare login; the report
        // honestly carries no credential-kind metadata.
        assert_eq!(
            probe_outcome(200, r#"{"data":{"login":"admin"}}"#).await,
            IdentityOutcome::Identity(IdentityReport {
                login: "admin".into(),
                auth_type: None,
                key: None,
            })
        );
        assert_eq!(
            probe_outcome(200, r#"{"data":{"login":"builder"}}"#).await,
            IdentityOutcome::Identity(IdentityReport {
                login: "builder".into(),
                auth_type: None,
                key: None,
            })
        );
        assert!(probe_outcome(200, r#"{"data":{"login":"admin"}}"#)
            .await
            .authenticated());
        assert_eq!(
            probe_outcome(401, r#"{"error":{"message":"Invalid management token"}}"#).await,
            IdentityOutcome::Invalid
        );
        assert!(!IdentityOutcome::Invalid.authenticated());
        assert_eq!(
            probe_outcome(
                403,
                r#"{"error":{"code":"OF_API_KEY_SCOPE","message":"API keys may not use this part of the management surface"}}"#
            )
            .await,
            IdentityOutcome::ScopeDenied
        );
        assert!(IdentityOutcome::ScopeDenied.authenticated());
        // Older planes have no route at all; a malformed 200 proves nothing.
        assert_eq!(probe_outcome(0, "").await, IdentityOutcome::Unavailable);
        assert_eq!(
            probe_outcome(200, r#"{"data":{}}"#).await,
            IdentityOutcome::Unavailable
        );
        assert!(!IdentityOutcome::Unavailable.authenticated());
    }

    #[tokio::test]
    async fn probe_identity_reads_key_introspection_when_the_plane_offers_it() {
        // The post-#228 plane shape: composite login, discriminating
        // authType, and the caller's own key row minus the hash.
        let report = probe_outcome(
            200,
            r#"{"data":{"login":"api-key:ci deployer","authType":"api-key","key":{"id":"ab12cd34ef56ab12","label":"ci deployer","scopes":["workers:read","workers:write"],"createdAt":"2026-01-02T03:04:05.000Z","expiresAt":"2026-04-02T03:04:05.000Z","lastUsedAt":null}}}"#,
        )
        .await;
        assert_eq!(
            report,
            IdentityOutcome::Identity(IdentityReport {
                login: "api-key:ci deployer".into(),
                auth_type: Some("api-key".into()),
                key: Some(KeyIntrospection {
                    id: Some("ab12cd34ef56ab12".into()),
                    label: Some("ci deployer".into()),
                    scopes: vec!["workers:read".into(), "workers:write".into()],
                    created_at: Some("2026-01-02T03:04:05.000Z".into()),
                    expires_at: Some("2026-04-02T03:04:05.000Z".into()),
                    last_used_at: None,
                }),
            })
        );
        // Master/member responses carry the kind without key metadata.
        assert_eq!(
            probe_outcome(200, r#"{"data":{"login":"admin","authType":"master"}}"#).await,
            IdentityOutcome::Identity(IdentityReport {
                login: "admin".into(),
                auth_type: Some("master".into()),
                key: None,
            })
        );
    }

    #[tokio::test]
    async fn probe_identity_tolerates_partial_or_malformed_metadata() {
        // A proxy or partial implementation that drops pieces must not cost
        // the credential its verdict: whatever is absent renders as absent.
        let outcome = probe_outcome(
            200,
            r#"{"data":{"login":"api-key:half","authType":"api-key","key":{"label":"half"}}}"#,
        )
        .await;
        let IdentityOutcome::Identity(report) = outcome else {
            panic!("partial metadata still proves identity")
        };
        let key = report.key.expect("the object shape is still key metadata");
        assert_eq!(key.label.as_deref(), Some("half"));
        assert_eq!(key.id, None);
        assert!(key.scopes.is_empty());
        // A non-object key field is not key metadata at all.
        let outcome = probe_outcome(
            200,
            r#"{"data":{"login":"api-key:weird","authType":"api-key","key":"nope"}}"#,
        )
        .await;
        let IdentityOutcome::Identity(report) = outcome else {
            panic!("malformed metadata still proves identity")
        };
        assert_eq!(report.key, None);
        assert_eq!(report.auth_type.as_deref(), Some("api-key"));
    }

    #[test]
    fn relative_expiry_renders_largest_unit_in_both_directions() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-10T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let render = |delta_secs: i64| {
            let expiry = (now + chrono::Duration::seconds(delta_secs)).to_rfc3339();
            render_relative_expiry(&expiry, now)
        };
        assert_eq!(render(89 * 86_400 + 3_000).as_deref(), Some("in 89 days"));
        assert_eq!(render(86_400).as_deref(), Some("in 1 day"));
        assert_eq!(render(5_400).as_deref(), Some("in 1 hour"));
        assert_eq!(render(7 * 3_600).as_deref(), Some("in 7 hours"));
        assert_eq!(render(180).as_deref(), Some("in 3 minutes"));
        assert_eq!(render(61).as_deref(), Some("in 1 minute"));
        assert_eq!(render(45).as_deref(), Some("in 45 seconds"));
        assert_eq!(render(-2 * 86_400).as_deref(), Some("expired 2 days ago"));
        assert_eq!(render(-3_600).as_deref(), Some("expired 1 hour ago"));
        assert_eq!(render(-59).as_deref(), Some("expired 59 seconds ago"));
        // Unparseable input renders nothing rather than guessing.
        assert_eq!(render_relative_expiry("eventually", now), None);
        assert_eq!(render_relative_expiry("", now), None);
        // Numeric timestamps the plane would not send are still not
        // RFC3339; fractional seconds and offsets parse fine.
        assert!(render_relative_expiry("2026-01-10T12:00:00.5+00:00", now).is_some());
    }

    #[tokio::test]
    async fn probe_identity_surfaces_unreachable_planes() {
        // Nothing listens on this port: the probe must error rather than
        // report a verdict, because nothing was verified.
        let profile = PlaneProfile {
            url: "http://127.0.0.1:1".into(),
            token: token(),
            cell_id: None,
            team_id: None,
        };
        let client = PlaneClient::new(&profile).unwrap();
        assert!(probe_identity(&client).await.is_err());
    }

    #[test]
    fn secret_upload_plan_maps_refs_and_direct_keys() {
        let configured = serde_json::json!({
            "GREETING_SECRET": "greeting-secret",
            "SHARED_A": "shared-ref",
            "SHARED_B": "shared-ref"
        });
        let values = std::collections::BTreeMap::from([
            ("greeting-secret".to_string(), "greeting-value".to_string()),
            ("shared-ref".to_string(), "shared-value".to_string()),
            ("DIRECT_KEY".to_string(), "direct-value".to_string()),
        ]);
        let out = secret_upload_plan(Some(&configured), &values).unwrap();
        assert_eq!(
            out.get("GREETING_SECRET"),
            Some(&"greeting-value".to_string())
        );
        assert_eq!(out.get("SHARED_A"), Some(&"shared-value".to_string()));
        assert_eq!(out.get("SHARED_B"), Some(&"shared-value".to_string()));
        assert_eq!(out.get("DIRECT_KEY"), Some(&"direct-value".to_string()));
        assert!(!out.contains_key("greeting-secret"));
        assert!(!out.contains_key("shared-ref"));
    }

    #[test]
    fn secret_upload_plan_rejects_conflicting_values_without_printing_them() {
        let configured = serde_json::json!({"API_KEY": "API_REF"});
        let values = std::collections::BTreeMap::from([
            ("API_REF".to_string(), "first-value".to_string()),
            ("API_KEY".to_string(), "second-value".to_string()),
        ]);
        let err = secret_upload_plan(Some(&configured), &values).unwrap_err();
        assert!(err.contains("conflicting values"));
        assert!(!err.contains("first-value"));
        assert!(!err.contains("second-value"));
    }

    #[test]
    fn secret_upload_plan_rejects_unreferenced_non_binding_keys() {
        let values = std::collections::BTreeMap::from([(
            "local-ref-with-dash".to_string(),
            "value".to_string(),
        )]);
        let err = secret_upload_plan(None, &values).unwrap_err();
        assert!(err.contains("unreferenced secrets-file key"));
    }
    #[test]
    fn hostname_input_validation() {
        assert!(validate_hostname_input("api.example.com").is_ok());
        assert!(validate_hostname_input("bad/host").is_err());
        assert!(validate_hostname_input("bad host").is_err());
        assert!(validate_hostname_input("").is_err());
    }

    fn assets_value(run_worker_first: serde_json::Value, assets_first: bool) -> serde_json::Value {
        serde_json::json!({
            "dir": "public",
            "binding": "ASSETS",
            "assetsFirst": assets_first,
            "runWorkerFirst": run_worker_first,
        })
    }

    #[test]
    fn plane_assets_config_maps_routing_modes() {
        let default = plane_assets_config(Some(&assets_value(serde_json::Value::Null, false)))
            .unwrap()
            .unwrap();
        assert_eq!(default.routing, None);
        assert!(default.run_worker_first.is_empty());

        let assets_first = plane_assets_config(Some(&assets_value(serde_json::Value::Null, true)))
            .unwrap()
            .unwrap();
        assert_eq!(assets_first.routing, Some("ASSETS_FIRST"));

        let worker_first = plane_assets_config(Some(&assets_value(serde_json::json!(true), true)))
            .unwrap()
            .unwrap();
        assert_eq!(worker_first.routing, Some("WORKER_FIRST"));

        let rules = plane_assets_config(Some(&assets_value(
            serde_json::json!(["/api/*", "!/api/static/*"]),
            true,
        )))
        .unwrap()
        .unwrap();
        assert_eq!(rules.routing, Some("ASSETS_FIRST"));
        assert_eq!(rules.run_worker_first, vec!["/api/*", "!/api/static/*"]);

        let explicit_false =
            plane_assets_config(Some(&assets_value(serde_json::json!(false), true)))
                .unwrap()
                .unwrap();
        assert_eq!(explicit_false.routing, Some("ASSETS_FIRST"));
    }

    #[test]
    fn plane_assets_config_rejects_unsupported_or_invalid_shapes() {
        let base = assets_value(serde_json::Value::Null, true);
        let mut base_path = base.clone();
        base_path["basePath"] = serde_json::json!("/blog/");
        let mounted = plane_assets_config(Some(&base_path)).unwrap().unwrap();
        assert_eq!(mounted.base_path.as_deref(), Some("/blog/"));
        base_path["basePath"] = serde_json::json!("/blog");
        assert!(plane_assets_config(Some(&base_path))
            .unwrap_err()
            .contains("basePath"));

        let mut root_base = base.clone();
        root_base["basePath"] = serde_json::json!("/");
        assert_eq!(
            plane_assets_config(Some(&root_base))
                .unwrap()
                .unwrap()
                .base_path,
            None
        );

        let mut legacy_base = assets_value(serde_json::Value::Null, false);
        legacy_base["basePath"] = serde_json::json!("/blog/");
        assert!(plane_assets_config(Some(&legacy_base))
            .unwrap_err()
            .contains("requires assetsFirst"));

        assert!(
            plane_assets_config(Some(&assets_value(serde_json::json!(true), false)))
                .unwrap_err()
                .contains("requires assetsFirst")
        );
        assert!(
            plane_assets_config(Some(&assets_value(serde_json::json!([]), true)))
                .unwrap_err()
                .contains("rules are invalid")
        );
        assert!(plane_assets_config(Some(&assets_value(
            serde_json::json!(["!/only-negative"]),
            true,
        )))
        .unwrap_err()
        .contains("rules are invalid"));
    }

    #[test]
    fn plane_version_tag_uses_utf16_units() {
        assert!(validate_plane_version_tag(&"x".repeat(128)).is_ok());
        assert!(validate_plane_version_tag(&"x".repeat(129)).is_err());
        assert!(validate_plane_version_tag(&"😀".repeat(64)).is_ok());
        assert!(validate_plane_version_tag(&"😀".repeat(65)).is_err());
    }

    #[test]
    fn plane_asset_path_validation_matches_decoded_plane_rules() {
        assert!(valid_plane_asset_path("/index.html"));
        assert!(valid_plane_asset_path("/dir/file%20name.txt"));
        assert!(!valid_plane_asset_path("/%2e%2e/secret"));
        assert!(!valid_plane_asset_path("/bad%+1x"));
        assert!(!valid_plane_asset_path("/bad%"));
        assert!(!valid_plane_asset_path("relative"));
    }

    #[test]
    fn plane_assets_payload_enforces_plane_limits() {
        use sha2::Digest;
        let object_digest = "a".repeat(64);
        let manifest = serde_json::json!({
            "schemaVersion": 1,
            "files": [{
                "path": "/big.bin",
                "sha256": object_digest,
                "size": (8 * 1024 * 1024 + 1),
                "mime": "application/octet-stream"
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_digest = hex::encode(sha2::Sha256::digest(&manifest_bytes));
        let pending = crate::worker_pkg::PendingAssets {
            manifest_bytes,
            manifest_digest,
            objects: vec![("a".repeat(64), vec![0; 8])],
        };
        assert!(validate_plane_assets_payload(&pending)
            .unwrap_err()
            .contains("8 MiB"));
    }
}
