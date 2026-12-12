//! `of` self-update check: tells the user when a newer `of-v*` release
//! exists, without ever slowing down or breaking a command.
//!
//! The latest tag is cached in `<cache_root>/update-check.json` and
//! refreshed from the GitHub releases API at most once per
//! [`CHECK_INTERVAL`]. A refresh runs concurrently with the command and
//! is given at most [`REFRESH_BUDGET`] (measured from start) to land;
//! if it hasn't, the cached answer is used and the refresh is dropped.
//! The notice goes to stderr after the command finishes, so it never
//! interleaves with command output on stdout.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// How often the releases API is consulted.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Upper bound on how long a refresh may hold the process open.
pub const REFRESH_BUDGET: Duration = Duration::from_millis(1500);

const REPO: &str = "becoolme/openflare";
const INSTALL_URL: &str =
    "https://raw.githubusercontent.com/becoolme/openflare/main/scripts/install-of.sh";
/// Release binaries are well under this; anything bigger is not ours.
const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheEntry {
    /// Unix seconds of the last refresh attempt (successful or not).
    checked_at: u64,
    /// Newest `of-v*` tag seen; `None` if the last attempt failed.
    latest: Option<String>,
}

/// Parse `of-vX.Y.Z` (or `X.Y.Z`/`vX.Y.Z`) into a comparable triple.
/// Pre-release / build suffixes are rejected: they never count as an
/// upgrade target.
pub fn parse_version(tag: &str) -> Option<(u64, u64, u64)> {
    let v = tag.strip_prefix("of-").unwrap_or(tag);
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut it = v.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Newest stable `of-v*` tag in a GitHub releases-list response. The
/// repo also hosts non-`of` releases (e.g. `v0.8.3`), so the prefix
/// filter is load-bearing.
fn newest_of_tag(releases: &[Release]) -> Option<String> {
    releases
        .iter()
        .filter(|r| !r.draft && !r.prerelease && r.tag_name.starts_with("of-v"))
        .filter_map(|r| parse_version(&r.tag_name).map(|v| (v, &r.tag_name)))
        .max_by_key(|(v, _)| *v)
        .map(|(_, t)| t.clone())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cache_file() -> Option<PathBuf> {
    crate::workerd_fetch::cache_root().map(|r| r.join("update-check.json"))
}

fn read_cache(path: &Path) -> Option<CacheEntry> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write_cache(path: &Path, entry: &CacheEntry) {
    let Some(dir) = path.parent() else { return };
    if of_securefs::ensure_private_dir(dir).is_err() {
        return;
    }
    let Ok(body) = serde_json::to_vec(entry) else {
        return;
    };
    // A unique O_EXCL temp file: a pre-planted symlink cannot redirect the
    // write, and a concurrent `of` never reads a torn file.
    let _ = of_securefs::atomic_write(path, &body, 0o600);
}

fn is_stale(entry: Option<&CacheEntry>, now: u64) -> bool {
    match entry {
        None => true,
        // A clock that went backwards also counts as stale.
        Some(e) => now < e.checked_at || now - e.checked_at >= CHECK_INTERVAL.as_secs(),
    }
}

fn releases_api() -> String {
    std::env::var("OF_RELEASES_API_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("https://api.github.com/repos/{REPO}/releases?per_page=30"))
}

fn http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("of-cli")
        .build()
        .map_err(|e| format!("http client: {e}"))
}

async fn latest_release(timeout: Duration) -> Result<String, String> {
    let api = releases_api();
    let releases: Vec<Release> = http_client(timeout)?
        .get(&api)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("list releases: {e}"))?
        .json()
        .await
        .map_err(|e| format!("list releases: {e}"))?;
    newest_of_tag(&releases).ok_or_else(|| format!("no of-v* release found at {api}"))
}

async fn fetch_latest(timeout: Duration) -> Option<String> {
    latest_release(timeout).await.ok()
}

/// Whether this invocation should check at all. Long-running or
/// machine-facing commands, CI, non-interactive stderr and source
/// builds (no release tag) are left alone.
pub fn enabled(current_tag: Option<&str>, args: &[String]) -> bool {
    let Some(tag) = current_tag else { return false };
    if parse_version(tag).is_none() {
        return false;
    }
    let env_set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0");
    if env_set("OF_NO_UPDATE_CHECK") || env_set("CI") {
        return false;
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        return false;
    }
    let cmd = args.first().map(String::as_str).unwrap_or("");
    if matches!(
        cmd,
        "" | "--version" | "-V" | "version" | "serve" | "wfop" | "upgrade" | "update"
    ) || cmd.starts_with("__")
    {
        return false;
    }
    !args.iter().any(|a| a == "--json")
}

/// The user-facing notice if `latest` is newer than `current`.
pub fn notice(current: &str, latest: &str) -> Option<String> {
    if parse_version(latest)? <= parse_version(current)? {
        return None;
    }
    Some(format!(
        "\nof: a new version is available: {current} → {latest}\n    run `of upgrade` to update (silence with OF_NO_UPDATE_CHECK=1)\n"
    ))
}

/// A check started alongside the command.
pub struct Pending {
    current: String,
    cached: Option<String>,
    refresh: Option<tokio::task::JoinHandle<Option<String>>>,
    started: Instant,
}

/// Start a check (returns `None` when disabled for this invocation).
pub fn start(current_tag: Option<&str>, args: &[String]) -> Option<Pending> {
    if !enabled(current_tag, args) {
        return None;
    }
    let current = current_tag?.to_string();
    let path = cache_file()?;
    let entry = read_cache(&path);
    let now = now_secs();
    let refresh = is_stale(entry.as_ref(), now).then(|| {
        // Record the attempt up front: an offline machine retries once
        // per interval, not on every command.
        let cached_latest = entry.as_ref().and_then(|e| e.latest.clone());
        write_cache(
            &path,
            &CacheEntry {
                checked_at: now,
                latest: cached_latest.clone(),
            },
        );
        tokio::spawn(async move {
            let latest = fetch_latest(REFRESH_BUDGET).await;
            if latest.is_some() {
                write_cache(
                    &path,
                    &CacheEntry {
                        checked_at: now,
                        latest: latest.clone(),
                    },
                );
            }
            latest
        })
    });
    Some(Pending {
        current,
        cached: entry.and_then(|e| e.latest),
        refresh,
        started: Instant::now(),
    })
}

/// Finish the check after the command ran and print the notice, if any.
pub async fn finish(p: Pending) {
    let mut latest = p.cached;
    if let Some(h) = p.refresh {
        let left = REFRESH_BUDGET.saturating_sub(p.started.elapsed());
        match tokio::time::timeout(left, h).await {
            Ok(Ok(Some(fresh))) => latest = Some(fresh),
            Ok(_) => {}
            Err(_) => {} // still in flight: dropped with the runtime
        }
    }
    if let Some(msg) = latest.and_then(|l| notice(&p.current, &l)) {
        eprint!("{msg}");
    }
}

/// Release asset platform name for this host (matches release.yml and
/// scripts/install-of.sh).
pub fn release_platform() -> Option<&'static str> {
    release_platform_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn release_platform_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "x86_64") => Some("macos-x64"),
        ("macos", "aarch64") => Some("macos-arm64"),
        _ => None,
    }
}

async fn download(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let label = url.rsplit('/').next().unwrap_or("of");
    crate::workerd_fetch::download(client, url, label, MAX_BINARY_BYTES).await
}

/// First whitespace-separated field of a `.sha256` file, if it is a
/// sha256 hex digest.
fn parse_sha256_file(body: &str) -> Option<String> {
    let h = body.split_whitespace().next()?.to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

/// What `of upgrade` should do given the current and requested versions.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    UpToDate,
    Install,
}

fn plan(current: &str, target: &str, explicit: bool, force: bool) -> Plan {
    match (parse_version(current), parse_version(target)) {
        _ if force => Plan::Install,
        (Some(c), Some(t)) if t == c || (t < c && !explicit) => Plan::UpToDate,
        _ => Plan::Install,
    }
}

/// Whether the current user may create files in `dir`.
fn dir_writable(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call;
        // access(2) only reads it.
        unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        true
    }
}

const UPGRADE_USAGE: &str = "usage: of upgrade [of-vX.Y.Z] [--check] [--force]";

/// Normalize the accepted shorthand forms (`X.Y.Z`, `vX.Y.Z`) to the
/// release tag shape. An already-prefixed input must be canonical:
/// `of-0.1.8` or `of-v01.0.0` must not silently name a release that
/// does not exist.
fn normalize_requested_tag(raw: &str) -> Result<String, String> {
    let t = if raw.starts_with("of-") {
        raw.to_string()
    } else if raw.starts_with('v') {
        format!("of-{raw}")
    } else {
        format!("of-v{raw}")
    };
    let canonical =
        parse_version(&t).map(|(major, minor, patch)| format!("of-v{major}.{minor}.{patch}"));
    match canonical {
        Some(c) if c == t => Ok(t),
        _ => Err(format!("not a release tag: {raw} (expected of-vX.Y.Z)")),
    }
}

/// Unpredictable staging name in `dir`. The PID alone is guessable, so a
/// pre-created symlink or directory at the old fixed name could block or
/// intercept the upgrade write.
fn staging_path(dir: &Path) -> PathBuf {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(seq);
    h.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    dir.join(format!(".of.upgrade.{:016x}", h.finish()))
}

/// `of upgrade [of-vX.Y.Z] [--check] [--force]` (alias `of update`):
/// replace the running binary with a release, verified against its
/// published sha256. `current_tag` is the stamped release tag (`None`
/// for source builds).
pub async fn upgrade(current_tag: Option<&str>, args: &[String]) -> Result<(), String> {
    let check_only = args.iter().any(|a| a == "--check");
    let force = args.iter().any(|a| a == "--force");
    let mut positional = args.iter().filter(|a| !a.starts_with('-'));
    let requested = positional.next();
    if positional.next().is_some() || args.iter().any(|a| a == "-h" || a == "--help") {
        return Err(UPGRADE_USAGE.into());
    }
    if let Some(bad) = args
        .iter()
        .find(|a| a.starts_with('-') && !matches!(a.as_str(), "--check" | "--force"))
    {
        return Err(format!("unknown flag {bad}\n{UPGRADE_USAGE}"));
    }
    let Some(current) = current_tag else {
        return Err(format!(
            "this `of` is a source build; rebuild it from source, or install a release with\n    curl -fsSL {INSTALL_URL} | sh"
        ));
    };
    let target = match requested {
        Some(t) => normalize_requested_tag(t)?,
        None => latest_release(Duration::from_secs(30)).await?,
    };
    if plan(current, &target, requested.is_some(), force) == Plan::UpToDate {
        println!("of is up to date ({current})");
        return Ok(());
    }
    if check_only {
        println!("{current} → {target} available; run `of upgrade` to install it");
        return Ok(());
    }

    let platform = release_platform().ok_or_else(|| {
        format!(
            "no release binaries for {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("locate the running `of`: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("bad executable path {}", exe.display()))?
        .to_path_buf();

    if !dir_writable(&dir) {
        return Err(format!(
            "{} is not writable; re-run with: sudo of upgrade",
            dir.display()
        ));
    }

    let base = std::env::var("OF_RELEASE_BASE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("https://github.com/{REPO}/releases/download/{target}"));
    let asset = format!("of-{platform}");
    eprintln!("of: downloading {target} ({platform})…");
    let client = http_client(DOWNLOAD_TIMEOUT)?;
    let sums = download(&client, &format!("{base}/{asset}.sha256")).await?;
    let expected = parse_sha256_file(&String::from_utf8_lossy(&sums))
        .ok_or_else(|| format!("{asset}.sha256 does not contain a sha256 digest"))?;
    let bytes = download(&client, &format!("{base}/{asset}")).await?;
    let actual = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(&bytes))
    };
    if actual != expected {
        return Err(format!(
            "checksum mismatch for {asset} (expected {expected}, got {actual}); nothing was changed"
        ));
    }

    // Stage next to the binary so the final rename stays on one
    // filesystem (atomic), then make sure it actually runs here. The
    // staging name is unpredictable and the write publishes through an
    // O_EXCL temp file, so a symlink planted in a writable install
    // directory can neither redirect the write nor clobber its target.
    let tmp = staging_path(&dir);
    let cleanup = |e: String| {
        let _ = std::fs::remove_file(&tmp);
        e
    };
    if let Err(e) = of_securefs::atomic_write(&tmp, &bytes, 0o755) {
        let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
            format!(
                "\n    {} is not writable; re-run with: sudo of upgrade",
                dir.display()
            )
        } else {
            String::new()
        };
        return Err(cleanup(format!("write {}: {e}{hint}", tmp.display())));
    }
    let out = std::process::Command::new(&tmp)
        .arg("--version")
        .env("OF_NO_UPDATE_CHECK", "1")
        .output()
        .map_err(|e| cleanup(format!("downloaded binary does not run on this host: {e}")))?;
    let reported = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || reported != format!("of {target}") {
        return Err(cleanup(format!(
            "downloaded binary reports {reported:?}, expected \"of {target}\"; nothing was changed"
        )));
    }
    std::fs::rename(&tmp, &exe).map_err(|e| cleanup(format!("replace {}: {e}", exe.display())))?;
    if let Some(path) = cache_file() {
        write_cache(
            &path,
            &CacheEntry {
                checked_at: now_secs(),
                latest: Some(target.clone()),
            },
        );
    }
    println!("upgraded {current} → {target} ({})", exe.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tag: &str, draft: bool, pre: bool) -> Release {
        Release {
            tag_name: tag.into(),
            draft,
            prerelease: pre,
        }
    }

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("of-v0.1.5"), Some((0, 1, 5)));
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0"), Some((0, 10, 0)));
        assert_eq!(parse_version("of-v0.1.5-rc1"), None);
        assert_eq!(parse_version("of-v0.1"), None);
        assert_eq!(parse_version("of-v0.1.5.1"), None);
    }

    #[test]
    fn picks_newest_stable_of_tag() {
        let rs = vec![
            rel("v0.8.3", false, false),
            rel("of-v0.1.4", false, false),
            rel("of-v0.1.10", false, false),
            rel("of-v0.2.0", true, false),
            rel("of-v0.3.0", false, true),
            rel("of-v0.1.9", false, false),
        ];
        assert_eq!(newest_of_tag(&rs).as_deref(), Some("of-v0.1.10"));
        assert_eq!(newest_of_tag(&[rel("v9.9.9", false, false)]), None);
    }

    #[test]
    fn staleness() {
        let day = CHECK_INTERVAL.as_secs();
        let e = CacheEntry {
            checked_at: 1000,
            latest: None,
        };
        assert!(is_stale(None, 5));
        assert!(!is_stale(Some(&e), 1000 + day - 1));
        assert!(is_stale(Some(&e), 1000 + day));
        assert!(is_stale(Some(&e), 999), "clock went backwards");
    }

    #[test]
    fn notice_only_for_newer() {
        assert!(notice("of-v0.1.4", "of-v0.1.5").is_some());
        assert!(notice("of-v0.1.4", "of-v0.1.10").is_some());
        assert!(notice("of-v0.1.5", "of-v0.1.5").is_none());
        assert!(notice("of-v0.2.0", "of-v0.1.9").is_none());
        assert!(notice("0.1.0", "garbage").is_none());
        let n = notice("of-v0.1.4", "of-v0.1.5").unwrap();
        assert!(n.contains("of-v0.1.4 → of-v0.1.5"));
        assert!(n.contains("of upgrade"));
    }

    #[test]
    fn cache_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/update-check.json");
        let e = CacheEntry {
            checked_at: 42,
            latest: Some("of-v0.1.5".into()),
        };
        write_cache(&p, &e);
        assert_eq!(read_cache(&p), Some(e));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(p.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        std::fs::write(&p, b"not json").unwrap();
        assert_eq!(read_cache(&p), None);
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_does_not_follow_a_planted_temp_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("update-check.json");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"keep me").unwrap();
        // The pre-fix implementation wrote this exact PID-derived name.
        let planted = dir
            .path()
            .join(format!(".update-check.{}.tmp", std::process::id()));
        symlink(&victim, &planted).unwrap();
        let e = CacheEntry {
            checked_at: 7,
            latest: Some("of-v0.9.0".into()),
        };

        write_cache(&p, &e);

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(read_cache(&p), Some(e));
        assert!(std::fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn disabled_without_release_tag_or_for_quiet_commands() {
        let a = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(!enabled(None, &a(&["dev"])));
        assert!(!enabled(Some("not-a-version"), &a(&["dev"])));
        // Under `cargo test` stderr is usually not a TTY, so every case is
        // off; the command filters are covered by this not panicking and by
        // the explicit checks below.
        assert!(!enabled(Some("of-v0.1.4"), &a(&["--version"])));
        assert!(!enabled(Some("of-v0.1.4"), &a(&["serve"])));
        assert!(!enabled(Some("of-v0.1.4"), &a(&["kv", "list", "--json"])));
    }

    #[test]
    fn requested_tags_are_canonical_release_tags() {
        assert_eq!(normalize_requested_tag("of-v0.1.8").unwrap(), "of-v0.1.8");
        assert_eq!(normalize_requested_tag("v0.1.8").unwrap(), "of-v0.1.8");
        assert_eq!(normalize_requested_tag("0.1.8").unwrap(), "of-v0.1.8");
        for bad in [
            "of-0.1.8",
            "of-v01.0.0",
            "of-v0.01.0",
            "of-v0.1.08",
            "of-v0.1.8-rc1",
            "of-v0.1",
            "garbage",
        ] {
            assert!(
                normalize_requested_tag(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn upgrade_plan() {
        assert_eq!(plan("of-v0.1.5", "of-v0.1.6", false, false), Plan::Install);
        assert_eq!(plan("of-v0.1.6", "of-v0.1.6", false, false), Plan::UpToDate);
        assert_eq!(plan("of-v0.1.6", "of-v0.1.6", true, true), Plan::Install);
        // Never downgrade implicitly; an explicit older tag is honoured.
        assert_eq!(plan("of-v0.2.0", "of-v0.1.9", false, false), Plan::UpToDate);
        assert_eq!(plan("of-v0.2.0", "of-v0.1.9", true, false), Plan::Install);
    }

    #[test]
    fn sha256_file_and_platforms() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_sha256_file(&format!("{h}  of-linux-x64\n")),
            Some(h.clone())
        );
        assert_eq!(parse_sha256_file(&h.to_uppercase()), Some(h));
        assert_eq!(parse_sha256_file("nope"), None);
        assert_eq!(parse_sha256_file(""), None);
        assert_eq!(
            release_platform_for("macos", "aarch64"),
            Some("macos-arm64")
        );
        assert_eq!(release_platform_for("linux", "x86_64"), Some("linux-x64"));
        assert_eq!(release_platform_for("windows", "x86_64"), None);
    }
}
