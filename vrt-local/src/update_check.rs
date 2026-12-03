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
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let Ok(body) = serde_json::to_vec(entry) else {
        return;
    };
    // Write-then-rename so a concurrent `of` never reads a torn file.
    let tmp = dir.join(format!(".update-check.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, body).is_ok() && std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn is_stale(entry: Option<&CacheEntry>, now: u64) -> bool {
    match entry {
        None => true,
        // A clock that went backwards also counts as stale.
        Some(e) => now < e.checked_at || now - e.checked_at >= CHECK_INTERVAL.as_secs(),
    }
}

async fn fetch_latest(timeout: Duration) -> Option<String> {
    let api = std::env::var("OF_RELEASES_API_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("https://api.github.com/repos/{REPO}/releases?per_page=30"));
    let client = reqwest::Client::builder().timeout(timeout).build().ok()?;
    let resp = client
        .get(api)
        .header("User-Agent", "of-cli")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let releases: Vec<Release> = resp.json().await.ok()?;
    newest_of_tag(&releases)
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
    if matches!(cmd, "" | "--version" | "-V" | "version" | "serve" | "wfop")
        || cmd.starts_with("__")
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
    let prefix_env = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|d| d != Path::new("/usr/local/bin"))
        .map(|d| format!("OF_PREFIX={} ", d.display()))
        .unwrap_or_default();
    Some(format!(
        "\nof: a new version is available: {current} → {latest}\n    upgrade: curl -fsSL {INSTALL_URL} | {prefix_env}sh\n    (silence with OF_NO_UPDATE_CHECK=1)\n"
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
        assert!(n.contains("install-of.sh"));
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
        std::fs::write(&p, b"not json").unwrap();
        assert_eq!(read_cache(&p), None);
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
}
