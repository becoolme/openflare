//! Pinned workerd, materialized on demand.
//!
//! `deploy/docker/workerd.lock` is compiled into `of`, so every `of`
//! binary knows exactly which workerd it was released against. When the
//! developer has not supplied one (`--workerd` / `OF_WORKERD`) and no
//! workerd on PATH matches the pin, `of dev` downloads the pinned release
//! asset once, verifies it the same way `scripts/fetch-workerd.sh` does
//! (`archiveSha256` over the download, `binarySha256` over the
//! decompressed binary), and caches it under a content-addressed path:
//!
//! ```text
//! <cache>/workerd/<binarySha256>/workerd
//! ```
//!
//! `<cache>` is `OF_CACHE_DIR`, else `$XDG_CACHE_HOME/openflare`, else
//! `~/Library/Caches/openflare` (macOS) / `~/.cache/openflare`.
//! `OF_WORKERD_DOWNLOAD=0` disables the network fetch (air-gapped hosts,
//! CI that pre-seeds the cache).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::Digest;

use crate::LocalError;

/// Hard cap on the compressed download and the decompressed binary — a
/// pinned workerd is ~40 MiB gz / ~150 MiB raw; anything far beyond is
/// not the artifact the lock describes.
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// One platform leg of the lock, as `of` needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedArtifact {
    /// Lock key (`darwin-arm64`, `linux-x64`, …).
    pub platform: String,
    /// Release tag / npm version the lock pins (`version`).
    pub version: String,
    /// `npm` or `github-release`.
    pub source: String,
    pub url: Option<String>,
    pub archive_sha256: Option<String>,
    pub binary_sha256: String,
}

#[derive(Deserialize)]
struct Lock {
    #[serde(default)]
    source: Option<String>,
    version: String,
    artifacts: BTreeMap<String, Artifact>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    url: Option<String>,
    archive_sha256: Option<String>,
    binary_sha256: Option<String>,
}

/// Lock key for the host `of` runs on, if the lock format has one.
pub fn host_platform() -> Option<&'static str> {
    platform_key(std::env::consts::OS, std::env::consts::ARCH)
}

fn platform_key(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        _ => None,
    }
}

/// The pinned artifact for this host, or `None` when the lock carries no
/// digest for it (an unpinned platform).
pub fn pinned_for_host(lock_json: &str) -> Result<Option<PinnedArtifact>, LocalError> {
    match host_platform() {
        Some(p) => pinned_for(lock_json, p),
        None => Ok(None),
    }
}

pub(crate) fn pinned_for(
    lock_json: &str,
    platform: &str,
) -> Result<Option<PinnedArtifact>, LocalError> {
    let lock: Lock = serde_json::from_str(lock_json)
        .map_err(|_| LocalError::Op("workerd", "workerd.lock unreadable".into()))?;
    let Some(a) = lock.artifacts.get(platform) else {
        return Ok(None);
    };
    let Some(bin) = a.binary_sha256.clone() else {
        return Ok(None);
    };
    Ok(Some(PinnedArtifact {
        platform: platform.to_string(),
        version: lock.version,
        source: lock.source.unwrap_or_else(|| "npm".into()),
        url: a.url.clone(),
        archive_sha256: a.archive_sha256.clone(),
        binary_sha256: bin,
    }))
}

/// Root of `of`'s download cache (see module docs).
pub fn cache_root() -> Option<PathBuf> {
    cache_root_from(|k| std::env::var_os(k))
}

fn cache_root_from(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let nonempty = |k: &str| get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(p) = nonempty("OF_CACHE_DIR") {
        return Some(p);
    }
    if let Some(p) = nonempty("XDG_CACHE_HOME") {
        return Some(p.join("openflare"));
    }
    let home = nonempty("HOME")?;
    if cfg!(target_os = "macos") {
        Some(home.join("Library/Caches/openflare"))
    } else {
        Some(home.join(".cache/openflare"))
    }
}

/// Where the pinned binary lives once cached.
pub fn cached_path(art: &PinnedArtifact) -> Option<PathBuf> {
    cache_root().map(|r| r.join("workerd").join(&art.binary_sha256).join("workerd"))
}

/// sha256 of a file, hex.
pub fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// True when `path` is a regular file whose digest is the pin. A symlink
/// is never accepted, even when its target has the pinned bytes: the cached
/// entry must be the inode we installed, not a link an attacker can repoint
/// between verification and execution.
pub fn matches_pin(path: &Path, art: &PinnedArtifact) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_file() && file_sha256(path).is_ok_and(|d| d == art.binary_sha256)
}

/// `OF_WORKERD_DOWNLOAD=0` turns off every `of dev` download (workerd
/// and the runtime pack) — air-gapped hosts, pre-seeded caches.
pub(crate) fn download_disabled() -> bool {
    matches!(
        std::env::var("OF_WORKERD_DOWNLOAD").ok().as_deref(),
        Some("0") | Some("false") | Some("no") | Some("off")
    )
}

/// Return a verified pinned workerd from the cache, downloading it first
/// if needed. Progress goes to stderr (one line before, one after).
pub async fn ensure_cached(art: &PinnedArtifact) -> Result<PathBuf, LocalError> {
    let root = cache_root().ok_or_else(|| {
        LocalError::Op(
            "workerd",
            "cannot determine a cache directory (HOME unset) — set OF_CACHE_DIR \
             or pass --workerd <path>"
                .into(),
        )
    })?;
    let workerd_dir = root.join("workerd");
    let dest_dir = workerd_dir.join(&art.binary_sha256);
    let dest = dest_dir.join("workerd");
    // Create/validate every level before trusting a cached path or
    // downloading: a symlinked or foreign-owned cache directory is refused,
    // and a directory an older release left at 0755 is narrowed to 0700.
    // Each level is checked because a writable intermediate directory would
    // let another local principal swap the content-addressed leaf.
    let secure_dirs = || -> Result<(), LocalError> {
        for dir in [&root, &workerd_dir, &dest_dir] {
            of_securefs::ensure_private_dir(dir).map_err(|e| {
                LocalError::Op(
                    "workerd",
                    format!("cache directory {} is not private: {e}", dir.display()),
                )
            })?;
        }
        Ok(())
    };
    secure_dirs()?;
    if matches_pin(&dest, art) {
        return Ok(dest);
    }
    if download_disabled() {
        return Err(LocalError::Op(
            "workerd",
            format!(
                "pinned workerd {} ({}) is not cached at {} and OF_WORKERD_DOWNLOAD=0 — \
                 pre-seed the cache or pass --workerd <path>",
                art.version,
                art.platform,
                dest.display()
            ),
        ));
    }
    let url = art
        .url
        .as_deref()
        .filter(|_| art.source == "github-release")
        .ok_or_else(|| {
            LocalError::Op(
                "workerd",
                format!(
                    "workerd.lock source `{}` has no downloadable asset for {} — \
                     pass --workerd <path>",
                    art.source, art.platform
                ),
            )
        })?;
    check_url(url)?;

    eprintln!(
        "dev: first run — downloading workerd {} ({}); this happens once and is cached",
        art.version, art.platform
    );
    let t0 = Instant::now();
    let archive = fetch(url).await?;
    if let Some(expected) = art.archive_sha256.as_deref() {
        let got = hex::encode(sha2::Sha256::digest(&archive));
        if got != expected {
            return Err(LocalError::Op(
                "workerd",
                format!(
                    "downloaded workerd archive failed verification (sha256 {got}, \
                     expected {expected}); nothing was installed — re-run `of dev`"
                ),
            ));
        }
    }
    let binary = if url.ends_with(".gz") {
        gunzip_capped(&archive)?
    } else {
        archive
    };
    let got = hex::encode(sha2::Sha256::digest(&binary));
    if got != art.binary_sha256 {
        return Err(LocalError::Op(
            "workerd",
            format!(
                "downloaded workerd failed verification (sha256 {got}, expected {}); \
                 nothing was installed — re-run `of dev`",
                art.binary_sha256
            ),
        ));
    }
    install_verified(&dest, &binary, art)?;
    eprintln!(
        "dev: workerd {} ready ({:.1}s)",
        art.version,
        t0.elapsed().as_secs_f64()
    );
    Ok(dest)
}

/// Same origin policy as `scripts/fetch-workerd.sh`.
fn check_url(url: &str) -> Result<(), LocalError> {
    if url.starts_with("https://github.com/")
        || url.starts_with("https://objects.githubusercontent.com/")
    {
        Ok(())
    } else {
        Err(LocalError::Op(
            "workerd",
            format!("refusing non-GitHub workerd URL in workerd.lock: {url}"),
        ))
    }
}

async fn fetch(url: &str) -> Result<Vec<u8>, LocalError> {
    let client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .user_agent(concat!("of/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| LocalError::Op("workerd", format!("http client: {e}")))?;
    download(&client, url, "workerd", MAX_ARCHIVE_BYTES)
        .await
        .map_err(|e| LocalError::Op("workerd", e))
}

/// GET `url` into memory with a size cap. On an interactive stderr a
/// single progress line (`label  12.3 / 48.0 MB  25%`) is redrawn in
/// place and cleared when done, so first-run downloads never look hung.
/// Errors say what failed and that nothing was installed.
pub(crate) async fn download(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let fail = |e: &dyn std::fmt::Display| {
        format!(
            "could not download {label} from {url}: {e}\n    \
             check your network or proxy (HTTPS_PROXY is honoured) and re-run; nothing was installed"
        )
    };
    let resp = client.get(url).send().await.map_err(|e| fail(&e))?;
    let mut resp = match resp.error_for_status() {
        Ok(r) => r,
        Err(e) if e.status() == Some(reqwest::StatusCode::NOT_FOUND) => {
            return Err(format!(
                "could not download {label} from {url}: not found (404)\n    \
                 the artifact may be missing for this platform or the release may be incomplete; nothing was installed"
            ))
        }
        Err(e) => return Err(fail(&e)),
    };
    let total = resp.content_length();
    let mut out = Vec::with_capacity(total.unwrap_or(0).min(max_bytes) as usize);
    let mut progress = Progress::new(label, total);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        progress.clear();
        fail(&e)
    })? {
        if out.len() as u64 + chunk.len() as u64 > max_bytes {
            progress.clear();
            return Err(format!(
                "{label} download from {url} exceeds the {} MB size cap; nothing was installed",
                max_bytes / 1_000_000
            ));
        }
        out.extend_from_slice(&chunk);
        progress.update(out.len() as u64);
    }
    progress.clear();
    Ok(out)
}

/// In-place stderr progress line; a no-op when stderr is not a TTY.
struct Progress<'a> {
    label: &'a str,
    total: Option<u64>,
    tty: bool,
    drawn: bool,
    last: Instant,
}

impl<'a> Progress<'a> {
    fn new(label: &'a str, total: Option<u64>) -> Self {
        Self {
            label,
            total,
            tty: std::io::IsTerminal::is_terminal(&std::io::stderr()),
            drawn: false,
            last: Instant::now(),
        }
    }

    fn update(&mut self, done: u64) {
        if !self.tty || self.last.elapsed() < Duration::from_millis(120) {
            return;
        }
        self.last = Instant::now();
        let mb = |b: u64| b as f64 / 1_000_000.0;
        let line = match self.total {
            Some(t) if t > 0 => format!(
                "    {}  {:.1} / {:.1} MB  {:>3}%",
                self.label,
                mb(done),
                mb(t),
                (done * 100 / t).min(100)
            ),
            _ => format!("    {}  {:.1} MB", self.label, mb(done)),
        };
        eprint!("\r\x1b[2K{line}");
        self.drawn = true;
    }

    fn clear(&mut self) {
        if self.drawn {
            eprint!("\r\x1b[2K");
            self.drawn = false;
        }
    }
}

fn gunzip_capped(gz: &[u8]) -> Result<Vec<u8>, LocalError> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .take(MAX_BINARY_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| LocalError::Op("workerd", format!("gunzip workerd: {e}")))?;
    if out.len() as u64 > MAX_BINARY_BYTES {
        return Err(LocalError::Op(
            "workerd",
            "workerd binary exceeds size cap".into(),
        ));
    }
    Ok(out)
}

/// Install `bytes` and re-hash the published path. The download was
/// verified before this call; the second check closes the window where a
/// racing writer swaps the renamed entry for a different inode before
/// `of dev` executes it.
fn install_verified(dest: &Path, bytes: &[u8], art: &PinnedArtifact) -> Result<(), LocalError> {
    install_atomic(dest, bytes)?;
    if matches_pin(dest, art) {
        return Ok(());
    }
    Err(LocalError::Op(
        "workerd",
        format!(
            "installed workerd at {} does not match the pin; nothing was executed — re-run `of dev`",
            dest.display()
        ),
    ))
}

/// Write to a unique, exclusively created sibling temp file and rename it
/// into place — a concurrent `of dev` either sees the old state or the
/// complete binary, and a pre-planted symlink is never followed. The
/// parent must already be a private cache directory (see [`ensure_cached`]).
fn install_atomic(dest: &Path, bytes: &[u8]) -> Result<(), LocalError> {
    let dir = dest
        .parent()
        .ok_or_else(|| LocalError::Op("workerd", "bad cache path".into()))?;
    let io = |what: &str, e: std::io::Error| {
        LocalError::Op("workerd", format!("{what} {}: {e}", dir.display()))
    };
    of_securefs::ensure_private_dir(dir).map_err(|e| io("secure", e))?;
    of_securefs::atomic_write(dest, bytes, 0o755).map_err(|e| io("write into", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    const LOCK: &str = r#"{
      "source": "github-release",
      "version": "of-test",
      "artifacts": {
        "linux-x64": {"url": "https://github.com/o/r/releases/download/t/workerd-linux-x64.gz",
                      "archiveSha256": "aa", "binarySha256": "bb"},
        "darwin-arm64": {"url": "https://github.com/o/r/releases/download/t/workerd-darwin-arm64.gz",
                         "binarySha256": "cc"},
        "linux-arm64": {"url": "https://github.com/o/r/x.gz"}
      }
    }"#;

    #[test]
    fn platform_keys_match_lock_names() {
        assert_eq!(platform_key("macos", "aarch64"), Some("darwin-arm64"));
        assert_eq!(platform_key("macos", "x86_64"), Some("darwin-x64"));
        assert_eq!(platform_key("linux", "x86_64"), Some("linux-x64"));
        assert_eq!(platform_key("linux", "aarch64"), Some("linux-arm64"));
        assert_eq!(platform_key("windows", "x86_64"), None);
    }

    #[test]
    fn pinned_for_reads_legs_and_skips_unpinned() {
        let a = pinned_for(LOCK, "linux-x64").unwrap().unwrap();
        assert_eq!(a.version, "of-test");
        assert_eq!(a.source, "github-release");
        assert_eq!(a.archive_sha256.as_deref(), Some("aa"));
        assert_eq!(a.binary_sha256, "bb");
        let d = pinned_for(LOCK, "darwin-arm64").unwrap().unwrap();
        assert_eq!(d.archive_sha256, None);
        // a leg without binarySha256 is not a pin
        assert!(pinned_for(LOCK, "linux-arm64").unwrap().is_none());
        assert!(pinned_for(LOCK, "darwin-x64").unwrap().is_none());
    }

    #[test]
    fn embedded_lock_parses() {
        let lock = crate::dev::WORKERD_LOCK;
        for p in ["linux-x64", "linux-arm64"] {
            let a = pinned_for(lock, p).unwrap().expect(p);
            assert_eq!(a.binary_sha256.len(), 64);
            check_url(a.url.as_deref().unwrap()).unwrap();
        }
    }

    #[test]
    fn cache_root_precedence() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(*v))
            }
        };
        assert_eq!(
            cache_root_from(env(&[
                ("OF_CACHE_DIR", "/c"),
                ("XDG_CACHE_HOME", "/x"),
                ("HOME", "/h")
            ])),
            Some(PathBuf::from("/c"))
        );
        assert_eq!(
            cache_root_from(env(&[
                ("OF_CACHE_DIR", ""),
                ("XDG_CACHE_HOME", "/x"),
                ("HOME", "/h")
            ])),
            Some(PathBuf::from("/x/openflare"))
        );
        let home = cache_root_from(env(&[("HOME", "/h")])).unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(home, PathBuf::from("/h/Library/Caches/openflare"));
        } else {
            assert_eq!(home, PathBuf::from("/h/.cache/openflare"));
        }
        assert_eq!(cache_root_from(env(&[])), None);
    }

    #[test]
    fn url_policy() {
        assert!(check_url("https://github.com/a/b").is_ok());
        assert!(check_url("https://objects.githubusercontent.com/x").is_ok());
        assert!(check_url("http://github.com/a").is_err());
        assert!(check_url("https://evil.example/workerd.gz").is_err());
    }

    #[tokio::test]
    async fn download_404_reports_a_missing_artifact_not_a_network_hint() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .unwrap();
        });
        let url = format!("http://{addr}/missing");
        let client = reqwest::Client::new();
        let err = download(&client, &url, "of-test", 1024).await.unwrap_err();
        server.join().unwrap();
        assert!(err.contains("not found (404)"), "{err}");
        assert!(err.contains("missing for this platform"), "{err}");
        assert!(!err.contains("check your network"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn install_atomic_tightens_an_existing_cache_dir() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        install_atomic(&dir.join("workerd"), b"x").unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(std::fs::read(dir.join("workerd")).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn install_atomic_does_not_follow_a_planted_temp_symlink() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        std::fs::create_dir(&dir).unwrap();
        let victim = root.path().join("victim");
        std::fs::write(&victim, b"keep me").unwrap();
        // The pre-fix implementation wrote this exact PID-derived name.
        let planted = dir.join(format!(".workerd.{}.tmp", std::process::id()));
        symlink(&victim, &planted).unwrap();

        install_atomic(&dir.join("workerd"), b"new binary").unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(std::fs::read(dir.join("workerd")).unwrap(), b"new binary");
        assert!(std::fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn install_atomic_refuses_a_symlinked_cache_dir() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = root.path().join("cache");
        symlink(&real, &link).unwrap();

        let err = install_atomic(&link.join("workerd"), b"x")
            .unwrap_err()
            .to_string();

        assert!(err.contains("symlink"), "{err}");
        assert!(!real.join("workerd").exists());
    }

    #[test]
    fn install_verified_rejects_a_binary_that_does_not_match_the_pin() {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("workerd");
        let art = PinnedArtifact {
            platform: "x".into(),
            version: "v".into(),
            source: "github-release".into(),
            url: None,
            archive_sha256: None,
            binary_sha256: hex::encode(sha2::Sha256::digest(b"expected")),
        };

        let err = install_verified(&dest, b"actual", &art)
            .unwrap_err()
            .to_string();

        assert!(err.contains("does not match the pin"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn matches_pin_rejects_a_symlink_even_when_the_target_matches() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let raw = b"binary";
        let target = root.path().join("target");
        std::fs::write(&target, raw).unwrap();
        let link = root.path().join("link");
        symlink(&target, &link).unwrap();
        let art = PinnedArtifact {
            platform: "x".into(),
            version: "v".into(),
            source: "github-release".into(),
            url: None,
            archive_sha256: None,
            binary_sha256: hex::encode(sha2::Sha256::digest(raw)),
        };

        assert!(matches_pin(&target, &art));
        assert!(!matches_pin(&link, &art));
    }

    #[test]
    fn gunzip_and_install_roundtrip() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"#!/bin/sh\necho workerd\n").unwrap();
        let gz = enc.finish().unwrap();
        let raw = gunzip_capped(&gz).unwrap();
        assert_eq!(raw, b"#!/bin/sh\necho workerd\n");

        let dir =
            std::env::temp_dir().join(format!("of-wf-{}-{:?}", std::process::id(), Instant::now()));
        let dest = dir.join("abc").join("workerd");
        install_atomic(&dest, &raw).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        let art = PinnedArtifact {
            platform: "x".into(),
            version: "v".into(),
            source: "github-release".into(),
            url: None,
            archive_sha256: None,
            binary_sha256: hex::encode(sha2::Sha256::digest(&raw)),
        };
        assert!(matches_pin(&dest, &art));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
