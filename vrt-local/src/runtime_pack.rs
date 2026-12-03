//! The `of dev` runtime pack: vrt-host / vrt-provider / vrt-sql plus the
//! facade modules, shipped per platform as `of-runtime-<platform>.tar.gz`
//! next to the `of` binary on each GitHub release.
//!
//! A release-built `of` has the pack's sha256 baked in (`OF_RUNTIME_SHA256`
//! at build time, set by `.github/workflows/release.yml`), so it knows
//! exactly which pack belongs to it. The first `of dev` downloads it,
//! verifies the digest and unpacks it under a content-addressed path:
//!
//! ```text
//! <cache>/runtime/<sha256>/{bin/vrt-host,bin/vrt-provider,bin/vrt-sql,facade/…}
//! ```
//!
//! Source builds carry no pin and keep using sibling binaries and the
//! repo's `facade/` (see `dev::resolve_bin` / `dev::resolve_facade`).
//! `OF_WORKERD_DOWNLOAD=0` disables the download, like it does for workerd.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::Digest;

use crate::LocalError;

const REPO: &str = "becoolme/openflare";
/// The pack is ~40 MB gz; anything far larger is not ours.
const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// Written last: a directory without it is a torn unpack and is redone.
const COMPLETE_MARKER: &str = ".complete";
pub const BINARIES: [&str; 3] = ["vrt-host", "vrt-provider", "vrt-sql"];

/// The pack this `of` was released with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    pub tag: String,
    pub sha256: String,
    pub platform: &'static str,
}

/// An unpacked, verified pack.
#[derive(Debug, Clone)]
pub struct Pack {
    pub dir: PathBuf,
}

impl Pack {
    pub fn bin(&self, name: &str) -> PathBuf {
        self.dir.join("bin").join(name)
    }
    pub fn facade(&self) -> PathBuf {
        self.dir.join("facade")
    }
}

/// `None` for source builds (no release tag / pack digest baked in) and
/// for platforms the release does not build.
pub fn pinned() -> Option<Pinned> {
    pinned_from(
        option_env!("OF_RELEASE_TAG"),
        option_env!("OF_RUNTIME_SHA256"),
        crate::update_check::release_platform(),
    )
}

fn pinned_from(
    tag: Option<&str>,
    sha: Option<&str>,
    platform: Option<&'static str>,
) -> Option<Pinned> {
    let tag = tag.filter(|t| !t.is_empty())?;
    let sha = sha?.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(Pinned {
        tag: tag.to_string(),
        sha256: sha,
        platform: platform?,
    })
}

/// Release asset URL; `OF_RUNTIME_URL` overrides it (mirrors, tests) —
/// safe because the digest is checked regardless of origin.
pub fn url(p: &Pinned) -> String {
    std::env::var("OF_RUNTIME_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "https://github.com/{REPO}/releases/download/{}/of-runtime-{}.tar.gz",
                p.tag, p.platform
            )
        })
}

pub fn cache_dir(p: &Pinned) -> Option<PathBuf> {
    crate::workerd_fetch::cache_root().map(|r| r.join("runtime").join(&p.sha256))
}

/// The pack if it is already unpacked (no network).
pub fn cached(p: &Pinned) -> Option<Pack> {
    let dir = cache_dir(p)?;
    dir.join(COMPLETE_MARKER).is_file().then_some(Pack { dir })
}

/// Return the unpacked pack, downloading and verifying it first if needed.
pub async fn ensure(p: &Pinned) -> Result<Pack, LocalError> {
    if let Some(pack) = cached(p) {
        return Ok(pack);
    }
    let dest = cache_dir(p).ok_or_else(|| {
        op("cannot determine a cache directory (HOME is unset) — set OF_CACHE_DIR".into())
    })?;
    if crate::workerd_fetch::download_disabled() {
        return Err(op(format!(
            "the local runtime for {} is not cached at {} and downloads are off \
             (OF_WORKERD_DOWNLOAD=0) — unset it, or pre-seed the cache",
            p.tag,
            dest.display()
        )));
    }
    let url = url(p);
    eprintln!(
        "dev: first run — downloading the local runtime for {} ({}); this happens once and is cached",
        p.tag, p.platform
    );
    let t0 = Instant::now();
    let client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .user_agent(concat!("of/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| op(format!("http client: {e}")))?;
    let gz = crate::workerd_fetch::download(&client, &url, "runtime", MAX_PACK_BYTES)
        .await
        .map_err(op)?;
    let got = hex::encode(sha2::Sha256::digest(&gz));
    if got != p.sha256 {
        return Err(op(format!(
            "the downloaded runtime failed verification (sha256 {got}, expected {}); \
             nothing was installed — re-run `of dev`, and if it keeps failing check \
             for a proxy rewriting downloads",
            p.sha256
        )));
    }
    install(&gz, &dest)?;
    eprintln!(
        "dev: local runtime ready ({:.1}s)",
        t0.elapsed().as_secs_f64()
    );
    Ok(Pack { dir: dest })
}

fn op(msg: String) -> LocalError {
    LocalError::Op("dev", msg)
}

/// Unpack into a sibling temp dir, check the layout, mark complete, then
/// rename into place — concurrent `of dev`s either see nothing or a
/// whole pack.
fn install(gz: &[u8], dest: &Path) -> Result<(), LocalError> {
    let parent = dest
        .parent()
        .ok_or_else(|| op("bad runtime cache path".into()))?;
    let io = |what: &str, e: std::io::Error| op(format!("{what} {}: {e}", parent.display()));
    std::fs::create_dir_all(parent).map_err(|e| io("create", e))?;
    let tmp = parent.join(format!(".unpack.{}.tmp", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| io("create", e))?;
    let res = (|| {
        unpack(gz, &tmp)?;
        validate(&tmp)?;
        std::fs::write(tmp.join(COMPLETE_MARKER), b"").map_err(|e| io("write into", e))?;
        if dest.exists() && !dest.join(COMPLETE_MARKER).is_file() {
            // Leftover from an interrupted older layout.
            let _ = std::fs::remove_dir_all(dest);
        }
        match std::fs::rename(&tmp, dest) {
            Ok(()) => Ok(()),
            // Another `of dev` won the race with the same verified bytes.
            Err(_) if dest.join(COMPLETE_MARKER).is_file() => Ok(()),
            Err(e) => Err(io("rename in", e)),
        }
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    res
}

fn unpack(gz: &[u8], into: &Path) -> Result<(), LocalError> {
    let dec = flate2::read::GzDecoder::new(gz).take(4 * MAX_PACK_BYTES);
    let mut ar = tar::Archive::new(dec);
    ar.set_preserve_permissions(true);
    let entries = ar
        .entries()
        .map_err(|e| op(format!("runtime pack unreadable: {e}")))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| op(format!("runtime pack unreadable: {e}")))?;
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            continue; // links/devices never belong in the pack
        }
        // unpack_in refuses `..` and absolute paths.
        entry
            .unpack_in(into)
            .map_err(|e| op(format!("runtime pack unpack: {e}")))?;
    }
    Ok(())
}

fn validate(dir: &Path) -> Result<(), LocalError> {
    for b in BINARIES {
        if !dir.join("bin").join(b).is_file() {
            return Err(op(format!("runtime pack is missing bin/{b}")));
        }
    }
    if !dir.join("facade/manifest.json").is_file() {
        return Err(op("runtime pack is missing facade/manifest.json".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn pin_requires_tag_digest_and_platform() {
        let p = pinned_from(Some("of-v0.1.8"), Some(SHA), Some("macos-arm64")).unwrap();
        assert_eq!(p.platform, "macos-arm64");
        assert!(pinned_from(None, Some(SHA), Some("linux-x64")).is_none());
        assert!(pinned_from(Some("of-v0.1.8"), None, Some("linux-x64")).is_none());
        assert!(pinned_from(Some("of-v0.1.8"), Some("abc"), Some("linux-x64")).is_none());
        assert!(pinned_from(Some("of-v0.1.8"), Some(SHA), None).is_none());
    }

    #[test]
    fn default_url_is_release_asset() {
        let p = pinned_from(Some("of-v0.1.8"), Some(SHA), Some("linux-arm64")).unwrap();
        if std::env::var_os("OF_RUNTIME_URL").is_none() {
            assert_eq!(
                url(&p),
                "https://github.com/becoolme/openflare/releases/download/of-v0.1.8/of-runtime-linux-arm64.tar.gz"
            );
        }
    }

    fn pack_bytes(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(enc);
        for (path, body, mode) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(*mode);
            h.set_cksum();
            b.append_data(&mut h, path, *body).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn install_unpacks_validates_and_is_idempotent() {
        let gz = pack_bytes(&[
            ("bin/vrt-host", b"h", 0o755),
            ("bin/vrt-provider", b"p", 0o755),
            ("bin/vrt-sql", b"s", 0o755),
            ("facade/manifest.json", b"{}", 0o644),
            ("facade/dist/x.js", b"x", 0o644),
        ]);
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("runtime").join(SHA);
        install(&gz, &dest).unwrap();
        assert!(dest.join(COMPLETE_MARKER).is_file());
        assert_eq!(std::fs::read(dest.join("facade/dist/x.js")).unwrap(), b"x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dest.join("bin/vrt-host")).unwrap();
            assert_eq!(m.permissions().mode() & 0o111, 0o111);
        }
        // A second install over a complete pack is a no-op success.
        install(&gz, &dest).unwrap();
        // No temp dirs left behind.
        let left: Vec<_> = std::fs::read_dir(root.path().join("runtime"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
    }

    #[test]
    fn install_rejects_incomplete_pack() {
        let gz = pack_bytes(&[("bin/vrt-host", b"h", 0o755)]);
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("runtime").join(SHA);
        let e = install(&gz, &dest).unwrap_err().to_string();
        assert!(e.contains("missing bin/vrt-provider"), "{e}");
        assert!(!dest.exists());
    }
}
