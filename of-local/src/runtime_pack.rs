//! The `of dev` runtime pack: of-host / of-provider / of-sql plus the
//! facade modules, shipped per platform as `of-runtime-<platform>.tar.gz`
//! next to the `of` binary on each GitHub release.
//!
//! A release-built `of` has the pack's sha256 baked in (`OF_RUNTIME_SHA256`
//! at build time, set by `.github/workflows/release.yml`), so it knows
//! exactly which pack belongs to it. The first `of dev` downloads it,
//! verifies the digest and unpacks it under a content-addressed path:
//!
//! ```text
//! <cache>/runtime/<sha256>/{bin/of-host,bin/of-provider,bin/of-sql,facade/…}
//! ```
//!
//! Source builds carry no pin and keep using sibling binaries and the
//! repo's `facade/` (see `dev::resolve_bin` / `dev::resolve_facade`).
//! `OF_WORKERD_DOWNLOAD=0` disables the download, like it does for workerd.
//!
//! A cache hit is not trusted on the marker alone. The install writes a
//! manifest (a digest over every file in the tree) and the directory is
//! created `0700` and owned by the effective uid; every hit re-checks the
//! ownership, the mode, the parent chain and the tree digest before the
//! pack is handed out. A pack that fails those checks is downloaded and
//! installed again (or reported when downloads are off), so a principal
//! that can write a shared cache directory cannot substitute binaries.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
/// Digest over the unpacked tree, written by `install` and re-checked on
/// every cache hit. Excluded from its own digest.
const MANIFEST: &str = ".manifest";
const MANIFEST_VERSION: &str = "of-runtime-pack-v1";
pub const BINARIES: [&str; 3] = ["of-host", "of-provider", "of-sql"];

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

/// The pack if it is already unpacked **and verified** (no network).
pub fn cached(p: &Pinned) -> Option<Pack> {
    let dir = cache_dir(p)?;
    verify_pack(&dir).ok().map(|_| Pack { dir })
}

/// Return the unpacked pack, downloading and verifying it first if needed.
pub async fn ensure(p: &Pinned) -> Result<Pack, LocalError> {
    let dest = cache_dir(p).ok_or_else(|| {
        op("cannot determine a cache directory (HOME is unset) — set OF_CACHE_DIR".into())
    })?;
    let rejected = match verify_pack(&dest) {
        Ok(()) => return Ok(Pack { dir: dest }),
        Err(reason) => reason,
    };
    if crate::workerd_fetch::download_disabled() {
        return Err(op(format!(
            "the local runtime for {} is not usable at {} ({rejected}) and downloads are off \
             (OF_WORKERD_DOWNLOAD=0) — remove that directory to force a fresh install, or \
             pre-seed a verified pack",
            p.tag,
            dest.display()
        )));
    }
    let url = url(p);
    if rejected != "not installed" {
        eprintln!(
            "dev: re-installing the local runtime in {} ({rejected})",
            dest.display()
        );
    }
    eprintln!(
        "dev: downloading the local runtime for {} ({}); this happens once and is cached",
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

/// Check that `dir` is a pack this user installed and that nothing in it
/// changed since: a real directory owned by the effective uid with mode
/// `0700`, a safe parent chain, an owner-only marker and manifest, and a
/// tree digest matching the recorded one. Returns the reason on failure —
/// the caller shows it when a re-download is impossible.
fn verify_pack(dir: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("not installed".into()),
        Err(e) => return Err(format!("cannot inspect the pack directory: {e}")),
    };
    if !meta.file_type().is_dir() {
        return Err("the pack path is not a directory".into());
    }
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err("the pack directory is owned by another user".into());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "the pack directory has mode {mode:04o}, expected 0700"
        ));
    }
    of_securefs::validate_ancestors(dir)
        .map_err(|e| format!("the pack directory's parent chain is not safe: {e}"))?;
    check_private_file(&dir.join(COMPLETE_MARKER), "completion marker")?;
    let recorded = read_manifest(&dir.join(MANIFEST))?;
    let got = tree_digest(dir).map_err(|e| format!("cannot hash the pack: {e}"))?;
    if got != recorded {
        return Err("the pack contents do not match the install manifest".into());
    }
    Ok(())
}

/// Metadata files must be regular files owned by us and writable by
/// nobody else. The `0700` directory already blocks other principals;
/// this rejects a pack whose metadata was loosened after install.
fn check_private_file(path: &Path, what: &str) -> Result<(), String> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(format!("{what} is owned by another user"));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(format!("{what} is group/world writable (mode {mode:04o})"));
    }
    Ok(())
}

fn read_manifest(path: &Path) -> Result<String, String> {
    check_private_file(path, "install manifest")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("install manifest: {e}"))?;
    let mut lines = text.lines();
    if lines.next() != Some(MANIFEST_VERSION) {
        return Err("the install manifest has an unknown format".into());
    }
    let digest = lines.next().unwrap_or_default().trim();
    if lines.next().is_some()
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("the install manifest is malformed".into());
    }
    Ok(digest.to_ascii_lowercase())
}

/// sha256 over every regular file in the tree: relative path, mode, size
/// and contents, in sorted path order. The two metadata files at the root
/// are excluded; the `0700` directory is what protects them.
fn tree_digest(dir: &Path) -> std::io::Result<String> {
    let mut files = Vec::new();
    collect_files(dir, Path::new(""), &mut files)?;
    files.sort();
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    for rel in files {
        let path = dir.join(&rel);
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("runtime pack entry {} is not a regular file", rel.display()),
            ));
        }
        h.update(b"f\0");
        h.update(rel.as_os_str().as_encoded_bytes());
        h.update(b"\0");
        h.update((meta.permissions().mode() & 0o7777).to_le_bytes());
        h.update(meta.len().to_le_bytes());
        let mut f = std::fs::File::open(&path)?;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn collect_files(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root.join(rel))? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.as_os_str();
        if rel.as_os_str().is_empty()
            && (name == std::ffi::OsStr::new(MANIFEST)
                || name == std::ffi::OsStr::new(COMPLETE_MARKER))
        {
            continue;
        }
        let child = rel.join(name);
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_files(root, &child, out)?;
        } else if kind.is_file() {
            out.push(child);
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "runtime pack entry {} is not a regular file",
                    child.display()
                ),
            ));
        }
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// Unpack into a sibling temp dir, check the layout, record the manifest,
/// mark complete, then rename into place — concurrent `of dev`s either
/// see nothing or a whole, verified pack. An existing directory that does
/// not verify (torn unpack, tampered tree, wrong owner/mode, or a pack
/// from a release without a manifest) is replaced.
fn install(gz: &[u8], dest: &Path) -> Result<(), LocalError> {
    let parent = dest
        .parent()
        .ok_or_else(|| op("bad runtime cache path".into()))?;
    let io = |what: &str, e: std::io::Error| op(format!("{what} {}: {e}", parent.display()));
    of_securefs::ensure_private_dir(parent).map_err(|e| io("secure", e))?;
    of_securefs::validate_ancestors(parent).map_err(|e| io("secure", e))?;
    let tmp = parent.join(format!(".unpack.{}.tmp", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).map_err(|e| io("create", e))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| io("chmod", e))?;
    let res = (|| {
        unpack(gz, &tmp)?;
        validate(&tmp)?;
        let digest =
            tree_digest(&tmp).map_err(|e| op(format!("hash the unpacked runtime: {e}")))?;
        write_private(
            &tmp.join(MANIFEST),
            format!("{MANIFEST_VERSION}\n{digest}\n").as_bytes(),
        )
        .map_err(|e| io("write into", e))?;
        write_private(&tmp.join(COMPLETE_MARKER), b"").map_err(|e| io("write into", e))?;
        verify_pack(&tmp)
            .map_err(|e| op(format!("the unpacked runtime failed verification: {e}")))?;
        match std::fs::symlink_metadata(dest) {
            // Another `of dev` installed the same verified bytes.
            Ok(_) if verify_pack(dest).is_ok() => return Ok(()),
            Ok(meta) if meta.file_type().is_dir() => {
                std::fs::remove_dir_all(dest).map_err(|e| io("replace", e))?;
            }
            // A symlink or file where the pack belongs is unlinked, never
            // followed.
            Ok(_) => std::fs::remove_file(dest).map_err(|e| io("replace", e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io("inspect", e)),
        }
        match std::fs::rename(&tmp, dest) {
            Ok(()) => Ok(()),
            // Another `of dev` won the race with the same verified bytes.
            Err(_) if verify_pack(dest).is_ok() => Ok(()),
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
            ("bin/of-host", b"h", 0o755),
            ("bin/of-provider", b"p", 0o755),
            ("bin/of-sql", b"s", 0o755),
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
            let m = std::fs::metadata(dest.join("bin/of-host")).unwrap();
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
        let gz = pack_bytes(&[("bin/of-host", b"h", 0o755)]);
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("runtime").join(SHA);
        let e = install(&gz, &dest).unwrap_err().to_string();
        assert!(e.contains("missing bin/of-provider"), "{e}");
        assert!(!dest.exists());
    }

    use std::os::unix::fs::PermissionsExt;

    fn sample_pack() -> Vec<u8> {
        pack_bytes(&[
            ("bin/of-host", b"h", 0o755),
            ("bin/of-provider", b"p", 0o755),
            ("bin/of-sql", b"s", 0o755),
            ("facade/manifest.json", b"{}", 0o644),
            ("facade/dist/x.js", b"x", 0o644),
        ])
    }

    fn installed(tag: &str) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join(tag).join("runtime").join(SHA);
        install(&sample_pack(), &dest).unwrap();
        (root, dest)
    }

    /// A fresh install is a directory only this user can reach, with
    /// owner-only metadata, and it passes the full cache-hit check.
    #[test]
    fn installed_pack_is_private_and_verifies() {
        let (_root, dest) = installed("private");
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(dest.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "the runtime container dir must be private too"
        );
        for f in [COMPLETE_MARKER, MANIFEST] {
            assert_eq!(
                std::fs::metadata(dest.join(f))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "{f}"
            );
        }
        verify_pack(&dest).unwrap();
    }

    /// The reported path: an attacker-written binary plus a marker is no
    /// longer a cache hit, and the next install restores the verified
    /// tree.
    #[test]
    fn verify_rejects_a_tampered_binary_and_install_repairs_it() {
        let (_root, dest) = installed("tamper-bin");
        let bin = dest.join("bin/of-host");
        std::fs::write(&bin, b"attacker").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = verify_pack(&dest).unwrap_err();
        assert!(e.contains("manifest"), "{e}");
        install(&sample_pack(), &dest).unwrap();
        verify_pack(&dest).unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"h");
    }

    /// A marker that is present is not enough: the digest manifest must
    /// also exist, be owner-only, and match the tree.
    #[test]
    fn verify_requires_marker_manifest_and_private_dir() {
        let (_root, dest) = installed("metadata");
        std::fs::remove_file(dest.join(COMPLETE_MARKER)).unwrap();
        assert!(verify_pack(&dest)
            .unwrap_err()
            .contains("completion marker"));
        std::fs::write(dest.join(COMPLETE_MARKER), b"").unwrap();
        std::fs::remove_file(dest.join(MANIFEST)).unwrap();
        assert!(verify_pack(&dest).unwrap_err().contains("install manifest"));
        install(&sample_pack(), &dest).unwrap();
        verify_pack(&dest).unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_pack(&dest).unwrap_err().contains("expected 0700"));
    }

    /// Rewriting the manifest to whatever digest the attacker's tree has
    /// still fails because the directory is not writable by them; a
    /// forged digest simply mismatches the real tree.
    #[test]
    fn verify_rejects_a_forged_manifest_digest() {
        let (_root, dest) = installed("manifest");
        let forged = format!("{MANIFEST_VERSION}\n{}\n", "b".repeat(64));
        write_private(&dest.join(MANIFEST), forged.as_bytes()).unwrap();
        let e = verify_pack(&dest).unwrap_err();
        assert!(e.contains("do not match"), "{e}");
    }

    /// Links and other non-regular entries never belong in a pack, and
    /// the verifier refuses them instead of following them.
    #[test]
    fn verify_rejects_links_inside_the_tree() {
        let (_root, dest) = installed("link");
        std::os::unix::fs::symlink("/etc/passwd", dest.join("facade/evil")).unwrap();
        let e = verify_pack(&dest).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
    }
}
