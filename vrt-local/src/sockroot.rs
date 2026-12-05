//! Relocated socket base — unix sockets under a short per-user
//! runtime directory when the state root is too deep for AF_UNIX.
//!
//! `sun_path` is 104 bytes on macOS/BSD and 108 on Linux; the runtime
//! budget ([`vrt_securefs::SOCKET_PATH_MAX`]) is a portable 100. The
//! sockets vrt-host, vrt-provider and `of serve` bind are runtime
//! ephemera — IPC endpoints, never state — yet their paths derive
//! from the *state* root, so a project checked out at a deep-enough
//! path (`~/workspace/<org>/<repo>/...`, a long worktree, even Linux
//! with ~108 bytes) overflows the budget and nothing can bind. T34e
//! turned that into a clear init-time error; this module turns it
//! into a relocation instead.
//!
//! When the worst-case root-derived socket path does not fit, the
//! socket-bearing trees move to `<canon:/tmp>/of-<uid>-<hash8>/`
//! (hash of uid + canonical root), mirroring the layout vrt renders
//! anyway:
//!
//! ```text
//! <root>/work/…                  →  <rt>/w/…        (host workDir)
//! <root>/provider/listeners/…    →  <rt>/p/…        (provider listenerDir)
//! <root>/mgmt/vrt.sock           →  <rt>/m/vrt.sock (serve management socket)
//! <root>/container-agent/sockets →  <rt>/c          (container-agent sockets)
//! ```
//!
//! Everything that is *data* — objects, DO storage, KV/R2/D1 files,
//! secrets, the management token, host keys — stays under the root.
//! The only deliberate exception is analytics: AE spool/parquet live
//! under the host workDir by design, so a relocated dev/standalone
//! keeps them in the runtime dir (ephemeral by nature; the geoip
//! MMDB, a re-downloadable 100MB cache, is explicitly pinned back
//! under the root instead).
//!
//! The relocation decision is a pure function of the canonical root
//! path (and nothing else) so every process — `of serve` binding,
//! `of` ops dialling, `of dev` rendering — independently derives the
//! same answer with no coordination state. It never flip-flops for a
//! root that does not move.
//!
//! Security: the base dir is created `0700` after lstat validation
//! (fail closed on foreign, symlinked or wrongly-moded pre-creation
//! in the shared `/tmp`); a marker file pins the owning root so a
//! hash collision fails loudly instead of crossing two projects'
//! IPC. Standalone/dev children run as the invoking user (isolation
//! is a platform-cell feature), so a `0700` base is traversable by
//! every child that needs it.

use crate::LocalError;
use std::path::{Path, PathBuf};

/// Tenant-segment allowance for the relocation *trigger*. The trigger
/// must be tenant-independent — `of` ops compute the management
/// socket path without knowing the tenant — so it measures against a
/// fixed generous allowance rather than the real tenant id
/// (`local` is 5, standalone tenants are user-chosen short strings).
/// The post-relocation verification re-checks with the real tenant
/// and fails closed if even the short base cannot carry it.
const TENANT_SEG_ALLOWANCE: usize = 16;

/// `gen-<n>` width allowance. The generation counter is per host
/// process run and increments per assemble attempt; a heavy dev
/// session reaches the low hundreds at most. Four digits cover that
/// with headroom — and a host restart re-zeros it.
const GEN_WIDTH_ALLOWANCE: usize = 4;

/// The fixed part of the runtime-dir name: `of-<uid>-`.
/// `<uid>` namespaces the base per user inside the shared `/tmp`.
const RUNTIME_DIR_PREFIX: &str = "of-";

/// Hex characters of the root hash embedded in the runtime-dir name.
/// 8 chars (32 bits) over `uid + canonical root`: a user's projects
/// number in the dozens, and the marker-file verification converts
/// even the astronomically unlikely collision into a loud error.
const RUNTIME_DIR_HASH_HEX: usize = 8;

/// Marker file inside the runtime base pinning the canonical root it
/// was created for.
const MARKER: &str = ".of-root";

/// Where the socket trees go when the root fits the budget as-is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Base {
    /// Sockets live under the state root — the historical layout.
    Root,
    /// Sockets live under this (validated, short) runtime base.
    Relocated(PathBuf),
}

/// The resolved socket layout for one state root. Obtain it with
/// [`SockTree::resolve`] on setup paths (init/dev/serve — validates
/// and creates the runtime base) or [`SockTree::paths`] on pure
/// dial/read paths (no creation, same deterministic answer).
#[derive(Debug, Clone, PartialEq)]
pub struct SockTree {
    base: Base,
}

/// Canonicalised root path string — the input both the length
/// measurement and the runtime-dir hash use, so symlinked spellings
/// of the same root converge on one answer.
fn canonical_root(root: &Path) -> PathBuf {
    root.canonicalize().unwrap_or_else(|_| root.to_path_buf())
}

/// The worst-case socket-path byte length this root would produce in
/// the un-relocated layout. Mirrors the real shapes vrt-host /
/// vrt-provider / serve bind, with generous fixed allowances so the
/// trigger never under-measures:
///
/// - `<root>/work/<seg tenant>/gen-<n>/sock/<file>` — workerd service
///   sockets, the longest shape in the system;
/// - `<root>/provider/listeners/<file>` — per-tenant binding-backend
///   listeners;
/// - `<root>/container-agent/sockets/<file>` — container-agent
///   sessions (init `--enable-containers` only);
/// - `<root>/mgmt/vrt.sock` — the management socket.
///
/// `<file>` is bounded by `vrt_securefs::SOCKET_FILE_BUDGET` (48)
/// through the shared hash-fallback contract.
fn worst_case_root_len(root: &Path) -> usize {
    let r = canonical_root(root).as_os_str().len();
    let file = vrt_securefs::SOCKET_FILE_BUDGET;
    let work = r
        + "/work/".len()
        + TENANT_SEG_ALLOWANCE
        + "/gen-".len()
        + GEN_WIDTH_ALLOWANCE
        + "/sock/".len()
        + file;
    let listener = r + "/provider/listeners/".len() + file;
    let container = r + "/container-agent/sockets/".len() + file;
    let mgmt = r + "/mgmt/vrt.sock".len();
    work.max(listener).max(container).max(mgmt)
}

/// Same measurement against a candidate runtime base — uses the
/// *actual* tenant id, because once relocated every constraint is
/// real (the base is as short as it gets; if even this does not fit,
/// nothing will).
fn worst_case_relocated_len(base: &Path, tenant: &str) -> usize {
    let b = base.as_os_str().len();
    let seg = vrt_securefs::segment_encode(tenant).len().max(1);
    let file = vrt_securefs::SOCKET_FILE_BUDGET;
    // `<rt>/w/<seg>/gen-<n>/sock/<file>` — the widest shape again.
    b + "/w/".len() + seg + "/gen-".len() + GEN_WIDTH_ALLOWANCE + "/sock/".len() + file
}

/// Pure deterministic trigger: does this root's worst-case socket
/// path exceed the AF_UNIX budget? Tenant-independent on purpose —
/// see [`TENANT_SEG_ALLOWANCE`].
pub fn needs_relocation(root: &Path) -> bool {
    worst_case_root_len(root) > vrt_securefs::SOCKET_PATH_MAX
}

/// The canonical short runtime base for a root —
/// `<canon:/tmp>/of-<uid>-<hash8>` with the hash over
/// `uid + canonical root` (uid inside the hash as well as the name,
/// so two users never collide even on identical project paths).
/// Pure: performs no creation or validation.
pub fn runtime_base_for(root: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let canon = canonical_root(root);
    // SAFETY: geteuid takes no arguments, cannot fail, and is always
    // safe to call from any thread — it merely reads the process uid.
    let uid = unsafe { libc::geteuid() };
    let mut h = Sha256::new();
    h.update(uid.to_le_bytes());
    h.update(canon.as_os_str().as_encoded_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(RUNTIME_DIR_HASH_HEX);
    for byte in &digest[..RUNTIME_DIR_HASH_HEX / 2] {
        hex.push_str(&format!("{byte:02x}"));
    }
    // `/tmp` itself is canonicalised because on macOS it is a symlink
    // to `/private/tmp` — and vrt-host canonicalises `workDir` on
    // load, so the spelling here must be the canonical fixed point or
    // the bind side and this derivation could disagree by 8 bytes.
    let tmp = std::fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
    tmp.join(format!("{RUNTIME_DIR_PREFIX}{uid}-{hex}"))
}

/// Validate-or-create the runtime base in the shared `/tmp`:
///
/// - lstat first: a pre-existing symlink (planted by another local
///   user who guessed the deterministic name) is rejected, never
///   followed into attacker-chosen territory;
/// - an existing real dir must be ours and `0700` — anything else
///   fails closed with a clear message (a foreign pre-creation is a
///   DoS at worst, never a silent privilege downgrade);
/// - missing → created `0700` via the same `ensure_secure_dir`
///   ancestor-validation the root layout uses (`/tmp` sticky +
///   world-writable is an accepted ancestor there).
///
/// Then the collision marker: `<base>/.of-root` must name this exact
/// canonical root — a mismatch means two roots hashed onto one base,
/// which must be loud, never silently shared IPC.
fn ensure_runtime_base(base: &Path, canon_root: &Path) -> Result<(), LocalError> {
    if let Ok(meta) = std::fs::symlink_metadata(base) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "{} exists and is not a real directory — refusing to follow it",
                    base.display()
                ),
            ));
        }
    }
    vrt_securefs::ensure_secure_dir(base).map_err(|e| {
        LocalError::Op(
            "socket runtime dir",
            format!(
                "cannot use {} ({e}) — another local user may occupy it; \
                 if so, report it rather than forcing ownership",
                base.display()
            ),
        )
    })?;
    let marker = base.join(MARKER);
    let want = canon_root.to_string_lossy().into_owned();
    match std::fs::read_to_string(&marker) {
        Ok(existing) if existing != want => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "{} is pinned to a different root ({existing:?} vs {want:?}) — \
                     a hash collision or a stale manual copy; remove the directory \
                     if the other root is gone",
                    base.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(_) => {
            vrt_securefs::atomic_write(&marker, want.as_bytes(), 0o600)
                .map_err(LocalError::Io)?;
        }
    }
    Ok(())
}

impl SockTree {
    /// Setup-path resolution — measure the root, and when relocation
    /// triggers, validate/create the runtime base and verify even the
    /// relocated worst-case shape fits the budget with the real
    /// tenant id (a tenant id so long that even `/tmp` cannot carry
    /// it is a hard error, not a surprise ENAMETOOLONG at bind time).
    pub fn resolve(root: &Path, tenant: &str) -> Result<Self, LocalError> {
        let tree = Self::paths(root);
        if let Base::Relocated(base) = &tree.base {
            ensure_runtime_base(base, &canonical_root(root))?;
            let n = worst_case_relocated_len(base, tenant);
            if n > vrt_securefs::SOCKET_PATH_MAX {
                return Err(LocalError::Op(
                    "socket path budget",
                    format!(
                        "even the relocated socket base cannot fit tenant '{tenant}' \
                         (worst-case {n} bytes, max {}) — choose a shorter tenant id",
                        vrt_securefs::SOCKET_PATH_MAX
                    ),
                ));
            }
        }
        Ok(tree)
    }

    /// Pure resolution — the same answer [`SockTree::resolve`] gives
    /// but with no validation, creation or verification. Dial/read
    /// consumers (`of status`, `of health`, the management-client
    /// half of every op) use this: when serve is down the socket is
    /// simply absent, exactly as in the un-relocated layout.
    pub fn paths(root: &Path) -> Self {
        let base = if needs_relocation(root) {
            Base::Relocated(runtime_base_for(root))
        } else {
            Base::Root
        };
        Self { base }
    }

    /// True when this root's sockets live in the short runtime base.
    pub fn relocated(&self) -> bool {
        matches!(self.base, Base::Relocated(_))
    }

    /// The runtime base when relocated — for user-facing notices.
    pub fn runtime_base(&self) -> Option<&Path> {
        match &self.base {
            Base::Relocated(b) => Some(b.as_path()),
            Base::Root => None,
        }
    }

    /// Host workDir — `<root>/work` or `<rt>/w`. Root-relative paths
    /// use the canonical spelling so the rendered config and the
    /// relocation measurement can never disagree through a symlinked
    /// spelling of the root.
    pub fn work_dir(&self, root: &Path) -> PathBuf {
        match &self.base {
            Base::Root => crate::layout::host_work_dir(&canonical_root(root)),
            Base::Relocated(b) => b.join("w"),
        }
    }

    /// Provider per-tenant listener dir — `<root>/provider/listeners`
    /// or `<rt>/p`.
    pub fn listeners_dir(&self, root: &Path) -> PathBuf {
        match &self.base {
            Base::Root => crate::layout::provider_listeners_dir(&canonical_root(root)),
            Base::Relocated(b) => b.join("p"),
        }
    }

    /// The management socket's directory — `<root>/mgmt` or `<rt>/m`.
    /// NOTE: only the socket moves; the management *token* is
    /// persistent secret material and stays under the root always
    /// (`keys::mgmt_token_path` is deliberately untouched).
    pub fn mgmt_sock_dir(&self, root: &Path) -> PathBuf {
        match &self.base {
            Base::Root => crate::layout::mgmt_dir(&canonical_root(root)),
            Base::Relocated(b) => b.join("m"),
        }
    }

    /// Container-agent socket dir — `<root>/container-agent/sockets`
    /// or `<rt>/c`. (Descriptor/secret/credential dirs are data and
    /// never move.)
    pub fn container_agent_sock_dir(&self, root: &Path) -> PathBuf {
        match &self.base {
            Base::Root => canonical_root(root).join("container-agent/sockets"),
            Base::Relocated(b) => b.join("c"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short_root() -> PathBuf {
        // `/tmp/x` — tiny by construction, no platform dependence.
        PathBuf::from("/tmp/x")
    }

    fn deep_root() -> PathBuf {
        // 120 chars of nested project — deep enough on every platform
        // that the worst-case workerd socket shape overflows 100 bytes.
        PathBuf::from(format!("/tmp/{}", "d".repeat(110)))
    }

    #[test]
    fn short_root_never_relocates() {
        assert!(!needs_relocation(&short_root()));
        let tree = SockTree::paths(&short_root());
        assert!(!tree.relocated());
        assert_eq!(tree.work_dir(&short_root()), short_root().join("work"));
        assert_eq!(
            tree.listeners_dir(&short_root()),
            short_root().join("provider/listeners")
        );
        assert_eq!(tree.mgmt_sock_dir(&short_root()), short_root().join("mgmt"));
    }

    #[test]
    fn deep_root_relocates_deterministically() {
        assert!(needs_relocation(&deep_root()));
        let a = SockTree::paths(&deep_root());
        let b = SockTree::paths(&deep_root());
        assert!(a.relocated());
        assert_eq!(a, b, "relocation must be a pure function of the root");
        let base = a.runtime_base().unwrap().to_path_buf();
        let text = base.display().to_string();
        assert!(text.contains("/of-"), "{text}");
        // The relocated shapes are all flat single letters under base.
        assert_eq!(a.work_dir(&deep_root()), base.join("w"));
        assert_eq!(a.listeners_dir(&deep_root()), base.join("p"));
        assert_eq!(a.mgmt_sock_dir(&deep_root()), base.join("m"));
        assert_eq!(a.container_agent_sock_dir(&deep_root()), base.join("c"));
    }

    #[test]
    fn runtime_base_fits_worst_case_with_real_tenant() {
        // The whole point: even on macOS (`/private/tmp` canonical,
        // the longest spelling this design produces), the relocated
        // worst-case shape must fit the budget for a dev tenant.
        let base = runtime_base_for(&deep_root());
        let n = worst_case_relocated_len(&base, "local");
        assert!(
            n <= vrt_securefs::SOCKET_PATH_MAX,
            "relocated worst-case {n} bytes must fit {}",
            vrt_securefs::SOCKET_PATH_MAX
        );
    }

    #[test]
    fn trigger_boundary_is_conservative() {
        // Construct roots at increasing depths; the relocation answer
        // must flip exactly once and never flap back.
        let mut flipped = false;
        for len in 1usize..120 {
            let root = PathBuf::from(format!("/tmp/{}", "x".repeat(len)));
            let reloc = needs_relocation(&root);
            if reloc {
                flipped = true;
            }
            if flipped {
                assert!(reloc, "len {len}: relocation must be monotonic in depth");
            }
        }
        assert!(flipped, "some depth must trigger relocation");
    }

    #[test]
    fn hash_inputs_distinguish_users_and_roots() {
        // Same root text at different depths → different bases (no
        // collisions across distinct roots).
        let one = runtime_base_for(&PathBuf::from(format!("/tmp/{}", "a".repeat(110))));
        let two = runtime_base_for(&PathBuf::from(format!("/tmp/{}", "b".repeat(110))));
        assert_ne!(one, two);
    }

    #[test]
    fn resolve_creates_base_and_marker() {
        let guard = match vrt_securefs::ShortRoot::new("vrtsockr") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        // A root *inside* the short temp dir but nested deeply enough
        // to trigger relocation.
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let tree = SockTree::resolve(&root, "local").unwrap();
        assert!(tree.relocated());
        let base = tree.runtime_base().unwrap().to_path_buf();
        assert!(base.is_dir());
        let mode = std::fs::metadata(&base).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode.mode() & 0o777, 0o700, "base must be 0700");
        }
        let marker = std::fs::read_to_string(base.join(MARKER)).unwrap();
        assert_eq!(marker, canonical_root(&root).to_string_lossy());
        // The base is outside the guard's tree — clean it explicitly.
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_refuses_symlink_base() {
        let guard = match vrt_securefs::ShortRoot::new("vrtsockl") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        // Pre-plant a symlink at the deterministic base location.
        let base = runtime_base_for(&root);
        let target = guard.path().join("attacker-controlled");
        std::fs::create_dir_all(&target).unwrap();
        if base.exists() {
            // Another test or a previous run owns it — cannot exercise.
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        std::os::unix::fs::symlink(&target, &base).unwrap();
        let err = SockTree::resolve(&root, "local").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("socket runtime dir"), "{msg}");
        let _ = std::fs::remove_file(&base);
    }

    #[test]
    fn resolve_refuses_foreign_marker() {
        let guard = match vrt_securefs::ShortRoot::new("vrtsockm") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let base = runtime_base_for(&root);
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(base.join(MARKER), "/some/other/root").unwrap();
        let err = SockTree::resolve(&root, "local").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("different root"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_tenant_fails_even_when_relocated() {
        let guard = match vrt_securefs::ShortRoot::new("vrtsockt") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        // A 200-char tenant id cannot fit even under /tmp — the
        // verification must fail closed with the budget message.
        let tenant = "t".repeat(200);
        let err = SockTree::resolve(&root, &tenant).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("socket path budget"), "{msg}");
        let base = runtime_base_for(&root);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn short_root_resolve_does_not_touch_tmp() {
        let tree = SockTree::resolve(&short_root(), "local").unwrap();
        assert!(!tree.relocated());
    }
}
