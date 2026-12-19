//! Relocated socket base — unix sockets under a short per-user
//! runtime directory when the state root is too deep for AF_UNIX.
//!
//! `sun_path` is 104 bytes on macOS/BSD and 108 on Linux; the runtime
//! budget ([`of_securefs::SOCKET_PATH_MAX`]) is a portable 100. The
//! sockets of-host, of-provider and `of serve` bind are runtime
//! ephemera — IPC endpoints, never state — yet their paths derive
//! from the *state* root, so a project checked out at a deep-enough
//! path (`~/workspace/<org>/<repo>/...`, a long worktree, even Linux
//! with ~108 bytes) overflows the budget and nothing can bind. T34e
//! turned that into a clear init-time error; this module turns it
//! into a relocation instead.
//!
//! When the worst-case root-derived socket path does not fit, the
//! socket-bearing trees move to `<canon:/tmp>/of-<uid>-<hash8>/`
//! (hash of uid + canonical root), mirroring the layout of renders
//! anyway:
//!
//! ```text
//! <root>/work/…                  →  <rt>/w/…        (host workDir)
//! <root>/provider/listeners/…    →  <rt>/p/…        (provider listenerDir)
//! <root>/mgmt/of.sock           →  <rt>/m/of.sock (serve management socket)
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
//! IPC. Dial/read paths revalidate the same invariants before
//! connecting or trusting any file under the base
//! ([`SockTree::paths_checked`]): the base name is deterministic, so
//! another local user could otherwise squat it while the real base
//! is absent and harvest the management bearer token (or forge
//! status/health answers) through a socket planted there.
//! Standalone/dev children run as the invoking user (isolation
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
/// and creates the runtime base), [`SockTree::paths_checked`] on
/// dial/read paths (no creation, but revalidates an existing
/// relocated base before anything under it is trusted), or
/// [`SockTree::paths`] only for pure render/bind-after-`resolve`
/// derivations that never connect or read through the result.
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
/// the un-relocated layout. Mirrors the real shapes of-host /
/// of-provider / serve bind, with generous fixed allowances so the
/// trigger never under-measures:
///
/// - `<root>/work/<seg tenant>/gen-<n>/sock/<file>` — workerd service
///   sockets, the longest shape in the system;
/// - `<root>/provider/listeners/<file>` — per-tenant binding-backend
///   listeners;
/// - `<root>/container-agent/sockets/<file>` — container-agent
///   sessions (init `--enable-containers` only);
/// - `<root>/mgmt/of.sock` — the management socket.
///
/// `<file>` is bounded by `of_securefs::SOCKET_FILE_BUDGET` (48)
/// through the shared hash-fallback contract.
fn worst_case_root_len(root: &Path) -> usize {
    let r = canonical_root(root).as_os_str().len();
    let file = of_securefs::SOCKET_FILE_BUDGET;
    let work = r
        + "/work/".len()
        + TENANT_SEG_ALLOWANCE
        + "/gen-".len()
        + GEN_WIDTH_ALLOWANCE
        + "/sock/".len()
        + file;
    let listener = r + "/provider/listeners/".len() + file;
    let container = r + "/container-agent/sockets/".len() + file;
    let mgmt = r + "/mgmt/of.sock".len();
    work.max(listener).max(container).max(mgmt)
}

/// Same measurement against a candidate runtime base — uses the
/// *actual* tenant id, because once relocated every constraint is
/// real (the base is as short as it gets; if even this does not fit,
/// nothing will).
fn worst_case_relocated_len(base: &Path, tenant: &str) -> usize {
    let b = base.as_os_str().len();
    let seg = of_securefs::segment_encode(tenant).len().max(1);
    let file = of_securefs::SOCKET_FILE_BUDGET;
    // `<rt>/w/<seg>/gen-<n>/sock/<file>` — the widest shape again.
    b + "/w/".len() + seg + "/gen-".len() + GEN_WIDTH_ALLOWANCE + "/sock/".len() + file
}

/// Pure deterministic trigger: does this root's worst-case socket
/// path exceed the AF_UNIX budget? Tenant-independent on purpose —
/// see [`TENANT_SEG_ALLOWANCE`].
pub fn needs_relocation(root: &Path) -> bool {
    worst_case_root_len(root) > of_securefs::SOCKET_PATH_MAX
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
    // to `/private/tmp` — and of-host canonicalises `workDir` on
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
    of_securefs::ensure_secure_dir(base).map_err(|e| {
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
            of_securefs::atomic_write(&marker, want.as_bytes(), 0o600).map_err(LocalError::Io)?;
        }
    }
    Ok(())
}

/// Validate an *existing* relocated runtime base for a dial/read
/// path — the read-side counterpart of [`ensure_runtime_base`],
/// without creating anything.
///
/// The base name is a deterministic function of the uid and the
/// canonical root, so another local user can pre-create it while
/// the real base is absent and plant a management socket (or a
/// forged `host-status.json`) there. Before a caller connects to
/// `<base>/m/of.sock` — let alone sends it the management bearer
/// token — or reads any file under `<base>`, require:
///
/// - the base exists and `lstat` shows a real directory (never a
///   symlink, never a non-directory);
/// - [`of_securefs::validate_secure_dir`]: opened without following
///   symlinks, owned by our euid, mode `0700` — a foreign or
///   wrongly-moded pre-creation fails here even if the attacker
///   planted a plausible-looking marker inside it;
/// - the `.of-root` marker is a regular file (not a symlink)
///   naming this exact canonical root.
///
/// An absent base is reported under the distinct
/// `"socket runtime dir missing"` op so callers can surface it as
/// "not running" instead of "untrusted". A validated base is `0700`
/// and euid-owned under the sticky `/tmp`, so no other local user
/// can swap its contents between this check and the connect/read
/// that immediately follows it.
fn validate_runtime_base(base: &Path, canon_root: &Path) -> Result<(), LocalError> {
    match std::fs::symlink_metadata(base) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "{} exists and is not a real directory -- refusing to trust it",
                    base.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalError::Op(
                "socket runtime dir missing",
                format!(
                    "{} does not exist -- refusing to dial or trust files under an \
                     unvalidated runtime base; start `of serve` (or re-run setup) \
                     for this root first",
                    base.display()
                ),
            ));
        }
        Err(e) => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "cannot inspect {} ({e}) -- refusing to trust it",
                    base.display()
                ),
            ));
        }
    }
    of_securefs::validate_secure_dir(base).map_err(|e| {
        LocalError::Op(
            "socket runtime dir",
            format!(
                "{} is not a private directory owned by this user ({e}) -- refusing \
                 to trust it; another local user may occupy it",
                base.display()
            ),
        )
    })?;
    let marker = base.join(MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        Ok(_) => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "{} is not a regular file -- refusing to trust {}",
                    marker.display(),
                    base.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "{} is missing its {MARKER} marker -- refusing to trust it; \
                     re-run setup (`of serve` or `of init`) for this root",
                    base.display()
                ),
            ));
        }
        Err(e) => {
            return Err(LocalError::Op(
                "socket runtime dir",
                format!(
                    "cannot inspect {} ({e}) -- refusing to trust {}",
                    marker.display(),
                    base.display()
                ),
            ));
        }
    }
    let want = canon_root.to_string_lossy().into_owned();
    match std::fs::read_to_string(&marker) {
        Ok(existing) if existing == want => Ok(()),
        Ok(existing) => Err(LocalError::Op(
            "socket runtime dir",
            format!(
                "{} is pinned to a different root ({existing:?} vs {want:?}) -- \
                 refusing to trust it; a hash collision or a planted directory",
                base.display()
            ),
        )),
        Err(e) => Err(LocalError::Op(
            "socket runtime dir",
            format!(
                "cannot read {} ({e}) -- refusing to trust {}",
                marker.display(),
                base.display()
            ),
        )),
    }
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
            if n > of_securefs::SOCKET_PATH_MAX {
                return Err(LocalError::Op(
                    "socket path budget",
                    format!(
                        "even the relocated socket base cannot fit tenant '{tenant}' \
                         (worst-case {n} bytes, max {}) — choose a shorter tenant id",
                        of_securefs::SOCKET_PATH_MAX
                    ),
                ));
            }
        }
        Ok(tree)
    }

    /// Pure resolution — the same answer [`SockTree::resolve`] gives
    /// but with no validation, creation or verification. Only for
    /// render/bind-after-`resolve` derivations and tests: it must
    /// never be used to connect to, or read files from, a relocated
    /// base, because the deterministic name in the shared `/tmp`
    /// can be squatted by another local user while the real base is
    /// absent (see [`SockTree::paths_checked`]).
    pub fn paths(root: &Path) -> Self {
        let base = if needs_relocation(root) {
            Base::Relocated(runtime_base_for(root))
        } else {
            Base::Root
        };
        Self { base }
    }

    /// Dial/read resolution — the same deterministic answer as
    /// [`SockTree::paths`], but when the layout is relocated the
    /// existing runtime base is first validated exactly as setup
    /// validates it (real dir, euid-owned, `0700`, `.of-root`
    /// marker naming this root; see `validate_runtime_base`).
    /// Nothing is created: an absent base fails with the distinct
    /// `"socket runtime dir missing"` op, and an unvalidated one
    /// (foreign, symlinked, wrongly-moded, markerless or pinned to
    /// another root) fails closed.
    ///
    /// Every consumer that connects to a socket under the base —
    /// above all `of health`/`of metrics`, which send the
    /// management bearer token — or reads a file under it (`of
    /// status` reading `host-status.json`) must use this and must
    /// not act on the derived paths when it errors. In the
    /// un-relocated layout there is no shared-`/tmp` base to
    /// validate and this is exactly [`SockTree::paths`].
    pub fn paths_checked(root: &Path) -> Result<Self, LocalError> {
        let tree = Self::paths(root);
        if let Base::Relocated(base) = &tree.base {
            validate_runtime_base(base, &canonical_root(root))?;
        }
        Ok(tree)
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
        // Root-relative paths use the canonical spelling (on macOS
        // `/tmp` canonicalizes to `/private/tmp`, even for a root
        // that does not exist yet).
        let canon = canonical_root(&short_root());
        assert_eq!(tree.work_dir(&short_root()), canon.join("work"));
        assert_eq!(
            tree.listeners_dir(&short_root()),
            canon.join("provider/listeners")
        );
        assert_eq!(tree.mgmt_sock_dir(&short_root()), canon.join("mgmt"));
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
            n <= of_securefs::SOCKET_PATH_MAX,
            "relocated worst-case {n} bytes must fit {}",
            of_securefs::SOCKET_PATH_MAX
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
        let guard = match of_securefs::ShortRoot::new("ofsockr") {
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
        let guard = match of_securefs::ShortRoot::new("ofsockl") {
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
        let guard = match of_securefs::ShortRoot::new("ofsockm") {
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
        let guard = match of_securefs::ShortRoot::new("ofsockt") {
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

    /// #599 regression: the dial/read path must not trust a
    /// relocated base another local user squatted in the shared
    /// `/tmp`. Simulate the squat with the levers a different uid
    /// would leave behind (absent, then wrong mode, then `0700`
    /// without/with a wrong or symlinked marker) and require
    /// `paths_checked` to refuse each one before any caller could
    /// connect or read under the base. A same-uid test cannot forge
    /// a foreign uid, so wrong mode / missing marker stand in for
    /// the ownership failure `validate_secure_dir` also enforces.
    #[test]
    fn paths_checked_refuses_unvalidated_relocated_base() {
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("ofsockd") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let base = runtime_base_for(&root);
        assert!(needs_relocation(&root));
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        // Absent (serve never ran, or /tmp was cleaned): a distinct
        // "missing" error, still a refusal to trust the path.
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("socket runtime dir missing"), "{msg}");
        assert!(msg.contains("does not exist"), "{msg}");
        // Squatted with a loose mode: refused by the secure-dir
        // validation (wrong mode), marker or not.
        std::fs::create_dir_all(base.join("m")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("socket runtime dir") && msg.contains("wrong mode"),
            "{msg}"
        );
        // Private mode but no marker pinning this root: refused.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("marker"), "{msg}");
        // A marker naming a different root (hash collision or a
        // plant with a guessed marker): refused.
        std::fs::write(base.join(MARKER), "/some/other/root").unwrap();
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("different root"), "{msg}");
        // A symlinked marker is never followed, even when its
        // target names this root.
        let target = guard.path().join("marker-target");
        std::fs::write(&target, canonical_root(&root).to_string_lossy().as_bytes()).unwrap();
        std::fs::remove_file(base.join(MARKER)).unwrap();
        std::os::unix::fs::symlink(&target, base.join(MARKER)).unwrap();
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("not a regular file"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
        // The base itself as a symlink: refused at lstat.
        let squat_target = guard.path().join("squat-target");
        std::fs::create_dir_all(&squat_target).unwrap();
        std::os::unix::fs::symlink(&squat_target, &base).unwrap();
        let err = SockTree::paths_checked(&root).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("not a real directory"), "{msg}");
        let _ = std::fs::remove_file(&base);
        // The legitimate setup-created shape passes unchanged.
        let tree = SockTree::resolve(&root, "local").unwrap();
        assert!(tree.relocated());
        let checked = SockTree::paths_checked(&root).unwrap();
        assert_eq!(checked, tree);
        assert_eq!(checked.mgmt_sock_dir(&root), base.join("m"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn paths_checked_accepts_short_root() {
        let tree = SockTree::paths_checked(&short_root()).unwrap();
        assert!(!tree.relocated());
        assert_eq!(
            tree.work_dir(&short_root()),
            canonical_root(&short_root()).join("work")
        );
    }

    #[test]
    fn short_root_resolve_does_not_touch_tmp() {
        let tree = SockTree::resolve(&short_root(), "local").unwrap();
        assert!(!tree.relocated());
    }
}
