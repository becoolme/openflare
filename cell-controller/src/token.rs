//! Reloadable cell-token access shared by every control-plane client.
//!
//! The initial token is read when the process starts. Afterwards each
//! client asks the provider for the current value when it builds a request;
//! the provider cheaply watches the file fingerprint (mtime, length and, on
//! Unix, inode change time and file identity) and reloads it after rotation.
//! A reload failure never
//! discards the last good token: secret rotation is often a symlink swap, so
//! a transiently missing target must not break the data plane.

use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Current-token lookup boundary implemented by file-backed and test/static
/// providers. The returned value is owned because the provider may swap its
/// stored string concurrently with the caller's request construction.
pub trait TokenProvider: Send + Sync {
    /// Current best token. Implementations must never expose file contents in
    /// logs or errors and must never panic on a transiently unreadable file.
    fn token(&self) -> String;
}

/// Shared handle passed to every plane client.
pub type SharedTokenProvider = Arc<dyn TokenProvider>;

/// Conversion accepted by the HTTP client constructors. Strings keep the old
/// static-test ergonomics; production passes one shared provider arc so every
/// client observes the same rotation.
pub trait IntoTokenProvider {
    /// Convert into the shared client handle.
    fn into_token_provider(self) -> SharedTokenProvider;
}

impl IntoTokenProvider for SharedTokenProvider {
    fn into_token_provider(self) -> SharedTokenProvider {
        self
    }
}

impl IntoTokenProvider for Arc<FileTokenProvider> {
    fn into_token_provider(self) -> SharedTokenProvider {
        self
    }
}

impl IntoTokenProvider for String {
    fn into_token_provider(self) -> SharedTokenProvider {
        Arc::new(StaticTokenProvider(self))
    }
}

impl IntoTokenProvider for &String {
    fn into_token_provider(self) -> SharedTokenProvider {
        Arc::new(StaticTokenProvider(self.clone()))
    }
}

impl IntoTokenProvider for &str {
    fn into_token_provider(self) -> SharedTokenProvider {
        Arc::new(StaticTokenProvider(self.to_string()))
    }
}

struct StaticTokenProvider(String);

impl std::fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticTokenProvider(<redacted>)")
    }
}

impl TokenProvider for StaticTokenProvider {
    fn token(&self) -> String {
        self.0.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TokenFileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    changed: Option<(i128, i128)>,
    file_id: Option<(u128, u128)>,
}

fn fingerprint(metadata: &std::fs::Metadata) -> TokenFileFingerprint {
    #[cfg(unix)]
    let (changed, file_id) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some((
                i128::from(metadata.ctime()),
                i128::from(metadata.ctime_nsec()),
            )),
            Some((u128::from(metadata.dev()), u128::from(metadata.ino()))),
        )
    };
    #[cfg(not(unix))]
    let (changed, file_id) = (None, None);
    TokenFileFingerprint {
        len: metadata.len(),
        modified: metadata.modified().ok(),
        changed,
        file_id,
    }
}

const MAX_TOKEN_FILE_BYTES: u64 = 4096;

#[cfg(unix)]
fn validate_token_file_access(
    path: &std::path::Path,
    mode: u32,
    owner: u32,
    expected_owner: u32,
) -> Result<(), String> {
    let permissions = mode & 0o777;
    if permissions != 0o600 {
        return Err(format!(
            "token file {} must be mode 0600 (got {permissions:03o})",
            path.display()
        ));
    }
    if owner != expected_owner {
        return Err(format!(
            "token file {} is owned by another user",
            path.display()
        ));
    }
    Ok(())
}

fn validate_token_file_metadata(
    path: &std::path::Path,
    metadata: &std::fs::Metadata,
) -> Result<(), String> {
    if !metadata.is_file() {
        return Err(format!(
            "token file {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_TOKEN_FILE_BYTES {
        return Err(format!(
            "token file {} exceeds {MAX_TOKEN_FILE_BYTES} bytes",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let expected_owner = unsafe { libc::geteuid() };
        validate_token_file_access(path, metadata.mode(), metadata.uid(), expected_owner)?;
    }
    Ok(())
}

fn read_token_bounded(path: &std::path::Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("open token file {}: {e}", path.display()))?;
    let mut raw = String::new();
    (&mut file)
        .take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read token file {}: {e}", path.display()))?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(format!(
            "token file {} exceeds {MAX_TOKEN_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(raw)
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("token is empty".to_string());
    }
    if !token.is_ascii()
        || token
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("token must be non-empty ASCII without whitespace or control bytes".into());
    }
    Ok(())
}

/// Read the file and prove it did not change underneath the read by comparing
/// fingerprints before and after. Secret-manager rotations are atomic symlink
/// or rename swaps; direct-write rotation can still race, and in that case the
/// caller keeps the last good token instead of trusting a mixed read.
fn read_token_stable(path: &std::path::Path) -> Result<(String, TokenFileFingerprint), String> {
    for _ in 0..3 {
        let before_metadata = std::fs::metadata(path)
            .map_err(|e| format!("stat token file {}: {e}", path.display()))?;
        validate_token_file_metadata(path, &before_metadata)?;
        let before = fingerprint(&before_metadata);
        let raw = read_token_bounded(path)?;
        let after_metadata = std::fs::metadata(path)
            .map_err(|e| format!("stat token file {}: {e}", path.display()))?;
        validate_token_file_metadata(path, &after_metadata)?;
        let after = fingerprint(&after_metadata);
        if before == after {
            let token = raw.trim().to_string();
            validate_token(&token)
                .map_err(|e| format!("invalid token file {}: {e}", path.display()))?;
            return Ok((token, after));
        }
    }
    Err(format!(
        "token file {} changed while being read",
        path.display()
    ))
}

const RELOAD_WARN_THROTTLE: Duration = Duration::from_secs(60);

struct FileTokenState {
    token: String,
    fingerprint: TokenFileFingerprint,
    last_error: Option<String>,
    last_warned: Option<Instant>,
    suppressed: u64,
}

impl FileTokenState {
    fn warn_now(&mut self, error: &str) -> Option<u64> {
        let now = Instant::now();
        let throttled = self.last_error.as_deref() == Some(error)
            && self
                .last_warned
                .is_some_and(|t| now.saturating_duration_since(t) < RELOAD_WARN_THROTTLE);
        if throttled {
            self.suppressed += 1;
            return None;
        }
        self.last_error = Some(error.to_string());
        self.last_warned = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }

    fn clear_error(&mut self) {
        self.last_error = None;
        self.last_warned = None;
        self.suppressed = 0;
    }
}

/// File-backed provider shared by all control-plane clients in the process.
/// Construction fails when the initial file cannot be read or is invalid,
/// which makes startup fail before any client is wired. Later failures keep
/// the last good token and are logged without the secret value.
pub struct FileTokenProvider {
    path: PathBuf,
    state: Mutex<FileTokenState>,
}

impl std::fmt::Debug for FileTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTokenProvider")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileTokenProvider {
    /// Open `path` and read the initial token. This is the only mandatory
    /// synchronous read; rotation afterwards is picked up lazily at request
    /// time from the file fingerprint.
    pub fn open(path: impl Into<PathBuf>) -> Result<Arc<Self>, String> {
        let path = path.into();
        let (token, fingerprint) = read_token_stable(&path)?;
        Ok(Arc::new(Self {
            path,
            state: Mutex::new(FileTokenState {
                token,
                fingerprint,
                last_error: None,
                last_warned: None,
                suppressed: 0,
            }),
        }))
    }

    fn refresh(&self, state: &mut FileTokenState) {
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(e) => {
                self.warn_reload_failed(state, &format!("stat token file: {e}"));
                return;
            }
        };
        if fingerprint(&metadata) == state.fingerprint {
            return;
        }
        match read_token_stable(&self.path) {
            Ok((token, new_fingerprint)) => {
                let changed = token != state.token;
                state.token = token;
                state.fingerprint = new_fingerprint;
                state.clear_error();
                if changed {
                    tracing::info!(path = %self.path.display(), "cell token reloaded");
                }
            }
            Err(error) => self.warn_reload_failed(state, &error),
        }
    }

    fn warn_reload_failed(&self, state: &mut FileTokenState, error: &str) {
        if let Some(suppressed) = state.warn_now(error) {
            tracing::warn!(
                path = %self.path.display(),
                error,
                suppressed,
                "cell token reload failed; keeping previous token"
            );
        }
    }
}

impl TokenProvider for FileTokenProvider {
    fn token(&self) -> String {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut state);
        state.token.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_token(path: &std::path::Path, contents: &str) {
        std::fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn rewrite_atomic(path: &std::path::Path, contents: &str) {
        let tmp = path.with_extension("tmp");
        write_token(&tmp, contents);
        std::fs::rename(&tmp, path).unwrap();
    }

    #[test]
    fn file_provider_reloads_atomically_rewritten_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token(&path, "old-token\n");
        let provider = FileTokenProvider::open(&path).unwrap();
        assert_eq!(provider.token(), "old-token");

        rewrite_atomic(&path, "new-token-with-different-length\n");

        assert_eq!(provider.token(), "new-token-with-different-length");
    }

    #[test]
    fn file_provider_keeps_last_good_token_while_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token(&path, "good-token");
        let provider = FileTokenProvider::open(&path).unwrap();
        let backup = dir.path().join("token-away");
        std::fs::rename(&path, &backup).unwrap();

        assert_eq!(provider.token(), "good-token");

        std::fs::rename(&backup, &path).unwrap();
        assert_eq!(provider.token(), "good-token");
    }

    #[test]
    fn file_provider_keeps_last_good_token_for_an_invalid_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token(&path, "good-token");
        let provider = FileTokenProvider::open(&path).unwrap();

        rewrite_atomic(&path, "bad\ntoken");
        assert_eq!(provider.token(), "good-token");
        assert_eq!(provider.token(), "good-token");

        rewrite_atomic(&path, "next-token");
        assert_eq!(provider.token(), "next-token");
    }

    #[test]
    fn provider_debug_never_contains_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token(&path, "secret-token");
        let provider = FileTokenProvider::open(&path).unwrap();
        let debug = format!("{provider:?}");
        assert!(debug.contains("FileTokenProvider"));
        assert!(!debug.contains("secret-token"));
    }

    #[test]
    fn file_provider_rejects_unreadable_empty_and_header_invalid_startup_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(FileTokenProvider::open(&missing).is_err());

        let oversized = dir.path().join("oversized");
        write_token(&oversized, &"a".repeat(4097));
        assert!(FileTokenProvider::open(&oversized).is_err());

        #[cfg(unix)]
        assert!(FileTokenProvider::open("/dev/null").is_err());

        for (name, contents) in [
            ("empty", ""),
            ("whitespace", " \n\t"),
            ("embedded-newline", "good\nbad"),
            ("non-ascii", "\u{4e2d}"),
        ] {
            let path = dir.path().join(name);
            write_token(&path, contents);
            assert!(
                FileTokenProvider::open(&path).is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_provider_rejects_bad_mode_and_foreign_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "secret-token").unwrap();
        for mode in [0o644, 0o640, 0o666, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = FileTokenProvider::open(&path).unwrap_err();
            assert!(
                err.contains("must be mode 0600"),
                "mode {mode:o} must be rejected: {err}"
            );
            assert!(!err.contains("secret-token"));
        }

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(FileTokenProvider::open(&path).is_ok());
        assert!(validate_token_file_access(&path, 0o600, 1000, 1000).is_ok());
        assert!(validate_token_file_access(&path, 0o644, 1000, 1000).is_err());
        assert!(validate_token_file_access(&path, 0o600, 1001, 1000).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_provider_keeps_last_good_token_after_mode_drift() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token(&path, "good-token");
        let provider = FileTokenProvider::open(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Direct rewrite keeps the loose mode; the new value must be ignored.
        std::fs::write(&path, "insecure-token").unwrap();
        assert_eq!(provider.token(), "good-token");
        rewrite_atomic(&path, "rotated-token");
        assert_eq!(provider.token(), "rotated-token");
    }

    #[cfg(unix)]
    #[test]
    fn file_provider_follows_rotated_symlink_to_0600_target() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("token");
        let target_a = dir.path().join("token-a");
        let target_b = dir.path().join("token-b");
        write_token(&target_a, "token-a");
        write_token(&target_b, "token-b");
        std::os::unix::fs::symlink(&target_a, &link).unwrap();
        let provider = FileTokenProvider::open(&link).unwrap();
        assert_eq!(provider.token(), "token-a");
        let tmp_link = dir.path().join("token-next");
        std::os::unix::fs::symlink(&target_b, &tmp_link).unwrap();
        std::fs::rename(&tmp_link, &link).unwrap();
        assert_eq!(provider.token(), "token-b");
    }
}
