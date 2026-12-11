//! Content-addressed bundle/artifact cache.
//!
//! Two artifact kinds live under `<root>/<kind>/<digest>`:
//!
//! - `bundles/` — version stored documents, addressed by the **manifest
//!   digest** (`VersionBundle::digest()`), which is what
//!   `compute.desired.artifactDigest` pins. Verification on read is
//!   `VersionBundle::parse_stored` (full re-derive of the manifest digest
//!   from content) plus a key equality check.
//! - `objects/` — raw byte artifacts (system worker modules), addressed
//!   by `sha256(content)`.
//!
//! In both kinds the name IS the digest: a corrupted or swapped object
//! can never be served under the wrong identity, mismatched files are
//! deleted on sight, and only strict 64-char lowercase hex digests may
//! become path segments — path traversal is impossible.
//!
//! Writes are atomic (`of-securefs::atomic_write`: tmp + fsync +
//! rename). [`BundleSource`] abstracts where bytes come from on a cache
//! miss: in-memory and local-directory sources ship for tests/dev; the
//! object-storage source is T7/T8 scope (documented in
//! `workers-runtime-host.md`).

use of_config::VersionBundle;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

/// Strict lowercase-hex sha256 validation — the only accepted path
/// segment, so traversal cannot occur.
pub fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// sha256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Artifact cache/source errors — constant field names only.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    /// Digest failed the strict format check.
    #[error("artifact digest invalid")]
    BadDigest,
    /// Content does not verify against the digest it was requested under
    /// (corrupted artifact — stale cache entries are deleted on read).
    #[error("artifact digest mismatch")]
    DigestMismatch,
    /// Artifact not present in the source.
    #[error("artifact missing")]
    Missing,
    /// Remote source unavailable after bounded retries (timeout/5xx).
    #[error("artifact source unavailable: {0}")]
    Unavailable(String),
    /// Object exceeds the configured fetch bound.
    #[error("artifact too large")]
    TooLarge,
    /// Stored bundle document failed `VersionBundle` verification.
    #[error("bundle invalid")]
    BundleInvalid,
    /// Filesystem failure.
    #[error("artifact io: {0}")]
    Io(#[source] io::Error),
}

/// Where bytes come from on a cache miss. Implementations return raw
/// artifact bytes for `digest`; the caller verifies the digest.
pub trait BundleSource: Send + Sync {
    /// Fetch raw artifact bytes for `digest`.
    fn fetch(&self, digest: &str) -> Result<Vec<u8>, ArtifactError>;
}

/// In-memory source for tests/dev.
#[derive(Debug, Default)]
pub struct MemoryBundleSource {
    objects: RwLock<HashMap<String, Vec<u8>>>,
}

impl MemoryBundleSource {
    /// Insert bytes under their real sha256.
    pub fn insert(&self, bytes: &[u8]) -> String {
        let digest = sha256_hex(bytes);
        self.insert_aliased(&digest, bytes);
        digest
    }

    /// Insert bytes under an arbitrary key — for bundles use the bundle
    /// digest; also used by corruption tests.
    pub fn insert_aliased(&self, digest: &str, bytes: &[u8]) {
        self.objects
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest.to_string(), bytes.to_vec());
    }
}

impl BundleSource for MemoryBundleSource {
    fn fetch(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
        self.objects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
            .cloned()
            .ok_or(ArtifactError::Missing)
    }
}

/// Local-directory source: `<dir>/<digest>` files (dev/edge fixtures).
#[derive(Debug)]
pub struct DirBundleSource {
    root: PathBuf,
}

impl DirBundleSource {
    /// Source rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl BundleSource for DirBundleSource {
    fn fetch(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
        if !valid_digest(digest) {
            return Err(ArtifactError::BadDigest);
        }
        match std::fs::read(self.root.join(digest)) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(ArtifactError::Missing),
            Err(e) => Err(ArtifactError::Io(e)),
        }
    }
}

/// Content-addressed on-disk cache. Same-digest writers serialize on a
/// per-digest lock; last write wins (verified bytes are identical anyway).
#[derive(Debug)]
pub struct BundleCache {
    root: PathBuf,
    locks: Mutex<HashMap<String, std::sync::Arc<Mutex<()>>>>,
}

impl BundleCache {
    /// Cache rooted at `root` (callers `of_securefs::ensure_secure_dir`
    /// it at startup).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            locks: Mutex::new(HashMap::new()),
        }
    }

    /// Root path (diagnostics).
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn kind_dir(&self, kind: &str) -> PathBuf {
        self.root.join(kind)
    }

    fn ensure_kind_dir(&self, kind: &str) -> Result<(), ArtifactError> {
        of_securefs::ensure_secure_dir(&self.kind_dir(kind)).map_err(ArtifactError::Io)
    }

    fn read_verified(
        &self,
        kind: &str,
        digest: &str,
        verify: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, ArtifactError> {
        if !valid_digest(digest) {
            return Err(ArtifactError::BadDigest);
        }
        let path = self.kind_dir(kind).join(digest);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(ArtifactError::Missing);
            }
            Err(e) => return Err(ArtifactError::Io(e)),
        };
        if !verify(&bytes) {
            let _ = std::fs::remove_file(&path);
            tracing::warn!(kind, "corrupt cached artifact deleted (digest mismatch)");
            return Err(ArtifactError::DigestMismatch);
        }
        Ok(bytes)
    }

    /// Per-key lock for `key`, creating the map entry on first use.
    /// The caller receives its own `Arc` clone; the map keeps one more.
    fn digest_lock(&self, key: &str) -> std::sync::Arc<Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry(key.to_string())
            .or_insert_with(|| std::sync::Arc::new(Mutex::new(())))
            .clone()
    }

    /// Drop the map entry for `key` iff nobody else still holds the
    /// lock: the map's `Arc` plus the caller's own clone are the only
    /// two references (`strong_count == 2`), and the map lock is held
    /// across the check so no new clone can slip in between the check
    /// and the removal. A thread that already cloned a waiter counted
    /// in `strong_count`, keeps the entry alive, and the last finisher
    /// removes it. Entries therefore never outlive their last user,
    /// no matter how many distinct digests a long-running host sees.
    fn drop_digest_lock(&self, key: &str, lock: &std::sync::Arc<Mutex<()>>) {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if locks.get(key).is_some_and(|held| {
            std::sync::Arc::ptr_eq(held, lock) && std::sync::Arc::strong_count(lock) == 2
        }) {
            locks.remove(key);
        }
    }

    /// Run `f` under the per-key lock, then drop the lock entry when
    /// this caller was its last user. The entry is dropped after `f`
    /// (and its lock guard) has finished, so removal can never split
    /// mutual exclusion: a latecomer either cloned the old `Arc`
    /// before removal and serializes on it, or creates a fresh entry
    /// after the previous holder fully finished.
    fn with_digest_lock<T>(&self, key: &str, f: impl FnOnce() -> T) -> T {
        let lock = self.digest_lock(key);
        let result = {
            let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            f()
        };
        self.drop_digest_lock(key, &lock);
        result
    }

    fn write_verified(
        &self,
        kind: &str,
        digest: &str,
        bytes: &[u8],
        verify: impl Fn(&[u8]) -> bool,
    ) -> Result<(), ArtifactError> {
        if !valid_digest(digest) {
            return Err(ArtifactError::BadDigest);
        }
        if !verify(bytes) {
            return Err(ArtifactError::DigestMismatch);
        }
        self.ensure_kind_dir(kind)?;
        let path = self.kind_dir(kind).join(digest);
        self.with_digest_lock(&format!("{kind}/{digest}"), || {
            // Content-addressed: an existing object with identical bytes is
            // already the durable copy. Skipping the rewrite avoids an fsync
            // pair per object (F_FULLFSYNC on macOS) — boot-time seeding
            // re-puts every system module, so this dominated warm boot.
            if std::fs::read(&path).is_ok_and(|existing| existing == bytes) {
                return Ok(());
            }
            of_securefs::atomic_write(&path, bytes, 0o600).map_err(ArtifactError::Io)
        })
    }

    fn fetch_or_cached(
        &self,
        kind: &str,
        digest: &str,
        source: &dyn BundleSource,
        verify: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, ArtifactError> {
        // T15/B2 single-flight: hold the per-digest lock across the
        // read+fetch+write so concurrent same-digest pulls serialize —
        // the second caller hits the cache the first one populated
        // instead of issuing a duplicate remote fetch. The whole
        // miss→fill stays under this one lock (no nested acquisition).
        self.with_digest_lock(&format!("{kind}/{digest}"), || {
            match self.read_verified(kind, digest, &verify) {
                Ok(bytes) => return Ok(bytes),
                Err(ArtifactError::Missing) | Err(ArtifactError::DigestMismatch) => {}
                Err(e) => return Err(e),
            }
            let bytes = source.fetch(digest)?;
            self.ensure_kind_dir(kind)?;
            if !verify(&bytes) {
                return Err(ArtifactError::DigestMismatch);
            }
            if !valid_digest(digest) {
                return Err(ArtifactError::BadDigest);
            }
            of_securefs::atomic_write(&self.kind_dir(kind).join(digest), &bytes, 0o600)
                .map_err(ArtifactError::Io)?;
            Ok(bytes)
        })
    }

    /// Cached raw object (`objects/`), verified by `sha256 == digest`.
    pub fn get_raw(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
        self.read_verified("objects", digest, |b| sha256_hex(b) == digest)
    }

    /// Store a raw object; refuses content that does not hash to `digest`.
    pub fn put_raw(&self, digest: &str, bytes: &[u8]) -> Result<(), ArtifactError> {
        self.write_verified("objects", digest, bytes, |b| sha256_hex(b) == digest)
    }

    /// `get_raw` + `source.fetch` + `put_raw` on miss.
    pub fn get_or_fetch_raw(
        &self,
        digest: &str,
        source: &dyn BundleSource,
    ) -> Result<Vec<u8>, ArtifactError> {
        self.fetch_or_cached("objects", digest, source, |b| sha256_hex(b) == digest)
    }

    /// Cached bundle, verified via `VersionBundle::parse_stored` and a
    /// manifest-digest equality check against `digest`.
    pub fn get_bundle(&self, digest: &str) -> Result<VersionBundle, ArtifactError> {
        let bytes = self.read_verified("bundles", digest, |b| bundle_matches(digest, b))?;
        VersionBundle::parse_stored(&bytes).map_err(|_| ArtifactError::BundleInvalid)
    }

    /// Store bundle bytes under `digest`; refuses content whose
    /// re-derived manifest digest differs.
    pub fn put_bundle(&self, digest: &str, bytes: &[u8]) -> Result<(), ArtifactError> {
        self.write_verified("bundles", digest, bytes, |b| bundle_matches(digest, b))
    }

    /// `get_bundle` + `source.fetch` + `put_bundle` on miss.
    pub fn get_or_fetch_bundle(
        &self,
        digest: &str,
        source: &dyn BundleSource,
    ) -> Result<VersionBundle, ArtifactError> {
        let bytes =
            self.fetch_or_cached("bundles", digest, source, |b| bundle_matches(digest, b))?;
        VersionBundle::parse_stored(&bytes).map_err(|_| ArtifactError::BundleInvalid)
    }
}

fn bundle_matches(digest: &str, bytes: &[u8]) -> bool {
    VersionBundle::parse_stored(bytes)
        .map(|b| b.digest() == digest)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn lock_count(cache: &BundleCache) -> usize {
        cache.locks.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Counting source: proves concurrent same-digest callers still
    /// single-flight (one fetch) after lock-entry cleanup was added.
    struct CountingSource {
        fetches: AtomicUsize,
        objects: MemoryBundleSource,
    }

    impl BundleSource for CountingSource {
        fn fetch(&self, digest: &str) -> Result<Vec<u8>, ArtifactError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.objects.fetch(digest)
        }
    }

    #[test]
    fn locks_do_not_grow_with_distinct_digests() {
        let dir = tempfile::tempdir().unwrap();
        let cache = BundleCache::new(dir.path().join("cache"));
        // Issue #400: one lock entry per digest ever seen must not
        // accumulate — after 1,000 distinct writes the map is empty.
        for i in 0..1_000u64 {
            let bytes = format!("artifact-{i}").into_bytes();
            let digest = sha256_hex(&bytes);
            cache.put_raw(&digest, &bytes).unwrap();
        }
        assert_eq!(lock_count(&cache), 0);
        // The fetch path cleans up too (cache hits included).
        let source = MemoryBundleSource::default();
        for i in 0..1_000u64 {
            let bytes = format!("fetched-{i}").into_bytes();
            let digest = source.insert(&bytes);
            assert_eq!(cache.get_or_fetch_raw(&digest, &source).unwrap(), bytes);
            assert_eq!(cache.get_or_fetch_raw(&digest, &source).unwrap(), bytes);
        }
        assert_eq!(lock_count(&cache), 0);
        // Failed fetches (missing digest) leave no entry either.
        let missing = sha256_hex(b"never-stored");
        assert!(matches!(
            cache.get_or_fetch_raw(&missing, &source),
            Err(ArtifactError::Missing)
        ));
        assert_eq!(lock_count(&cache), 0);
    }

    #[test]
    fn concurrent_same_digest_still_single_flights_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(BundleCache::new(dir.path().join("cache")));
        let objects = MemoryBundleSource::default();
        let bytes = b"shared-artifact".to_vec();
        let digest = objects.insert(&bytes);
        let source = Arc::new(CountingSource {
            fetches: AtomicUsize::new(0),
            objects,
        });
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let source = source.clone();
            let digest = digest.clone();
            handles.push(std::thread::spawn(move || {
                cache.get_or_fetch_raw(&digest, source.as_ref()).unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), bytes);
        }
        assert_eq!(
            source.fetches.load(Ordering::SeqCst),
            1,
            "concurrent same-digest pulls must fetch exactly once"
        );
        assert_eq!(lock_count(&cache), 0);
    }
}
