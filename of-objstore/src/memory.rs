//! In-memory object store (tests/offline). Real CAS: compare+swap under a global lock.
//! Comes with failure-injection hooks (`fail_next_*`) for adversarial tests.

use super::{ListEntry, ListPage, ObjectMeta, ObjectStore, StoreError, StoredObject};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Clone)]
struct Entry {
    body: Vec<u8>,
    /// etag = sha256(body) hex -- CAS uses the content hash as the version.
    etag: String,
    /// Wall-clock time of the last put — surfaced as
    /// `ListEntry::last_modified` so age-based sweeps can be tested
    /// against the memory backend.
    modified: std::time::SystemTime,
}

/// In-memory store. `Clone` shares the same table (the two-registry sharing scenario).
#[derive(Default)]
pub struct MemoryStore {
    inner: std::sync::Arc<Mutex<MemInner>>,
}

#[derive(Default)]
struct MemInner {
    objs: BTreeMap<String, Entry>,
    /// Failure injection: the next matching operation returns this error once.
    inject_get: Vec<StoreError>,
    inject_put: Vec<StoreError>,
    inject_list: Vec<StoreError>,
    inject_delete: Vec<StoreError>,
    /// T36b: put* call counter (observation port for backoff/throttle tests).
    put_calls: usize,
}

fn etag_of(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(body))
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject: the next `n` put* calls return this error.
    pub fn inject_put_failures(&self, errs: Vec<StoreError>) {
        self.inner.lock().unwrap().inject_put = errs;
    }
    /// Inject: the next `n` get calls return this error.
    pub fn inject_get_failures(&self, errs: Vec<StoreError>) {
        self.inner.lock().unwrap().inject_get = errs;
    }
    /// Inject: the next `n` list calls return this error.
    pub fn inject_list_failures(&self, errs: Vec<StoreError>) {
        self.inner.lock().unwrap().inject_list = errs;
    }
    /// Inject: the next `n` delete calls return this error (the objects stay in place).
    pub fn inject_delete_failures(&self, errs: Vec<StoreError>) {
        self.inner.lock().unwrap().inject_delete = errs;
    }

    /// Test observation port: cumulative put* call count (including injected failures).
    pub fn put_calls(&self) -> usize {
        self.inner.lock().unwrap().put_calls
    }

    /// Test observation port: object count.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().objs.len()
    }
    /// Test observation port: all keys.
    pub fn keys(&self) -> Vec<String> {
        self.inner.lock().unwrap().objs.keys().cloned().collect()
    }
    /// Test tampering port: directly overwrite object content (bypasses CAS, to manufacture a bad segment).
    pub fn corrupt(&self, key: &str, body: Vec<u8>) {
        let etag = etag_of(&body);
        self.inner.lock().unwrap().objs.insert(
            key.to_string(),
            Entry {
                body,
                etag,
                modified: std::time::SystemTime::now(),
            },
        );
    }

    /// Test tampering port: rewrite one object's last-modified time so
    /// age-based retention sweeps can be exercised against the memory
    /// backend without waiting for real time to pass. No-op for an
    /// absent key.
    pub fn set_last_modified_for_test(&self, key: &str, t: std::time::SystemTime) {
        if let Some(e) = self.inner.lock().unwrap().objs.get_mut(key) {
            e.modified = t;
        }
    }
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl ObjectStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Option<StoredObject>, StoreError> {
        super::validate_key(key)?;
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.inject_get.pop() {
            return Err(e);
        }
        Ok(g.objs.get(key).map(|e| StoredObject {
            meta: ObjectMeta {
                etag: e.etag.clone(),
                size: e.body.len() as u64,
            },
            body: e.body.clone(),
        }))
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StoreError> {
        super::validate_key(key)?;
        let g = self.inner.lock().unwrap();
        Ok(g.objs.get(key).map(|e| ObjectMeta {
            etag: e.etag.clone(),
            size: e.body.len() as u64,
        }))
    }

    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        super::validate_key(key)?;
        let mut g = self.inner.lock().unwrap();
        g.put_calls += 1;
        if let Some(e) = g.inject_put.pop() {
            return Err(e);
        }
        if g.objs.contains_key(key) {
            return Err(StoreError::PreconditionFailed);
        }
        let etag = etag_of(body);
        g.objs.insert(
            key.to_string(),
            Entry {
                body: body.to_vec(),
                etag: etag.clone(),
                modified: std::time::SystemTime::now(),
            },
        );
        Ok(etag)
    }

    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        super::validate_key(key)?;
        let mut g = self.inner.lock().unwrap();
        g.put_calls += 1;
        if let Some(e) = g.inject_put.pop() {
            return Err(e);
        }
        match g.objs.get(key) {
            Some(e) if e.etag == expected => {
                let etag = etag_of(body);
                g.objs.insert(
                    key.to_string(),
                    Entry {
                        body: body.to_vec(),
                        etag: etag.clone(),
                        modified: std::time::SystemTime::now(),
                    },
                );
                Ok(etag)
            }
            Some(_) => Err(StoreError::PreconditionFailed),
            None => Err(StoreError::PreconditionFailed),
        }
    }

    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        super::validate_key(key)?;
        let mut g = self.inner.lock().unwrap();
        g.put_calls += 1;
        if let Some(e) = g.inject_put.pop() {
            return Err(e);
        }
        let etag = etag_of(body);
        g.objs.insert(
            key.to_string(),
            Entry {
                body: body.to_vec(),
                etag: etag.clone(),
                modified: std::time::SystemTime::now(),
            },
        );
        Ok(etag)
    }

    async fn list(&self, prefix: &str) -> Result<ListPage, StoreError> {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.inject_list.pop() {
            return Err(e);
        }
        let entries = g
            .objs
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, e)| ListEntry {
                key: k.clone(),
                size: e.body.len() as u64,
                last_modified: Some(e.modified),
            })
            .collect();
        Ok(ListPage {
            entries,
            truncated: false,
        })
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        super::validate_key(key)?;
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.inject_delete.pop() {
            return Err(e);
        }
        g.objs.remove(key);
        Ok(())
    }
}
