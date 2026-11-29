//! DO placement-lease verification for container reclamation.
//!
//! The watcher reads the same object-store key surface as vrt-host:
//! `do/<uniqueKey>/placement`. It does not write leases and never participates
//! in placement consensus; it only answers whether this host may still run the
//! container group derived from a lease-owning DO class.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use vrt_objstore::{FsStore, ObjectStore};

#[derive(Clone, Debug)]
pub struct LeaseWatchConfig {
    /// Filesystem object-store root used by vrt-host `[placement.fs]`.
    pub fs_root: PathBuf,
    /// This host/cell's placement holder identity.
    pub holder_id: String,
    /// Same clock-skew margin semantics as vrt-host placement.
    pub clock_skew_margin_ms: u64,
}

impl LeaseWatchConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.fs_root.is_absolute() {
            return Err("lease fs root must be absolute".to_string());
        }
        if self.holder_id.is_empty() || self.holder_id.len() > 255 {
            return Err("lease holder id must be 1..=255 bytes".to_string());
        }
        if self
            .holder_id
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')))
        {
            return Err("lease holder id contains forbidden characters".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRecordState {
    pub holder: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LeaseSnapshot {
    /// Raw (not URI-encoded) class uniqueKey -> placement record.
    pub records: BTreeMap<String, LeaseRecordState>,
}

impl LeaseSnapshot {
    /// Whether `container_base` (the app container name without `-proxy`) is
    /// backed by a live lease held by this host. Matching deliberately uses
    /// the known uniqueKey set as longest prefixes: uniqueKey itself may contain
    /// `-`, so splitting the container name at hyphens would be ambiguous.
    pub fn allows_container(
        &self,
        container_base: &str,
        session_id: &str,
        holder_id: &str,
        now_ms: u64,
        margin_ms: u64,
    ) -> bool {
        let prefix = format!("workerd-{session_id}-");
        let Some(rest) = container_base.strip_prefix(&prefix) else {
            return false;
        };
        let mut classes = self.records.keys().collect::<Vec<_>>();
        classes.sort_by_key(|key| std::cmp::Reverse(key.len()));
        for class_key in classes {
            let encoded = encode_uri_component(class_key);
            let Some(actor_id) = rest.strip_prefix(&format!("{encoded}-")) else {
                continue;
            };
            if !valid_actor_id(actor_id) {
                continue;
            }
            let Some(record) = self.records.get(class_key) else {
                continue;
            };
            return record.holder == holder_id
                && record
                    .expires_at_ms
                    .saturating_add(margin_ms)
                    .saturating_sub(now_ms)
                    > 0;
        }
        false
    }
}

#[async_trait::async_trait]
pub trait LeaseWatcher: Send {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot>;
}

pub struct FsLeaseWatcher {
    store: FsStore,
}

impl FsLeaseWatcher {
    pub fn new(config: &LeaseWatchConfig) -> io::Result<Self> {
        Ok(Self {
            store: FsStore::new(config.fs_root.clone())?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct PlacementRecordWire {
    holder: String,
    expires_at_ms: u64,
}

#[async_trait::async_trait]
impl LeaseWatcher for FsLeaseWatcher {
    async fn snapshot(&mut self) -> io::Result<LeaseSnapshot> {
        let page = self.store.list("do/").await.map_err(store_io)?;
        if page.truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "placement lease list was truncated",
            ));
        }
        let mut records = BTreeMap::new();
        for entry in page.entries {
            let Some(rest) = entry.key.strip_prefix("do/") else {
                continue;
            };
            let Some(class_key) = rest.strip_suffix("/placement") else {
                continue;
            };
            // Snapshot objects live below do/<class>/<epoch>/... and never end
            // in exactly /placement. A nested class key would make the mapping
            // ambiguous, so reject it rather than guessing.
            if class_key.is_empty() || class_key.contains('/') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "placement lease key had invalid class shape",
                ));
            }
            let object = self.store.get(&entry.key).await.map_err(store_io)?;
            // A delete between list and get means the class is not locally
            // leased. Omit it; allows_container treats omission as fail closed.
            let Some(object) = object else {
                continue;
            };
            let wire: PlacementRecordWire = serde_json::from_slice(&object.body).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "placement lease record was invalid",
                )
            })?;
            records.insert(
                class_key.to_string(),
                LeaseRecordState {
                    holder: wire.holder,
                    expires_at_ms: wire.expires_at_ms,
                },
            );
        }
        Ok(LeaseSnapshot { records })
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn store_io(error: vrt_objstore::StoreError) -> io::Error {
    io::Error::other(format!("placement object store: {error}"))
}

/// JavaScript `encodeURIComponent` alphabet, matching workerd's
/// `kj::encodeUriComponent` use for container object names.
pub fn encode_uri_component(input: &str) -> String {
    let mut out = String::new();
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn valid_actor_id(input: &str) -> bool {
    input.len() == 64 && input.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(entries: &[(&str, &str, u64)]) -> LeaseSnapshot {
        LeaseSnapshot {
            records: entries
                .iter()
                .map(|(class, holder, expires)| {
                    (
                        class.to_string(),
                        LeaseRecordState {
                            holder: holder.to_string(),
                            expires_at_ms: *expires,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn longest_unique_key_prefix_avoids_hyphen_ambiguity() {
        let snap = snapshot(&[
            ("class", "other", u64::MAX / 2),
            ("class-sub", "local", u64::MAX / 2),
        ]);
        let actor = "a".repeat(64);
        assert!(snap.allows_container(
            &format!("workerd-sess-class-sub-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
    }

    #[test]
    fn foreign_missing_expired_and_malformed_names_fail_closed() {
        let actor = "a".repeat(64);
        let snap = snapshot(&[
            ("foreign", "other", u64::MAX / 2),
            ("expired", "local", 1_000),
        ]);
        assert!(!snap.allows_container(
            &format!("workerd-sess-foreign-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
        assert!(!snap.allows_container(
            &format!("workerd-sess-missing-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
        assert!(!snap.allows_container(
            &format!("workerd-sess-expired-{actor}"),
            "sess",
            "local",
            1_101,
            100,
        ));
        assert!(!snap.allows_container(
            "workerd-sess-expired-not-an-actor",
            "sess",
            "local",
            1_000,
            100,
        ));
    }

    #[test]
    fn uri_encoding_matches_component_alphabet() {
        let snap = snapshot(&[("class/key x", "local", u64::MAX / 2)]);
        let actor = "a".repeat(64);
        assert!(snap.allows_container(
            &format!("workerd-sess-class%2Fkey%20x-{actor}"),
            "sess",
            "local",
            1_000,
            100,
        ));
    }
}
