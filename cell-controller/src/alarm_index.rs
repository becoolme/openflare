//! Persistent Durable Object alarm index.
//!
//! A DO alarm lives in the object's own SQLite file, which travels with the
//! tenant. That is enough while the host that owns the object is running, but
//! not after the tenant has been scaled to zero: nothing is left to fire the
//! alarm. This index is the cell-level memory of "which object has an alarm,
//! and when is the earliest one", persisted outside the pod so a survivor can
//! wake the tenant.
//!
//! The host is the only producer: it scans the declared class directories and
//! reads workerd's `_cf_METADATA` key 1 (unix nanoseconds). A class whose files
//! could not be read is recorded as *unknown* rather than "no alarm" — a
//! failed read must fail closed, never let a tenant sleep over a pending alarm.
//!
//! The index is bounded globally and per tenant: one tenant that schedules
//! alarms for a large object set cannot consume the whole budget and turn
//! unrelated tenants' classes into the truncated (never sleepable) state.
//!
//! This module deliberately has no timer and no wake hook. It is the
//! persistence/index primitive; the wake loop consumes [`AlarmIndex::due`].

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// On-disk format version.
pub const INDEX_VERSION: u32 = 1;
/// Default file name inside the cell state directory.
pub const INDEX_FILE: &str = "do-alarm-index.json";
/// Defensive cap: a pathological class set must not grow the cell state file
/// without bound. Beyond it the index is marked `truncated` (consumers must
/// treat truncation as unsafe to sleep).
pub const MAX_ENTRIES: usize = 10_000;

/// Fraction of [`MAX_ENTRIES`] that one tenant may occupy.
const TENANT_QUOTA_DIVISOR: usize = 4;

/// Per-tenant entry quota. One tenant may hold at most a quarter of the cell
/// budget, so a tenant that schedules alarms for many objects cannot fill the
/// shared index and force unrelated tenants' classes into the truncated
/// (never sleepable) state. The remaining capacity stays available to other
/// tenants. A tenant that exceeds its quota is truncated itself, which keeps
/// its own objects resident until the tenant shrinks back under the quota.
pub const MAX_ENTRIES_PER_TENANT: usize = MAX_ENTRIES / TENANT_QUOTA_DIVISOR;

/// Default quota scaled to the (test) global cap so the reserved headroom is
/// kept when the cap is small.
fn default_tenant_quota(max_entries: usize) -> usize {
    (max_entries / TENANT_QUOTA_DIVISOR).max(1)
}

/// Identity of one declared DO class.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmClass {
    pub tenant_id: String,
    pub worker_id: String,
    pub class_key: String,
}

/// One object's known alarm.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmEntry {
    pub tenant_id: String,
    pub worker_id: String,
    pub class_key: String,
    pub object_id: String,
    /// Alarm time (unix ms).
    pub at_ms: u64,
    /// When this host observation was folded into the index.
    pub observed_at_ms: u64,
}

/// Bounded export for the control-plane console.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlarmSnapshot {
    pub entries: Vec<AlarmEntry>,
    pub unknown: Vec<AlarmClass>,
    pub truncated: Vec<AlarmClass>,
    pub observed: Vec<AlarmClass>,
}

/// One object as reported by a host scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmObservation {
    pub object_id: String,
    #[serde(default)]
    pub at_ms: Option<u64>,
    /// `false` = the host could not read this object's metadata. The class is
    /// then unknown and must not be considered sleepable.
    #[serde(default)]
    pub known: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct IndexState {
    entries: BTreeMap<(String, String, String, String), AlarmEntry>,
    unknown: BTreeSet<AlarmClass>,
    /// Classes whose scan hit the global cap or the tenant quota and may be
    /// missing alarms.
    truncated: BTreeSet<AlarmClass>,
    /// Classes observed since this process opened the index. Deliberately
    /// in-memory: a restart must re-scan before a class can be sleep-safe.
    observed: BTreeMap<AlarmClass, u64>,
    /// `true` when the in-memory state is ahead of the on-disk file.
    /// `observe_class`/`mark_unknown` only set this flag; the report
    /// tick flushes exactly once via [`AlarmIndex::flush`], so a tick
    /// over hundreds of classes costs one fsync, not hundreds.
    dirty: bool,
    /// Mutation counter, bumped by every state change. A flush that
    /// started at generation G only clears `dirty` when the state is
    /// still at G, so a mutation that landed during the write stays
    /// dirty for the next flush instead of being silently dropped.
    generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IndexDoc {
    v: u32,
    #[serde(default)]
    entries: Vec<AlarmEntry>,
    #[serde(default)]
    unknown: Vec<AlarmClass>,
    #[serde(default)]
    truncated_classes: Vec<AlarmClass>,
}

/// The persistent index. Cheap to share (`Arc`); every mutation is serialized
/// under one lock. Persistence is coalesced: mutations only mark the state
/// dirty, and a flush (once per report tick, or synchronously for a terminal
/// entry removal) snapshots and atomically replaces the file under a
/// dedicated persist lock so a slow write can never rename a stale snapshot
/// over a newer one.
pub struct AlarmIndex {
    path: Option<PathBuf>,
    state: Mutex<IndexState>,
    /// Serializes snapshot+persist. Always acquired BEFORE `state`;
    /// mutators take only `state`, so the lock order cannot deadlock.
    persist_lock: Mutex<()>,
    max_entries: usize,
    /// Explicit quota override; `None` derives a fraction of `max_entries`.
    max_entries_per_tenant: Option<usize>,
}

impl std::fmt::Debug for AlarmIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("AlarmIndex")
            .field("path", &self.path)
            .field("entries", &state.entries.len())
            .field("unknown", &state.unknown.len())
            .field("truncated", &state.truncated.len())
            .field("observed", &state.observed.len())
            .finish()
    }
}

impl AlarmIndex {
    /// Open (or create) the index at `path`. `None` keeps it in memory only
    /// (state-dir-less cells; log the at-least-once fallback at the call site).
    pub fn open(path: Option<PathBuf>) -> Self {
        Self::open_with_limits(path, MAX_ENTRIES, None)
    }

    /// Open with explicit caps. Tests use the smaller limits to exercise the
    /// bounds; production passes [`MAX_ENTRIES`] and derives the tenant quota.
    fn open_with_limits(
        path: Option<PathBuf>,
        max_entries: usize,
        max_entries_per_tenant: Option<usize>,
    ) -> Self {
        let max_entries = max_entries.max(1);
        let max_entries_per_tenant = max_entries_per_tenant.map(|quota| quota.max(1));
        let tenant_quota = max_entries_per_tenant
            .unwrap_or_else(|| default_tenant_quota(max_entries))
            .min(max_entries);
        let mut state = IndexState::default();
        if let Some(path) = &path {
            if let Some(dir) = path.parent() {
                if let Err(e) = std::fs::create_dir_all(dir) {
                    tracing::warn!(
                        dir = %dir.display(),
                        error = %e,
                        "alarm index: state dir unavailable; keeping the index in memory"
                    );
                }
            }
            match std::fs::read(path) {
                Ok(raw) => match serde_json::from_slice::<IndexDoc>(&raw) {
                    Ok(doc) if doc.v == INDEX_VERSION => {
                        for entry in doc.entries {
                            state.entries.insert(
                                (
                                    entry.tenant_id.clone(),
                                    entry.worker_id.clone(),
                                    entry.class_key.clone(),
                                    entry.object_id.clone(),
                                ),
                                entry,
                            );
                        }
                        state.unknown.extend(doc.unknown);
                        state.truncated.extend(doc.truncated_classes);
                    }
                    Ok(doc) => tracing::warn!(
                        path = %path.display(),
                        version = doc.v,
                        "alarm index: unsupported version; starting empty"
                    ),
                    Err(e) => tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "alarm index: unreadable; starting empty (next observation rewrites it)"
                    ),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "alarm index: read failed; starting empty"
                ),
            }
        }
        // A file written before the quota existed (or under a larger cap) may
        // hold more entries than the caps allow. Trim it now so a restart does
        // not keep crowding out other tenants until their classes are scanned,
        // and fail closed for every class that lost entries.
        let loaded_entries = state.entries.len();
        enforce_caps(&mut state, max_entries, tenant_quota);
        if state.entries.len() != loaded_entries {
            // The trimmed state is ahead of the file; the next flush
            // rewrites the bounded version.
            state.dirty = true;
        }
        Self {
            path,
            state: Mutex::new(state),
            persist_lock: Mutex::new(()),
            max_entries,
            max_entries_per_tenant,
        }
    }

    /// Override the entry cap (tests).
    pub fn with_max_entries(mut self, max: usize) -> Self {
        self.max_entries = max.max(1);
        self
    }

    /// Override the per-tenant entry quota (tests).
    pub fn with_max_entries_per_tenant(mut self, max: usize) -> Self {
        self.max_entries_per_tenant = Some(max.max(1));
        self
    }

    fn tenant_quota(&self) -> usize {
        self.max_entries_per_tenant
            .map(|quota| quota.min(self.max_entries))
            .unwrap_or_else(|| default_tenant_quota(self.max_entries))
    }

    /// Fold one host scan of a class into the index.
    ///
    /// The observation is authoritative for the class: entries for objects no
    /// longer present (or whose alarm cleared) are dropped. Any `known:false`
    /// object marks the whole class unknown, which blocks sleep. The change
    /// is in-memory only until the next [`Self::flush`] (the report tick
    /// flushes once per tick for all classes).
    pub fn observe_class(
        &self,
        class: &AlarmClass,
        observations: &[AlarmObservation],
        now_ms: u64,
    ) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.retain(|(tenant, worker, key, _), _| {
            tenant != &class.tenant_id || worker != &class.worker_id || key != &class.class_key
        });
        state.unknown.remove(class);
        state.truncated.remove(class);
        state.observed.insert(class.clone(), now_ms);

        // The class's previous entries were just dropped, so this count is the
        // rest of the tenant's footprint. Both caps are checked before a new
        // slot is allocated; the offender is truncated, never the rest of the
        // cell.
        let tenant_quota = self.tenant_quota();
        let mut tenant_entries = state
            .entries
            .values()
            .filter(|entry| entry.tenant_id == class.tenant_id)
            .count();
        let mut truncated = false;
        for observation in observations {
            if !observation.known {
                state.unknown.insert(class.clone());
                continue;
            }
            let Some(at_ms) = observation.at_ms else {
                continue;
            };
            let key = (
                class.tenant_id.clone(),
                class.worker_id.clone(),
                class.class_key.clone(),
                observation.object_id.clone(),
            );
            // A duplicate object id replaces its own slot and consumes no
            // extra budget.
            let replacing = state.entries.contains_key(&key);
            if !replacing
                && (state.entries.len() >= self.max_entries || tenant_entries >= tenant_quota)
            {
                truncated = true;
                continue;
            }
            if !replacing {
                tenant_entries += 1;
            }
            state.entries.insert(
                key,
                AlarmEntry {
                    tenant_id: class.tenant_id.clone(),
                    worker_id: class.worker_id.clone(),
                    class_key: class.class_key.clone(),
                    object_id: observation.object_id.clone(),
                    at_ms,
                    observed_at_ms: now_ms,
                },
            );
        }
        if truncated {
            state.truncated.insert(class.clone());
        }
        // Coalesced persistence: mark dirty only. The caller flushes
        // once per report tick (see `flush`); writing the whole index
        // here would fsync once per class per tick.
        state.dirty = true;
        state.generation = state.generation.saturating_add(1);
        Ok(())
    }

    /// Apply the cell's authoritative class set. Classes absent from the plan
    /// are removed completely: pending entries no longer wake or consume the
    /// entry cap, and stale health/observation state is not exported for them.
    /// Returns the number of alarm entries pruned.
    pub fn apply_plan(&self, classes: &BTreeSet<AlarmClass>) -> Result<usize, String> {
        let planned: BTreeSet<(&str, &str, &str)> = classes
            .iter()
            .map(|class| {
                (
                    class.tenant_id.as_str(),
                    class.worker_id.as_str(),
                    class.class_key.as_str(),
                )
            })
            .collect();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entries_before = state.entries.len();
        let unknown_before = state.unknown.len();
        let truncated_before = state.truncated.len();
        state.entries.retain(|(tenant, worker, key, _), _| {
            planned.contains(&(tenant.as_str(), worker.as_str(), key.as_str()))
        });
        state.unknown.retain(|class| {
            planned.contains(&(
                class.tenant_id.as_str(),
                class.worker_id.as_str(),
                class.class_key.as_str(),
            ))
        });
        state.truncated.retain(|class| {
            planned.contains(&(
                class.tenant_id.as_str(),
                class.worker_id.as_str(),
                class.class_key.as_str(),
            ))
        });
        state.observed.retain(|class, _| {
            planned.contains(&(
                class.tenant_id.as_str(),
                class.worker_id.as_str(),
                class.class_key.as_str(),
            ))
        });
        let removed = entries_before - state.entries.len();
        if state.entries.len() == entries_before
            && state.unknown.len() == unknown_before
            && state.truncated.len() == truncated_before
        {
            return Ok(removed);
        }
        state.dirty = true;
        state.generation = state.generation.saturating_add(1);
        Ok(removed)
    }

    /// Remove one entry only when it is still the exact index generation that
    /// produced the wake attempt. The equality check keeps a late terminal
    /// response from deleting an alarm re-observed while the request was in
    /// flight.
    pub fn remove_entry_if_current(&self, expected: &AlarmEntry) -> Result<bool, String> {
        let key = (
            expected.tenant_id.clone(),
            expected.worker_id.clone(),
            expected.class_key.clone(),
            expected.object_id.clone(),
        );
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.entries.get(&key) != Some(expected) {
            return Ok(false);
        }
        state.entries.remove(&key);
        state.dirty = true;
        state.generation = state.generation.saturating_add(1);
        drop(state);
        // Terminal removals persist synchronously: a crash must not
        // resurrect an entry the wake path already settled. The persist
        // snapshots fresh state under the persist lock, so a concurrent
        // flush can never rename an older snapshot over this removal.
        self.persist_current(true).map(|_| true)
    }

    /// Mark a class unreadable without replacing its known entries. Used when
    /// the host scan failed, was truncated, or the class was not declared:
    /// consumers must not let the class sleep until a complete scan clears it.
    pub fn mark_unknown(&self, class: &AlarmClass, now_ms: u64) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.unknown.insert(class.clone());
        state.observed.insert(class.clone(), now_ms);
        state.truncated.remove(class);
        state.dirty = true;
        state.generation = state.generation.saturating_add(1);
        Ok(())
    }

    /// Earliest alarm across the whole cell (None when no object has one).
    pub fn earliest(&self) -> Option<AlarmEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .entries
            .values()
            .min_by(|a, b| {
                a.at_ms
                    .cmp(&b.at_ms)
                    .then_with(|| a.tenant_id.cmp(&b.tenant_id))
                    .then_with(|| a.worker_id.cmp(&b.worker_id))
                    .then_with(|| a.class_key.cmp(&b.class_key))
                    .then_with(|| a.object_id.cmp(&b.object_id))
            })
            .cloned()
    }

    /// Earliest alarm for one class.
    pub fn earliest_for_class(&self, class: &AlarmClass) -> Option<AlarmEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .entries
            .values()
            .filter(|e| {
                e.tenant_id == class.tenant_id
                    && e.worker_id == class.worker_id
                    && e.class_key == class.class_key
            })
            .min_by(|a, b| a.at_ms.cmp(&b.at_ms))
            .cloned()
    }

    /// Alarms that are due at `now_ms`, earliest first.
    pub fn due(&self, now_ms: u64) -> Vec<AlarmEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut due: Vec<AlarmEntry> = state
            .entries
            .values()
            .filter(|e| e.at_ms <= now_ms)
            .cloned()
            .collect();
        due.sort_by(|a, b| {
            a.at_ms
                .cmp(&b.at_ms)
                .then_with(|| a.tenant_id.cmp(&b.tenant_id))
                .then_with(|| a.worker_id.cmp(&b.worker_id))
                .then_with(|| a.class_key.cmp(&b.class_key))
                .then_with(|| a.object_id.cmp(&b.object_id))
        });
        due
    }

    /// Whether the class may sleep from the alarm index's point of view:
    /// no unknown read, no pending alarm and no truncation for this class.
    pub fn is_safe_to_sleep(&self, class: &AlarmClass) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.truncated.contains(class) || state.unknown.contains(class) {
            return false;
        }
        !state.entries.values().any(|e| {
            e.tenant_id == class.tenant_id
                && e.worker_id == class.worker_id
                && e.class_key == class.class_key
        })
    }

    /// Stage-2 sleep gate: the class was fully observed since this process
    /// opened the index, is not unknown/truncated, and has no alarm due inside
    /// the lead window. Future alarms are allowed — the alarm waker handles
    /// them after the tenant sleeps.
    pub fn is_safe_to_sleep_stage2(&self, class: &AlarmClass, now_ms: u64, lead_ms: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.unknown.contains(class) || state.truncated.contains(class) {
            return false;
        }
        if !state.observed.contains_key(class) {
            return false;
        }
        let horizon = now_ms.saturating_add(lead_ms);
        !state.entries.values().any(|e| {
            e.tenant_id == class.tenant_id
                && e.worker_id == class.worker_id
                && e.class_key == class.class_key
                && e.at_ms <= horizon
        })
    }

    /// Whether this class has been observed since the index process started.
    pub fn observed(&self, class: &AlarmClass) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observed
            .contains_key(class)
    }

    /// Bounded console export: known alarms + class health.
    pub fn export(&self) -> AlarmSnapshot {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        AlarmSnapshot {
            entries: state.entries.values().cloned().collect(),
            unknown: state.unknown.iter().cloned().collect(),
            truncated: state.truncated.iter().cloned().collect(),
            observed: state.observed.keys().cloned().collect(),
        }
    }

    /// Snapshot of every known alarm (for diagnostics/tests).
    pub fn snapshot(&self) -> Vec<AlarmEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.values().cloned().collect()
    }

    /// Classes whose metadata could not be read at the last scan.
    pub fn unknown_classes(&self) -> Vec<AlarmClass> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.unknown.iter().cloned().collect()
    }

    /// Whether any class entry was dropped past the global cap or the
    /// per-tenant quota.
    pub fn truncated(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .truncated
            .is_empty()
    }

    /// Persist mutations since the last flush, if any. The report tick
    /// calls this exactly once after folding in every class scan, so a
    /// tick costs one fsync instead of one per class. A failed flush
    /// leaves the state dirty: the next flush retries the write. The
    /// write itself is synchronous file IO — async callers should run
    /// it via `spawn_blocking` to keep it off a tokio worker.
    pub fn flush(&self) -> Result<(), String> {
        self.persist_current(false)
    }

    /// Persist the current state (used when the path was set after opening).
    pub fn save(&self) -> Result<(), String> {
        self.persist_current(true)
    }

    /// Snapshot-and-write under the persist lock. The snapshot is taken
    /// AFTER the lock is acquired, so writes reach the disk in the order
    /// their snapshots were taken: a slow writer can never rename a
    /// stale snapshot over a newer state another caller persisted in
    /// between. `dirty` is cleared only when no mutation landed while
    /// the write was in flight (generation unchanged); a failed write
    /// leaves `dirty` set for the next retry.
    fn persist_current(&self, force: bool) -> Result<(), String> {
        let _persist_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (doc, generation) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !force && !state.dirty {
                return Ok(());
            }
            (doc_from(&state), state.generation)
        };
        let Some(path) = &self.path else {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.generation == generation {
                state.dirty = false;
            }
            return Ok(());
        };
        let bytes =
            serde_json::to_vec_pretty(&doc).map_err(|e| format!("alarm index encode: {e}"))?;
        of_securefs::atomic_write(path, &bytes, 0o600)
            .map_err(|e| format!("alarm index write {}: {e}", path.display()))?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation == generation {
            state.dirty = false;
        }
        Ok(())
    }
}

/// Build the on-disk document from the in-memory state.
fn doc_from(state: &IndexState) -> IndexDoc {
    IndexDoc {
        v: INDEX_VERSION,
        entries: state.entries.values().cloned().collect(),
        unknown: state.unknown.iter().cloned().collect(),
        truncated_classes: state.truncated.iter().cloned().collect(),
    }
}

/// Trim a state loaded from disk back under the global cap and the per-tenant
/// quota. Entries are kept in key order; every class that loses an entry is
/// marked truncated, so a class with a partial alarm set can never sleep.
fn enforce_caps(state: &mut IndexState, max_entries: usize, tenant_quota: usize) {
    let over_global = state.entries.len() > max_entries;
    let over_tenant = {
        let mut per_tenant: BTreeMap<&str, usize> = BTreeMap::new();
        state.entries.values().any(|entry| {
            let used = per_tenant.entry(entry.tenant_id.as_str()).or_insert(0);
            *used += 1;
            *used > tenant_quota
        })
    };
    if !over_global && !over_tenant {
        return;
    }
    let mut kept = BTreeMap::new();
    let mut per_tenant: BTreeMap<String, usize> = BTreeMap::new();
    for (key, entry) in std::mem::take(&mut state.entries) {
        let used = per_tenant.entry(entry.tenant_id.clone()).or_insert(0);
        if kept.len() >= max_entries || *used >= tenant_quota {
            state.truncated.insert(AlarmClass {
                tenant_id: entry.tenant_id,
                worker_id: entry.worker_id,
                class_key: entry.class_key,
            });
            continue;
        }
        *used += 1;
        kept.insert(key, entry);
    }
    state.entries = kept;
}

/// Standard file path inside a cell state directory.
pub fn index_path(state_dir: &Path) -> PathBuf {
    state_dir.join(INDEX_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class() -> AlarmClass {
        AlarmClass {
            tenant_id: "team".into(),
            worker_id: "team:api".into(),
            class_key: "a".repeat(64),
        }
    }

    fn other_class() -> AlarmClass {
        AlarmClass {
            tenant_id: "team".into(),
            worker_id: "team:api".into(),
            class_key: "b".repeat(64),
        }
    }

    fn obs(id: &str, at_ms: Option<u64>) -> AlarmObservation {
        AlarmObservation {
            object_id: id.into(),
            at_ms,
            known: true,
        }
    }

    fn tenant_class(tenant: &str, key: char) -> AlarmClass {
        AlarmClass {
            tenant_id: tenant.into(),
            worker_id: format!("{tenant}:api"),
            class_key: key.to_string().repeat(64),
        }
    }

    #[test]
    fn observes_persists_and_reopens() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = AlarmIndex::open(Some(path.clone()));
        index
            .observe_class(
                &class(),
                &[obs("01", Some(500)), obs("02", Some(100))],
                1_000,
            )
            .unwrap();
        assert_eq!(index.earliest().unwrap().at_ms, 100);
        assert_eq!(index.earliest().unwrap().object_id, "02");
        assert!(!index.is_safe_to_sleep(&class()));
        assert!(index.due(100).iter().any(|e| e.object_id == "02"));
        assert!(index.due(99).is_empty());

        index.flush().unwrap();
        let reopened = AlarmIndex::open(Some(path));
        assert_eq!(reopened.earliest().unwrap().at_ms, 100);
        assert_eq!(reopened.snapshot().len(), 2);
    }

    #[test]
    fn a_new_observation_replaces_the_class_and_clears_removed_alarms() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path())));
        index
            .observe_class(&class(), &[obs("01", Some(500)), obs("02", Some(100))], 0)
            .unwrap();
        index
            .observe_class(&class(), &[obs("01", None)], 10)
            .unwrap();
        assert!(index.snapshot().is_empty());
        assert!(index.is_safe_to_sleep(&class()));
        assert_eq!(index.earliest_for_class(&class()), None);
    }

    #[test]
    fn applying_a_plan_prunes_classes_that_left_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = AlarmIndex::open(Some(path.clone()));
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        assert_eq!(index.due(100).len(), 1);

        let removed = index.apply_plan(&BTreeSet::new()).unwrap();
        assert_eq!(removed, 1);
        assert!(index.due(100).is_empty());
        assert_eq!(index.snapshot().len(), 0);
        assert!(!index.observed(&class()));

        index.flush().unwrap();
        let reopened = AlarmIndex::open(Some(path));
        assert_eq!(reopened.snapshot().len(), 0);
    }

    #[test]
    fn applying_a_plan_keeps_planned_classes_and_prunes_stale_health() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path())));
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(200))], 0)
            .unwrap();
        index.mark_unknown(&class(), 1).unwrap();

        let removed = index.apply_plan(&BTreeSet::from([other_class()])).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(index.snapshot().len(), 1);
        assert_eq!(index.earliest().unwrap().object_id, "02");
        assert!(index.unknown_classes().is_empty());
        assert!(index.observed(&other_class()));
    }

    #[test]
    fn pruning_a_stale_class_frees_the_global_entry_budget() {
        let index = AlarmIndex::open(None).with_max_entries(1);
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        assert_eq!(index.apply_plan(&BTreeSet::new()).unwrap(), 1);

        index
            .observe_class(&other_class(), &[obs("02", Some(200))], 1)
            .unwrap();
        assert!(!index.truncated());
        assert_eq!(index.earliest().unwrap().object_id, "02");
    }

    #[test]
    fn remove_entry_if_current_drops_only_the_exact_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = AlarmIndex::open(Some(path.clone()));
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        let original = index.snapshot()[0].clone();
        index
            .observe_class(&class(), &[obs("01", Some(100))], 10)
            .unwrap();

        assert!(!index.remove_entry_if_current(&original).unwrap());
        assert_eq!(index.snapshot().len(), 1);
        let current = index.snapshot()[0].clone();
        assert!(index.remove_entry_if_current(&current).unwrap());
        assert!(index.snapshot().is_empty());
        assert!(AlarmIndex::open(Some(path)).snapshot().is_empty());
    }

    #[test]
    fn unknown_reads_block_sleep_and_clear_on_a_good_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path())));
        index
            .observe_class(
                &class(),
                &[AlarmObservation {
                    object_id: "01".into(),
                    at_ms: None,
                    known: false,
                }],
                0,
            )
            .unwrap();
        assert!(!index.is_safe_to_sleep(&class()));
        assert_eq!(index.unknown_classes(), vec![class()]);
        assert!(index.earliest().is_none());

        index
            .observe_class(&class(), &[obs("01", None)], 1)
            .unwrap();
        assert!(index.is_safe_to_sleep(&class()));
        assert!(index.unknown_classes().is_empty());
    }

    #[test]
    fn classes_are_isolated_and_truncation_blocks_sleep() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path()))).with_max_entries(1);
        index
            .observe_class(&class(), &[obs("01", Some(50))], 0)
            .unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(60))], 0)
            .unwrap();
        assert!(index.truncated());
        assert!(!index.is_safe_to_sleep(&other_class()));
        assert_eq!(index.earliest_for_class(&class()).unwrap().at_ms, 50);
    }

    #[test]
    fn stage2_gate_requires_a_fresh_observation_and_allows_future_alarms() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path())));
        // Never observed -> unsafe even with no entries.
        assert!(!index.is_safe_to_sleep_stage2(&class(), 1_000, 10));
        index
            .observe_class(&class(), &[obs("01", Some(5_000))], 1_000)
            .unwrap();
        // Future alarm outside the lead window is sleep-safe at stage 2.
        assert!(index.is_safe_to_sleep_stage2(&class(), 1_000, 1_000));
        assert!(!index.is_safe_to_sleep(&class()));
        // Inside the lead window it is not.
        assert!(!index.is_safe_to_sleep_stage2(&class(), 4_500, 1_000));
    }

    #[test]
    fn truncation_is_per_class() {
        let tmp = tempfile::tempdir().unwrap();
        let index = AlarmIndex::open(Some(index_path(tmp.path()))).with_max_entries(1);
        index
            .observe_class(&class(), &[obs("01", Some(50))], 0)
            .unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(60))], 0)
            .unwrap();
        assert!(index.truncated());
        assert!(!index.is_safe_to_sleep_stage2(&other_class(), 0, 0));
        // Observing a different class must not clear another class's mark.
        index
            .observe_class(&class(), &[obs("01", None)], 1)
            .unwrap();
        assert!(!index.is_safe_to_sleep_stage2(&other_class(), 0, 0));
        assert!(index.is_safe_to_sleep_stage2(&class(), 0, 0));
    }

    #[test]
    fn one_tenant_cannot_exhaust_the_shared_entry_budget() {
        // Global cap 8, tenant quota 2: the flood is refused at the quota and
        // leaves six slots (and a clean truncated set) for other tenants.
        let index = AlarmIndex::open(None)
            .with_max_entries(8)
            .with_max_entries_per_tenant(2);
        let attacker = tenant_class("attacker", 'a');
        let flood: Vec<AlarmObservation> = (0..5)
            .map(|n| obs(&format!("{n:02}"), Some(1_000 + n)))
            .collect();
        index.observe_class(&attacker, &flood, 0).unwrap();

        assert_eq!(
            index.snapshot().len(),
            2,
            "entries are bounded at the quota"
        );
        assert!(index.snapshot().iter().all(|e| e.tenant_id == "attacker"));
        assert_eq!(index.export().truncated, vec![attacker.clone()]);
        assert!(!index.is_safe_to_sleep_stage2(&attacker, 0, 0));

        // An unrelated tenant still gets entries and a safe gate.
        let victim = tenant_class("victim", 'b');
        index
            .observe_class(&victim, &[obs("ff", Some(5_000))], 0)
            .unwrap();
        assert_eq!(index.earliest_for_class(&victim).unwrap().at_ms, 5_000);
        assert!(index.is_safe_to_sleep_stage2(&victim, 1_000, 1_000));
        assert!(!index.export().truncated.contains(&victim));
        assert_eq!(index.snapshot().len(), 3);

        // A later flood from the same tenant must not disturb the victim.
        index.observe_class(&attacker, &flood, 1).unwrap();
        assert_eq!(index.snapshot().len(), 3);
        assert!(index.is_safe_to_sleep_stage2(&victim, 1_000, 1_000));
        assert!(!index.export().truncated.contains(&victim));
    }

    #[test]
    fn reopening_bounds_a_tenant_written_before_the_quota_existed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let attacker = tenant_class("attacker", 'a');
        {
            // The default index has no per-tenant pressure at this size: it
            // stands in for a file written before the quota was enforced.
            let index = AlarmIndex::open(Some(path.clone()));
            let entries: Vec<AlarmObservation> = (0..4)
                .map(|n| obs(&format!("{n:02}"), Some(10 + n)))
                .collect();
            index.observe_class(&attacker, &entries, 0).unwrap();
            index.flush().unwrap();
            assert_eq!(index.snapshot().len(), 4);
        }

        let index = AlarmIndex::open_with_limits(Some(path), 8, Some(2));
        assert_eq!(index.snapshot().len(), 2);
        assert_eq!(index.export().truncated, vec![attacker.clone()]);
        assert!(!index.is_safe_to_sleep_stage2(&attacker, 0, 0));

        // The trimmed budget is available to another tenant right away.
        let victim = tenant_class("victim", 'b');
        index
            .observe_class(&victim, &[obs("ff", Some(5_000))], 0)
            .unwrap();
        assert!(index.is_safe_to_sleep_stage2(&victim, 0, 0));
        assert!(!index.export().truncated.contains(&victim));
    }

    #[test]
    fn mutations_coalesce_until_one_flush_writes_them() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = AlarmIndex::open(Some(path.clone()));
        // Two fold-ins in one "tick": neither writes the file.
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(200))], 0)
            .unwrap();
        index.mark_unknown(&other_class(), 1).unwrap();
        assert!(
            !path.exists(),
            "observe/mark_unknown must not persist per class"
        );
        assert_eq!(index.snapshot().len(), 2);

        index.flush().unwrap();
        let reopened = AlarmIndex::open(Some(path));
        assert_eq!(reopened.snapshot().len(), 2);
        assert_eq!(reopened.unknown_classes(), vec![other_class()]);
        // A clean flush is a no-op success.
        index.flush().unwrap();
    }

    #[test]
    fn failed_flush_stays_dirty_and_the_next_flush_retries() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = AlarmIndex::open(Some(path.clone()));
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        index.flush().unwrap();

        // Block the target path with a directory so the atomic rename
        // over it fails, then observe a new entry.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(200))], 1)
            .unwrap();
        assert!(index.flush().is_err(), "rename onto a directory fails");

        std::fs::remove_dir(&path).unwrap();
        index.flush().unwrap();
        let reopened = AlarmIndex::open(Some(path));
        assert_eq!(
            reopened.snapshot().len(),
            2,
            "the mutation behind the failed flush must be retried, not dropped"
        );
    }

    #[test]
    fn concurrent_flush_and_terminal_remove_converge_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        let index = std::sync::Arc::new(AlarmIndex::open(Some(path.clone())));
        index
            .observe_class(&class(), &[obs("01", Some(100))], 0)
            .unwrap();
        index
            .observe_class(&other_class(), &[obs("02", Some(200))], 0)
            .unwrap();
        index.flush().unwrap();

        // Writers flushing while a terminal removal persists: the
        // persist lock serializes snapshot+write, so the file must end
        // up equal to the final in-memory state — never a stale
        // snapshot renamed over a newer one.
        let writer = {
            let index = index.clone();
            std::thread::spawn(move || {
                for now in 1..40u64 {
                    let _ = index.observe_class(&class(), &[obs("01", Some(100 + now))], now);
                    let _ = index.flush();
                }
            })
        };
        for _ in 0..40 {
            if let Some(entry) = index.earliest_for_class(&other_class()) {
                let _ = index.remove_entry_if_current(&entry);
            }
            let _ = index.flush();
        }
        writer.join().unwrap();
        index.flush().unwrap();

        let reopened = AlarmIndex::open(Some(path));
        assert_eq!(reopened.snapshot(), index.snapshot());
        assert_eq!(reopened.unknown_classes(), index.unknown_classes());
    }

    #[test]
    fn corrupt_state_starts_empty_and_the_next_observation_rewrites_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = index_path(tmp.path());
        std::fs::write(&path, b"{not json").unwrap();
        let index = AlarmIndex::open(Some(path.clone()));
        assert!(index.snapshot().is_empty());
        index
            .observe_class(&class(), &[obs("01", Some(7))], 0)
            .unwrap();
        index.flush().unwrap();
        let raw = std::fs::read(&path).unwrap();
        let doc: IndexDoc = serde_json::from_slice(&raw).unwrap();
        assert_eq!(doc.v, INDEX_VERSION);
        assert_eq!(doc.entries.len(), 1);
    }
}
