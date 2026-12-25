//! #439 scope guard: process-wide per-scope locks that keep two
//! pipeline runs (or a run and a probe) from restoring the same class
//! dir at once. Split out of `do_switch_pipeline.rs` to keep that file
//! inside its size budget.

use super::*;
use std::collections::BTreeMap;
use std::sync::{MutexGuard, TryLockError, Weak};

/// Identity of the physical resource a scope guard serializes: the
/// placement identity (tenant, worker, class key) AND the class dir
/// the restore writes. A transferred class also guards its source
/// dir — the handoff renames it — keyed the same way under the
/// source worker.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ScopeKey {
    pub(super) tenant: String,
    pub(super) worker: String,
    pub(super) class_key: String,
    pub(super) class_dir: std::path::PathBuf,
}

/// Process-wide per-scope locks (#439). The supervisor's actor turn
/// serializes its own switches, but nothing in the type of `run`
/// stopped a second caller (an abort racing a retry) from restoring
/// the same class dir concurrently — the guard lives here so the
/// invariant holds for every caller. Values are `Weak` so the map
/// does not grow without bound: an entry is pruned once no in-flight
/// run holds the `Arc`, and a later run for that scope mints a fresh
/// lock. Pruning only ever drops dead weaks, so two runs that both
/// cloned the same `Arc` keep excluding each other.
static SCOPE_LOCKS: Mutex<BTreeMap<ScopeKey, Weak<Mutex<()>>>> = Mutex::new(BTreeMap::new());

pub(super) fn scope_keys(deps: &PipeDeps<'_>, inputs: &[PipeIn]) -> Vec<ScopeKey> {
    let mut keys = Vec::with_capacity(inputs.len());
    for input in inputs {
        let s = &input.scope;
        keys.push(ScopeKey {
            tenant: s.tenant.clone(),
            worker: s.worker.clone(),
            class_key: s.class_key.clone(),
            class_dir: s.class_dir.clone(),
        });
        if let Some(src) = &input.transfer_src {
            keys.push(ScopeKey {
                tenant: s.tenant.clone(),
                worker: src.clone(),
                class_key: s.class_key.clone(),
                class_dir: deps.tenant_dir.join(src).join(&s.class_key),
            });
        }
    }
    // Sorted + deduped: deterministic lock order (and busy report),
    // and a run whose inputs repeat a scope takes its lock once.
    keys.sort();
    keys.dedup();
    keys
}

/// The lock `Arc` for each key, minting fresh ones under the registry
/// lock. The registry lock is released before any scope lock is
/// taken, so the only lock order is registry → (dropped) and then
/// scope locks in sorted key order — no cycle is possible.
pub(super) fn scope_lock_arcs(keys: &[ScopeKey]) -> Vec<Arc<Mutex<()>>> {
    let mut registry = SCOPE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    registry.retain(|_, weak| weak.upgrade().is_some());
    keys.iter()
        .map(|key| {
            let weak = registry.entry(key.clone()).or_default();
            // A holder on another thread may drop the last `Arc`
            // (killing the weak) after the prune above but before
            // this upgrade — mint a fresh lock and repoint the entry.
            match weak.upgrade() {
                Some(arc) => arc,
                None => {
                    let arc = Arc::new(Mutex::new(()));
                    *weak = Arc::downgrade(&arc);
                    arc
                }
            }
        })
        .collect()
}

/// Try-lock every scope in `keys` (sorted). `None` when a concurrent
/// run holds one: the partial set is released and the refusal logged.
pub(super) fn lock_scopes<'a>(
    deps: &PipeDeps<'_>,
    keys: &[ScopeKey],
    arcs: &'a [Arc<Mutex<()>>],
) -> Option<Vec<MutexGuard<'a, ()>>> {
    let mut held: Vec<MutexGuard<'a, ()>> = Vec::with_capacity(arcs.len());
    for (key, arc) in keys.iter().zip(arcs) {
        match arc.try_lock() {
            Ok(guard) => held.push(guard),
            // A holder panicked while holding: the mutex is free and
            // recovering it preserves exclusivity — the panic is
            // already surfaced as that run's typed failure.
            Err(TryLockError::Poisoned(poisoned)) => held.push(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                crate::metrics::registry().inc(
                    "of_host_do_switch_scope_busy_total",
                    &[("tenant", deps.tenant)],
                    1.0,
                );
                tracing::error!(
                    tenant = %deps.tenant,
                    worker = %key.worker,
                    class = %key.class_key,
                    class_dir = %key.class_dir.display(),
                    "do switch pipeline run refused: a concurrent run already holds this scope (fail closed, retry after the holder finishes)"
                );
                return None;
            }
        }
    }
    Some(held)
}
