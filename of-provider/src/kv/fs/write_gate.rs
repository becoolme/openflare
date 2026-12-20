//! Per-namespace writer/purge gate for the filesystem KV backend.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

/// Shared namespace-gate registry. The `Arc` lets a writer guard finish
/// cleanup even when its blocking write outlives the caller's future.
pub(super) type NsGates = Arc<Mutex<HashMap<PathBuf, Arc<NsWriteGate>>>>;

/// Per-namespace in-process writer/purge gate (issue #593): the
/// fs KV backend had no gate at all, so a namespace purge could
/// report complete while a concurrent `put` recreated the
/// namespace directory. Writers register before their first
/// filesystem write under the namespace directory and hold the
/// registration until the write commits; a purge claims the gate,
/// waits for registrations to drain, then deletes. Layered under
/// the cross-process flock + generation guard in
/// [`crate::purge`], which fences writers in the provider process
/// from a purge running in the cell-controller process (and vice
/// versa): flock merges per process on macOS/BSD, so neither layer
/// alone covers both same-process and cross-process racing.
#[derive(Debug)]
pub(super) struct NsWriteGate {
    pub(super) state: Mutex<NsGateState>,
    pub(super) drained: Condvar,
}

#[derive(Debug)]
pub(super) struct NsGateState {
    pub(super) active_writers: usize,
    pub(super) purging: bool,
}

impl NsWriteGate {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(NsGateState {
                active_writers: 0,
                purging: false,
            }),
            drained: Condvar::new(),
        }
    }
}

/// One registered namespace writer. Holds no lock while alive —
/// only the registration — so it can move into the write's
/// `spawn_blocking` closure without blocking the purge drain.
pub(super) struct NsWriteGuard {
    gate: Option<Arc<NsWriteGate>>,
    dir: PathBuf,
    gates: NsGates,
}

impl NsWriteGuard {
    pub(super) fn new(gate: Arc<NsWriteGate>, dir: &Path, gates: &NsGates) -> Self {
        Self {
            gate: Some(gate),
            dir: dir.to_path_buf(),
            gates: Arc::clone(gates),
        }
    }
}

impl Drop for NsWriteGuard {
    fn drop(&mut self) {
        let Some(gate) = self.gate.take() else {
            return;
        };
        {
            let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            state.active_writers = state.active_writers.saturating_sub(1);
            if state.active_writers == 0 {
                gate.drained.notify_all();
            }
        }
        drop(gate);
        drop_ns_gate_if_idle(&self.gates, &self.dir);
    }
}

/// Drop the namespace-gate map entry iff it is idle (same discipline as
/// the R2 bucket gates): removing an idle entry can never split mutual
/// exclusion, because a later writer re-creates a fresh gate and no
/// holder exists in between.
pub(super) fn drop_ns_gate_if_idle(gates: &NsGates, dir: &Path) {
    let mut map = gates.lock().unwrap_or_else(|e| e.into_inner());
    let Some(gate) = map.get(dir) else {
        return;
    };
    if Arc::strong_count(gate) != 1 {
        return;
    }
    let state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
    if state.active_writers == 0 && !state.purging {
        drop(state);
        map.remove(dir);
    }
}
