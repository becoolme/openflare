//! Declared-spec bookkeeping: applies, deletions, and the re-created-worker tombstone guard.

use super::*;

impl Actor {
    // ---- issue #415: re-created-worker tombstone guard ----

    /// Whether `spec` declares `worker_id` (an endpoint, or a DO
    /// worker-classes entry — test specs may carry either alone).
    fn spec_declares_worker(spec: &TenantLaunchSpec, worker_id: &str) -> bool {
        spec.worker_endpoints.contains_key(worker_id)
            || spec
                .do_storage
                .as_ref()
                .is_some_and(|d| d.worker_classes.contains_key(worker_id))
    }

    /// Whether `spec` declares class `key` for `worker_id`.
    fn spec_declares_class(spec: &TenantLaunchSpec, worker_id: &str, key: &str) -> bool {
        spec.do_storage
            .as_ref()
            .and_then(|d| d.worker_classes.get(worker_id))
            .is_some_and(|keys| keys.iter().any(|k| k == key))
    }

    /// The desired and serving specs, in that order — the union is
    /// the keep set a tombstone must never purge: desired alone
    /// would orphan a class a failed switch still serves from, and
    /// serving alone would purge a class the pending generation has
    /// just declared (its dirs are assembled before it installs).
    fn keep_specs(&self) -> [Option<&TenantLaunchSpec>; 2] {
        [
            self.desired_spec.as_deref(),
            self.active.as_ref().map(|g| g.spec.as_ref()),
        ]
    }

    pub(super) fn worker_declared(&self, worker_id: &str) -> bool {
        self.keep_specs()
            .into_iter()
            .flatten()
            .any(|s| Self::spec_declares_worker(s, worker_id))
    }

    pub(super) fn class_declared(&self, worker_id: &str, key: &str) -> bool {
        self.keep_specs()
            .into_iter()
            .flatten()
            .any(|s| Self::spec_declares_class(s, worker_id, key))
    }

    /// Issue #1373: drop queued object-store purges for class keys that
    /// the desired or serving spec currently declares. A class key can
    /// be declared again while its previous tombstone's ledger entry is
    /// still pending; draining that entry would delete the new
    /// incarnation's snapshots/WAL under the shared `do/{class_key}/`
    /// prefix. Called on spec apply, actor start, and deletions so the
    /// ledger never holds a purge for a live class.
    pub(in crate::supervisor) fn cancel_declared_purges(&self) {
        let Some(purge) = &self.deps.purge else {
            return;
        };
        let mut keys = std::collections::BTreeSet::new();
        for spec in self.keep_specs().into_iter().flatten() {
            if let Some(d) = &spec.do_storage {
                for list in d.worker_classes.values() {
                    keys.extend(list.iter().cloned());
                }
            }
        }
        for key in keys {
            if purge.cancel(&key) {
                tracing::info!(
                    tenant = %self.tenant_id,
                    class = %key,
                    "cancelled queued DO object purge — class declared again"
                );
            }
        }
    }

    fn declared_classes(&self, worker_id: &str) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for spec in self.keep_specs().into_iter().flatten() {
            if let Some(keys) = spec
                .do_storage
                .as_ref()
                .and_then(|d| d.worker_classes.get(worker_id))
            {
                out.extend(keys.iter().cloned());
            }
        }
        out
    }

    /// Record the highest observed desired revision per declared
    /// scope from `spec` (its relaunch context carries the revision;
    /// specs without one — direct test fixtures — simply do not
    /// extend the map, and the keep-set checks still apply).
    pub(in crate::supervisor) fn record_presence(
        map: &mut std::collections::BTreeMap<(String, String), u64>,
        spec: &TenantLaunchSpec,
    ) {
        let Some(revision) = spec.relaunch.as_ref().map(|r| r.revision) else {
            return;
        };
        if revision == 0 {
            return;
        }
        let bump = |map: &mut std::collections::BTreeMap<(String, String), u64>,
                    key: (String, String)| {
            let entry = map.entry(key).or_insert(0);
            *entry = (*entry).max(revision);
        };
        let mut workers: std::collections::BTreeSet<&str> =
            spec.worker_endpoints.keys().map(|s| s.as_str()).collect();
        if let Some(d) = &spec.do_storage {
            workers.extend(d.worker_classes.keys().map(|s| s.as_str()));
            for (worker, keys) in &d.worker_classes {
                for key in keys {
                    bump(map, (worker.clone(), key.clone()));
                }
            }
        }
        for worker in workers {
            bump(map, (worker.to_string(), String::new()));
        }
    }

    /// A tombstone confirmed at or before the last revision at
    /// which its scope was observed declared predates the current
    /// incarnation of that worker/class — superseded.
    fn deletion_superseded(&self, worker_id: &str, key: &str, revision: u64) -> bool {
        self.do_presence_rev
            .get(&(worker_id.to_string(), key.to_string()))
            .is_some_and(|present| revision <= *present)
    }

    /// Prune recorded tombstones a re-declared worker/class has
    /// superseded: the blanket `""` licence for any currently
    /// declared worker, and any class key currently declared. A
    /// worker that merely left the spec keeps its recorded
    /// entries — pruning must never resurrect a genuine deletion
    /// recorded while the worker was absent.
    pub(super) fn prune_superseded_deletions(&mut self) {
        if self.do_deletions.is_empty() {
            return;
        }
        let mut workers = std::collections::BTreeSet::new();
        for spec in self.keep_specs().into_iter().flatten() {
            workers.extend(spec.worker_endpoints.keys().cloned());
            if let Some(d) = &spec.do_storage {
                workers.extend(d.worker_classes.keys().cloned());
            }
        }
        for worker in &workers {
            let keep = self.declared_classes(worker);
            if let Some(set) = self.do_deletions.get_mut(worker) {
                set.remove("");
                for key in &keep {
                    set.remove(key);
                }
            }
        }
        self.do_deletions.retain(|_, set| !set.is_empty());
    }

    /// Every 64-hex class-dir name currently under the worker's
    /// DO dir (empty when the tenant dir is unknown or unreadable).
    fn worker_class_dirs(&self, worker_id: &str) -> Vec<String> {
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                worker = worker_id,
                "refusing class scan for a non-component worker id"
            );
            return Vec::new();
        }
        let Some(dir) = &self.do_tenant_dir else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir.join(worker_id)) {
            for e in entries.flatten() {
                let n = e.file_name();
                if let Some(k) = n.to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        out.push(k.to_string());
                    }
                }
            }
        }
        out
    }

    /// RV-R53 + issue #415: merge the signed tombstone set and
    /// queue object-store purges — except for scopes a re-created
    /// worker has superseded. `workerId` is `team:name`, reused
    /// when a worker is deleted and created again, and the plane
    /// keeps re-sending the `(worker, "")` tombstone until its
    /// cutoff; without the keep-set/revision guard the new
    /// incarnation's class would lose its snapshots, WAL and
    /// placement record to the durable purge. Tombstones for
    /// scopes NOT currently declared keep the RV-R53 union
    /// semantics (a later revision dropping an entry must not
    /// resurrect already-confirmed-deleted state).
    pub(in crate::supervisor) fn on_deletions(&mut self, list: Vec<DoDeletion>) {
        self.cancel_declared_purges();
        for d in list {
            match &d.class_key {
                Some(key) => {
                    if self.class_declared(&d.worker_id, key)
                        || self.deletion_superseded(&d.worker_id, key, d.revision)
                    {
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            class = %key,
                            revision = d.revision,
                            "ignoring superseded class tombstone — scope declared again"
                        );
                        if let Some(set) = self.do_deletions.get_mut(&d.worker_id) {
                            set.remove(key);
                        }
                        if self
                            .do_deletions
                            .get(&d.worker_id)
                            .is_some_and(|s| s.is_empty())
                        {
                            self.do_deletions.remove(&d.worker_id);
                        }
                        continue;
                    }
                    self.do_deletions
                        .entry(d.worker_id.clone())
                        .or_default()
                        .insert(key.clone());
                    if let Some(purge) = &self.deps.purge {
                        purge.queue(&self.tenant_id, &d.worker_id, key);
                    }
                }
                None => {
                    if self.worker_declared(&d.worker_id) {
                        // Stale whole-worker tombstone for the
                        // re-created worker: expand it to the
                        // concrete class dirs present NOW, minus
                        // the keep set — the previous incarnation's
                        // classes are still purged, the current
                        // ones never are, and no blanket `""`
                        // licence is retained for a later spec drop
                        // to (mis)use.
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            revision = d.revision,
                            "whole-worker tombstone for a declared worker — purging only non-declared class dirs"
                        );
                        for k in self.worker_class_dirs(&d.worker_id) {
                            if self.class_declared(&d.worker_id, &k) {
                                continue;
                            }
                            self.do_deletions
                                .entry(d.worker_id.clone())
                                .or_default()
                                .insert(k.clone());
                            if let Some(purge) = &self.deps.purge {
                                purge.queue(&self.tenant_id, &d.worker_id, &k);
                            }
                        }
                        self.prune_superseded_deletions();
                    } else if self.deletion_superseded(&d.worker_id, "", d.revision) {
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            revision = d.revision,
                            "ignoring superseded whole-worker tombstone — worker declared again after it"
                        );
                    } else {
                        // Genuine whole-worker deletion: retain the
                        // blanket licence and queue object cleanup
                        // for every class dir present now.
                        self.do_deletions
                            .entry(d.worker_id.clone())
                            .or_default()
                            .insert(String::new());
                        if let Some(purge) = &self.deps.purge {
                            for k in self.worker_class_dirs(&d.worker_id) {
                                purge.queue(&self.tenant_id, &d.worker_id, &k);
                            }
                        }
                    }
                }
            }
        }
        self.maybe_sweep_do_dirs();
    }

    pub(in crate::supervisor) fn on_apply(&mut self, spec: TenantLaunchSpec) {
        if matches!(self.state, TenantState::Draining | TenantState::Stopped) {
            tracing::warn!(tenant = %self.tenant_id, "ignoring apply while draining/stopped");
            return;
        }
        self.cancel_stale_pre_deploy(&spec.config_digest);
        // A new generation must be re-scanned before DO sleep is allowed.
        self.runtime.clear_alarm_gate();
        let digest = spec.config_digest.clone();
        // MIG-4: exclusions + stderr attributions are keyed to ONE
        // desired content — a different digest (fix, revert, worker
        // deletion) re-derives them from scratch.
        if self
            .desired_spec
            .as_ref()
            .is_some_and(|s| s.config_digest != digest)
        {
            self.excluded.clear();
            self.degraded_do.clear();
            self.reset_degrade_probe();
            self.publish_degraded_do();
            self.attributed.clear();
            self.runtime.set_excluded_workers(Vec::new());
            self.runtime.set_attributed_workers(Vec::new());
            // L2: a new desired earns a fresh prewarm attempt — the
            // burn flag only suppresses repeats of the SAME content.
            self.prewarm_burned = false;
        }
        // P3c-1: remember the tenant DO dir across applies — a later
        // DO→none spec or tenant undeploy still needs it for the
        // delete lifecycle.
        // P3c-2-r1: the desired DO declaration is the admin path's
        // trusted lookup source — publish BEFORE the launch attempt
        // so a resolve can't observe a stale view.
        self.runtime
            .set_do_storage_view(spec.do_storage.as_ref().map(|d| DoStorageView {
                tenant_dir: d.tenant_dir.clone(),
                worker_classes: d.worker_classes.clone(),
            }));
        if let Some(d) = &spec.do_storage {
            self.do_tenant_dir = Some(d.tenant_dir.clone());
        }
        // Issue #415: note this desired revision's declared scopes
        // BEFORE the switch, then prune tombstones the new desired
        // supersedes — a worker/class declared again after its
        // deletion was confirmed is a new incarnation, and the old
        // tombstone must not authorise purging it later.
        Self::record_presence(&mut self.do_presence_rev, &spec);
        self.desired_spec = Some(Box::new(spec));
        self.prune_superseded_deletions();
        // Issue #1373: a class declared again must not be destroyed by
        // a purge queued for its previous incarnation's tombstone.
        self.cancel_declared_purges();
        // Scale-to-zero: a redeploy cancels a hibernation in progress
        // (the Ready logic below then switches normally) and re-arms
        // the idle evaluation — structural blocks are per-content.
        if self.state == TenantState::Hibernating {
            self.abort_hibernate("apply");
        }
        self.hib_next_eval = Instant::now();
        self.hib_backoff.reset();
        match self.state {
            TenantState::Hibernated => {
                // Lazy: no process runs, so nothing to switch — the
                // next wake launches the newest desired. The Apply's
                // freshly assembled dir is unspent again.
                self.attempted_once = false;
            }
            TenantState::Waking => {
                // Restart the in-flight wake launch against the newest
                // desired (same shape as the Starting arm).
                self.abort_pending();
                self.attempted_once = false;
                self.start_pending_launch(false);
            }
            TenantState::Hibernating => {
                // abort_hibernate always leaves Ready; defensive only.
            }
            TenantState::Ready | TenantState::SwitchFailed => {
                if self
                    .active
                    .as_ref()
                    .is_some_and(|g| g.spec.config_digest == digest)
                {
                    // Already serving this exact config — drop any stale
                    // switch in flight.
                    self.abort_pending();
                    if self.state == TenantState::SwitchFailed {
                        // MIG-1: desired reverted to the serving spec —
                        // release the latch; no switch is needed at all.
                        self.switch_fail_streak = 0;
                        self.latched_digest = None;
                        self.transit(Transition::Ready);
                    }
                    return;
                }
                self.abort_pending();
                if self.state == TenantState::SwitchFailed
                    && self.latched_digest.as_deref() == Some(digest.as_str())
                {
                    // MIG-1: the desired content is the exact digest that
                    // already exhausted the switch retry budget — keep the
                    // latch; do not burn a workerd spawn per re-publish of
                    // identical bytes.
                    self.switch_fail_streak = 0;
                    return;
                }
                // A new Apply carrying DIFFERENT desired content re-arms a
                // SwitchFailed tenant — the retry budget is per-content,
                // not per-tenant-lifetime.
                self.switch_fail_streak = 0;
                self.start_pending_launch(false);
            }
            TenantState::Starting => {
                self.abort_pending();
                self.start_pending_launch(true);
            }
            TenantState::Crashed | TenantState::CircuitOpen => {
                // The scheduled retry / half-open attempt picks up the
                // newest spec.
            }
            TenantState::Draining | TenantState::Stopped => {}
        }
    }
}
