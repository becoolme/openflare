//! Recovery for a degraded DO launch: probe first, then switch.
//!
//! While the degraded generation keeps serving, a background task
//! takes the left-out classes' leases and restores their dirs
//! (`do_switch_pipeline::probe`). A failed probe changes nothing and
//! retries with backoff. A passing probe hands its leases to the next
//! launch, which switches to the full generation and reuses the
//! restored dirs without a rescan (`Carry::Probed`).

use super::*;
use crate::do_switch_pipeline::{ProbeOutcome, ProbeProof};

/// First probe delay after a class is left out, and the backoff base.
pub(super) const PROBE_BASE: Duration = Duration::from_secs(60);
/// Backoff ceiling between failed probes.
pub(super) const PROBE_CAP: Duration = Duration::from_secs(30 * 60);
/// How long a full generation must serve without any class left out
/// before the probe backoff is reset. Re-degrades inside this window
/// keep escalating: a passing probe followed by a failed real launch
/// must not turn into a fixed-delay serialized-switch loop.
pub(super) const PROBE_STABLE_WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Default)]
pub(crate) struct DegradeProbe {
    /// Id of the current probe round; bumped by [`Actor::reset_degrade_probe`]
    /// so a result from before a new desired is dropped.
    pub(in crate::supervisor) seq: u64,
    /// Seq of the task still running, if any. One task at a time,
    /// including a stale one that has not landed yet.
    pub(in crate::supervisor) in_flight: Option<u64>,
    /// When the next probe may start. `None` arms it at `now + backoff`.
    pub(in crate::supervisor) next_at: Option<Instant>,
    /// Current backoff; zero until the first failure or re-degrade.
    pub(in crate::supervisor) backoff: Duration,
    /// Cancellation flag of the running probe task, flipped when a
    /// new desired or a needed launch supersedes the probe.
    pub(in crate::supervisor) cancel: Option<Arc<AtomicBool>>,
    /// Consecutive recover-to-re-degrade cycles since the last stable
    /// full generation (or new desired).
    pub(in crate::supervisor) re_degrade_streak: u32,
    /// A passing probe rejoined its classes and launched a generation;
    /// a class left out again before the stable window escalates.
    pub(in crate::supervisor) recovering: bool,
    /// When the full generation installed after a recovery began
    /// serving without left-out classes.
    pub(in crate::supervisor) stable_since: Option<Instant>,
}

/// Leases the probe holds in `outcomes` (the Ok results the caller
/// would otherwise have adopted). Failed probes already release their
/// own leases inside the pipeline.
pub(super) fn outcome_leases(outcomes: Vec<ProbeOutcome>) -> Vec<DoLeaseEntry> {
    outcomes
        .into_iter()
        .filter_map(|o| match o.result {
            Ok(Some((lease, _))) => Some(DoLeaseEntry {
                scope: o.scope,
                epoch: lease.epoch,
                expires_at_ms: lease.expires_at_ms,
            }),
            _ => None,
        })
        .collect()
}

impl DegradeProbe {
    fn failed(&mut self, now: Instant) {
        self.backoff = (self.backoff * 2).clamp(PROBE_BASE, PROBE_CAP);
        self.next_at = Some(now + self.backoff);
    }

    /// A probe passed and removed its classes from `degraded_do`.
    /// Keep `backoff` intact: only a stable full generation resets it.
    pub(in crate::supervisor) fn note_recovered(&mut self) {
        self.recovering = true;
        self.stable_since = None;
        self.next_at = None;
    }

    /// A generation installed: a full one (no class left out) starts
    /// the stability window; a reduced one has no stable full state.
    pub(in crate::supervisor) fn note_full_install(&mut self, now: Instant, full: bool) {
        if !full {
            self.stable_since = None;
            return;
        }
        if self.recovering || !self.backoff.is_zero() || self.re_degrade_streak > 0 {
            self.stable_since = Some(now);
        }
    }

    /// Classes were left out of a launch again. If this follows a
    /// passing probe and the full generation did not stay stable for
    /// the window, escalate the backoff (and count the streak).
    /// Returns true when the backoff escalated.
    pub(in crate::supervisor) fn note_redegrade(&mut self, now: Instant) -> bool {
        if !self.recovering {
            return false;
        }
        let stable = self
            .stable_since
            .is_some_and(|since| now.saturating_duration_since(since) >= PROBE_STABLE_WINDOW);
        if stable {
            // The full generation really was stable; this is a fresh
            // degrade episode and starts at the base delay.
            self.reset_backoff_state();
            return false;
        }
        self.re_degrade_streak = self.re_degrade_streak.saturating_add(1);
        let step = self.backoff.max(PROBE_BASE);
        self.backoff = (step * 2).clamp(PROBE_BASE, PROBE_CAP);
        self.recovering = false;
        self.stable_since = None;
        self.next_at = None;
        true
    }

    /// Clear the backoff escalation and stability tracking.
    pub(in crate::supervisor) fn reset_backoff_state(&mut self) {
        self.backoff = Duration::ZERO;
        self.re_degrade_streak = 0;
        self.recovering = false;
        self.stable_since = None;
        self.next_at = None;
    }

    /// Reset after the full generation has stayed stable long enough;
    /// returns true when the reset ran.
    fn reset_after_stable(&mut self, now: Instant) -> bool {
        let Some(since) = self.stable_since else {
            return false;
        };
        if now.saturating_duration_since(since) < PROBE_STABLE_WINDOW {
            return false;
        }
        self.reset_backoff_state();
        true
    }
}

impl Actor {
    /// True while the degraded generation is the settled serving one:
    /// no launch, drain or snapshot gate in flight that a switch would
    /// race.
    fn degrade_probe_settled(&self) -> bool {
        matches!(self.state, TenantState::Ready)
            && self.pending.is_none()
            && self.preflight.is_none()
            && self.prewarm.is_none()
            && self.pre_deploy.is_none()
            && self.draining.is_empty()
            && self.dying_pending.is_empty()
            && self.prepared_launch.is_none()
            && match (&self.active, &self.desired_spec) {
                (Some(g), Some(d)) => g.spec.config_digest == d.config_digest,
                _ => false,
            }
    }

    /// Ask the running probe to stop at its next gate check. Its
    /// result still lands through `DegradeProbeDone`; the task returns
    /// only after dropping its per-scope locks.
    pub(in crate::supervisor) fn cancel_degrade_probe(&mut self) {
        if let Some(cancel) = &self.degrade_probe.cancel {
            cancel.store(true, Ordering::SeqCst);
        }
    }

    /// A new desired re-derives the degraded set from scratch: drop
    /// the backoff, invalidate any running probe, and hand back the
    /// leases a passing probe still holds.
    pub(in crate::supervisor) fn reset_degrade_probe(&mut self) {
        self.cancel_degrade_probe();
        self.degrade_probe.seq += 1;
        self.degrade_probe.next_at = None;
        self.degrade_probe.reset_backoff_state();
        self.publish_degrade_streak();
        self.degrade_fallback = None;
        self.release_probed();
    }

    /// Publish the current recover-to-re-degrade streak gauge.
    pub(super) fn publish_degrade_streak(&self) {
        crate::metrics::registry().set(
            "of_host_do_degrade_redegrade_streak",
            &[("tenant", &self.tenant_id)],
            self.degrade_probe.re_degrade_streak as f64,
        );
    }

    /// Release the leases a passing probe holds; the next launch then
    /// acquires those classes afresh.
    pub(super) fn release_probed(&mut self) {
        self.probed_integrity.clear();
        if self.probed.is_empty() {
            return;
        }
        let leases: Vec<DoLeaseEntry> = std::mem::take(&mut self.probed)
            .into_iter()
            .map(|(l, _)| l)
            .collect();
        Self::release_leases(&*self.deps.placement, &self.tenant_id, &leases);
    }

    /// Next instant `on_tick` must run for the probe.
    pub(in crate::supervisor) fn degrade_probe_wake(&self) -> Option<Instant> {
        if self.degrade_probe.in_flight.is_some() {
            return None;
        }
        if self.degraded_do.is_empty() {
            return self
                .degrade_probe
                .stable_since
                .map(|since| since + PROBE_STABLE_WINDOW);
        }
        self.degrade_probe.next_at
    }

    /// Start a probe when one is due. Runs from `on_tick`.
    pub(in crate::supervisor) fn service_degrade_probe(&mut self, now: Instant) {
        if self.degraded_do.is_empty() {
            self.degrade_probe.next_at = None;
            if self.degrade_probe.reset_after_stable(now) {
                self.publish_degrade_streak();
            }
            return;
        }
        // A reduced generation is serving; any previous full-generation
        // stability clock no longer applies.
        self.degrade_probe.stable_since = None;
        if self.degrade_probe.in_flight.is_some() || !self.probed.is_empty() {
            return;
        }
        let Some(at) = self.degrade_probe.next_at else {
            self.degrade_probe.next_at = Some(now + self.degrade_probe.backoff.max(PROBE_BASE));
            return;
        };
        if now < at || !self.degrade_probe_settled() {
            return;
        }
        let Some(do_spec) = self
            .desired_spec
            .as_ref()
            .and_then(|d| d.do_storage.clone())
        else {
            return;
        };
        let mut inputs: Vec<crate::do_switch_pipeline::PipeIn> = Vec::new();
        for (worker_id, keys) in &do_spec.worker_classes {
            if self.excluded.contains(worker_id) {
                continue;
            }
            for class_key in keys.iter().filter(|k| self.degraded_do.contains(*k)) {
                let pair = (worker_id.clone(), class_key.clone());
                inputs.push(crate::do_switch_pipeline::PipeIn {
                    scope: crate::do_placement::PlacementScope {
                        tenant: self.tenant_id.clone(),
                        worker: worker_id.clone(),
                        class_key: class_key.clone(),
                        class_dir: do_spec.tenant_dir.join(worker_id).join(class_key),
                    },
                    carry: crate::do_switch_pipeline::Carry::None,
                    transfer_src: do_spec.transfer_sources.get(&pair).cloned(),
                });
            }
        }
        if inputs.is_empty() {
            return;
        }
        let seq = self.degrade_probe.seq;
        let cancel = Arc::new(AtomicBool::new(false));
        self.degrade_probe.in_flight = Some(seq);
        self.degrade_probe.cancel = Some(cancel.clone());
        self.degrade_probe.next_at = None;
        tracing::info!(
            tenant = %self.tenant_id,
            classes = inputs.len(),
            "probing left-out do classes in the background"
        );
        let tenant = self.tenant_id.clone();
        let tenant_dir = do_spec.tenant_dir.clone();
        let placement = self.deps.placement.clone();
        let snap = self.deps.do_snap.clone();
        let cfg = self.do_pipeline;
        let ev_tx = self.ev_tx.clone();
        let release_tenant = tenant.clone();
        let release_placement = placement.clone();
        let release_concurrency = cfg.concurrency;
        // Never aborted: a result that lands after a reset is dropped
        // by seq and its leases released, instead of lapsing by TTL.
        tokio::spawn(async move {
            let scopes: Vec<_> = inputs.iter().map(|i| i.scope.clone()).collect();
            let joined = tokio::task::spawn_blocking(move || {
                let deps = crate::do_switch_pipeline::PipeDeps {
                    tenant: &tenant,
                    tenant_dir: &tenant_dir,
                    placement: &*placement,
                    snap: snap
                        .as_deref()
                        .map(|s| crate::do_switch_pipeline::SnapView {
                            store: &s.store,
                            placement: &s.placement,
                            wal: s.wal.as_deref(),
                        }),
                    cfg,
                    t0: Instant::now(),
                };
                crate::do_switch_pipeline::probe_with_cancel(&deps, &inputs, Some(cancel))
            })
            .await;
            let outcomes = joined.unwrap_or_else(|e| {
                tracing::error!(err = %e, "do degrade probe task failed");
                scopes
                    .into_iter()
                    .map(|scope| ProbeOutcome {
                        scope,
                        unfinished_integrity: Vec::new(),
                        result: Err(crate::do_switch_pipeline::PipeFail::Restore(
                            "probe task panic".into(),
                        )),
                    })
                    .collect()
            });
            let sent = ev_tx.send(Ev::DegradeProbeDone { seq, outcomes }).await;
            if let Err(tokio::sync::mpsc::error::SendError(Ev::DegradeProbeDone {
                outcomes, ..
            })) = sent
            {
                // The actor stopped before the result landed: release
                // the leases the probe took instead of letting a
                // successor wait out their TTL.
                let leases = outcome_leases(outcomes);
                if !leases.is_empty() {
                    let _ = tokio::task::spawn_blocking(move || {
                        crate::do_switch_pipeline::release_all(
                            &*release_placement,
                            &release_tenant,
                            &leases,
                            release_concurrency,
                        );
                    })
                    .await;
                }
            }
        });
    }

    /// A probe landed. Classes whose every scope passed rejoin: their
    /// leases move to `probed` and the full switch starts. The rest
    /// stay left out and the probe backs off.
    pub(in crate::supervisor) fn on_degrade_probe_done(
        &mut self,
        seq: u64,
        outcomes: Vec<ProbeOutcome>,
    ) {
        let landed = self.degrade_probe.in_flight == Some(seq);
        if landed {
            self.degrade_probe.in_flight = None;
            self.degrade_probe.cancel = None;
        }
        let deferred = if landed {
            std::mem::take(&mut self.degrade_probe_deferred_launch)
        } else {
            false
        };
        let current = seq == self.degrade_probe.seq;
        let live = current && self.degrade_probe_settled();
        let mut passed: BTreeMap<String, bool> = BTreeMap::new();
        for o in &outcomes {
            let ok = passed.entry(o.scope.class_key.clone()).or_insert(true);
            *ok &= o.result.is_ok();
        }
        let recovered: BTreeSet<String> = passed
            .iter()
            .filter(|(k, ok)| **ok && live && self.degraded_do.contains(*k))
            .map(|(k, _)| k.clone())
            .collect();
        let mut keep: Vec<(DoLeaseEntry, ProbeProof)> = Vec::new();
        let mut release: Vec<DoLeaseEntry> = Vec::new();
        for o in outcomes {
            match o.result {
                Ok(Some((lease, proof))) => {
                    let entry = DoLeaseEntry {
                        scope: o.scope,
                        epoch: lease.epoch,
                        expires_at_ms: lease.expires_at_ms,
                    };
                    if recovered.contains(&entry.scope.class_key) {
                        if !o.unfinished_integrity.is_empty() {
                            self.probed_integrity.insert(
                                (entry.scope.worker.clone(), entry.scope.class_key.clone()),
                                o.unfinished_integrity,
                            );
                        }
                        keep.push((entry, proof));
                    } else {
                        release.push(entry);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    if current {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            worker = %o.scope.worker,
                            class = %o.scope.class_key,
                            stage = ?e.stage(),
                            err = %e.detail(),
                            "do degrade probe failed; class stays left out"
                        );
                    }
                }
            }
        }
        crate::do_switch_pipeline::release_all(
            &*self.deps.placement,
            &self.tenant_id,
            &release,
            self.do_pipeline.concurrency,
        );
        let m = crate::metrics::registry();
        for (class, ok) in &passed {
            let outcome = match (*ok, recovered.contains(class)) {
                (_, true) => "recovered",
                (false, _) => "failed",
                (true, false) => "stale",
            };
            m.inc(
                "of_host_do_degrade_probe_total",
                &[("tenant", &self.tenant_id), ("outcome", outcome)],
                1.0,
            );
        }
        let now = Instant::now();
        if recovered.is_empty() {
            if live {
                self.degrade_probe.failed(now);
            } else if current {
                // A launch or drain got in the way; probe again soon.
                self.degrade_probe.next_at = Some(now + PROBE_BASE);
            }
            if deferred {
                self.redrive_deferred_launch();
            }
            return;
        }
        let fallback_classes = self.degraded_do.clone();
        for k in &recovered {
            self.degraded_do.remove(k);
        }
        tracing::info!(
            tenant = %self.tenant_id,
            classes = ?recovered,
            "left-out do classes passed the probe; switching to the full generation"
        );
        self.probed.extend(keep);
        // Keep the backoff across the recovery: a real launch that
        // leaves the class out again escalates from here, and only a
        // full generation stable for the window resets it.
        self.degrade_probe.note_recovered();
        self.degrade_fallback = Some(degrade::DegradeFallback {
            classes: fallback_classes,
            remaining: degrade::DEGRADE_FALLBACK_ATTEMPTS,
        });
        self.start_pending_launch(false);
    }

    /// Re-drive a launch that deferred because a probe still held the
    /// per-scope locks. Skips when the desired is already serving or a
    /// launch attempt is already in flight.
    fn redrive_deferred_launch(&mut self) {
        let Some(desired) = &self.desired_spec else {
            return;
        };
        let serving = self
            .active
            .as_ref()
            .is_some_and(|g| g.spec.config_digest == desired.config_digest);
        if serving || self.pending.is_some() || self.preflight.is_some() {
            return;
        }
        if matches!(
            self.state,
            TenantState::Ready
                | TenantState::SwitchFailed
                | TenantState::Starting
                | TenantState::Crashed
        ) {
            self.start_pending_launch(false);
        }
    }

    /// Renew the probed leases (no writer runs on them). A failed renew
    /// voids the entry into `carried_lost`, so the launch fails that
    /// class closed and leaves it out again. Returns the next renew
    /// boundary.
    pub(super) fn renew_probed(
        &mut self,
        now: Instant,
        now_ms: u64,
        renew_margin: u64,
    ) -> Option<Instant> {
        let mut wake: Option<Instant> = None;
        let mut arm = |due_ms: u64, now_ms: u64| {
            let at = now + Duration::from_millis(due_ms.saturating_sub(now_ms).min(60_000));
            wake = Some(wake.map_or(at, |w: Instant| w.min(at)));
        };
        let mut i = 0;
        while i < self.probed.len() {
            let l = &mut self.probed[i].0;
            if l.expires_at_ms >= u64::MAX / 4 {
                i += 1;
                continue;
            }
            let due = l.expires_at_ms.saturating_sub(renew_margin);
            if now_ms < due {
                arm(due, now_ms);
                i += 1;
                continue;
            }
            match self.deps.placement.renew(&l.scope, l.epoch) {
                Ok(expiry) => {
                    l.expires_at_ms = expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "probed")],
                        1.0,
                    );
                    arm(expiry.saturating_sub(renew_margin), now_ms);
                    i += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "probed do lease renew failed; the launch leaves the class out again"
                    );
                    let (l, _) = self.probed.remove(i);
                    self.carried_lost
                        .insert((l.scope.worker.clone(), l.scope.class_key.clone()));
                    crate::metrics::registry().inc(
                        "of_host_do_lease_lost_total",
                        &[("tenant", &self.tenant_id), ("gen", "probed")],
                        1.0,
                    );
                    Self::release_leases(&*self.deps.placement, &self.tenant_id, &[l]);
                }
            }
        }
        wake
    }
}

impl Actor {
    /// Publish the left-out class set to readyz and the gauge. Called
    /// when a generation installs and when a new desired clears it.
    pub(super) fn publish_degraded_do(&self) {
        let keys: Vec<String> = self.degraded_do.iter().cloned().collect();
        crate::metrics::registry().set(
            "of_host_do_degraded_classes",
            &[("tenant", &self.tenant_id)],
            keys.len() as f64,
        );
        self.runtime.set_degraded_do_classes(keys);
    }
}
