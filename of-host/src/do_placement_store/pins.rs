//! Pre-deploy snapshot pins (#1307). Pins live on the placement record
//! so they survive host restarts and lease changes; the post-commit GC
//! keeps their objects alive and drops expired pins when it runs.

use super::{
    placement_key, snap_manifest_key, ManifestDoPlacement, PlacementEpoch, PlacementError,
    PlacementRecord, PlacementScope, SnapRef,
};
use of_objstore::StoreError;
use serde::{Deserialize, Serialize};

/// Retention policy supplied by the caller (already clamped by config).
#[derive(Debug, Clone, Copy)]
pub struct PreDeployPinPolicy {
    pub keep: usize,
    pub retention_ms: u64,
}

/// One pinned pre-deploy snapshot, including the worker version that was
/// being replaced when the snapshot was taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreDeployPin {
    pub snapshot: SnapRef,
    /// Version the deploy replaced (served by the old generation).
    pub replaced_version: String,
    /// Version being deployed when the pin was created.
    pub version: String,
    pub pinned_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Identify a pin by its snapshot manifest.
pub fn pin_matches(pin: &PreDeployPin, manifest_key: &str, epoch: u64, seq: u64) -> bool {
    pin.snapshot.manifest_key == manifest_key
        && pin.snapshot.epoch == epoch
        && pin.snapshot.seq == seq
}

fn prune_and_add_pin(
    rec: &mut PlacementRecord,
    pin: PreDeployPin,
    policy: PreDeployPinPolicy,
    now: u64,
) {
    let mut pins: Vec<PreDeployPin> = rec
        .pre_deploy_pins
        .drain(..)
        .filter(|p| p.expires_at_ms > now)
        .collect();
    // Coalesce rapid deploy reuse of the same snapshot: update the one
    // entry and move it to newest instead of duplicating it.
    pins.retain(|p| {
        !(p.snapshot.manifest_key == pin.snapshot.manifest_key
            && p.snapshot.epoch == pin.snapshot.epoch
            && p.snapshot.seq == pin.snapshot.seq)
    });
    pins.push(pin);
    let keep = policy.keep.max(1);
    if pins.len() > keep {
        let drop = pins.len() - keep;
        pins.drain(..drop);
    }
    rec.pre_deploy_pins = pins;
}

fn make_pin(
    snap: &SnapRef,
    replaced_version: &str,
    version: &str,
    now: u64,
    policy: PreDeployPinPolicy,
) -> PreDeployPin {
    PreDeployPin {
        snapshot: snap.clone(),
        replaced_version: replaced_version.to_string(),
        version: version.to_string(),
        pinned_at_ms: now,
        expires_at_ms: now.saturating_add(policy.retention_ms),
    }
}

impl ManifestDoPlacement {
    /// Commit `snap` like [`Self::commit_snapshot`], atomically adding
    /// its pre-deploy pin in the same CAS. The post-commit GC already
    /// sees the pin on the committed record.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_snapshot_with_pre_deploy_pin(
        &self,
        scope: &PlacementScope,
        epoch: PlacementEpoch,
        snap: SnapRef,
        replaced_version: &str,
        version: &str,
        policy: PreDeployPinPolicy,
    ) -> Result<(), PlacementError> {
        self.check_snap_ref(scope, epoch.0, &snap)?;
        for _ in 0..self.retries {
            let Some((mut rec, etag)) = self.get(scope)? else {
                return Err(PlacementError::Fenced {
                    current: 0,
                    until_ms: 0,
                });
            };
            if rec.epoch != epoch.0 || rec.holder != self.holder {
                return Err(PlacementError::Fenced {
                    current: rec.epoch,
                    until_ms: 0,
                });
            }
            if let Some(cur) = &rec.snapshot {
                if cur.epoch == snap.epoch && cur.seq > snap.seq {
                    return Err(PlacementError::Precondition(format!(
                        "stale snapshot seq {} < committed {}",
                        snap.seq, cur.seq
                    )));
                }
            }
            let now = self.now_ms();
            rec.accepted_baseline = None;
            let prev = rec.snapshot.clone();
            let pin = make_pin(&snap, replaced_version, version, now, policy);
            prune_and_add_pin(&mut rec, pin, policy, now);
            rec.snapshot = Some(snap.clone());
            let body = serde_json::to_vec(&rec)
                .map_err(|e| PlacementError::Store(std::io::Error::other(e)))?;
            match of_objstore::block_on_store(self.store.put_if_match(
                &placement_key(&scope.class_key),
                &etag,
                &body,
            )) {
                Ok(_) => {
                    self.gc_superseded_snapshots(scope, &snap, prev.as_ref(), false);
                    return Ok(());
                }
                Err(StoreError::PreconditionFailed) => continue,
                Err(e) => {
                    if self.commit_already_applied(scope, &snap, false) {
                        self.gc_superseded_snapshots(scope, &snap, prev.as_ref(), false);
                        return Ok(());
                    }
                    return Err(PlacementError::Store(std::io::Error::other(e.to_string())));
                }
            }
        }
        Err(PlacementError::Fenced {
            current: epoch.0,
            until_ms: 0,
        })
    }

    /// Pin an already-committed snapshot (rapid-deploy reuse) without
    /// copying or committing again. The pin CAS is fenced on the caller's
    /// current lease epoch: a deploy that lost the class between planning
    /// and pinning must not mutate the successor's placement record.
    pub fn pin_committed_pre_deploy_snapshot(
        &self,
        scope: &PlacementScope,
        at_epoch: PlacementEpoch,
        snap: &SnapRef,
        replaced_version: &str,
        version: &str,
        policy: PreDeployPinPolicy,
    ) -> Result<(), PlacementError> {
        if snap.manifest_key != snap_manifest_key(&scope.class_key, snap.epoch, snap.seq) {
            return Err(PlacementError::Precondition(
                "snapshot manifest outside class prefix".into(),
            ));
        }
        for _ in 0..self.retries {
            let Some((mut rec, etag)) = self.get(scope)? else {
                return Err(PlacementError::Precondition("no placement record".into()));
            };
            if rec.epoch != at_epoch.0 || rec.holder != self.holder {
                return Err(PlacementError::Fenced {
                    current: rec.epoch,
                    until_ms: 0,
                });
            }
            let now = self.now_ms();
            let pin = make_pin(snap, replaced_version, version, now, policy);
            prune_and_add_pin(&mut rec, pin, policy, now);
            let body = serde_json::to_vec(&rec)
                .map_err(|e| PlacementError::Store(std::io::Error::other(e)))?;
            match of_objstore::block_on_store(self.store.put_if_match(
                &placement_key(&scope.class_key),
                &etag,
                &body,
            )) {
                Ok(_) => return Ok(()),
                Err(StoreError::PreconditionFailed) => continue,
                Err(e) => return Err(PlacementError::Store(std::io::Error::other(e.to_string()))),
            }
        }
        Err(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "pre-deploy pin CAS retries exhausted",
        )))
    }

    /// Active (unexpired) pre-deploy pins for a class, newest last as
    /// stored.
    pub fn pre_deploy_pins(
        &self,
        scope: &PlacementScope,
    ) -> Result<Vec<PreDeployPin>, PlacementError> {
        let now = self.now_ms();
        Ok(self
            .get(scope)?
            .map(|(rec, _)| rec.pre_deploy_pins)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.expires_at_ms > now)
            .collect())
    }

    /// Commit a restored pre-deploy snapshot onto a fenced dead-marker
    /// record. The old WAL chain belonged to the replaced data: reset
    /// `writer_epoch` to 0 so no uploaded chain can be adopted for the
    /// restored baseline (I1), and clear any accepted baseline.
    pub fn commit_restored_snapshot(
        &self,
        scope: &PlacementScope,
        at_epoch: u64,
        snap: SnapRef,
    ) -> Result<(), PlacementError> {
        if snap.manifest_key != snap_manifest_key(&scope.class_key, snap.epoch, snap.seq)
            || snap.epoch > at_epoch
        {
            return Err(PlacementError::Precondition(
                "restored snapshot outside class/epoch prefix".into(),
            ));
        }
        for _ in 0..self.retries {
            let Some((mut rec, etag)) = self.get(scope)? else {
                return Err(PlacementError::Fenced {
                    current: 0,
                    until_ms: 0,
                });
            };
            if rec.epoch != at_epoch || !rec.holder.is_empty() {
                return Err(PlacementError::Fenced {
                    current: rec.epoch,
                    until_ms: 0,
                });
            }
            rec.accepted_baseline = None;
            rec.writer_epoch = 0;
            let prev = rec.snapshot.clone();
            rec.snapshot = Some(snap.clone());
            let body = serde_json::to_vec(&rec)
                .map_err(|e| PlacementError::Store(std::io::Error::other(e)))?;
            match of_objstore::block_on_store(self.store.put_if_match(
                &placement_key(&scope.class_key),
                &etag,
                &body,
            )) {
                Ok(_) => {
                    self.gc_superseded_snapshots(scope, &snap, prev.as_ref(), true);
                    return Ok(());
                }
                Err(StoreError::PreconditionFailed) => continue,
                Err(e) => return Err(PlacementError::Store(std::io::Error::other(e.to_string()))),
            }
        }
        Err(PlacementError::Fenced {
            current: at_epoch,
            until_ms: 0,
        })
    }
}
