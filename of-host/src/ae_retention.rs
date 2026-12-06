//! AE retention — time-based deletion of expired day partitions.
//!
//! CF Analytics Engine retains ~3 months; data here would otherwise
//! accumulate forever in BOTH the pod-local `ae/out/` tree and the
//! object-store mirror (unbounded disk/cost growth). The sweeper
//! deletes whole `dt=YYYY-MM-DD` partitions strictly older than the
//! configured retention window, locally and in the store.
//!
//! Fail-closed rules:
//! - Only well-formed `dt=YYYY-MM-DD` names are eligible. `dt=_invalid`
//!   (the out-of-window fold-in partition) and anything unparseable is
//!   NEVER auto-deleted — it is operator-managed.
//! - Day strings are zero-padded, so lexicographic order is
//!   chronological order; comparisons still go through a strict date
//!   parse (defense in depth).
//! - Store listing is paginated to completion (`list_after`); a store
//!   that cannot list fails the sweep closed (no deletions, error
//!   counted) rather than deleting from partial information.
//!
//! Zombie self-healing: sync may upload a part for an expired day
//! after a sweep passed — the next sweep deletes it. Local-then-store
//! ordering within one sweep keeps the window small.

use chrono::{Datelike, NaiveDate};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Sweep cadence inside the run loop.
pub const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);
/// Bounded deletion work per sweep pass; the next pass continues.
pub const MAX_DELETE_PER_SWEEP: u64 = 10_000;

/// Parse a `dt=YYYY-MM-DD` partition directory name strictly.
/// Anything else — including `dt=_invalid` — is ineligible (None).
pub fn parse_partition_day(name: &str) -> Option<NaiveDate> {
    let rest = name.strip_prefix("dt=")?;
    // Exact shape: zero-padded %Y-%m-%d, nothing more.
    if rest.len() != 10 {
        return None;
    }
    let d = NaiveDate::parse_from_str(rest, "%Y-%m-%d").ok()?;
    // Reject impossible zero-padded lookalikes the parser accepts
    // (it is lenient about e.g. month 13 in some versions — be strict).
    if d.format("%Y-%m-%d").to_string() != rest {
        return None;
    }
    Some(d)
}

/// The cutoff: partitions strictly before this day are expired.
pub fn cutoff_day(now: chrono::DateTime<chrono::Utc>, retention_days: u32) -> NaiveDate {
    (now - chrono::Duration::days(retention_days as i64)).date_naive()
}

#[derive(Debug, Default, PartialEq)]
pub struct SweepStats {
    pub deleted: u64,
    pub errors: u64,
    pub scanned: u64,
}

fn expired(name: &str, cutoff: NaiveDate) -> bool {
    parse_partition_day(name)
        .map(|d| d < cutoff)
        .unwrap_or(false)
}

/// Delete expired day partitions under `<ae_root>/out/<seg>/<dataset>/dt=*`.
pub fn sweep_local(ae_root: &Path, cutoff: NaiveDate) -> SweepStats {
    let mut stats = SweepStats::default();
    let out = ae_root.join("out");
    let Ok(segs) = std::fs::read_dir(&out) else {
        return stats; // no output tree yet — nothing to do
    };
    for seg in segs.flatten() {
        let Ok(datasets) = std::fs::read_dir(seg.path()) else {
            continue;
        };
        for ds in datasets.flatten() {
            let Ok(days) = std::fs::read_dir(ds.path()) else {
                continue;
            };
            for day in days.flatten() {
                let name = day.file_name();
                let Some(name) = name.to_str() else { continue };
                stats.scanned += 1;
                if !expired(name, cutoff) {
                    continue;
                }
                if stats.deleted >= MAX_DELETE_PER_SWEEP {
                    return stats;
                }
                match std::fs::remove_dir_all(day.path()) {
                    Ok(()) => {
                        stats.deleted += 1;
                        crate::metrics::registry().inc(
                            "of_host_ae_retention_deleted_total",
                            &[("location", "local")],
                            1.0,
                        );
                    }
                    Err(e) => {
                        stats.errors += 1;
                        tracing::warn!(path = %day.path().display(), %e, "ae retention local delete failed");
                    }
                }
            }
        }
    }
    stats
}

/// Extract the `dt=` path segment of an object key
/// (`ae/<seg>/<dataset>/dt=<day>/<part>`).
fn day_segment_of(key: &str) -> Option<&str> {
    key.split('/').find(|seg| seg.starts_with("dt="))
}

/// Delete expired partition objects under `ae/` in the store. Pagination
/// is driven to completion — a truncated listing never gates a delete.
pub async fn sweep_store(
    store: &Arc<dyn of_objstore::ObjectStore>,
    cutoff: NaiveDate,
) -> SweepStats {
    let mut stats = SweepStats::default();
    let mut cursor: Option<String> = None;
    loop {
        let page = match store.list_after("ae/", cursor.as_deref()).await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(%e, "ae retention store list failed — sweep aborted, nothing deleted");
                stats.errors += 1;
                return stats;
            }
        };
        let last_key = page.entries.last().map(|e| e.key.clone());
        for entry in &page.entries {
            stats.scanned += 1;
            let Some(seg) = day_segment_of(&entry.key) else {
                continue;
            };
            if !expired(seg, cutoff) {
                continue;
            }
            if stats.deleted >= MAX_DELETE_PER_SWEEP {
                return stats;
            }
            match store.delete(&entry.key).await {
                Ok(()) => {
                    stats.deleted += 1;
                    crate::metrics::registry().inc(
                        "of_host_ae_retention_deleted_total",
                        &[("location", "store")],
                        1.0,
                    );
                }
                Err(e) => {
                    stats.errors += 1;
                    tracing::warn!(key = %entry.key, %e, "ae retention store delete failed");
                }
            }
        }
        if !page.truncated {
            return stats;
        }
        match last_key {
            Some(k) => cursor = Some(k),
            None => return stats, // empty truncated page — defensive; avoid spinning
        }
    }
}

/// Periodic sweep driver — mirrors the ae_sync loop shape: sweep on an
/// interval, one final sweep attempt is NOT needed on shutdown (there
/// is always a next process lifetime; deletions are not time-critical).
pub async fn run(
    store: Option<Arc<dyn of_objstore::ObjectStore>>,
    ae_root: PathBuf,
    retention_days: u32,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                sweep_once(&store, &ae_root, retention_days).await;
            }
            _ = shutdown.changed() => {
                return;
            }
        }
    }
}

/// One sweep pass — public for tests. Local first, then store (see the
/// zombie note in the module docs).
pub async fn sweep_once(
    store: &Option<Arc<dyn of_objstore::ObjectStore>>,
    ae_root: &Path,
    retention_days: u32,
) -> (SweepStats, Option<SweepStats>) {
    let cutoff = cutoff_day(chrono::Utc::now(), retention_days);
    let root = ae_root.to_path_buf();
    // Symlinked/large trees walk on the blocking pool — never the async worker.
    let local = tokio::task::spawn_blocking(move || sweep_local(&root, cutoff))
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(%e, "ae retention local sweep panicked");
            SweepStats {
                deleted: 0,
                errors: 1,
                scanned: 0,
            }
        });
    let store_stats = if let Some(s) = store {
        Some(sweep_store(s, cutoff).await)
    } else {
        None
    };
    if local.errors > 0 || store_stats.as_ref().map(|s| s.errors > 0).unwrap_or(false) {
        crate::metrics::registry().inc("of_host_ae_retention_errors_total", &[], 1.0);
    }
    (local, store_stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(n: &str) -> NaiveDate {
        NaiveDate::parse_from_str(n, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn parse_strict_shapes() {
        assert_eq!(
            parse_partition_day("dt=2026-01-02"),
            Some(day("2026-01-02"))
        );
        // _invalid and every malformed shape are ineligible — never auto-deleted.
        for bad in [
            "dt=_invalid",
            "dt=",
            "dt=2026-1-2",
            "dt=2026-01-02 extra",
            "dt=2026-13-01",
            "2026-01-02",
            "xdt=2026-01-02",
            "dt=2026-01-02/evil",
        ] {
            assert_eq!(parse_partition_day(bad), None, "{bad}");
        }
    }

    #[test]
    fn cutoff_math() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-02-10T12:00:00Z")
            .unwrap()
            .to_utc();
        assert_eq!(cutoff_day(now, 92), day("2025-11-10"));
        assert_eq!(cutoff_day(now, 1), day("2026-02-09"));
    }

    #[tokio::test]
    async fn local_sweep_deletes_only_expired() {
        let dir = tempfile::tempdir().unwrap();
        let seg = of_securefs::segment_encode("t1");
        let base = dir.path().join("out").join(&seg).join("weather");
        for d in [
            "dt=2025-11-01",
            "dt=2025-11-09",
            "dt=2025-11-10",
            "dt=2026-01-01",
            "dt=_invalid",
            "dt=garbage",
        ] {
            let p = base.join(d);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("part-x.parquet"), b"x").unwrap();
        }
        // Cutoff 2025-11-10: strictly-older expires (11-01, 11-09);
        // the boundary day itself survives; so do young/invalid/malformed.
        let stats = sweep_local(dir.path(), day("2025-11-10"));
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.deleted, 2);
        for survived in [
            "dt=2025-11-10",
            "dt=2026-01-01",
            "dt=_invalid",
            "dt=garbage",
        ] {
            assert!(base.join(survived).exists(), "{survived} must survive");
        }
        for gone in ["dt=2025-11-01", "dt=2025-11-09"] {
            assert!(!base.join(gone).exists(), "{gone} must be deleted");
        }
    }

    #[tokio::test]
    async fn store_sweep_deletes_expired_keys_paginated() {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let seg = of_securefs::segment_encode("t1");
        let mut keys = Vec::new();
        // Enough keys to force pagination at small page sizes — but the
        // sweep page size is 1000, so instead just cover the shapes.
        for d in ["2025-10-01", "2025-11-15", "2026-01-01"] {
            for i in 0..3 {
                let k = format!("ae/{seg}/weather/dt={d}/part-{i}.parquet");
                store.put(&k, b"x").await.unwrap();
                keys.push(k);
            }
        }
        // Non-AE keys and invalid partitions are untouched.
        store.put("other/key", b"x").await.unwrap();
        store
            .put(
                &format!("ae/{seg}/weather/dt=_invalid/part-9.parquet"),
                b"x",
            )
            .await
            .unwrap();

        let stats = sweep_store(&store, day("2025-11-10")).await;
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.deleted, 3, "only the 2025-10-01 parts");
        for k in &keys {
            let exists = store.head(k).await.unwrap().is_some();
            assert_eq!(exists, !k.contains("dt=2025-10-01"), "{k}");
        }
        assert!(store.head("other/key").await.unwrap().is_some());
        assert!(store
            .head(&format!("ae/{seg}/weather/dt=_invalid/part-9.parquet"))
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn day_segment_extraction() {
        assert_eq!(
            day_segment_of("ae/x/y/dt=2026-01-02/part-1"),
            Some("dt=2026-01-02")
        );
        assert_eq!(day_segment_of("ae/x/y/part-1"), None);
    }

    // chrono Datelike import guard — keep the trait used so the import
    // never bit-rots.
    #[test]
    fn datelike_used() {
        assert_eq!(day("2026-01-02").day(), 2);
    }
}
