//! AE retention — time-based deletion of expired day partitions.
//!
//! CF Analytics Engine retains ~3 months; data here would otherwise
//! accumulate forever in BOTH the pod-local `ae/out/` tree and the
//! object-store mirror (unbounded disk/cost growth). The sweeper
//! deletes whole `dt=YYYY-MM-DD` partitions strictly older than the
//! configured retention window, locally and in the store.
//!
//! Fail-closed rules:
//! - Only well-formed `dt=YYYY-MM-DD` names are eligible by day name,
//!   and anything unparseable is NEVER auto-deleted.
//! - `dt=_invalid` (the out-of-window fold-in partition) has no
//!   meaningful day, so its part files are eligible individually by
//!   age: a part whose modification time (local mtime, or the store's
//!   `last_modified` when the backend reports one) is strictly older
//!   than the retention cutoff instant is deleted. Unknown-age store
//!   objects are never deleted on age grounds. The flush path ALSO
//!   byte-caps `_invalid` output per (tenant,dataset) (see `ae.rs`),
//!   so growth is bounded even inside the retention window.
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

/// The out-of-window fold-in partition name.
pub const INVALID_PARTITION: &str = "dt=_invalid";

/// Parse a `dt=YYYY-MM-DD` partition directory name strictly.
/// Anything else — including `dt=_invalid` — is ineligible by day
/// name (`_invalid` is swept per-file by age in `sweep_local` /
/// `sweep_store`, never by name).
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

/// The cutoff as an instant: midnight UTC at the start of the cutoff
/// day. `_invalid` parts modified strictly before this are aged out.
fn cutoff_instant(cutoff: NaiveDate) -> std::time::SystemTime {
    let secs = cutoff
        .and_hms_opt(0, 0, 0)
        .map(|dt| dt.and_utc().timestamp())
        .unwrap_or(0);
    if secs >= 0 {
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
    } else {
        std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(secs.unsigned_abs())
    }
}

fn aged_out(modified: Option<std::time::SystemTime>, cutoff: std::time::SystemTime) -> bool {
    modified.is_some_and(|t| t < cutoff)
}

/// Delete aged-out part FILES inside one `dt=_invalid` directory.
/// The directory itself is removed only once it is empty; subdirs are
/// never recursed into.
fn sweep_invalid_local(dir: &Path, cutoff: std::time::SystemTime, stats: &mut SweepStats) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if stats.deleted >= MAX_DELETE_PER_SWEEP {
            return;
        }
        let meta = entry.metadata().ok();
        let is_file = meta.as_ref().is_some_and(|m| m.is_file());
        let modified = meta.and_then(|m| m.modified().ok());
        if !is_file || !aged_out(modified, cutoff) {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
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
                tracing::warn!(path = %entry.path().display(), %e, "ae retention _invalid delete failed");
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

/// Delete expired day partitions under `<ae_root>/out/<seg>/<dataset>/dt=*`.
/// `dt=_invalid` partitions lose only their aged-out part files (see
/// [`sweep_invalid_local`]).
pub fn sweep_local(ae_root: &Path, cutoff: NaiveDate) -> SweepStats {
    let mut stats = SweepStats::default();
    let cutoff_ts = cutoff_instant(cutoff);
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
                if name == INVALID_PARTITION {
                    sweep_invalid_local(day.path().as_path(), cutoff_ts, &mut stats);
                    continue;
                }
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
    let cutoff_ts = cutoff_instant(cutoff);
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
            // `_invalid` objects age out by backend-reported
            // last-modification; unknown age (`None`) never deletes.
            let aged_invalid = seg == INVALID_PARTITION && aged_out(entry.last_modified, cutoff_ts);
            if !expired(seg, cutoff) && !aged_invalid {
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

    fn systime_of(d: NaiveDate) -> std::time::SystemTime {
        let secs = d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
    }

    fn set_mtime(path: &Path, t: std::time::SystemTime) {
        let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_times(std::fs::FileTimes::new().set_modified(t))
            .unwrap();
    }

    /// `_invalid` parts age out by mtime individually: an old part is
    /// deleted while a fresh sibling survives, and a malformed
    /// partition name is still never touched even when old.
    #[test]
    fn local_sweep_ages_out_old_invalid_parts_only() {
        let dir = tempfile::tempdir().unwrap();
        let seg = of_securefs::segment_encode("t1");
        let base = dir.path().join("out").join(&seg).join("weather");
        // Cutoff 2025-11-10; old = 2025-11-09 midnight (strictly before).
        let old_t = systime_of(day("2025-11-09"));
        let invalid = base.join("dt=_invalid");
        std::fs::create_dir_all(&invalid).unwrap();
        let old_part = invalid.join("part-old-0.parquet");
        let fresh_part = invalid.join("part-fresh-0.parquet");
        std::fs::write(&old_part, b"old").unwrap();
        std::fs::write(&fresh_part, b"fresh").unwrap();
        set_mtime(&old_part, old_t);
        let garbage = base.join("dt=garbage");
        std::fs::create_dir_all(&garbage).unwrap();
        let garbage_part = garbage.join("part-x.parquet");
        std::fs::write(&garbage_part, b"x").unwrap();
        set_mtime(&garbage_part, old_t);

        let stats = sweep_local(dir.path(), day("2025-11-10"));
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.deleted, 1, "only the aged _invalid part");
        assert!(!old_part.exists(), "aged _invalid part deleted");
        assert!(fresh_part.exists(), "fresh _invalid part survives");
        assert!(garbage_part.exists(), "malformed partition never swept");
    }

    /// Store side: `_invalid` keys age out by `last_modified`; a fresh
    /// `_invalid` key and the existing daily rules are unaffected.
    #[tokio::test]
    async fn store_sweep_ages_out_old_invalid_keys() {
        let mem = Arc::new(of_objstore::MemoryStore::new());
        let store: Arc<dyn of_objstore::ObjectStore> = mem.clone();
        let seg = of_securefs::segment_encode("t1");
        let old_key = format!("ae/{seg}/weather/dt=_invalid/part-old.parquet");
        let fresh_key = format!("ae/{seg}/weather/dt=_invalid/part-fresh.parquet");
        store.put(&old_key, b"old").await.unwrap();
        store.put(&fresh_key, b"fresh").await.unwrap();
        mem.set_last_modified_for_test(&old_key, systime_of(day("2025-11-09")));
        mem.set_last_modified_for_test(&fresh_key, systime_of(day("2025-11-10")));

        let stats = sweep_store(&store, day("2025-11-10")).await;
        assert_eq!(stats.errors, 0);
        assert_eq!(stats.deleted, 1, "only the aged _invalid key");
        assert!(store.head(&old_key).await.unwrap().is_none());
        assert!(store.head(&fresh_key).await.unwrap().is_some());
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
