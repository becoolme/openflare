//! Checks on the database files of a local class dir: the full
//! classification against the committed snapshot, and the
//! constant-time check that stands in for it after a clean same-host
//! switch (#1298).

use super::{
    collect_local_files, has_sqlite_sidecar, is_inert_sidecar, sqlite_sidecar_base, DoSnapOp,
    LocalDirState,
};
use crate::do_placement::PlacementScope;
use of_sql::do_snap::SnapshotMeta;
use std::path::Path;
use std::time::{Duration, Instant};

/// Wall time `integrity_check` may take across all databases of one
/// class dir, measured from the start of the scan. `integrity_check`
/// also looks up every row in every index, so a cold multi-GB class
/// can take minutes. That delay can keep the class, and before #1345
/// the whole tenant, unavailable. When `quick_check` finished and only
/// `integrity_check` runs out of time, the local data is kept on the
/// quick check: nothing proves damage. Same split as the snapshot
/// commit check (`do_snapshot_check`).
pub(super) const LOCAL_INTEGRITY_BUDGET: Duration = Duration::from_secs(5);

/// Default bound on the whole-file sha256 comparisons and every
/// database's `PRAGMA quick_check` (which reads every b-tree page once
/// and catches structural damage) for a class the launch may leave out
/// (see `PipeCfg::local_scan_budget`). On a cold multi-GB class those
/// reads can take minutes; a scan past this bound fails the class with
/// its local data untouched instead of holding the switch hold open.
/// The background probe for a left-out class scans with no bound, so
/// a class that timed out at launch still comes back.
pub const DEFAULT_LOCAL_SCAN_BUDGET: Duration = Duration::from_secs(5);

pub(super) enum SqliteHealth {
    Ok,
    /// `quick_check` passed, but `integrity_check` did not finish
    /// before the deadline. Kept like `Ok`: nothing proves damage.
    Unfinished,
    /// The scan deadline passed before or during `quick_check`; no
    /// structural proof exists, so the class must not launch on this
    /// dir.
    TimedOut,
    Damaged(&'static str),
    /// Could not be judged (busy, permissions, …) — never a reason
    /// to destroy data.
    Unknown,
}

/// `PRAGMA quick_check` until `scan_deadline` (`None`: to the end),
/// then `PRAGMA integrity_check` until `integrity_deadline`.
pub(super) fn sqlite_health(
    p: &Path,
    scan_deadline: Option<Instant>,
    integrity_deadline: Instant,
) -> SqliteHealth {
    sqlite_health_until(p, scan_deadline, integrity_deadline, None)
}

/// Wall-clock cap on one background re-check. The check holds a WAL
/// read snapshot on a database a live workerd is writing, so it must
/// not run unbounded: past this it reports `Unfinished` (counted as
/// `unknown`, never as damage).
pub(super) const RECHECK_BUDGET: Duration = Duration::from_secs(10 * 60);

/// [issue #1355] The full check a background re-check runs after the
/// launch kept a database on `quick_check`: bounded by
/// [`RECHECK_BUDGET`], with a busy timeout so a concurrent writer does
/// not turn a readable database into an unknown verdict. A genuine
/// corruption result still returns [`SqliteHealth::Damaged`].
pub(super) fn sqlite_integrity_recheck(p: &Path) -> SqliteHealth {
    sqlite_health_until(
        p,
        None,
        Instant::now() + RECHECK_BUDGET,
        Some(Duration::from_secs(5)),
    )
}

/// One connection's two checks: `quick_check` under `quick_deadline`
/// (`None`: runs to the end), then `integrity_check` under
/// `integrity_deadline`.
fn sqlite_health_until(
    p: &Path,
    quick_deadline: Option<Instant>,
    integrity_deadline: Instant,
    busy_timeout: Option<Duration>,
) -> SqliteHealth {
    use rusqlite::{ffi::ErrorCode, Connection, OpenFlags};
    fn classify(e: rusqlite::Error) -> SqliteHealth {
        match e.sqlite_error_code() {
            Some(ErrorCode::NotADatabase) | Some(ErrorCode::DatabaseCorrupt) => {
                SqliteHealth::Damaged("not-a-database")
            }
            _ => SqliteHealth::Unknown,
        }
    }
    fn passes(conn: &Connection, pragma: &str) -> rusqlite::Result<bool> {
        conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, String>(0))
            .map(|v| v == "ok")
    }
    if quick_deadline.is_some_and(|d| Instant::now() >= d) {
        return SqliteHealth::TimedOut;
    }
    let mut conn = match Connection::open_with_flags(
        p,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => return classify(e),
    };
    if let Some(timeout) = busy_timeout {
        if let Err(e) = conn.busy_timeout(timeout) {
            return classify(e);
        }
    }
    if let Some(deadline) = quick_deadline {
        if let Err(e) = conn.progress_handler(10_000, Some(move || Instant::now() >= deadline)) {
            return classify(e);
        }
    }
    match passes(&conn, "quick_check") {
        Ok(true) => {}
        Ok(false) => return SqliteHealth::Damaged("quick_check"),
        Err(e)
            if quick_deadline.is_some()
                && e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) =>
        {
            return SqliteHealth::TimedOut
        }
        Err(e) => return classify(e),
    }
    if Instant::now() >= integrity_deadline {
        return SqliteHealth::Unfinished;
    }
    if let Err(e) =
        conn.progress_handler(10_000, Some(move || Instant::now() >= integrity_deadline))
    {
        return classify(e);
    }
    match passes(&conn, "integrity_check") {
        Ok(true) => SqliteHealth::Ok,
        Ok(false) => SqliteHealth::Damaged("integrity"),
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => {
            SqliteHealth::Unfinished
        }
        Err(e) => classify(e),
    }
}

/// Count and log the databases [`classify_local`] kept on
/// `quick_check` alone.
pub(super) fn note_unfinished(scope: &PlacementScope, unfinished: &[String]) {
    if unfinished.is_empty() {
        return;
    }
    crate::metrics::registry().inc(
        "of_host_do_restore_integrity_unfinished_total",
        &[("tenant", &scope.tenant)],
        unfinished.len() as f64,
    );
    tracing::warn!(
        tenant = %scope.tenant,
        class_key = %scope.class_key,
        databases = %unfinished.join(","),
        budget_ms = LOCAL_INTEGRITY_BUDGET.as_millis() as u64,
        "do local integrity_check did not finish in its budget; kept the local data on quick_check"
    );
}

/// Re-run the full `integrity_check` in the background for databases
/// [`classify_local`] kept on `quick_check` alone. The launch is
/// already serving, so this only has to reach a verdict and report
/// it if the index cross-check fails. At most one check per database
/// path is in flight at a time (a repeated request while a check is
/// still running is skipped), and checks run one at a time host-wide
/// so many tenants restarting together cannot stack full scans; each
/// is capped by [`RECHECK_BUDGET`].
pub(crate) fn spawn_recheck(scope: &PlacementScope, databases: &[String]) {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};
    static IN_FLIGHT: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    static HOST_WIDE: Mutex<()> = Mutex::new(());

    if databases.is_empty() {
        return;
    }
    let mut pending: Vec<(String, PathBuf)> = Vec::new();
    {
        let mut set = IN_FLIGHT
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for rel in databases {
            if !of_sql::do_snap::valid_relpath_pub(rel) {
                continue;
            }
            let path = scope.class_dir.join(rel);
            if set.insert(path.clone()) {
                pending.push((rel.clone(), path));
            }
        }
    }
    if pending.is_empty() {
        return;
    }
    struct InFlightReset {
        paths: Vec<PathBuf>,
    }
    impl Drop for InFlightReset {
        fn drop(&mut self) {
            let mut set = IN_FLIGHT
                .get_or_init(|| Mutex::new(HashSet::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for p in &self.paths {
                set.remove(p);
            }
        }
    }
    let scheduled = pending.len();
    let paths: Vec<PathBuf> = pending.iter().map(|(_, p)| p.clone()).collect();
    let guard = std::sync::Arc::new(InFlightReset { paths });
    let guard_thread = guard.clone();
    let tenant = scope.tenant.clone();
    let class_key = scope.class_key.clone();
    let spawned = std::thread::Builder::new()
        .name("do-integrity-recheck".into())
        .spawn(move || {
            let _guard = guard_thread;
            let m = crate::metrics::registry();
            for (rel, path) in pending {
                let _one_at_a_time = HOST_WIDE.lock().unwrap_or_else(|e| e.into_inner());
                let health = match std::fs::symlink_metadata(&path) {
                    Ok(md) if md.is_file() => sqlite_integrity_recheck(&path),
                    _ => SqliteHealth::Unknown,
                };
                match health {
                    SqliteHealth::Ok => {
                        m.inc(
                            "of_host_do_restore_integrity_recheck_total",
                            &[("tenant", &tenant), ("outcome", "ok")],
                            1.0,
                        );
                    }
                    SqliteHealth::Damaged(why) => {
                        m.inc(
                            "of_host_do_restore_integrity_recheck_total",
                            &[("tenant", &tenant), ("outcome", "damaged")],
                            1.0,
                        );
                        tracing::error!(
                            tenant = %tenant,
                            class_key = %class_key,
                            database = %rel,
                            reason = why,
                            "do local database failed the background integrity_check; class flagged damaged"
                        );
                    }
                    // The re-check runs `quick_check` with no deadline,
                    // so `TimedOut` cannot occur; it is grouped here so
                    // the match stays exhaustive.
                    SqliteHealth::Unfinished | SqliteHealth::TimedOut | SqliteHealth::Unknown => {
                        m.inc(
                            "of_host_do_restore_integrity_recheck_total",
                            &[("tenant", &tenant), ("outcome", "unknown")],
                            1.0,
                        );
                        tracing::warn!(
                            tenant = %tenant,
                            class_key = %class_key,
                            database = %rel,
                            "background do integrity_check could not judge local database; no damage proven"
                        );
                    }
                }
            }
        });
    if let Err(e) = spawned {
        drop(guard);
        crate::metrics::registry().inc(
            "of_host_do_restore_integrity_recheck_total",
            &[("tenant", &scope.tenant), ("outcome", "unknown")],
            scheduled as f64,
        );
        tracing::warn!(
            tenant = %scope.tenant,
            class_key = %scope.class_key,
            %e,
            "could not start background do integrity re-check; class remains flagged by the unfinished counter"
        );
    }
}

/// Classify a non-empty local class dir against its committed snapshot.
/// See [`classify_local`] for the bounded database check.
#[cfg(test)]
pub(crate) fn local_restore_state(dir: &Path, meta: &SnapshotMeta) -> LocalDirState {
    classify_local(dir, meta, None)
        .expect("an unbounded local scan never times out")
        .0
}

/// [`local_restore_state`], plus the databases kept on `quick_check`
/// alone because `integrity_check` ran out of [`LOCAL_INTEGRITY_BUDGET`].
/// `scan_budget` bounds the sha256 comparisons and `quick_check`
/// (`None`: they run to the end). A scan that exceeds it is
/// [`DoSnapOp::LocalScanTimeout`] and leaves the decision open for the
/// caller to fail the class (left out of a degraded launch) without
/// touching the local dir.
pub(super) fn classify_local(
    dir: &Path,
    meta: &SnapshotMeta,
    scan_budget: Option<Duration>,
) -> Result<(LocalDirState, Vec<String>), DoSnapOp> {
    let start = Instant::now();
    let scan_deadline = scan_budget.map(|b| start + b);
    classify_local_until(dir, meta, scan_deadline, start + LOCAL_INTEGRITY_BUDGET)
}

fn classify_local_until(
    dir: &Path,
    meta: &SnapshotMeta,
    scan_deadline: Option<Instant>,
    integrity_deadline: Instant,
) -> Result<(LocalDirState, Vec<String>), DoSnapOp> {
    let mut unfinished: Vec<String> = Vec::new();
    let mut files = Vec::new();
    if collect_local_files(dir, dir, &mut files).is_err() {
        return Ok((LocalDirState::Live, unfinished)); // cannot enumerate -> cannot determine -> conservatively treat as live
    }
    let meta_paths: std::collections::HashSet<&str> =
        meta.files.iter().map(|f| f.path.as_str()).collect();
    // Manifest files that are genuinely absent (not a broken symlink,
    // which is handled as Live below). Needed before judging extra
    // files: a sidecar beside an absent DB is a partial unlink and
    // must not turn a deleted instance into a local-wins Live dir.
    let missing: std::collections::HashSet<&str> = meta
        .files
        .iter()
        .filter(|f| {
            matches!(
                std::fs::symlink_metadata(dir.join(&f.path)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        })
        .map(|f| f.path.as_str())
        .collect();
    for rel in &files {
        if meta_paths.contains(rel.as_str()) || is_inert_sidecar(dir, rel, &meta_paths) {
            continue;
        }
        if sqlite_sidecar_base(rel).is_some_and(|base| missing.contains(base)) {
            continue; // reported as a partial unlink by the manifest loop
        }
        return Ok((LocalDirState::Live, unfinished));
    }
    let mut damaged: Vec<String> = Vec::new();
    let mut changed: Vec<String> = Vec::new();
    for f in &meta.files {
        if !of_sql::do_snap::valid_relpath_pub(&f.path) {
            return Ok((LocalDirState::Live, unfinished)); // hostile manifest — never act on it
        }
        let p = dir.join(&f.path);
        let len = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => m.len(),
            Ok(_) => return Ok((LocalDirState::Live, unfinished)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if f.sqlite && !has_sqlite_sidecar(dir, &f.path) {
                    // Retired instance: the reclaim unlinked the DB and
                    // both sidecars. Local-wins, never resurrect it.
                    changed.push(f.path.clone());
                } else {
                    damaged.push(format!("missing {}", f.path));
                }
                continue;
            }
            Err(_) => return Ok((LocalDirState::Live, unfinished)),
        };
        if len == f.size {
            match sha256_hex(&p, scan_deadline) {
                Ok(Some(h)) if h == f.sha256 => continue, // identical to the snapshot
                Ok(Some(_)) => {}
                Ok(None) => return Err(DoSnapOp::LocalScanTimeout("sha256")),
                Err(_) => return Ok((LocalDirState::Live, unfinished)),
            }
        }
        if !f.sqlite {
            // Non-database content changed — nothing proves damage.
            changed.push(f.path.clone());
            continue;
        }
        if len == 0 {
            damaged.push(format!("zero-length {}", f.path));
            continue;
        }
        match sqlite_health(&p, scan_deadline, integrity_deadline) {
            SqliteHealth::Ok => changed.push(f.path.clone()),
            SqliteHealth::Unfinished => {
                changed.push(f.path.clone());
                unfinished.push(f.path.clone());
            }
            SqliteHealth::TimedOut => return Err(DoSnapOp::LocalScanTimeout("quick_check")),
            SqliteHealth::Damaged(why) => damaged.push(format!("{} {}", why, f.path)),
            SqliteHealth::Unknown => return Ok((LocalDirState::Live, unfinished)),
        }
    }
    if !damaged.is_empty() {
        let mut detail = damaged.join("; ");
        if !changed.is_empty() {
            detail.push_str(&format!("; newer-but-replaced {}", changed.join(",")));
        }
        return Ok((LocalDirState::Corrupt(detail), unfinished));
    }
    let state = if changed.is_empty() {
        LocalDirState::Intact
    } else {
        LocalDirState::Newer(changed)
    };
    Ok((state, unfinished))
}

/// Stream a file's sha256, giving up (`Ok(None)`) once `deadline` passes
/// so a cold multi-GB comparison cannot pin the launch path. `None`
/// reads the whole file.
pub(super) fn sha256_hex(p: &Path, deadline: Option<Instant>) -> std::io::Result<Option<String>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if expired() {
            return Ok(None);
        }
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                if expired() {
                    return Ok(None);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(hex::encode(h.finalize())))
}

/// Whether a dir the previous generation just handed over cleanly may
/// be kept without reading its databases end to end. True only when
/// every manifest file is present as a regular file, or was retired
/// together with its sidecars, and every database has a header that
/// agrees with its file length. `false` is not proof of damage: the
/// caller falls back to the full classification.
pub(super) fn plausible_without_scan(dir: &Path, meta: &SnapshotMeta) -> bool {
    meta.files.iter().all(|f| {
        if !of_sql::do_snap::valid_relpath_pub(&f.path) {
            return false;
        }
        let p = dir.join(&f.path);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => !f.sqlite || header_matches_len(&p, m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                f.sqlite && !has_sqlite_sidecar(dir, &f.path)
            }
            _ => false,
        }
    })
}

/// The SQLite header is valid and the file holds every page it counts
/// (<https://www.sqlite.org/fileformat2.html#the_database_header>).
fn header_matches_len(p: &Path, len: u64) -> bool {
    use std::io::Read;
    let mut h = [0u8; 100];
    if std::fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut h))
        .is_err()
    {
        return false;
    }
    let be32 = |at: usize| u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
    let page = match u16::from_be_bytes([h[16], h[17]]) {
        1 => 65_536u64,
        n => u64::from(n),
    };
    let pages = u64::from(be32(28));
    h.starts_with(b"SQLite format 3\0")
        && page.is_power_of_two()
        && page >= 512
        // The stored page count is only meaningful when the change
        // counter equals the version-valid-for number.
        && be32(24) == be32(92)
        && pages > 0
        && len.is_multiple_of(page)
        && len >= pages * page
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_streams_files_larger_than_one_read_buffer() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("payload.bin");
        std::fs::write(&p, vec![b'a'; 100_000]).unwrap();
        let far = Instant::now() + Duration::from_secs(60);
        assert_eq!(
            sha256_hex(&p, Some(far)).unwrap().as_deref(),
            Some("6d1cf22d7cc09b085dfc25ee1a1f3ae0265804c607bc2074ad253bcc82fd81ee")
        );
    }

    #[test]
    fn sha256_hex_stops_at_the_deadline() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("payload.bin");
        std::fs::write(&p, vec![b'a'; 100_000]).unwrap();
        assert!(sha256_hex(&p, Some(Instant::now())).unwrap().is_none());
        assert!(
            sha256_hex(&p, None).unwrap().is_some(),
            "no deadline reads to the end"
        );
    }

    fn db(dir: &Path, name: &str) -> std::path::PathBuf {
        let p = dir.join(name);
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch("CREATE TABLE t(a); INSERT INTO t VALUES (zeroblob(20000));")
            .unwrap();
        p
    }

    fn meta(paths: &[&str]) -> SnapshotMeta {
        SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch: 1,
            seq: 1,
            files: paths
                .iter()
                .map(|p| of_sql::do_snap::SnapFile {
                    path: p.to_string(),
                    size: 1,
                    sha256: String::new(),
                    sqlite: true,
                })
                .collect(),
            source_marks: Vec::new(),
        }
    }

    #[test]
    fn quick_check_accepts_healthy_and_retired_databases() {
        let d = tempfile::tempdir().unwrap();
        db(d.path(), "a.sqlite");
        assert!(plausible_without_scan(
            d.path(),
            &meta(&["a.sqlite", "retired.sqlite"])
        ));
    }

    #[test]
    fn quick_check_rejects_structural_damage() {
        let d = tempfile::tempdir().unwrap();
        let p = db(d.path(), "a.sqlite");
        let good = std::fs::read(&p).unwrap();
        let m = meta(&["a.sqlite"]);
        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        let mut stale_count = good.clone();
        stale_count[95] ^= 1;
        for (what, bytes) in [
            ("empty", Vec::new()),
            ("shorter than a header", good[..50].to_vec()),
            ("missing the last page", good[..good.len() - 4096].to_vec()),
            ("torn last page", good[..good.len() - 1].to_vec()),
            ("not a database", bad_magic),
            ("unreliable page count", stale_count),
        ] {
            std::fs::write(&p, bytes).unwrap();
            assert!(!plausible_without_scan(d.path(), &m), "{what}");
        }
        std::fs::write(&p, &good).unwrap();
        assert!(plausible_without_scan(d.path(), &m), "control");
        // A symlink is never followed.
        std::fs::rename(&p, d.path().join("real")).unwrap();
        std::os::unix::fs::symlink(d.path().join("real"), &p).unwrap();
        assert!(!plausible_without_scan(d.path(), &m), "symlink");
        // A database gone while its sidecar remains is a partial unlink.
        std::fs::remove_file(&p).unwrap();
        std::fs::write(d.path().join("a.sqlite-wal"), b"").unwrap();
        assert!(!plausible_without_scan(d.path(), &m), "partial unlink");
    }

    fn health(p: &Path, budget: Duration) -> &'static str {
        let deadline = Instant::now() + budget;
        match sqlite_health(p, Some(deadline), deadline) {
            SqliteHealth::Ok => "ok",
            SqliteHealth::Unfinished => "unfinished",
            SqliteHealth::TimedOut => "timeout",
            SqliteHealth::Damaged(_) => "damaged",
            SqliteHealth::Unknown => "unknown",
        }
    }

    fn indexed_db(dir: &Path) -> std::path::PathBuf {
        let p = dir.join("idx.sqlite");
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE t(a INTEGER, b INTEGER);
             CREATE INDEX i ON t(a);
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 5000)
             INSERT INTO t SELECT x, x + 100000 FROM n;",
        )
        .unwrap();
        p
    }

    /// The structural check runs first; only the index cross-check is
    /// cut off, and a cut-off integrity check keeps the data instead
    /// of replacing it. A deadline already gone before `quick_check`
    /// is a timeout, not a finished structural proof.
    #[test]
    fn integrity_check_out_of_budget_keeps_a_sound_database() {
        let d = tempfile::tempdir().unwrap();
        let p = indexed_db(d.path());
        assert_eq!(health(&p, Duration::from_secs(60)), "ok");
        let quick_done = sqlite_health_until(&p, None, Instant::now(), None);
        assert!(
            matches!(quick_done, SqliteHealth::Unfinished),
            "a finished quick_check with an expired integrity budget is kept"
        );
        assert_eq!(health(&p, Duration::ZERO), "timeout");
    }

    /// An index that disagrees with its table passes `quick_check` and
    /// is caught by `integrity_check` while the budget lasts; once the
    /// integrity budget is gone only the structural check has run.
    #[test]
    fn integrity_check_in_budget_rejects_an_index_that_disagrees_with_its_table() {
        let d = tempfile::tempdir().unwrap();
        let p = indexed_db(d.path());
        {
            let c = rusqlite::Connection::open(&p).unwrap();
            c.execute_batch(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET sql = 'CREATE INDEX i ON t(b)' WHERE name = 'i';",
            )
            .unwrap();
        }
        let c = rusqlite::Connection::open(&p).unwrap();
        let quick: String = c.query_row("PRAGMA quick_check", [], |r| r.get(0)).unwrap();
        assert_eq!(quick, "ok", "quick_check does not read index contents");
        drop(c);
        assert_eq!(health(&p, Duration::from_secs(60)), "damaged");
        let quick_only = sqlite_health_until(
            &p,
            Some(Instant::now() + Duration::from_secs(60)),
            Instant::now(),
            None,
        );
        assert!(matches!(quick_only, SqliteHealth::Unfinished));
    }

    /// Structural damage is found by `quick_check` within the budget,
    /// and without a scan budget even when no integrity time is left.
    #[test]
    fn quick_check_rejects_a_damaged_page_in_budget() {
        let d = tempfile::tempdir().unwrap();
        let p = indexed_db(d.path());
        let mut bytes = std::fs::read(&p).unwrap();
        let page = usize::from(u16::from_be_bytes([bytes[16], bytes[17]]));
        assert!(bytes.len() >= 4 * page, "several pages");
        bytes[2 * page..3 * page].fill(0xA5);
        std::fs::write(&p, bytes).unwrap();
        assert_eq!(health(&p, Duration::from_secs(60)), "damaged");
        assert!(matches!(
            sqlite_health(&p, None, Instant::now()),
            SqliteHealth::Damaged(_)
        ));
    }

    /// A deadline already gone before `quick_check` starts yields no
    /// structural verdict (the class must not launch on it).
    #[test]
    fn quick_check_out_of_budget_is_a_timeout() {
        let d = tempfile::tempdir().unwrap();
        let p = indexed_db(d.path());
        assert_eq!(health(&p, Duration::ZERO), "timeout");
        assert_eq!(health(&p, Duration::from_secs(60)), "ok");
    }

    /// The whole-file sha256 comparison is bounded: once the deadline
    /// passes it stops with a timeout instead of scanning a cold multi-GB
    /// file to the end.
    #[test]
    fn classify_local_times_out_the_sha_scan() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("payload.bin"), b"x").unwrap();
        let mut m = meta(&["payload.bin"]);
        m.files[0].sqlite = false;
        m.files[0].size = 1;
        let err =
            classify_local_until(d.path(), &m, Some(Instant::now()), Instant::now()).unwrap_err();
        assert!(
            matches!(err, DoSnapOp::LocalScanTimeout("sha256")),
            "{err:?}"
        );
        // With time left the same dir is classified as newer, not timed out.
        let far = Instant::now() + Duration::from_secs(60);
        let (state, unfinished) = classify_local_until(d.path(), &m, Some(far), far).unwrap();
        assert_eq!(state, LocalDirState::Newer(vec!["payload.bin".into()]));
        assert!(unfinished.is_empty());
        // No scan budget (the background probe): the same scan finishes.
        let (state, _) = classify_local(d.path(), &m, None).unwrap();
        assert_eq!(state, LocalDirState::Newer(vec!["payload.bin".into()]));
    }

    /// `quick_check` is bounded too: an expired deadline fails the
    /// classification instead of keeping or replacing the dir.
    #[test]
    fn classify_local_times_out_quick_check() {
        let d = tempfile::tempdir().unwrap();
        db(d.path(), "a.sqlite");
        let m = meta(&["a.sqlite"]);
        let err =
            classify_local_until(d.path(), &m, Some(Instant::now()), Instant::now()).unwrap_err();
        assert!(
            matches!(err, DoSnapOp::LocalScanTimeout("quick_check")),
            "{err:?}"
        );
        // Without a scan budget `quick_check` runs to the end; the expired
        // integrity budget only keeps the database on the quick check.
        let (_, unfinished) = classify_local_until(d.path(), &m, None, Instant::now()).unwrap();
        assert_eq!(unfinished, vec!["a.sqlite".to_string()]);
    }

    /// A DB large enough (over 10,000 pages) that `quick_check` calls
    /// its progress handler mid-scan.
    fn many_pages_db(dir: &Path) -> std::path::PathBuf {
        let p = dir.join("many.sqlite");
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "PRAGMA page_size=512;
             PRAGMA journal_mode=OFF;
             CREATE TABLE t(b BLOB);
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < 30000)
             INSERT INTO t SELECT zeroblob(400) FROM n;",
        )
        .unwrap();
        assert!(std::fs::metadata(&p).unwrap().len() > 8 * 1024 * 1024);
        p
    }

    /// The deadline is enforced while `quick_check` is scanning, not
    /// only before it starts.
    #[test]
    fn quick_check_mid_scan_deadline_interrupts() {
        let d = tempfile::tempdir().unwrap();
        let p = many_pages_db(d.path());
        let quick_deadline = Instant::now() + Duration::from_millis(2);
        let integrity_deadline = Instant::now() + Duration::from_secs(60);
        let h = sqlite_health_until(&p, Some(quick_deadline), integrity_deadline, None);
        assert!(
            matches!(h, SqliteHealth::TimedOut),
            "mid-scan deadline must interrupt quick_check"
        );
    }

    fn corrupt_index(p: &Path) {
        let c = rusqlite::Connection::open(p).unwrap();
        c.execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = 'CREATE INDEX i ON t(b)' WHERE name = 'i';",
        )
        .unwrap();
    }

    fn recheck_outcome(tenant: &str) -> std::collections::BTreeMap<&'static str, u64> {
        let mut out = std::collections::BTreeMap::new();
        let prefix = format!("of_host_do_restore_integrity_recheck_total{{");
        for line in crate::metrics::registry().render().lines() {
            if !line.starts_with(&prefix) || !line.contains(&format!("tenant=\"{tenant}\"")) {
                continue;
            }
            let Some(outcome) = line
                .split("outcome=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
            else {
                continue;
            };
            let value = line
                .rsplit(' ')
                .next()
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0) as u64;
            *out.entry(match outcome {
                "ok" => "ok",
                "damaged" => "damaged",
                "unknown" => "unknown",
                _ => continue,
            })
            .or_insert(0) += value;
        }
        out
    }

    /// #1355: the unrestricted check catches the index mismatch that the
    /// bounded restore check timed out on, and the background task
    /// records a damaged verdict for the class's tenant.
    #[test]
    fn background_recheck_flags_damaged_index_and_accepts_sound_database() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);

        let d = tempfile::tempdir().unwrap();
        let damaged = indexed_db(d.path());
        corrupt_index(&damaged);
        assert!(matches!(
            sqlite_integrity_recheck(&damaged),
            SqliteHealth::Damaged("integrity")
        ));

        let tenant = format!(
            "recheck-damaged-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let scope = PlacementScope {
            tenant: tenant.clone(),
            worker: "w".into(),
            class_key: "k".into(),
            class_dir: d.path().to_path_buf(),
        };
        spawn_recheck(&scope, &["idx.sqlite".to_string()]);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if recheck_outcome(&tenant)
                .get("damaged")
                .copied()
                .unwrap_or(0)
                == 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "background recheck did not report damage: {:?}",
                recheck_outcome(&tenant)
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let sound_dir = tempfile::tempdir().unwrap();
        let sound = indexed_db(sound_dir.path());
        assert!(matches!(sqlite_integrity_recheck(&sound), SqliteHealth::Ok));
        let tenant = format!(
            "recheck-ok-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let scope = PlacementScope {
            tenant: tenant.clone(),
            worker: "w".into(),
            class_key: "k".into(),
            class_dir: sound_dir.path().to_path_buf(),
        };
        spawn_recheck(&scope, &["idx.sqlite".to_string()]);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if recheck_outcome(&tenant).get("ok").copied().unwrap_or(0) == 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "background recheck did not report sound database: {:?}",
                recheck_outcome(&tenant)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A database that vanished (for example reclaimed after launch) is
    /// inconclusive, never reported as proven damage.
    #[test]
    fn background_recheck_missing_database_is_unknown() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = tempfile::tempdir().unwrap();
        let tenant = format!(
            "recheck-missing-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let scope = PlacementScope {
            tenant: tenant.clone(),
            worker: "w".into(),
            class_key: "k".into(),
            class_dir: d.path().to_path_buf(),
        };
        spawn_recheck(&scope, &["gone.sqlite".to_string()]);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if recheck_outcome(&tenant)
                .get("unknown")
                .copied()
                .unwrap_or(0)
                == 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "background recheck did not report unknown: {:?}",
                recheck_outcome(&tenant)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(recheck_outcome(&tenant).get("damaged"), None);
    }
}
