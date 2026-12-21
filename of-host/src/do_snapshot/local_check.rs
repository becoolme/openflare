//! Checks on the database files of a local class dir: the full
//! content scans, and the constant-time check that stands in for them
//! after a clean same-host switch (#1298).

use super::has_sqlite_sidecar;
use of_sql::do_snap::SnapshotMeta;
use std::path::Path;

pub(super) enum SqliteHealth {
    Ok,
    Damaged(&'static str),
    /// Could not be judged (busy, permissions, …) — never a reason
    /// to destroy data.
    Unknown,
}

pub(super) fn sqlite_health(p: &Path) -> SqliteHealth {
    use rusqlite::{ffi::ErrorCode, Connection, OpenFlags};
    fn classify(e: rusqlite::Error) -> SqliteHealth {
        match e.sqlite_error_code() {
            Some(ErrorCode::NotADatabase) | Some(ErrorCode::DatabaseCorrupt) => {
                SqliteHealth::Damaged("not-a-database")
            }
            _ => SqliteHealth::Unknown,
        }
    }
    let conn = match Connection::open_with_flags(
        p,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => return classify(e),
    };
    match conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)) {
        Ok(ok) if ok == "ok" => SqliteHealth::Ok,
        Ok(_) => SqliteHealth::Damaged("integrity"),
        Err(e) => classify(e),
    }
}

pub(super) fn sha256_hex(p: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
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
        assert_eq!(
            sha256_hex(&p).unwrap(),
            "6d1cf22d7cc09b085dfc25ee1a1f3ae0265804c607bc2074ad253bcc82fd81ee"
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
}
