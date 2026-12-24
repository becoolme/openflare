//! W4: shared cell-op execution journal — extracted from `wfops.rs` so
//! the D1 ops channel (`d1ops.rs`) gets identical persist-before-ack
//! semantics without a copy-pasted journal.
//!
//! Components:
//!  - [`CellOp`] / [`CellOpAck`]: the generic `of_cell_ops` wire types.
//!    `resourceKey` scopes resource-bound kinds (D1 carries the
//!    databaseId); it is absent/'' for worker-scoped kinds (WF_*).
//!  - [`SeenSet`]: in-memory pull dedup — ids are marked only after
//!    their ACK POSTed; a bounded BTreeMap, oldest evicted first.
//!  - [`ExecutedSet`]: the DURABLE outcome journal — `record` appends
//!    + `sync_data`s before returning, so a crash between execute and
//!    ack replays the stored outcome instead of re-executing. Periodic
//!    snapshot compaction bounds restart replay.

use serde::Deserialize;

/// RV-R58: result of decoding one `ops[]` page row-by-row. A row the
/// controller cannot decode must never stall the rest of the page (a
/// newer server adding a field/shape would otherwise freeze every op).
#[derive(Debug, Default)]
pub struct DecodedOps {
    pub ops: Vec<CellOp>,
    /// Rows that failed to decode (skipped; counted + logged).
    pub bad_rows: usize,
    /// Rows carrying unknown keys that still decoded (forward compat).
    pub unknown_field_rows: usize,
}

const CELL_OP_KNOWN_KEYS: [&str; 8] = [
    "id",
    "seq",
    "kind",
    "workerId",
    "resourceKey",
    "payload",
    "expiresAt",
    "tenantId",
];

/// Decode a page of raw rows one at a time (RV-R58). Unknown keys are
/// accepted and counted; a malformed row is skipped (counted, logged
/// with its id when present) and the other rows still execute.
pub fn decode_ops_page(rows: Vec<serde_json::Value>) -> DecodedOps {
    let mut out = DecodedOps::default();
    for row in rows {
        if let Some(obj) = row.as_object() {
            if obj
                .keys()
                .any(|k| !CELL_OP_KNOWN_KEYS.contains(&k.as_str()))
            {
                out.unknown_field_rows += 1;
                tracing::debug!("cell-ops row carries unknown fields — accepted");
            }
        }
        let id = row
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.chars().take(64).collect::<String>());
        match serde_json::from_value::<CellOp>(row) {
            Ok(op) => out.ops.push(op),
            Err(e) => {
                out.bad_rows += 1;
                tracing::warn!(op_id = ?id, error = %e, "cell-ops row undecodable — skipped");
            }
        }
    }
    out
}

/// One op row from `GET /of/cell-ops`. RV-R58: unknown fields are
/// ACCEPTED (counted by [`decode_ops_page`]) so a newer control plane
/// cannot stall an older cell; forward-compat kinds arrive as strings.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellOp {
    pub id: String,
    pub seq: i64,
    pub kind: String,
    pub worker_id: String,
    /// W4: resource scope — '' for worker-scoped kinds; the D1
    /// databaseId / queueId for resource-bound kinds.
    #[serde(default)]
    pub resource_key: String,
    pub payload: serde_json::Value,
    /// Control-plane-attested tenant for resource-bound quota accounting.
    /// Optional on the wire so older planes keep decoding; operations that
    /// need it for isolation validate presence themselves.
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CellOpAck {
    pub seq: i64,
    pub status: &'static str,
    /// Kind-shaped result payload (validated server-side). Absent is the
    /// ONLY accepted "no result" wire form — `serde_json` would emit
    /// `null`, which the strict control-plane schema rejects (RV-R68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// D1 session bookmark minted by the data plane. This is
    /// kind-specific transport metadata, so every non-D1 ack omits it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bookmark: Option<String>,
    /// Bounded free-text error for FAILED/EXPIRED — omitted, never null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CellOpAck {
    /// Construct an ack for an op kind that never carries a D1 session
    /// bookmark or other kind-specific top-level metadata.
    pub fn without_bookmark(
        seq: i64,
        status: &'static str,
        result: Option<serde_json::Value>,
        error: Option<String>,
    ) -> Self {
        Self {
            seq,
            status,
            result,
            bookmark: None,
            error,
        }
    }
}

/// Bounded set of op ids already ACKed — the pull endpoint returns ALL
/// pending ops (SERIAL order ≠ commit order), so re-delivery of
/// in-flight or un-acked ops is expected. Ids are the durable dedup
/// key; the set is capped and evicts arbitrary-oldest — the persisted
/// `ExecutedSet` journal is the real safety net.
pub const SEEN_CAP: usize = 4096;
pub type SeenSet = std::collections::BTreeMap<String, ()>;

/// Split `acks` into contiguous ranges whose serialized size stays
/// within `budget` (each ack counted with its trailing comma, so the
/// comma-separated joined form fits too — callers subtract their own
/// envelope overhead from their body cap). A single ack larger than
/// `budget` is always its own batch: it cannot be split across POSTs,
/// and every executor caps its results well below the ack caps its
/// channel posts under.
pub fn ack_batches<T: serde::Serialize>(acks: &[T], budget: usize) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut used = 0usize;
    for (i, a) in acks.iter().enumerate() {
        let sz = serde_json::to_vec(a).map(|v| v.len()).unwrap_or(budget) + 1;
        if i > start && used.saturating_add(sz) > budget {
            out.push(start..i);
            start = i;
            used = 0;
        }
        used = used.saturating_add(sz);
    }
    if start < acks.len() {
        out.push(start..acks.len());
    }
    out
}

/// Persisted executed-op set (W3-r2/W3-r3, extracted W4).
///
/// Per-op durability: `record` appends `(op_id, outcome)` to
/// `<path>.journal` and `sync_data`s — after `record` returns, a crash
/// anywhere before/inside the ack POST replays the stored outcome; the
/// engine call is never repeated.
///
/// Bounds: [`EXECUTED_CAP`] entries max, [`EXECUTED_TTL_SECS`] TTL —
/// eviction prefers expired records, then oldest by timestamp. The
/// snapshot is atomic (tmp+rename, 0600); a corrupt file degrades to an
/// empty set (fail-safe: re-execution is the documented fallback).
pub const EXECUTED_CAP: usize = 8192;
pub const EXECUTED_TTL_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExecutedRecord {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Optional kind-specific metadata that must survive crash replay
    /// byte-for-byte (currently the D1 session bookmark).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bookmark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// epoch seconds — drives TTL eviction.
    pub at: i64,
}

#[derive(Default)]
pub struct ExecutedSet {
    path: Option<std::path::PathBuf>,
    journal_path: Option<std::path::PathBuf>,
    journal: Option<std::fs::File>,
    pub(crate) map: std::collections::BTreeMap<String, ExecutedRecord>,
    dirty: bool,
    appends_since_compact: usize,
    /// Bytes known-good in the journal file (issue #898): appended
    /// lines counted only once their write+sync succeeded. A failed
    /// append is rolled back to this length before anything else is
    /// written, so a torn fragment can never corrupt the next record.
    journal_len: u64,
}

/// Snapshot compaction cadence: the journal is the durability record,
/// the snapshot only bounds restart-replay time.
const JOURNAL_COMPACT_EVERY: usize = 256;

/// Roll a journal handle back to `len` bytes and sync (issue #898).
/// The handle is in append mode, so after the truncation the next
/// write lands exactly at `len` regardless of the seek position.
/// Returns false when the rollback itself failed.
fn truncate_journal_to(j: &mut std::fs::File, len: u64) -> bool {
    use std::io::{Seek, SeekFrom};
    j.set_len(len)
        .and_then(|_| j.seek(SeekFrom::Start(len)))
        .and_then(|_| j.sync_data())
        .is_ok()
}

impl ExecutedSet {
    /// In-memory set (cells without a state dir — delivery degrades to
    /// the documented at-least-once fallback, still correct).
    pub fn memory() -> Self {
        Self::default()
    }

    /// Load from `path` — expires TTL-stale records on read; malformed
    /// or absent files start empty. The per-op journal at
    /// `<path>.journal` replays after the snapshot — a torn line
    /// (crash mid-append, or a fragment a failed append left behind)
    /// is SKIPPED and replay continues with later records (issue
    /// #898): appends after a torn fragment are fsynced outcomes the
    /// journal exists to protect, never collateral of one bad line.
    pub fn load(path: std::path::PathBuf) -> Self {
        let journal_path = path.with_extension("journal");
        let mut set = Self {
            path: Some(path),
            journal_path: Some(journal_path.clone()),
            ..Default::default()
        };
        let now = now_secs();
        if let Some(p) = &set.path {
            if let Ok(text) = std::fs::read_to_string(p) {
                if let Ok(map) = serde_json::from_str::<
                    std::collections::BTreeMap<String, ExecutedRecord>,
                >(&text)
                {
                    set.map = map
                        .into_iter()
                        .filter(|(_, r)| now - r.at < EXECUTED_TTL_SECS)
                        .collect();
                } else {
                    tracing::warn!("cell-ops executed-set file corrupt — starting empty");
                }
            }
        }
        // Journal replay — append-order, later records overwrite.
        // Corrupt lines are skipped, not fatal (issue #898): stopping
        // at the first bad line would discard every later fsynced
        // outcome behind one torn append.
        let mut skipped = 0usize;
        if let Ok(text) = std::fs::read_to_string(&journal_path) {
            for line in text.lines() {
                match serde_json::from_str::<(String, ExecutedRecord)>(line) {
                    Ok((id, rec)) if now - rec.at < EXECUTED_TTL_SECS => {
                        set.map.insert(id, rec);
                    }
                    Ok(_) => {}
                    Err(_) => skipped += 1,
                }
            }
            if skipped > 0 {
                tracing::warn!(skipped, "cell-ops journal replay skipped corrupt lines");
            }
        }
        if let Some(jp) = &set.journal_path {
            match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(jp)
            {
                Ok(f) => {
                    set.journal_len = f.metadata().map(|m| m.len()).unwrap_or(set.journal_len);
                    set.journal = Some(f);
                }
                Err(e) => tracing::warn!(%e, "cell-ops journal open failed — in-memory only"),
            }
        }
        set.prune();
        set
    }

    /// The stored terminal outcome for `op_id`, if still retained.
    pub fn get(&self, op_id: &str) -> Option<&ExecutedRecord> {
        self.map
            .get(op_id)
            .filter(|r| now_secs() - r.at < EXECUTED_TTL_SECS)
    }

    /// Stage an outcome AND persist it before returning: appended to
    /// the journal + `sync_data` — after `record` returns the outcome
    /// survives a crash. Failure degrades to in-memory (at-least-once),
    /// never a silent drop.
    pub fn record(&mut self, op_id: &str, ack: &CellOpAck) {
        let rec = ExecutedRecord {
            status: ack.status.to_string(),
            result: ack.result.clone(),
            bookmark: ack.bookmark.clone(),
            error: ack.error.clone(),
            at: now_secs(),
        };
        let mut poisoned = false;
        if let Some(j) = &mut self.journal {
            let dur = (op_id.to_string(), &rec);
            let line = serde_json::to_string(&dur).map(|l| l + "\n");
            let flushed = match &line {
                Ok(l) => std::io::Write::write_all(j, l.as_bytes())
                    .and_then(|_| j.sync_data())
                    .is_ok(),
                Err(_) => false,
            };
            if flushed {
                if let Ok(l) = &line {
                    self.journal_len = self.journal_len.saturating_add(l.len() as u64);
                }
                self.appends_since_compact += 1;
            } else {
                // Issue #898: a failed append may have written a torn
                // fragment (partial line, no newline) that would
                // corrupt the NEXT record's line too. Roll the file
                // back to the pre-append length before anything else
                // is written; if even that fails, poison the handle
                // (no further appends) and force a snapshot below so
                // the in-memory record is still durable somewhere.
                tracing::warn!("cell-ops journal append failed — rolling back torn append");
                if !truncate_journal_to(j, self.journal_len) {
                    poisoned = true;
                }
            }
        }
        if poisoned {
            self.journal = None;
        }
        self.map.insert(op_id.to_string(), rec);
        self.dirty = true;
        self.prune();
        if poisoned {
            // The snapshot now carries every in-memory outcome,
            // including this one; the torn journal tail is skipped
            // line-wise on replay.
            self.persist();
        } else if self.appends_since_compact >= JOURNAL_COMPACT_EVERY {
            self.persist();
        }
    }

    /// Snapshot compaction: atomic write of the full map (tmp +
    /// `sync_all` + rename + dir fsync, 0600), then journal truncate.
    pub fn persist(&mut self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        if !self.dirty {
            return;
        }
        let bytes = match serde_json::to_vec(&self.map) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(%e, "cell-ops executed-set encode failed");
                return;
            }
        };
        let tmp = path.with_extension("json.tmp");
        #[cfg(unix)]
        let write_ok = {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .and_then(|mut f| {
                    f.write_all(&bytes)?;
                    f.sync_all()
                })
                .is_ok()
        };
        #[cfg(not(unix))]
        let write_ok = std::fs::write(&tmp, &bytes).is_ok();
        if write_ok {
            match std::fs::rename(&tmp, &path) {
                Ok(()) => {
                    self.dirty = false;
                    self.appends_since_compact = 0;
                    if let Some(dir) = path.parent() {
                        if let Ok(d) = std::fs::File::open(dir) {
                            let _ = d.sync_all();
                        }
                    }
                    if let Some(j) = &mut self.journal {
                        if truncate_journal_to(j, 0) {
                            self.journal_len = 0;
                        } else {
                            tracing::warn!(
                                "cell-ops journal truncate failed — replay overhead only"
                            );
                        }
                    }
                }
                Err(e) => tracing::warn!(%e, "cell-ops executed-set rename failed"),
            }
        } else {
            tracing::warn!("cell-ops executed-set write failed — at-least-once applies");
        }
    }

    fn prune(&mut self) {
        let now = now_secs();
        self.map.retain(|_, r| now - r.at < EXECUTED_TTL_SECS);
        while self.map.len() > EXECUTED_CAP {
            let Some((oldest, _)) = self
                .map
                .iter()
                .min_by_key(|(_, r)| r.at)
                .map(|(k, r)| (k.clone(), r.at))
            else {
                break;
            };
            self.map.remove(&oldest);
        }
    }
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_op_parses_resource_key_and_absent_default() {
        let with = r#"{"id":"o1","seq":1,"kind":"EXECUTE","workerId":"w1","resourceKey":"abcdefghijklmnopqrstuvwxyz","payload":{},"expiresAt":1700000000,"tenantId":"tenant-a"}"#;
        let op: CellOp = serde_json::from_str(with).unwrap();
        assert_eq!(op.resource_key, "abcdefghijklmnopqrstuvwxyz");
        assert_eq!(op.tenant_id.as_deref(), Some("tenant-a"));
        let without = r#"{"id":"o2","seq":2,"kind":"WF_GET","workerId":"w1","payload":{}}"#;
        let op: CellOp = serde_json::from_str(without).unwrap();
        assert_eq!(op.resource_key, "");
        // RV-R58 (intentional semantic change): unknown fields are accepted.
        let extra = r#"{"id":"o3","seq":3,"kind":"WF_GET","workerId":"w1","payload":{},"extra":1}"#;
        assert!(serde_json::from_str::<CellOp>(extra).is_ok());
    }

    #[test]
    fn decode_ops_page_counts_unknown_and_isolates_bad_rows() {
        let rows = vec![
            serde_json::json!({"id":"a","seq":1,"kind":"WF_GET","workerId":"w","payload":{},"newField":true}),
            serde_json::json!({"id":"bad","seq":"not-a-number","kind":"WF_GET","workerId":"w","payload":{}}),
            serde_json::json!({"nope":1}),
            serde_json::json!({"id":"b","seq":2,"kind":"WF_GET","workerId":"w","payload":{}}),
        ];
        let d = decode_ops_page(rows);
        assert_eq!(d.ops.len(), 2);
        assert_eq!(d.ops[0].id, "a");
        assert_eq!(d.ops[1].id, "b");
        assert_eq!(d.bad_rows, 2);
        assert_eq!(d.unknown_field_rows, 2);
    }

    #[test]
    fn record_persists_before_return_and_replays_after_drop() {
        let dir = std::env::temp_dir().join(format!("execset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("executed.json");
        let mut set = ExecutedSet::load(path.clone());
        let ack = CellOpAck {
            bookmark: Some("0000000000000001-000000000000002a-0123456789abcdef".into()),
            seq: 7,
            status: "DONE",
            result: Some(serde_json::json!({"ok": true})),
            error: None,
        };
        set.record("op-1", &ack);
        drop(set); // simulate crash — no explicit persist needed
        let reloaded = ExecutedSet::load(path.clone());
        let rec = reloaded.get("op-1").expect("journaled record replays");
        assert_eq!(rec.status, "DONE");
        assert_eq!(rec.bookmark, ack.bookmark);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn journal_line(id: &str) -> String {
        serde_json::to_string(&(
            id.to_string(),
            ExecutedRecord {
                status: "DONE".into(),
                result: None,
                bookmark: None,
                error: None,
                at: now_secs(),
            },
        ))
        .unwrap()
    }

    #[test]
    fn corrupt_journal_line_does_not_discard_later_records() {
        // Issue #898: replay used to break at the first undecodable
        // line, discarding every later fsynced outcome behind one
        // torn append. Records after the corrupt line must survive.
        let dir = std::env::temp_dir().join(format!("execset-torn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("executed.json");
        let journal = path.with_extension("journal");
        let mut content = journal_line("op-before");
        content.push('\n');
        content.push_str("{\"op-torn\":{\"status\":\"DO"); // torn fragment
        content.push('\n');
        content.push_str(&journal_line("op-after"));
        content.push('\n');
        std::fs::write(&journal, content).unwrap();
        let set = ExecutedSet::load(path.clone());
        assert!(set.get("op-before").is_some(), "record before corruption");
        assert!(
            set.get("op-after").is_some(),
            "record after corruption must replay"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_append_rollback_restores_journal_to_pre_append_length() {
        // Issue #898: a failed append leaves a partial fragment; the
        // rollback truncates it away so the next record's line is
        // not corrupted by merging with the fragment.
        let dir = std::env::temp_dir().join(format!("execset-rollback-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("executed.json");
        let journal_path = path.with_extension("journal");
        let mut set = ExecutedSet::load(path.clone());
        let ack = CellOpAck {
            bookmark: None,
            seq: 1,
            status: "DONE",
            result: None,
            error: None,
        };
        set.record("op-1", &ack);
        let good_len = set.journal_len;
        assert!(good_len > 0);
        // Simulate the torn fragment a failed write_all left behind.
        {
            use std::io::Write;
            let mut j = set.journal.as_ref().unwrap();
            j.write_all(b"{\"op-2\":{\"sta").unwrap();
        }
        let j = set.journal.as_mut().unwrap();
        assert!(truncate_journal_to(j, good_len));
        drop(set);
        let reloaded = ExecutedSet::load(path.clone());
        assert!(reloaded.get("op-1").is_some());
        assert!(reloaded.get("op-2").is_none());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = journal_path;
    }

    #[test]
    fn failed_append_poisons_handle_and_forces_snapshot() {
        // Issue #898: when even the rollback truncate fails (here a
        // read-only journal handle stands in for EIO/ENOSPC), record()
        // must poison the handle — no later append may land after a
        // torn fragment — and force a snapshot so the outcome is
        // still durable somewhere.
        let dir = std::env::temp_dir().join(format!("execset-poison-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("executed.json");
        let journal_path = path.with_extension("journal");
        std::fs::write(&journal_path, b"").unwrap();
        let mut set = ExecutedSet::load(path.clone());
        // Read-only handle: write_all and set_len both fail.
        set.journal = Some(std::fs::File::open(&journal_path).unwrap());
        let ack = CellOpAck {
            bookmark: None,
            seq: 3,
            status: "DONE",
            result: Some(serde_json::json!({"ok": true})),
            error: None,
        };
        set.record("op-poison", &ack);
        assert!(
            set.journal.is_none(),
            "handle poisoned after rollback failure"
        );
        assert!(set.get("op-poison").is_some(), "outcome kept in memory");
        drop(set);
        let reloaded = ExecutedSet::load(path.clone());
        let rec = reloaded
            .get("op-poison")
            .expect("forced snapshot carries the outcome");
        assert_eq!(rec.status, "DONE");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Bounded truncation in **UTF-16 code units** — the shared metric the
/// control plane uses (`zod .max()` counts JS string length, i.e. UTF-16
/// units). Iterates `char`s so a surrogate pair is never split; the
/// returned prefix is always valid UTF-8 (RV-R68).
pub fn truncate_utf16(s: &str, max_units: usize) -> (String, bool) {
    let mut units = 0usize;
    for (i, c) in s.char_indices() {
        units += c.len_utf16();
        if units > max_units {
            return (s[..i].to_string(), true);
        }
    }
    (s.to_string(), false)
}
