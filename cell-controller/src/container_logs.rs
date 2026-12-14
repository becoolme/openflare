//! Standalone containers — log shipping.
//!
//! `of-container-runner` (which owns the Docker socket) spools each
//! instance's stdout/stderr into `<standalone.dir>/logs/<instance>.ndjson`
//! (one previous generation kept as `.ndjson.1`). Every line is a
//! [`LogRecord`] with worker id `ctr:<containerId>`, a per-instance
//! contiguous `seq`, and a boot id that pairs the instance name with the
//! Docker container id. This shipper tails those spools and pushes new
//! records through the same plane endpoint that [`LogSink`] Workers use,
//! so the plane's `(cell, worker, boot, seq)` dedupe makes any re-push
//! (controller restart, retry) idempotent without confusing a later
//! container that reuses the same instance name for the one that wrote the
//! older rows. Spool lines written before boot ids existed fall back to the
//! instance name, their historical boot id.
//!
//! Contract:
//! - **Observational**: never touches the desired/ack channel.
//! - **Ordered, no silent holes**: records for one boot ship in `seq`
//!   order. A hole (spool rotated between the two reads of one pass) is
//!   re-read once before it is accepted as real (rotated away while the
//!   controller was down).
//! - **Bounded**: batches of at most [`MAX_BATCH_RECORDS`] records and
//!   [`MAX_BATCH_BYTES`] of message text; spool files over
//!   [`MAX_SPOOL_BYTES`] are skipped; an unchanged spool is not re-read.
//! - **Fail soft**: a failed push backs off exponentially (cap
//!   [`BACKOFF_MAX`]) and retries from the last acknowledged `seq`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::logs::{DropCounters, LogRecord, LogSink, PushBatch};

pub const LOGS_DIR: &str = "logs";
pub const SPOOL_SUFFIX: &str = ".ndjson";
pub const ROTATED_SUFFIX: &str = ".ndjson.1";
/// Pod id on every push (the plane stores it; standalone has no pod).
pub const POD_ID: &str = "standalone";
pub const MAX_BATCH_RECORDS: usize = 500;
/// Message bytes per batch, well under the 2 MiB push body cap.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
pub const MAX_SPOOL_BYTES: u64 = 4 * 1024 * 1024;
pub const BACKOFF_BASE: Duration = Duration::from_secs(5);
pub const BACKOFF_MAX: Duration = Duration::from_secs(120);

#[derive(Default)]
struct InstanceCursor {
    /// Highest acknowledged sequence per boot id. These streams share one
    /// spool file name but have independent `(boot, seq)` identities in the
    /// plane, so one boot's high-water mark must never hide another boot's
    /// restarted sequence.
    acked: BTreeMap<String, u64>,
    /// Spool file identity when everything in it was acknowledged. Size
    /// alone is not enough: a recreated instance may replace a deleted spool
    /// with a new file of exactly the same length.
    shipped_fingerprint: Option<SpoolFingerprint>,
    /// Consecutive push failures for THIS instance. Backoff is
    /// per-instance so one poison instance cannot starve every later
    /// instance behind a single global backoff.
    failures: u32,
    /// Earliest instant this instance may be retried after a failure.
    not_before: Option<Instant>,
}

#[derive(Debug)]
struct PendingRecord {
    boot_id: String,
    record: LogRecord,
}

/// A spool line is the plane record plus collection-local metadata. The
/// runner stamps `bootId` on every new line; pre-upgrade lines do not have
/// it and keep their historical implicit boot id (the instance name).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpoolLine {
    #[serde(flatten)]
    record: LogRecord,
    #[serde(default)]
    boot_id: Option<String>,
}

/// Outcome of one tick (counts only, never tenant text).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub shipped: usize,
    pub failed: bool,
    pub backing_off: bool,
}

pub struct ContainerLogShipper<K: LogSink> {
    dir: PathBuf,
    sink: K,
    cursors: BTreeMap<String, InstanceCursor>,
}

impl<K: LogSink> ContainerLogShipper<K> {
    pub fn new(standalone_dir: &Path, sink: K) -> Self {
        Self {
            dir: standalone_dir.join(LOGS_DIR),
            sink,
            cursors: BTreeMap::new(),
        }
    }

    pub async fn tick(&mut self, now: Instant) -> TickReport {
        let mut report = TickReport::default();
        let instances = match list_instances(&self.dir) {
            Ok(instances) => instances,
            Err(error) => {
                tracing::debug!(%error, "standalone logs spool unavailable");
                return report;
            }
        };
        self.cursors.retain(|name, _| instances.contains(name));
        for instance in instances {
            // Per-instance backoff: a failing instance is skipped
            // until its own retry instant, but later instances are
            // still attempted this tick. The old global backoff let
            // one poison instance block all shipping until its spool
            // rotated away (losing blocked instances' older records).
            if self
                .cursors
                .get(&instance)
                .and_then(|cursor| cursor.not_before)
                .is_some_and(|at| now < at)
            {
                report.backing_off = true;
                continue;
            }
            match self.ship_instance(&instance).await {
                Ok(shipped) => {
                    report.shipped += shipped;
                    if let Some(cursor) = self.cursors.get_mut(&instance) {
                        cursor.failures = 0;
                        cursor.not_before = None;
                    }
                }
                Err(error) => {
                    tracing::warn!(instance = %instance, %error, "standalone logs push failed");
                    let cursor = self.cursors.entry(instance.clone()).or_default();
                    cursor.failures = cursor.failures.saturating_add(1);
                    let factor = 1u32 << cursor.failures.min(8).saturating_sub(1);
                    cursor.not_before = Some(now + (BACKOFF_BASE * factor).min(BACKOFF_MAX));
                    report.failed = true;
                    // Continue with the remaining instances: their
                    // pushes are independent and their spools rotate.
                }
            }
        }
        report
    }

    async fn ship_instance(&mut self, instance: &str) -> Result<usize, String> {
        let fingerprint = spool_fingerprint(&self.dir, instance);
        {
            let cursor = self.cursors.entry(instance.to_string()).or_default();
            if cursor.shipped_fingerprint == Some(fingerprint) {
                return Ok(0);
            }
        }
        let records = read_pending(&self.dir, instance)?;
        let present: BTreeSet<String> = records
            .iter()
            .map(|record| record.boot_id.clone())
            .collect();
        let acked = {
            let cursor = self.cursors.entry(instance.to_string()).or_default();
            // Boot state is only useful while the spool still contains that
            // boot's records. Once both rotations have dropped them there is
            // nothing left to redeliver, and retaining ids would make cursor
            // memory proportional to instance-create count instead of spool
            // size.
            cursor.acked.retain(|boot, _| present.contains(boot));
            cursor.acked.clone()
        };
        let mut records = pending_after_ack(records, &acked);
        if has_hole(&records, &acked) {
            // A hole: most likely the runner rotated between our two reads.
            records = pending_after_ack(read_pending(&self.dir, instance)?, &acked);
        }
        let mut shipped = 0;
        let mut start = 0;
        let dropped = DropCounters::default();
        while start < records.len() {
            let boot_id = records[start].boot_id.clone();
            let mut end = start;
            let mut bytes = 0;
            while end < records.len()
                && records[end].boot_id == boot_id
                && end - start < MAX_BATCH_RECORDS
                && (end == start || bytes + records[end].record.message.len() <= MAX_BATCH_BYTES)
            {
                bytes += records[end].record.message.len();
                end += 1;
            }
            // The plane batch carries one boot id for the whole slice. Clone
            // at most one bounded batch here rather than mixing generations
            // or changing the shared worker-log wire type.
            let batch: Vec<LogRecord> = records[start..end]
                .iter()
                .map(|pending| pending.record.clone())
                .collect();
            self.sink
                .push(&PushBatch {
                    pod_id: POD_ID,
                    boot_id: &boot_id,
                    records: &batch,
                    dropped: &dropped,
                })
                .await?;
            let cursor = self.cursors.entry(instance.to_string()).or_default();
            if let Some(last) = batch.last() {
                let ack = cursor.acked.entry(boot_id.clone()).or_insert(0);
                *ack = (*ack).max(last.seq);
            }
            shipped += batch.len();
            start = end;
        }
        let cursor = self.cursors.entry(instance.to_string()).or_default();
        cursor.shipped_fingerprint = Some(fingerprint);
        Ok(shipped)
    }
}

/// Runner instance names (`ofc-…`, lowercase alnum and `-`).
pub fn valid_instance_name(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with("ofc-")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn list_instances(dir: &Path) -> std::io::Result<BTreeSet<String>> {
    let mut instances = BTreeSet::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(instance) = name
            .strip_suffix(ROTATED_SUFFIX)
            .or_else(|| name.strip_suffix(SPOOL_SUFFIX))
        else {
            continue;
        };
        if valid_instance_name(instance) {
            instances.insert(instance.to_string());
        }
    }
    Ok(instances)
}

type FileFingerprint = (u64, u64, i64);
type SpoolFingerprint = (FileFingerprint, FileFingerprint);

fn spool_fingerprint(dir: &Path, instance: &str) -> SpoolFingerprint {
    let fingerprint = |suffix: &str| {
        std::fs::symlink_metadata(dir.join(format!("{instance}{suffix}")))
            .map(|meta| (meta.ino(), meta.len(), meta.mtime_nsec()))
            .unwrap_or((0, 0, 0))
    };
    (fingerprint(ROTATED_SUFFIX), fingerprint(SPOOL_SUFFIX))
}

/// Every complete record from both spool generations, grouped by boot and
/// ordered by sequence inside it. Exact duplicate `(boot, seq)` lines (a
/// rotation boundary) collapse; the same sequence under different boots does
/// not, because those are independent identities in the plane.
fn read_pending(dir: &Path, instance: &str) -> Result<Vec<PendingRecord>, String> {
    let mut by_key = BTreeMap::new();
    for suffix in [ROTATED_SUFFIX, SPOOL_SUFFIX] {
        let path = dir.join(format!("{instance}{suffix}"));
        let Some(bytes) = read_spool(&path)? else {
            continue;
        };
        // Only newline-terminated lines: the runner may be mid-append.
        let complete = match bytes.iter().rposition(|b| *b == b'\n') {
            Some(end) => &bytes[..end],
            None => continue,
        };
        for line in complete.split(|b| *b == b'\n') {
            let Ok(line) = serde_json::from_slice::<SpoolLine>(line) else {
                continue;
            };
            let boot_id = match line.boot_id {
                Some(boot_id) if valid_boot_id(&boot_id) => boot_id,
                // Corrupt local metadata must not be allowed to overwrite a
                // boot id, but the historical missing field means the
                // instance name.
                Some(_) => continue,
                None => instance.to_string(),
            };
            let seq = line.record.seq;
            by_key.insert(
                (boot_id.clone(), seq),
                PendingRecord {
                    boot_id,
                    record: line.record,
                },
            );
        }
    }
    Ok(by_key.into_values().collect())
}

fn valid_boot_id(boot_id: &str) -> bool {
    !boot_id.is_empty()
        && boot_id.len() <= 128
        && boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn pending_after_ack(
    records: Vec<PendingRecord>,
    acked: &BTreeMap<String, u64>,
) -> Vec<PendingRecord> {
    records
        .into_iter()
        .filter(|record| {
            record.record.seq > acked.get(&record.boot_id).copied().unwrap_or(0)
        })
        .collect()
}

/// The first pending record of a boot must continue that boot's acknowledged
/// sequence. Anything larger is a hole candidate and gets one re-read.
fn has_hole(records: &[PendingRecord], acked: &BTreeMap<String, u64>) -> bool {
    let mut seen = BTreeSet::new();
    for record in records {
        if !seen.insert(record.boot_id.as_str()) {
            continue;
        }
        let ack = acked.get(&record.boot_id).copied().unwrap_or(0);
        if ack > 0 && record.record.seq > ack + 1 {
            return true;
        }
    }
    false
}

fn read_spool(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("spool stat: {error}")),
    };
    if !meta.file_type().is_file() || meta.len() > MAX_SPOOL_BYTES {
        return Ok(None);
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        // Rotated or removed since the stat.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("spool open: {error}")),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SPOOL_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("spool read: {error}"))?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    /// (boot id, seqs) per push.
    type Pushes = Arc<Mutex<Vec<(String, Vec<u64>)>>>;

    #[derive(Clone, Default)]
    struct Sink {
        pushes: Pushes,
        fail: Arc<Mutex<bool>>,
        /// Boots whose pushes fail individually (poison instance).
        fail_boots: Arc<Mutex<std::collections::BTreeSet<String>>>,
        /// Every attempted boot id, including failures.
        attempts: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl LogSink for Sink {
        async fn push(&self, batch: &PushBatch<'_>) -> Result<crate::logs::PushAck, String> {
            self.attempts
                .lock()
                .unwrap()
                .push(batch.boot_id.to_string());
            if *self.fail.lock().unwrap() || self.fail_boots.lock().unwrap().contains(batch.boot_id)
            {
                return Err("down".into());
            }
            assert_eq!(batch.pod_id, POD_ID);
            self.pushes.lock().unwrap().push((
                batch.boot_id.to_string(),
                batch.records.iter().map(|record| record.seq).collect(),
            ));
            Ok(crate::logs::PushAck::default())
        }
    }

    /// Minimal model of the plane log store: rows persist across shipper
    /// restarts and `on conflict (boot_id, seq) do nothing` applies.
    #[derive(Clone, Default)]
    struct PlaneSink {
        stored: Arc<Mutex<BTreeMap<(String, u64), String>>>,
    }

    #[async_trait]
    impl LogSink for PlaneSink {
        async fn push(&self, batch: &PushBatch<'_>) -> Result<crate::logs::PushAck, String> {
            assert_eq!(batch.pod_id, POD_ID);
            let mut stored = self.stored.lock().unwrap();
            for record in batch.records {
                stored
                    .entry((batch.boot_id.to_string(), record.seq))
                    .or_insert_with(|| record.message.clone());
            }
            Ok(crate::logs::PushAck::default())
        }
    }

    fn line(seq: u64, message: &str) -> String {
        format!(
            "{{\"seq\":{seq},\"workerId\":\"ctr:c1\",\"tsMs\":{seq},\"tsNs\":{seq}000000,\
             \"level\":\"info\",\"kind\":\"stdout\",\"message\":\"{message}\",\"truncated\":false}}\n"
        )
    }

    fn line_with_boot(seq: u64, message: &str, boot_id: &str) -> String {
        format!(
            "{{\"seq\":{seq},\"workerId\":\"ctr:c1\",\"bootId\":\"{boot_id}\",\"tsMs\":{seq},\"tsNs\":{seq}000000,\
             \"level\":\"info\",\"kind\":\"stdout\",\"message\":\"{message}\",\"truncated\":false}}\n"
        )
    }

    fn boot(name: &str, fill: char) -> String {
        format!("{}-{}", name, fill.to_string().repeat(64))
    }

    fn write(dir: &Path, file: &str, seqs: std::ops::RangeInclusive<u64>) {
        let body: String = seqs.map(|seq| line(seq, "m")).collect();
        std::fs::write(dir.join(file), body).unwrap();
    }

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join(LOGS_DIR);
        std::fs::create_dir(&logs).unwrap();
        (root, logs)
    }

    #[tokio::test]
    async fn ships_new_records_once_in_order() {
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        write(&logs, &format!("{name}{ROTATED_SUFFIX}"), 1..=3);
        write(&logs, &format!("{name}{SPOOL_SUFFIX}"), 4..=5);
        std::fs::write(logs.join("ignored.ndjson"), line(1, "x")).unwrap();
        let sink = Sink::default();
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        let report = shipper.tick(Instant::now()).await;
        assert_eq!(report.shipped, 5);
        assert_eq!(
            *sink.pushes.lock().unwrap(),
            vec![(name.to_string(), vec![1, 2, 3, 4, 5])]
        );
        // Unchanged spool: nothing re-read or re-pushed.
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 0);
        // A partial trailing line waits for its newline.
        let spool = logs.join(format!("{name}{SPOOL_SUFFIX}"));
        let mut body = std::fs::read_to_string(&spool).unwrap();
        body.push_str(&line(6, "m"));
        body.push_str("{\"seq\":7");
        std::fs::write(&spool, body).unwrap();
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 1);
        assert_eq!(sink.pushes.lock().unwrap().last().unwrap().1, vec![6]);
    }

    #[tokio::test]
    async fn batches_are_bounded() {
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        write(&logs, &format!("{name}{SPOOL_SUFFIX}"), 1..=1200);
        let sink = Sink::default();
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 1200);
        let sizes: Vec<usize> = sink
            .pushes
            .lock()
            .unwrap()
            .iter()
            .map(|p| p.1.len())
            .collect();
        assert_eq!(sizes, [500, 500, 200]);
    }

    #[tokio::test]
    async fn failure_backs_off_and_resumes_from_ack() {
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        write(&logs, &format!("{name}{SPOOL_SUFFIX}"), 1..=2);
        let sink = Sink::default();
        *sink.fail.lock().unwrap() = true;
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        let t0 = Instant::now();
        assert!(shipper.tick(t0).await.failed);
        assert!(shipper.tick(t0 + Duration::from_secs(1)).await.backing_off);
        *sink.fail.lock().unwrap() = false;
        let report = shipper.tick(t0 + BACKOFF_BASE).await;
        assert_eq!(report.shipped, 2);
        write(&logs, &format!("{name}{SPOOL_SUFFIX}"), 1..=4);
        assert_eq!(shipper.tick(t0 + BACKOFF_BASE).await.shipped, 2);
        let pushed: Vec<Vec<u64>> = sink
            .pushes
            .lock()
            .unwrap()
            .iter()
            .map(|p| p.1.clone())
            .collect();
        assert_eq!(pushed, [vec![1, 2], vec![3, 4]]);
    }

    #[tokio::test]
    async fn mixed_boot_generations_are_pushed_under_their_own_ids() {
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        let first = boot(name, 'a');
        let second = boot(name, 'b');
        let body = [
            line_with_boot(1, "old-a", &first),
            line_with_boot(2, "old-b", &first),
            // A restarted sequence belongs to the replacement boot; it must
            // not collapse into or inherit the previous boot's high-water mark.
            line_with_boot(1, "new-a", &second),
        ]
        .concat();
        std::fs::write(logs.join(format!("{name}{SPOOL_SUFFIX}")), body).unwrap();
        let sink = Sink::default();
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 3);
        assert_eq!(
            *sink.pushes.lock().unwrap(),
            vec![(first, vec![1, 2]), (second, vec![1])]
        );
    }

    #[tokio::test]
    async fn mixed_boot_failure_resumes_from_each_boots_own_ack() {
        struct FailSecondPush {
            inner: Sink,
            calls: Arc<Mutex<usize>>,
        }

        #[async_trait]
        impl LogSink for FailSecondPush {
            async fn push(&self, batch: &PushBatch<'_>) -> Result<crate::logs::PushAck, String> {
                let call = {
                    let mut calls = self.calls.lock().unwrap();
                    *calls += 1;
                    *calls
                };
                if call == 2 {
                    return Err("down".into());
                }
                self.inner.push(batch).await
            }
        }

        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        let first = boot(name, 'a');
        let second = boot(name, 'b');
        let body = [
            line_with_boot(1, "old", &first),
            line_with_boot(1, "new", &second),
        ]
        .concat();
        std::fs::write(logs.join(format!("{name}{SPOOL_SUFFIX}")), body).unwrap();
        let inner = Sink::default();
        let sink = FailSecondPush {
            inner: inner.clone(),
            calls: Arc::default(),
        };
        let mut shipper = ContainerLogShipper::new(root.path(), sink);
        let t0 = Instant::now();
        assert!(shipper.tick(t0).await.failed);
        assert_eq!(
            *inner.pushes.lock().unwrap(),
            vec![(first.clone(), vec![1])]
        );

        // The retry must not re-push the first boot's acknowledged row, and
        // must not use that boot's ack to hide the replacement boot's seq 1.
        assert_eq!(shipper.tick(t0 + BACKOFF_BASE).await.shipped, 1);
        assert_eq!(
            *inner.pushes.lock().unwrap(),
            vec![(first, vec![1]), (second, vec![1])]
        );
    }

    #[tokio::test]
    async fn recreated_instance_lines_are_stored_against_the_old_rows() {
        // Regression for the runner-restart failure: the deployment name,
        // sequence numbers and spool file name all repeat, while the plane
        // still contains the previous run's rows. Only the boot id can keep
        // the new rows from being dropped as duplicates.
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g0";
        let first = boot(name, 'c');
        let second = boot(name, 'd');
        let file = logs.join(format!("{name}{SPOOL_SUFFIX}"));
        let old: String = (1..=2)
            .map(|seq| line_with_boot(seq, "old", &first))
            .collect();
        std::fs::write(&file, old).unwrap();
        let sink = PlaneSink::default();
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 2);
        assert_eq!(sink.stored.lock().unwrap().len(), 2);

        // The controller commonly survives the runner restart. Its cursor
        // therefore still remembers the first boot's high-water mark when the
        // replacement sequence restarts, which is exactly what used to hide
        // these rows before ack state became boot-scoped. The replacement
        // lines deliberately have the same byte length as the old ones: a
        // delete/recreate must still invalidate the unchanged-spool fast path.
        std::fs::remove_file(&file).unwrap();
        let new: String = (1..=2)
            .map(|seq| line_with_boot(seq, "new", &second))
            .collect();
        std::fs::write(&file, new).unwrap();
        assert_eq!(shipper.tick(Instant::now()).await.shipped, 2);

        let stored = sink.stored.lock().unwrap();
        assert_eq!(stored.len(), 4);
        for seq in 1..=2 {
            assert_eq!(
                stored.get(&(first.clone(), seq)).map(String::as_str),
                Some("old")
            );
            assert_eq!(
                stored.get(&(second.clone(), seq)).map(String::as_str),
                Some("new")
            );
        }
    }

    #[tokio::test]
    async fn one_failing_instance_does_not_block_later_instances() {
        let (root, logs) = setup();
        // Alphabetical order: the poison instance comes FIRST, so
        // shipping it must not stop the later instance being attempted.
        let bad = "ofc-aaaa-bbbb-r0-g1";
        let good = "ofc-zzzz-yyyy-r0-g1";
        write(&logs, &format!("{bad}{SPOOL_SUFFIX}"), 1..=2);
        write(&logs, &format!("{good}{SPOOL_SUFFIX}"), 1..=3);
        let sink = Sink::default();
        sink.fail_boots.lock().unwrap().insert(bad.to_string());
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        let t0 = Instant::now();

        let report = shipper.tick(t0).await;
        assert!(report.failed, "the poison instance failed");
        assert_eq!(report.shipped, 3, "the later instance still shipped");
        assert_eq!(
            *sink.pushes.lock().unwrap(),
            vec![(good.to_string(), vec![1, 2, 3])]
        );

        // Inside the bad instance's backoff only the good instance is
        // attempted (new records ship despite the poison instance).
        write(&logs, &format!("{good}{SPOOL_SUFFIX}"), 1..=4);
        let report = shipper.tick(t0 + Duration::from_secs(1)).await;
        assert!(report.backing_off);
        assert!(!report.failed);
        assert_eq!(report.shipped, 1);
        let attempts_after = sink.attempts.lock().unwrap().clone();
        assert_eq!(
            attempts_after.iter().filter(|b| *b == bad).count(),
            1,
            "bad instance not retried during its backoff: {attempts_after:?}"
        );

        // After the bad instance's backoff expires it is retried (and
        // fails again without affecting the good instance's shipping).
        sink.fail_boots.lock().unwrap().clear();
        let report = shipper.tick(t0 + BACKOFF_BASE).await;
        assert!(!report.failed);
        assert_eq!(report.shipped, 2, "bad instance ships once healthy");
    }

    #[tokio::test]
    async fn forgets_instances_whose_spools_are_gone() {
        let (root, logs) = setup();
        let name = "ofc-aaaa-bbbb-r0-g1";
        write(&logs, &format!("{name}{SPOOL_SUFFIX}"), 1..=1);
        let sink = Sink::default();
        let mut shipper = ContainerLogShipper::new(root.path(), sink.clone());
        shipper.tick(Instant::now()).await;
        assert!(shipper.cursors.contains_key(name));
        std::fs::remove_file(logs.join(format!("{name}{SPOOL_SUFFIX}"))).unwrap();
        shipper.tick(Instant::now()).await;
        assert!(shipper.cursors.is_empty());
    }
}
