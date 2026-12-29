//! Consume the persistent DO alarm index and wake tenants whose alarm is due.
//!
//! The host does not need to "replay" the alarm: workerd loads
//! `metadata.sqlite:_cf_ALARM` at startup and fires overdue alarms on its own.
//! This module only asks the owning pod to start the tenant, then waits for the
//! next authoritative class scan to clear/replace the index entry.
//!
//! Wake is at-least-once by design: if a wake response is lost, the entry stays
//! in the index and is retried after a bounded cooldown. The host's
//! `WakeFlight` coalesces concurrent sources into one launch.

use crate::alarm_index::{AlarmEntry, AlarmIndex};
use crate::assign::PodAssignment;
use crate::control_auth::ControlAuth;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::{Client, StatusCode};
use thiserror::Error;

/// Default retry/cooldown after a wake attempt (successful or not).
pub const DEFAULT_WAKE_COOLDOWN: Duration = Duration::from_secs(30);
/// Default maximum entries processed in one tick.
pub const DEFAULT_MAX_PER_TICK: usize = 64;
/// Default number of wake requests in flight at once. Bounded so one
/// pod that accepts TCP but never answers cannot stall healthy pods
/// queued behind it for a full transport timeout per entry.
pub const DEFAULT_CONCURRENCY: usize = 8;

/// Wake failure. `UnknownClass` is terminal: the serving generation does not
/// declare the class, so retaining the index entry would retry forever.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AlarmWakeError {
    #[error("durable object class is unknown to the serving pod")]
    UnknownClass,
    #[error("{0}")]
    Other(String),
}

impl AlarmWakeError {
    fn other(message: impl Into<String>) -> Self {
        Self::Other(message.into())
    }
}

/// Transport to one pod's `/v1/do-alarm/wake`.
#[async_trait]
pub trait AlarmWakeTransport: Send + Sync {
    async fn wake(&self, pod: &str, entry: &AlarmEntry) -> Result<(), AlarmWakeError>;
}

/// Observable result of one tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeSummary {
    /// Due entries seen in the index.
    pub due: usize,
    /// Entries with no assigned pod (index unsafe; retried).
    pub unassigned: usize,
    /// Entries skipped by their cooldown.
    pub cooling: usize,
    /// Wake requests sent.
    pub sent: usize,
    /// Wake requests that returned success.
    pub ok: usize,
    /// Wake requests that failed. Non-terminal failures are retried after backoff.
    pub failed: usize,
}

type Key = (String, String, String, String, u64);

/// Position in the sorted due-entry order used to resume the scan on the next
/// tick, so persistent due entries cannot consume every slot forever.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CursorKey {
    at_ms: u64,
    tenant_id: String,
    worker_id: String,
    class_key: String,
    object_id: String,
}

fn cursor_key(entry: &AlarmEntry) -> CursorKey {
    CursorKey {
        at_ms: entry.at_ms,
        tenant_id: entry.tenant_id.clone(),
        worker_id: entry.worker_id.clone(),
        class_key: entry.class_key.clone(),
        object_id: entry.object_id.clone(),
    }
}

struct Retry {
    next: Instant,
    failures: u32,
}

struct WorkItem {
    key: Key,
    pod: String,
    entry: AlarmEntry,
}

/// Production wake transport (`POST {pod}/v1/do-alarm/wake`).
pub struct HttpAlarmWake {
    client: Client,
    pods: BTreeMap<String, String>,
    timeout: Duration,
}

impl HttpAlarmWake {
    pub fn new(pods: &[(String, String)], timeout: Duration) -> Result<Self, String> {
        let client = of_tls::client_builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("alarm wake client: {e}"))?;
        let pods = pods
            .iter()
            .map(|(id, base)| (id.clone(), base.trim_end_matches('/').to_string()))
            .collect();
        Ok(Self {
            client,
            pods,
            timeout,
        })
    }
}

fn response_error_code(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let error = value.get("error")?;
    error.as_str().map(str::to_string).or_else(|| {
        error
            .get("code")
            .and_then(|code| code.as_str())
            .map(str::to_string)
    })
}

#[async_trait]
impl AlarmWakeTransport for HttpAlarmWake {
    async fn wake(&self, pod: &str, entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
        let base = self
            .pods
            .get(pod)
            .ok_or_else(|| AlarmWakeError::other(format!("unknown pod {pod}")))?;
        let url = format!("{base}/v1/do-alarm/wake");
        let body = serde_json::json!({
            "tenantId": entry.tenant_id,
            "workerId": entry.worker_id,
            "classKey": entry.class_key,
            "objectId": entry.object_id,
            "atMs": entry.at_ms,
        });
        let resp = tokio::time::timeout(
            self.timeout,
            self.client
                .post(&url)
                .control_auth(base)
                .header("content-type", "application/json")
                .json(&body)
                .send(),
        )
        .await
        .map_err(|_| AlarmWakeError::other("alarm wake timeout"))?
        .map_err(|e| AlarmWakeError::other(format!("alarm wake transport: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| AlarmWakeError::other(format!("alarm wake body: {e}")))?;
            let code = response_error_code(&bytes);
            if status == StatusCode::NOT_FOUND
                && code.as_deref() == Some("OF_DO_ALARM_UNKNOWN_CLASS")
            {
                return Err(AlarmWakeError::UnknownClass);
            }
            let message = match code {
                Some(code) => format!("alarm wake status {status}: {code}"),
                None => format!("alarm wake status {status}"),
            };
            return Err(AlarmWakeError::other(message));
        }
        Ok(())
    }
}

/// Controller-side alarm waker. In-memory cooldown and rotation state are
/// intentionally disposable: a restart re-wakes at most `MAX` due entries,
/// which the host single-flight coalesces.
pub struct AlarmWaker {
    index: Arc<AlarmIndex>,
    cooldown: Duration,
    max_per_tick: usize,
    concurrency: usize,
    retry: Mutex<BTreeMap<Key, Retry>>,
    /// Last due entry examined by the previous tick. The next tick starts
    /// after it and wraps at the end of the sorted due list, rotating the
    /// per-tick send budget across all due entries.
    cursor: Mutex<Option<CursorKey>>,
}

impl AlarmWaker {
    pub fn new(index: Arc<AlarmIndex>) -> Self {
        Self {
            index,
            cooldown: DEFAULT_WAKE_COOLDOWN,
            max_per_tick: DEFAULT_MAX_PER_TICK,
            concurrency: DEFAULT_CONCURRENCY,
            retry: Mutex::new(BTreeMap::new()),
            cursor: Mutex::new(None),
        }
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    pub fn with_max_per_tick(mut self, max: usize) -> Self {
        self.max_per_tick = max.max(1);
        self
    }

    /// Bound on simultaneous wake requests (tests).
    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Phase 1 (synchronous, so no lock guard crosses an await): classify due
    /// entries into cooling / unassigned / sendable, capped at `max_per_tick`
    /// sends. Start after the previous tick's cursor and wrap around the
    /// sorted due list so a long-lived prefix of due entries cannot consume
    /// every tick.
    fn select_work(
        &self,
        assignments: &BTreeMap<String, PodAssignment>,
        due: &[AlarmEntry],
        now: Instant,
    ) -> (Vec<WorkItem>, usize, usize) {
        let mut work: Vec<WorkItem> = Vec::new();
        let mut cooling_count = 0usize;
        let mut unassigned_count = 0usize;
        let mut cursor = self.cursor.lock().unwrap_or_else(|e| e.into_inner());
        let start = match cursor.as_ref() {
            Some(c) => {
                let idx = due.partition_point(|e| cursor_key(e) <= *c);
                if idx == due.len() {
                    0
                } else {
                    idx
                }
            }
            None => 0,
        };
        let len = due.len();
        let mut last_examined: Option<CursorKey> = None;
        for offset in 0..len {
            if work.len() >= self.max_per_tick {
                break;
            }
            let entry = &due[(start + offset) % len];
            last_examined = Some(cursor_key(entry));
            let key: Key = (
                entry.tenant_id.clone(),
                entry.worker_id.clone(),
                entry.class_key.clone(),
                entry.object_id.clone(),
                entry.at_ms,
            );
            let cooling = {
                let retry = self.retry.lock().unwrap_or_else(|e| e.into_inner());
                retry.get(&key).is_some_and(|r| r.next > now)
            };
            if cooling {
                cooling_count += 1;
                continue;
            }
            let pod = pod_for(assignments, entry);
            let Some(pod) = pod else {
                unassigned_count += 1;
                let mut retry = self.retry.lock().unwrap_or_else(|e| e.into_inner());
                retry.insert(
                    key,
                    Retry {
                        next: now + self.cooldown,
                        failures: 0,
                    },
                );
                continue;
            };
            work.push(WorkItem {
                key,
                pod,
                entry: entry.clone(),
            });
        }
        if let Some(last) = last_examined {
            *cursor = Some(last);
        }
        (work, cooling_count, unassigned_count)
    }

    /// One wake pass. `assignments` decides which pod owns the tenant.
    pub async fn tick(
        &self,
        assignments: &BTreeMap<String, PodAssignment>,
        transport: &dyn AlarmWakeTransport,
        now: Instant,
        now_ms: u64,
    ) -> WakeSummary {
        let due = self.index.due(now_ms);
        let mut summary = WakeSummary {
            due: due.len(),
            ..Default::default()
        };
        crate::metrics::alarm_wake(due.len(), 0, 0, 0);
        if due.is_empty() {
            return summary;
        }
        let (work, cooling, unassigned) = self.select_work(assignments, &due, now);
        summary.cooling = cooling;
        summary.unassigned = unassigned;
        summary.sent = work.len();
        // Phase 2 (bounded concurrency): dispatch with at most
        // `concurrency` requests in flight, so a pod that accepts TCP
        // but never answers burns one timeout slot — not a full
        // timeout per queued entry while healthy pods wait behind it.
        // The futures borrow `transport` and run to completion inside
        // this tick; nothing is spawned detached.
        use futures::stream::{self, StreamExt};
        let results: Vec<(WorkItem, Result<(), AlarmWakeError>)> = stream::iter(work)
            .map(|item: WorkItem| async move {
                let result = transport.wake(&item.pod, &item.entry).await;
                (item, result)
            })
            .buffer_unordered(self.concurrency)
            .collect()
            .await;
        // Phase 3 (sequential): fold results into the retry ledger and
        // summary in completion order.
        for (item, result) in results {
            let WorkItem { key, entry, .. } = item;
            let mut retry = self.retry.lock().unwrap_or_else(|e| e.into_inner());
            let failures = retry.get(&key).map_or(0, |r| r.failures);
            match result {
                Ok(()) => {
                    summary.ok += 1;
                    retry.insert(
                        key,
                        Retry {
                            next: now + self.cooldown,
                            failures: 0,
                        },
                    );
                }
                Err(AlarmWakeError::UnknownClass) => {
                    summary.failed += 1;
                    match self.index.remove_entry_if_current(&entry) {
                        Ok(true) => tracing::info!(
                            tenant = %entry.tenant_id,
                            class = %entry.class_key,
                            object = %entry.object_id,
                            "do alarm class unknown; dropped terminal index entry"
                        ),
                        Ok(false) => tracing::debug!(
                            tenant = %entry.tenant_id,
                            class = %entry.class_key,
                            object = %entry.object_id,
                            "do alarm unknown-class response arrived after a newer scan"
                        ),
                        Err(e) => tracing::warn!(
                            tenant = %entry.tenant_id,
                            class = %entry.class_key,
                            object = %entry.object_id,
                            error = %e,
                            "do alarm terminal entry persist failed"
                        ),
                    }
                    retry.remove(&key);
                }
                Err(e) => {
                    summary.failed += 1;
                    tracing::warn!(
                        tenant = %entry.tenant_id,
                        class = %entry.class_key,
                        object = %entry.object_id,
                        error = %e,
                        "do alarm wake failed"
                    );
                    let failures = failures.saturating_add(1);
                    let backoff = self
                        .cooldown
                        .saturating_mul(1 << failures.min(6))
                        .min(Duration::from_secs(600));
                    retry.insert(
                        key,
                        Retry {
                            next: now + backoff,
                            failures,
                        },
                    );
                }
            }
        }
        crate::metrics::alarm_wake(0, summary.ok, summary.failed, summary.unassigned);
        // Bound the ledger; entries for cleared alarms age out on reload.
        let mut retry = self.retry.lock().unwrap_or_else(|e| e.into_inner());
        if retry.len() > 10_000 {
            let keep: Vec<Key> = retry.keys().take(5_000).cloned().collect();
            for k in keep {
                retry.remove(&k);
            }
        }
        summary
    }
}

/// The pod assignment that owns this entry's worker, falling back to the
/// tenant for cross-worker classes (workflow engines declare on the parent).
fn pod_for(assignments: &BTreeMap<String, PodAssignment>, entry: &AlarmEntry) -> Option<String> {
    for assignment in assignments.values() {
        if assignment
            .workers
            .iter()
            .any(|w| w.tenant_id == entry.tenant_id && w.worker_id == entry.worker_id)
        {
            return Some(assignment.pod_id.clone());
        }
    }
    for assignment in assignments.values() {
        if assignment
            .workers
            .iter()
            .any(|w| w.tenant_id == entry.tenant_id)
        {
            return Some(assignment.pod_id.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alarm_index::{AlarmClass, AlarmIndex, AlarmObservation};
    use crate::assign::AssignedWorker;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Mock {
        calls: AtomicUsize,
        fail: bool,
    }

    #[async_trait]
    impl AlarmWakeTransport for Mock {
        async fn wake(&self, _pod: &str, _entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(AlarmWakeError::other("boom"))
            } else {
                Ok(())
            }
        }
    }

    fn assignments() -> BTreeMap<String, PodAssignment> {
        BTreeMap::from([(
            "pod-0".into(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![AssignedWorker {
                    tenant_id: "team".into(),
                    worker_id: "team:api".into(),
                }],
            },
        )])
    }

    fn class() -> AlarmClass {
        AlarmClass {
            tenant_id: "team".into(),
            worker_id: "team:api".into(),
            class_key: "a".repeat(64),
        }
    }

    fn seed(index: &AlarmIndex, at_ms: Option<u64>) {
        index
            .observe_class(
                &class(),
                &[AlarmObservation {
                    object_id: "b".repeat(64),
                    at_ms,
                    known: true,
                }],
                0,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn wakes_due_entries_once_per_cooldown() {
        let index = Arc::new(AlarmIndex::open(None));
        seed(&index, Some(100));
        let waker = AlarmWaker::new(index.clone()).with_cooldown(Duration::from_secs(30));
        let t = Mock {
            calls: AtomicUsize::new(0),
            fail: false,
        };
        let now = Instant::now();
        let s = waker.tick(&assignments(), &t, now, 100).await;
        assert_eq!((s.due, s.sent, s.ok), (1, 1, 1));
        assert_eq!(t.calls.load(Ordering::SeqCst), 1);
        // Still due (index is only cleared by an authoritative scan) but the
        // cooldown suppresses a second wake.
        let s = waker.tick(&assignments(), &t, now, 100).await;
        assert_eq!((s.due, s.sent, s.cooling), (1, 0, 1));
        assert_eq!(t.calls.load(Ordering::SeqCst), 1);
        // Future alarms are not due.
        seed(&index, Some(10_000));
        let s = waker.tick(&assignments(), &t, now, 200).await;
        assert_eq!(s.due, 0);
    }

    #[tokio::test]
    async fn wakes_dispatch_concurrently_not_serially_behind_a_slow_pod() {
        // Two due entries whose transport calls rendezvous on a barrier:
        // dispatched serially, the first call would wait out the
        // barrier timeout and fail; dispatched concurrently both
        // arrive and succeed.
        let index = Arc::new(AlarmIndex::open(None));
        index
            .observe_class(
                &class(),
                &[
                    AlarmObservation {
                        object_id: "a".repeat(64),
                        at_ms: Some(100),
                        known: true,
                    },
                    AlarmObservation {
                        object_id: "b".repeat(64),
                        at_ms: Some(100),
                        known: true,
                    },
                ],
                0,
            )
            .unwrap();
        struct Rendezvous {
            barrier: tokio::sync::Barrier,
            calls: AtomicUsize,
        }
        #[async_trait]
        impl AlarmWakeTransport for Rendezvous {
            async fn wake(&self, _pod: &str, _entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match tokio::time::timeout(Duration::from_secs(3), self.barrier.wait()).await {
                    Ok(_) => Ok(()),
                    Err(_) => Err(AlarmWakeError::other(
                        "barrier timeout: wakes were not concurrent",
                    )),
                }
            }
        }
        let t = Rendezvous {
            barrier: tokio::sync::Barrier::new(2),
            calls: AtomicUsize::new(0),
        };
        let waker = AlarmWaker::new(index.clone());
        let s = waker.tick(&assignments(), &t, Instant::now(), 100).await;
        assert_eq!((s.due, s.sent, s.ok, s.failed), (2, 2, 2, 0));
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_wakes_back_off_and_unassigned_entries_are_retried() {
        let index = Arc::new(AlarmIndex::open(None));
        seed(&index, Some(100));
        let waker = AlarmWaker::new(index.clone()).with_cooldown(Duration::from_secs(1));
        let t = Mock {
            calls: AtomicUsize::new(0),
            fail: true,
        };
        let now = Instant::now();
        let s = waker.tick(&assignments(), &t, now, 100).await;
        assert_eq!((s.sent, s.failed), (1, 1));
        let s = waker
            .tick(&assignments(), &t, now + Duration::from_secs(2), 100)
            .await;
        assert_eq!(s.sent, 1);
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);

        // No pod assignment: not sent, not lost.
        let s = waker
            .tick(&BTreeMap::new(), &t, now + Duration::from_secs(60), 100)
            .await;
        assert_eq!(s.unassigned, 1);
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);
    }

    async fn stub_wake_status(
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    #[tokio::test]
    async fn unknown_class_404_drops_the_entry_instead_of_retrying_forever() {
        let index = Arc::new(AlarmIndex::open(None));
        seed(&index, Some(100));
        let (base, server) = stub_wake_status(
            "404 Not Found",
            r#"{"delivered":false,"error":{"code":"OF_DO_ALARM_UNKNOWN_CLASS","message":"class is not declared"}}"#,
        )
        .await;
        let transport =
            HttpAlarmWake::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
        let waker = AlarmWaker::new(index.clone()).with_cooldown(Duration::from_secs(1));

        let now = Instant::now();
        let s = waker.tick(&assignments(), &transport, now, 100).await;
        assert_eq!((s.sent, s.failed), (1, 1));
        assert!(index.due(100).is_empty());
        assert_eq!(index.snapshot().len(), 0);

        let s = waker
            .tick(
                &assignments(),
                &transport,
                now + Duration::from_secs(60),
                100,
            )
            .await;
        assert_eq!((s.due, s.sent), (0, 0));
        server.await.unwrap();
    }

    fn assignment(pod_id: &str, tenant_id: &str, worker_id: &str) -> (String, PodAssignment) {
        (
            pod_id.to_string(),
            PodAssignment {
                pod_id: pod_id.to_string(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![AssignedWorker {
                    tenant_id: tenant_id.to_string(),
                    worker_id: worker_id.to_string(),
                }],
            },
        )
    }

    #[tokio::test]
    async fn persistent_due_entries_do_not_starve_later_tenants() {
        let index = Arc::new(AlarmIndex::open(None));
        let class_a = AlarmClass {
            tenant_id: "tenant-a".into(),
            worker_id: "tenant-a:api".into(),
            class_key: "a".repeat(64),
        };
        let observations_a: Vec<AlarmObservation> = (1..=384u64)
            .map(|ms| AlarmObservation {
                object_id: format!("a-{ms:04}"),
                at_ms: Some(ms),
                known: true,
            })
            .collect();
        index.observe_class(&class_a, &observations_a, 0).unwrap();
        let class_b = AlarmClass {
            tenant_id: "tenant-b".into(),
            worker_id: "tenant-b:api".into(),
            class_key: "b".repeat(64),
        };
        index
            .observe_class(
                &class_b,
                &[AlarmObservation {
                    object_id: "b-0000".into(),
                    at_ms: Some(500),
                    known: true,
                }],
                0,
            )
            .unwrap();
        let assigns = BTreeMap::from([
            assignment("pod-a", "tenant-a", "tenant-a:api"),
            assignment("pod-b", "tenant-b", "tenant-b:api"),
        ]);

        #[derive(Default)]
        struct Recorder {
            calls: std::sync::Mutex<Vec<(String, String)>>,
        }
        #[async_trait]
        impl AlarmWakeTransport for Recorder {
            async fn wake(&self, _pod: &str, entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((entry.tenant_id.clone(), entry.object_id.clone()));
                Ok(())
            }
        }
        let transport = Recorder::default();
        let waker = AlarmWaker::new(index.clone());
        let mut now = Instant::now();
        let mut now_ms = 1000u64;
        let mut first_b_tick = None;
        for tick in 1..=120u64 {
            let summary = waker.tick(&assigns, &transport, now, now_ms).await;
            assert!(summary.sent <= DEFAULT_MAX_PER_TICK);
            let calls = transport.calls.lock().unwrap();
            if first_b_tick.is_none() && calls.iter().any(|(tenant, _)| tenant == "tenant-b") {
                first_b_tick = Some(tick);
            }
            drop(calls);
            now += Duration::from_secs(5);
            now_ms += 5000;
        }
        assert!(
            first_b_tick.is_some_and(|tick| tick <= 8),
            "later tenant was starved: first wake at tick {first_b_tick:?}"
        );
        let calls = transport.calls.lock().unwrap();
        assert!(calls.iter().any(|(tenant, _)| tenant == "tenant-a"));
        assert!(
            calls
                .iter()
                .filter(|(tenant, _)| tenant == "tenant-b")
                .count()
                > 1
        );
    }

    #[tokio::test]
    async fn rotating_cursor_tracks_changing_index_and_removed_entries() {
        let index = Arc::new(AlarmIndex::open(None));
        let cls = class();
        index
            .observe_class(
                &cls,
                &[
                    AlarmObservation {
                        object_id: "obj-a".into(),
                        at_ms: Some(100),
                        known: true,
                    },
                    AlarmObservation {
                        object_id: "obj-b".into(),
                        at_ms: Some(200),
                        known: true,
                    },
                ],
                0,
            )
            .unwrap();
        let waker = AlarmWaker::new(index.clone())
            .with_cooldown(Duration::from_secs(30))
            .with_max_per_tick(1);
        #[derive(Default)]
        struct Recorder {
            calls: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait]
        impl AlarmWakeTransport for Recorder {
            async fn wake(&self, _pod: &str, entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
                self.calls.lock().unwrap().push(entry.object_id.clone());
                Ok(())
            }
        }
        let t = Recorder::default();
        let now = Instant::now();
        let s = waker.tick(&assignments(), &t, now, 1000).await;
        assert_eq!((s.due, s.sent, s.ok), (2, 1, 1));
        assert_eq!(index.snapshot().len(), 2);
        assert_eq!(*t.calls.lock().unwrap(), vec!["obj-a"]);

        // Authoritative refresh removes the entry the cursor points at and
        // inserts a new earlier due entry.
        index
            .observe_class(
                &cls,
                &[
                    AlarmObservation {
                        object_id: "obj-c".into(),
                        at_ms: Some(50),
                        known: true,
                    },
                    AlarmObservation {
                        object_id: "obj-b".into(),
                        at_ms: Some(200),
                        known: true,
                    },
                ],
                1,
            )
            .unwrap();
        let s = waker.tick(&assignments(), &t, now, 1000).await;
        assert_eq!((s.due, s.sent, s.ok), (2, 1, 1));
        assert_eq!(index.snapshot().len(), 2);
        assert_eq!(*t.calls.lock().unwrap(), vec!["obj-a", "obj-b"]);

        // After wrapping past the removed cursor the new earlier entry is
        // still woken; nothing pending is dropped.
        let s = waker
            .tick(&assignments(), &t, now + Duration::from_secs(31), 1000)
            .await;
        assert_eq!(s.sent, 1);
        assert_eq!(*t.calls.lock().unwrap(), vec!["obj-a", "obj-b", "obj-c"]);
    }

    #[tokio::test]
    async fn failed_refresh_keeps_pending_entries_wakeable() {
        let index = Arc::new(AlarmIndex::open(None));
        let cls = class();
        index
            .observe_class(
                &cls,
                &[
                    AlarmObservation {
                        object_id: "obj-a".into(),
                        at_ms: Some(100),
                        known: true,
                    },
                    AlarmObservation {
                        object_id: "obj-b".into(),
                        at_ms: Some(200),
                        known: true,
                    },
                ],
                0,
            )
            .unwrap();
        index.mark_unknown(&cls, 150).unwrap();
        let waker = AlarmWaker::new(index.clone())
            .with_cooldown(Duration::from_secs(1))
            .with_max_per_tick(1);
        #[derive(Default)]
        struct Recorder {
            calls: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait]
        impl AlarmWakeTransport for Recorder {
            async fn wake(&self, _pod: &str, entry: &AlarmEntry) -> Result<(), AlarmWakeError> {
                self.calls.lock().unwrap().push(entry.object_id.clone());
                Ok(())
            }
        }
        let t = Recorder::default();
        let now = Instant::now();
        let s = waker.tick(&assignments(), &t, now, 1000).await;
        assert_eq!((s.sent, s.ok), (1, 1));
        let s = waker
            .tick(&assignments(), &t, now + Duration::from_secs(2), 1000)
            .await;
        assert_eq!((s.sent, s.ok), (1, 1));
        assert_eq!(index.snapshot().len(), 2);
        assert_eq!(*t.calls.lock().unwrap(), vec!["obj-a", "obj-b"]);
    }

    #[tokio::test]
    async fn rotation_preserves_per_tick_cap_and_cooldown() {
        let index = Arc::new(AlarmIndex::open(None));
        let cls = class();
        let observations: Vec<AlarmObservation> = (0..5u64)
            .map(|i| AlarmObservation {
                object_id: format!("obj-{i}"),
                at_ms: Some(100 + i),
                known: true,
            })
            .collect();
        index.observe_class(&cls, &observations, 0).unwrap();
        let waker = AlarmWaker::new(index.clone())
            .with_cooldown(Duration::from_secs(30))
            .with_max_per_tick(2);
        let t = Mock {
            calls: AtomicUsize::new(0),
            fail: false,
        };
        let now = Instant::now();
        let s1 = waker.tick(&assignments(), &t, now, 1000).await;
        let s2 = waker.tick(&assignments(), &t, now, 1000).await;
        let s3 = waker.tick(&assignments(), &t, now, 1000).await;
        assert_eq!((s1.sent, s2.sent, s3.sent), (2, 2, 1));
        assert_eq!(t.calls.load(Ordering::SeqCst), 5);
        // All entries remain due but their cooldown still suppresses wakes.
        let s4 = waker.tick(&assignments(), &t, now, 1000).await;
        assert_eq!((s4.due, s4.sent, s4.cooling), (5, 0, 5));
        assert_eq!(t.calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn other_404_errors_do_not_drop_entries() {
        let index = Arc::new(AlarmIndex::open(None));
        seed(&index, Some(100));
        let (base, server) = stub_wake_status(
            "404 Not Found",
            r#"{"delivered":false,"error":{"code":"OF_DO_ALARM_UNKNOWN_TENANT","message":"tenant is not running"}}"#,
        )
        .await;
        let transport =
            HttpAlarmWake::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
        let waker = AlarmWaker::new(index.clone()).with_cooldown(Duration::from_secs(1));

        let s = waker
            .tick(&assignments(), &transport, Instant::now(), 100)
            .await;
        assert_eq!((s.sent, s.failed), (1, 1));
        assert_eq!(index.due(100).len(), 1);
        assert_eq!(index.snapshot().len(), 1);
        server.await.unwrap();
    }
}
