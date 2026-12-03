//! Operator pod exclusion (Durable Object failover, stage 2).
//!
//! The live Pod set is `PodChannel::pods()` (the configured `[[pods]]`)
//! minus the operator-excluded set. [`ExcludingPodChannel`] wraps any
//! channel so `assign_workers`, delivery and the probe tick all see the
//! live set without each call site knowing about exclusion.
//!
//! Persistence: the excluded set lives in `do-pod-exclusions.json` in the
//! cell state dir (next to `do-alarm-index.json`), written with
//! `atomic_write` mode 0600. The file is RE-READ on every `pods()` call
//! (it is tiny), so controller replicas that share the state dir (the
//! same requirement as the revision fence) compute identical live sets
//! and a restart loses nothing. An unreadable / unknown-version file
//! fails closed: the controller refuses to start rather than silently
//! readmitting a Pod the operator fenced off.
//!
//! Operator surface: cell-ops kinds `POD_EXCLUDE`, `POD_READMIT`,
//! `POD_EXCLUSION_LIST` (payload `{"podId": "..."}` for the first two),
//! executed by [`PodExclusionExecutor`] — the same channel, auth and
//! at-most-once journal as `CACHE_PURGE` / D1 ops.
//!
//! Safety rails: unknown pod ids are refused; excluding the LAST live pod
//! is refused (a cell with zero pods can serve nothing); both operations
//! are idempotent.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::execset::{CellOp, CellOpAck};
use crate::pod::{PodApplyResult, PodChannel, PodError, PodProbeResult};

pub const POD_EXCLUDE_KIND: &str = "POD_EXCLUDE";
pub const POD_READMIT_KIND: &str = "POD_READMIT";
pub const POD_EXCLUSION_LIST_KIND: &str = "POD_EXCLUSION_LIST";
/// Default file name inside the cell state directory.
pub const EXCLUSION_FILE: &str = "do-pod-exclusions.json";
pub const EXCLUSION_VERSION: u32 = 1;

pub fn is_pod_exclusion_kind(kind: &str) -> bool {
    matches!(
        kind,
        POD_EXCLUDE_KIND | POD_READMIT_KIND | POD_EXCLUSION_LIST_KIND
    )
}

pub fn exclusion_path(state_dir: &Path) -> PathBuf {
    state_dir.join(EXCLUSION_FILE)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExclusionDoc {
    v: u32,
    #[serde(default)]
    excluded: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExclusionError {
    UnknownPod,
    LastLivePod,
    Persist(String),
}

impl std::fmt::Display for ExclusionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExclusionError::UnknownPod => write!(f, "unknown pod"),
            ExclusionError::LastLivePod => write!(f, "refusing to exclude the last live pod"),
            ExclusionError::Persist(_) => write!(f, "exclusion persist failed"),
        }
    }
}

/// The persisted excluded-pod set.
#[derive(Debug)]
pub struct PodExclusions {
    path: Option<PathBuf>,
    /// Authoritative copy when `path` is `None`; otherwise a cache of the
    /// last successful read (used only if a re-read transiently fails).
    cache: Mutex<BTreeSet<String>>,
}

impl PodExclusions {
    /// Open the set. `None` keeps it in memory (state-dir-less cells —
    /// exclusion then does not survive a restart; logged by the caller).
    /// A present-but-unreadable file is an error (fail closed).
    pub fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let set = match &path {
            Some(p) => read_file(p)?,
            None => BTreeSet::new(),
        };
        Ok(Self {
            path,
            cache: Mutex::new(set),
        })
    }

    /// Current excluded ids. Re-reads the file so replicas sharing the
    /// state dir converge; a failed re-read keeps the last good set
    /// (never silently readmits).
    pub fn excluded(&self) -> BTreeSet<String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &self.path {
            match read_file(p) {
                Ok(set) => *cache = set,
                Err(e) => {
                    tracing::warn!(error = %e, "pod exclusion re-read failed; keeping last set")
                }
            }
        }
        cache.clone()
    }

    /// Exclude `pod_id`. `configured` is the full configured pod list.
    pub fn exclude(&self, pod_id: &str, configured: &[String]) -> Result<(), ExclusionError> {
        if !configured.iter().any(|p| p == pod_id) {
            return Err(ExclusionError::UnknownPod);
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self.fresh(&cache);
        if next.contains(pod_id) {
            return Ok(());
        }
        let live = configured.iter().filter(|p| !next.contains(*p)).count();
        if live <= 1 {
            return Err(ExclusionError::LastLivePod);
        }
        next.insert(pod_id.to_string());
        self.store(&mut cache, next)
    }

    /// Readmit `pod_id` (idempotent; unknown ids are refused).
    pub fn readmit(&self, pod_id: &str, configured: &[String]) -> Result<(), ExclusionError> {
        if !configured.iter().any(|p| p == pod_id) {
            return Err(ExclusionError::UnknownPod);
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self.fresh(&cache);
        if !next.remove(pod_id) {
            return Ok(());
        }
        self.store(&mut cache, next)
    }

    fn fresh(&self, cache: &BTreeSet<String>) -> BTreeSet<String> {
        match &self.path {
            Some(p) => read_file(p).unwrap_or_else(|_| cache.clone()),
            None => cache.clone(),
        }
    }

    fn store(
        &self,
        cache: &mut BTreeSet<String>,
        next: BTreeSet<String>,
    ) -> Result<(), ExclusionError> {
        if let Some(p) = &self.path {
            let doc = ExclusionDoc {
                v: EXCLUSION_VERSION,
                excluded: next.iter().cloned().collect(),
            };
            let bytes = serde_json::to_vec_pretty(&doc)
                .map_err(|e| ExclusionError::Persist(e.to_string()))?;
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            vrt_securefs::atomic_write(p, &bytes, 0o600)
                .map_err(|e| ExclusionError::Persist(e.to_string()))?;
        }
        *cache = next;
        Ok(())
    }
}

fn read_file(path: &Path) -> Result<BTreeSet<String>, String> {
    match std::fs::read(path) {
        Ok(raw) => {
            let doc: ExclusionDoc = serde_json::from_slice(&raw)
                .map_err(|e| format!("{} unreadable: {e}", path.display()))?;
            if doc.v != EXCLUSION_VERSION {
                return Err(format!(
                    "{} has unsupported version {}",
                    path.display(),
                    doc.v
                ));
            }
            Ok(doc.excluded.into_iter().collect())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(format!("{} unreadable: {e}", path.display())),
    }
}

/// `PodChannel` view whose `pods()` is the live set. `apply` to an
/// excluded pod is refused (`UnknownPod`); `probe` passes through so the
/// automatic failover loop (stage 3) can judge recovery of an excluded
/// pod through [`ExcludingPodChannel::inner`].
pub struct ExcludingPodChannel {
    inner: Arc<dyn PodChannel>,
    exclusions: Arc<PodExclusions>,
}

impl ExcludingPodChannel {
    pub fn new(inner: Arc<dyn PodChannel>, exclusions: Arc<PodExclusions>) -> Self {
        Self { inner, exclusions }
    }

    pub fn inner(&self) -> &Arc<dyn PodChannel> {
        &self.inner
    }

    pub fn exclusions(&self) -> &Arc<PodExclusions> {
        &self.exclusions
    }
}

#[async_trait::async_trait]
impl PodChannel for ExcludingPodChannel {
    fn pods(&self) -> Vec<String> {
        let excluded = self.exclusions.excluded();
        self.inner
            .pods()
            .into_iter()
            .filter(|p| !excluded.contains(p))
            .collect()
    }

    async fn apply(
        &self,
        pod_id: &str,
        envelope_raw: &[u8],
        assignment: &crate::assign::PodAssignment,
    ) -> Result<PodApplyResult, PodError> {
        if self.exclusions.excluded().contains(pod_id) {
            return Err(PodError::UnknownPod);
        }
        self.inner.apply(pod_id, envelope_raw, assignment).await
    }

    async fn probe(&self, pod_id: &str) -> Result<PodProbeResult, PodError> {
        self.inner.probe(pod_id).await
    }
}

/// Cell-op executor for the exclusion kinds.
pub struct PodExclusionExecutor {
    exclusions: Arc<PodExclusions>,
    /// Full configured pod list (`[[pods]]` ids).
    configured: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PodIdPayload {
    pod_id: String,
}

impl PodExclusionExecutor {
    pub fn new(exclusions: Arc<PodExclusions>, configured: Vec<String>) -> Self {
        Self {
            exclusions,
            configured,
        }
    }

    pub fn execute(&self, op: &CellOp) -> CellOpAck {
        let result = |excluded: BTreeSet<String>| {
            let live: Vec<&String> = self
                .configured
                .iter()
                .filter(|p| !excluded.contains(*p))
                .collect();
            serde_json::json!({
                "excluded": excluded.iter().collect::<Vec<_>>(),
                "live": live,
            })
        };
        let done = |value: serde_json::Value| CellOpAck {
            seq: op.seq,
            status: "DONE",
            result: Some(value),
            error: None,
        };
        let fail = |msg: &str| CellOpAck {
            seq: op.seq,
            status: "FAILED",
            result: None,
            error: Some(msg.to_string()),
        };
        if op.kind == POD_EXCLUSION_LIST_KIND {
            return done(result(self.exclusions.excluded()));
        }
        let payload: PodIdPayload = match serde_json::from_value(op.payload.clone()) {
            Ok(p) => p,
            Err(_) => return fail("malformed pod exclusion payload"),
        };
        let outcome = if op.kind == POD_EXCLUDE_KIND {
            self.exclusions.exclude(&payload.pod_id, &self.configured)
        } else {
            self.exclusions.readmit(&payload.pod_id, &self.configured)
        };
        match outcome {
            Ok(()) => done(result(self.exclusions.excluded())),
            Err(ExclusionError::UnknownPod) => fail("unknown pod"),
            Err(ExclusionError::LastLivePod) => fail("refusing to exclude the last live pod"),
            Err(ExclusionError::Persist(_)) => fail("pod exclusion persist failed"),
        }
    }
}

// ---------------------------------------------------------------------
// Per-tenant takeover status (surfaced through the cell report).
// ---------------------------------------------------------------------

/// Where a tenant's Durable Object classes stand after a (re)placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverStatus {
    /// The previous holder's lease has not expired yet
    /// (`last_error = do-placement-unavailable`); the host retries.
    WaitingForLease,
    /// Pod not ready and no failure: acquiring / restoring / launching.
    Restoring,
    /// Tenant serving on its pod.
    Serving,
    /// Restore, writer-claim, handoff or launch failed.
    Failed,
}

impl TakeoverStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TakeoverStatus::WaitingForLease => "waiting-for-lease",
            TakeoverStatus::Restoring => "restoring",
            TakeoverStatus::Serving => "serving",
            TakeoverStatus::Failed => "failed",
        }
    }
}

/// Classify one tenant failure's `detail` (the tenant `last_error`).
pub fn classify_failure_detail(detail: Option<&str>) -> TakeoverStatus {
    match detail {
        Some(d) if d.contains("do-placement-unavailable") => TakeoverStatus::WaitingForLease,
        _ => TakeoverStatus::Failed,
    }
}

impl TakeoverStatus {
    fn severity(self) -> u8 {
        match self {
            TakeoverStatus::Serving => 0,
            TakeoverStatus::Restoring => 1,
            TakeoverStatus::WaitingForLease => 2,
            TakeoverStatus::Failed => 3,
        }
    }
}

/// Record `status` for `tenant`, keeping the WORST status seen so far
/// (a tenant spanning pods is only `serving` if every pod is).
pub fn merge_takeover(
    map: &mut std::collections::BTreeMap<String, TakeoverStatus>,
    tenant: &str,
    status: TakeoverStatus,
) {
    match map.get(tenant) {
        Some(cur) if cur.severity() >= status.severity() => {}
        _ => {
            map.insert(tenant.to_string(), status);
        }
    }
}

/// Shared `tenantId → takeover status`, written by the controller probe
/// tick and read by the cell reporter.
#[derive(Debug, Default)]
pub struct TakeoverView {
    map: RwLock<std::collections::BTreeMap<String, TakeoverStatus>>,
}

impl TakeoverView {
    pub fn replace(&self, next: std::collections::BTreeMap<String, TakeoverStatus>) {
        *self.map.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    pub fn get(&self, tenant_id: &str) -> Option<TakeoverStatus> {
        self.map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::MemoryPodChannel;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pod-excl-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pods() -> Vec<String> {
        vec!["a".into(), "b".into(), "c".into()]
    }

    fn op(kind: &str, payload: serde_json::Value) -> CellOp {
        CellOp {
            id: "op".into(),
            seq: 1,
            kind: kind.into(),
            worker_id: String::new(),
            resource_key: String::new(),
            payload,
            expires_at: None,
        }
    }

    #[test]
    fn exclude_persists_across_reopen_and_readmit_clears() {
        let dir = tmp("persist");
        let path = exclusion_path(&dir);
        let ex = PodExclusions::open(Some(path.clone())).unwrap();
        ex.exclude("b", &pods()).unwrap();
        let reopened = PodExclusions::open(Some(path.clone())).unwrap();
        assert_eq!(reopened.excluded(), BTreeSet::from(["b".to_string()]));
        reopened.readmit("b", &pods()).unwrap();
        assert!(PodExclusions::open(Some(path))
            .unwrap()
            .excluded()
            .is_empty());
    }

    #[test]
    fn replicas_sharing_state_dir_see_each_others_changes() {
        let dir = tmp("replicas");
        let path = exclusion_path(&dir);
        let r1 = PodExclusions::open(Some(path.clone())).unwrap();
        let r2 = PodExclusions::open(Some(path)).unwrap();
        r1.exclude("a", &pods()).unwrap();
        assert!(r2.excluded().contains("a"));
    }

    #[test]
    fn unknown_pod_and_last_live_pod_are_refused() {
        let ex = PodExclusions::open(None).unwrap();
        assert_eq!(ex.exclude("zz", &pods()), Err(ExclusionError::UnknownPod));
        ex.exclude("a", &pods()).unwrap();
        ex.exclude("b", &pods()).unwrap();
        assert_eq!(ex.exclude("c", &pods()), Err(ExclusionError::LastLivePod));
        // idempotent
        ex.exclude("a", &pods()).unwrap();
    }

    #[test]
    fn corrupt_file_fails_closed() {
        let dir = tmp("corrupt");
        let path = exclusion_path(&dir);
        std::fs::write(&path, b"{not json").unwrap();
        assert!(PodExclusions::open(Some(path.clone())).is_err());
        std::fs::write(&path, br#"{"v":99,"excluded":[]}"#).unwrap();
        assert!(PodExclusions::open(Some(path)).is_err());
    }

    #[tokio::test]
    async fn channel_pods_is_live_set_and_apply_refused_for_excluded() {
        let inner = Arc::new(MemoryPodChannel::new(&["a", "b", "c"]));
        let ex = Arc::new(PodExclusions::open(None).unwrap());
        let ch = ExcludingPodChannel::new(inner, ex.clone());
        ex.exclude("b", &pods()).unwrap();
        let mut live = ch.pods();
        live.sort();
        assert_eq!(live, vec!["a".to_string(), "c".to_string()]);
        let table = crate::assign::assign_workers(
            &serde_json::from_value(serde_json::json!({
                "schemaVersion": 1, "cellId": "cell-1", "revision": 1, "tenants": []
            }))
            .unwrap(),
            &live,
        );
        assert!(!table.contains_key("b"));
        let assignment = crate::assign::PodAssignment {
            pod_id: "b".into(),
            revision: 1,
            payload_digest: String::new(),
            envelope_digest: String::new(),
            generated_at: String::new(),
            workers: vec![],
        };
        assert!(matches!(
            ch.apply("b", b"x", &assignment).await,
            Err(PodError::UnknownPod)
        ));
    }

    #[test]
    fn executor_round_trip() {
        let ex = Arc::new(PodExclusions::open(None).unwrap());
        let exec = PodExclusionExecutor::new(ex.clone(), pods());
        let a = exec.execute(&op(POD_EXCLUDE_KIND, serde_json::json!({"podId": "b"})));
        assert_eq!(a.status, "DONE");
        assert_eq!(
            a.result.unwrap(),
            serde_json::json!({"excluded": ["b"], "live": ["a", "c"]})
        );
        let l = exec.execute(&op(POD_EXCLUSION_LIST_KIND, serde_json::json!({})));
        assert_eq!(l.status, "DONE");
        let bad = exec.execute(&op(POD_EXCLUDE_KIND, serde_json::json!({"podId": "nope"})));
        assert_eq!(bad.status, "FAILED");
        let malformed = exec.execute(&op(POD_EXCLUDE_KIND, serde_json::json!({"x": 1})));
        assert_eq!(malformed.status, "FAILED");
        let r = exec.execute(&op(POD_READMIT_KIND, serde_json::json!({"podId": "b"})));
        assert_eq!(r.status, "DONE");
        assert!(ex.excluded().is_empty());
    }

    #[test]
    fn takeover_classification() {
        assert_eq!(
            classify_failure_detail(Some("do-placement-unavailable")),
            TakeoverStatus::WaitingForLease
        );
        assert_eq!(
            classify_failure_detail(Some("do-restore-failed")),
            TakeoverStatus::Failed
        );
        assert_eq!(classify_failure_detail(None), TakeoverStatus::Failed);
    }

    #[test]
    fn takeover_merge_keeps_worst_status_regardless_of_order() {
        use TakeoverStatus::*;
        for order in [[Serving, Restoring, Failed], [Failed, Serving, Restoring]] {
            let mut m = Default::default();
            for st in order {
                merge_takeover(&mut m, "t", st);
            }
            assert_eq!(m.get("t"), Some(&Failed));
        }
        let mut m = Default::default();
        merge_takeover(&mut m, "t", Serving);
        merge_takeover(&mut m, "t", Restoring);
        assert_eq!(m.get("t"), Some(&Restoring));
    }
}
