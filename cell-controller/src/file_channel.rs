//! `FileEnvelopePodChannel` — T14/B1 production pod transport for the
//! MVP same-node/shared-volume layout: each `of-host` pod owns one
//! delivery directory; the controller writes `envelope.json` (raw
//! signed bytes) then `assignment.json` (typed [`PodAssignment`]) with
//! tmp+fsync+rename so the host never sees a torn pair. The host only
//! adopts the pair when `assignment.envelopeDigest` matches the
//! envelope file's sha256, so an intermediate state (envelope written,
//! assignment not yet) is ignored and retried on the next tick.
//!
//! Probes hit the pod's `GET /readyz` over loopback HTTP — bounded
//! body, hard timeout, typed JSON. Unix-socket probing is a follow-up
//! (reqwest lacks the transport here; noted as unverified in the doc).

use crate::assign::PodAssignment;
use crate::pod::{
    valid_reported_tenant_id, PodApplyResult, PodChannel, PodError, PodProbeResult, TenantFailure,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Largest `/readyz` body accepted — bigger is a protocol violation.
const MAX_PROBE_BYTES: usize = 64 * 1024;
/// Largest signed envelope the channel will write (matches the
/// control-plane publication bound).
const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

/// One pod's delivery directory + probe endpoint (config `[[pods]]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePodSpec {
    /// Pod identity — must match `PodAssignment.pod_id` consumers.
    pub id: String,
    /// Delivery directory the pod's of-host polls. MUST be absolute,
    /// exist, be `0700`, and owned by the pod uid (or root in dev).
    pub dir: String,
    /// `GET /readyz` base, e.g. `http://127.0.0.1:9091` — loopback only.
    pub readyz: String,
}

/// File-based pod channel; construction validates every pod dir +
/// probe endpoint up front (fail closed — a bad spec aborts startup).
pub struct FileEnvelopePodChannel {
    pods: BTreeMap<String, PodTarget>,
    timeout: Duration,
    client: reqwest::Client,
}

struct PodTarget {
    dir: PathBuf,
    readyz: String,
}

/// Minimal typed surface of the pod's `/readyz` response — fields the
/// host may add in future versions are ignored (rolling-upgrade
/// compatible); every VALUE the controller consumes is re-validated.
#[derive(Debug, Deserialize)]
struct PodReadyz {
    ready: bool,
    revision: Option<u64>,
    #[serde(default, rename = "payloadDigest")]
    payload_digest: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    /// MIG-1: absent on pre-MIG-1 hosts — treated as `[]`, never as
    /// pod-level evidence.
    #[serde(default, rename = "tenantFailures")]
    tenant_failures: Vec<RawTenantFailure>,
    /// Absent on older hosts, which then support none of these.
    #[serde(default)]
    capabilities: PodCapabilities,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodCapabilities {
    #[serde(default)]
    edge_security_v2: bool,
    #[serde(default)]
    do_placement_store: Option<snapshot_protocol::cell_capabilities::DoPlacementStoreCapability>,
    #[serde(default)]
    tcp_ingress: Option<snapshot_protocol::cell_capabilities::TcpIngressCapability>,
}

/// Raw tenant-failure entry off the wire — sanitized before it can
/// reach an ACK (codes whitelisted, strings bounded).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTenantFailure {
    tenant: String,
    #[serde(default)]
    worker_ids: Vec<String>,
    code: String,
    #[serde(default)]
    detail: Option<String>,
}

/// Whitelisted typed reasons a pod may report — anything else is
/// collapsed to `pods-not-applied` so free-form pod strings can never
/// flow into an ACK reason field.
const POD_REASON_WHITELIST: &[&str] = &[
    "assignment-mismatch",
    "assignment-incomplete",
    "snapshot-unavailable",
    "workers-not-ready",
    "switch-failed",
    "egress-policy-unavailable",
    "bundle-unavailable",
    "render-inputs-unavailable",
    // Informational only (ready=true): scale-to-zero tenant hibernated,
    // wakes on demand. Never a failure — see `pod::is_informational_reason`.
    "hibernated",
];

fn sanitize_reason(reason: Option<String>) -> Option<String> {
    reason.filter(|r| POD_REASON_WHITELIST.contains(&r.as_str()))
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[test]
    fn hibernated_passes_whitelist() {
        assert_eq!(
            sanitize_reason(Some("hibernated".into())).as_deref(),
            Some("hibernated")
        );
    }

    #[test]
    fn freeform_and_failure_reasons_unchanged() {
        assert_eq!(sanitize_reason(Some("boom: secret".into())), None);
        assert_eq!(sanitize_reason(None), None);
        assert_eq!(
            sanitize_reason(Some("switch-failed".into())).as_deref(),
            Some("switch-failed")
        );
    }

    #[test]
    fn readyz_edge_security_v2_is_opt_in() {
        for (body, expected) in [
            (r#"{"ready":true,"revision":3}"#, false),
            (r#"{"ready":true,"revision":3,"capabilities":{}}"#, false),
            (
                r#"{"ready":true,"revision":3,"capabilities":{"edgeSecurityV2":true,"later":1}}"#,
                true,
            ),
        ] {
            let r: PodReadyz = serde_json::from_str(body).unwrap();
            assert_eq!(r.capabilities.edge_security_v2, expected, "{body}");
        }
    }

    #[test]
    fn readyz_ready_true_with_hibernated_parses() {
        let r: PodReadyz = serde_json::from_str(
            r#"{"ready":true,"revision":3,"payloadDigest":"d","reason":"hibernated"}"#,
        )
        .unwrap();
        assert!(r.ready);
        assert_eq!(sanitize_reason(r.reason).as_deref(), Some("hibernated"));
    }
}

/// MIG-1: tenant-failure codes the controller forwards verbatim —
/// anything else collapses to `unknown-worker-failure` (kept, never
/// dropped: a failure the cell cannot name is still a failure).
const TENANT_FAILURE_CODES: &[&str] = &[
    "switch-failed",
    "crashed",
    "circuit-open",
    "launch-failed",
    // MIG-4: attributed config-load failure — worker excluded from the
    // rebuilt generation (or blamed for the latch).
    "config-load",
    "bundle-unavailable",
    "isolation-uid-collision",
    "render-inputs-unavailable",
    "workers-not-ready",
    "unknown-worker-failure",
];

const MAX_TENANT_FAILURE_ENTRIES: usize = 128;
const MAX_FAILURE_WORKER_IDS: usize = 64;
const MAX_FAILURE_DETAIL_CHARS: usize = 512;

fn sanitize_tenant_failures(raw: Vec<RawTenantFailure>) -> Vec<TenantFailure> {
    let mut out = Vec::with_capacity(raw.len().min(MAX_TENANT_FAILURE_ENTRIES));
    for entry in raw.into_iter().take(MAX_TENANT_FAILURE_ENTRIES) {
        // Charset/length are wire-level invariants here. Whether an
        // otherwise-valid tenant is assigned to this pod is scoped by the
        // controller, which owns the authoritative assignment table.
        if !valid_reported_tenant_id(&entry.tenant) {
            continue;
        }
        let code = if TENANT_FAILURE_CODES.contains(&entry.code.as_str()) {
            entry.code
        } else {
            "unknown-worker-failure".to_string()
        };
        // MIG-4: worker ids are untrusted — only the OF identifier
        // charset (`[A-Za-z0-9_.:-]`, ≤128, non-empty) may reach an
        // ACK; anything else is dropped, never re-minted.
        let worker_ids: Vec<String> = entry
            .worker_ids
            .into_iter()
            .filter(|w| {
                !w.is_empty()
                    && w.len() <= 128
                    && w.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
                    })
            })
            .take(MAX_FAILURE_WORKER_IDS)
            .collect();
        let detail = entry
            .detail
            .map(|d| crate::execset::truncate_utf16(&d, MAX_FAILURE_DETAIL_CHARS).0);
        out.push(TenantFailure {
            tenant: entry.tenant,
            worker_ids,
            code,
            detail,
        });
    }
    out
}

#[cfg(test)]
mod tenant_failure_tests {
    use super::*;

    fn raw_failure(tenant: &str) -> RawTenantFailure {
        RawTenantFailure {
            tenant: tenant.into(),
            worker_ids: vec!["w1".into()],
            code: "crashed".into(),
            detail: None,
        }
    }

    #[test]
    fn malformed_reported_tenant_ids_are_dropped() {
        let overlong = "a".repeat(snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN + 1);
        let out = sanitize_tenant_failures(vec![
            raw_failure("team-a"),
            raw_failure(""),
            raw_failure("."),
            raw_failure(".."),
            raw_failure("team/evil"),
            raw_failure("team evil"),
            raw_failure("tenant\u{4e2d}"),
            raw_failure(&overlong),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].tenant, "team-a");
    }
}

impl FileEnvelopePodChannel {
    /// Build from validated pod specs. Every directory must exist with
    /// `0700` and be owned by the current euid (or root); every readyz
    /// base must be loopback http. Any violation → `Err` (startup
    /// refuses to run half-configured).
    pub fn new(specs: &[FilePodSpec], timeout: Duration) -> Result<Self, String> {
        let mut pods = BTreeMap::new();
        for spec in specs {
            if spec.id.is_empty()
                || spec.id.len() > 128
                || !spec
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return Err(format!("pod id invalid: {:?}", spec.id));
            }
            let dir = PathBuf::from(&spec.dir);
            validate_pod_dir(&dir).map_err(|e| format!("pod {} dir: {e}", spec.id))?;
            validate_readyz(&spec.readyz).map_err(|e| format!("pod {} readyz: {e}", spec.id))?;
            // The pod's of-host keeps its control-listener bearer token
            // in this delivery dir; every control client looks it up by
            // the readyz base.
            crate::control_auth::register_pod_dir(&spec.readyz, &dir);
            if pods
                .insert(
                    spec.id.clone(),
                    PodTarget {
                        dir,
                        readyz: spec.readyz.trim_end_matches('/').to_string(),
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate pod id: {}", spec.id));
            }
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("probe client: {e}"))?;
        Ok(Self {
            pods,
            timeout,
            client,
        })
    }

    /// Idempotent apply: identical `(revision, envelopeDigest,
    /// workers)` already on disk → no writes. Otherwise write the
    /// envelope FIRST, then the assignment — the host adopts only a
    /// digest-matched pair, so the inter-write gap is safe.
    fn apply_files(
        &self,
        target: &PodTarget,
        envelope_raw: &[u8],
        assignment: &PodAssignment,
    ) -> Result<(), PodError> {
        let assignment_path = target.dir.join("assignment.json");
        if let Ok(raw) = std::fs::read(&assignment_path) {
            if let Ok(existing) = serde_json::from_slice::<PodAssignment>(&raw) {
                if existing.revision == assignment.revision
                    && existing.envelope_digest == assignment.envelope_digest
                    && existing.workers == assignment.workers
                {
                    return Ok(());
                }
            }
        }
        atomic_write(&target.dir.join("envelope.json"), envelope_raw)?;
        let body = serde_json::to_vec_pretty(assignment).map_err(|_| PodError::Rejected)?;
        atomic_write(&assignment_path, &body)?;
        Ok(())
    }
}

/// Config-time directory hardening: absolute, exists, dir, `0700`,
/// owner == euid|root. `..` components are rejected explicitly.
fn validate_pod_dir(dir: &Path) -> Result<(), String> {
    if !dir.is_absolute() {
        return Err("not absolute".into());
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("contains '..'".into());
    }
    let meta = std::fs::metadata(dir).map_err(|e| format!("stat: {e}"))?;
    if !meta.is_dir() {
        return Err("not a directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o777 != 0o700 {
            return Err(format!("mode {:o} != 0700", meta.mode() & 0o777));
        }
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(format!("owner uid {} != euid {euid}", meta.uid()));
        }
    }
    Ok(())
}

/// `http://127.0.0.1:<port>` or `http://localhost:<port>` only —
/// anything else (remote host, unix path, other scheme) fails closed.
fn validate_readyz(base: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(base).map_err(|e| format!("url: {e}"))?;
    if url.scheme() != "http" {
        return Err("scheme must be http (loopback)".into());
    }
    let host = url.host_str().ok_or("no host")?;
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !loopback {
        return Err(format!("host {host} is not loopback"));
    }
    if url.port().is_none() {
        return Err("missing port".into());
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err("readyz base must not carry a path".into());
    }
    Ok(())
}

/// Shared tmp+fsync+rename (T29/R1): unique O_EXCL temp names —
/// the old local copy used a fixed `.json.tmp` name per path, the
/// same concurrent-writer hazard fixed in `of_securefs`.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), PodError> {
    of_securefs::atomic_write(path, bytes, 0o600).map_err(|_| PodError::Unreachable)
}

#[async_trait::async_trait]
impl PodChannel for FileEnvelopePodChannel {
    fn pods(&self) -> Vec<String> {
        self.pods.keys().cloned().collect()
    }

    async fn apply(
        &self,
        pod_id: &str,
        envelope_raw: &[u8],
        assignment: &PodAssignment,
    ) -> Result<PodApplyResult, PodError> {
        let target = self.pods.get(pod_id).ok_or(PodError::UnknownPod)?;
        if envelope_raw.len() > MAX_ENVELOPE_BYTES {
            return Err(PodError::Rejected);
        }
        if assignment.pod_id != pod_id {
            return Err(PodError::Rejected);
        }
        self.apply_files(target, envelope_raw, assignment)?;
        Ok(PodApplyResult {
            loaded_revision: assignment.revision,
        })
    }

    async fn probe(&self, pod_id: &str) -> Result<PodProbeResult, PodError> {
        let target = self.pods.get(pod_id).ok_or(PodError::UnknownPod)?;
        let url = format!("{}/readyz", target.readyz);
        // Issue #899: ONE deadline for the whole probe — send plus
        // body read. (The old loop re-armed `self.timeout` per chunk,
        // so a pod trickling one byte just under the timeout could
        // stall sequential probing indefinitely.)
        let timeout = self.timeout;
        let client = self.client.clone();
        let fetch = async move {
            let mut resp = client.get(&url).send().await.map_err(|e| {
                if e.is_timeout() || e.is_connect() {
                    PodError::Unreachable
                } else {
                    PodError::ProbeFailed
                }
            })?;
            // Bounded body read — never buffer an unbounded response.
            let mut body = Vec::with_capacity(1024);
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if body.len() + chunk.len() > MAX_PROBE_BYTES {
                            return Err(PodError::ProbeFailed);
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(_) => return Err(PodError::ProbeFailed),
                }
            }
            Ok::<Vec<u8>, PodError>(body)
        };
        let body = match tokio::time::timeout(timeout, fetch).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(PodError::Unreachable),
        };
        // Non-2xx still counts as a probe answer when the body parses —
        // a 503 readyz IS the not-ready signal carrying a typed reason.
        match serde_json::from_slice::<PodReadyz>(&body) {
            Ok(r) => Ok(PodProbeResult {
                ready: r.ready,
                loaded_revision: r.revision,
                loaded_digest: r.payload_digest,
                reason: sanitize_reason(r.reason),
                tenant_failures: sanitize_tenant_failures(r.tenant_failures),
                edge_security_v2: r.capabilities.edge_security_v2,
                do_placement_store: r
                    .capabilities
                    .do_placement_store
                    .filter(|store| store.valid()),
                tcp_ingress: r.capabilities.tcp_ingress.filter(|range| range.valid()),
            }),
            Err(_) => Err(PodError::ProbeFailed),
        }
    }
}

/// Digest of raw envelope bytes — the writer fills
/// `assignment.envelope_digest` with this so the host can pair-check.
pub fn envelope_digest_of(envelope_raw: &[u8]) -> String {
    hex::encode(Sha256::digest(envelope_raw))
}

#[cfg(test)]
mod probe_deadline_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn placement_store_probe_is_validated_and_unknown_nested_fields_are_ignored() {
        use axum::routing::get;
        use axum::Router;

        async fn server(capability: serde_json::Value) -> String {
            let app = Router::new().route(
                "/readyz",
                get(move || {
                    let capability = capability.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "ready": true,
                            "capabilities": {
                                "edgeSecurityV2": true,
                                "doPlacementStore": capability
                            }
                        }))
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            format!("http://{addr}")
        }

        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let valid = serde_json::json!({
            "fingerprint": "a".repeat(64),
            "snapshotsEnabled": true,
            "walEnabled": false,
            "futureField": "ignored"
        });
        let base = server(valid).await;
        let channel = FileEnvelopePodChannel::new(
            &[FilePodSpec {
                id: "pod-0".into(),
                dir: dir.path().to_string_lossy().into(),
                readyz: base,
            }],
            Duration::from_secs(2),
        )
        .unwrap();
        let probe = channel.probe("pod-0").await.unwrap();
        let store = probe.do_placement_store.expect("valid descriptor");
        assert_eq!(store.fingerprint, "a".repeat(64));
        assert!(store.snapshots_enabled);
        assert!(!store.wal_enabled);

        for bad in [
            serde_json::json!({"fingerprint":"A".repeat(64),"snapshotsEnabled":true,"walEnabled":false}),
            serde_json::json!({"fingerprint":"a".repeat(15),"snapshotsEnabled":true,"walEnabled":false}),
        ] {
            let base = server(bad).await;
            let channel = FileEnvelopePodChannel::new(
                &[FilePodSpec {
                    id: "pod-0".into(),
                    dir: dir.path().to_string_lossy().into(),
                    readyz: base,
                }],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                channel.probe("pod-0").await.unwrap().do_placement_store,
                None
            );
        }
    }

    #[tokio::test]
    async fn trickling_pod_cannot_stall_probe_past_total_timeout() {
        // Issue #899: headers arrive promptly, then the body trickles
        // one chunk every 50 ms — each chunk well under the 300 ms
        // per-chunk budget the old loop re-armed. The probe must
        // still fail at the TOTAL deadline, not read forever.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n")
                .await;
            // Trickle for up to ~10 s; exits early once the client
            // hangs up at its deadline (write fails).
            for _ in 0..200 {
                if sock.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let channel = FileEnvelopePodChannel::new(
            &[FilePodSpec {
                id: "p0".into(),
                dir: dir.path().to_string_lossy().into_owned(),
                readyz: format!("http://127.0.0.1:{port}"),
            }],
            Duration::from_millis(300),
        )
        .unwrap();

        let started = std::time::Instant::now();
        let result = channel.probe("p0").await;
        let elapsed = started.elapsed();
        assert!(result.is_err(), "trickling probe must fail: {result:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "probe escaped its total deadline: {elapsed:?}"
        );
        server.abort();
    }
}
