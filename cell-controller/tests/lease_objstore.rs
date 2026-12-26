//! `ObjstoreLeaseStore` against a minimal S3-compatible conditional-write
//! fake: two cells racing one key, renewal, expiry takeover, newer
//! placement-generation handover, store errors mapped to loss, and the
//! CronRunner cross-cell schedule/move behavior.

use cell_controller::cron::{
    CronInvoker, CronRunner, CronTrigger, MemoryTriggerLog, SCOPED_LEASE_CONCURRENCY,
};
use cell_controller::lease::{LeaseError, LeaseOutcome, LeaseScope, LeaseStore};
use cell_controller::lease_objstore::ObjstoreLeaseStore;
use chrono::{DateTime, Duration, Utc};
use of_objstore::sigv4::SecretString;
use of_objstore::{ObjectStore, S3Store, S3StoreConfig};
use snapshot_protocol::compute_desired::ComputeDesired;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

#[derive(Default)]
struct FakeS3State {
    objects: BTreeMap<String, (Vec<u8>, String)>,
    fail_get: bool,
    fail_put: bool,
    response_delay: StdDuration,
    in_flight: usize,
    max_in_flight: usize,
}

type FakeState = Arc<Mutex<FakeS3State>>;

fn etag_of(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(body))
}

fn read_request(
    reader: &mut BufReader<impl Read>,
) -> (String, String, Vec<(String, String)>, Vec<u8>) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("").trim().to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let value = v.trim().to_string();
            if key == "content-length" {
                len = value.parse().unwrap_or(0);
            }
            headers.push((key, value));
        }
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (method, path, headers, body)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn respond(stream: &mut std::net::TcpStream, status: &str, etag: Option<&str>, body: &[u8]) {
    let mut out = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    if let Some(etag) = etag {
        out.push_str(&format!("etag: \"{etag}\"\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();
}

fn serve_fake(state: FakeState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let state = state.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (method, path, headers, body) = read_request(&mut reader);
                let key = path
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches("/b/")
                    .trim_start_matches('/')
                    .to_string();
                let response = {
                    let mut guard = state.lock().unwrap();
                    guard.in_flight += 1;
                    guard.max_in_flight = guard.max_in_flight.max(guard.in_flight);
                    match method.as_str() {
                        "GET" => {
                            if guard.fail_get {
                                ("500 Internal Server Error", None, Vec::new())
                            } else if let Some((bytes, etag)) = guard.objects.get(&key) {
                                ("200 OK", Some(etag.clone()), bytes.clone())
                            } else {
                                ("404 Not Found", None, Vec::new())
                            }
                        }
                        "PUT" => {
                            if guard.fail_put {
                                ("500 Internal Server Error", None, Vec::new())
                            } else {
                                let if_none_match = header(&headers, "if-none-match");
                                let if_match = header(&headers, "if-match");
                                let allowed = if let Some(value) = if_none_match {
                                    value.trim() == "*" && !guard.objects.contains_key(&key)
                                } else if let Some(value) = if_match {
                                    let expected = value.trim().trim_matches('"');
                                    guard
                                        .objects
                                        .get(&key)
                                        .is_some_and(|(_, etag)| etag == expected)
                                } else {
                                    true
                                };
                                if !allowed {
                                    ("412 Precondition Failed", None, Vec::new())
                                } else {
                                    let etag = etag_of(&body);
                                    guard.objects.insert(key, (body, etag.clone()));
                                    ("200 OK", Some(etag), Vec::new())
                                }
                            }
                        }
                        "HEAD" => {
                            if guard.fail_get {
                                ("500 Internal Server Error", None, Vec::new())
                            } else if let Some((_, etag)) = guard.objects.get(&key) {
                                ("200 OK", Some(etag.clone()), Vec::new())
                            } else {
                                ("404 Not Found", None, Vec::new())
                            }
                        }
                        _ => ("405 Method Not Allowed", None, Vec::new()),
                    }
                };
                let delay = state.lock().unwrap().response_delay;
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                state.lock().unwrap().in_flight -= 1;
                respond(&mut stream, response.0, response.1.as_deref(), &response.2);
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn s3_store(endpoint: &str) -> Arc<dyn ObjectStore> {
    let cfg = S3StoreConfig {
        endpoint: endpoint.to_string(),
        region: "of".into(),
        bucket: "b".into(),
        access_key: "access".into(),
        secret_key: SecretString::new("secret"),
        timeout: StdDuration::from_secs(2),
        conditional_writes: true,
        retries: 0,
        prefix: String::new(),
    };
    Arc::new(S3Store::new(cfg).unwrap())
}

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
        + Duration::seconds(secs)
}

fn scope(tenant: &str, worker: &str, schedule: &str, generation: u64) -> LeaseScope {
    LeaseScope {
        tenant_id: tenant.into(),
        worker_id: worker.into(),
        schedule_id: schedule.into(),
        generation,
    }
}

fn held_claim(outcome: LeaseOutcome) -> cell_controller::lease::LeaseClaim {
    match outcome {
        LeaseOutcome::Held(claim) => claim,
        LeaseOutcome::Lost => panic!("expected Held"),
    }
}

#[tokio::test]
async fn two_cells_racing_one_key_have_exactly_one_holder() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let cell_a = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let cell_b = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-b");
    let s = scope("team-a", "w1", "c1", 1);
    let ttl = Duration::seconds(15);
    let now = at(0);
    let (a, b) = tokio::join!(
        cell_a.claim_scoped(&s, "replica-0", ttl, now),
        cell_b.claim_scoped(&s, "replica-0", ttl, now)
    );
    let winners = [a.unwrap(), b.unwrap()]
        .into_iter()
        .filter(|o| matches!(o, LeaseOutcome::Held(_)))
        .count();
    assert_eq!(winners, 1, "exactly one cell must win the key");
}

#[tokio::test]
async fn renewal_keeps_epoch_and_expiry_takeover_bumps_it() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let cell_a = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let cell_b = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-b");
    let s = scope("team-a", "w1", "c1", 1);
    let ttl = Duration::seconds(15);

    let first = held_claim(
        cell_a
            .claim_scoped(&s, "replica-0", ttl, at(0))
            .await
            .unwrap(),
    );
    assert_eq!(first.epoch, 1);
    assert!(first.holder.starts_with("cell-a/replica-0/"));

    let renewed = held_claim(
        cell_a
            .claim_scoped(&s, "replica-0", ttl, at(5))
            .await
            .unwrap(),
    );
    assert_eq!(renewed.epoch, 1);
    assert!(renewed.until > first.until);
    assert!(cell_a.held_scoped(&s, &renewed, at(10)));

    // Live foreign holder at the same generation -> Lost.
    assert_eq!(
        cell_b
            .claim_scoped(&s, "replica-0", ttl, at(10))
            .await
            .unwrap(),
        LeaseOutcome::Lost
    );
    // Expired -> the foreign cell takes over with the next epoch.
    let second = held_claim(
        cell_b
            .claim_scoped(&s, "replica-0", ttl, at(30))
            .await
            .unwrap(),
    );
    assert_eq!(second.epoch, 2);
    assert!(!cell_a.held_scoped(&s, &renewed, at(31)));
    assert!(cell_b.held_scoped(&s, &second, at(31)));
}

#[tokio::test]
async fn same_shared_holder_peer_lease_is_lost_but_owner_renews() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    // Two overlapping controller instances in one cell may carry the same
    // explicit configured holder. The peer that never wrote the live record
    // must not renew it merely because that configured name matches.
    let replica_a = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let replica_b = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let s = scope("team-a", "w1", "c1", 1);
    let ttl = Duration::seconds(15);

    let first = held_claim(
        replica_a
            .claim_scoped(&s, "of-cell-controller", ttl, at(0))
            .await
            .unwrap(),
    );
    assert_eq!(first.epoch, 1);
    assert_eq!(
        replica_b
            .claim_scoped(&s, "of-cell-controller", ttl, at(5))
            .await
            .unwrap(),
        LeaseOutcome::Lost,
        "a peer under the same configured holder must not renew the owner's write"
    );
    let renewed = held_claim(
        replica_a
            .claim_scoped(&s, "of-cell-controller", ttl, at(6))
            .await
            .unwrap(),
    );
    assert_eq!(
        renewed.epoch, first.epoch,
        "the owning instance renews in place"
    );
    assert!(replica_a.held_scoped(&s, &renewed, at(7)));
}

#[tokio::test]
async fn same_shared_holder_expiry_takeover_bumps_epoch_and_blocks_former_owner() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let replica_a = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let replica_b = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let s = scope("team-a", "w1", "c1", 1);
    let ttl = Duration::seconds(15);

    let first = held_claim(
        replica_a
            .claim_scoped(&s, "of-cell-controller", ttl, at(0))
            .await
            .unwrap(),
    );
    let takeover = held_claim(
        replica_b
            .claim_scoped(&s, "of-cell-controller", ttl, at(20))
            .await
            .unwrap(),
    );
    assert_eq!(takeover.epoch, first.epoch + 1);
    assert_eq!(
        replica_a
            .claim_scoped(&s, "of-cell-controller", ttl, at(21))
            .await
            .unwrap(),
        LeaseOutcome::Lost,
        "the former owner must not renew over a peer's takeover"
    );
    let renewed = held_claim(
        replica_b
            .claim_scoped(&s, "of-cell-controller", ttl, at(25))
            .await
            .unwrap(),
    );
    assert_eq!(renewed.epoch, takeover.epoch);
}

#[tokio::test]
async fn newer_placement_generation_takes_unexpired_hold_and_old_holder_loses() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let old_cell = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-old");
    let new_cell = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-new");
    let old_scope = scope("team-a", "w1", "c1", 1);
    let new_scope = scope("team-a", "w1", "c1", 2);
    let ttl = Duration::seconds(40);

    let old = held_claim(
        old_cell
            .claim_scoped(&old_scope, "replica-0", ttl, at(0))
            .await
            .unwrap(),
    );
    assert_eq!(old.epoch, 1);
    // Newer generation takes even though the old hold is unexpired.
    let new = held_claim(
        new_cell
            .claim_scoped(&new_scope, "replica-0", ttl, at(5))
            .await
            .unwrap(),
    );
    assert_eq!(new.epoch, 2);
    assert!(new.holder.starts_with("cell-new/replica-0/"));
    // The old cell's renewal observes the newer generation -> Lost.
    assert_eq!(
        old_cell
            .claim_scoped(&old_scope, "replica-0", ttl, at(6))
            .await
            .unwrap(),
        LeaseOutcome::Lost
    );
    // The new holder renews normally with the same epoch.
    let renewed = held_claim(
        new_cell
            .claim_scoped(&new_scope, "replica-0", ttl, at(7))
            .await
            .unwrap(),
    );
    assert_eq!(renewed.epoch, 2);
    // Even after the newer generation's record expires, a stale cell
    // cannot resurrect its old generation.
    assert_eq!(
        old_cell
            .claim_scoped(&old_scope, "replica-0", ttl, at(100))
            .await
            .unwrap(),
        LeaseOutcome::Lost
    );
}

#[tokio::test]
async fn store_errors_map_to_lease_loss() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state.clone());
    let store = ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a");
    let s = scope("team-a", "w1", "c1", 1);
    let ttl = Duration::seconds(15);

    state.lock().unwrap().fail_get = true;
    assert!(matches!(
        store.claim_scoped(&s, "replica-0", ttl, at(0)).await,
        Err(LeaseError::Unavailable)
    ));
    state.lock().unwrap().fail_get = false;

    state.lock().unwrap().fail_put = true;
    assert!(matches!(
        store.claim_scoped(&s, "replica-0", ttl, at(1)).await,
        Err(LeaseError::Unavailable)
    ));
    state.lock().unwrap().fail_put = false;

    // After the store recovers, the next claim works.
    let claim = held_claim(
        store
            .claim_scoped(&s, "replica-0", ttl, at(2))
            .await
            .unwrap(),
    );
    assert_eq!(claim.epoch, 1);
}

#[tokio::test]
async fn runner_stops_firing_when_store_unavailable() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state.clone());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        "replica-a",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let desired = desired_with_cron(1);
    let expires = at(3600);
    let assigns = assignments();
    // First tick takes the per-schedule hold; second tick fires one minute.
    cell.tick(Some(&desired), Some(expires), &assigns, at(60))
        .await;
    let fired = cell
        .tick(Some(&desired), Some(expires), &assigns, at(120))
        .await;
    assert_eq!(fired.fired.len(), 1);
    // Store outage means renewal fails: the runner fails closed, fires
    // nothing, and drops the stale tenure.
    state.lock().unwrap().fail_get = true;
    let outage = cell
        .tick(Some(&desired), Some(expires), &assigns, at(180))
        .await;
    assert!(outage.fired.is_empty());
    assert!(outage.not_leader);
    assert_eq!(sent.lock().unwrap().len(), 1);
    // Recovery re-claims the same epoch and takes the fresh-tenure blackout
    // minute before firing again.
    state.lock().unwrap().fail_get = false;
    let recovered = cell
        .tick(Some(&desired), Some(expires), &assigns, at(240))
        .await;
    assert!(recovered.fired.is_empty());
    let next = cell
        .tick(Some(&desired), Some(expires), &assigns, at(300))
        .await;
    assert_eq!(next.fired.len(), 1);
    assert_eq!(sent.lock().unwrap().len(), 2);
}

fn desired_with_cron(generation: u64) -> ComputeDesired {
    serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 3,
        "tenants": [{
            "tenantId": "team-a",
            "workers": [{
                "workerId": "w1",
                "placementGeneration": generation,
                "name": "w1",
                "activeVersion": {
                    "versionId": "of_v1",
                    "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2024-01-01",
                    "compatibilityFlags": []
                },
                "bindings": [],
                "crons": [{"scheduleId": "c1", "expression": "* * * * *"}],
                "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
                "routes": []
            }]
        }]
    }))
    .unwrap()
}

fn assignments() -> BTreeMap<String, cell_controller::assign::PodAssignment> {
    assignments_for_workers(1)
}

fn assignments_for_workers(
    total: usize,
) -> BTreeMap<String, cell_controller::assign::PodAssignment> {
    let workers = (1..=total)
        .map(|index| cell_controller::assign::AssignedWorker {
            tenant_id: "team-a".into(),
            worker_id: format!("w{index}"),
        })
        .collect();
    [(
        "pod-0".to_string(),
        cell_controller::assign::PodAssignment {
            pod_id: "pod-0".into(),
            revision: 3,
            payload_digest: "d".repeat(64),
            envelope_digest: "e".repeat(64),
            generated_at: String::new(),
            workers,
        },
    )]
    .into_iter()
    .collect()
}

fn desired_with_extra_workers(
    generation: u64,
    extra_workers: usize,
    schedules_per_worker: usize,
) -> ComputeDesired {
    let mut workers = vec![serde_json::json!({
        "workerId": "w1",
        "placementGeneration": generation,
        "name": "w1",
        "activeVersion": {
            "versionId": "of_v1",
            "artifactDigest": "a".repeat(64),
            "compatibilityDate": "2024-01-01",
            "compatibilityFlags": []
        },
        "bindings": [],
        "crons": [{"scheduleId": "c1", "expression": "* * * * *"}],
        "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
        "routes": []
    })];
    for worker_index in 2..(extra_workers + 2) {
        let crons: Vec<_> = (1..=schedules_per_worker)
            .map(|schedule_index| {
                serde_json::json!({
                    "scheduleId": format!("c{schedule_index}"),
                    "expression": "0 0 1 1 *"
                })
            })
            .collect();
        let worker_id = format!("w{worker_index}");
        workers.push(serde_json::json!({
            "workerId": worker_id,
            "placementGeneration": generation,
            "name": worker_id,
            "activeVersion": {
                "versionId": "of_v1",
                "artifactDigest": "a".repeat(64),
                "compatibilityDate": "2024-01-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "crons": crons,
            "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
            "routes": []
        }));
    }
    serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 4,
        "tenants": [{
            "tenantId": "team-a",
            "workers": workers
        }]
    }))
    .unwrap()
}

struct CountingInvoker(Arc<Mutex<Vec<(String, CronTrigger)>>>);

#[async_trait::async_trait]
impl CronInvoker for CountingInvoker {
    async fn trigger(
        &self,
        pod: &str,
        trigger: &CronTrigger,
    ) -> Result<(), cell_controller::cron::CronError> {
        self.0
            .lock()
            .unwrap()
            .push((pod.to_string(), trigger.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn two_cells_fire_one_schedule_once_per_tick() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let cell_a = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        "replica-a",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let cell_b = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-b"),
        "replica-b",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let mut cell_a = cell_a;
    let mut cell_b = cell_b;
    let desired = desired_with_cron(1);
    let expires = at(3600);
    let assigns = assignments();

    // Takeover minute: one cell wins the lease, neither fires yet.
    let _ = cell_a
        .tick(Some(&desired), Some(expires), &assigns, at(60))
        .await;
    let _ = cell_b
        .tick(Some(&desired), Some(expires), &assigns, at(60))
        .await;
    // Next minute: only the holder fires.
    let _ = cell_a
        .tick(Some(&desired), Some(expires), &assigns, at(120))
        .await;
    let _ = cell_b
        .tick(Some(&desired), Some(expires), &assigns, at(120))
        .await;
    assert_eq!(sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rolling_overlap_with_reused_holder_fires_once_per_minute() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let holder = "of-cell-controller";
    let mut old_replica = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        holder,
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    // A rolling restart overlaps two independent instances of the same cell
    // that both carry the same explicit holder. Their trigger logs are
    // independent, so only lease ownership can prevent a duplicate minute.
    let mut overlapping_replica = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        holder,
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let mut foreign_replica = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        "foreign-holder",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let desired = desired_with_cron(1);
    let expires = at(3600);
    let assigns = assignments();

    // Initial overlap: the first claim and the peer/foreign contenders are
    // all inside the post-takeover blackout minute, so nothing fires yet.
    old_replica
        .tick(Some(&desired), Some(expires), &assigns, at(60))
        .await;
    let overlap_start = overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(61))
        .await;
    let foreign_start = foreign_replica
        .tick(Some(&desired), Some(expires), &assigns, at(62))
        .await;
    assert!(overlap_start.not_leader);
    assert!(foreign_start.not_leader);

    // Normal owner renewal: the original replica fires each due minute while
    // the overlapping same-name peer and the foreign holder stay out.
    let old_first = old_replica
        .tick(Some(&desired), Some(expires), &assigns, at(120))
        .await;
    let overlap_live = overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(121))
        .await;
    let foreign_live = foreign_replica
        .tick(Some(&desired), Some(expires), &assigns, at(122))
        .await;
    assert_eq!(old_first.fired.len(), 1);
    assert!(overlap_live.not_leader);
    assert!(foreign_live.not_leader);
    let old_second = old_replica
        .tick(Some(&desired), Some(expires), &assigns, at(180))
        .await;
    let overlap_later = overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(181))
        .await;
    assert_eq!(old_second.fired.len(), 1);
    assert!(overlap_later.not_leader);

    // The old replica stops renewing after t=180 (ttl=300s). At t=480 the
    // overlapping instance takes the expired record, blackouts that minute,
    // then becomes the single dispatcher on the following minute.
    let takeover = overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(480))
        .await;
    assert!(takeover.post_takeover_blackout);
    let after_takeover = overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(540))
        .await;
    assert_eq!(after_takeover.fired.len(), 1);
    overlapping_replica
        .tick(Some(&desired), Some(expires), &assigns, at(541))
        .await;

    let mut by_minute: BTreeMap<String, usize> = BTreeMap::new();
    for (_, trigger) in sent.lock().unwrap().iter() {
        *by_minute.entry(trigger.scheduled_time.clone()).or_insert(0) += 1;
    }
    assert!(
        by_minute.values().all(|count| *count <= 1),
        "schedule minute fired more than once across overlapping replicas: {by_minute:?}"
    );
    assert_eq!(
        by_minute.keys().cloned().collect::<Vec<_>>(),
        vec![
            "2026-11-08T00:02:00Z".to_string(),
            "2026-11-08T00:03:00Z".to_string(),
            "2026-11-08T00:09:00Z".to_string(),
        ]
    );
}

#[tokio::test]
async fn after_worker_move_old_cell_stops_within_one_renewal_interval() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    let endpoint = serve_fake(state);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut old_cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-old"),
        "replica-0",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let old_desired = desired_with_cron(1);
    let expires = at(3600);
    let assigns = assignments();

    // Old cell becomes holder, then fires the next minute.
    old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(60))
        .await;
    let fired = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(120))
        .await;
    assert_eq!(fired.fired.len(), 1);
    assert_eq!(sent.lock().unwrap().len(), 1);

    // Worker moves: the target cell's desired shows generation 2 while the
    // old cell still holds its stale generation-1 snapshot.
    let mut new_cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-new"),
        "replica-0",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let new_desired = desired_with_cron(2);
    new_cell
        .tick(Some(&new_desired), Some(expires), &assigns, at(180))
        .await;
    // One renewal interval later: old cell renews, sees the newer generation
    // in the record and loses; it must not fire even with its stale desired.
    let old_tick = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(180))
        .await;
    assert!(old_tick.fired.is_empty());
    assert_eq!(sent.lock().unwrap().len(), 1);
    // Target cell fires the next minute after its takeover blackout.
    let new_tick = new_cell
        .tick(Some(&new_desired), Some(expires), &assigns, at(240))
        .await;
    assert_eq!(new_tick.fired.len(), 1);
    assert_eq!(sent.lock().unwrap().len(), 2);
    // Old cell still cannot fire on later renewals.
    let old_later = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(300))
        .await;
    assert!(old_later.fired.is_empty());
    assert_eq!(sent.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn slow_store_scoped_tick_dispatches_due_trigger_within_deadline() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    state.lock().unwrap().response_delay = StdDuration::from_millis(50);
    let endpoint = serve_fake(state.clone());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-a"),
        "replica-a",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let expires = at(3600);
    // Establish ownership on the minute before the due tick.
    let warm = cell
        .tick(
            Some(&desired_with_cron(1)),
            Some(expires),
            &assignments(),
            at(60),
        )
        .await;
    assert!(warm.post_takeover_blackout && warm.fired.is_empty());

    // 16 assigned workers with 30 schedules each; none match 00:02,
    // leaving w1's every-minute schedule as the only due trigger.
    let desired = desired_with_extra_workers(1, 16, 30);
    let assigns = assignments_for_workers(17);
    let started = Instant::now();
    let outcome = cell
        .tick(Some(&desired), Some(expires), &assigns, at(120))
        .await;
    let elapsed = started.elapsed();
    assert_eq!(outcome.fired.len(), 1, "{outcome:?}");
    assert_eq!(outcome.fired[0].worker_id, "w1");
    assert_eq!(outcome.fired[0].schedule_id, "c1");
    assert_eq!(outcome.fired[0].scheduled_time, "2026-11-08T00:02:00Z");
    assert_eq!(outcome.skipped_deadline, 0, "{outcome:?}");
    assert!(
        elapsed < StdDuration::from_secs(30),
        "scoped tick took {elapsed:?}"
    );
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.objects.len(), 481);
        assert!(
            guard.max_in_flight > 1,
            "lease claims must run concurrently"
        );
        assert!(
            guard.max_in_flight <= SCOPED_LEASE_CONCURRENCY,
            "in-flight claims {} exceeded bound {SCOPED_LEASE_CONCURRENCY}",
            guard.max_in_flight
        );
    }
    assert_eq!(sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn slow_store_scoped_failover_does_not_duplicate_due_trigger() {
    let state: FakeState = Arc::new(Mutex::new(FakeS3State::default()));
    state.lock().unwrap().response_delay = StdDuration::from_millis(50);
    let endpoint = serve_fake(state);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let expires = at(3600);
    let assigns = assignments_for_workers(9);
    let old_desired = desired_with_extra_workers(1, 8, 8);
    let new_desired = desired_with_extra_workers(2, 8, 8);
    let mut old_cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-old"),
        "replica-0",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    let mut new_cell = CronRunner::new(
        ObjstoreLeaseStore::new(s3_store(&endpoint), "cell-new"),
        "replica-0",
        Duration::seconds(300),
        Box::new(MemoryTriggerLog::default()),
        Box::new(CountingInvoker(sent.clone())),
    );
    // Old cell takes ownership on its takeover minute.
    let warm = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(60))
        .await;
    assert!(warm.post_takeover_blackout && warm.fired.is_empty());

    // Worker moves to the new cell: generation 2 takes over every schedule.
    let takeover = new_cell
        .tick(Some(&new_desired), Some(expires), &assigns, at(120))
        .await;
    assert!(takeover.post_takeover_blackout && takeover.fired.is_empty());
    assert_eq!(sent.lock().unwrap().len(), 0);

    // The stale cell observes the newer generation and loses every claim.
    let stale = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(120))
        .await;
    assert!(stale.not_leader && stale.fired.is_empty());
    assert_eq!(sent.lock().unwrap().len(), 0);

    // The new holder fires the due schedule once on the next minute.
    let started = Instant::now();
    let fired = new_cell
        .tick(Some(&new_desired), Some(expires), &assigns, at(180))
        .await;
    let elapsed = started.elapsed();
    assert_eq!(fired.fired.len(), 1, "{fired:?}");
    assert_eq!(fired.skipped_deadline, 0, "{fired:?}");
    assert!(
        elapsed < StdDuration::from_secs(20),
        "scoped failover tick took {elapsed:?}"
    );
    let old_after = old_cell
        .tick(Some(&old_desired), Some(expires), &assigns, at(180))
        .await;
    assert!(old_after.not_leader && old_after.fired.is_empty());

    let delivered = sent.lock().unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].1.worker_id, "w1");
    assert_eq!(delivered[0].1.schedule_id, "c1");
    assert_eq!(delivered[0].1.scheduled_time, "2026-11-08T00:03:00Z");
}
