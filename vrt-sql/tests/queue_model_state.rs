//! Mechanism F: richer queue state-machine sequence testing.
//!
//! The implementation under test is the real SQLite queue backend on real local
//! database files. Wall time is never used by the sequence: every backend call
//! receives the model's explicit logical clock. `Restart` drops the whole
//! backend/registry and reopens the same database directory, so persistence is
//! part of the state being checked rather than mocked.
//!
//! The independent model owns no SQLite code. It derives visibility from the
//! documented queue semantics: claim leases hide messages until expiry, ack
//! deletes, retry reschedules without refunding an attempt, release refunds the
//! claim attempt, dead-letter moves a row out of the backlog into the audit
//! count, and restart preserves committed state.

use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use vrt_sql::engine::EngineRegistry;
use vrt_sql::queue::{IncomingMsg, QueueBackend, QueueError, QueueId, SqliteQueueBackend};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum LeasePick {
    Oldest,
    Newest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum MsgPick {
    All,
    First,
    Last,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Op {
    AdvanceMs {
        ms: u32,
    },
    Send {
        delay_secs: u32,
        body_len: u16,
    },
    Claim {
        max: u32,
        lease_ttl_ms: u32,
    },
    Ack {
        lease: LeasePick,
        messages: MsgPick,
        invalid_lease: bool,
    },
    Retry {
        lease: LeasePick,
        messages: MsgPick,
        delay_secs: u32,
        invalid_lease: bool,
    },
    Release {
        lease: LeasePick,
        messages: MsgPick,
        delay_secs: u32,
        invalid_lease: bool,
    },
    DeadLetter {
        lease: LeasePick,
        messages: MsgPick,
        invalid_lease: bool,
    },
    Restart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelFault {
    None,
    RetryDoesNotDelay,
    ReleaseDoesNotRefund,
    AckKeepsMessage,
    DeadNotCounted,
    RestartDropsInFlight,
    LeaseExpiryIgnored,
}

#[derive(Clone, Debug)]
struct ModelLease {
    expiry: i64,
}

#[derive(Clone, Debug)]
struct ModelMessage {
    body_len: i64,
    created_at: i64,
    visible_at: i64,
    attempts: i64,
    lease: Option<(u64, ModelLease)>,
    dead_at: Option<i64>,
}

#[derive(Clone, Debug, Default)]
struct Model {
    now: i64,
    next_message: u64,
    next_lease: u64,
    messages: BTreeMap<String, ModelMessage>,
}

impl Model {
    fn message_id(n: u64) -> String {
        format!("m{n:08}")
    }

    fn send(&mut self, delay_secs: u32, body_len: u16) -> String {
        self.next_message += 1;
        let id = Self::message_id(self.next_message);
        self.messages.insert(
            id.clone(),
            ModelMessage {
                body_len: body_len as i64,
                created_at: self.now,
                visible_at: self.now + delay_secs as i64 * 1000,
                attempts: 0,
                lease: None,
                dead_at: None,
            },
        );
        id
    }

    fn lease_blocks(&self, expiry: i64, fault: ModelFault) -> bool {
        expiry > self.now || (fault == ModelFault::LeaseExpiryIgnored)
    }

    fn visible_for_claim(&self, msg: &ModelMessage, fault: ModelFault) -> bool {
        msg.dead_at.is_none()
            && msg.visible_at <= self.now
            && msg
                .lease
                .as_ref()
                .is_none_or(|(_, lease)| !self.lease_blocks(lease.expiry, fault))
    }

    fn claim(&mut self, max: u32, lease_ttl_ms: u32, fault: ModelFault) -> (u64, Vec<String>) {
        self.next_lease += 1;
        let lease_seq = self.next_lease;
        let expiry = self.now + lease_ttl_ms as i64;
        if max == 0 {
            return (lease_seq, Vec::new());
        }
        let mut candidates = self
            .messages
            .iter()
            .filter(|(_, msg)| self.visible_for_claim(msg, fault))
            .map(|(id, msg)| (msg.visible_at, msg.created_at, id.clone()))
            .collect::<Vec<_>>();
        candidates.sort();
        let ids = candidates
            .into_iter()
            .take(max as usize)
            .map(|(_, _, id)| id)
            .collect::<Vec<_>>();
        for id in &ids {
            let msg = self.messages.get_mut(id).expect("candidate exists");
            msg.attempts += 1;
            msg.lease = Some((lease_seq, ModelLease { expiry }));
        }
        (lease_seq, ids)
    }

    fn settleable_leases(&self) -> Vec<u64> {
        let mut leases = self
            .messages
            .values()
            .filter_map(|msg| {
                msg.lease
                    .as_ref()
                    .and_then(|(seq, lease)| (lease.expiry > self.now).then_some(*seq))
            })
            .collect::<Vec<_>>();
        leases.sort_unstable();
        leases.dedup();
        leases
    }

    fn choose_lease(&self, pick: LeasePick) -> Option<u64> {
        let leases = self.settleable_leases();
        match pick {
            LeasePick::Oldest => leases.first().copied(),
            LeasePick::Newest => leases.last().copied(),
        }
    }

    fn choose_ids(&self, lease_seq: u64, pick: MsgPick) -> Vec<String> {
        let mut ids = self
            .messages
            .iter()
            .filter_map(|(id, msg)| {
                msg.lease.as_ref().and_then(|(seq, lease)| {
                    (*seq == lease_seq && lease.expiry > self.now).then_some(id.clone())
                })
            })
            .collect::<Vec<_>>();
        ids.sort();
        match pick {
            MsgPick::All => ids,
            MsgPick::First => ids.into_iter().take(1).collect(),
            MsgPick::Last => ids.into_iter().last().into_iter().collect(),
        }
    }

    fn ack(&mut self, lease_seq: u64, ids: &[String], fault: ModelFault) {
        if fault == ModelFault::AckKeepsMessage {
            return;
        }
        for id in ids {
            let owned = self
                .messages
                .get(id)
                .and_then(|msg| msg.lease.as_ref())
                .is_some_and(|(seq, lease)| *seq == lease_seq && lease.expiry > self.now);
            assert!(owned, "model selected an unowned ack id");
            self.messages.remove(id);
        }
    }

    fn retry_or_release(
        &mut self,
        lease_seq: u64,
        ids: &[String],
        delay_secs: u32,
        release: bool,
        fault: ModelFault,
    ) {
        for id in ids {
            let msg = self.messages.get_mut(id).expect("selected message exists");
            let owned = msg
                .lease
                .as_ref()
                .is_some_and(|(seq, lease)| *seq == lease_seq && lease.expiry > self.now);
            assert!(owned, "model selected an unowned retry/release id");
            msg.lease = None;
            let delay = if fault == ModelFault::RetryDoesNotDelay && !release {
                0
            } else {
                delay_secs
            };
            msg.visible_at = self.now + delay as i64 * 1000;
            if release && fault != ModelFault::ReleaseDoesNotRefund {
                msg.attempts = (msg.attempts - 1).max(0);
            }
        }
    }

    fn dead_letter(&mut self, lease_seq: u64, ids: &[String], fault: ModelFault) {
        for id in ids {
            let msg = self.messages.get_mut(id).expect("selected message exists");
            let owned = msg
                .lease
                .as_ref()
                .is_some_and(|(seq, lease)| *seq == lease_seq && lease.expiry > self.now);
            assert!(owned, "model selected an unowned dead-letter id");
            msg.lease = None;
            // Correct model: the row leaves delivery state but remains as a
            // dead-letter audit row. Wrong model: the audit transition is lost
            // and the row re-enters normal backlog accounting. Either way the
            // first metrics comparison must expose any divergence.
            msg.dead_at = (fault != ModelFault::DeadNotCounted).then_some(self.now);
        }
    }

    fn restart(&mut self, fault: ModelFault) {
        if fault == ModelFault::RestartDropsInFlight {
            let in_flight = self
                .messages
                .iter()
                .filter_map(|(id, msg)| msg.lease.as_ref().map(|_| id.clone()))
                .collect::<Vec<_>>();
            for id in in_flight {
                self.messages.remove(&id);
            }
        }
    }

    fn counts(&self, fault: ModelFault) -> ModelCounts {
        let mut counts = ModelCounts::default();
        for msg in self.messages.values() {
            if msg.dead_at.is_some() {
                counts.dead += 1;
                continue;
            }
            counts.backlog += 1;
            counts.bytes += msg.body_len;
            counts.oldest = Some(
                counts
                    .oldest
                    .map_or(msg.created_at, |old: i64| old.min(msg.created_at)),
            );
            let blocked = msg
                .lease
                .as_ref()
                .is_some_and(|(_, lease)| self.lease_blocks(lease.expiry, fault));
            if blocked {
                counts.in_flight += 1;
            } else if msg.visible_at <= self.now {
                counts.visible += 1;
            } else {
                counts.delayed += 1;
            }
        }
        counts
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ModelCounts {
    backlog: i64,
    bytes: i64,
    visible: i64,
    in_flight: i64,
    delayed: i64,
    dead: i64,
    oldest: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RunStats {
    sends: usize,
    claims: usize,
    claimed_messages: usize,
    acks: usize,
    retries: usize,
    releases: usize,
    dead_letters: usize,
    invalid_settlements: usize,
    restarts: usize,
}

struct Harness {
    root: std::path::PathBuf,
    backend: Option<SqliteQueueBackend>,
    lease_ids: HashMap<u64, String>,
}

impl Harness {
    fn new(root: std::path::PathBuf) -> Self {
        let backend = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(root.join("dbs"))));
        Self {
            root,
            backend: Some(backend),
            lease_ids: HashMap::new(),
        }
    }

    fn backend(&self) -> &SqliteQueueBackend {
        self.backend.as_ref().expect("backend open")
    }

    fn restart(&mut self) {
        self.backend = None;
        self.backend = Some(SqliteQueueBackend::new(Arc::new(EngineRegistry::new(
            self.root.join("dbs"),
        ))));
    }
}

fn queue() -> QueueId {
    QueueId::parse(&"q".repeat(26)).unwrap()
}

fn splitmix(seed: u64, index: u64) -> u64 {
    let mut z = seed
        .max(1)
        .wrapping_add(0x9e3779b97f4a7c15u64.wrapping_mul(index + 1));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

fn generate(seed: u64, len: usize) -> Vec<Op> {
    let mut out = Vec::new();
    for index in 0..len {
        let z = splitmix(seed, index as u64);
        let pick = |salt: u64| splitmix(z, salt);
        let lease = if z % 2 == 0 {
            LeasePick::Oldest
        } else {
            LeasePick::Newest
        };
        let messages = match z % 3 {
            0 => MsgPick::All,
            1 => MsgPick::First,
            _ => MsgPick::Last,
        };
        let invalid_lease = z % 17 == 0;
        out.push(match z % 10 {
            0 | 1 | 2 => Op::Send {
                delay_secs: (z % 4) as u32,
                body_len: (1 + z % 17) as u16,
            },
            3 => Op::Claim {
                max: (z % 5) as u32,
                lease_ttl_ms: (250 + z % 1_750) as u32,
            },
            4 => Op::Ack {
                lease,
                messages,
                invalid_lease,
            },
            5 => Op::Retry {
                lease,
                messages,
                delay_secs: (z % 4) as u32,
                invalid_lease,
            },
            6 => Op::Release {
                lease,
                messages,
                delay_secs: (z % 3) as u32,
                invalid_lease,
            },
            7 => Op::DeadLetter {
                lease,
                messages,
                invalid_lease,
            },
            8 => Op::Restart,
            _ => Op::AdvanceMs {
                ms: (100 + pick(9) % 2_400) as u32,
            },
        });
    }
    // Every replay seed contains persistence exercise even if the random prefix
    // did not choose one; placement is deterministic and part of the seed format.
    out.insert(len / 2, Op::Restart);
    out.push(Op::Restart);
    out
}

async fn compare_counts(
    harness: &Harness,
    model: &Model,
    fault: ModelFault,
    op_index: usize,
) -> Result<(), String> {
    let actual = harness
        .backend()
        .metrics(&queue(), model.now)
        .await
        .map_err(|e| format!("metrics failed at op {op_index}: {e:?}"))?;
    let expected = model.counts(fault);
    let mismatch = actual.backlog_count != expected.backlog
        || actual.backlog_bytes != expected.bytes
        || actual.visible_count != expected.visible
        || actual.in_flight_count != expected.in_flight
        || actual.delayed_count != expected.delayed
        || actual.dead_count != expected.dead
        || actual.oldest_message_timestamp_ms != expected.oldest;
    if mismatch {
        return Err(format!(
            "state mismatch at op {op_index}: actual backlog={} bytes={} visible={} inflight={} delayed={} dead={} oldest={:?}; model backlog={} bytes={} visible={} inflight={} delayed={} dead={} oldest={:?} now={}",
            actual.backlog_count,
            actual.backlog_bytes,
            actual.visible_count,
            actual.in_flight_count,
            actual.delayed_count,
            actual.dead_count,
            actual.oldest_message_timestamp_ms,
            expected.backlog,
            expected.bytes,
            expected.visible,
            expected.in_flight,
            expected.delayed,
            expected.dead,
            expected.oldest,
            model.now
        ));
    }
    Ok(())
}

fn settlement_selection(
    model: &Model,
    lease_pick: LeasePick,
    msg_pick: MsgPick,
) -> Option<(u64, Vec<String>)> {
    let lease_seq = model.choose_lease(lease_pick)?;
    let ids = model.choose_ids(lease_seq, msg_pick);
    (!ids.is_empty()).then_some((lease_seq, ids))
}

fn invalid_lease_id(valid: Option<&str>) -> String {
    match valid {
        Some(lease) if lease.len() > 8 => format!("{}x", &lease[..lease.len() - 1]),
        _ => "invalidlease".to_string(),
    }
}

async fn check_sequence(seq: &[Op], fault: ModelFault) -> Result<RunStats, String> {
    let tmp = tempfile::tempdir().unwrap();
    let mut harness = Harness::new(tmp.path().to_path_buf());
    let mut model = Model::default();
    let mut stats = RunStats::default();
    let q = queue();

    for (index, op) in seq.iter().enumerate() {
        match *op {
            Op::AdvanceMs { ms } => model.now += ms as i64,
            Op::Send {
                delay_secs,
                body_len,
            } => {
                let id = model.send(delay_secs, body_len);
                let result = harness
                    .backend()
                    .send(
                        &q,
                        &[IncomingMsg {
                            id: Some(id),
                            body: vec![b'x'; body_len as usize],
                            content_type: "bytes".into(),
                            delay_secs,
                            timestamp_ms: None,
                        }],
                        model.now,
                    )
                    .await
                    .map_err(|e| format!("send failed at op {index}: {e:?}"))?;
                if result.inserted != 1 || result.duplicates != 0 {
                    return Err(format!(
                        "send result mismatch at op {index}: inserted={} duplicates={}",
                        result.inserted, result.duplicates
                    ));
                }
                stats.sends += 1;
            }
            Op::Claim { max, lease_ttl_ms } => {
                let (lease_seq, expected_ids) = model.claim(max, lease_ttl_ms, fault);
                let actual = harness
                    .backend()
                    .claim(
                        &q,
                        "model-dispatcher",
                        300_000,
                        max,
                        None,
                        lease_ttl_ms as i64,
                        model.now,
                    )
                    .await
                    .map_err(|e| format!("claim failed at op {index}: {e:?}"))?;
                let actual_ids = actual
                    .messages
                    .iter()
                    .map(|msg| msg.id.clone())
                    .collect::<Vec<_>>();
                if actual_ids != expected_ids {
                    return Err(format!(
                        "claim ids mismatch at op {index}: actual={actual_ids:?}; model={expected_ids:?}"
                    ));
                }
                if !actual_ids.is_empty() {
                    harness.lease_ids.insert(lease_seq, actual.lease_id.clone());
                    for (claimed, model_id) in actual.messages.iter().zip(expected_ids.iter()) {
                        let expected_attempts = model.messages[model_id].attempts;
                        if claimed.attempts != expected_attempts {
                            return Err(format!(
                                "attempt mismatch at op {index} for {model_id}: actual={} model={}",
                                claimed.attempts, expected_attempts
                            ));
                        }
                    }
                }
                stats.claims += 1;
                stats.claimed_messages += actual_ids.len();
            }
            Op::Ack {
                lease,
                messages,
                invalid_lease,
            }
            | Op::Retry {
                lease,
                messages,
                invalid_lease,
                ..
            }
            | Op::Release {
                lease,
                messages,
                invalid_lease,
                ..
            }
            | Op::DeadLetter {
                lease,
                messages,
                invalid_lease,
            } => {
                let selected = settlement_selection(&model, lease, messages);
                if let Some((lease_seq, ids)) = selected {
                    let valid_lease = harness.lease_ids.get(&lease_seq).cloned();
                    let lease_id = if invalid_lease {
                        invalid_lease_id(valid_lease.as_deref())
                    } else {
                        valid_lease.ok_or_else(|| format!("missing actual lease at op {index}"))?
                    };
                    let result = match *op {
                        Op::Ack { .. } => {
                            harness.backend().ack(&q, &lease_id, &ids, model.now).await
                        }
                        Op::Retry { delay_secs, .. } => {
                            let items = ids
                                .iter()
                                .cloned()
                                .map(|id| (id, delay_secs))
                                .collect::<Vec<_>>();
                            harness
                                .backend()
                                .retry(&q, &lease_id, &items, model.now)
                                .await
                        }
                        Op::Release { delay_secs, .. } => {
                            let items = ids
                                .iter()
                                .cloned()
                                .map(|id| (id, delay_secs))
                                .collect::<Vec<_>>();
                            harness
                                .backend()
                                .release(&q, &lease_id, &items, model.now)
                                .await
                        }
                        Op::DeadLetter { .. } => {
                            harness
                                .backend()
                                .dead_letter(&q, &lease_id, &ids, "model dead-letter", model.now)
                                .await
                        }
                        _ => unreachable!(),
                    };
                    if invalid_lease {
                        if !matches!(result, Err(QueueError::LeaseLost)) {
                            return Err(format!(
                                "invalid lease at op {index} was not rejected as LeaseLost: {result:?}"
                            ));
                        }
                        stats.invalid_settlements += 1;
                        // Model state intentionally unchanged. Metrics below prove
                        // settlement was atomic rather than partially applied.
                    } else {
                        let settled = result
                            .map_err(|e| format!("settlement failed at op {index}: {e:?}"))?;
                        if settled as usize != ids.len() {
                            return Err(format!(
                                "settlement count mismatch at op {index}: actual={settled} model={}",
                                ids.len()
                            ));
                        }
                        match *op {
                            Op::Ack { .. } => {
                                model.ack(lease_seq, &ids, fault);
                                stats.acks += ids.len();
                            }
                            Op::Retry { delay_secs, .. } => {
                                model.retry_or_release(lease_seq, &ids, delay_secs, false, fault);
                                stats.retries += ids.len();
                            }
                            Op::Release { delay_secs, .. } => {
                                model.retry_or_release(lease_seq, &ids, delay_secs, true, fault);
                                stats.releases += ids.len();
                            }
                            Op::DeadLetter { .. } => {
                                model.dead_letter(lease_seq, &ids, fault);
                                stats.dead_letters += ids.len();
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
            Op::Restart => {
                model.restart(fault);
                harness.restart();
                stats.restarts += 1;
            }
        }
        compare_counts(&harness, &model, fault, index).await?;
    }
    Ok(stats)
}

async fn minimize(seq: &[Op], fault: ModelFault) -> Vec<Op> {
    let mut current = seq.to_vec();
    let mut index = 0;
    while index < current.len() {
        let mut candidate = current.clone();
        candidate.remove(index);
        if check_sequence(&candidate, fault).await.is_err() {
            current = candidate;
        } else {
            index += 1;
        }
    }
    current
}

#[derive(Deserialize)]
struct SeedFile {
    seeds: Vec<SeedSpec>,
}

#[derive(Deserialize)]
struct SeedSpec {
    seed: u64,
    length: usize,
}

#[tokio::test]
async fn seeded_queue_state_sequences_match_independent_model_across_restarts() {
    let seed_file: SeedFile =
        serde_json::from_str(include_str!("../../contract/queue-model-seeds.v1.json"))
            .expect("queue model seed corpus parses");
    assert!(
        seed_file.seeds.len() >= 3,
        "seed corpus must not shrink below three seeds"
    );
    let mut aggregate = RunStats::default();
    for spec in seed_file.seeds {
        let seq = generate(spec.seed, spec.length);
        let stats = check_sequence(&seq, ModelFault::None)
            .await
            .unwrap_or_else(|error| {
                panic!("seed {} sequence {:?} failed: {error}", spec.seed, seq)
            });
        aggregate.sends += stats.sends;
        aggregate.claims += stats.claims;
        aggregate.claimed_messages += stats.claimed_messages;
        aggregate.acks += stats.acks;
        aggregate.retries += stats.retries;
        aggregate.releases += stats.releases;
        aggregate.dead_letters += stats.dead_letters;
        aggregate.invalid_settlements += stats.invalid_settlements;
        aggregate.restarts += stats.restarts;
        println!("queue-model seed {} stats: {stats:?}", spec.seed);
    }
    println!("queue-model aggregate stats: {aggregate:?}");
    // Coverage counters guard the seed corpus itself: a future generator edit
    // must not turn this into a send/visibility-only pilot while keeping the
    // test name unchanged.
    assert!(
        aggregate.sends >= 10,
        "seed corpus sends too little: {aggregate:?}"
    );
    assert!(
        aggregate.claimed_messages > 0,
        "no messages claimed: {aggregate:?}"
    );
    assert!(
        aggregate.acks > 0,
        "no ack settlement covered: {aggregate:?}"
    );
    assert!(
        aggregate.retries > 0,
        "no retry settlement covered: {aggregate:?}"
    );
    assert!(
        aggregate.releases > 0,
        "no release/fault-return covered: {aggregate:?}"
    );
    assert!(
        aggregate.dead_letters > 0,
        "no dead-letter covered: {aggregate:?}"
    );
    assert!(
        aggregate.invalid_settlements > 0,
        "no invalid lease fault covered: {aggregate:?}"
    );
    assert!(
        aggregate.restarts >= 8,
        "restart persistence under-covered: {aggregate:?}"
    );
}

#[tokio::test]
async fn invalid_lease_fault_is_rejected_atomically() {
    let seq = vec![
        Op::Send {
            delay_secs: 0,
            body_len: 3,
        },
        Op::Send {
            delay_secs: 0,
            body_len: 5,
        },
        Op::Claim {
            max: 2,
            lease_ttl_ms: 5_000,
        },
        Op::Retry {
            lease: LeasePick::Newest,
            messages: MsgPick::All,
            delay_secs: 2,
            invalid_lease: true,
        },
        Op::AdvanceMs { ms: 100 },
    ];
    check_sequence(&seq, ModelFault::None)
        .await
        .unwrap_or_else(|error| panic!("invalid lease atomicity sequence failed: {error}"));
}

#[tokio::test]
async fn wrong_models_are_detected_and_shrinking_preserves_failure() {
    let base = vec![
        Op::AdvanceMs { ms: 100 },
        Op::Send {
            delay_secs: 0,
            body_len: 3,
        },
        Op::AdvanceMs { ms: 100 },
        Op::Claim {
            max: 1,
            lease_ttl_ms: 5_000,
        },
        Op::Retry {
            lease: LeasePick::Newest,
            messages: MsgPick::All,
            delay_secs: 2,
            invalid_lease: false,
        },
        Op::AdvanceMs { ms: 500 },
    ];
    assert!(
        check_sequence(&base, ModelFault::None).await.is_ok(),
        "correct model control must pass"
    );
    let error = check_sequence(&base, ModelFault::RetryDoesNotDelay)
        .await
        .expect_err("wrong retry model must fail");
    assert!(error.contains("state mismatch"), "{error}");
    let minimized = minimize(&base, ModelFault::RetryDoesNotDelay).await;
    assert!(check_sequence(&minimized, ModelFault::RetryDoesNotDelay)
        .await
        .is_err());
    assert!(
        minimized.len() < base.len(),
        "minimizer did not shrink: {minimized:?}"
    );
    assert!(
        minimized.iter().any(|op| matches!(op, Op::Retry { .. })),
        "minimized sequence must retain retry: {minimized:?}"
    );

    for (fault, seq, label) in [
        (
            ModelFault::ReleaseDoesNotRefund,
            vec![
                Op::Send {
                    delay_secs: 0,
                    body_len: 1,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 5_000,
                },
                Op::Release {
                    lease: LeasePick::Newest,
                    messages: MsgPick::All,
                    delay_secs: 0,
                    invalid_lease: false,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 5_000,
                },
            ],
            "release attempt refund",
        ),
        (
            ModelFault::AckKeepsMessage,
            vec![
                Op::Send {
                    delay_secs: 0,
                    body_len: 1,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 5_000,
                },
                Op::Ack {
                    lease: LeasePick::Newest,
                    messages: MsgPick::All,
                    invalid_lease: false,
                },
            ],
            "ack deletion",
        ),
        (
            ModelFault::DeadNotCounted,
            vec![
                Op::Send {
                    delay_secs: 0,
                    body_len: 1,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 5_000,
                },
                Op::DeadLetter {
                    lease: LeasePick::Newest,
                    messages: MsgPick::All,
                    invalid_lease: false,
                },
            ],
            "dead-letter audit count",
        ),
        (
            ModelFault::RestartDropsInFlight,
            vec![
                Op::Send {
                    delay_secs: 0,
                    body_len: 1,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 5_000,
                },
                Op::Restart,
            ],
            "restart persistence",
        ),
        (
            ModelFault::LeaseExpiryIgnored,
            vec![
                Op::Send {
                    delay_secs: 0,
                    body_len: 1,
                },
                Op::Claim {
                    max: 1,
                    lease_ttl_ms: 300,
                },
                Op::AdvanceMs { ms: 400 },
            ],
            "lease expiry visibility",
        ),
    ] {
        assert!(
            check_sequence(&seq, ModelFault::None).await.is_ok(),
            "correct control for {label} must pass"
        );
        assert!(
            check_sequence(&seq, fault).await.is_err(),
            "wrong model for {label} must fail"
        );
    }
}
