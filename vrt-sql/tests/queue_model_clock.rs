//! F/pilot: state-machine sequence testing of queue delay metrics with an
//! explicit controlled clock. Sequences are generated deterministically;
//! when a sequence violates the independent model the harness greedily
//! minimizes it before reporting. The negative control uses a deliberately
//! wrong model and proves that detection/minimization are not vacuous.

use std::sync::Arc;
use vrt_sql::engine::EngineRegistry;
use vrt_sql::queue::{IncomingMsg, QueueBackend, QueueId, SqliteQueueBackend};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    AdvanceMs(u32),
    Send { delay_secs: u32 },
}

#[derive(Clone, Debug)]
struct ModelMsg {
    visible_at: i64,
}

#[derive(Clone, Debug, Default)]
struct Model {
    now: i64,
    messages: Vec<ModelMsg>,
}

impl Model {
    fn apply(&mut self, op: &Op, ignore_delay: bool) {
        match *op {
            Op::AdvanceMs(ms) => self.now += ms as i64,
            Op::Send { delay_secs } => {
                let delay = if ignore_delay { 0 } else { delay_secs };
                self.messages.push(ModelMsg {
                    visible_at: self.now + delay as i64 * 1000,
                });
            }
        }
    }
    fn counts(&self) -> (i64, i64, i64) {
        let visible = self
            .messages
            .iter()
            .filter(|m| m.visible_at <= self.now)
            .count() as i64;
        let delayed = self
            .messages
            .iter()
            .filter(|m| m.visible_at > self.now)
            .count() as i64;
        (self.messages.len() as i64, visible, delayed)
    }
}

fn generate(seed: u64, len: usize) -> Vec<Op> {
    let mut state = seed.max(1);
    let mut out = Vec::new();
    for _ in 0..len {
        // splitmix64-style deterministic generator: replayable without any wall-clock input.
        state = state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        if z % 3 == 0 {
            out.push(Op::AdvanceMs((z % 1_501) as u32));
        } else {
            out.push(Op::Send {
                delay_secs: (z % 4) as u32,
            });
        }
    }
    out
}

async fn check_sequence(seq: &[Op], ignore_delay: bool) -> Result<(), String> {
    let tmp = tempfile::tempdir().unwrap();
    let backend = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("dbs"))));
    let queue = QueueId::parse(&"q".repeat(26)).unwrap();
    let mut model = Model::default();
    let mut sent = 0usize;
    for (index, op) in seq.iter().enumerate() {
        model.apply(op, ignore_delay);
        match *op {
            Op::AdvanceMs(_) => {}
            Op::Send { delay_secs } => {
                sent += 1;
                backend
                    .send(
                        &queue,
                        &[IncomingMsg {
                            id: Some(format!("m{sent:08}")),
                            body: b"x".to_vec(),
                            content_type: "bytes".into(),
                            delay_secs,
                            timestamp_ms: None,
                        }],
                        model.now,
                    )
                    .await
                    .map_err(|e| format!("send failed at op {index}: {e:?}"))?;
            }
        }
        let metrics = backend
            .metrics(&queue, model.now)
            .await
            .map_err(|e| format!("metrics failed: {e:?}"))?;
        let (backlog, visible, delayed) = model.counts();
        if metrics.backlog_count != backlog
            || metrics.visible_count != visible
            || metrics.delayed_count != delayed
            || metrics.in_flight_count != 0
        {
            return Err(format!(
                "state mismatch at op {index}: actual backlog={} visible={} delayed={} inflight={}; model backlog={} visible={} delayed={} now={}",
                metrics.backlog_count,
                metrics.visible_count,
                metrics.delayed_count,
                metrics.in_flight_count,
                backlog,
                visible,
                delayed,
                model.now
            ));
        }
    }
    Ok(())
}

async fn minimize(seq: &[Op], ignore_delay: bool) -> Vec<Op> {
    let mut current = seq.to_vec();
    let mut index = 0;
    while index < current.len() {
        let mut candidate = current.clone();
        candidate.remove(index);
        if check_sequence(&candidate, ignore_delay).await.is_err() {
            current = candidate;
        } else {
            index += 1;
        }
    }
    current
}

#[tokio::test]
async fn generated_delay_sequences_match_independent_state_model() {
    for seed in [7, 19, 43] {
        let seq = generate(seed, 45);
        check_sequence(&seq, false)
            .await
            .unwrap_or_else(|error| panic!("seed {seed} sequence {seq:?} failed: {error}"));
    }
}

#[tokio::test]
async fn wrong_delay_model_is_detected_and_shrunk() {
    // Sensitivity control: a model that ignores delivery delay disagrees with
    // the implementation whenever a delayed send is followed by metrics before
    // its due time. The minimizer must preserve the failure while removing
    // irrelevant prefix/suffix operations.
    let seq = vec![
        Op::Send { delay_secs: 0 },
        Op::Send { delay_secs: 2 },
        Op::AdvanceMs(500),
        Op::Send { delay_secs: 0 },
    ];
    assert!(
        check_sequence(&seq, false).await.is_ok(),
        "correct model control must pass"
    );
    let error = check_sequence(&seq, true)
        .await
        .expect_err("wrong model must fail");
    assert!(error.contains("state mismatch"), "{error}");
    let minimized = minimize(&seq, true).await;
    assert!(check_sequence(&minimized, true).await.is_err());
    assert!(
        minimized.len() < seq.len(),
        "minimizer did not shrink: {minimized:?}"
    );
    assert!(
        minimized
            .iter()
            .any(|op| matches!(op, Op::Send { delay_secs } if *delay_secs > 0)),
        "minimized sequence must retain the delayed send: {minimized:?}"
    );
}
