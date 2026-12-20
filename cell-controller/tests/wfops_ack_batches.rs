//! Generic cell-ops ack batching against the public wire types.

use cell_controller::wfops::{ack_batches, CellOpAck, CELL_OPS_ACK_BATCH_BYTES};

#[test]
fn ack_batches_respect_byte_budget() {
    let big = |seq: i64| CellOpAck {
        bookmark: None,
        seq,
        status: "DONE",
        result: Some(serde_json::json!({ "v": "x".repeat(1900 * 1024) })),
        error: None,
    };
    let acks: Vec<CellOpAck> = (1..=64).map(big).collect();
    let ranges = ack_batches(&acks, CELL_OPS_ACK_BATCH_BYTES);
    assert!(ranges.len() > 1);
    let mut covered = 0;
    for r in &ranges {
        let body = serde_json::to_vec(&serde_json::json!({ "acks": &acks[r.clone()] })).unwrap();
        assert!(body.len() <= 16 * 1024 * 1024, "batch {} bytes", body.len());
        assert_eq!(r.start, covered);
        covered = r.end;
    }
    assert_eq!(covered, 64);
    // Small acks stay in one POST.
    let small: Vec<CellOpAck> = (1..=64)
        .map(|seq| CellOpAck {
            bookmark: None,
            seq,
            status: "DONE",
            result: None,
            error: None,
        })
        .collect();
    assert_eq!(ack_batches(&small, CELL_OPS_ACK_BATCH_BYTES), vec![0..64]);
    assert!(ack_batches(&[], CELL_OPS_ACK_BATCH_BYTES).is_empty());
}
