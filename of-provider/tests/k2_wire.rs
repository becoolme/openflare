//! K2 provider `/send` validation: the record-count ceiling is enforced
//! before any record is decoded or forwarded to of-sql.

use of_provider::k2::{validate_send_body, K2_BATCH_MAX_RECORDS};

fn send_body(content: &str, count: usize) -> Vec<u8> {
    let records = vec![serde_json::json!({ "content": content }); count];
    serde_json::to_vec(&serde_json::json!({ "records": records })).unwrap()
}

#[test]
fn batch_record_count_boundary() {
    let at_limit = send_body("", K2_BATCH_MAX_RECORDS);
    let wire = validate_send_body(&at_limit).expect("a batch at the limit is accepted");
    assert_eq!(
        wire["records"].as_array().unwrap().len(),
        K2_BATCH_MAX_RECORDS
    );

    let over_limit = send_body("", K2_BATCH_MAX_RECORDS + 1);
    let (status, err) = validate_send_body(&over_limit).unwrap_err();
    assert_eq!(status, 413);
    assert_eq!(err["error"]["code"].as_str(), Some("BATCH_TOO_LARGE"));
    assert_eq!(err["error"]["retryable"].as_bool(), Some(false));
}

#[test]
fn record_count_is_checked_before_record_decoding() {
    // Invalid base64 would be INVALID_RECORD (400) if an element were
    // examined first. The count rejection must win.
    let over_limit = send_body("!", K2_BATCH_MAX_RECORDS + 1);
    let (status, err) = validate_send_body(&over_limit).unwrap_err();
    assert_eq!(status, 413);
    assert_eq!(err["error"]["code"].as_str(), Some("BATCH_TOO_LARGE"));
}
