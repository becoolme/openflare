//! `of logs` client: tail_once against a stub control listener and
//! the follow loop's termination paths (max_polls + stop flag).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use of_local::logtail::{
    logs_run, tail_once, LogsOpts, MAX_TAIL_BOOT_ID_BYTES, MAX_TAIL_MESSAGE_BYTES,
    MAX_TAIL_RECORDS, MAX_TAIL_RESPONSE_BYTES,
};

/// One-shot HTTP server: reads one request, replies with `body`.
fn stub_server(body: &'static str, status: &'static str) -> (String, Arc<AtomicUsize>) {
    stub_server_owned(body.to_string(), status)
}

/// One-shot HTTP server for bodies built at runtime (oversized cases).
fn stub_server_owned(body: String, status: &'static str) -> (String, Arc<AtomicUsize>) {
    let lis = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = lis.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = lis.accept() {
            hits2.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.0 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (addr, hits)
}

const TAIL_BODY: &str = r#"{"bootId":"b1","records":[{"seq":7,"workerId":"w1","tsMs":1700000000000,"level":"error","kind":"exception","message":"boom","status":500,"truncated":false}],"nextSeq":7}"#;

#[test]
fn tail_once_parses_records_and_cursor() {
    let (addr, hits) = stub_server(TAIL_BODY, "200 OK");
    let r = tail_once(&addr, "w1", None, 0, 100).unwrap().unwrap();
    assert_eq!(r.records.len(), 1);
    assert_eq!(r.records[0].message, "boom");
    assert_eq!(r.records[0].level, "error");
    assert_eq!(r.next_seq, 7);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn tail_once_404_is_none_not_error() {
    let (addr, _) = stub_server("{\"error\":{\"code\":\"unknown_worker\"}}", "404 Not Found");
    let r = tail_once(&addr, "ghost", None, 0, 100).unwrap();
    assert!(r.is_none());
}

#[test]
fn tail_once_error_status_is_typed() {
    let (addr, _) = stub_server("{}", "500 Internal Server Error");
    assert!(tail_once(&addr, "w1", None, 0, 100).is_err());
}

#[test]
fn logs_run_prints_and_terminates_on_max_polls() {
    let (addr, hits) = stub_server(TAIL_BODY, "200 OK");
    let mut out: Vec<u8> = Vec::new();
    let opts = LogsOpts {
        follow: true,
        color: false,
        poll: std::time::Duration::from_millis(10),
        max_polls: Some(3),
        ..Default::default()
    };
    logs_run(&mut out, &addr, "w1", &opts).unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("ERROR"), "got: {text}");
    assert!(text.contains("boom"), "got: {text}");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn logs_run_json_mode_emits_one_object_per_record() {
    let (addr, _) = stub_server(TAIL_BODY, "200 OK");
    let mut out: Vec<u8> = Vec::new();
    let opts = LogsOpts {
        json: true,
        ..Default::default()
    };
    logs_run(&mut out, &addr, "w1", &opts).unwrap();
    let text = String::from_utf8_lossy(&out);
    let line = text.lines().next().unwrap();
    let v: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(v["message"], "boom");
    assert_eq!(v["level"], "error");
}

#[test]
fn logs_run_stop_flag_ends_follow() {
    let (addr, _) = stub_server(TAIL_BODY, "200 OK");
    let mut out: Vec<u8> = Vec::new();
    let stop = Arc::new(AtomicBool::new(true));
    let opts = LogsOpts {
        follow: true,
        poll: std::time::Duration::from_millis(10),
        stop: Some(stop),
        // no max_polls — the flag alone must end the loop
        ..Default::default()
    };
    logs_run(&mut out, &addr, "w1", &opts).unwrap();
}

fn tail_body_with_records(n: usize, message: &str) -> String {
    let rec = |seq: u64| {
        serde_json::json!({
            "seq": seq,
            "workerId": "w1",
            "tsMs": 1700000000000u64,
            "level": "info",
            "kind": "log",
            "message": message,
            "truncated": false,
        })
        .to_string()
    };
    let records: Vec<String> = (1..=n).map(|i| rec(i as u64)).collect();
    format!(
        r#"{{"bootId":"b1","records":[{}],"nextSeq":{n}}}"#,
        records.join(",")
    )
}

#[test]
fn tail_once_rejects_response_over_the_wire_cap() {
    // A hostile/buggy listener streaming more than the cap: the client
    // must refuse after reading at most cap+1 bytes, not buffer it all.
    let body = "x".repeat(MAX_TAIL_RESPONSE_BYTES + 1);
    let (addr, _) = stub_server_owned(body, "200 OK");
    assert!(tail_once(&addr, "w1", None, 0, 100).is_err());
}

#[test]
fn tail_once_rejects_more_records_than_requested_or_the_hub_clamp() {
    // More records than the requested limit (2 requested, 3 returned).
    let (addr, _) = stub_server_owned(tail_body_with_records(3, "m"), "200 OK");
    assert!(tail_once(&addr, "w1", None, 0, 2).is_err());
    // More than the hub clamp even when the request asks for more.
    let (addr, _) = stub_server_owned(tail_body_with_records(MAX_TAIL_RECORDS + 1, "m"), "200 OK");
    assert!(tail_once(&addr, "w1", None, 0, usize::MAX).is_err());
}

#[test]
fn tail_once_rejects_over_cap_message_but_accepts_at_cap() {
    let over = tail_body_with_records(1, &"x".repeat(MAX_TAIL_MESSAGE_BYTES + 1));
    let (addr, _) = stub_server_owned(over, "200 OK");
    assert!(tail_once(&addr, "w1", None, 0, 100).is_err());

    let at_cap = tail_body_with_records(1, &"x".repeat(MAX_TAIL_MESSAGE_BYTES));
    let (addr, _) = stub_server_owned(at_cap, "200 OK");
    let r = tail_once(&addr, "w1", None, 0, 100).unwrap().unwrap();
    assert_eq!(r.records[0].message.len(), MAX_TAIL_MESSAGE_BYTES);
}

#[test]
fn tail_once_rejects_over_cap_boot_id() {
    let body = format!(
        r#"{{"bootId":"{}","records":[],"nextSeq":0}}"#,
        "b".repeat(MAX_TAIL_BOOT_ID_BYTES + 1)
    );
    let (addr, _) = stub_server_owned(body, "200 OK");
    assert!(tail_once(&addr, "w1", None, 0, 100).is_err());
}

#[test]
fn logs_run_escapes_control_characters_from_relayed_records() {
    // A Worker controls its log text (request headers/bodies are a
    // common source) and the host ingest keeps every control character
    // except NUL. None of it may reach the operator's terminal raw:
    // ESC for CSI/OSC, BEL, CR to forge a line, C1 CSI, DEL, newline.
    let body = serde_json::json!({
        "bootId": "b1",
        "records": [{
            "seq": 1,
            "workerId": "w1",
            "tsMs": 1700000000000u64,
            "level": "info\u{1b}[2J",
            "kind": "log",
            "message": "before\u{1b}]0;owned\u{7}\u{1b}[2Jafter\rERROR fake\u{9b}31m\u{7f}x\ny",
            "outcome": "ok\u{1b}]52;c;ZXZpbA==\u{7}",
            "status": 200,
            "code": "c\u{1b}[0m",
            "truncated": false
        }],
        "nextSeq": 1
    })
    .to_string();
    let (addr, _) = stub_server_owned(body, "200 OK");
    let mut out: Vec<u8> = Vec::new();
    let opts = LogsOpts::default();
    logs_run(&mut out, &addr, "w1", &opts).unwrap();

    let text = String::from_utf8_lossy(&out);
    // The only control byte is the line terminator `writeln!` adds.
    assert!(
        !text.trim_end_matches('\n').chars().any(char::is_control),
        "control bytes reached the terminal: {text:?}"
    );
    assert_eq!(text.lines().count(), 1, "one record must stay one line");
    assert!(
        text.contains("before\\u{1b}]0;owned\\u{7}\\u{1b}[2Jafter\\rERROR fake\\u{9b}31m"),
        "message must stay visible as escapes: {text:?}"
    );
    assert!(text.contains("INFO\\u{1b}[2J"), "level: {text:?}");
    assert!(text.contains("[c\\u{1b}[0m]"), "code: {text:?}");
    assert!(
        text.contains("(ok\\u{1b}]52;c;ZXZpbA==\\u{7} 200)"),
        "outcome: {text:?}"
    );
}

#[test]
fn logs_run_level_filter_suppresses_other_levels() {
    let (addr, _) = stub_server(TAIL_BODY, "200 OK");
    let mut out: Vec<u8> = Vec::new();
    let opts = LogsOpts {
        level: Some("warn".into()),
        ..Default::default()
    };
    logs_run(&mut out, &addr, "w1", &opts).unwrap();
    assert!(out.is_empty(), "error record must not pass --level warn");
}
