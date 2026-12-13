//! `of tail` JSON output against a stub control-plane SSE peer.
//!
//! The peer is attacker-controlled (or relays text an end user controls),
//! so its stream bytes must never drive the operator's terminal. The
//! fixture is entirely local: one ephemeral loopback listener and a
//! dummy bearer token, no deployed endpoint or real credential.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use of_local::plane::{PlaneClient, PlaneProfile};
use of_local::plane_tail::{tail_run, TailFormat};

fn stub_sse(body: String) -> String {
    let lis = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = lis.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = lis.accept() {
            let mut req = [0u8; 4096];
            let _ = s.read(&mut req);
            let head = "HTTP/1.0 200 OK\r\n\
                        content-type: text/event-stream\r\n\
                        connection: close\r\n\r\n";
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body.as_bytes());
        }
    });
    addr
}

fn client(addr: &str) -> PlaneClient {
    PlaneClient::new(&PlaneProfile {
        url: format!("http://{addr}"),
        token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        cell_id: None,
        team_id: None,
    })
    .unwrap()
}

#[tokio::test]
async fn tail_json_mode_escapes_control_text_from_the_plane() {
    // Raw ESC OSC, BEL and C1 CSI inside a relayed JSON string, plus a
    // newline split across two SSE data lines (which the parser joins
    // with `\n`) so a record can try to forge a second output line.
    let head = "before\u{1b}]0;owned\u{7}\u{9b}2J";
    let raw = format!("{head}\nPROOF");
    let body = format!("event: log\ndata: {{\"message\":\"{head}\ndata: PROOF\"}}\n\n");
    let addr = stub_sse(body);

    let mut out: Vec<u8> = Vec::new();
    let path = "/api/v1/observability/tail?workers=team%3Aworker";
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        tail_run(&mut out, &client(&addr), path, TailFormat::Json),
    )
    .await;

    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.trim_end_matches('\n').chars().any(char::is_control),
        "control bytes reached the terminal: {text:?}"
    );
    assert_eq!(text.lines().count(), 1, "one event, one line: {text:?}");
    let value: serde_json::Value = serde_json::from_str(text.lines().next().unwrap())
        .unwrap_or_else(|e| panic!("bad json line ({e}): {text:?}"));
    assert_eq!(value["message"], raw);
}
