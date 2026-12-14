//! Test-only pg-wire backend: accepts the startup handshake, then
//! answers simple queries. Per-test switches make a socket fail on the
//! checkout probe or on `DISCARD ALL`, and every statement it sees is
//! recorded so pool ordering (e.g. "reset before reuse") is assertable.
//! Like PostgreSQL 14+, it reports `default_transaction_read_only`
//! through `ParameterStatus` whenever a `SET`/`DISCARD ALL` changes it.
//!
//! Unit tests only — never part of a shipped build.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::pgwire;

/// Counters and failure switches for one mock backend instance.
#[derive(Default)]
pub(crate) struct Mock {
    accepted: AtomicU64,
    pings: AtomicU64,
    resets: AtomicU64,
    ssl_requests: AtomicU64,
    fail_ping: AtomicBool,
    stall_ping: AtomicBool,
    fail_reset: AtomicBool,
    suppress_reports: AtomicBool,
    statements: Mutex<Vec<String>>,
}

impl Mock {
    /// TCP connections accepted (= backend dials).
    pub(crate) fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::SeqCst)
    }

    /// SSLRequest negotiation packets seen (the mock is plaintext-only
    /// and refuses them all with `N` — the documented `prefer`
    /// fallback every pooled test exercises).
    #[allow(dead_code)]
    pub(crate) fn ssl_requests(&self) -> u64 {
        self.ssl_requests.load(Ordering::SeqCst)
    }

    /// `SELECT 1` health checks served.
    pub(crate) fn pings(&self) -> u64 {
        self.pings.load(Ordering::SeqCst)
    }

    /// `DISCARD ALL` statements served.
    pub(crate) fn resets(&self) -> u64 {
        self.resets.load(Ordering::SeqCst)
    }

    /// Every simple-query statement received, in order.
    pub(crate) fn statements(&self) -> Vec<String> {
        self.statements
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Drop the socket when the next `SELECT 1` arrives.
    pub(crate) fn fail_probe(&self, on: bool) {
        self.fail_ping.store(on, Ordering::SeqCst);
    }

    /// Never answer the next `SELECT 1`, while keeping the socket open.
    pub(crate) fn stall_probe(&self, on: bool) {
        self.stall_ping.store(on, Ordering::SeqCst);
    }

    /// Never send `ParameterStatus` (like a pooler that swallows
    /// reports, or PostgreSQL before 14).
    pub(crate) fn suppress_reports(&self, on: bool) {
        self.suppress_reports.store(on, Ordering::SeqCst);
    }

    /// Answer `DISCARD ALL` with an ErrorResponse.
    pub(crate) fn fail_reset(&self, on: bool) {
        self.fail_reset.store(on, Ordering::SeqCst);
    }
}

fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Spawn a mock backend on a loopback port; returns the port and its
/// counters.
pub(crate) async fn backend() -> (u16, Arc<Mock>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock = Arc::new(Mock::default());
    let m = Arc::clone(&mock);
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            m.accepted.fetch_add(1, Ordering::SeqCst);
            let m = Arc::clone(&m);
            tokio::spawn(async move { serve(sock, m).await });
        }
    });
    (port, mock)
}

async fn serve(sock: TcpStream, mock: Arc<Mock>) {
    const SSL_REQUEST: u32 = 808_771_03;
    let (mut rd, mut wr) = sock.into_split();
    // Startup negotiation: u32 length word + body (protocol word +
    // key/value pairs). An SSLRequest is counted and refused with `N`
    // like a PostgreSQL compiled without SSL — the real startup frame
    // then follows on the same plaintext socket.
    for _ in 0..4 {
        let Ok(len) = rd.read_u32().await else {
            return;
        };
        if !(8..=16 * 1024).contains(&len) {
            return;
        }
        let mut body = vec![0u8; (len as usize).saturating_sub(4)];
        if rd.read_exact(&mut body).await.is_err() {
            return;
        }
        let code = body
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0);
        if code == SSL_REQUEST {
            mock.ssl_requests.fetch_add(1, Ordering::SeqCst);
            if wr.write_all(b"N").await.is_err() {
                return;
            }
            continue;
        }
        break;
    }
    if wr
        .write_all(&frame(b'R', &0u32.to_be_bytes()))
        .await
        .is_err()
    {
        return;
    }
    if wr.write_all(&frame(b'Z', b"I")).await.is_err() {
        return;
    }
    // Session value of default_transaction_read_only and the value last
    // reported to the client.
    let mut read_only = false;
    let mut reported = false;
    loop {
        let Ok(msg) = pgwire::read_message(&mut rd).await else {
            return;
        };
        match msg.tag {
            b'Q' => {
                let sql = String::from_utf8_lossy(&msg.body)
                    .trim_end_matches('\0')
                    .to_string();
                mock.statements
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(sql.clone());
                if sql == "SELECT 1" {
                    mock.pings.fetch_add(1, Ordering::SeqCst);
                    if mock.fail_ping.load(Ordering::SeqCst) {
                        return; // the socket dies on the probe
                    }
                    if mock.stall_ping.load(Ordering::SeqCst) {
                        // A silently hung backend: keep the socket open
                        // but never write the probe response. Read until
                        // the client side goes away so the task exits
                        // with the test instead of leaking a parked task.
                        let mut buf = [0u8; 1024];
                        while matches!(rd.read(&mut buf).await, Ok(n) if n > 0) {}
                        return;
                    }
                } else if sql == "DISCARD ALL" {
                    mock.resets.fetch_add(1, Ordering::SeqCst);
                    if mock.fail_reset.load(Ordering::SeqCst) {
                        let _ = wr
                            .write_all(&frame(b'E', b"SERROR\0CXX000\0Mreset\0\0"))
                            .await;
                        let _ = wr.write_all(&frame(b'Z', b"I")).await;
                        continue;
                    }
                }
                for stmt in sql.split(';').map(str::trim) {
                    match stmt {
                        "SET default_transaction_read_only = on" => read_only = true,
                        "SET default_transaction_read_only = off" | "DISCARD ALL" => {
                            read_only = false
                        }
                        _ => {}
                    }
                }
                if sql.starts_with("SELECT 'of pgproxy ") {
                    // The read-only gate's substitute: like PostgreSQL,
                    // fail the text-to-int cast.
                    let _ = wr
                        .write_all(&frame(b'E', b"SERROR\0C22P02\0Minvalid input syntax for type integer: \"of pgproxy PG_READ_ONLY_VIOLATION\"\0\0"))
                        .await;
                    let _ = wr.write_all(&frame(b'Z', b"I")).await;
                    continue;
                }
                let tag = format!("{}\0", sql.split(' ').next().unwrap_or("SELECT"));
                let _ = wr.write_all(&frame(b'C', tag.as_bytes())).await;
                if read_only != reported && !mock.suppress_reports.load(Ordering::SeqCst) {
                    reported = read_only;
                    let body = format!(
                        "default_transaction_read_only\0{}\0",
                        if read_only { "on" } else { "off" }
                    );
                    let _ = wr.write_all(&frame(b'S', body.as_bytes())).await;
                }
                let _ = wr.write_all(&frame(b'Z', b"I")).await;
            }
            b'X' => return,
            _ => return,
        }
    }
}
