//! #637: `list` must not walk an unbounded run of dead kvrocks index
//! members. A namespace can hold any number of index members whose
//! hashes already expired, and the old code collected every one of them
//! into memory and issued one `ZREM` at the end.
//!
//! The fake RESP server below answers every index lookup with a batch of
//! members whose entry hashes are gone, so the request would loop
//! forever without the examined-member cap and the binding deadline.
//! These tests never need a deployed Kvrocks or Redis: the fixture is a
//! loopback listener created in-process.

mod support;

#[path = "support/redis_conn.rs"]
mod redis_conn;

use of_provider::context::ResourceKind;
use of_provider::error::ProviderError;
use of_provider::kv::{KvProvider, KvrocksKvProvider};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use support::*;

fn ctx_with_timeout(timeout_ms: u64) -> of_provider::BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![tenant(
                TENANT,
                vec![worker(
                    WORKER,
                    VERSION,
                    DIGEST,
                    vec![kv_binding("KV", NS_ID)],
                )],
            )],
        ),
        7,
    );
    let auth = authorizer(store, timeout_ms);
    authorize(
        &auth,
        TENANT,
        &identity(WORKER, "KV", WORKER, VERSION, DIGEST, NS_ID, 7),
        ResourceKind::Kv,
    )
    .unwrap()
}

/// Minimal RESP server for the shapes these tests exercise: lexical
/// index pages (128 dead members per call), field reads (two nils), and
/// the sweep's `SCAN` and `EVAL` commands.
struct FakeRedis {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
}

fn read_command(r: &mut BufReader<impl Read>) -> Option<Vec<Vec<u8>>> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let n: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let len: usize = l.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; len + 2];
        r.read_exact(&mut buf).ok()?;
        buf.truncate(len);
        args.push(buf);
    }
    Some(args)
}

fn write_bulk(w: &mut impl Write, v: &[u8]) {
    write!(w, "${}\r\n", v.len()).unwrap();
    w.write_all(v).unwrap();
    w.write_all(b"\r\n").unwrap();
}

fn handle_command(
    w: &mut impl Write,
    args: &[Vec<u8>],
    next_batch: &AtomicUsize,
    scanned: &AtomicBool,
    corrupt_page: bool,
) {
    let cmd = String::from_utf8_lossy(args.first().map_or(b"", |a| a)).to_ascii_uppercase();
    if corrupt_page {
        match cmd.as_str() {
            "ZRANGEBYLEX" => {
                write!(w, "*2\r\n").unwrap();
                write_bulk(w, b"bad");
                write_bulk(w, b"good");
                return;
            }
            "HMGET" => {
                write!(w, "*2\r\n").unwrap();
                let key = args.get(1).map_or(&b""[..], |key| key.as_slice());
                if key.ends_with(b"bad") {
                    write_bulk(w, b"not-a-unix-ms");
                    w.write_all(b"$-1\r\n").unwrap();
                } else if key.ends_with(b"good") {
                    write_bulk(w, b"-1");
                    w.write_all(b"$-1\r\n").unwrap();
                } else {
                    w.write_all(b"$-1\r\n$-1\r\n").unwrap();
                }
                return;
            }
            "ZREM" => {
                write!(w, ":{}\r\n", args.len().saturating_sub(2)).unwrap();
                return;
            }
            _ => {}
        }
    }
    match cmd.as_str() {
        // One bounded index page: 128 ascending members, none of which
        // has an entry hash anymore (the following HMGETs return nils).
        "ZRANGEBYLEX" => {
            let start = next_batch.fetch_add(128, Ordering::SeqCst);
            write!(w, "*128\r\n").unwrap();
            for i in 0..128 {
                write_bulk(w, format!("dead-{start:09}-{i:03}").as_bytes());
            }
        }
        // HMGET <entry> e m - a missing hash is two nils.
        "HMGET" => {
            let n = args.len().saturating_sub(2);
            write!(w, "*{n}\r\n").unwrap();
            for _ in 0..n {
                w.write_all(b"$-1\r\n").unwrap();
            }
        }
        "ZREM" => {
            write!(w, ":{}\r\n", args.len().saturating_sub(2)).unwrap();
        }
        "SCAN" => {
            if scanned.swap(true, Ordering::SeqCst) {
                write!(w, "*2\r\n$1\r\n0\r\n*0\r\n").unwrap();
            } else {
                let key = b"of:kx:team-1:ns-9f8e7d6c";
                write!(w, "*2\r\n$1\r\n0\r\n*1\r\n").unwrap();
                write_bulk(w, key);
            }
        }
        "EVAL" => {
            let script = args
                .get(1)
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .unwrap_or_default();
            if script.contains("ZRANGEBYSCORE") {
                // Reap pass: five expired members removed.
                write!(w, ":5\r\n").unwrap();
            } else {
                // Migration pass: { removed = 2, last = "" } = done.
                write!(w, "*2\r\n:2\r\n$0\r\n\r\n").unwrap();
            }
        }
        _ => w.write_all(b"+OK\r\n").unwrap(),
    }
}

fn fake_redis() -> FakeRedis {
    fake_redis_with_corrupt_page(false)
}

fn fake_redis_with_corrupt_page(corrupt_page: bool) -> FakeRedis {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let next_batch = Arc::new(AtomicUsize::new(0));
    let next_batch2 = next_batch.clone();
    let scanned = Arc::new(AtomicBool::new(false));
    let scanned2 = scanned.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut in_multi = false;
            let mut queued: Vec<Vec<Vec<u8>>> = Vec::new();
            while let Some(args) = read_command(&mut reader) {
                seen2.lock().unwrap().push(args.clone());
                let cmd =
                    String::from_utf8_lossy(args.first().map_or(b"", |a| a)).to_ascii_uppercase();
                if cmd == "MULTI" {
                    in_multi = true;
                    queued.clear();
                    stream.write_all(b"+OK\r\n").unwrap();
                    continue;
                }
                if cmd == "EXEC" {
                    write!(stream, "*{}\r\n", queued.len()).unwrap();
                    for queued_cmd in queued.drain(..) {
                        let mut response = Vec::new();
                        handle_command(
                            &mut response,
                            &queued_cmd,
                            &next_batch2,
                            &scanned2,
                            corrupt_page,
                        );
                        stream.write_all(&response).unwrap();
                    }
                    in_multi = false;
                    continue;
                }
                if in_multi {
                    queued.push(args.clone());
                    stream.write_all(b"+QUEUED\r\n").unwrap();
                    continue;
                }
                handle_command(&mut stream, &args, &next_batch2, &scanned2, corrupt_page);
            }
        }
    });
    FakeRedis { addr, seen }
}

async fn provider_for(srv: &FakeRedis) -> KvrocksKvProvider {
    let client = redis::Client::open(format!("redis://{}/", srv.addr)).unwrap();
    let conn = redis_conn::connect(&client).await;
    KvrocksKvProvider::new(conn).without_read_retry()
}

#[tokio::test]
async fn list_refuses_after_a_bounded_scan_from_the_index() {
    let srv = fake_redis();
    let provider = provider_for(&srv).await;
    let ctx = ctx_with_timeout(30_000);

    let err = provider.list(&ctx, "", None, 10).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::KvBusy),
        "an all-dead index must fail closed, got {err:?}"
    );

    let seen = srv.seen.lock().unwrap();
    let ranges = seen
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == b"ZRANGEBYLEX"))
        .count();
    let lookups = seen
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == b"HMGET"))
        .count();
    // 4096 examined members / 128 per chunk = 32 chunks; the cap must
    // stop the request before another page is fetched.
    assert_eq!(lookups, 32 * 128, "value/lookup probes stay bounded");
    assert_eq!(ranges, 32, "index is read in a bounded number of chunks");

    let removes: Vec<_> = seen
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == b"ZREM"))
        .collect();
    assert!(!removes.is_empty(), "dead members are reclaimed");
    assert!(
        removes.iter().all(|cmd| cmd.len() <= 2 + 128),
        "each ZREM is a bounded chunk, not the whole dead set"
    );
}

#[tokio::test]
async fn list_honors_the_binding_deadline_before_scanning() {
    let srv = fake_redis();
    let provider = provider_for(&srv).await;
    // The authorizer stamps `now + timeout`; zero is already due.
    let ctx = ctx_with_timeout(0);

    let err = provider.list(&ctx, "", None, 10).await.unwrap_err();
    assert!(matches!(err, ProviderError::KvBusy), "got {err:?}");

    let seen = srv.seen.lock().unwrap();
    assert!(
        !seen
            .iter()
            .any(|cmd| cmd.first().is_some_and(|a| a == b"ZRANGEBYLEX")),
        "an expired binding must not touch the index"
    );
}

#[tokio::test]
async fn sweep_scans_one_index_and_runs_bounded_scripts() {
    let srv = fake_redis();
    let provider = provider_for(&srv).await;

    let report = provider.sweep_expired(8).await.unwrap();
    assert_eq!(report.indexes, 1);
    assert_eq!(report.reaped, 7);
    assert_eq!(report.failed, 0);

    let seen = srv.seen.lock().unwrap();
    let evals: Vec<_> = seen
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == b"EVAL"))
        .collect();
    assert_eq!(
        evals.len(),
        2,
        "one reap and one migration script per index"
    );

    // EVAL script numkeys lex-index expiry-index cutoff limit
    let reap = evals
        .iter()
        .find(|cmd| {
            cmd.get(1)
                .is_some_and(|s| String::from_utf8_lossy(s).contains("ZRANGEBYSCORE"))
        })
        .expect("reap script runs");
    assert_eq!(reap.len(), 7);
    assert_eq!(reap[2], b"2");
    assert_eq!(reap[3], b"of:kx:team-1:ns-9f8e7d6c");
    assert_eq!(reap[4], b"of:ke:team-1:ns-9f8e7d6c");
    assert_eq!(reap[6], b"8", "per-index work is capped by sweepBatch");

    // EVAL script numkeys lex-index expiry-index entry-prefix cutoff
    // limit cursor
    let migrate = evals
        .iter()
        .find(|cmd| {
            cmd.get(1)
                .is_some_and(|s| String::from_utf8_lossy(s).contains("ZRANGEBYLEX"))
        })
        .expect("migration script runs");
    assert_eq!(migrate.len(), 9);
    assert_eq!(migrate[5], b"of:kv:team-1:ns-9f8e7d6c:");
    assert_eq!(migrate[7], b"8", "migration chunk is capped by sweepBatch");
    assert_eq!(migrate[8], b"-", "the first pass scans from the start");
}

#[tokio::test]
async fn list_skips_a_corrupt_member_and_removes_it_from_both_indexes() {
    let srv = fake_redis_with_corrupt_page(true);
    let provider = provider_for(&srv).await;
    let ctx = ctx_with_timeout(30_000);

    let page = match provider.list(&ctx, "", None, 10).await {
        Ok(page) => page,
        Err(e) => {
            let seen = srv.seen.lock().unwrap();
            panic!("list failed with {e:?}; commands: {seen:?}");
        }
    };
    assert_eq!(
        page.rows.len(),
        1,
        "one corrupt member must not poison the page"
    );
    assert_eq!(page.rows[0].key, b"good");
    assert!(page.complete);

    let seen = srv.seen.lock().unwrap();
    let zrem_keys: Vec<Vec<u8>> = seen
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == b"ZREM"))
        .filter_map(|cmd| cmd.get(1).cloned())
        .collect();
    assert!(
        zrem_keys.contains(&b"of:kx:team-1:ns-9f8e7d6c".to_vec()),
        "lex index cleanup missing: {zrem_keys:?}"
    );
    assert!(
        zrem_keys.contains(&b"of:ke:team-1:ns-9f8e7d6c".to_vec()),
        "expiry index cleanup missing: {zrem_keys:?}"
    );

    assert!(
        seen.windows(4).any(|window| {
            window[0].first().is_some_and(|a| a == b"MULTI")
                && window[1].first().is_some_and(|a| a == b"ZREM")
                && window[1]
                    .get(1)
                    .is_some_and(|a| a == b"of:kx:team-1:ns-9f8e7d6c")
                && window[2].first().is_some_and(|a| a == b"ZREM")
                && window[2]
                    .get(1)
                    .is_some_and(|a| a == b"of:ke:team-1:ns-9f8e7d6c")
                && window[3].first().is_some_and(|a| a == b"EXEC")
        }),
        "both index removals are inside one MULTI/EXEC transaction"
    );
}
