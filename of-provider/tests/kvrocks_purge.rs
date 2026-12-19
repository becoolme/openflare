//! #673: namespace purge must never walk the shared kvrocks keyspace.
//!
//! The old phase 2 issued `SCAN MATCH of:kv:{t}:{n}:*` after draining the
//! lex index. `SCAN MATCH` filters on the server, so purging an empty
//! namespace examined every key in the shared database and the
//! `max_keys` budget never stopped it. The lex index is the authoritative
//! list of entry hashes (`put`/`delete` update hash and index in one
//! `MULTI`), so draining it is the completeness witness and no scan is
//! needed.
//!
//! The fake RESP server below records every command, so the tests pin the
//! command set directly: no `SCAN`, one drain-script call per budgeted
//! chunk, and `DEL` only for the namespace's own expiry index. These
//! tests never need a deployed Kvrocks or Redis: the fixture is a loopback
//! listener created in-process.

#[path = "support/redis_conn.rs"]
mod redis_conn;

use of_provider::error::ProviderError;
use of_provider::kv::KvrocksKvProvider;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const TENANT: &str = "team-1";
const NS: &str = "ofkv_abc123";
const INDEX: &str = "of:kx:team-1:ofkv_abc123";
const EXPIRY_INDEX: &str = "of:ke:team-1:ofkv_abc123";
const ENTRY_PREFIX: &str = "of:kv:team-1:ofkv_abc123:";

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

/// Minimal RESP server for the two commands a purge may use. `members`
/// is the lex-index content the drain script hands out; when it is empty
/// the index is drained.
struct FakeRedis {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
    members: Arc<Mutex<Vec<String>>>,
    deleted: Arc<Mutex<Vec<String>>>,
}

fn handle_command(
    w: &mut impl Write,
    args: &[Vec<u8>],
    members: &Mutex<Vec<String>>,
    deleted: &Mutex<Vec<String>>,
) {
    let cmd = String::from_utf8_lossy(args.first().map_or(b"", |a| a)).to_ascii_uppercase();
    match cmd.as_str() {
        // EVAL script numkeys lex-index entry-prefix want
        "EVAL" => {
            let key = args.get(3).map(|k| String::from_utf8_lossy(k).into_owned());
            let prefix = args
                .get(4)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_default();
            let want: usize = args
                .get(5)
                .map(|n| String::from_utf8_lossy(n).parse().unwrap_or(0))
                .unwrap_or(0);
            let drained: Vec<String> = if key.as_deref() == Some(INDEX) {
                let mut members = members.lock().unwrap();
                let take = want.min(members.len());
                members.drain(..take).collect()
            } else {
                Vec::new()
            };
            deleted
                .lock()
                .unwrap()
                .extend(drained.iter().map(|m| format!("{prefix}{m}")));
            write!(w, ":{}\r\n", drained.len()).unwrap();
        }
        "DEL" => {
            let keys: Vec<String> = args
                .iter()
                .skip(1)
                .map(|k| String::from_utf8_lossy(k).into_owned())
                .collect();
            deleted.lock().unwrap().extend(keys.iter().cloned());
            write!(w, ":{}\r\n", keys.len()).unwrap();
        }
        "SCAN" => {
            // The old bug: an empty reply with cursor 0 would make a
            // caller loop until the whole keyspace was walked. Answer
            // with something that looks like progress so a regression
            // shows up as commands, not as a hang.
            write!(w, "*2\r\n$1\r\n7\r\n*0\r\n").unwrap();
        }
        _ => w.write_all(b"+OK\r\n").unwrap(),
    }
}

fn fake_redis(members: Vec<String>) -> FakeRedis {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let members = Arc::new(Mutex::new(members));
    let members2 = members.clone();
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let deleted2 = deleted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            while let Some(args) = read_command(&mut reader) {
                seen2.lock().unwrap().push(args.clone());
                handle_command(&mut stream, &args, &members2, &deleted2);
            }
        }
    });
    FakeRedis {
        addr,
        seen,
        members,
        deleted,
    }
}

async fn provider_for(srv: &FakeRedis) -> KvrocksKvProvider {
    let client = redis::Client::open(format!("redis://{}/", srv.addr)).unwrap();
    let conn = redis_conn::connect(&client).await;
    KvrocksKvProvider::new(conn).without_read_retry()
}

fn commands(srv: &FakeRedis, name: &str) -> usize {
    srv.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|cmd| cmd.first().is_some_and(|a| a == name.as_bytes()))
        .count()
}

/// Commands that are not the connection handshake (`CLIENT SETINFO` on
/// connect) — i.e. the commands a purge itself issues.
fn data_commands(srv: &FakeRedis) -> Vec<String> {
    srv.seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|cmd| cmd.first().map(|a| String::from_utf8_lossy(a).into_owned()))
        .filter(|name| name != "CLIENT")
        .collect()
}

#[tokio::test]
async fn purge_of_an_empty_namespace_never_scans_the_keyspace() {
    let srv = fake_redis(Vec::new());
    let provider = provider_for(&srv).await;

    let outcome = provider.purge_namespace(TENANT, NS, 1000).await.unwrap();
    assert!(outcome.complete, "an empty namespace is a complete purge");
    assert_eq!(outcome.deleted, 0);

    // The whole pass is one empty drain script plus dropping the (also
    // empty) expiry index: a constant amount of work, independent of how
    // many keys the shared database holds.
    assert_eq!(commands(&srv, "EVAL"), 1, "one empty index drain");
    assert_eq!(
        commands(&srv, "SCAN"),
        0,
        "purge must not scan the keyspace"
    );
    assert_eq!(
        data_commands(&srv),
        ["EVAL", "DEL"],
        "an empty purge is exactly drain + DEL(expiry index)"
    );
    let deleted = srv.deleted.lock().unwrap();
    assert_eq!(deleted.as_slice(), [EXPIRY_INDEX.to_string()]);
}

#[tokio::test]
async fn purge_drains_only_the_namespace_index_within_budget() {
    let srv = fake_redis(vec![
        "a".into(),
        "b".into(),
        "c".into(),
        "d".into(),
        "e".into(),
    ]);
    let provider = provider_for(&srv).await;

    // Budget 3 of 5: the first pass pops and deletes three entry hashes
    // and stops without dropping the expiry index (more keys remain).
    let outcome = provider.purge_namespace(TENANT, NS, 3).await.unwrap();
    assert!(!outcome.complete, "a budget cut is never a complete purge");
    assert_eq!(outcome.deleted, 3);
    assert_eq!(srv.members.lock().unwrap().len(), 2);
    assert_eq!(
        commands(&srv, "SCAN"),
        0,
        "purge must not scan the keyspace"
    );
    {
        let deleted = srv.deleted.lock().unwrap();
        for key in deleted.iter() {
            assert!(
                key.starts_with(ENTRY_PREFIX),
                "first pass only deletes namespace entries, got {key:?}"
            );
        }
        assert!(!deleted.iter().any(|key| key == EXPIRY_INDEX));
    }

    // The second pass drains the remaining two members and drops the
    // expiry index.
    let outcome = provider.purge_namespace(TENANT, NS, 3).await.unwrap();
    assert!(outcome.complete);
    assert_eq!(outcome.deleted, 2);
    assert!(srv.members.lock().unwrap().is_empty());
    assert!(srv
        .deleted
        .lock()
        .unwrap()
        .iter()
        .any(|key| key == EXPIRY_INDEX));
    assert_eq!(commands(&srv, "SCAN"), 0);
}

#[tokio::test]
async fn purge_rejects_bad_identity_before_touching_the_backend() {
    let srv = fake_redis(vec!["a".into()]);
    let provider = provider_for(&srv).await;

    for (tenant, namespace, max_keys) in [
        (TENANT, "of-abc", 10),
        (TENANT, "", 10),
        (TENANT, NS, 0),
        ("", NS, 10),
        ("a:b", NS, 10),
    ] {
        let err = provider
            .purge_namespace(tenant, namespace, max_keys)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProviderError::KvInvalidOptions),
            "got {err:?}"
        );
    }
    assert!(
        data_commands(&srv).is_empty(),
        "validation must happen before any command"
    );
    assert_eq!(srv.members.lock().unwrap().len(), 1, "nothing was popped");
}
