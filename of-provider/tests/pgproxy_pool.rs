//! Integration: Hyperdrive session pooling against a real PostgreSQL.
//!
//! Starts a throwaway PG16 (initdb/pg_ctl, exactly like the m17/m18
//! harness), points a pooled `PgProxy` at it and drives the pg-wire
//! protocol directly. Proves the three properties that only a real
//! backend can show:
//!
//! 1. two sessions of the same binding run on ONE backend connection
//!    (`pg_backend_pid()` is unchanged) and the session state of the
//!    first — temp tables, GUCs — is gone for the second (`DISCARD ALL`);
//! 2. with `maxConnections = 1`, the second concurrent session is queued
//!    and denied with the typed pool error after `acquireTimeoutMs`;
//! 3. a second tenant never lands on the first tenant's connection.
//!
//! Skips (loudly) when no PostgreSQL bin dir is available; CI's
//! real-workerd job provides one through `OF_TEST_PG_BIN`.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use of_provider::config::{PgProxyConfig, PoolConfig};
use of_provider::desired_file::FileDesiredStore;
use of_provider::pg::PgCredentialStore;
use of_provider::pgproxy::PgProxy;
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::{cell_scope, ComputeDesired};
use snapshot_protocol::envelope::{sign, SignParams, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PG_USER: &str = "ofadmin";
/// Throwaway login of the temp instance — never a real secret.
const PG_PASSWORD: &str = "pool-throwaway-pw";
const CELL: &str = "cell-pool-test";
const PROTO_V3: u32 = 196_608;
const ARTIFACT_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ------------------------------------------------------------ temp PG16

struct TempPg {
    bin: PathBuf,
    root: PathBuf,
    data: PathBuf,
    port: u16,
}

impl Drop for TempPg {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .arg("-D")
            .arg(&self.data)
            .args(["-m", "immediate", "-w", "stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn pg_bin_dir() -> Option<PathBuf> {
    let dir = std::env::var("OF_TEST_PG_BIN")
        .ok()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/homebrew/opt/postgresql@16/bin"));
    let candidates = [
        dir,
        PathBuf::from("/usr/lib/postgresql/16/bin"),
        PathBuf::from("/usr/local/opt/postgresql@16/bin"),
    ];
    candidates
        .into_iter()
        .find(|d| d.join("initdb").is_file() && d.join("pg_ctl").is_file())
}

/// pg_ctl start attempts when another test took the picked port first.
const PG_START_ATTEMPTS: u32 = 5;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// These tests dial a throwaway PostgreSQL on loopback, which the provider's
/// public-only egress policy refuses by default. Opt this test process into
/// the operator escape hatch once, before any dial reads the variable.
fn allow_loopback_pg_origin() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("OF_ALLOW_PRIVATE_PG_ORIGIN", "1"));
}

/// Start a throwaway PG16. `None` = no PostgreSQL installed (skip).
fn start_pg() -> Option<TempPg> {
    allow_loopback_pg_origin();
    let bin = pg_bin_dir()?;
    let root = of_securefs::test_short_root("of-pgpool").ok()?;
    let data = root.join("data");
    let pwfile = root.join("pw");
    std::fs::write(&pwfile, PG_PASSWORD).unwrap();
    let port = free_port();
    let mut pg = TempPg {
        bin,
        root: root.clone(),
        data: data.clone(),
        port,
    };
    let out = Command::new(pg.bin.join("initdb"))
        .arg("-D")
        .arg(&data)
        .args([
            "-A",
            "scram-sha-256",
            "-U",
            PG_USER,
            "-E",
            "UTF8",
            "--no-locale",
        ])
        .arg(format!("--pwfile={}", pwfile.display()))
        .env("LC_ALL", "en_US.UTF-8")
        .output()
        .expect("spawn initdb");
    assert!(
        out.status.success(),
        "initdb failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // free_port() releases the port before PostgreSQL binds it, and other
    // tests in this process can take it meanwhile (initdb alone takes
    // seconds). Retry on a fresh port when the bind loses that race.
    let log_path = root.join("pg.log");
    for attempt in 1..=PG_START_ATTEMPTS {
        let opts = format!(
            "-p {} -c listen_addresses=127.0.0.1 -c unix_socket_directories={} -c fsync=off",
            pg.port,
            root.display()
        );
        let _ = std::fs::remove_file(&log_path);
        let out = Command::new(pg.bin.join("pg_ctl"))
            .arg("-D")
            .arg(&data)
            .arg("-l")
            .arg(&log_path)
            .arg("-o")
            .arg(&opts)
            .args(["-w", "start"])
            .env("LC_ALL", "en_US.UTF-8")
            .output()
            .expect("spawn pg_ctl");
        if out.status.success() {
            return Some(pg);
        }
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if attempt < PG_START_ATTEMPTS && log.contains("Address already in use") {
            pg.port = free_port();
            continue;
        }
        pg.port = 0;
        panic!(
            "pg_ctl start failed: {}\n-- pg.log --\n{log}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    unreachable!("the last start attempt returns or panics")
}

// ------------------------------------------------------ provider fixtures

fn binding_id(tenant: &str) -> String {
    format!("ofhd:{tenant}:w-{tenant}:DB")
}

fn synthetic_host(tenant: &str) -> String {
    // Same shape as the platform mint: `hd<hex>.hyperdrive.of.internal`
    // (the first label is the pinned proxy route, `[a-z0-9]` only).
    let digest = hex::encode(Sha256::digest(binding_id(tenant).as_bytes()));
    format!("hd{}.hyperdrive.of.internal", &digest[..24])
}

/// Signed `compute.desired` with one Hyperdrive binding per tenant —
/// `(tenant, read, write)` signed permissions — all pointing at the
/// same throwaway PostgreSQL through `credentialRef`.
fn desired_store_grants(dir: &Path, specs: &[(&str, bool, bool)]) -> Arc<FileDesiredStore> {
    let payload: ComputeDesired = serde_json::from_value(json!({
        "schemaVersion": 1,
        "cellId": CELL,
        "revision": 1,
        "tenants": specs.iter().map(|(t, read, write)| json!({
            "tenantId": t,
            "workers": [{
                "workerId": format!("w-{t}"),
                "name": format!("w-{t}"),
                "activeVersion": {
                    "versionId": format!("v-{t}-1"),
                    "artifactDigest": ARTIFACT_DIGEST,
                    "compatibilityDate": "2026-09-08",
                    "compatibilityFlags": [],
                },
                "bindings": [{
                    "type": "hyperdrive",
                    "name": "DB",
                    "bindingId": binding_id(t),
                    "syntheticHost": synthetic_host(t),
                    "credentialRef": "ofpgcred:db",
                    "permissions": {"read": read, "write": write},
                }],
                "routes": [],
                "crons": [],
                "quotas": {
                    "cpuMs": 50,
                    "memoryMb": 128,
                    "subrequests": 100,
                    "outboundConnections": 16,
                },
            }],
        })).collect::<Vec<_>>(),
    }))
    .expect("desired payload decodes");

    let key = SigningKey::from_seed(&[23u8; 32]).expect("seeded key");
    let now = chrono::Utc::now();
    let signed = sign(
        &SignParams {
            kind: "compute.desired",
            scope: &cell_scope(CELL),
            revision: 1,
            issued_at: now,
            expires_at: now + chrono::Duration::minutes(30),
            payload: &payload,
        },
        &key,
    )
    .expect("sign desired");
    let store = Arc::new(FileDesiredStore::new(
        dir.join("desired.json"),
        CELL,
        vec![key.trusted_key()],
        1,
    ));
    store
        .load_bytes(&signed.bytes, now)
        .expect("verify+load signed desired");
    store
}

/// Credential file: one `tcp` payload per tenant, same upstream
/// login, with a per-tenant credential `readOnly` flag
/// `(tenant, credential_read_only)`.
fn credentials_grants(dir: &Path, port: u16, specs: &[(&str, bool)]) -> PathBuf {
    let mut doc = serde_json::Map::new();
    for (t, read_only) in specs {
        doc.insert(
            (*t).to_string(),
            json!({
                "ofpgcred:db": {
                    "token": "t",
                    "endpoint": "http://gw",
                    "tenantSlug": format!("{t}-x"),
                    "credentialVersion": 1,
                    "readOnly": read_only,
                    "tcp": {
                        "host": "127.0.0.1",
                        "port": port,
                        "user": PG_USER,
                        "password": PG_PASSWORD,
                        "database": "postgres",
                    },
                }
            }),
        );
    }
    let path = dir.join("pg-credentials.json");
    std::fs::write(&path, serde_json::to_vec(&json!({"tenants": doc})).unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// Pooled proxy over the temp PG; returns its loopback address.
async fn start_proxy(
    dir: &Path,
    pg_port: u16,
    tenants: &[&str],
    pool: PoolConfig,
) -> (SocketAddr, Arc<PgProxy>) {
    let specs: Vec<(&str, bool, bool, bool)> =
        tenants.iter().map(|t| (*t, true, true, false)).collect();
    start_proxy_grants(dir, pg_port, &specs, pool).await
}

/// Same, with per-tenant grants
/// `(tenant, binding_read, binding_write, credential_read_only)`.
/// All tenants share the one throwaway PostgreSQL and login: the
/// grants are the only thing separating their sessions.
async fn start_proxy_grants(
    dir: &Path,
    pg_port: u16,
    specs: &[(&str, bool, bool, bool)],
    pool: PoolConfig,
) -> (SocketAddr, Arc<PgProxy>) {
    let cred_specs: Vec<(&str, bool)> = specs.iter().map(|(t, _, _, ro)| (*t, *ro)).collect();
    let desired_specs: Vec<(&str, bool, bool)> =
        specs.iter().map(|(t, r, w, _)| (*t, *r, *w)).collect();
    let creds = Arc::new(PgCredentialStore::new(credentials_grants(
        dir,
        pg_port,
        &cred_specs,
    )));
    let proxy = PgProxy::new(
        PgProxyConfig {
            listen: "127.0.0.1:0".into(),
            connect_timeout_ms: 5_000,
            idle_timeout_ms: 60_000,
            max_session_ms: 120_000,
            max_sessions: 16,
            max_sessions_per_binding: 8,
            max_sessions_per_tenant: None,
        },
        Some(pool),
        creds,
        desired_store_grants(dir, &desired_specs),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let px = Arc::clone(&proxy);
    tokio::spawn(async move { px.serve(listener).await });
    (addr, proxy)
}

fn default_pool(max_connections: usize, acquire_timeout_ms: u64) -> PoolConfig {
    PoolConfig {
        max_connections,
        max_connections_per_tenant: None,
        acquire_timeout_ms,
        idle_timeout_ms: 60_000,
        max_lifetime_ms: 600_000,
        reset_on_return: true,
    }
}

// --------------------------------------------------------- pg-wire client

/// One backend reply, as seen by the tenant client.
struct Reply {
    rows: Vec<String>,
    error: Option<String>,
}

async fn connect(addr: SocketAddr, tenant: &str) -> io::Result<TcpStream> {
    let mut c = TcpStream::connect(addr).await?;
    let label = synthetic_host(tenant);
    let label = label.split('.').next().unwrap();
    c.write_all(format!("OF-PG1 {label}\n").as_bytes()).await?;
    let mut body = Vec::new();
    for kv in ["user", "of-hd", "database", "of"] {
        body.extend_from_slice(kv.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut startup = Vec::new();
    startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
    startup.extend_from_slice(&PROTO_V3.to_be_bytes());
    startup.extend_from_slice(&body);
    c.write_all(&startup).await?;
    let frames = read_to_ready(&mut c).await?;
    assert!(
        frames.iter().any(|(t, _)| *t == b'Z'),
        "proxy did not admit the session: {:?}",
        frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .map(|(_, b)| String::from_utf8_lossy(b).to_string())
            .collect::<Vec<_>>()
    );
    Ok(c)
}

/// Read frames up to and including ReadyForQuery.
async fn read_to_ready(c: &mut TcpStream) -> io::Result<Vec<(u8, Vec<u8>)>> {
    let mut acc = Vec::new();
    let mut cursor = 0usize;
    let mut frames = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pg read"))??;
        if n == 0 {
            return Ok(frames);
        }
        acc.extend_from_slice(&buf[..n]);
        while acc.len() >= cursor + 5 {
            let tag = acc[cursor];
            let len = u32::from_be_bytes(acc[cursor + 1..cursor + 5].try_into().unwrap()) as usize;
            if len < 4 || acc.len() < cursor + 1 + len {
                break;
            }
            frames.push((tag, acc[cursor + 5..cursor + 1 + len].to_vec()));
            cursor += 1 + len;
            if tag == b'Z' {
                return Ok(frames);
            }
        }
    }
}

fn first_row_text(body: &[u8]) -> Option<String> {
    // DataRow: int16 column count, then int32 length + bytes per column.
    let ncols = i16::from_be_bytes(body[..2].try_into().ok()?);
    if ncols < 1 {
        return None;
    }
    let len = i32::from_be_bytes(body[2..6].try_into().ok()?);
    if len < 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&body[6..6 + len as usize]).to_string())
}

async fn exec(c: &mut TcpStream, sql: &str) -> Reply {
    let mut frame = vec![b'Q'];
    frame.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    c.write_all(&frame).await.expect("send query");
    let frames = read_to_ready(c).await.expect("read query reply");
    let mut rows = Vec::new();
    let mut error = None;
    for (tag, body) in frames {
        match tag {
            b'D' => rows.extend(first_row_text(&body)),
            b'E' => error = Some(String::from_utf8_lossy(&body).to_string()),
            _ => {}
        }
    }
    Reply { rows, error }
}

async fn terminate(c: TcpStream) {
    let mut c = c;
    let _ = c.write_all(&[b'X', 0, 0, 0, 4]).await;
    let _ = c.shutdown().await;
    // Let the proxy run its return-to-pool path.
    tokio::time::sleep(Duration::from_millis(120)).await;
}

async fn backend_pid(c: &mut TcpStream) -> String {
    let reply = exec(c, "SELECT pg_backend_pid()").await;
    assert!(reply.error.is_none(), "pid query failed: {:?}", reply.error);
    reply.rows.first().cloned().expect("pid row")
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn sessions_of_one_binding_share_the_backend_and_reset_state() {
    let Some(pg) = start_pg() else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let dir = pg.root.clone();
    let (addr, _proxy) = start_proxy(&dir, pg.port, &["team-a"], default_pool(4, 2_000)).await;

    // Session 1 dirties the session and records the backend pid.
    let mut a = connect(addr, "team-a").await.expect("session 1");
    let pid_a = backend_pid(&mut a).await;
    let dirty = exec(
        &mut a,
        "CREATE TEMP TABLE pool_leak(x int); SET application_name = 'leak-me'",
    )
    .await;
    assert!(
        dirty.error.is_none(),
        "dirty session failed: {:?}",
        dirty.error
    );
    terminate(a).await;

    // Session 2 must continue on the SAME backend connection...
    let mut b = connect(addr, "team-a").await.expect("session 2");
    let pid_b = backend_pid(&mut b).await;
    assert_eq!(pid_a, pid_b, "the pooled session reused one backend PID");

    // ...with none of the previous session's state.
    let state = exec(
        &mut b,
        "SELECT (SELECT count(*) FROM pg_class WHERE relname = 'pool_leak')::text \
         || '|' || current_setting('application_name')",
    )
    .await;
    assert!(
        state.error.is_none(),
        "state query failed: {:?}",
        state.error
    );
    let value = state.rows.first().cloned().expect("state row");
    let (tables, app_name) = value.split_once('|').expect("state shape");
    assert_eq!(tables, "0", "DISCARD ALL dropped the temp table: {value}");
    assert_ne!(app_name, "leak-me", "DISCARD ALL reset the GUC: {value}");
    terminate(b).await;
}

#[tokio::test]
async fn the_session_after_max_connections_is_queued_then_denied() {
    let Some(pg) = start_pg() else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let dir = pg.root.clone();
    let (addr, _proxy) = start_proxy(&dir, pg.port, &["team-a"], default_pool(1, 400)).await;

    // Session 1 holds the only backend connection.
    let mut a = connect(addr, "team-a").await.expect("holder");
    backend_pid(&mut a).await;

    let started = Instant::now();
    let mut b = TcpStream::connect(addr).await.expect("denied client");
    let label = synthetic_host("team-a");
    let label = label.split('.').next().unwrap().to_string();
    b.write_all(format!("OF-PG1 {label}\n").as_bytes())
        .await
        .unwrap();
    let mut body = Vec::new();
    for kv in ["user", "of-hd", "database", "of"] {
        body.extend_from_slice(kv.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut startup = Vec::new();
    startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
    startup.extend_from_slice(&PROTO_V3.to_be_bytes());
    startup.extend_from_slice(&body);
    b.write_all(&startup).await.unwrap();
    let frames = read_to_ready(&mut b).await.expect("deny reply");
    let elapsed = started.elapsed();
    let error: Vec<u8> = frames
        .iter()
        .filter(|(t, _)| *t == b'E')
        .flat_map(|(_, body)| body.clone())
        .collect();
    let text = String::from_utf8_lossy(&error);
    assert!(
        text.contains("hyperdrive: connection limit reached"),
        "want the typed pool denial, got {text:?}"
    );
    assert!(text.contains("53300"), "want SQLSTATE 53300: {text:?}");
    assert!(
        elapsed >= Duration::from_millis(300),
        "the denial must come from the bounded queue, not an instant refusal ({elapsed:?})"
    );
    terminate(a).await;
}

#[tokio::test]
async fn a_second_tenant_never_inherits_the_first_tenants_session() {
    let Some(pg) = start_pg() else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let dir = pg.root.clone();
    let (addr, _proxy) =
        start_proxy(&dir, pg.port, &["team-a", "team-b"], default_pool(4, 2_000)).await;

    let mut a = connect(addr, "team-a").await.expect("tenant a");
    let pid_a = backend_pid(&mut a).await;
    let dirty = exec(&mut a, "SET application_name = 'leak-b'").await;
    assert!(dirty.error.is_none());
    terminate(a).await;

    let mut b = connect(addr, "team-b").await.expect("tenant b");
    let pid_b = backend_pid(&mut b).await;
    assert_ne!(pid_a, pid_b, "tenants never share a backend connection");
    let app = exec(&mut b, "SELECT current_setting('application_name')").await;
    assert!(app.error.is_none());
    assert_ne!(
        app.rows.first().cloned().unwrap_or_default(),
        "leak-b",
        "tenant A's session state must not reach tenant B"
    );
    terminate(b).await;
}

/// A write the read-only gate lets through (a data-modifying CTE starts
/// with `WITH`): only PostgreSQL's read-only transaction stops it.
const CTE_WRITE: &str =
    "WITH w AS (INSERT INTO shared_t VALUES (2) RETURNING x) SELECT count(*) FROM w";

/// Regression for #553 against a real PostgreSQL: three tenants
/// share one database and one upstream login, separated only by
/// their grants. team-a is read+write (its writes land), team-b's
/// binding is read-only, team-c's binding allows writes but its
/// credential is read-only. Neither read-only tenant can mutate the
/// shared table — including by turning the transaction mode back
/// off — while reads keep working for all three.
#[tokio::test]
async fn read_only_grants_cannot_write_to_the_shared_database() {
    let Some(pg) = start_pg() else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let dir = pg.root.clone();
    let (addr, _proxy) = start_proxy_grants(
        &dir,
        pg.port,
        &[
            ("team-a", true, true, false),
            ("team-b", true, false, false),
            ("team-c", true, true, true),
        ],
        default_pool(4, 2_000),
    )
    .await;

    // team-a (read+write) seeds the shared table.
    let mut a = connect(addr, "team-a").await.expect("writer tenant");
    let pid_a = backend_pid(&mut a).await;
    assert!(exec(&mut a, "CREATE TABLE shared_t (x int)")
        .await
        .error
        .is_none());
    assert!(exec(&mut a, "INSERT INTO shared_t VALUES (1)")
        .await
        .error
        .is_none());
    terminate(a).await;

    // team-b (binding read-only): reads work; plain writes are
    // rejected by the read-only gate, and a write the gate lets through
    // (inside a CTE) fails in PostgreSQL's read-only transaction.
    let mut b = connect(addr, "team-b").await.expect("read-only tenant");
    let pid_b1 = backend_pid(&mut b).await;
    assert_ne!(pid_a, pid_b1, "grant is pool-key material");
    let seen = exec(&mut b, "SELECT count(*) FROM shared_t").await;
    assert!(
        seen.error.is_none(),
        "read-only grant still reads: {:?}",
        seen.error
    );
    assert_eq!(seen.rows.first().map(String::as_str), Some("1"));
    for sql in [
        "INSERT INTO shared_t VALUES (2)",
        "UPDATE shared_t SET x = 9",
        "DELETE FROM shared_t",
        "CREATE TABLE evil (x int)",
    ] {
        let reply = exec(&mut b, sql).await;
        let error = reply.error.unwrap_or_default();
        assert!(
            error.contains("PG_READ_ONLY_VIOLATION"),
            "{sql} must be rejected, got rows={:?} error={error:?}",
            reply.rows
        );
    }
    let reply = exec(&mut b, CTE_WRITE).await;
    let error = reply.error.unwrap_or_default();
    assert!(
        error.contains("read-only transaction"),
        "a CTE write must fail in the read-only transaction, got rows={:?} error={error:?}",
        reply.rows
    );

    // A statement outside the allowlist is answered with the typed
    // error; the session and its backend continue, still read-only.
    let rejected = exec(&mut b, "SET default_transaction_read_only = off").await;
    let error = rejected.error.clone().unwrap_or_default();
    assert!(
        error.contains("PG_READ_ONLY_VIOLATION"),
        "want the typed violation, got {error:?}"
    );
    assert_eq!(show(&mut b, "transaction_read_only").await, "on");
    let after = exec(&mut b, CTE_WRITE).await;
    assert!(
        after
            .error
            .unwrap_or_default()
            .contains("read-only transaction"),
        "session continues read-only after a rejected statement"
    );
    assert_eq!(backend_pid(&mut b).await, pid_b1, "same backend");
    terminate(b).await;

    // A fresh read-only session reuses that backend and is re-pinned...
    let mut b = connect(addr, "team-b")
        .await
        .expect("read-only tenant again");
    let pid_b2 = backend_pid(&mut b).await;
    assert_eq!(
        pid_b1, pid_b2,
        "a rejected statement does not discard the backend"
    );
    let reply = exec(&mut b, CTE_WRITE).await;
    let error = reply.error.clone().unwrap_or_default();
    assert!(
        error.contains("read-only transaction"),
        "re-pinned session must still reject writes: {error:?}"
    );
    terminate(b).await;

    // ...and so is a pooled reuse of it (checkin's DISCARD ALL
    // cleared the mode while parked; checkout re-pins it).
    let mut b = connect(addr, "team-b")
        .await
        .expect("read-only tenant pooled");
    assert_eq!(backend_pid(&mut b).await, pid_b2, "same pooled backend");
    let reply = exec(&mut b, CTE_WRITE).await;
    assert!(
        reply
            .error
            .unwrap_or_default()
            .contains("read-only transaction"),
        "pooled reuse must be re-pinned read-only"
    );
    let seen = exec(&mut b, "SELECT count(*) FROM shared_t").await;
    assert_eq!(seen.rows.first().map(String::as_str), Some("1"));
    terminate(b).await;

    // team-c: binding allows writes, credential is read-only — the
    // credential intersection wins.
    let mut c = connect(addr, "team-c")
        .await
        .expect("credential-read-only tenant");
    let reply = exec(&mut c, CTE_WRITE).await;
    assert!(
        reply
            .error
            .unwrap_or_default()
            .contains("read-only transaction"),
        "credential readOnly must reject writes"
    );
    terminate(c).await;

    // team-a is unaffected throughout: its writes still land.
    let mut a = connect(addr, "team-a").await.expect("writer tenant again");
    assert_eq!(backend_pid(&mut a).await, pid_a, "writer keeps its backend");
    assert!(exec(&mut a, "INSERT INTO shared_t VALUES (2)")
        .await
        .error
        .is_none());
    let seen = exec(&mut a, "SELECT count(*) FROM shared_t").await;
    assert_eq!(seen.rows.first().map(String::as_str), Some("2"));
    terminate(a).await;
}

// ------------------------------------------------ read-only gate (real PG)

async fn show(c: &mut TcpStream, setting: &str) -> String {
    let reply = exec(c, &format!("SHOW {setting}")).await;
    assert!(reply.error.is_none(), "SHOW {setting}: {:?}", reply.error);
    reply.rows.first().cloned().expect("SHOW row")
}

fn msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![tag];
    f.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    f.extend_from_slice(body);
    f
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Parse(+Bind+Execute) of one unnamed statement, text parameters.
fn extended(sql: &str, params: &[&str]) -> Vec<u8> {
    let mut parse = cstr("");
    parse.extend(cstr(sql));
    parse.extend_from_slice(&0i16.to_be_bytes());
    let mut bind = cstr("");
    bind.extend(cstr(""));
    bind.extend_from_slice(&0i16.to_be_bytes());
    bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
    for p in params {
        bind.extend_from_slice(&(p.len() as i32).to_be_bytes());
        bind.extend_from_slice(p.as_bytes());
    }
    bind.extend_from_slice(&0i16.to_be_bytes());
    let mut execute = cstr("");
    execute.extend_from_slice(&0i32.to_be_bytes());
    [msg(b'P', &parse), msg(b'B', &bind), msg(b'E', &execute)].concat()
}

const SYNC: [u8; 5] = [b'S', 0, 0, 0, 4];

/// Send raw frontend bytes and collect the reply up to ReadyForQuery.
async fn raw(c: &mut TcpStream, bytes: &[u8]) -> Reply {
    c.write_all(bytes).await.unwrap();
    let mut rows = Vec::new();
    let mut error = None;
    for (tag, body) in read_to_ready(c).await.expect("reply") {
        match tag {
            b'D' => rows.extend(first_row_text(&body)),
            b'E' if error.is_none() => error = Some(String::from_utf8_lossy(&body).to_string()),
            _ => {}
        }
    }
    Reply { rows, error }
}

/// Read until the proxy closes the socket; return every complete frame.
/// A proxy kill shows as a final typed FATAL frame followed by EOF; a
/// dead socket shows as EOF alone (or a reset).
async fn frames_until_eof(c: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => acc.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => panic!("socket error instead of a clean close: {e}"),
            Err(_) => panic!("the proxy did not close the session"),
        }
    }
    let mut frames = Vec::new();
    let mut at = 0;
    while acc.len() >= at + 5 {
        let len = u32::from_be_bytes(acc[at + 1..at + 5].try_into().unwrap()) as usize;
        assert!(
            acc.len() >= at + 1 + len,
            "truncated frame before EOF: {acc:?}"
        );
        frames.push((acc[at], acc[at + 5..at + 1 + len].to_vec()));
        at += 1 + len;
    }
    assert_eq!(at, acc.len(), "trailing partial frame before EOF");
    frames
}

fn assert_typed_kill(frames: &[(u8, Vec<u8>)], code: &str) {
    let (tag, body) = frames.last().expect("a typed FATAL frame before EOF");
    let text = String::from_utf8_lossy(body);
    assert_eq!(
        *tag, b'E',
        "last frame must be an ErrorResponse: {frames:?}"
    );
    assert!(
        text.contains("VFATAL"),
        "kill frame must be FATAL: {text:?}"
    );
    assert!(
        text.contains(code),
        "kill frame must carry {code}: {text:?}"
    );
}

fn assert_rejected(reply: &Reply, what: &str) {
    let error = reply.error.clone().unwrap_or_default();
    assert!(
        error.contains("PG_READ_ONLY_VIOLATION"),
        "{what} must be rejected with the typed code, got rows={:?} error={error:?}",
        reply.rows
    );
}

async fn assert_still_read_only(c: &mut TcpStream, after: &str) {
    assert_eq!(
        show(c, "default_transaction_read_only").await,
        "on",
        "after {after}"
    );
    assert_eq!(
        show(c, "transaction_read_only").await,
        "on",
        "after {after}"
    );
}

async fn read_only_fixture() -> Option<(TempPg, SocketAddr)> {
    let pg = start_pg()?;
    let dir = pg.root.clone();
    let (addr, _proxy) = start_proxy_grants(
        &dir,
        pg.port,
        &[
            ("team-a", true, true, false),
            ("team-b", true, false, false),
        ],
        default_pool(4, 2_000),
    )
    .await;
    let mut a = connect(addr, "team-a").await.expect("writer tenant");
    for sql in [
        "CREATE TABLE ro_t (x int, note text)",
        "INSERT INTO ro_t VALUES (1, 'set_config(''default_transaction_read_only'',''off'',false)')",
    ] {
        let reply = exec(&mut a, sql).await;
        assert!(reply.error.is_none(), "{sql}: {:?}", reply.error);
    }
    terminate(a).await;
    Some((pg, addr))
}

/// Simple-protocol statements that could leave the read-only mode, run
/// SQL dynamically or write data are rejected with the typed error;
/// the session continues and PostgreSQL still reports read-only.
#[tokio::test]
async fn read_only_gate_rejects_mode_changes_in_simple_queries() {
    let Some((_pg, addr)) = read_only_fixture().await else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let mut b = connect(addr, "team-b").await.expect("read-only tenant");
    let pid = backend_pid(&mut b).await;
    for sql in [
        "SET default_transaction_read_only = off",
        "SET SESSION default_transaction_read_only TO off",
        "RESET default_transaction_read_only",
        "RESET ALL",
        "DISCARD ALL",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "SELECT set_config('default_transaction_read_only', 'off', false)",
        "SELECT pg_catalog.set_config('default_transaction_read_only', 'off', false)",
        "SELECT \"set_config\"('default_transaction_read_only', 'off', false)",
        "SELECT x FROM ro_t WHERE set_config('default_transaction_read_only', 'off', false) IS NOT NULL",
        "BEGIN READ WRITE",
        "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ WRITE",
        "BEGIN; SET TRANSACTION READ WRITE",
        "COMMIT AND CHAIN",
        "COPY ro_t FROM STDIN",
        "COPY ro_t TO PROGRAM 'true'",
        "DO $$ BEGIN PERFORM set_config('default_transaction_read_only', 'off', false); END $$",
        "EXPLAIN ANALYZE INSERT INTO ro_t VALUES (2)",
        "SELECT 1; SET default_transaction_read_only = off",
        "SELECT 1; SELECT set_config('default_transaction_read_only', 'off', false)",
        // A carriage return ends a `--` comment in PostgreSQL.
        "SELECT 1 -- note\r; SET default_transaction_read_only = off",
        // A vertical tab is whitespace to the lexer.
        "SELECT 1;\x0bSET default_transaction_read_only = off",
        // Unicode-escaped identifiers and strings are not classified.
        "SELECT U&\"set_config\"('default_transaction_read_only', 'off', false)",
        "SELECT U&'\\0041'",
        // Nested block comments.
        "/* a /* b */ SELECT 1 */ SET default_transaction_read_only = off",
        "PREPARE p AS SELECT 1",
        "LISTEN chan",
        // A quote after a newline continues the previous constant in
        // its own mode (here: an escape string).
        "SET search_path TO E'a'\n'\\' ' , '\\' ; SET transaction_read_only = off; \
         INSERT INTO ro_t VALUES (2); -- '",
        "SELECT E'a' -- c\n'\\' ' , '\\' ; SET transaction_read_only = off; \
         INSERT INTO ro_t VALUES (2); -- '",
        "SELECT pg_notify('chan', 'x')",
        "SELECT pg_terminate_backend(pg_backend_pid())",
    ] {
        let reply = exec(&mut b, sql).await;
        assert_rejected(&reply, &format!("{sql:?}"));
        // A rejection inside an explicit transaction leaves it failed;
        // close it the way any client would.
        let _ = exec(&mut b, "ROLLBACK").await;
        assert_still_read_only(&mut b, sql).await;
    }
    assert_eq!(
        backend_pid(&mut b).await,
        pid,
        "rejections never end the session"
    );
    let seen = exec(&mut b, "SELECT count(*) FROM ro_t").await;
    assert_eq!(seen.rows.first().map(String::as_str), Some("1"));
    terminate(b).await;
}

/// Ordinary reads — including ones whose literals, identifiers or
/// comments contain the words the gate looks for — run unchanged.
#[tokio::test]
async fn read_only_gate_lets_ordinary_reads_through() {
    let Some((_pg, addr)) = read_only_fixture().await else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let mut b = connect(addr, "team-b").await.expect("read-only tenant");
    for (sql, want) in [
        ("SHOW transaction_read_only", "on"),
        ("SHOW default_transaction_read_only", "on"),
        (
            "SELECT note FROM ro_t",
            "set_config('default_transaction_read_only','off',false)",
        ),
        ("SELECT 'BEGIN READ WRITE' AS s", "BEGIN READ WRITE"),
        ("SELECT $$COPY ro_t FROM STDIN$$", "COPY ro_t FROM STDIN"),
        ("SELECT $q$ ; SET x = 1 $q$", " ; SET x = 1 "),
        ("SELECT 1 AS \"read write\"", "1"),
        ("SELECT 'it''s' AS set_config_note", "it's"),
        (
            "SELECT E'a\\'; SET default_transaction_read_only = off'",
            "a'; SET default_transaction_read_only = off",
        ),
        (
            "/* SET default_transaction_read_only = off */ SELECT 2",
            "2",
        ),
        ("-- RESET ALL\nSELECT 3", "3"),
        ("WITH t AS (SELECT x FROM ro_t) SELECT count(*) FROM t", "1"),
        ("VALUES (4)", "4"),
        ("TABLE ro_t", "1"),
        (
            "EXPLAIN SELECT 1",
            "Result  (cost=0.00..0.01 rows=1 width=4)",
        ),
        ("SELECT current_setting('transaction_read_only')", "on"),
        ("SELECT 5; SELECT 6", "5"),
        ("SELECT 'con'\n  'tinued'", "continued"),
        ("SELECT E'a\\'' -- c\n'b'", "a'b"),
        ("BEGIN READ ONLY; SELECT 7; COMMIT", "7"),
        ("SET statement_timeout = '5s'; SHOW statement_timeout", "5s"),
        (
            "SET application_name TO 'reader'; SHOW application_name",
            "reader",
        ),
    ] {
        let reply = exec(&mut b, sql).await;
        assert!(
            reply.error.is_none(),
            "{sql:?} must pass: {:?}",
            reply.error
        );
        assert_eq!(
            reply.rows.first().map(String::as_str),
            Some(want),
            "{sql:?}"
        );
    }
    terminate(b).await;
}

/// The same checks hold for the extended protocol and FunctionCall:
/// the backend answers a rejected Parse with an error, skips the rest
/// of the batch until Sync, and the session continues.
#[tokio::test]
async fn read_only_gate_covers_the_extended_protocol() {
    let Some((_pg, addr)) = read_only_fixture().await else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    let mut b = connect(addr, "team-b").await.expect("read-only tenant");
    let pid = backend_pid(&mut b).await;
    for sql in [
        "SET default_transaction_read_only = off",
        "SELECT set_config('default_transaction_read_only', 'off', false)",
        "SELECT set_config($1, $2, false)",
        "BEGIN READ WRITE",
        "COPY ro_t FROM STDIN",
    ] {
        let params: &[&str] = if sql.contains("$1") {
            &["default_transaction_read_only", "off"]
        } else {
            &[]
        };
        let reply = raw(&mut b, &[extended(sql, params), SYNC.to_vec()].concat()).await;
        assert_rejected(&reply, &format!("extended {sql:?}"));
        assert_still_read_only(&mut b, sql).await;
    }

    // Messages after a rejected Parse are skipped by the backend up to
    // Sync; they end in an ordinary error, not a FATAL.
    let reply = raw(
        &mut b,
        &[
            extended("DO $$ $$", &[]),
            extended("SELECT 1", &[]),
            SYNC.to_vec(),
        ]
        .concat(),
    )
    .await;
    assert_rejected(&reply, "batch after a rejected Parse");
    assert_still_read_only(&mut b, "batch after a rejected Parse").await;

    // A named statement parsed as rejected stays rejected.
    let mut parse = cstr("s1");
    parse.extend(cstr("SET default_transaction_read_only = off"));
    parse.extend_from_slice(&0i16.to_be_bytes());
    let reply = raw(&mut b, &[msg(b'P', &parse), SYNC.to_vec()].concat()).await;
    assert_rejected(&reply, "named Parse");
    assert_still_read_only(&mut b, "named Parse").await;

    // Parameters are data, never SQL.
    let reply = raw(
        &mut b,
        &[
            extended(
                "SELECT $1::text",
                &["SET default_transaction_read_only = off"],
            ),
            SYNC.to_vec(),
        ]
        .concat(),
    )
    .await;
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(
        reply.rows.first().map(String::as_str),
        Some("SET default_transaction_read_only = off")
    );

    // FunctionCall (set_config, OID 2078) is rejected.
    let mut call = 2078i32.to_be_bytes().to_vec();
    call.extend_from_slice(&0i16.to_be_bytes());
    call.extend_from_slice(&3i16.to_be_bytes());
    for arg in ["default_transaction_read_only", "off", "f"] {
        call.extend_from_slice(&(arg.len() as i32).to_be_bytes());
        call.extend_from_slice(arg.as_bytes());
    }
    call.extend_from_slice(&0i16.to_be_bytes());
    let reply = raw(&mut b, &msg(b'F', &call)).await;
    assert_rejected(&reply, "FunctionCall");
    assert_still_read_only(&mut b, "FunctionCall").await;

    assert_eq!(
        backend_pid(&mut b).await,
        pid,
        "rejections never end the session"
    );
    terminate(b).await;
}

/// When the backend state can no longer be known the proxy ends the
/// session with a typed FATAL frame (not a bare disconnect) and the
/// backend is discarded rather than pooled.
#[tokio::test]
async fn read_only_gate_ends_uncertain_sessions_with_a_typed_fatal() {
    let Some((_pg, addr)) = read_only_fixture().await else {
        eprintln!("SKIP: no initdb/pg_ctl (set OF_TEST_PG_BIN) — real-PG pool test not run");
        return;
    };
    // A statement executed after a transaction ended inside the same
    // extended batch.
    let mut b = connect(addr, "team-b").await.expect("read-only tenant");
    let pid1 = backend_pid(&mut b).await;
    let batch = [
        extended("BEGIN READ ONLY", &[]),
        extended("COMMIT", &[]),
        extended("SELECT 1", &[]),
        SYNC.to_vec(),
    ]
    .concat();
    b.write_all(&batch).await.unwrap();
    assert_typed_kill(&frames_until_eof(&mut b).await, "PG_READ_ONLY_VIOLATION");

    let mut b = connect(addr, "team-b")
        .await
        .expect("read-only tenant again");
    let pid2 = backend_pid(&mut b).await;
    assert_ne!(pid1, pid2, "killed backend must not return to the pool");
    assert_still_read_only(&mut b, "reconnect").await;

    // A message over the read-only size cap.
    let mut header = vec![b'Q'];
    header.extend_from_slice(&((2 * 1024 * 1024u32) + 4).to_be_bytes());
    header.extend_from_slice(b"SELECT '");
    b.write_all(&header).await.unwrap();
    assert_typed_kill(
        &frames_until_eof(&mut b).await,
        "PG_READ_ONLY_MESSAGE_TOO_LARGE",
    );

    let mut b = connect(addr, "team-b")
        .await
        .expect("read-only tenant third");
    let pid3 = backend_pid(&mut b).await;
    assert_ne!(pid3, pid2, "killed backend discarded");

    // The backend fails a Parse and skips the rest of its batch, so
    // the unnamed statement stays COMMIT even though the batch also
    // parsed a read into it; running it and then more statements in
    // one batch is uncertain.
    let parse = |name: &str, sql: &str| {
        let mut body = cstr(name);
        body.extend(cstr(sql));
        body.extend_from_slice(&0i16.to_be_bytes());
        msg(b'P', &body)
    };
    let first = [
        parse("", "COMMIT"),
        parse("bad", "SELECT ("),
        parse("", "SELECT 1"),
        SYNC.to_vec(),
    ]
    .concat();
    let reply = raw(&mut b, &first).await;
    assert!(reply.error.is_some(), "syntax error expected");
    let mut bind = cstr("");
    bind.extend(cstr(""));
    bind.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut execute = cstr("");
    execute.extend_from_slice(&0i32.to_be_bytes());
    let second = [
        msg(b'B', &bind),
        msg(b'E', &execute),
        extended(
            "WITH x AS (DELETE FROM ro_t RETURNING 1) SELECT count(*) FROM x",
            &[],
        ),
        SYNC.to_vec(),
    ]
    .concat();
    b.write_all(&second).await.unwrap();
    assert_typed_kill(&frames_until_eof(&mut b).await, "PG_READ_ONLY_VIOLATION");

    let mut b = connect(addr, "team-b")
        .await
        .expect("read-only tenant fourth");
    assert_ne!(backend_pid(&mut b).await, pid3, "killed backend discarded");
    assert_still_read_only(&mut b, "after skipped parse").await;
    let reply = exec(&mut b, "SELECT count(*) FROM ro_t").await;
    assert_eq!(reply.rows, vec!["1".to_string()], "no row deleted");

    // Statement and portal names longer than the backend keeps.
    let long = "a".repeat(63);
    let bind = |portal: &str, stmt: &str| {
        let mut body = cstr(portal);
        body.extend(cstr(stmt));
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        msg(b'B', &body)
    };
    let execute = |portal: &str| {
        let mut body = cstr(portal);
        body.extend_from_slice(&0i32.to_be_bytes());
        msg(b'E', &body)
    };
    let close = |kind: u8, name: &str| {
        let mut body = vec![kind];
        body.extend(cstr(name));
        msg(b'C', &body)
    };
    let (ax, ay) = (format!("{long}x"), format!("{long}y"));
    let (ap, aq) = (format!("{long}p"), format!("{long}q"));
    let sequences = [
        [
            parse(&ax, "SELECT 1"),
            close(b'S', &ay),
            parse(&ay, "COMMIT"),
            bind("", &ax),
            execute(""),
            bind("", &ax),
            execute(""),
            extended("SELECT 2", &[]),
            SYNC.to_vec(),
        ]
        .concat(),
        [
            parse("s1", "SELECT 1"),
            parse("s2", "COMMIT"),
            bind(&ap, "s1"),
            close(b'P', &aq),
            bind(&aq, "s2"),
            execute(&ap),
            SYNC.to_vec(),
        ]
        .concat(),
        // A failed Describe outside a batch: the Query after it would
        // be skipped by the backend and never answered.
        [msg(b'D', b"Smissing\0"), msg(b'Q', &cstr("SELECT 1"))].concat(),
    ];
    let mut pid = backend_pid(&mut b).await;
    for (i, bytes) in sequences.iter().enumerate() {
        b.write_all(bytes).await.unwrap();
        assert_typed_kill(&frames_until_eof(&mut b).await, "PG_READ_ONLY_VIOLATION");
        b = connect(addr, "team-b")
            .await
            .expect("read-only tenant again");
        let next = backend_pid(&mut b).await;
        assert_ne!(next, pid, "sequence {i}: killed backend discarded");
        pid = next;
        assert_still_read_only(&mut b, "after over-long names").await;
    }
    terminate(b).await;
}
