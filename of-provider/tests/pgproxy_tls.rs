//! Integration: sslmode honored against a real PostgreSQL 16 with SSL
//! enabled. The mock-matrix in `pgwire` proves the negotiation logic;
//! this file proves the byte shape against the real server — including
//! `pg_stat_ssl` evidence that the session truly is encrypted (or not)
//! per the credential's sslmode.
//!
//! Skips (loudly) when no PostgreSQL bin dir is available, exactly like
//! `pgproxy_pool.rs`; CI's real-workerd lane provides one.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use of_provider::pg::{PgTcpCredential, SslMode};
use of_provider::pgwire::{self, WireError};

const PG_USER: &str = "ofadmin";
/// Throwaway login of the temp instance — never a real secret.
const PG_PASSWORD: &str = "tls-throwaway-pw";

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

/// Test CA + a server leaf whose SAN is the loopback IP — the
/// verify-full target. Returns (ca_pem, leaf_cert_pem, leaf_key_pem).
fn mint_server_material() -> (String, String, String) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::default()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    ca_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyCertSign);
    ca_params.key_usages.push(rcgen::KeyUsagePurpose::CrlSign);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut leaf_params = rcgen::CertificateParams::new(Vec::default()).unwrap();
    leaf_params.subject_alt_names = vec![rcgen::SanType::IpAddress(std::net::IpAddr::V4(
        std::net::Ipv4Addr::new(127, 0, 0, 1),
    ))];
    leaf_params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
}

/// These tests dial a throwaway PostgreSQL on loopback, which the provider's
/// public-only egress policy refuses by default. Opt this test process into
/// the operator escape hatch once, before any dial reads the variable.
fn allow_loopback_pg_origin() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("OF_ALLOW_PRIVATE_PG_ORIGIN", "1"));
}

/// Start a throwaway PG16 with ssl=on. `None` = no PostgreSQL (skip).
fn start_pg_ssl() -> Option<(TempPg, String)> {
    allow_loopback_pg_origin();
    let bin = pg_bin_dir()?;
    let root = of_securefs::test_short_root("of-pgtls").ok()?;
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
    // SSL server material: leaf signed by the test CA, key owner-only
    // (PostgreSQL refuses anything looser).
    let (ca_pem, leaf_pem, key_pem) = mint_server_material();
    std::fs::write(data.join("server.crt"), &leaf_pem).unwrap();
    let key_path = data.join("server.key");
    std::fs::write(&key_path, &key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // free_port() releases the port before PostgreSQL binds it, and other
    // tests in this process can take it meanwhile (initdb alone takes
    // seconds). Retry on a fresh port when the bind loses that race.
    let log_path = root.join("pg.log");
    for attempt in 1..=PG_START_ATTEMPTS {
        let opts = format!(
            "-p {} -c listen_addresses=127.0.0.1 -c unix_socket_directories={} -c fsync=off -c ssl=on",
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
            return Some((pg, ca_pem));
        }
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if attempt < PG_START_ATTEMPTS && log.contains("Address already in use") {
            pg.port = free_port();
            continue;
        }
        pg.port = 0;
        panic!(
            "pg_ctl start failed: {}\n{}\n-- pg.log --\n{log}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
    }
    unreachable!("the last start attempt returns or panics")
}

fn cred(port: u16, sslmode: Option<SslMode>, pin: Option<String>) -> PgTcpCredential {
    PgTcpCredential {
        host: "127.0.0.1".into(),
        port,
        user: PG_USER.into(),
        password: PG_PASSWORD.into(),
        database: "postgres".into(),
        sslmode,
        sslrootcert: pin,
    }
}

/// `SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()` on the
/// connection itself — the server's own evidence of encryption.
async fn session_uses_ssl(conn: &mut pgwire::PgConn) -> bool {
    // Simple query; scan backend frames for the single DataRow whose
    // one column is 't' or 'f'.
    pgwire::send_query(
        &mut conn.wr,
        "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
    )
    .await
    .expect("send");
    loop {
        let msg = pgwire::read_message(&mut conn.rd).await.expect("read");
        match msg.tag {
            b'D' => {
                // DataRow: i16 field count, then per-field i32 len + bytes.
                assert_eq!(msg.body[..2], [0, 1], "one column");
                let len = i32::from_be_bytes(msg.body[2..6].try_into().unwrap());
                assert_eq!(len, 1, "bool is one byte");
                return msg.body[6] == b't';
            }
            b'Z' => panic!("no row before ReadyForQuery"),
            _ => {}
        }
    }
}

#[tokio::test]
async fn real_postgres_sslmode_matrix() {
    let Some((pg, ca_pem)) = start_pg_ssl() else {
        eprintln!("SKIP: no PostgreSQL 16 bin dir — set OF_TEST_PG_BIN");
        return;
    };
    let _pg = Arc::new(pg);

    // require: encrypted against the real server, proven by the server.
    let mut conn = pgwire::connect(
        &cred(_pg.port, Some(SslMode::Require), None),
        Duration::from_secs(10),
    )
    .await
    .expect("require connects");
    assert!(
        session_uses_ssl(&mut conn).await,
        "pg_stat_ssl must report ssl=on for sslmode=require"
    );
    drop(conn);

    // disable: same query must report ssl=off — the plaintext posture
    // is equally real, never silently upgraded either.
    let mut conn = pgwire::connect(
        &cred(_pg.port, Some(SslMode::Disable), None),
        Duration::from_secs(10),
    )
    .await
    .expect("disable connects");
    assert!(
        !session_uses_ssl(&mut conn).await,
        "pg_stat_ssl must report ssl=off for sslmode=disable"
    );
    drop(conn);

    // prefer on an SSL-capable server picks TLS.
    let mut conn = pgwire::connect(&cred(_pg.port, None, None), Duration::from_secs(10))
        .await
        .expect("prefer connects");
    assert!(
        session_uses_ssl(&mut conn).await,
        "default sslmode=prefer must use TLS when the server offers it"
    );
    drop(conn);

    // verify-full with the CA pin: the leaf's IP SAN matches 127.0.0.1.
    let conn = pgwire::connect(
        &cred(_pg.port, Some(SslMode::VerifyFull), Some(ca_pem.clone())),
        Duration::from_secs(10),
    )
    .await;
    assert!(
        conn.is_ok(),
        "verify-full + pin must connect: {:?}",
        conn.err()
    );
    drop(conn);

    // verify-full without the pin: the private CA is not in the Mozilla
    // roots — typed TLS failure, never a plaintext fallback.
    let err = pgwire::connect(
        &cred(_pg.port, Some(SslMode::VerifyFull), None),
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(err.err(), Some(WireError::Tls), "unpinned must fail");
}

#[tokio::test]
async fn real_postgres_scram_over_tls() {
    // The instance uses scram-sha-256 password auth — proves the SCRAM
    // client runs correctly inside the encrypted channel.
    let Some((pg, ca_pem)) = start_pg_ssl() else {
        eprintln!("SKIP: no PostgreSQL 16 bin dir — set OF_TEST_PG_BIN");
        return;
    };
    let conn = pgwire::connect(
        &cred(pg.port, Some(SslMode::VerifyFull), Some(ca_pem)),
        Duration::from_secs(10),
    )
    .await;
    assert!(conn.is_ok(), "scram over verified TLS: {:?}", conn.err());
}
