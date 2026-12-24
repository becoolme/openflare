//! Local host operations over the management socket: `of health`, `of metrics`, `of queue-metrics`, `of wfop`, `of probe` and the `of do-*` admin commands.

use super::args::arg;
use super::local::direct;
use super::output::{json_mode, print_json};
use crate::terminal_text::sanitize_terminal_text;
use std::path::Path;

/// Host-supervisor status merged into `of status`: the on-disk
/// `<workDir>/host-status.json` written atomically by of-host each
/// converge tick (tenant state, last failure reason, circuit
/// state), without reaching the host control listener. Absent file
/// means the host isn't running (or hasn't ticked yet) — reported
/// explicitly rather than silently omitted.
///
/// In the relocated layout the file lives under the shared-`/tmp`
/// runtime base, whose name another local user can compute and
/// squat while the real base is absent. Validate the base first
/// (`paths_checked`) and never read the file through an unvalidated
/// base: a refusal reports `running: false` with the reason and
/// surfaces nothing from the planted file.
pub fn host_status_view(root: &Path) -> serde_json::Value {
    let tree = match crate::sockroot::SockTree::paths_checked(root) {
        Ok(tree) => tree,
        Err(e) => return serde_json::json!({"running": false, "error": e.to_string()}),
    };
    let host_status = tree.work_dir(root).join("host-status.json");
    match std::fs::read(&host_status) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map(|v| serde_json::json!({"running": true, "status": v}))
            .unwrap_or_else(
                |_| serde_json::json!({"running": false, "error": "host-status.json unreadable"}),
            ),
        Err(_) => serde_json::json!({"running": false}),
    }
}

/// `of health` — management /healthz over the unix socket; exit 0
/// iff the control plane reports healthy. Compose healthcheck.
pub fn cmd_health(root: &Path, json: bool) -> Result<(), String> {
    // Validate the (possibly relocated, shared-/tmp) socket base
    // BEFORE reading the management token, let alone sending it:
    // an unvalidated base may be another local user's squat with a
    // planted listener harvesting the bearer token (#599).
    let sock = crate::mgmt::socket_path_checked(root).map_err(|e| e.to_string())?;
    let token =
        std::fs::read(crate::keys::mgmt_token_path(root)).map_err(|e| format!("token: {e}"))?;
    let token = String::from_utf8(token).map_err(|_| "token utf8")?;
    let (status, body) = unix_http(&sock, "GET", "/healthz", Some(&token), None)?;
    if !json {
        print!("{body}");
    }
    if status == 200 {
        if json {
            let value = serde_json::from_str(&body)
                .map_err(|e| format!("healthz returned a non-JSON body: {e}"))?;
            print_json(&value);
        }
        Ok(())
    } else {
        Err(format!("healthz status {status}"))
    }
}

/// `of metrics` — Prometheus text off the mgmt socket (queue
/// dispatcher + renewal counters; empty registry while serve is down).
pub fn cmd_metrics(root: &Path) -> Result<(), String> {
    // Same checked dial as `of health`: never send the management
    // token to a socket under an unvalidated runtime base (#599).
    let sock = crate::mgmt::socket_path_checked(root).map_err(|e| e.to_string())?;
    let token =
        std::fs::read(crate::keys::mgmt_token_path(root)).map_err(|e| format!("token: {e}"))?;
    let token = String::from_utf8(token).map_err(|_| "token utf8")?;
    let (status, body) = unix_http(&sock, "GET", "/v1/metrics", Some(&token), None)?;
    print!("{body}");
    if status == 200 {
        Ok(())
    } else {
        Err(format!("metrics status {status}"))
    }
}

/// `of queue-metrics` — signed `GET /queues/{id}/metrics` on of-sql
/// via the provider's [ofSql] channel (same auth model as the
/// dispatcher). Prints the raw JSON body — backlog split into
/// visible/inFlight/delayed/dead for queue-stall diagnosis.
pub fn cmd_queue_metrics(root: &Path, queue_id: &str, json: bool) -> Result<(), String> {
    if queue_id.len() != 26
        || !queue_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err("queue id must be 26 [a-z0-9] chars".into());
    }
    let (addr, secret_file) =
        crate::serve::provider_sql(root).ok_or("of-provider.toml has no [ofSql]")?;
    let secret =
        of_provider::cli::load_cursor_secret(&secret_file).map_err(|e| format!("secret: {e}"))?;
    let base = addr.trim_end_matches('/');
    let authority = base
        .strip_prefix("http://")
        .ok_or("ofSql addr must be http://")?;
    let path_query = format!("/queues/{queue_id}/metrics");
    let signer = of_provider::d1::SqlAuthSigner::new(secret);
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let auth = signer.sign("GET", &path_query, b"", 1, seq);
    // Bounded I/O — DNS resolve + 5s connect + 10s r/w (diagnostics must never hang).
    let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(&authority)
        .map_err(|e| format!("resolve {authority}: {e}"))?
        .next()
        .ok_or("ofSql addr resolves to nothing")?;
    let mut stream =
        std::net::TcpStream::connect_timeout(&sock_addr, std::time::Duration::from_secs(5))
            .map_err(|e| format!("connect {authority}: {e}"))?;
    use std::io::{Read, Write};
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .and_then(|_| stream.set_write_timeout(Some(std::time::Duration::from_secs(10))))
        .map_err(|e| e.to_string())?;
    let epoch_h = of_provider::d1::SQL_EPOCH_HEADER;
    let seq_h = of_provider::d1::SQL_SEQ_HEADER;
    let auth_h = of_provider::d1::SQL_AUTH_HEADER;
    let req = format!(
        "GET {path_query} HTTP/1.0\r\nhost: {authority}\r\nconnection: close\r\n\
         {epoch_h}: 1\r\n{seq_h}: {seq}\r\n{auth_h}: {auth}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!(
            "queue-metrics status {status}: {}",
            sanitize_terminal_text(&body[..body.len().min(200)])
        ));
    }
    if json {
        let value = serde_json::from_str(body)
            .map_err(|e| format!("queue-metrics returned a non-JSON body: {e}"))?;
        print_json(&value);
    } else {
        println!("{}", sanitize_terminal_text(body));
    }
    Ok(())
}

/// `of probe` — liveness for processes without an HTTP endpoint
/// (`--file`: exists + non-empty) or with one (`--url`: 2xx).
/// W3: `of wfop` — operator bridge into the platform wfops channel.
///
/// Resolves the real workerId from LOCAL state and verifies the
/// workflow is declared (local check only), then POSTs `/v1/wfops`
/// on of-host's loopback control listener — the same trust model as
/// `do-snapshot`. W3-r2: NO token is sent — the hop injects
/// `x-of-wfop-token` from the serving spec's map (HMAC'd with the
/// host's in-process pepper); this CLI cannot and must not derive it.
pub fn cmd_wfop(args: &[String]) -> Result<(), String> {
    use std::io::{Read, Write};
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let workflow = arg(args, "--workflow").ok_or("--workflow required")?;
    let op = arg(args, "--op").ok_or("--op required")?;
    let tenant = arg(args, "--tenant").unwrap_or("local");
    if !matches!(op, "create" | "get" | "action" | "delete" | "sendEvent") {
        return Err("--op must be create|get|action|delete|sendEvent".into());
    }
    let worker_id = direct(root, |l| l.resolve_worker_id(worker))?;
    let wfs = direct(root, |l| l.workflows(worker))?;
    let decl = wfs
        .iter()
        .find(|w| w.name == workflow)
        .ok_or_else(|| format!("workflow '{workflow}' is not declared on this worker"))?;
    // W7: ops belong to the DEFINING worker — `/v1/wfops` resolves
    // (workerId, name) against `sock-wfops-<definingId>` and the
    // token map keyed under it, so dispatch must carry that id.
    let owning_worker_id = decl
        .service_worker_id
        .clone()
        .unwrap_or_else(|| worker_id.clone());

    // Op body shape mirrors cell-controller/src/wfops.rs — keep the
    // two in lockstep (both feed the same facade contract).
    let mut op_body = serde_json::json!({ "op": op, "workflow": workflow });
    if let Some(id) = arg(args, "--instance") {
        op_body["instanceId"] = serde_json::Value::String(id.to_string());
    }
    if let Some(a) = arg(args, "--action") {
        if !matches!(a, "pause" | "resume" | "restart" | "terminate") {
            return Err("--action must be pause|resume|restart|terminate".into());
        }
        op_body["action"] = serde_json::Value::String(a.to_string());
    }
    if let Some(p) = arg(args, "--params") {
        op_body["params"] = serde_json::from_str(p).map_err(|e| format!("--params json: {e}"))?;
    }
    // W6: sendEvent args — same contract the facade/cell enforce
    // (type charset + serialized payload bound live downstream; the
    // CLI just forwards typed fields).
    if let Some(t) = arg(args, "--event-type") {
        op_body["eventType"] = serde_json::Value::String(t.to_string());
    }
    if let Some(p) = arg(args, "--payload") {
        op_body["payload"] = serde_json::from_str(p).map_err(|e| format!("--payload json: {e}"))?;
    }
    let body = serde_json::json!({
        "tenantId": tenant,
        "workerId": owning_worker_id,
        "op": op_body,
    })
    .to_string();

    // controlListen from config/of-host.toml (minimal line parse —
    // same convention as cmd_do_admin above).
    let text = std::fs::read_to_string(root.join("config").join("of-host.toml"))
        .map_err(|e| format!("read of-host.toml: {e}"))?;
    let mut base: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                base = Some(v.to_string());
            }
        }
    }
    let base = base.ok_or("of-host.toml has no controlListen")?;

    let mut stream = std::net::TcpStream::connect(&base).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    let auth = crate::control_auth::header_line(crate::control_auth::token(root).as_deref());
    let req = format!(
        "POST /v1/wfops HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{auth}\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_out = text.split("\r\n\r\n").nth(1).unwrap_or("");
    println!("{}", sanitize_terminal_text(body_out));
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "wfop status {status}: {}",
            sanitize_terminal_text(body_out)
        ))
    }
}

pub fn cmd_probe(args: &[String]) -> Result<(), String> {
    let json = json_mode(args);
    if let Some(raw_url) = arg(args, "--url") {
        let url = raw_url
            .strip_prefix("http://")
            .ok_or("probe supports http:// only")?;
        let (authority, path) = url
            .split_once('/')
            .map(|(a, p)| (a, format!("/{p}")))
            .unwrap_or((url, "/".to_string()));
        use std::io::{Read, Write};
        let mut stream =
            std::net::TcpStream::connect(authority).map_err(|e| format!("connect: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let req = format!("GET {path} HTTP/1.0\r\nhost: {authority}\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&status) {
            if json {
                print_json(&serde_json::json!({"url": raw_url, "status": status}));
            }
            return Ok(());
        }
        return Err(format!("probe status {status}"));
    }
    if let Some(path) = arg(args, "--file") {
        let meta = std::fs::metadata(path).map_err(|e| format!("file: {e}"))?;
        if meta.len() == 0 {
            return Err("file empty".into());
        }
        if json {
            print_json(&serde_json::json!({"file": path, "bytes": meta.len()}));
        }
        return Ok(());
    }
    // D8: provider liveness — every listener socket under the dir
    // must accept a unix connection (protocol handshake is the
    // provider's own auth layer; connect-accept proves the listener).
    if let Some(dir) = arg(args, "--dir-sockets") {
        use std::os::unix::net::UnixStream;
        let entries = std::fs::read_dir(dir).map_err(|e| format!("dir: {e}"))?;
        let mut count = 0;
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("sock") {
                UnixStream::connect(&p).map_err(|e| format!("connect {}: {e}", p.display()))?;
                count += 1;
            }
        }
        // Zero listeners is unhealthy — the provider has not adopted
        // any tenant yet (desired empty or reconcile broken).
        if count == 0 {
            return Err("no listener sockets".into());
        }
        if json {
            print_json(&serde_json::json!({"dir": dir, "listeners": count}));
        }
        return Ok(());
    }
    Err("probe requires --url | --file | --dir-sockets".into())
}

/// Minimal unix-socket HTTP/1.1 client (sync — CLI ops are one-shot).
fn unix_http(
    sock: &Path,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: of\r\nconnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    let body = body.map(|b| serde_json::to_string(&b).unwrap_or_default());
    if let Some(b) = &body {
        req.push_str(&format!(
            "content-type: application/json\r\ncontent-length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(&b);
    }
    let mut stream = UnixStream::connect(sock).map_err(|e| format!("socket: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

/// P3c-2: `of do-snapshot|do-migrate` — standalone admin triggers
/// for the DO placement/snapshot/migration control endpoints on the
/// of-host loopback control listener (same trust model as cron:
/// loopback-only listener; idempotency header mirrors the body's
/// identity so a replay can never re-drive a fence).
/// Pure request builder for `of do-failover-fence`: returns
/// `(json body, x-of-do-migrate-key, path)`.
fn build_failover_fence_request(
    tenant: &str,
    worker: &str,
    class: &str,
    expect_epoch: &str,
    reserved_for: &str,
) -> Result<(String, String, &'static str), String> {
    let ee: u64 = expect_epoch
        .parse()
        .map_err(|_| "--expect-epoch must be u64")?;
    let rf = reserved_for;
    if rf.is_empty()
        || rf.len() > 64
        || !rf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("--reserved-for must be a holder id (alnum/-/_, <=64)".into());
    }
    Ok((
        serde_json::json!({
            "tenantId": tenant, "workerId": worker, "uniqueKey": class,
            "expectEpoch": ee, "reservedFor": rf,
        })
        .to_string(),
        format!("{tenant}:{worker}:{class}:{ee}"),
        "/v1/do/failover-fence",
    ))
}

pub fn cmd_do_admin(args: &[String], op: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    let class = arg(args, "--class").ok_or("--class <uniqueKey> required")?;
    let tenant = arg(args, "--tenant").unwrap_or("local");
    if class.len() != 64 || !class.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--class must be the class uniqueKey (64-hex)".into());
    }
    // The admin endpoint resolves the class dir from the host's
    // trusted desired view — it needs the REAL workerId, not the
    // display name. Accept either (same convention as `versions`).
    let worker = direct(root, |l| l.resolve_worker_id(&worker))?;
    // controlListen from config/of-host.toml (minimal line parse —
    // same convention serve.rs::host_control_base reads).
    let text = std::fs::read_to_string(root.join("config").join("of-host.toml"))
        .map_err(|e| format!("read of-host.toml: {e}"))?;
    let mut base: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("controlListen") {
            let v = rest
                .trim_start_matches([' ', '='])
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !v.is_empty() {
                base = Some(v.to_string());
            }
        }
    }
    let base = base.ok_or("of-host.toml has no controlListen")?;
    let (body, key, path) = if op == "failover-fence" {
        let ee = arg(args, "--expect-epoch").ok_or("--expect-epoch required")?;
        let rf = arg(args, "--reserved-for").ok_or("--reserved-for <holderId> required")?;
        build_failover_fence_request(tenant, &worker, class, ee, rf)?
    } else if op == "migrate" {
        let te = arg(args, "--target-epoch").ok_or("--target-epoch required")?;
        let te: u64 = te.parse().map_err(|_| "--target-epoch must be u64")?;
        (
            format!(
                "{{\"tenantId\":\"{tenant}\",\"workerId\":\"{worker}\",\"uniqueKey\":\"{class}\",\"targetEpoch\":{te}}}"
            ),
            format!("{tenant}:{worker}:{class}:{te}"),
            "/v1/do/migrate",
        )
    } else {
        (
            format!(
                "{{\"tenantId\":\"{tenant}\",\"workerId\":\"{worker}\",\"uniqueKey\":\"{class}\"}}"
            ),
            String::new(),
            "/v1/do/snapshot",
        )
    };
    let mut stream = std::net::TcpStream::connect(&base).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(90)))
        .map_err(|e| e.to_string())?;
    let auth = crate::control_auth::header_line(crate::control_auth::token(root).as_deref());
    let req = format!(
        "POST {path} HTTP/1.0\r\nhost: {base}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-of-do-migrate-key: {key}\r\n{auth}\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_out = text.split("\r\n\r\n").nth(1).unwrap_or("");
    println!("{}", sanitize_terminal_text(body_out));
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "do-{op} status {status}: {}",
            sanitize_terminal_text(body_out)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_fence_request_shape() {
        let class = "d".repeat(64);
        let (body, key, path) =
            build_failover_fence_request("t1", "w_1", &class, "7", "pod-b").unwrap();
        assert_eq!(path, "/v1/do/failover-fence");
        assert_eq!(key, format!("t1:w_1:{class}:7"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["tenantId"], "t1");
        assert_eq!(v["workerId"], "w_1");
        assert_eq!(v["uniqueKey"], class.as_str());
        assert_eq!(v["expectEpoch"], 7);
        assert_eq!(v["reservedFor"], "pod-b");
        assert_eq!(v.as_object().unwrap().len(), 5);
        // Leading-zero epochs normalise so the key matches the body.
        let (_, key, _) = build_failover_fence_request("t1", "w", &class, "007", "p").unwrap();
        assert!(key.ends_with(":7"));
        for bad in ["", "a/b", "a b", &"x".repeat(65)] {
            assert!(build_failover_fence_request("t", "w", &class, "1", bad).is_err());
        }
        assert!(build_failover_fence_request("t", "w", &class, "-1", "p").is_err());
        assert!(build_failover_fence_request("t", "w", &class, "x", "p").is_err());
    }

    /// #599 regression (attack): another local user squats the
    /// deterministic relocated runtime base in the shared /tmp and
    /// plants a listener at the management socket. `of health`
    /// must refuse before connecting, so the planted listener
    /// receives nothing -- in particular not the bearer token.
    #[test]
    fn health_refuses_to_send_token_to_squatted_relocated_socket() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let guard = match of_securefs::ShortRoot::new("of599h") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(root.join("mgmt")).unwrap();
        let token = "dummy-health-token-0123456789abcdef";
        std::fs::write(root.join("mgmt/token"), token).unwrap();
        let base = crate::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        // The squat: a loose base (no marker) with a listener at
        // the deterministic management socket path.
        let sock = base.join("m/of.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let server = std::thread::spawn(move || -> Option<String> {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let _ = stream.read_to_end(&mut buf);
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_thread.load(Ordering::SeqCst) {
                            return None;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => return None,
                }
            }
        });
        let err = cmd_health(&root, false).unwrap_err();
        stop.store(true, Ordering::SeqCst);
        let captured = server.join().unwrap();
        assert!(
            captured.is_none(),
            "squatted listener must receive nothing, got {captured:?}"
        );
        assert!(err.contains("socket runtime dir"), "{err}");
        assert!(
            !err.contains(token),
            "token must not leak into error: {err}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// #599 regression (legitimate path): with a properly
    /// setup-created base (`0700`, correct marker), `of health`
    /// still dials the relocated socket and sends the token.
    #[test]
    fn health_sends_token_to_validated_relocated_socket() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("of599ok") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(root.join("mgmt")).unwrap();
        let token = "dummy-health-token-0123456789abcdef";
        std::fs::write(root.join("mgmt/token"), token).unwrap();
        let base = crate::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        let sock = base.join("m/of.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = root.canonicalize().unwrap().display().to_string();
        std::fs::write(base.join(".of-root"), marker).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            let body = "{\"healthy\":true}";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            String::from_utf8_lossy(&buf).into_owned()
        });
        let result = cmd_health(&root, false);
        let captured = server.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert!(captured.contains("/healthz"), "{captured}");
        assert!(
            captured.contains(&format!("Bearer {token}")),
            "validated socket must still receive the token: {captured}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// #599 regression (forged status): `of status` must not read
    /// `host-status.json` through a squatted runtime base.
    #[test]
    fn host_status_view_ignores_forged_status_in_squatted_base() {
        use std::os::unix::fs::PermissionsExt;
        let guard = match of_securefs::ShortRoot::new("of599s") {
            Ok(r) => r,
            Err(e) => {
                eprintln!("SKIP: /tmp not writable ({e})");
                return;
            }
        };
        let root = guard.path().join("deep").join("x".repeat(100));
        std::fs::create_dir_all(&root).unwrap();
        let base = crate::sockroot::SockTree::paths(&root)
            .runtime_base()
            .expect("deep root relocates")
            .to_path_buf();
        if base.exists() {
            eprintln!("SKIP: runtime base already exists");
            return;
        }
        std::fs::create_dir_all(base.join("w")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(base.join("w/host-status.json"), "{\"forged\":true}").unwrap();
        let view = host_status_view(&root);
        assert_eq!(view["running"], false, "{view}");
        let err = view["error"].as_str().expect("refusal reason");
        assert!(err.contains("socket runtime dir"), "{err}");
        assert!(
            !view.to_string().contains("forged"),
            "planted status must not surface: {view}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
