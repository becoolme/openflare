//! Real-workerd queued Workflows admission smoke — the vendored Cloudflare
//! Engine runs as a Durable Object inside the tenant workerd, and the wrapped
//! `env.WF` binding drives `create/get/status`. At concurrency one it checks
//! that an event wait yields its slot, a long step keeps it, over-capacity
//! creates queue or fail at the depth bound, and a full workerd restart keeps
//! the durable admission rows without duplicate or overlapping runs.
//!
//! Gated on `OF_WORKERD_BIN` like the other smokes:
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-host \
//!       --test workflows_admission_smoke -- --nocapture

use of_config::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::TenantDesired;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn workerd_bin() -> Option<PathBuf> {
    match std::env::var("OF_WORKERD_BIN") {
        Ok(p) => Some(PathBuf::from(p)),
        Err(_) => {
            eprintln!(
                "skip: set OF_WORKERD_BIN=/path/to/workerd \
                 (or deploy/standalone/workerd)"
            );
            None
        }
    }
}

fn smoke_root() -> PathBuf {
    // W3-r4: `target/tmp-wf-smoke/` — a fresh child dir per run
    // (pid + counter: tests in one binary share the pid) so no run
    // can inherit another's DO storage. `parent().join()` — a `..`
    // segment would trip `valid_path` during render.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target/tmp-wf-smoke")
        .join(format!(
            "run-{}-{}",
            std::process::id(),
            RUN_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

static RUN_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// W3-r4: removes the run dir on success AND panic — a leftover dir
/// pins DO storage a later run must not see.
struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct WorkerProc {
    child: Child,
    log_path: PathBuf,
}
impl Drop for WorkerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn facade_root() -> PathBuf {
    // tests live in of-host/tests — facade is a sibling crate dir
    // (same convention as workerd_entry_smoke.rs / d1_smoke.rs).
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../facade")
}

/// User worker: `OrderFlow` exports a `WorkflowEntrypoint` subclass
/// (same-worker W1 requirement). Step "boom" throws on its first
/// attempt to exercise the engine's persisted retry; `step.sleep`
/// bridges a workerd restart (the Engine's alarm + SQLite state live
/// in the worker's localDisk dir).
const USER_MODULE: &str = r#"
import { WorkflowEntrypoint } from "cloudflare:workers";

let boomAttempts = 0;
let starts = Object.create(null);
let activeRuns = 0;
let maxActiveRuns = 0;

export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    const instanceId = String((event && event.instanceId) || "unknown");
    starts[instanceId] = (starts[instanceId] || 0) + 1;
    activeRuns += 1;
    maxActiveRuns = Math.max(maxActiveRuns, activeRuns);
    try {
      return await this._run(event, step);
    } finally {
      activeRuns -= 1;
    }
  }

  async _run(event, step) {
    const p = (event && event.payload) || {};
    // Queued-admission fixture: a genuinely running step keeps its
    // concurrency slot, unlike a durable sleep/event wait.
    if (p.longStep) {
      await step.do("long-step", async () => {
        await new Promise((resolve) => setTimeout(resolve, 10000));
        return "long";
      });
      return "long-done";
    }
    // W6: waitForEvent — resolves with the event delivered by
    // sendEvent; the payload lands in the output for assertion.
    if (p.wait === "event") {
      // This durable wait yields the concurrency slot, so it must not
      // count as active user code while the engine parks the instance.
      activeRuns -= 1;
      let ev;
      try {
        ev = await step.waitForEvent("wait-approval", {
          type: "approval",
          timeout: "30 seconds",
        });
      } finally {
        activeRuns += 1;
        maxActiveRuns = Math.max(maxActiveRuns, activeRuns);
      }
      return `got-${ev.payload.v}`;
    }
    // W6: waitForEvent timeout path — engine throws
    // WorkflowTimeoutError; catch and surface a marker output.
    if (p.wait === "timeout") {
      try {
        await step.waitForEvent("wait-never", {
          type: "never",
          timeout: "1 second",
        });
        return "unreached";
      } catch (_e) {
        return "timed-out";
      }
    }
    const a = await step.do("first", async () => "a");
    const b = await step.do(
      "boom",
      { retries: { limit: 3, delay: "50 milliseconds", backoff: "constant" } },
      async () => {
        boomAttempts += 1;
        if (boomAttempts === 1) throw new Error("boom-once");
        return "b";
      },
    );
    // W6: a longer sleep window gives pause an observable hold —
    // the engine parks at the step boundary when the alarm fires.
    if (p.slow) {
      await step.sleep("window", "10 seconds");
    } else {
      await step.sleep("pause", "2 seconds");
    }
    return `${a}-${b}-done`;
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname === "/create") {
        const opts = {};
        const id = url.searchParams.get("id");
        const params = url.searchParams.get("params");
        if (id) opts.id = id;
        if (params) opts.params = JSON.parse(params);
        const inst = await env.WF.create(opts);
        return Response.json({ id: inst.id });
      }
      if (url.pathname === "/status") {
        const inst = await env.WF.get(url.searchParams.get("id"));
        return Response.json(await inst.status());
      }
      if (url.pathname === "/starts") {
        return Response.json({ starts, activeRuns, maxActiveRuns });
      }
      // W6: binding-level actions — pause/resume/restart/terminate/
      // delete — exercised through the SAME wrapped binding a tenant
      // would call.
      if (url.pathname === "/action") {
        const inst = await env.WF.get(url.searchParams.get("id"));
        const op = url.searchParams.get("op");
        await inst[op]();
        return Response.json({ ok: true });
      }
      // W6: sendEvent through the tenant binding.
      if (url.pathname === "/event") {
        const inst = await env.WF.get(url.searchParams.get("id"));
        const payload = url.searchParams.get("payload");
        await inst.sendEvent({
          type: url.searchParams.get("type"),
          payload: payload ? JSON.parse(payload) : undefined,
        });
        return Response.json({ ok: true });
      }
      // W6: tenant-side reachability probe — the egress gate must
      // refuse outbound fetches to the wfdel control port. Returns
      // ok:false + the denial text (never throws the request).
      if (url.pathname === "/probe") {
        const port = url.searchParams.get("port");
        try {
          const r = await fetch(
            `http://127.0.0.1:${port}/core/workflow-storage/x`,
          );
          return Response.json({ reached: true, status: r.status });
        } catch (e) {
          return Response.json({
            reached: false,
            err: String(e && e.message ? e.message : e).slice(0, 200),
          });
        }
      }
      return new Response("nf", { status: 404 });
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      const code = msg.includes("instance.not_found") ? 404 : 500;
      return Response.json({ error: msg.slice(0, 300) }, { status: code });
    }
  }
};
"#;

fn spawn(bin: &Path, cfg: &Path, dir: &Path, wfdel_port: Option<u16>) -> WorkerProc {
    let log_path = dir.join(format!("workerd-{}.log", std::process::id()));
    let log = std::fs::File::create(&log_path).unwrap();
    let err = log.try_clone().unwrap();
    let mut cmd = Command::new(bin);
    // `binding-backend` external service is declared by the facade
    // manifest; nothing in this smoke calls it (no d1/kv bindings),
    // but workerd requires every external service to have an address.
    cmd.arg("serve")
        .arg("--external-addr=binding-backend=127.0.0.1:1");
    if let Some(p) = wfdel_port {
        // W6: `of-wfdel` external → the loopback shim forwards
        // engine storage deletes to this control listener.
        cmd.arg(format!("--external-addr=of-wfdel=127.0.0.1:{p}"));
    }
    cmd.arg(cfg).arg("--experimental");
    std::fs::create_dir_all(dir.join("sock")).unwrap();
    for e in std::fs::read_dir(dir.join("sock")).unwrap() {
        let _ = std::fs::remove_file(e.unwrap().path());
    }
    cmd.current_dir(dir);
    let child = cmd
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    WorkerProc { child, log_path }
}

fn wait_ready(port: u16) -> bool {
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

/// One HTTP attempt. Returns Err on connect/timeout/IO failure —
/// instrumented so a slow-path flake names itself (W3-r3 diagnosis:
/// engine cold-init / post-restart resume can legitimately take tens
/// of seconds under CPU pressure; a fixed 5s read deadline conflated
/// "hung" with "initialising").
fn http_once(port: u16, path: &str) -> std::io::Result<(u16, String)> {
    let start = std::time::Instant::now();
    let r = http_once_inner(port, path);
    match &r {
        Ok((code, _)) => {
            eprintln!("[http] {path} -> {code} in {:?}", start.elapsed())
        }
        Err(e) => eprintln!("[http] {path} -> ERR {e} in {:?}", start.elapsed()),
    }
    r
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn http_once_inner(port: u16, path: &str) -> std::io::Result<(u16, String)> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    // Per-attempt read deadline — a hang guard only. NOT the timing
    // mechanism: reads stop at body-complete (below), so normal
    // requests resolve in milliseconds even under load.
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )?;

    // W3-r3 root cause of the flake: `read_to_end` waited for EOF,
    // but workerd drains keep-alive ~5s AFTER the response (see
    // tests/common::http_get — same diagnosis, W2). Every request sat
    // at the 5s deadline; load pushed EOF past it → WouldBlock.
    // Read to body-complete instead: headers, then Content-Length /
    // chunked-terminal — never EOF.
    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(i) = find_subslice(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "closed before response headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let (head_only, _) = head_text.split_once("\r\n\r\n").unwrap_or((&head_text, ""));
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head_only.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().ok(),
                "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                _ => {}
            }
        }
    }
    let mut body_bytes = buf[header_end..].to_vec();
    if let Some(len) = content_length {
        while body_bytes.len() < len {
            let mut chunk = [0u8; 8192];
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed mid-body",
                ));
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
        body_bytes.truncate(len);
    } else if chunked {
        loop {
            if find_subslice(&body_bytes, b"0\r\n\r\n").is_some() {
                break;
            }
            let mut chunk = [0u8; 8192];
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed mid-chunked-body",
                ));
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
    } else {
        // No framing — close-delimited: EOF is the terminator here.
        stream.read_to_end(&mut body_bytes)?;
    }

    let code: u16 = head_only
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    // Chunked framing: strip the terminal marker before returning
    // (callers only inspect the JSON payload prefix).
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    let body = body.split("\r\n0\r\n\r\n").next().unwrap_or(&body);
    Ok((code, body.trim().to_string()))
}

/// Bounded poll for transport failures (connect refused during
/// workerd bring-up, a torn connection under load): retry every
/// 200ms for up to 60s. It is NOT a latency fix — body-complete
/// reads make every request ms-fast; this only covers the window
/// where the socket itself is not yet accepting.
fn http_deadline(port: u16, path: &str, deadline: std::time::Duration) -> (u16, String) {
    let start = std::time::Instant::now();
    loop {
        match http_once(port, path) {
            Ok(r) => return r,
            Err(e) => {
                if start.elapsed() > deadline {
                    panic!("http {path} failed after {:?}: {e}", start.elapsed());
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}

fn http(port: u16, path: &str) -> (u16, String) {
    http_deadline(port, path, std::time::Duration::from_secs(60))
}

fn render_write_with_admission(
    dir: &Path,
    port: u16,
    wfops_port: u16,
    wfdel_port: Option<u16>,
    admission: Option<(u32, u32)>,
) -> PathBuf {
    let worker_id = "wsmokewf";
    let bundle = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "index.js",
            "modules": { "index.js": USER_MODULE },
            "compatibilityDate": "2025-01-01",
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap();
    let mut workflow = json!({
        "name": "order-flow",
        "binding": "WF",
        "className": "OrderFlow",
        "uniqueKey": "c".repeat(64)
    });
    if let Some((concurrency_limit, queue_depth_limit)) = admission {
        workflow["concurrencyLimit"] = json!(concurrency_limit);
        workflow["admissionMode"] = json!("queue");
        workflow["queueDepthLimit"] = json!(queue_depth_limit);
    }
    let tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "team-smoke",
        "workers": [{
            "workerId": worker_id,
            "name": "wf-smoke",
            "activeVersion": {
                "versionId": "v-smoke-1",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": "2025-01-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [{"hostname": "wf--team-smoke.example.app"}],
            "crons": [],
            "workflows": [workflow],
            "quotas": {"cpuMs": 50, "memoryMb": 128,
                       "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .unwrap();
    let manifest_raw = std::fs::read_to_string(facade_root().join("manifest.json")).unwrap();
    let manifest = parse_facade_manifest(&manifest_raw).unwrap();
    let params = RuntimeParams {
        socket_dir: "sock".into(),
        binding_backend_socket: "private/binding-backend.sock".into(),
        egress: manifest.egress.clone(),
        egress_policy: EgressPolicy {
            allowed_ports: vec![80, 443],
            allow: Vec::new(),
            deny_names: Vec::new(),
            request_timeout_ms: 30_000,
            ..Default::default()
        },
        deny_outbound: manifest.deny_outbound.clone(),
        facades: manifest.facades.clone(),
        system_workers: manifest.system_workers.clone(),
        disk_services: of_config::resolve_disk_paths(&facade_root(), &manifest.disk_services)
            .unwrap(),
        system_compat_date: "2026-09-08".into(),
        system_compat_flags: vec![],
        vars: BTreeMap::new(),
        secrets: BTreeMap::new(),
        // Absolute path inside the test tempdir — workerd resolves
        // `localDisk` relative to ITS cwd, not the config dir
        // (d1_smoke.rs uses the same absolute pattern).
        do_storage_dir: dir.join("do").display().to_string(),
        wfop_pepper: "wf-smoke-pepper".into(),
        // W6: Some → the `of-wfdel` external emits and the shim
        // forwards deletes here; None → degraded explicit-501 shim.
        wf_delete_addr: wfdel_port
            .map(|p| format!("127.0.0.1:{p}"))
            .unwrap_or_default(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
        unavailable_do_classes: Default::default(),
    };
    let input = TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: &[bundle.clone()],
        params: &params,
    };
    let out = render_tenant_config(&input).unwrap();
    std::fs::create_dir_all(dir.join("sock")).unwrap();
    for e in std::fs::read_dir(dir.join("sock")).unwrap() {
        let _ = std::fs::remove_file(e.unwrap().path());
    }

    // Emit invariants on the REAL text: engine + wrapped + loopback.
    assert!(
        out.text.contains("wf-engine-wsmokewf-order-flow"),
        "{}",
        out.text
    );
    assert!(out.text.contains("preventEviction = true"), "{}", out.text);
    assert!(out.text.contains("of-wf-loopback"), "{}", out.text);
    assert!(out.text.contains("extensions = ["), "{}", out.text);
    if admission.is_some() {
        assert!(
            out.text.contains("WORKFLOW_ADMISSION_MODE")
                && out.text.contains("WORKFLOW_QUEUE_DEPTH_LIMIT")
                && out.text.contains("admissionMode"),
            "{}",
            out.text
        );
    }
    // W6 unroutability invariant: the loopback shim + the `of-wfdel`
    // external are INTERNAL services — no socket may route to them
    // (sockets are the only ingress-reachable surface).
    for line in out.text.lines() {
        if line.contains("service =") && line.contains("http = ()") {
            assert!(
                !line.contains("of-wf-loopback"),
                "loopback routable: {line}"
            );
            assert!(!line.contains("of-wfdel"), "wfdel routable: {line}");
        }
    }
    if wfdel_port.is_some() {
        assert!(out.text.contains("of-wfdel"), "{}", out.text);
    } else {
        assert!(!out.text.contains("of-wfdel"), "{}", out.text);
    }

    // Materialize embeds (vendored + bundle + system).
    let manifest_doc: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    for embed in &out.embeds {
        let dst = dir.join(&embed.path);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        match &embed.kind {
            EmbedKind::SystemModule {
                service_name,
                module_name,
            } => {
                let modules = manifest_doc["workers"][service_name]["modules"]
                    .as_array()
                    .unwrap();
                let m = modules
                    .iter()
                    .find(|m| m["name"].as_str().unwrap() == module_name)
                    .unwrap();
                let src = facade_root().join("..").join(m["dist"].as_str().unwrap());
                let bytes = std::fs::read(&src).unwrap();
                assert_eq!(hex::encode(Sha256::digest(&bytes)), embed.digest);
                std::fs::write(&dst, bytes).unwrap();
            }
            EmbedKind::BundleModule { .. } => {
                std::fs::write(&dst, USER_MODULE).unwrap();
            }
            EmbedKind::VendoredModule { name } => {
                std::fs::write(&dst, of_config::workflows::vendored_bytes(name).unwrap()).unwrap();
            }
        }
    }

    // Unix sockets → TCP (sandbox forbids unix bind); each socket gets
    // its own pre-allocated port. The wfops socket is the W3 endpoint —
    // without this replacement the tenant workerd dies at bind, which
    // is the same cascade the standalone e2e hit.
    let mut text = out.text.clone();
    text = text.replace(
        &format!("unix:sock/{worker_id}-wfops.sock"),
        &format!("127.0.0.1:{wfops_port}"),
    );
    text = text.replace(
        &format!("unix:sock/{worker_id}.sock"),
        &format!("127.0.0.1:{port}"),
    );
    // workerd's localDisk DiskDirectory requires the per-worker dir to
    // already exist (assemble creates it on the real path).
    std::fs::create_dir_all(dir.join("do").join(worker_id)).unwrap();
    let path = dir.join("cfg.capnp");
    std::fs::write(&path, text).unwrap();
    path
}

/// Poll instance status with a hard deadline; on timeout or error
/// state, dump the tail of the workerd log so the failure names
/// itself instead of hanging or asserting blind.
fn wait_status(
    port: u16,
    id: &str,
    want: &str,
    timeout_s: u64,
    log_path: &Path,
) -> serde_json::Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
    let tail = || {
        std::fs::read_to_string(log_path)
            .unwrap_or_default()
            .lines()
            .rev()
            .take(30)
            .collect::<Vec<_>>()
            .join("\n")
    };
    loop {
        let (code, body) = http(port, &format!("/status?id={id}"));
        if code == 200 {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if v["status"].as_str() == Some(want) {
                    return v;
                }
                if v["status"].as_str() == Some("errored") {
                    panic!(
                        "instance {id} errored: {body}\nworkerd log tail:\n{}",
                        tail()
                    );
                }
            }
        }
        if std::time::Instant::now() > deadline {
            panic!(
                "instance {id} never reached {want} in {timeout_s}s\nworkerd log tail:\n{}",
                tail()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn real_workerd_workflow_queued_admission() {
    let Some(bin) = workerd_bin() else { return };
    let dir = smoke_root();
    let _guard = DirGuard(dir.clone());
    let port = free_port();
    let wfops_port = free_port();
    let cfg = render_write_with_admission(&dir, port, wfops_port, None, Some((1, 1)));
    let proc = spawn(&bin, &cfg, &dir, None);
    assert!(
        wait_ready(port),
        "workerd ready: {}",
        std::fs::read_to_string(&proc.log_path).unwrap_or_default()
    );

    // A parks in a durable event wait and must yield the only slot.
    let (code, body) = http(port, "/create?id=qa&params=%7B%22wait%22%3A%22event%22%7D");
    assert_eq!(code, 200, "create A: {body}");
    wait_status(port, "qa", "waiting", 20, &proc.log_path);
    // The status write is visible just before the coordinator release RPC
    // finishes; one short beat keeps the next assertion about admission
    // rather than about that intentional race.
    std::thread::sleep(std::time::Duration::from_millis(250));

    // B occupies the slot inside a genuinely running step. C is admitted
    // as queued rather than failed; the depth-one create queue then rejects
    // D explicitly.
    let (code, body) = http(port, "/create?id=qb&params=%7B%22longStep%22%3Atrue%7D");
    assert_eq!(code, 200, "create B: {body}");
    wait_status(port, "qb", "running", 20, &proc.log_path);
    let (code, body) = http(port, "/create?id=qc");
    assert_eq!(code, 200, "queued create C: {body}");
    wait_status(port, "qc", "queued", 20, &proc.log_path);
    let (code, body) = http(port, "/create?id=qd");
    assert_eq!(code, 500, "queue-full create D must fail: {body}");
    assert!(body.contains("workflow.queue_full"), "{body}");

    // Restart the whole engine with A waiting, B active and C queued. The
    // durable admission rows must survive without a duplicate start or a
    // lost wakeup.
    drop(proc);
    let proc2 = spawn(&bin, &cfg, &dir, None);
    assert!(wait_ready(port));
    wait_status(port, "qc", "queued", 20, &proc2.log_path);
    wait_status(port, "qb", "running", 20, &proc2.log_path);

    // A's event arrives while B still owns the slot, so A cannot resume yet.
    // C is still ahead in the create queue; terminating it must remove the
    // queued admission row. When B finishes, A is the next admission and
    // completes instead of running over capacity.
    let (code, body) = http(
        port,
        "/event?id=qa&type=approval&payload=%7B%22v%22%3A99%7D",
    );
    assert_eq!(code, 200, "sendEvent to A: {body}");
    std::thread::sleep(std::time::Duration::from_millis(250));
    let (code, body) = http(port, "/status?id=qa");
    assert_eq!(code, 200, "status A after event: {body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["status"].as_str(),
        Some("waiting"),
        "A must not resume over capacity while B is running: {body}"
    );
    let (code, body) = http(port, "/action?id=qc&op=terminate");
    assert_eq!(code, 200, "terminate queued C: {body}");
    wait_status(port, "qc", "terminated", 20, &proc2.log_path);
    let done_b = wait_status(port, "qb", "complete", 30, &proc2.log_path);
    assert_eq!(done_b["output"].as_str(), Some("long-done"), "{done_b}");
    let done_a = wait_status(port, "qa", "complete", 30, &proc2.log_path);
    assert_eq!(done_a["output"].as_str(), Some("got-99"), "{done_a}");

    // A and B each enter user code exactly once after the restart, and the
    // two runs never overlap: the only slot moved from B to A on release.
    let (code, body) = http(port, "/starts");
    assert_eq!(code, 200, "start counters: {body}");
    let counters: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(counters["starts"]["qa"].as_u64(), Some(1), "{body}");
    assert_eq!(counters["starts"]["qb"].as_u64(), Some(1), "{body}");
    assert_eq!(counters["starts"]["qc"].as_u64(), None, "{body}");
    assert_eq!(counters["activeRuns"].as_u64(), Some(0), "{body}");
    assert_eq!(counters["maxActiveRuns"].as_u64(), Some(1), "{body}");

    // Re-creating a completed id must not leave a phantom active row that
    // starves the next instance.
    let (code, body) = http(port, "/create?id=qb");
    assert_eq!(code, 200, "duplicate completed create: {body}");
    let again_b = wait_status(port, "qb", "complete", 20, &proc2.log_path);
    assert_eq!(again_b["output"].as_str(), Some("long-done"), "{again_b}");
    let (code, body) = http(port, "/create?id=qe&params=%7B%22wait%22%3A%22event%22%7D");
    assert_eq!(code, 200, "create E after duplicate: {body}");
    wait_status(port, "qe", "waiting", 20, &proc2.log_path);
}
