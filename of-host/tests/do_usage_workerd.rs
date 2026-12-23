//! #462/#463 - DO metering on REAL workerd.
//!
//! In one Durable Object: SQL insert 3 rows + select returning 5
//! rows, KV put/get/delete/list estimates, one `setAlarm`, RPC
//! calls, one WebSocket upgrade and two inbound WS messages. The
//! aggregate `of-wu-probe` `/of/do-usage` surface must report the
//! exact SQL deltas, the KV estimates, the alarm row, and request
//! counts by kind, keyed by worker x class only. Tenant code must
//! not be able to read or reset the counters.
//!
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-host \
//!       --test do_usage_workerd -- --ignored --nocapture

mod common;

use common::g1::{facade_root, free_port};
use common::*;
use of_config::{
    parse_facade_manifest, render_tenant_config, DeployManifest, EgressAllowEntry, EgressPolicy,
    EmbedKind, RuntimeParams, TenantRenderInput, VersionBundle,
};
use of_host::endpoint::WorkerEndpoint;
use of_host::spec::{DoStorageSpec, TenantLaunchSpec};
use of_host::state::TenantState;
use of_host::supervisor::{spawn_supervisor, SupervisorCmd, SupervisorDeps, TenantRuntime};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

static WORKERD_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const W1: &str = "w1";
const DO_CLASS: &str = "Counter";
const DO_UKEY: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

/// Tenant worker under test. `setup` runs before the baseline
/// snapshot (plain-table inserts read 0 rows in the pinned
/// workerd fork, so the measured inserts/select below produce
/// exact deltas: written +3, read +5).
const MOD_DO: &str = r#"
import { DurableObject } from "cloudflare:workers";

export class Counter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.alarmFired = false;
  }

  async setup() {
    const s = this.ctx.storage;
    s.sql.exec("CREATE TABLE IF NOT EXISTS t (k INTEGER)");
    s.sql.exec("DELETE FROM t");
    s.sql.exec("INSERT INTO t VALUES (100)");
    s.sql.exec("INSERT INTO t VALUES (101)");
    return "setup-ok";
  }

  // Measured operations (deltas vs the post-setup baseline):
  // SQL: 3 single-row inserts, then a select over the 5 rows
  // (2 setup + 3 new) stepped once via next() and drained via
  // toArray(). KV: put a, put b, get [a,b,missing] (3 reads),
  // delete a (1 write), list (1 key back = 1 read), deleteAll.
  // Alarm: one setAlarm. The alarm handler touches no storage.
  async exercise() {
    const s = this.ctx.storage;
    s.sql.exec("INSERT INTO t VALUES (1)");
    s.sql.exec("INSERT INTO t VALUES (2)");
    s.sql.exec("INSERT INTO t VALUES (3)");
    const cur = s.sql.exec("SELECT k FROM t");
    const first = cur.next();
    const rest = cur.toArray();
    await s.put("a", 1);
    await s.put("b", 2);
    const got = await s.get(["a", "b", "missing"]);
    await s.delete("a");
    const list = await s.list({ prefix: "" });
    await s.deleteAll();
    await s.setAlarm(Date.now() + 250);
    return {
      first: first.value,
      restCount: rest.length,
      gotKeys: [...got.keys()],
      listKeys: [...list.keys()],
    };
  }

  async hello() { return "hi-rpc"; }

  // A handler that stays busy for `ms`, guaranteeing measurable
  // active duration for the cumulative cross-generation assertions.
  async pace(ms) {
    await new Promise((r) => setTimeout(r, Number(ms) || 0));
    return "paced";
  }

  async fetch(req) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    ws.send("echo:" + message);
  }

  async alarm() {
    this.alarmFired = true;
  }
}

export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url);
    const stub = env.COUNTER.get(env.COUNTER.idFromName("one"));
    if (u.pathname === "/setup") {
      return new Response(await stub.setup());
    }
    if (u.pathname === "/run") {
      const ex = await stub.exercise();
      const hello = await stub.hello();
      const resp = await stub.fetch(new Request("http://counter/ws", {
        headers: { Upgrade: "websocket" },
      }));
      const ws = resp.webSocket;
      const echoes = [];
      let doneResolve;
      const done = new Promise((r) => { doneResolve = r; });
      ws.accept();
      ws.addEventListener("message", (e) => {
        echoes.push(String(e.data));
        if (echoes.length >= 2) doneResolve();
      });
      ws.send("m1");
      ws.send("m2");
      await Promise.race([done, new Promise((r) => setTimeout(r, 3000))]);
      try { ws.close(); } catch (e) {}
      return Response.json({ ex, hello, status: resp.status, echoes });
    }
    if (u.pathname === "/pace") {
      return new Response(await stub.pace(150));
    }
    if (u.pathname === "/forge") {
      // Tenant forgery attempts: reach the counters through the
      // platform modules (specifiers assembled at runtime) and
      // through globals. None of this may read, reset, or move
      // the platform counts. The metering helpers are private
      // entry-module code (#592), so the prelude namespace must
      // not expose them at all; the probe source must not embed
      // the token; and a tenant-constructed probe (real or
      // fake-props ctx) must not read usage, because its
      // ctx.props cannot carry the token the aggregate probe's
      // binding props deliver.
      const out = { globalType: typeof globalThis.__doUsage };
      try {
        const m = await import("./of-wu-" + "prelude.mjs");
        out.preludeKeys = Object.keys(m);
        out.preludeUsageType = typeof m.__doUsage;
        out.preludeRequestType = typeof m.__doRequest;
        out.noArg = m.__doUsage ? m.__doUsage() : null;
        out.wrongArg = m.__doUsage ? m.__doUsage("wrong-token") : null;
        if (m.__doRequest) {
          m.__doRequest("wrong-token", "Counter", "http");
          m.__doRequest(undefined, "Counter", "http");
        }
        out.afterWrong = m.__doUsage ? m.__doUsage("wrong-token") : null;
      } catch (e) {
        out.preludeErr = String((e && e.message) || e);
      }
      try {
        const em = await import("./of-wu-" + "entry.mjs");
        out.entryKeys = Object.keys(em);
        out.probeFetchSource = String(em.OfWaituntilProbe.prototype.fetch);
        const probe = new em.OfWaituntilProbe(ctx, env);
        const r = await probe.fetch(new Request("http://of-wu/of/do-usage"));
        out.probeBody = await r.json();
        try {
          const fakeCtx = Object.create(ctx);
          Object.defineProperty(fakeCtx, "props", {
            value: { ofDoUsageToken: "wrong-token" },
          });
          const fakeProbe = new em.OfWaituntilProbe(fakeCtx, env);
          const fr = await fakeProbe.fetch(new Request("http://of-wu/of/do-usage"));
          out.fakeProbeBody = await fr.json();
        } catch (e) {
          out.fakeProbeErr = String((e && e.message) || e);
        }
      } catch (e) {
        out.entryErr = String((e && e.message) || e);
      }
      return Response.json(out);
    }
    return new Response("do-usage-ok");
  },
};
"#;

/// #463 tenant worker: overlapping RPC delays on one instance,
/// a `waitUntil` promise that outlives its handler, an idle gap,
/// many short-lived instances (which must not exhaust the cap), and
/// enough concurrently busy instances to overflow the 256 cap.
const MOD_ACTIVE: &str = r#"
import { DurableObject } from "cloudflare:workers";

export class Counter extends DurableObject {
  async ping() { return "pong"; }

  async delay(ms) {
    await new Promise((r) => setTimeout(r, Number(ms) || 0));
    return "delayed";
  }

  async waitWork(ms) {
    this.ctx.waitUntil(new Promise((r) => setTimeout(r, Number(ms) || 0)));
    return "wait-registered";
  }

  async fetch(req) { return new Response("fetch-ok"); }

  async webSocketMessage(ws, message) { ws.send("echo:" + message); }
  async webSocketClose(ws) {}
  async webSocketError(ws, err) {}
  async alarm() {}
}

export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url);
    const one = env.COUNTER.get(env.COUNTER.idFromName("one"));
    if (u.pathname === "/overlap") {
      const r = await Promise.all([one.delay(350), one.delay(350)]);
      return Response.json({ r });
    }
    if (u.pathname === "/waituntilcase") {
      const r = await one.waitWork(350);
      // Stay in the worker (not the DO) until the DO waitUntil settles.
      await new Promise((r2) => setTimeout(r2, 600));
      return Response.json({ r });
    }
    if (u.pathname === "/idlecase") {
      const r = await one.delay(200);
      return Response.json({ r });
    }
    if (u.pathname === "/many") {
      for (let base = 0; base < 260; base += 52) {
        await Promise.all(
          Array.from({ length: 52 }, async (_, k) => {
            const st = env.COUNTER.get(env.COUNTER.idFromName("inst-" + (base + k)));
            await st.ping();
          })
        );
      }
      return new Response("many-ok");
    }
    if (u.pathname === "/late") {
      const late = env.COUNTER.get(env.COUNTER.idFromName("late"));
      const r = await late.delay(200);
      return Response.json({ r });
    }
    if (u.pathname === "/overflow") {
      await Promise.all(
        Array.from({ length: 260 }, async (_, k) => {
          const st = env.COUNTER.get(env.COUNTER.idFromName("busy-" + k));
          await st.delay(400);
        })
      );
      return new Response("overflow-ok");
    }
    return new Response("active-ok");
  },
};
"#;

struct Rendered {
    spec: TenantLaunchSpec,
}

fn params(dir: &Path) -> RuntimeParams {
    let raw = std::fs::read_to_string(facade_root().join("manifest.json")).unwrap();
    let manifest = parse_facade_manifest(&raw).expect("facade manifest parses");
    RuntimeParams {
        socket_dir: "sock".into(),
        binding_backend_socket: "private/binding-backend.sock".into(),
        egress: manifest.egress.clone(),
        egress_policy: EgressPolicy {
            allowed_ports: vec![80, 443],
            allow: Vec::<EgressAllowEntry>::new(),
            deny_names: Vec::new(),
            request_timeout_ms: 8_000,
            ..Default::default()
        },
        deny_outbound: manifest.deny_outbound.clone(),
        facades: manifest.facades.clone(),
        system_workers: manifest.system_workers.clone(),
        disk_services: of_config::resolve_disk_paths(&facade_root(), &manifest.disk_services)
            .unwrap(),
        system_compat_date: "2026-09-08".into(),
        system_compat_flags: vec![
            "experimental".into(),
            "service_binding_extra_handlers".into(),
        ],
        vars: BTreeMap::new(),
        secrets: BTreeMap::new(),
        do_storage_dir: dir.join("do").display().to_string(),
        wfop_pepper: "do-usage-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: "sock/of-wu.sock".into(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
        unavailable_do_classes: Default::default(),
    }
}

fn render_spec(fx: &Fixture, p_w1: u16, p_wu: u16, gen: u64) -> Rendered {
    render_spec_with(fx, p_w1, p_wu, gen, MOD_DO, 50)
}

fn render_spec_with(
    fx: &Fixture,
    p_w1: u16,
    p_wu: u16,
    gen: u64,
    module_src: &str,
    cpu_ms: u64,
) -> Rendered {
    assert_eq!(DO_UKEY.len(), 64, "DO uniqueKey must be 64 hex chars");
    let work_dir = fx
        .dir
        .path()
        .join("work")
        .join("t1")
        .join(format!("gen-{gen}"));
    mkdir700(&work_dir);
    let bundle = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "main.js",
            "modules": { "main.js": module_src },
            "compatibilityDate": "2026-09-08",
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap();
    let tenant: snapshot_protocol::compute_desired::TenantDesired = serde_json::from_value(json!({
        "tenantId": "t1",
        "workers": [{
            "workerId": W1,
            "name": "meter",
            "activeVersion": {
                "versionId": "v-w1-1",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": "2026-09-08",
                "compatibilityFlags": []
            },
            "bindings": [{
                "type": "durableObject",
                "name": "COUNTER",
                "className": DO_CLASS
            }],
            "routes": [{"hostname": "w1.test"}],
            "crons": [], "queueConsumers": [],
            "durableObjectClasses": [{
                "className": DO_CLASS,
                "uniqueKey": DO_UKEY,
                "enableSql": true
            }],
            "quotas": {"cpuMs": cpu_ms, "memoryMb": 128,
                       "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .unwrap();
    let p = params(fx.dir.path());
    let out = render_tenant_config(&TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: &[bundle],
        params: &p,
    })
    .unwrap();
    assert!(
        out.skipped_workers.is_empty(),
        "worker must not be skipped: {:?}",
        out.skipped_reasons
    );

    let raw = std::fs::read_to_string(facade_root().join("manifest.json")).unwrap();
    let manifest_doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for embed in &out.embeds {
        let dst = work_dir.join(&embed.path);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        match &embed.kind {
            EmbedKind::SystemModule {
                service_name,
                module_name,
            } => {
                let modules = manifest_doc["workers"][service_name]["modules"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{service_name} missing from manifest"));
                let m = modules
                    .iter()
                    .find(|m| m["name"].as_str().unwrap() == module_name)
                    .unwrap_or_else(|| panic!("{service_name}/{module_name} not in manifest"));
                let src = facade_root().join("..").join(m["dist"].as_str().unwrap());
                let bytes =
                    std::fs::read(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
                assert_eq!(
                    hex::encode(Sha256::digest(&bytes)),
                    embed.digest,
                    "embed digest drift"
                );
                std::fs::write(&dst, bytes).unwrap();
            }
            EmbedKind::BundleModule { module_name, .. } => {
                assert_eq!(module_name, "main.js");
                std::fs::write(&dst, module_src).unwrap();
            }
            EmbedKind::VendoredModule { name } => {
                let bytes = of_config::workflows::vendored_bytes(name)
                    .unwrap_or_else(|| panic!("vendored module {name}"));
                std::fs::write(&dst, bytes).unwrap();
            }
        }
    }

    let mut text = out.text.clone();
    assert!(
        text.contains("of-wu-probe"),
        "probe worker missing:\n{text}"
    );
    assert!(
        text.contains("/of/do-usage"),
        "do-usage path missing:\n{text}"
    );
    for (sock, port) in [("unix:sock/w1.sock", p_w1), ("unix:sock/of-wu.sock", p_wu)] {
        assert!(text.contains(sock), "{sock} missing:\n{text}");
        text = text.replace(sock, &format!("127.0.0.1:{port}"));
    }
    let marker_unix = format!("unix:sock/{}", of_config::capnp::SWITCH_MARKER_FILE);
    assert!(text.contains(&marker_unix), "marker missing:\n{text}");
    text = text.replace(&marker_unix, &format!("127.0.0.1:{}", free_port()));
    let cron_unix = format!("unix:sock/{W1}-cron.sock");
    assert!(text.contains(&cron_unix), "cron socket missing:\n{text}");
    let cron_port = free_port();
    text = text.replace(&cron_unix, &format!("127.0.0.1:{cron_port}"));

    let config_path = work_dir.join("config.capnp");
    std::fs::write(&config_path, &text).unwrap();
    if std::env::var("DO_USAGE_DUMP").is_ok() {
        eprintln!("=== config {gen} ===\n{text}");
    }
    let tenant_dir = fx.dir.path().join("do");
    let spec = TenantLaunchSpec {
        tenant_id: "t1".into(),
        binary: PathBuf::from(std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset")),
        config_path,
        config_digest: format!("do-usage-{gen}"),
        work_dir,
        external_addrs: out
            .external_addrs
            .iter()
            .map(|a| of_config::ExternalAddr {
                service: a.service.clone(),
                address: "127.0.0.1:1".into(),
            })
            .collect(),
        env: BTreeMap::new(),
        base_env: BTreeMap::new(),
        images_endpoints: Default::default(),
        worker_endpoints: BTreeMap::from([(
            W1.to_string(),
            WorkerEndpoint::Tcp(format!("127.0.0.1:{p_w1}").parse().unwrap()),
        )]),
        qconsumer_endpoints: BTreeMap::new(),
        wfops_endpoints: BTreeMap::new(),
        cron_endpoints: BTreeMap::from([(
            W1.to_string(),
            WorkerEndpoint::Tcp(format!("127.0.0.1:{cron_port}").parse().unwrap()),
        )]),
        wfop_tokens: BTreeMap::new(),
        limits: of_host::spec::ResourceLimits::default(),
        heartbeat_endpoint: None,
        waituntil_endpoint: Some(WorkerEndpoint::Tcp(
            format!("127.0.0.1:{p_wu}").parse().unwrap(),
        )),
        extra_args: vec!["--experimental".into()],
        relaunch: None,
        do_storage: Some(DoStorageSpec {
            tenant_dir,
            worker_classes: BTreeMap::from([(W1.to_string(), vec![DO_UKEY.to_string()])]),
            transfer_sources: BTreeMap::new(),
        }),
        generation: gen,
        isolation: None,
    };
    Rendered { spec }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Raw HTTP GET against a workerd service socket (Content-Length
/// framing; workerd does not close on `connection: close`).
async fn get(port: u16, path: &str) -> Option<(u16, String)> {
    get_within(port, path, Duration::from_secs(3)).await
}

/// `get` for routes that cold-start hundreds of instances before they
/// reply: a loaded machine can need longer than the default 3 s.
async fn get_bulk(port: u16, path: &str) -> Option<(u16, String)> {
    get_within(port, path, Duration::from_secs(30)).await
}

async fn get_within(port: u16, path: &str, read_timeout: Duration) -> Option<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connected = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
    )
    .await;
    let mut s = match connected {
        Ok(Ok(s)) => s,
        _ => return None,
    };
    let req = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let complete = |b: &[u8]| -> bool {
        let Some(h) = find_sub(b, b"\r\n\r\n") else {
            return false;
        };
        let head = &b[..h];
        let Some(cl) = find_sub(head, b"Content-Length:").map(|i| {
            let line_end = find_sub(&head[i..], b"\r\n").unwrap_or(head.len() - i);
            String::from_utf8_lossy(&head[i + 15..i + line_end])
                .trim()
                .parse::<usize>()
                .unwrap_or(0)
        }) else {
            return true;
        };
        b.len() >= h + 4 + cl
    };
    loop {
        match tokio::time::timeout(read_timeout, s.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) if complete(&buf) => break,
            Ok(Ok(0)) => return None,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if complete(&buf) {
                    break;
                }
            }
            Ok(Err(_)) => return None,
            Err(_) => return None,
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())?;
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Some((status, body))
}

fn usage_params() -> of_host::supervisor::SupervisorParams {
    let mut p = test_params();
    p.wait_until_grace = Duration::from_secs(8);
    p.drain_timeout = Duration::from_secs(15);
    p.kill_grace = Duration::from_millis(300);
    p.preflight_timeout = Duration::from_secs(20);
    p
}

fn workerd_bin_or_skip() {
    match std::env::var("OF_WORKERD_BIN") {
        Ok(b) if Path::new(&b).exists() => {}
        _ => panic!("OF_WORKERD_BIN must point at a native workerd binary"),
    }
}

/// One worker-by-class counters object from an aggregate
/// `/of/do-usage` body (`{workerId: {className: counters}}`).
fn counter_of(body: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v[W1][DO_CLASS].clone().into()
}

fn num(v: &serde_json::Value, field: &str) -> i64 {
    v.get(field)
        .and_then(|x| x.as_i64())
        .unwrap_or_else(|| panic!("missing/non-integer {field} in {v}"))
}

fn fnum(v: &serde_json::Value, field: &str) -> f64 {
    v.get(field)
        .and_then(|x| x.as_f64())
        .unwrap_or_else(|| panic!("missing/non-numeric {field} in {v}"))
}

fn req_num(v: &serde_json::Value, kind: &str) -> i64 {
    v.get("requests")
        .and_then(|r| r.get(kind))
        .and_then(|x| x.as_i64())
        .unwrap_or_else(|| panic!("missing requests.{kind} in {v}"))
}

/// Compare every field except `active_seconds`, whose cross-poll
/// accumulation is f64 (telescoped deltas can differ from the last
/// probe by a rounding unit); callers bound that difference instead.
fn counters_match(
    a: &of_host::do_usage::DoUsageCounters,
    b: &of_host::do_usage::DoUsageCounters,
) -> bool {
    let mut a = *a;
    a.active_seconds = b.active_seconds;
    a == *b
}

/// Poll the host-collected cumulative counters until `pred` holds.
async fn wait_cumulative(
    rt: &TenantRuntime,
    what: &str,
    pred: impl Fn(&of_host::do_usage::DoUsageCounters) -> bool,
) -> of_host::do_usage::DoUsageCounters {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(c) = rt.do_usage_counters(W1, DO_CLASS) {
            if pred(&c) {
                return c;
            }
        }
        assert!(
            Instant::now() < deadline,
            "{what}: cumulative DO usage never converged"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn poll_usage(p_wu: u16, what: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = String::new();
    while Instant::now() < deadline {
        if let Some((200, body)) = get(p_wu, "/of/do-usage").await {
            if let Some(c) = counter_of(&body) {
                return c;
            }
            last = body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what}: /of/do-usage never answered with counters, last={last}");
}

/// #462 core gate (see module docs): exact SQL deltas, KV
/// estimates, alarm row, request counts by kind, and tenant
/// forgery resistance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn do_usage_counts_sql_kv_alarm_and_requests_by_kind() {
    init_logs();
    workerd_bin_or_skip();
    let _guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    std::fs::create_dir_all(fx.dir.path().join("do").join(W1)).unwrap();
    let (p_w1, p_wu) = (free_port(), free_port());
    let r = render_spec(&fx, p_w1, p_wu, 1);
    let rt = TenantRuntime::new("t1");
    let h = spawn_supervisor(
        rt.clone(),
        r.spec,
        SupervisorDeps::default(),
        usage_params(),
    );
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;

    // Setup, then baseline snapshot: setup traffic (CREATE TABLE,
    // seed inserts, the setup RPC) is in the baseline, never in
    // the measured deltas.
    let (st, body) = get(p_w1, "/setup").await.expect("setup reply");
    assert_eq!((st, body.as_str()), (200, "setup-ok"));
    let baseline = poll_usage(p_wu, "baseline").await;

    // Measured run: exercise() (SQL/KV/alarm), one hello RPC, one
    // WS upgrade through the DO fetch, two inbound WS messages.
    let (st, body) = get(p_w1, "/run").await.expect("run reply");
    assert_eq!(st, 200, "run must succeed: {body}");
    let run: serde_json::Value = serde_json::from_str(&body).expect("run json");
    assert_eq!(run["hello"], "hi-rpc", "{run}");
    assert_eq!(run["status"], 101, "{run}");
    assert_eq!(
        run["echoes"],
        json!(["echo:m1", "echo:m2"]),
        "both WS messages must round-trip: {run}"
    );
    assert_eq!(run["ex"]["first"]["k"], 100, "{run}");
    assert_eq!(run["ex"]["restCount"], 4, "{run}");
    assert_eq!(run["ex"]["gotKeys"], json!(["a", "b"]), "{run}");
    assert_eq!(run["ex"]["listKeys"], json!(["b"]), "{run}");

    // The alarm fires 250 ms after exercise(); poll the probe
    // (which moves no tenant counter) until it lands.
    let deadline = Instant::now() + Duration::from_secs(10);
    let final_c = loop {
        let c = poll_usage(p_wu, "post-run").await;
        if req_num(&c, "alarm") - req_num(&baseline, "alarm") >= 1 {
            break c;
        }
        assert!(Instant::now() < deadline, "alarm request never counted");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let delta = |field: &str| num(&final_c, field) - num(&baseline, field);
    let rdelta = |kind: &str| req_num(&final_c, kind) - req_num(&baseline, kind);

    // Exact SQL: 3 inserted rows written, 5 rows read by the
    // select (next() + toArray() steps, delta-sampled once).
    assert_eq!(delta("sqlRowsWritten"), 3, "sql written: {final_c}");
    assert_eq!(delta("sqlRowsRead"), 5, "sql read: {final_c}");
    // KV estimates: get 3 keys + list 1 returned key = 4 read;
    // put 2 keys + delete 1 key = 3 written; one deleteAll.
    assert_eq!(delta("kvRowsReadEstimated"), 4, "kv read est: {final_c}");
    assert_eq!(
        delta("kvRowsWrittenEstimated"),
        3,
        "kv written est: {final_c}"
    );
    assert_eq!(delta("deleteAllCalls"), 1, "deleteAll: {final_c}");
    // One setAlarm = one alarm row written.
    assert_eq!(delta("alarmRowsWritten"), 1, "alarm rows: {final_c}");
    // Requests by kind: exercise RPC + hello RPC = 2 rpc; the WS
    // stub.fetch = 1 http and 1 wsUpgrade (acceptWebSocket and the
    // 101 response are the same upgrade, counted once); 2 inbound
    // WS messages; 1 alarm invocation.
    assert_eq!(rdelta("rpc"), 2, "rpc: {final_c}");
    assert_eq!(rdelta("http"), 1, "http: {final_c}");
    assert_eq!(rdelta("wsUpgrade"), 1, "wsUpgrade: {final_c}");
    assert_eq!(rdelta("wsMessagesIn"), 2, "wsMessagesIn: {final_c}");
    assert_eq!(rdelta("alarm"), 1, "alarm req: {final_c}");

    // The pre-existing waitUntil surface still answers on the
    // same aggregate socket.
    let (st, body) = get(p_wu, "/of/waituntil").await.expect("waituntil probe");
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"pending\":0"), "{body}");

    // Tenant forgery: computed-specifier imports of the platform
    // modules plus global probes must neither read nor move the
    // counters (#592: metering helpers are entry-private and the
    // prelude exposes none of them; the probe source embeds no
    // token; tenant-constructed probes, real or fake-props ctx,
    // read nothing because their props cannot carry the token).
    let (st, body) = get(p_w1, "/forge").await.expect("forge reply");
    assert_eq!(st, 200, "forge handler must answer: {body}");
    let forge: serde_json::Value = serde_json::from_str(&body).expect("forge json");
    assert_eq!(forge["globalType"], "undefined", "{forge}");
    if forge.get("preludeErr").is_none() {
        assert_eq!(
            forge["preludeUsageType"], "undefined",
            "prelude must not export the usage reader: {forge}"
        );
        assert_eq!(
            forge["preludeRequestType"], "undefined",
            "prelude must not export the request counter: {forge}"
        );
    }
    for key in ["noArg", "wrongArg", "afterWrong"] {
        match forge.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(v) => assert!(
                v.as_object().is_some_and(|o| o.is_empty()),
                "{key} must be absent or empty: {forge}"
            ),
        }
    }
    let usage_empty = |body: &serde_json::Value| {
        body.get("usage")
            .is_some_and(|u| u.as_object().is_some_and(|o| o.is_empty()))
    };
    let entry_blocked = forge
        .get("entryErr")
        .is_some_and(|e| e.as_str().is_some_and(|s| !s.is_empty()))
        || forge.get("probeBody").is_some_and(usage_empty);
    assert!(
        entry_blocked,
        "tenant-constructed probe must not read usage: {forge}"
    );
    let fake_blocked = forge.get("entryErr").is_some()
        || forge.get("fakeProbeErr").is_some()
        || forge.get("fakeProbeBody").is_some_and(usage_empty);
    assert!(
        fake_blocked,
        "fake-props probe must not read usage: {forge}"
    );
    // The extracted probe source must carry no token (the #592
    // path): only the authorization hash may appear.
    let do_token = of_config::waituntil::do_usage_token("do-usage-pepper", "t1");
    let probe_src = forge
        .get("probeFetchSource")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if forge.get("entryErr").is_none() {
        assert!(
            !probe_src.is_empty(),
            "probe fetch source must be captured: {forge}"
        );
        assert!(
            !probe_src.contains(&do_token),
            "probe fetch source embeds the DO-usage token: {probe_src}"
        );
        assert!(
            !probe_src.contains("x-of-do-usage"),
            "probe fetch source carries the stale token header: {probe_src}"
        );
    }

    // Counts are untouched by every forgery attempt above.
    let after_forge = poll_usage(p_wu, "post-forge").await;
    assert_eq!(
        after_forge, final_c,
        "forgery must not move the counters (before={final_c}, after={after_forge})"
    );

    h.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(20)).await;
    h.join().await;
}

/// #464: the host-collected cumulative counters survive a generation
/// switch — the old generation's final counts (folded by the probe
/// bundled into its drain verdict) are neither lost nor double
/// counted when the new generation (fresh zero counters) takes over
/// and serves the same DO traffic again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn do_usage_cumulative_survives_generation_switch() {
    init_logs();
    workerd_bin_or_skip();
    let _guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    std::fs::create_dir_all(fx.dir.path().join("do").join(W1)).unwrap();
    let mut params = usage_params();
    params.do_usage_poll_interval = Duration::from_millis(250);
    let (p_w1, p_wu) = (free_port(), free_port());
    let r1 = render_spec(&fx, p_w1, p_wu, 1);
    let rt = TenantRuntime::new("t1");
    let h = spawn_supervisor(rt.clone(), r1.spec, SupervisorDeps::default(), params);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;

    let (st, body) = get(p_w1, "/setup").await.expect("setup reply");
    assert_eq!((st, body.as_str()), (200, "setup-ok"));
    let (st, body) = get(p_w1, "/run").await.expect("run reply");
    assert_eq!(st, 200, "run must succeed: {body}");
    // A 150 ms handler gives gen1 a measurable active duration that
    // must survive the generation switch below.
    let (st, body) = get(p_w1, "/pace").await.expect("pace reply");
    assert_eq!((st, body.as_str()), (200, "paced"));

    // Wait until gen1's alarm fired and its active duration is
    // visible, then snapshot its final probe counters and wait for
    // the host's periodic poll to fold them.
    let deadline = Instant::now() + Duration::from_secs(15);
    let gen1_final = loop {
        let c = poll_usage(p_wu, "gen1 post-run").await;
        if req_num(&c, "alarm") >= 1 && fnum(&c, "activeSeconds") > 0.0 {
            break c;
        }
        assert!(Instant::now() < deadline, "gen1 alarm never counted");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let gen1_counters: of_host::do_usage::DoUsageCounters =
        serde_json::from_value(gen1_final.clone()).expect("gen1 counters parse");
    assert!(
        gen1_counters.active_seconds > 0.0,
        "gen1 must have accumulated active duration: {gen1_counters:?}"
    );
    assert!(gen1_counters.complete, "{gen1_counters:?}");

    let before = wait_cumulative(&rt, "gen1 fold", |c| counters_match(c, &gen1_counters)).await;
    assert!(
        before.active_seconds + 1e-6 >= gen1_counters.active_seconds,
        "folded active seconds never fall behind gen1's probe: {before:?}"
    );
    let started_before = rt.do_usage_view(W1).process_started_at_ms;

    // Serialized DO switch to generation 2 (same DO data dir, fresh
    // process counters). Gen1 drains — its final fold rides the
    // drain's waitUntil probe — before gen2 launches.
    let (p_w1b, p_wub) = (free_port(), free_port());
    let r2 = render_spec(&fx, p_w1b, p_wub, 2);
    let digest2 = r2.spec.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(r2.spec))).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if rt.serving_digest().as_deref() == Some(digest2.as_str()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "generation 2 never installed (state={:?})",
            rt.state()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Gen2 served nothing yet: the non-duration cumulative totals are
    // still exactly gen1's final counts — nothing lost in the switch,
    // and gen1's final snapshot was not folded twice. Active seconds
    // may only grow (a handler settling after the last poll), never
    // shrink or reset.
    let at_switch =
        wait_cumulative(&rt, "post-switch settle", |c| counters_match(c, &before)).await;
    assert!(
        at_switch.active_seconds + 1e-6 >= before.active_seconds,
        "switch must not lose gen1 active seconds: {at_switch:?} (before={before:?})"
    );
    assert_eq!(at_switch.complete, before.complete, "{at_switch:?}");

    // Gen2 serves the same exercise (re-seeded first: a fresh
    // generation's DO namespace may not see gen1's table — the
    // assertions below hold for both the persisted and a fresh
    // table, since setup leaves exactly 2 rows either way).
    let (st, body) = get(p_w1b, "/setup").await.expect("gen2 setup reply");
    assert_eq!((st, body.as_str()), (200, "setup-ok"), "gen2 setup: {body}");
    let (st, body) = get(p_w1b, "/run").await.expect("gen2 run reply");
    assert_eq!(st, 200, "gen2 run must succeed: {body}");
    // Setup RPC + exercise RPC + hello RPC; select over 2+3 rows.
    let after = wait_cumulative(&rt, "gen2 fold", move |c| {
        c.requests.alarm == before.requests.alarm + 1
            && c.requests.ws_messages_in == before.requests.ws_messages_in + 2
    })
    .await;
    assert!(
        after.sql_rows_read > before.sql_rows_read + 4,
        "gen2 setup + run select must grow read rows: {after:?} (before={before:?})"
    );
    assert!(
        after.sql_rows_written > before.sql_rows_written + 3,
        "setup inserts + run inserts must grow written rows: {after:?} (before={before:?})"
    );
    assert_eq!(
        after.kv_rows_read_estimated,
        before.kv_rows_read_estimated + 4,
        "{after:?}"
    );
    assert_eq!(
        after.kv_rows_written_estimated,
        before.kv_rows_written_estimated + 3,
        "{after:?}"
    );
    assert_eq!(
        after.alarm_rows_written,
        before.alarm_rows_written + 1,
        "{after:?}"
    );
    assert_eq!(after.requests.rpc, before.requests.rpc + 3, "{after:?}");
    assert_eq!(after.requests.http, before.requests.http + 1, "{after:?}");
    assert_eq!(
        after.requests.ws_upgrade,
        before.requests.ws_upgrade + 1,
        "{after:?}"
    );
    assert_eq!(
        after.requests.ws_messages_in,
        before.requests.ws_messages_in + 2,
        "{after:?}"
    );
    assert!(
        after.active_seconds > before.active_seconds,
        "gen2 active time must accumulate on top of gen1: {after:?} (before={before:?})"
    );
    assert!(
        after.complete,
        "no overflow in either generation: {after:?}"
    );
    assert_eq!(
        rt.do_usage_view(W1).process_started_at_ms,
        started_before,
        "a generation switch is not a process restart"
    );

    h.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(20)).await;
    h.join().await;
}

/// #463 gate: overlapping requests on one instance count their
/// union once, a `waitUntil` promise extends the active interval
/// past its handler, idle time between requests is excluded, more
/// than 256 distinct instances over time still count, and more than
/// 256 concurrently busy instances per class set `complete=false`. `activeSeconds` and `complete` ride the same
/// `/of/do-usage` probe counters as #462.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn do_active_seconds_union_waituntil_idle_and_overflow() {
    init_logs();
    workerd_bin_or_skip();
    let _guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    std::fs::create_dir_all(fx.dir.path().join("do").join(W1)).unwrap();
    let (p_w1, p_wu) = (free_port(), free_port());
    let r = render_spec_with(&fx, p_w1, p_wu, 1, MOD_ACTIVE, 10_000);
    let rt = TenantRuntime::new("t1");
    let h = spawn_supervisor(
        rt.clone(),
        r.spec,
        SupervisorDeps::default(),
        usage_params(),
    );
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;

    let active = |c: &serde_json::Value| fnum(c, "activeSeconds");
    let baseline = poll_usage(p_wu, "active baseline").await;
    assert_eq!(
        baseline["complete"],
        json!(true),
        "class starts complete: {baseline}"
    );

    // Two overlapping 350 ms RPC delays on one instance: the union
    // is ~0.35 s, not the ~0.7 s a per-request sum would give.
    let (st, body) = get(p_w1, "/overlap").await.expect("overlap reply");
    assert_eq!(st, 200, "overlap must succeed: {body}");
    let after_overlap = poll_usage(p_wu, "after overlap").await;
    let overlap_delta = active(&after_overlap) - active(&baseline);
    assert!(
        (0.20..0.60).contains(&overlap_delta),
        "overlapping requests must not double-count (delta={overlap_delta}): {after_overlap}"
    );

    // waitWork returns at once but registers a 350 ms waitUntil:
    // the active interval extends to cover it.
    let before_wait = poll_usage(p_wu, "before waituntil").await;
    let (st, body) = get(p_w1, "/waituntilcase").await.expect("waituntil reply");
    assert_eq!(st, 200, "waituntil case must succeed: {body}");
    let after_wait = poll_usage(p_wu, "after waituntil").await;
    let wait_delta = active(&after_wait) - active(&before_wait);
    assert!(
        (0.25..0.65).contains(&wait_delta),
        "waitUntil promise must extend the active interval (delta={wait_delta}): {after_wait}"
    );

    // A 200 ms delay counts; the idle gap after it does not.
    let (st, body) = get(p_w1, "/idlecase").await.expect("idle reply");
    assert_eq!(st, 200, "idle case must succeed: {body}");
    let after_idle = poll_usage(p_wu, "after idle work").await;
    let idle_work = active(&after_idle) - active(&after_wait);
    assert!(
        (0.12..0.50).contains(&idle_work),
        "the 200 ms delay itself must count (delta={idle_work}): {after_idle}"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after_gap = poll_usage(p_wu, "after idle gap").await;
    let gap_delta = active(&after_gap) - active(&after_idle);
    assert!(
        gap_delta.abs() < 0.05,
        "idle time between requests must not count (delta={gap_delta}): {after_gap}"
    );
    assert_eq!(
        after_gap["complete"],
        json!(true),
        "still complete below the instance cap: {after_gap}"
    );

    // 260 distinct instances, at most 52 busy at a time, stay within
    // the cap: only concurrently busy instances are tracked.
    let (st, body) = get_bulk(p_w1, "/many").await.expect("many reply");
    assert_eq!(st, 200, "many case must succeed: {body}");
    let after_many = poll_usage(p_wu, "after many").await;
    assert_eq!(
        after_many["complete"],
        json!(true),
        "many short-lived instances must not exhaust the cap: {after_many}"
    );
    // A new instance after those 260 still contributes active time.
    let (st, body) = get(p_w1, "/late").await.expect("late reply");
    assert_eq!(st, 200, "late case must succeed: {body}");
    let after_late = poll_usage(p_wu, "after late").await;
    let late_delta = active(&after_late) - active(&after_many);
    assert!(
        (0.12..0.50).contains(&late_delta),
        "an instance created after 260 others must still count (delta={late_delta}): {after_late}"
    );

    // 260 instances busy at once overflow the 256 cap.
    let (st, body) = get_bulk(p_w1, "/overflow").await.expect("overflow reply");
    assert_eq!(st, 200, "overflow case must succeed: {body}");
    let after_overflow = poll_usage(p_wu, "after overflow").await;
    assert_eq!(
        after_overflow["complete"],
        json!(false),
        "overflow past 256 busy instances must set complete=false: {after_overflow}"
    );

    h.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(20)).await;
    h.join().await;
}
