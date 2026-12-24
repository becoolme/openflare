//! Native workerd Durable Object WebSocket hibernation, end to end.
//!
//! This is the CF-semantics path: the open client websocket pins the
//! tenant through the normal in-flight guard (the ingress-level
//! detach/reattach experiment was removed — see `docs/do-hibernation.md`
//! stage 3). Inside that resident workerd
//! process, however, `ctx.acceptWebSocket` must let the Durable Object
//! itself hibernate after workerd's roughly ten second inactivity window.
//! A later application message must rerun the constructor, restore the
//! serialized attachment, and keep the client connection intact; the
//! application-level ping/pong auto-response must not rerun it.
//!
//! Gated on `OF_WORKERD_BIN` like the other real-workerd tests:
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-host \
//!     --test do_native_ws_hibernation -- --include-ignored --nocapture

mod common;

use common::g1::{facade_root, free_port};
use common::*;
use of_config::{
    parse_facade_manifest, render_tenant_config, DeployManifest, EgressAllowEntry, EgressPolicy,
    EmbedKind, RuntimeParams, TenantRenderInput, VersionBundle,
};
use of_host::endpoint::WorkerEndpoint;
use of_host::hibernate::{BlockerChain, FixedWindowPolicy, ScaleToZero, WakeCoordinator};
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::spec::{DoStorageSpec, TenantLaunchSpec};
use of_host::state::TenantState;
use of_host::supervisor::{
    spawn_supervisor, SupervisorCmd, SupervisorDeps, TenantRegistry, TenantRuntime,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Real-workerd tests serialize: parallel cold starts starve the ready
/// budget and make the ten-second eviction observations noisy.
static WORKERD_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const W1: &str = "w1";
const DO_CLASS: &str = "HibernatingEcho";
const DO_BINDING: &str = "HIBERNATING_DO";
const DO_UKEY: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const ATTACHMENT_ID: &str = "session-alpha";

/// workerd's documented actor inactivity window is ten seconds. There is
/// no non-invasive eviction signal to poll: sending a probe message is
/// itself the wake event. Eighteen seconds is therefore deliberately
/// conservative while keeping the two required eviction windows under
/// forty seconds of wall time.
const EVICTION_WAIT: Duration = Duration::from_secs(18);

/// The hibernatable DO. Constructor count is durable state, not process
/// memory: every constructor invocation increments `constructions` and
/// writes one marker key. The marker keys let the test verify the count in
/// SQLite without depending on workerd's v8 value encoding. Sessions are
/// restored exclusively through `deserializeAttachment` after eviction.
const MOD_DO_WS: &str = r#"
import { DurableObject } from "cloudflare:workers";

export class HibernatingEcho extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sessions = new Map();
    this.constructions = 0;
    this.ctx.blockConcurrencyWhile(async () => {
      const n = (await this.ctx.storage.get("constructions")) ?? 0;
      this.constructions = n + 1;
      await this.ctx.storage.put("constructions", this.constructions);
      await this.ctx.storage.put("construction-" + String(this.constructions), true);
    });
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment();
      if (attachment) this.sessions.set(ws, attachment);
    }
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(req) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const attachment = { id: "session-alpha", v: 1 };
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    this.sessions.set(server, attachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    const attachment = this.sessions.get(ws) ?? ws.deserializeAttachment() ?? null;
    ws.send(JSON.stringify({
      constructions: this.constructions,
      attachment,
    }));
  }
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.pathname === "/health") return new Response("ok");
    if (u.pathname !== "/ws") return new Response("nf", { status: 404 });
    const stub = env.HIBERNATING_DO.get(env.HIBERNATING_DO.idFromName("fixed"));
    return stub.fetch(req);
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
        wfop_pepper: "do-native-ws-pepper".into(),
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

/// Render the real capnp for a one-worker tenant whose worker declares
/// one DO class, materialize every embed, and rewrite unix sockets to
/// pre-allocated loopback TCP ports (the same sandbox contract as the
/// other real-workerd supervisor tests).
fn render_spec(fx: &Fixture, p_w1: u16, p_wu: u16, gen: u64) -> Rendered {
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
            "modules": { "main.js": MOD_DO_WS },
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
            "name": "native-ws",
            "activeVersion": {
                "versionId": "v-w1-1",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": "2026-09-08",
                "compatibilityFlags": []
            },
            "bindings": [{
                "type": "durableObject",
                "name": DO_BINDING,
                "className": DO_CLASS
            }],
            "routes": [{"hostname": "app.example.com"}],
            "crons": [],
            "queueConsumers": [],
            "durableObjectClasses": [{
                "className": DO_CLASS,
                "uniqueKey": DO_UKEY,
                "enableSql": false
            }],
            "quotas": {"cpuMs": 50, "memoryMb": 128,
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
                std::fs::write(&dst, MOD_DO_WS).unwrap();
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
    for (sock, port) in [("unix:sock/w1.sock", p_w1), ("unix:sock/of-wu.sock", p_wu)] {
        assert!(text.contains(sock), "{sock} missing:\n{text}");
        text = text.replace(sock, &format!("127.0.0.1:{port}"));
    }
    // A DO-carrying render also emits the serialized-switch marker socket.
    // It must be rewritten like every other unix bind.
    let marker_unix = format!("unix:sock/{}", of_config::capnp::SWITCH_MARKER_FILE);
    assert!(
        text.contains(&format!(
            "name = \"{}\", address = \"{marker_unix}\"",
            of_config::capnp::SWITCH_MARKER_SOCKET
        )),
        "marker must exist beside the probe socket:\n{text}"
    );
    text = text.replace(&marker_unix, &format!("127.0.0.1:{}", free_port()));
    let cron_unix = format!("unix:sock/{W1}-cron.sock");
    assert!(text.contains(&cron_unix), "cron socket missing:\n{text}");
    let cron_port = free_port();
    text = text.replace(&cron_unix, &format!("127.0.0.1:{cron_port}"));

    let config_path = work_dir.join("config.capnp");
    std::fs::write(&config_path, &text).unwrap();
    let tenant_dir = fx.dir.path().join("do");
    let spec = TenantLaunchSpec {
        tenant_id: "t1".into(),
        binary: PathBuf::from(std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset")),
        config_path,
        config_digest: format!("native-ws-{gen}"),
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
        worker_endpoints: BTreeMap::from([(
            W1.to_string(),
            WorkerEndpoint::Tcp(format!("127.0.0.1:{p_w1}").parse().unwrap()),
        )]),
        qconsumer_endpoints: BTreeMap::new(),
        wfops_endpoints: BTreeMap::new(),
        images_endpoints: BTreeMap::new(),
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

fn workerd_bin_or_skip() -> Option<String> {
    match std::env::var("OF_WORKERD_BIN") {
        Ok(b) if Path::new(&b).exists() => Some(b),
        _ => {
            eprintln!("SKIP: OF_WORKERD_BIN unset or missing");
            None
        }
    }
}

fn s2z(idle_ms: u64, min_res_ms: u64) -> ScaleToZero {
    ScaleToZero {
        policy: Arc::new(FixedWindowPolicy {
            idle_window: Duration::from_millis(idle_ms),
            min_residency: Duration::from_millis(min_res_ms),
        }),
        auto: None,
        max_sleep: None,
        blockers: Arc::new(BlockerChain::p0()),
        coordinator: WakeCoordinator::new(4, 256),
        drain_timeout: Duration::from_secs(5),
        wake_deadline: Duration::from_secs(20),
        blocked_recheck: Duration::from_millis(200),
        quiesce_poll: Duration::from_millis(20),
        alarm_wake_grace: Duration::from_secs(60),
    }
}

fn s2z_params() -> of_host::supervisor::SupervisorParams {
    let mut p = test_params();
    p.ready_timeout = Duration::from_secs(15);
    p.wait_until_grace = Duration::from_secs(8);
    p.drain_timeout = Duration::from_secs(15);
    p.kill_grace = Duration::from_millis(500);
    p.scale_to_zero = Some(s2z(1_000, 500));
    p
}

fn ingress_for(rt: &Arc<TenantRuntime>) -> Arc<IngressState> {
    let registry = TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let state = IngressState::new(
        registry,
        Duration::from_secs(20),
        Duration::from_secs(15),
        1024,
    );
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![worker("w1", "app.example.com", "d1")])],
        deletions: vec![],
    };
    state.set_routes(RouteTable::from_desired(&desired));
    state
}

async fn shutdown(rt: &Arc<TenantRuntime>, h: of_host::supervisor::SupervisorHandle) {
    h.send(SupervisorCmd::Stop).await;
    wait_state(rt, TenantState::Stopped, Duration::from_secs(20)).await;
    h.join().await;
}

fn assert_tenant_resident(rt: &Arc<TenantRuntime>, pid: u32) {
    assert!(
        !rt.state().is_asleep(),
        "tenant scaled to zero with ws open"
    );
    assert_eq!(
        rt.active_pid(),
        pid,
        "tenant generation changed while ws was open"
    );
    assert!(pid_alive(pid), "workerd pid {pid} is not alive");
}

/// Minimal websocket client for the ingress byte tunnel. Client frames are
/// masked as required; server frames are decoded with extended lengths and
/// control frames so the test does not depend on response size staying
/// below 125 bytes.
struct WsClient {
    stream: tokio::net::TcpStream,
    buf: Vec<u8>,
}

impl WsClient {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nhost: app.example.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        let header_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let mut c = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut c))
                .await
                .expect("websocket handshake timed out")
                .unwrap();
            assert!(n > 0, "closed before websocket handshake");
            buf.extend_from_slice(&c[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        assert!(head.starts_with("HTTP/1.1 101"), "upgrade failed: {head}");
        let rest = buf.split_off(header_end);
        Self { stream, buf: rest }
    }

    async fn fill(&mut self, want: usize) -> std::io::Result<()> {
        while self.buf.len() < want {
            let mut c = [0u8; 4096];
            let n = self.stream.read(&mut c).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "websocket peer closed",
                ));
            }
            self.buf.extend_from_slice(&c[..n]);
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        self.buf.drain(..n).collect()
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask = [1u8, 2, 3, 4];
        let mut out = vec![0x80 | opcode];
        let len = payload.len();
        if len < 126 {
            out.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.stream.write_all(&out).await.unwrap();
    }

    async fn send_text(&mut self, text: &str) {
        self.send_frame(1, text.as_bytes()).await;
    }

    async fn send_close(&mut self) {
        self.send_frame(8, &[]).await;
    }

    async fn read_frame(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        self.fill(2).await?;
        let head = self.take(2);
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0f;
        if !fin {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "fragmented websocket frames are not supported by this test client",
            ));
        }
        let masked = head[1] & 0x80 != 0;
        let mut len = (head[1] & 0x7f) as u64;
        if len == 126 {
            self.fill(2).await?;
            let ext = self.take(2);
            len = u16::from_be_bytes([ext[0], ext[1]]) as u64;
        } else if len == 127 {
            self.fill(8).await?;
            let ext = self.take(8);
            len = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
        }
        if len > 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "websocket frame too large for this test",
            ));
        }
        let mask = if masked {
            self.fill(4).await?;
            Some(self.take(4))
        } else {
            None
        };
        self.fill(len as usize).await?;
        let mut payload = self.take(len as usize);
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok((opcode, payload))
    }

    async fn read_text(&mut self, timeout: Duration, what: &str) -> String {
        let fut = async {
            loop {
                let (opcode, payload) = self
                    .read_frame()
                    .await
                    .unwrap_or_else(|e| panic!("{what}: websocket read failed: {e}"));
                match opcode {
                    1 => break String::from_utf8_lossy(&payload).into_owned(),
                    8 => panic!(
                        "{what}: unexpected close frame: {}",
                        String::from_utf8_lossy(&payload)
                    ),
                    9 => self.send_frame(10, &payload).await,
                    10 => {}
                    other => panic!("{what}: unexpected websocket opcode {other}"),
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .unwrap_or_else(|_| panic!("{what}: timed out waiting for websocket text"))
    }

    /// A live idle websocket produces no frames and, most importantly, no
    /// EOF. Any fast read result here means the connection did not survive.
    async fn expect_still_open(&mut self, wait: Duration) {
        match tokio::time::timeout(wait, self.read_frame()).await {
            Err(_) => {}
            Ok(Ok((opcode, payload))) => panic!(
                "unexpected websocket frame while idle: opcode {opcode}, payload {:?}",
                String::from_utf8_lossy(&payload)
            ),
            Ok(Err(e)) => panic!("client websocket did not survive in-process hibernation: {e}"),
        }
    }
}

async fn read_json_message(ws: &mut WsClient, what: &str) -> serde_json::Value {
    let text = ws.read_text(Duration::from_secs(15), what).await;
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{what}: invalid json {text:?}: {e}"))
}

/// Locate the single actor instance SQLite file under
/// `<tenant-do>/<worker>/<uniqueKey>`. `metadata.sqlite` is the class-level
/// alarm scheduler file, not an instance database, so only a 64-char hex
/// stem qualifies.
fn instance_db(do_dir: &Path) -> Option<PathBuf> {
    let class_dir = do_dir.join(W1).join(DO_UKEY);
    for e in std::fs::read_dir(class_dir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".sqlite") else {
            continue;
        };
        if stem.len() == 64
            && stem
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Some(e.path());
        }
    }
    None
}

/// Count constructor marker rows in the actor's `_cf_KV` table. Opening the
/// SQLite file does not construct or wake the DO, so this is the only way to
/// prove the auto-response did not rerun user code.
fn construction_markers(do_dir: &Path) -> Option<usize> {
    let db = instance_db(do_dir)?;
    let conn = rusqlite::Connection::open(&db).ok()?;
    conn.busy_timeout(Duration::from_millis(100)).ok()?;
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM _cf_KV WHERE key LIKE 'construction-%'",
            [],
            |r| r.get(0),
        )
        .ok()?;
    Some(count as usize)
}

async fn wait_construction_markers(do_dir: &Path, want: usize, timeout: Duration) {
    let what = format!("{want} constructor marker rows in actor storage");
    wait_for(
        || construction_markers(do_dir) == Some(want),
        timeout,
        &what,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn native_do_ws_hibernates_in_process_while_tenant_stays_resident() {
    init_logs();
    if workerd_bin_or_skip().is_none() {
        return;
    }
    let _g = WORKERD_TEST_LOCK.lock().await;
    let fx = Fixture::new();
    let do_dir = fx.dir.path().join("do");
    mkdir700(&do_dir.join(W1));
    let (p_w1, p_wu) = (free_port(), free_port());
    let r = render_spec(&fx, p_w1, p_wu, 1);
    let rt = TenantRuntime::new("t1");
    // This class sets no alarms. In production the cell alarm index pushes
    // this verdict; here the test supplies it explicitly so a DO tenant is
    // allowed to scale to zero once the websocket closes.
    rt.set_alarm_gate(true, Duration::from_secs(240));
    let h = spawn_supervisor(rt.clone(), r.spec, SupervisorDeps::default(), s2z_params());
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;
    let pid = rt.active_pid();
    assert!(pid > 0 && pid_alive(pid), "workerd up, pid={pid}");

    // The ingress holds the ordinary in-flight guard for the whole
    // websocket session (the experimental detach/reattach path was
    // removed — see docs/do-hibernation.md stage 3), so the tenant stays
    // resident and only workerd's NATIVE in-process eviction runs here.
    let ingress = ingress_for(&rt);
    let ig = start_ingress(&ingress).await;
    let mut ws = WsClient::connect(ig.addr).await;

    wait_construction_markers(&do_dir, 1, Duration::from_secs(5)).await;
    ws.send_text("first").await;
    let first = read_json_message(&mut ws, "first round trip").await;
    assert_eq!(first["constructions"], 1, "first message response: {first}");
    assert_eq!(first["attachment"]["id"], ATTACHMENT_ID);
    assert_eq!(first["attachment"]["v"], 1);
    let expected_attachment = first["attachment"].clone();
    assert_tenant_resident(&rt, pid);

    // First in-process eviction window. The tenant must not scale to zero:
    // the default ingress path keeps the in-flight guard for the open ws.
    tokio::time::sleep(EVICTION_WAIT).await;
    assert_tenant_resident(&rt, pid);
    ws.expect_still_open(Duration::from_millis(300)).await;

    // A normal application message resurrects the actor in the same workerd
    // process. The constructor reruns (2), while the attachment is exactly
    // the value serialized before eviction.
    ws.send_text("second").await;
    let second = read_json_message(&mut ws, "post-eviction round trip").await;
    assert_eq!(
        second["constructions"], 2,
        "constructor did not rerun after the eviction window: {second}"
    );
    assert_eq!(
        second["attachment"], expected_attachment,
        "deserializeAttachment lost the original attachment: {second}"
    );
    wait_construction_markers(&do_dir, 2, Duration::from_secs(5)).await;
    assert_tenant_resident(&rt, pid);

    // Evict the actor again, then use the registered application-level
    // auto-response. `pong` must come back without user code running; the
    // durable constructor markers are checked from SQLite because any DO
    // access through the isolate would itself wake the actor.
    tokio::time::sleep(EVICTION_WAIT).await;
    assert_tenant_resident(&rt, pid);
    ws.send_text("ping").await;
    let pong = ws.read_text(Duration::from_secs(15), "auto-response").await;
    assert_eq!(pong, "pong");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        construction_markers(&do_dir),
        Some(2),
        "ping/pong auto-response reran the DO constructor"
    );
    assert_tenant_resident(&rt, pid);

    // Prove the actor really was dormant after that second window: the next
    // non-auto-response message resurrects it, so the constructor count
    // advances to three with the same attachment and still no reconnect.
    ws.send_text("third").await;
    let third = read_json_message(&mut ws, "post-auto-response round trip").await;
    assert_eq!(
        third["constructions"], 3,
        "normal message after auto-response did not resurrect the actor: {third}"
    );
    assert_eq!(third["attachment"], expected_attachment);
    wait_construction_markers(&do_dir, 3, Duration::from_secs(5)).await;
    assert_tenant_resident(&rt, pid);

    // Once the websocket goes away the guard is released and the otherwise
    // idle DO tenant scales to zero normally.
    ws.send_close().await;
    drop(ws);
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(25)).await;
    assert_eq!(rt.active_pid(), 0);
    assert!(
        rt.stats().hibernations.load(Ordering::Relaxed) >= 1,
        "tenant did not scale to zero after websocket close"
    );
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);

    ig.stop().await;
    shutdown(&rt, h).await;
}
