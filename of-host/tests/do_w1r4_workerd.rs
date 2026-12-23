//! W1-r4: the standalone e2e failure reproduced WITHOUT docker —
//! a REAL workerd generation launched BY THE SUPERVISOR (not a
//! direct `workerd serve`), over the REAL placement backend
//! (`ManifestDoPlacement` + `DoSnapCtx`, the standalone fs-path
//! shape on MemoryStore's identical CAS semantics), driven through
//! install → monitor sweep → graceful Stop → re-spawn as a NEW
//! holder — the exact `docker restart` sequence.
//!
//! What this proves end-to-end that `real_workerd_workflow` (direct
//! spawn) cannot: the Engine class's localDisk dir rides the same
//! acquire/mark/sweep/release path as user classes, survives the
//! sweep, and a sleeping workflow instance resumes to `complete`
//! after a supervisor-managed restart — provided leases are
//! gracefully released (test 2 in do_w1r4.rs shows why the restart
//! used to stall ~leaseMs fencing a dead holder's live lease).
//!
//! Gated on `OF_WORKERD_BIN` — explicit skip otherwise:
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-host \
//!     --test do_w1r4_workerd -- --include-ignored --nocapture

mod common;

use common::*;
use of_config::{
    parse_facade_manifest, render_tenant_config, DeployManifest, EgressAllowEntry, EgressPolicy,
    EmbedKind, RuntimeParams, TenantRenderInput, VersionBundle,
};
use of_host::do_placement_store::ManifestDoPlacement;
use of_host::endpoint::WorkerEndpoint;
use of_host::state::TenantState;
use of_host::supervisor::{DoSnapCtx, SupervisorCmd, SupervisorDeps, TenantRuntime};
use of_objstore::{MemoryStore, ObjectStore};
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::TenantDesired;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Real-workerd tests in this file serialize: parallel generations of
/// cold-start workerd processes starve the 20s Ready budget.
static WORKERD_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const WORKER_ID: &str = "w-wfsup";
const WF_UKEY: &str = "9999999999999999999999999999999999999999999999999999999999999999";
const LEASE_MS: u64 = 5_000;
const MARGIN_MS: u64 = 500;

/// The example workflow — `boom` retries once, `sleep` gives the
/// restart window; identical semantics to examples/standalone-workflow.
const WF_MODULE: &str = r#"import { WorkflowEntrypoint } from "cloudflare:workers";
let boomAttempts = 0;
export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    const a = await step.do("first", async () => "a");
    const b = await step.do("boom",
      { retries: { limit: 3, delay: "50 milliseconds", backoff: "constant" } },
      async () => { boomAttempts += 1; if (boomAttempts === 1) throw new Error("boom-once"); return "b"; });
    await step.sleep("pause", "2 seconds");
    return `${a}-${b}-done`;
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/ping") return new Response("wf-ok");
    if (url.pathname === "/create") { const i = await env.WF.create(); return Response.json({ id: i.id }); }
    if (url.pathname === "/status") { const i = await env.WF.get(url.searchParams.get("id")); return Response.json(await i.status()); }
    return new Response("nf", { status: 404 });
  }
};
"#;

/// r5 variant — a sleep long enough that the ~4s graceful drain ends
/// BEFORE the deadline, so the deadline provably passes while no
/// workerd process exists (the e2e `docker restart` window).
const WF_MODULE_SLOW: &str = r#"import { WorkflowEntrypoint } from "cloudflare:workers";
let boomAttempts = 0;
export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    const a = await step.do("first", async () => "a");
    const b = await step.do("boom",
      { retries: { limit: 3, delay: "50 milliseconds", backoff: "constant" } },
      async () => { boomAttempts += 1; if (boomAttempts === 1) throw new Error("boom-once"); return "b"; });
    console.log("WFDBG before-sleep", Date.now(), "typeof-scheduler", typeof scheduler);
    const _t = Date.now();
    await step.sleep("pause", "20 seconds");
    console.log("WFDBG after-sleep", Date.now(), "elapsed", Date.now() - _t);
    return `${a}-${b}-done`;
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/ping") return new Response("wf-ok");
    if (url.pathname === "/create") { const i = await env.WF.create(); return Response.json({ id: i.id }); }
    if (url.pathname === "/status") { const i = await env.WF.get(url.searchParams.get("id")); return Response.json(await i.status()); }
    return new Response("nf", { status: 404 });
  }
};
"#;

/// W2 P0-0 probe — the run parks in a 1s gate sleep so a restart
/// mid-flight aborts the actor; `__ex*` count step executions across
/// every run in the isolate and `__steps` records which run executed
/// each step, both embedded in the return value. Pre-fix: two
/// concurrent restarts run `attemptRestart` → bare `init` with no
/// single-flight — the interleaved engines collide on
/// `priority_queue`'s UNIQUE(action, entryType, hash) and the
/// instance errors out. Post-fix: the durable restart flag routes
/// every entry point through one deduped attemptRestart claim →
/// `e1-1`.
const WF_MODULE_RESTART: &str = r#"import { WorkflowEntrypoint } from "cloudflare:workers";
export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    globalThis.__live = (globalThis.__live || 0) + 1;
    globalThis.__maxLive = Math.max(globalThis.__maxLive || 0, globalThis.__live);
    const myRun = globalThis.__runSeq = (globalThis.__runSeq || 0) + 1;
    globalThis.__steps = globalThis.__steps || [];
    try {
      // Parks the run inside a named sleep with ZERO step.do
      // executions — gen-1's contribution to the counters is always 0,
      // so post-fix the restarted run is the only executor.
      await step.sleep("gate", "1 second");
      const a = await step.do("first", async () => {
        globalThis.__ex1 = (globalThis.__ex1 || 0) + 1;
        globalThis.__steps.push(`r${myRun}f@${Date.now()}`);
        await scheduler.wait(300);
        return "a";
      });
      const b = await step.do("second", async () => {
        globalThis.__ex2 = (globalThis.__ex2 || 0) + 1;
        globalThis.__steps.push(`r${myRun}s@${Date.now()}`);
        await scheduler.wait(300);
        return "b";
      });
      const m = await step.do("mark", async () =>
        `m${globalThis.__maxLive}-e${globalThis.__ex1}-${globalThis.__ex2}-[${globalThis.__steps.join(",")}]`);
      return `${a}-${b}-${m}`;
    } finally {
      globalThis.__live -= 1;
    }
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/ping") return new Response("wf-ok");
    if (url.pathname === "/create") { const i = await env.WF.create(); return Response.json({ id: i.id }); }
    if (url.pathname === "/status") { const i = await env.WF.get(url.searchParams.get("id")); return Response.json(await i.status()); }
    if (url.pathname === "/restart") { const i = await env.WF.get(url.searchParams.get("id")); await i.restart(); return Response.json({ ok: true }); }
    return new Response("nf", { status: 404 });
  }
};
"#;

fn facade_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../facade")
}

fn params(do_dir: &Path) -> RuntimeParams {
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
            request_timeout_ms: 30_000,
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
        do_storage_dir: do_dir.to_string_lossy().into_owned(),
        wfop_pepper: "do-smoke-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        waituntil_socket: String::new(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
    }
}

struct Rendered {
    tenant_dir: PathBuf,
    spec: of_host::spec::TenantLaunchSpec,
}

fn worker_port(rt: &TenantRuntime) -> u16 {
    let slot = rt.endpoint_slot(WORKER_ID).expect("worker route installed");
    match slot.endpoint() {
        WorkerEndpoint::Tcp(addr) => addr.port(),
        endpoint => panic!("expected tcp worker endpoint, got {endpoint}"),
    }
}

/// Render the REAL capnp for the workflow tenant, materialize embeds,
/// rewrite the unix sockets to ephemeral loopback TCP binds (what is
/// under test is storage lifecycle, not the address family). `gen`
/// makes each attempt's work dir unique like the production assembler.
fn render_wf_spec(fx: &Fixture, gen: u64, module: &str, compat: &str) -> Rendered {
    let work_dir = fx
        .dir
        .path()
        .join("work")
        .join("t1")
        .join(format!("gen-{gen}"));
    mkdir700(&work_dir);
    let tenant_dir = fx.dir.path().join("do").join("t1");
    mkdir700(&tenant_dir.join(WORKER_ID));

    let bundle = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "main.js",
            "modules": { "main.js": module },
            "compatibilityDate": compat,
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap();
    let tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "t1",
        "workers": [{
            "workerId": WORKER_ID,
            "name": "wf",
            "activeVersion": {
                "versionId": "v-wf-1",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": compat,
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [{"hostname": "wf.test"}],
            "crons": [], "queueConsumers": [], "durableObjectClasses": [],
            "workflows": [{
                "name": "order-flow", "binding": "WF",
                "className": "OrderFlow", "uniqueKey": WF_UKEY
            }],
            "quotas": {"cpuMs": 50, "memoryMb": 128,
                       "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .unwrap();
    let p = params(&tenant_dir);
    let out = render_tenant_config(&TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: &[bundle],
        params: &p,
    })
    .unwrap();

    // Materialize every embed the render pins.
    let manifest_raw = std::fs::read_to_string(facade_root().join("manifest.json")).unwrap();
    let manifest_doc: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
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
                let got = hex::encode(Sha256::digest(&bytes));
                assert_eq!(got, embed.digest, "embed digest drift");
                std::fs::write(&dst, bytes).unwrap();
            }
            EmbedKind::BundleModule { module_name, .. } => {
                assert_eq!(module_name, "main.js");
                std::fs::write(&dst, module).unwrap();
            }
            EmbedKind::VendoredModule { name } => {
                let bytes = of_config::workflows::vendored_bytes(name)
                    .unwrap_or_else(|| panic!("vendored module {name}"));
                std::fs::write(&dst, bytes).unwrap();
            }
        }
    }

    // unix sockets → ephemeral TCP ports (the sandbox forbids unix
    // binds). Port 0 makes workerd allocate atomically at bind time;
    // probing then releasing a fixed port can hand the same number to
    // two sockets or lose it to another process before workerd starts.
    // The wfops endpoint also gets its own bind: nothing connects to it
    // in these tests, but workerd must still bind it — an unbound
    // `unix:sock/` path with a missing parent dir kills the whole
    // generation (the W3-r2 standalone cascade).
    let mut text = out.text.clone();
    let wfops_addr = format!("unix:sock/{WORKER_ID}-wfops.sock");
    assert!(
        text.contains(&wfops_addr),
        "wfops socket addr missing:\n{text}"
    );
    text = text.replace(&wfops_addr, "127.0.0.1:0");
    let unix_addr = format!("unix:sock/{WORKER_ID}.sock");
    assert!(
        text.contains(&unix_addr),
        "unix socket addr missing:\n{text}"
    );
    text = text.replace(&unix_addr, "127.0.0.1:0");
    let cron_addr = format!("unix:sock/{WORKER_ID}-cron.sock");
    assert!(
        text.contains(&cron_addr),
        "cron socket addr missing:\n{text}"
    );
    text = text.replace(&cron_addr, "127.0.0.1:0");

    let config_path = work_dir.join("config.capnp");
    std::fs::write(&config_path, &text).unwrap();
    let mut worker_classes = BTreeMap::new();
    worker_classes.insert(WORKER_ID.to_string(), vec![WF_UKEY.to_string()]);
    let spec = of_host::spec::TenantLaunchSpec {
        tenant_id: "t1".into(),
        binary: PathBuf::from(std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset")),
        config_path,
        config_digest: format!("wf-{gen}"),
        work_dir: work_dir.clone(),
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
            WORKER_ID.to_string(),
            WorkerEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        )]),
        qconsumer_endpoints: BTreeMap::new(),
        // The supervisor's ready check rejects any `sock-wfops-*`
        // listen event not declared here (`unexpected_socket`) — the
        // wfops endpoint must be registered even though these tests
        // never drive ops through it.
        wfops_endpoints: BTreeMap::from([(
            WORKER_ID.to_string(),
            WorkerEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        )]),
        cron_endpoints: BTreeMap::from([(
            WORKER_ID.to_string(),
            WorkerEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        )]),
        // These tests never drive `/v1/wfops` — an empty token map is
        // correct (the endpoint exists only to satisfy the ready-check
        // socket-declaration contract).
        wfop_tokens: BTreeMap::new(),
        limits: of_host::spec::ResourceLimits::default(),
        heartbeat_endpoint: None,
        waituntil_endpoint: None,
        extra_args: vec!["--experimental".into()],
        relaunch: None,
        do_storage: Some(of_host::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes,
            transfer_sources: Default::default(),
        }),
        generation: gen,
        isolation: None,
    };
    Rendered { tenant_dir, spec }
}

fn deps(store: Arc<dyn ObjectStore>, plc: Arc<ManifestDoPlacement>, tmp: &Path) -> SupervisorDeps {
    let mut d = SupervisorDeps::default();
    d.do_snap = Some(Arc::new(DoSnapCtx {
        store,
        placement: plc.clone(),
        tmp_root: tmp.to_path_buf(),
        interval_ms: 3_600_000,
        jitter_ms: 0,
        departing_max_ms: 60_000,
        xfer_quarantine_ms: 7 * 24 * 3600 * 1000,
        departing_retry_base_ms: 50,
        departing_retry_cap_ms: 500,
        pre_deploy_timeout_ms: 60_000,
        pre_deploy_strict: false,
        pre_deploy_keep: 3,
        pre_deploy_retention_ms: 24 * 3600 * 1000,
        pre_deploy_reuse_ms: 60_000,
        wal: None,
    }));
    d.placement = plc;
    d
}

/// Copies the last applied generation dir into a fresh one, as the real
/// assembler renders every launch after a tenant's first into its own
/// dir. A prewarm needs one: it never reuses a dir it was given.
#[derive(Default)]
struct CopyAssembler(std::sync::Mutex<Option<(of_host::spec::TenantLaunchSpec, u32)>>);

impl of_host::supervisor::TenantAssembler for CopyAssembler {
    fn assemble(
        &self,
        _tenant: &TenantDesired,
        _revision: u64,
        _generation: u64,
    ) -> Result<of_host::spec::TenantLaunchSpec, of_host::assemble::AssembleError> {
        let mut last = self.0.lock().unwrap();
        let (spec, n) = last.as_mut().expect("a spec was applied");
        *n += 1;
        let mut fresh = spec.clone();
        let name = spec.work_dir.file_name().unwrap().to_str().unwrap();
        fresh.work_dir = spec.work_dir.with_file_name(format!("{name}-a{n}"));
        copy_dir(&spec.work_dir, &fresh.work_dir);
        fresh.config_path = fresh.work_dir.join("config.capnp");
        Ok(fresh)
    }

    fn params_fingerprint(&self) -> Result<String, of_host::assemble::AssembleError> {
        Ok("copy".to_string())
    }
}

fn copy_dir(from: &Path, to: &Path) {
    mkdir700(to);
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dst = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dst);
        } else {
            std::fs::copy(entry.path(), &dst).unwrap();
        }
    }
}

fn holder(tag: &str, store: Arc<dyn ObjectStore>) -> Arc<ManifestDoPlacement> {
    Arc::new(ManifestDoPlacement::new(
        store,
        format!("cell:test:{tag}"),
        LEASE_MS,
        MARGIN_MS,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn workflow_resumes_through_supervisor_restart() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE, "2026-09-08");
    let tenant_dir = r1.tenant_dir.clone();
    let marker = tenant_dir
        .join(WORKER_ID)
        .join(format!("{WF_UKEY}.lease-epoch"));
    let clean_marker = tenant_dir.join(WORKER_ID).join(format!(
        "{WF_UKEY}{}",
        of_host::do_placement::CLEAN_EXIT_SUFFIX
    ));
    let engine_dir = tenant_dir.join(WORKER_ID).join(WF_UKEY);

    // --- holder A: install → Ready → create a sleeping instance ---
    let plc_a = holder("a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(
            store.clone(),
            plc_a.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port_a = worker_port(&rt1);

    // The sweep already ran post-install; give it a monitor tick too —
    // engine storage + its lease marker must both survive.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(marker.exists(), "engine .lease-epoch swept by monitor pass");
    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    // Land the restart INSIDE the 2s sleep window.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The scan-skip decision only exists when the placement record names
    // a committed baseline, so commit one while the first writer is live.
    let scope = of_host::do_placement::PlacementScope {
        tenant: "t1".into(),
        worker: WORKER_ID.into(),
        class_key: WF_UKEY.into(),
        class_dir: engine_dir.clone(),
    };
    let epoch = plc_a.record(&scope).unwrap().expect("gen-1 lease").epoch;
    of_host::do_snapshot::upload_snapshot(
        &store,
        &plc_a,
        &scope,
        of_host::do_placement::PlacementEpoch(epoch),
        1,
        &fx.dir.path().join("baseline-tmp"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("baseline snapshot");

    let skipped_before = scans_skipped();
    // --- graceful stop (docker restart's SIGTERM path) ---
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(10)).await;
    h1.join().await;

    // Engine storage untouched by the whole stop path, with the durable
    // proof of its clean close beside it.
    assert!(engine_dir.is_dir(), "engine class dir lost on stop");
    assert!(
        clean_marker.exists(),
        "clean stop wrote no clean-exit proof"
    );

    // --- holder B (new process → new holder id): restart ---
    let plc_b = holder("b", store.clone());
    let r2 = render_wf_spec(&fx, 2, WF_MODULE, "2026-09-08");
    let t0 = std::time::Instant::now();
    let h2 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r2.spec,
        deps(
            store.clone(),
            plc_b.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt2 = h2.runtime();
    wait_state(&rt2, TenantState::Ready, Duration::from_secs(20)).await;
    let port_b = worker_port(&rt2);
    eprintln!("restart acquire+launch took {:?}", t0.elapsed());

    // The instance resumes from the persisted engine state — poll
    // like the e2e does (status body printed on timeout below).
    let mut last = String::new();
    let mut done = false;
    for _ in 0..45 {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_b)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        last = body.clone();
        if body.contains("\"status\":\"complete\"") {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        done,
        "workflow {inst} never completed after restart; last status: {last}"
    );
    assert!(
        last.contains("\"output\":\"a-b-done\""),
        "workflow output wrong: {last}"
    );
    assert!(marker.exists(), "engine .lease-epoch swept across restart");
    assert!(
        !clean_marker.exists(),
        "the one-shot clean-exit proof survived the restart launch"
    );
    assert_eq!(
        scans_skipped() - skipped_before,
        1,
        "a graceful host restart must skip the content scan"
    );

    h2.send(SupervisorCmd::Stop).await;
    wait_state(&rt2, TenantState::Stopped, Duration::from_secs(10)).await;
    h2.join().await;
}

/// W1-r5 reproduction — the e2e timing, not the r4 test's: the engine
/// is stopped while a 20s `step.sleep` is in flight, the ~4s graceful
/// drain ends ~15s BEFORE the deadline, and the NEXT generation only
/// starts ~10s AFTER the deadline passed while no workerd existed —
/// the `docker restart` + wait_ready window, with margin that removes
/// any doubt the sleep could have finished inside gen-1. Pre-fix the instance is stuck
/// `"status":"running"` forever: the engine's only resume entry
/// (`init`) is never re-invoked — `status()` is a pure read, the
/// in-memory `scheduler.wait` died with the process, and the vendored
/// engine arms no durable alarm.
///
/// (The r4 test above cannot catch this: its 2s sleep expires during
/// gen-1's ~4s drain, so the in-memory timer completes the run before
/// the process dies — the resumed "pass" was storage, not resume.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn workflow_resumes_when_restart_lands_past_sleep_deadline() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE_SLOW, "2024-09-25");
    let plc_a = holder("a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(
            store.clone(),
            plc_a.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port_a = worker_port(&rt1);

    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    // A second instance in the SAME workflow — adversarial coverage:
    // every persisted in-flight instance must resume, not just one.
    let (st, _, body2) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create2 failed: {body2}");
    let inst2 = body2
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id 2")
        .to_string();
    // Instance is mid-sleep (20s). Prove the deadline cannot have
    // passed in gen-1: the durable sleep must still be waiting before Stop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        &format!("/status?id={inst}"),
        &[],
    )
    .await;
    let mid_sleep: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        mid_sleep["status"].as_str(),
        Some("waiting"),
        "expected a committed durable wait before stop: {body}"
    );
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(15)).await;
    h1.join().await;
    // Stopped ~T+6s, deadline ~T+21s — wait 16s so the deadline is
    // ~9s in the past while NO workerd process existed.
    eprintln!("gen-1 stopped mid-sleep; waiting 16s so the deadline passes dead");
    tokio::time::sleep(Duration::from_secs(16)).await;

    let plc_b = holder("b", store.clone());
    let r2 = render_wf_spec(&fx, 2, WF_MODULE_SLOW, "2024-09-25");
    let h2 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r2.spec,
        deps(
            store.clone(),
            plc_b.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt2 = h2.runtime();
    wait_state(&rt2, TenantState::Ready, Duration::from_secs(20)).await;
    let port_b = worker_port(&rt2);

    // inst1 is polled (any touch resumes via the constructor hook);
    // inst2 is NEVER touched after restart — if it completes, the only
    // possible wake was the persisted `setAlarm` firing on workerd
    // startup with zero traffic. A broken arming path is caught by
    // inst2's single read below.
    let mut last = String::new();
    let mut done = false;
    for _ in 0..45 {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_b)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        last = body;
        if last.contains("\"status\":\"complete\"") {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        done,
        "workflow {inst} stuck after restart past sleep deadline; last status: {last}"
    );
    assert!(
        last.contains("\"output\":\"a-b-done\""),
        "workflow output wrong: {last}"
    );
    // First-ever touch of inst2: it must ALREADY be complete — its
    // overdue alarm woke the actor during startup and the resume ran
    // to completion with no request ever hitting this instance.
    let (_, _, body2) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_b)),
        "wf.test",
        &format!("/status?id={inst2}"),
        &[],
    )
    .await;
    assert!(
        body2.contains("\"status\":\"complete\"") && body2.contains("\"output\":\"a-b-done\""),
        "untouched instance {inst2} did not self-resume via alarm: {body2}"
    );

    h2.send(SupervisorCmd::Stop).await;
    wait_state(&rt2, TenantState::Stopped, Duration::from_secs(10)).await;
    h2.join().await;
}
/// W1-r5 adversarial — an errored instance must NOT be resurrected by
/// the resume path. `init`'s terminal-status gate (Errored) is the
/// only guard; prove it end-to-end across a real restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn errored_instance_is_not_resurrected_after_restart() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;

    // A workflow whose first step always fails with zero retries —
    // the engine marks the instance errored within ~1s.
    const WF_MODULE_ERR: &str = r#"import { WorkflowEntrypoint } from "cloudflare:workers";
export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    await step.do("always-fail",
      { retries: { limit: 0, delay: "1 millisecond" } },
      async () => { throw new Error("always-fails"); });
    return "unreachable";
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/ping") return new Response("wf-ok");
    if (url.pathname === "/create") { const i = await env.WF.create(); return Response.json({ id: i.id }); }
    if (url.pathname === "/status") { const i = await env.WF.get(url.searchParams.get("id")); return Response.json(await i.status()); }
    return new Response("nf", { status: 404 });
  }
};
"#;

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE_ERR, "2024-09-25");
    let plc_a = holder("a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(
            store.clone(),
            plc_a.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port_a = worker_port(&rt1);

    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    // Wait for the engine to mark the instance errored.
    let mut errored = false;
    for _ in 0..15 {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        if body.contains("\"status\":\"errored\"") {
            errored = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(errored, "instance never reached errored: {inst}");
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(15)).await;
    h1.join().await;

    // Restart — the resume path must early-return at the Errored
    // gate: the instance stays errored, the run never re-executes.
    let plc_b = holder("b", store.clone());
    let r2 = render_wf_spec(&fx, 2, WF_MODULE_ERR, "2024-09-25");
    let h2 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r2.spec,
        deps(
            store.clone(),
            plc_b.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt2 = h2.runtime();
    wait_state(&rt2, TenantState::Ready, Duration::from_secs(20)).await;
    let port_b = worker_port(&rt2);
    for _ in 0..10 {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_b)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        assert!(
            body.contains("\"status\":\"errored\""),
            "errored instance resurrected/mutated: {body}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    h2.send(SupervisorCmd::Stop).await;
    wait_state(&rt2, TenantState::Stopped, Duration::from_secs(15)).await;
    h2.join().await;
}

/// W2 P0-0 — `init` had no single-flight of its own: `isRunning` is
/// checked ~10 awaits before it is set, and `attemptRestart` invoked
/// `this.init` directly, bypassing the r5 resume gate. A restart
/// lands on a FRESH actor (userTriggeredRestart → ctx.abort kills the
/// old one) whose constructor-resume fires `init` off the still-
/// Running metadata — two `init`s race the gate together → two
/// concurrent `USER_WORKFLOW.run`s on the same state.
///
/// Two concurrent restarts land while gen-1 is parked in the gate
/// sleep — abort destroys the actor mid-run; the fresh actor's
/// constructor-resume sees the persisted restart intent and all
/// entry points coalesce into ONE deduped attemptRestart → `e1-1`,
/// single re-run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn restart_during_resume_does_not_double_run() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE_RESTART, "2024-09-25");
    let plc_a = holder("a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(
            store.clone(),
            plc_a.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        test_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port_a = worker_port(&rt1);

    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    // Land TWO concurrent restarts while gen-1 is parked inside the
    // 1s gate sleep (zero step.do executions yet). Both aborts evict
    // the actor; on the fresh actor the constructor-resume plus BOTH
    // attemptRestart RPCs all reach `init` — pre-fix there is no
    // single-flight so overlapping bare init calls double-run.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let restart_path = format!("/restart?id={inst}");
    let (r1, r2) = tokio::join!(
        http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
            "wf.test",
            &restart_path,
            &[],
        ),
        http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
            "wf.test",
            &restart_path,
            &[],
        )
    );
    let (st, _, body) = r1;
    assert_eq!(st, 200, "restart #1 call failed: {body}");
    let (st2, _, body2) = r2;
    assert_eq!(st2, 200, "restart #2 call failed: {body2}");

    // Wait for the restarted run to reach a terminal state.
    let mut last = String::new();
    let mut done = false;
    for _ in 0..40 {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        last = body;
        if last.contains("\"status\":\"complete\"")
            || last.contains("\"status\":\"errored\"")
            || last.contains("\"status\":\"terminated\"")
        {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        done,
        "restarted workflow never reached terminal state; last: {last}"
    );
    assert!(
        last.contains("\"status\":\"complete\""),
        "restarted workflow did not complete: {last}"
    );
    eprintln!("post-restart status: {last}");
    // `eX-Y` in the marker output = total executions of step
    // first/second across every run in this isolate — `e1-1` asserts
    // each step ran exactly once, i.e. no overlapping AND no
    // sequential double execution. `maxLive` (the m component) is
    // diagnostic only: the killed run's finally-decrement may lag
    // the new run's entry by a microtask in the tenant isolate even
    // though the engine only launched one run.
    assert!(
        last.contains("-e1-1"),
        "expected single clean restarted run (each step executed once): {last}"
    );

    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(15)).await;
    h1.join().await;
}

/// W4-r2 P0-1 — REAL workerd serialized DO switch: while the old
/// generation drains and the new one launches (~4-5s measured), a
/// request to a NON-DO path must be HELD by the ingress and forwarded
/// to the new generation — never a bare 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn serialized_switch_holds_requests_until_new_gen_serves() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE, "2026-09-08");
    let plc_a = holder("a", store.clone());
    let registry = of_host::supervisor::TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        rt.clone(),
        r1.spec,
        deps(
            store.clone(),
            plc_a.clone(),
            &fx.dir.path().join("snap-tmp"),
        ),
        // Enough time for a clean exit on a slow machine: a killed
        // generation is scanned in full.
        of_host::supervisor::SupervisorParams {
            kill_grace: Duration::from_secs(5),
            ..test_params()
        },
    );
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;

    // Ingress over the same registry — Host "wf.test" → (t1, WORKER_ID).
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: snapshot_protocol::compute_desired::SCHEMA_VERSION,
        cell_id: "c1".into(),
        revision: 1,
        tenants: vec![common::tenant(
            "t1",
            vec![common::worker(WORKER_ID, "wf.test", "d1")],
        )],
        deletions: vec![],
    };
    let state = of_host::ingress::IngressState::new(
        registry.clone(),
        Duration::from_secs(15),
        Duration::from_millis(1000),
        1 << 20,
    );
    state.set_routes(of_host::route::RouteTable::from_desired(&desired));
    let ig = start_ingress(&state).await;

    // Warm: gen-1 serves through the ingress.
    let (st0, _, _) = http_get(ig.addr, "wf.test", "/status?id=x", &[]).await;
    assert!(st0 != 503, "gen1 must serve before the switch: {st0}");

    // Commit a baseline, then write past it: the switch must keep the
    // newer local data, and after a clean exit of the real workerd it
    // must do so without a full content scan (#1298).
    let create = || async {
        let (st, _, body) = http_get(ig.addr, "wf.test", "/create", &[]).await;
        assert_eq!(st, 200, "create failed: {body}");
        body.split('"').nth(3).expect("instance id").to_string()
    };
    let mut ids = vec![create().await];
    let scope = of_host::do_placement::PlacementScope {
        tenant: "t1".into(),
        worker: WORKER_ID.into(),
        class_key: WF_UKEY.into(),
        class_dir: r1.tenant_dir.join(WORKER_ID).join(WF_UKEY),
    };
    let epoch = plc_a.record(&scope).unwrap().expect("gen-1 lease").epoch;
    of_host::do_snapshot::upload_snapshot(
        &store,
        &plc_a,
        &scope,
        of_host::do_placement::PlacementEpoch(epoch),
        1,
        &fx.dir.path().join("baseline-tmp"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("baseline snapshot");
    ids.push(create().await);

    let skipped_before = scans_skipped();
    // Apply gen-2 → serialized DO switch begins.
    let r2 = render_wf_spec(&fx, 2, WF_MODULE, "2026-09-08");
    h1.send(SupervisorCmd::Apply(Box::new(r2.spec))).await;

    // Fire requests through the whole drain→launch→ready window:
    // NONE may surface 503 while the hold budget (10s) covers the gap.
    let mut statuses = Vec::new();
    for _ in 0..60 {
        let (st, _, _) = http_get(ig.addr, "wf.test", "/status?id=x", &[]).await;
        statuses.push(st);
        if rt.state() == TenantState::Ready
            && rt.expected_digest().is_some()
            && rt.serving_digest() == rt.expected_digest()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert!(
        statuses.iter().all(|&s| s != 503),
        "switch window produced 503s: {statuses:?}"
    );
    assert!(
        statuses.len() > 2,
        "switch gap collapsed — hold window untested"
    );
    for id in &ids {
        let (st, _, body) = http_get(ig.addr, "wf.test", &format!("/status?id={id}"), &[]).await;
        assert_eq!(st, 200, "instance {id} lost by the switch: {body}");
    }
    assert_eq!(
        scans_skipped() - skipped_before,
        1,
        "a clean switch must skip the content scan"
    );
    ig.stop().await;
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(15)).await;
    h1.join().await;
}

/// Writes a checkable payload in every step. A resumed run replays the
/// stored results, so each restart re-reads and verifies everything the
/// instance wrote before it.
const WF_MODULE_WRITER: &str = r#"import { WorkflowEntrypoint } from "cloudflare:workers";
const STEPS = 300;
const payload = (i) => `${i}:`.padEnd(4096, String.fromCharCode(97 + (i % 26)));
export class OrderFlow extends WorkflowEntrypoint {
  async run(event, step) {
    for (let i = 0; i < STEPS; i++) {
      const got = await step.do(`s${i}`, async () => { await scheduler.wait(60); return payload(i); });
      if (got !== payload(i)) throw new Error(`step ${i} came back damaged`);
    }
    return `verified-${STEPS}`;
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/create") { const i = await env.WF.create(); return Response.json({ id: i.id }); }
    if (url.pathname === "/status") { const i = await env.WF.get(url.searchParams.get("id")); return Response.json(await i.status()); }
    return new Response("nf", { status: 404 });
  }
};
"#;

/// Full `PRAGMA integrity_check` over every database under `dir`;
/// returns how many were checked.
fn assert_databases_sound(dir: &Path, when: &str) -> usize {
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            checked += assert_databases_sound(&p, when);
        } else if p.extension().is_some_and(|e| e == "sqlite") {
            let c = rusqlite::Connection::open_with_flags(
                &p,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            c.busy_timeout(Duration::from_secs(5)).unwrap();
            let ok: String = c
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap_or_else(|e| panic!("{when}: {}: {e}", p.display()));
            assert_eq!(ok, "ok", "{when}: {}", p.display());
            checked += 1;
        }
    }
    checked
}

/// Switches that skipped the content scan so far in this process. The tests
/// share the counter, so compare two readings taken under the test lock.
fn scans_skipped() -> u64 {
    of_host::metrics::registry()
        .render()
        .lines()
        .find_map(|l| l.strip_prefix("of_host_do_restore_scan_skipped_total{tenant=\"t1\"} "))
        .map_or(0, |v| v.trim().parse::<f64>().unwrap() as u64)
}

/// #1298: repeated switches while a real workerd keeps writing. No
/// switch scans the content, so this test does: every database must
/// stay sound and every stored step must read back as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn repeated_switches_under_writes_keep_databases_sound() {
    switch_soak(false).await;
}

/// The same under `doStandbySwitch` (#1311): every round must hand the
/// storage to a process that was already running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an OF_WORKERD_BIN with --do-standby"]
async fn repeated_standby_switches_under_writes_keep_databases_sound() {
    switch_soak(true).await;
}

/// Standby activations so far in this process: how many, and the seconds
/// they took together.
fn activations() -> (u64, f64) {
    let text = of_host::metrics::registry().render();
    let get = |suffix: &str| {
        text.lines()
            .find(|l| {
                l.starts_with(&format!("of_host_do_switch_stage_seconds_{suffix}{{"))
                    && l.contains("stage=\"swap\"")
            })
            .and_then(|l| l.rsplit(' ').next())
            .map_or(0.0, |v| v.parse::<f64>().unwrap())
    };
    (get("count") as u64, get("sum"))
}

async fn switch_soak(standby: bool) {
    // Raise for a longer soak.
    let rounds: u64 = std::env::var("OF_SWITCH_SOAK_ROUNDS")
        .map_or(6, |v| v.parse().expect("OF_SWITCH_SOAK_ROUNDS"));
    init_logs();
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;
    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE_WRITER, "2026-09-08");
    let plc = holder("soak", store.clone());
    let assembler = Arc::new(CopyAssembler::default());
    let mut soak_deps = deps(store.clone(), plc.clone(), &fx.dir.path().join("snap-tmp"));
    if standby {
        soak_deps.assembler = Some(assembler.clone());
    }
    let h = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        soak_deps,
        of_host::supervisor::SupervisorParams {
            do_standby: standby,
            ..test_params()
        },
    );
    let rt = h.runtime();
    wait_state(&rt, TenantState::Ready, Duration::from_secs(20)).await;
    let get = |path: String| {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], worker_port(&rt)));
        async move { http_get(addr, "wf.test", &path, &[]).await }
    };

    let mut ids = Vec::new();
    for _ in 0..4 {
        let (st, _, body) = get("/create".into()).await;
        assert_eq!(st, 200, "create failed: {body}");
        ids.push(body.split('"').nth(3).expect("instance id").to_string());
    }
    let scope = of_host::do_placement::PlacementScope {
        tenant: "t1".into(),
        worker: WORKER_ID.into(),
        class_key: WF_UKEY.into(),
        class_dir: r1.tenant_dir.join(WORKER_ID).join(WF_UKEY),
    };
    let snapshot = |seq: u64| {
        let epoch = plc.record(&scope).unwrap().expect("lease").epoch;
        of_host::do_snapshot::upload_snapshot(
            &store,
            &plc,
            &scope,
            of_host::do_placement::PlacementEpoch(epoch),
            seq,
            &fx.dir.path().join("soak-tmp"),
            of_host::do_placement_store::SnapKind::Periodic,
            None,
        )
        .expect("snapshot")
    };
    let skipped_before = scans_skipped();
    let activated_before = activations();

    for round in 1..=rounds {
        snapshot(round);
        // Write past the snapshot, then switch mid-write.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut next = render_wf_spec(&fx, round + 1, WF_MODULE_WRITER, "2026-09-08").spec;
        if standby {
            // What a prewarm re-assembles from.
            next.relaunch = Some(of_host::spec::RelaunchCtx {
                tenant: tenant("t1", vec![]),
                revision: round + 1,
            });
            *assembler.0.lock().unwrap() = Some((next.clone(), 0));
        }
        let digest = next.config_digest.clone();
        h.send(SupervisorCmd::Apply(Box::new(next))).await;
        let t0 = std::time::Instant::now();
        while rt.state() != TenantState::Ready
            || rt.serving_digest().as_deref() != Some(digest.as_str())
        {
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "round {round}: switch stuck in {:?}",
                rt.state()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let n = assert_databases_sound(&scope.class_dir, &format!("round {round}"));
        assert!(n >= ids.len(), "round {round}: only {n} databases");
        // The first status call wakes each engine so it resumes writing.
        for id in &ids {
            let (st, _, body) = get(format!("/status?id={id}")).await;
            assert_eq!(st, 200, "round {round}: {id} lost: {body}");
            assert!(!body.contains("errored"), "round {round}: {id}: {body}");
        }
        eprintln!(
            "round {round}: switched in {:?}, {n} databases sound",
            t0.elapsed()
        );
    }
    // A generation that does not exit cleanly is scanned in full, so not
    // every round has to skip, but the skip path must have been used.
    let skips = scans_skipped() - skipped_before;
    eprintln!("{skips} of {rounds} switches skipped the scan");
    assert!(skips > 0, "no switch took the path under test");
    if standby {
        let (count, seconds) = activations();
        let count = count - activated_before.0;
        eprintln!(
            "{count} activations, {:.3} s on average",
            (seconds - activated_before.1) / count.max(1) as f64
        );
        assert_eq!(count, rounds, "a round did not use the standby process");
    }

    let t0 = std::time::Instant::now();
    for id in &ids {
        loop {
            let (_, _, body) = get(format!("/status?id={id}")).await;
            if body.contains("verified-300") {
                break;
            }
            assert!(!body.contains("errored"), "{id}: {body}");
            assert!(
                t0.elapsed() < Duration::from_secs(150),
                "{id} stuck: {body}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    // A snapshot taken now passes the full verification of a restore.
    let snap = snapshot(rounds + 1);
    let copy = of_host::do_placement::PlacementScope {
        class_dir: fx.dir.path().join("restored").join(WF_UKEY),
        ..scope.clone()
    };
    std::fs::create_dir_all(copy.class_dir.parent().unwrap()).unwrap();
    assert!(of_host::do_snapshot::restore_snapshot(&store, &snap, &copy, false, None).unwrap());
    assert!(assert_databases_sound(&copy.class_dir, "restored copy") >= ids.len());

    h.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(15)).await;
    h.join().await;
    assert_databases_sound(&scope.class_dir, "after stop");
}

fn tenant_counter(name: &str) -> u64 {
    let prefix = format!("{name}{{tenant=\"t1\"}} ");
    of_host::metrics::registry()
        .render()
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()).map(str::to_owned))
        .map_or(0, |v| v.trim().parse::<f64>().unwrap() as u64)
}

/// The largest database under `dir` — the class's DO storage.
fn largest_sqlite(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sqlite"))
        .max_by_key(|p| std::fs::metadata(p).unwrap().len())
        .unwrap_or_else(|| panic!("no database in {}", dir.display()))
}

/// Grow a stopped DO's database to about `mb` MiB of incompressible rows,
/// in bounded transactions so the WAL never holds more than one batch.
fn grow_sqlite(db: &Path, mb: u64) -> u64 {
    let c = rusqlite::Connection::open(db).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS of_ci_bulk(id INTEGER PRIMARY KEY, b BLOB NOT NULL)",
    )
    .unwrap();
    let mut left = mb;
    while left > 0 {
        let n = left.min(64);
        c.execute_batch("BEGIN").unwrap();
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
             INSERT INTO of_ci_bulk(b) SELECT randomblob(1048576) FROM n",
            [n as i64],
        )
        .unwrap();
        c.execute_batch("COMMIT").unwrap();
        left -= n;
    }
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let rows: i64 = c
        .query_row("SELECT count(*) FROM of_ci_bulk", [], |r| r.get(0))
        .unwrap();
    drop(c);
    rows as u64
}

fn bulk_rows(db: &Path) -> u64 {
    let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    let rows: i64 = c
        .query_row("SELECT count(*) FROM of_ci_bulk", [], |r| r.get(0))
        .unwrap();
    rows as u64
}

async fn wait_complete(port: u16, inst: &str, within: Duration) {
    let t0 = std::time::Instant::now();
    loop {
        let (_, _, body) = http_get(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            "wf.test",
            &format!("/status?id={inst}"),
            &[],
        )
        .await;
        if body.contains("\"status\":\"complete\"") {
            assert!(
                body.contains("\"output\":\"a-b-done\""),
                "output wrong: {body}"
            );
            return;
        }
        assert!(!body.contains("errored"), "{inst}: {body}");
        assert!(t0.elapsed() < within, "{inst} not complete: {body}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// opencounter outage (2026-12-23): a host upgrade restarted a tenant
/// whose DO class held ~1.6 GiB of SQLite. The old host wrote no
/// clean-exit proof, so the new one scanned the class in full; the cold
/// scan took ~90 s, past the pipeline's 30 s total budget, and the claim
/// gate refused the whole tenant (503 for ~4 minutes) until a retry ran
/// on a warm page cache.
///
/// One large class (`OF_LARGE_DO_MB`, default 2048) through both restart
/// paths with a real workerd:
/// 1. no proof (pre-proof host or crash) → full scan that outlasts a
///    deliberately tiny total budget; the tenant must come up on the
///    first attempt with every row intact;
/// 2. graceful restart → proof → no scan; the tenant must be serving
///    again within seconds regardless of the class size.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn large_do_restart_comes_back_quickly() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");
    let _wd_guard = WORKERD_TEST_LOCK.lock().await;
    let size_mb: u64 = std::env::var("OF_LARGE_DO_MB")
        .ok()
        .map(|v| v.parse().expect("OF_LARGE_DO_MB"))
        .unwrap_or(2048);

    let fx = Fixture::new();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let r1 = render_wf_spec(&fx, 1, WF_MODULE, "2026-09-08");
    let tenant_dir = r1.tenant_dir.clone();
    let clean_marker = tenant_dir.join(WORKER_ID).join(format!(
        "{WF_UKEY}{}",
        of_host::do_placement::CLEAN_EXIT_SUFFIX
    ));
    let engine_dir = tenant_dir.join(WORKER_ID).join(WF_UKEY);
    let snap_tmp = fx.dir.path().join("snap-tmp");

    // --- gen 1: a finished instance + a committed baseline ---
    let plc_a = holder("big-a", store.clone());
    let h1 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r1.spec,
        deps(store.clone(), plc_a.clone(), &snap_tmp),
        test_params(),
    );
    let rt1 = h1.runtime();
    wait_state(&rt1, TenantState::Ready, Duration::from_secs(20)).await;
    let port = worker_port(&rt1);
    let (st, _, body) = http_get(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        "wf.test",
        "/create",
        &[],
    )
    .await;
    assert_eq!(st, 200, "create failed: {body}");
    let inst = body
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("instance id")
        .to_string();
    wait_complete(port, &inst, Duration::from_secs(30)).await;
    let scope = of_host::do_placement::PlacementScope {
        tenant: "t1".into(),
        worker: WORKER_ID.into(),
        class_key: WF_UKEY.into(),
        class_dir: engine_dir.clone(),
    };
    let epoch = plc_a.record(&scope).unwrap().expect("gen-1 lease").epoch;
    of_host::do_snapshot::upload_snapshot(
        &store,
        &plc_a,
        &scope,
        of_host::do_placement::PlacementEpoch(epoch),
        1,
        &fx.dir.path().join("baseline-tmp"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("baseline snapshot");
    h1.send(SupervisorCmd::Stop).await;
    wait_state(&rt1, TenantState::Stopped, Duration::from_secs(10)).await;
    h1.join().await;

    // The class grows far past its snapshot, as a busy DO does between
    // periodic snapshots.
    let db = largest_sqlite(&engine_dir);
    let t_grow = std::time::Instant::now();
    let rows = grow_sqlite(&db, size_mb);
    let db_len = std::fs::metadata(&db).unwrap().len();
    eprintln!(
        "grew {} to {} MiB ({rows} rows) in {:?}",
        db.display(),
        db_len >> 20,
        t_grow.elapsed()
    );
    assert!(db_len >= size_mb << 20, "database only {db_len} bytes");

    // --- gen 2: no proof → full content scan ---
    assert!(clean_marker.exists(), "clean stop wrote no proof");
    std::fs::remove_file(&clean_marker).unwrap();
    let mut tight = test_params();
    tight.do_pipeline.total_budget = Duration::from_secs(1);
    let budget = tight.do_pipeline.total_budget;
    let skipped_before = scans_skipped();
    let newer_before = tenant_counter("of_host_do_restore_local_newer_total");
    let plc_b = holder("big-b", store.clone());
    let r2 = render_wf_spec(&fx, 2, WF_MODULE, "2026-09-08");
    let t0 = std::time::Instant::now();
    let h2 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r2.spec,
        deps(store.clone(), plc_b.clone(), &snap_tmp),
        tight,
    );
    let rt2 = h2.runtime();
    // Before the fix this never became Ready: every attempt's scan
    // spent the budget and the claim gate refused the tenant.
    wait_state(&rt2, TenantState::Ready, Duration::from_secs(600)).await;
    let scanned_launch = t0.elapsed();
    eprintln!("unclean restart (full scan of {size_mb} MiB) Ready in {scanned_launch:?}");
    assert_eq!(
        tenant_counter("of_host_do_restore_local_newer_total") - newer_before,
        1,
        "the proof-less restart must scan the class and keep it"
    );
    assert_eq!(
        scans_skipped(),
        skipped_before,
        "nothing may skip the scan here"
    );
    assert!(
        scanned_launch > budget,
        "the scan finished inside the {budget:?} budget, so this run no longer \
         reproduces the outage; raise OF_LARGE_DO_MB"
    );
    let port = worker_port(&rt2);
    wait_complete(port, &inst, Duration::from_secs(30)).await;
    h2.send(SupervisorCmd::Stop).await;
    wait_state(&rt2, TenantState::Stopped, Duration::from_secs(15)).await;
    h2.join().await;

    // --- gen 3: graceful restart → proof → no scan ---
    assert!(clean_marker.exists(), "clean stop wrote no proof");
    let plc_c = holder("big-c", store.clone());
    let r3 = render_wf_spec(&fx, 3, WF_MODULE, "2026-09-08");
    let t0 = std::time::Instant::now();
    let h3 = of_host::supervisor::spawn_supervisor(
        TenantRuntime::new("t1"),
        r3.spec,
        deps(store.clone(), plc_c.clone(), &snap_tmp),
        test_params(),
    );
    let rt3 = h3.runtime();
    wait_state(&rt3, TenantState::Ready, Duration::from_secs(20)).await;
    let clean_launch = t0.elapsed();
    eprintln!("clean restart of a {size_mb} MiB class Ready in {clean_launch:?}");
    assert_eq!(
        scans_skipped() - skipped_before,
        1,
        "a graceful restart must skip the content scan"
    );
    assert!(
        clean_launch < Duration::from_secs(10),
        "graceful restart of a large class took {clean_launch:?}"
    );
    assert!(
        !clean_marker.exists(),
        "the one-shot proof survived the launch"
    );
    wait_complete(worker_port(&rt3), &inst, Duration::from_secs(30)).await;
    h3.send(SupervisorCmd::Stop).await;
    wait_state(&rt3, TenantState::Stopped, Duration::from_secs(15)).await;
    h3.join().await;

    assert_eq!(bulk_rows(&db), rows, "rows lost across the restarts");
    assert_databases_sound(&engine_dir, "after the large-class restarts");
}
