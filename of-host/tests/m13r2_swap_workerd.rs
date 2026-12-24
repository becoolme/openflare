//! MIG-13-r2 / M4: REAL workerd proof that the production prewarm
//! swap — a precompiled final config renamed over the watched binary
//! plus the comment-only env-file trigger — makes `--watch` reload and
//! emit the `of-switch` listen event on the control stream. That
//! marker is the serialized-switch completion signal; without it the
//! whole prewarm contract is unprovable.
//!
//! The test also proves the single-writer split: the twin config
//! (prewarm_variant) opens ONLY the scratch DO dirs, and real DO
//! storage is opened solely by the post-swap reload — scratch and
//! real metadata.sqlite files are asserted on both sides of the
//! marker.
//!
//! All declared sockets are rewritten to pre-allocated TCP ports —
//! unix binds are forbidden in the dev sandbox. The control stream
//! rides an inherited fd, so it is unaffected. MIG-13-r5 CORRECTION:
//! the swap is NOT address-family agnostic — `workerd --watch`
//! reloads by execve and re-binds every declared socket, which is
//! `EADDRINUSE` on unix (stale socket FILES survive the old image;
//! TCP's `SO_REUSEADDR` has no stale-pathname concept). The unix
//! proof lives in `tests/m13r5_swap_unix_workerd.rs`; this file keeps
//! TCP for the compiled-swap marker/storage contract only.
//!
//! Gated on `OF_WORKERD_BIN`:
//!   OF_WORKERD_BIN=<workerd> cargo test -p of-host \
//!     --test m13r2_swap_workerd -- --include-ignored --nocapture

mod common;

use common::*;
use of_config::{
    parse_facade_manifest, render_tenant_config, DeployManifest, EgressAllowEntry, EgressPolicy,
    EmbedKind, RuntimeParams, TenantRenderInput, VersionBundle,
};
use of_host::endpoint::WorkerEndpoint;
use of_host::launch::{ProcessWorkerdLauncher, WorkerdLauncher};
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::TenantDesired;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};

const WORKER_ID: &str = "w-do";
const CLASS_UKEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Minimal DO worker — sqlite-backed Counter + a plain fetch entry.
const MODULE: &str = r#"import { DurableObject } from "cloudflare:workers";
export class Counter extends DurableObject {
  async fetch(req) {
    const n = ((await this.ctx.storage.get("n")) ?? 0) + 1;
    await this.ctx.storage.put("n", n);
    return new Response("n=" + n);
  }
}
export default {
  async fetch(req, env) { return new Response("ok"); }
};
"#;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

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
        wfop_pepper: "m13r2-pepper".into(),
        wf_delete_addr: String::new(),
        cache_addr: String::new(),
        ae_addr: String::new(),
        heartbeat_socket: String::new(),
        // H0 contract: the marker lives in THIS socket's dir.
        waituntil_socket: "sock/of-wu.sock".into(),
        container_agent_socket: String::new(),
        container_egress_interceptor_image: String::new(),
        container_session_id: String::new(),
        container_runtime_dir: String::new(),
        log_tail: of_config::LogTailParams::default(),
        unavailable_do_classes: Default::default(),
    }
}

/// Render the DO tenant config, materialize every embed, and return
/// the final text plus the DO tenant dir.
fn render_do_config(fx: &Fixture, work_dir: &Path) -> (String, PathBuf) {
    mkdir700(work_dir);
    let tenant_dir = fx.dir.path().join("do").join("t1");
    mkdir700(&tenant_dir.join(WORKER_ID));

    let bundle = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "main.js",
            "modules": { "main.js": MODULE },
            "compatibilityDate": "2026-09-08",
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap();
    let tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "t1",
        "workers": [{
            "workerId": WORKER_ID,
            "name": "do",
            "activeVersion": {
                "versionId": "v-do-1",
                "artifactDigest": bundle.digest(),
                "compatibilityDate": "2026-09-08",
                "compatibilityFlags": []
            },
            "bindings": [{"type":"durableObject","name":"COUNTER","className":"Counter"}],
            "routes": [{"hostname": "do.test"}],
            "crons": [], "queueConsumers": [],
            "durableObjectClasses": [{
                "className": "Counter",
                "uniqueKey": CLASS_UKEY,
                "enableSql": true
            }],
            "workflows": [],
            "quotas": {"cpuMs": 50, "memoryMb": 128,
                       "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .unwrap();
    let out = render_tenant_config(&TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: &[bundle],
        params: &params(&tenant_dir),
    })
    .unwrap();
    std::fs::create_dir_all(tenant_dir.join("sock")).unwrap();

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
                assert_eq!(hex::encode(Sha256::digest(&bytes)), embed.digest);
                std::fs::write(&dst, bytes).unwrap();
            }
            EmbedKind::BundleModule { module_name, .. } => {
                assert_eq!(module_name, "main.js");
                std::fs::write(&dst, MODULE).unwrap();
            }
            EmbedKind::VendoredModule { name } => {
                let bytes = of_config::workflows::vendored_bytes(name)
                    .unwrap_or_else(|| panic!("vendored module {name}"));
                std::fs::write(&dst, bytes).unwrap();
            }
        }
    }
    (out.text, tenant_dir)
}

/// Replace every declared `unix:sock/*.sock` bind with a fresh TCP
/// port (sandbox forbids unix binds; the control stream is an fd).
/// MIG-13-r5: TCP deliberately masks the stale-pathname rebind the
/// execve reload hits on unix — see m13r5_swap_unix_workerd.rs for
/// the address-family that actually runs in production. Returns the
/// port each socket name resolved to.
fn tcpify(text: &str, names: &[&str]) -> (String, BTreeMap<String, u16>) {
    let mut text = text.to_string();
    let mut ports = BTreeMap::new();
    for name in names {
        let unix_addr = format!("unix:sock/{name}.sock");
        if !text.contains(&unix_addr) {
            continue;
        }
        let port = free_port();
        text = text.replace(&unix_addr, &format!("127.0.0.1:{port}"));
        ports.insert(name.to_string(), port);
    }
    (text, ports)
}

/// Read control lines until `needle` appears or the deadline hits.
async fn await_marker(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::UnixStream>>,
    needle: &str,
    deadline: Duration,
) -> bool {
    let end = std::time::Instant::now() + deadline;
    loop {
        match tokio::time::timeout(end - std::time::Instant::now(), lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                eprintln!("ctl: {line}");
                if line.contains(needle) {
                    return true;
                }
            }
            _ => return false,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OF_WORKERD_BIN"]
async fn watch_compiled_swap_emits_marker_and_opens_real_storage() {
    init_logs();
    let bin = std::env::var("OF_WORKERD_BIN").expect("OF_WORKERD_BIN unset");
    assert!(Path::new(&bin).exists(), "OF_WORKERD_BIN missing: {bin}");

    let fx = Fixture::new();
    let work_dir = fx.dir.path().join("work").join("t1").join("gen-1");
    let (final_text, tenant_dir) = render_do_config(&fx, &work_dir);

    // The twin: scratch disk paths, marker stripped.
    let scratch = work_dir.join("prewarm-disks");
    let (twin_text, marker_stripped) =
        of_config::check::prewarm_variant(&final_text, &scratch).expect("twin renders");
    assert!(marker_stripped, "twin must not carry of-switch");
    assert!(
        !twin_text.contains(tenant_dir.to_str().unwrap()),
        "twin leaked a live DO dir"
    );

    // Every declared bind → TCP (final still carries the marker so we
    // can watch it land post-swap).
    let sock_names = [
        WORKER_ID.to_string(),
        format!("{WORKER_ID}-wfops"),
        format!("{WORKER_ID}-cron"),
        "of-wu".to_string(),
        // The marker's file stem differs from its socket name —
        // `of-switch` listens on `<probe-dir>/of-sw.sock` and
        // tcpify keys on the file stem.
        of_config::capnp::SWITCH_MARKER_FILE
            .strip_suffix(".sock")
            .unwrap()
            .to_string(),
    ];
    let sock_names: Vec<&str> = sock_names.iter().map(|s| s.as_str()).collect();
    let (final_tcp, ports) = tcpify(&final_text, &sock_names);
    let (twin_tcp, _) = tcpify(&twin_text, &sock_names);
    assert!(ports.contains_key(WORKER_ID), "worker socket rendered");
    assert!(
        final_tcp.contains("\"of-switch\""),
        "final config must declare the marker"
    );

    // Compile both configs before launch exactly like the supervisor's
    // prewarm episode. The warm process starts on the encoded twin;
    // the encoded final is already complete when the swap begins.
    let files = of_host::prewarm::PrewarmFiles::new(&work_dir);
    std::fs::write(&files.live_text, twin_tcp.as_bytes()).unwrap();
    std::fs::write(&files.final_text, final_tcp.as_bytes()).unwrap();
    of_host::prewarm::write_initial_trigger(&files).unwrap();
    of_host::prewarm::compile_configs(
        Path::new(&bin),
        &files,
        true,
        None,
        &BTreeMap::new(),
        of_config::isolation::ProcessRlimits::INHERITED,
    )
    .await
    .expect("twin and final configs compile");

    let mut worker_classes = BTreeMap::new();
    worker_classes.insert(WORKER_ID.to_string(), vec![CLASS_UKEY.to_string()]);
    let spec = of_host::spec::TenantLaunchSpec {
        tenant_id: "t1".into(),
        binary: PathBuf::from(&bin),
        config_path: files.live_binary.clone(),
        config_digest: "m13r2".into(),
        work_dir: work_dir.clone(),
        external_addrs: vec![],
        env: BTreeMap::new(),
        base_env: BTreeMap::new(),
        images_endpoints: Default::default(),
        worker_endpoints: BTreeMap::from([(
            WORKER_ID.to_string(),
            WorkerEndpoint::Tcp(format!("127.0.0.1:{}", ports[WORKER_ID]).parse().unwrap()),
        )]),
        qconsumer_endpoints: BTreeMap::new(),
        wfops_endpoints: BTreeMap::new(),
        cron_endpoints: BTreeMap::new(),
        wfop_tokens: BTreeMap::new(),
        limits: of_host::spec::ResourceLimits::default(),
        heartbeat_endpoint: None,
        waituntil_endpoint: ports
            .get("of-wu")
            .map(|p| WorkerEndpoint::Tcp(format!("127.0.0.1:{p}").parse().unwrap())),
        extra_args: vec![
            "--experimental".into(),
            "--watch".into(),
            "--binary".into(),
            files.env_file_arg(),
        ],
        relaunch: None,
        do_storage: Some(of_host::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes,
            transfer_sources: Default::default(),
        }),
        generation: 1,
        isolation: None,
    };

    let mut launched = ProcessWorkerdLauncher::default()
        .launch(&spec)
        .await
        .expect("warm workerd launches");
    let pid = launched.pid;
    let mut lines = BufReader::new(launched.control).lines();

    // Boot: wait for the twin's first listen — proves the twin config
    // is live BEFORE the swap (a delayed first load could otherwise
    // coalesce the swap and prove nothing about reload).
    assert!(
        await_marker(&mut lines, "\"socket\":\"sock-", Duration::from_secs(20)).await,
        "twin worker socket never listened"
    );

    // Single-writer proof, warm side: scratch storage exists, real
    // storage untouched.
    let scratch_class = scratch.join("disk-0").join(CLASS_UKEY);
    let real_class = tenant_dir.join(WORKER_ID).join(CLASS_UKEY);
    wait_for(
        || scratch_class.join("metadata.sqlite").exists(),
        Duration::from_secs(10),
        "scratch DO metadata.sqlite",
    )
    .await;
    assert!(
        !real_class.exists(),
        "warm gen opened real DO storage: {}",
        real_class.display()
    );

    // M4: install the already compiled final artifact and fire the
    // trigger — the exact activation swap_finalize uses.
    of_host::prewarm::activate_compiled_config(&files).unwrap();

    // The marker lands iff --watch reloaded on the trigger.
    assert!(
        await_marker(
            &mut lines,
            "\"socket\":\"of-switch\"",
            Duration::from_secs(20)
        )
        .await,
        "no of-switch listen after compiled swap — --watch missed it"
    );
    assert!(pid_alive(pid), "same process must survive the reload");

    // Post-marker: REAL DO storage is now open under the same process.
    wait_for(
        || real_class.join("metadata.sqlite").exists(),
        Duration::from_secs(10),
        "real DO metadata.sqlite post-swap",
    )
    .await;

    of_host::launch::terminate_child(&mut launched.child, pid, Duration::from_secs(2)).await;
    eprintln!("M13R2-SWAP-OK compiled-config reload, marker seen, storage split proven");
}
