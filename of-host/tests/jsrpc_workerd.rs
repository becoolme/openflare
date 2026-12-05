//! Real-workerd JSRPC smoke: tenant service bindings carry capnp RPC,
//! not just `fetch`.
//!
//! What unit tests and the capnp golden cannot prove and this does:
//! - a plain `{"type":"service"}` binding onto another worker of the
//!   same tenant invokes custom `WorkerEntrypoint` methods end to end
//!   (`env.CALLEE.add(2, 3)` — never an HTTP round trip), and structured
//!   clones round-trip both ways;
//! - `env.CALLEE.fetch(request)` still reaches the target's fetch
//!   handler through the same RPC channel;
//! - a named-entrypoint binding (`services[].entrypoint`) invokes
//!   methods on that named class with `ctx.props` delivered — the
//!   signed props payload crosses the wire.
//!
//! The render is the REAL `of_config::render_tenant_config` output for
//! a two-worker tenant; post-processing is limited to retargeting unix
//! sockets onto TCP (the sandbox forbids unix binds) — same contract as
//! the other real-workerd smokes.
//!
//! Gated on `OF_WORKERD_BIN` — absent → explicit skip with a printed
//! reason, never silently green:
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-host \
//!     --test jsrpc_workerd -- --include-ignored

mod common;

use common::hyperdrive::*;
use of_config::{
    render_tenant_config, DeployManifest, EmbedKind, TenantRenderInput, VersionBundle,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::TenantDesired;

const W_CALLEE: &str = "wcallee";
const W_CALLER: &str = "wcaller";

/// The RPC target: default export IS a `WorkerEntrypoint` class with
/// custom methods plus a fetch handler; `Named` is a second exported
/// entrypoint class reached through the named-entrypoint binding.
const MOD_CALLEE: &str = r#"import { WorkerEntrypoint } from "cloudflare:workers";

export default class extends WorkerEntrypoint {
  async fetch(req) {
    return new Response("callee-fetch");
  }
  async add(a, b) {
    return a + b;
  }
  async echo(obj) {
    return obj;
  }
}

export class Named extends WorkerEntrypoint {
  async greet(name) {
    return "hello " + name + " props:" + JSON.stringify(this.ctx.props);
  }
}
"#;

/// The caller: plain object default export; each route exercises one
/// RPC surface and returns the outcomes as JSON.
const MOD_CALLER: &str = r#"export default {
  async fetch(req, env) {
    const p = new URL(req.url).pathname;
    try {
      if (p === "/rpc") {
        const sum = await env.CALLEE.add(2, 3);
        const echo = await env.CALLEE.echo({ x: [1, { y: 2 }] });
        const r = await env.CALLEE.fetch(new Request("http://callee/"));
        const body = await r.text();
        return Response.json({ sum, echo, body });
      }
      if (p === "/named") {
        const g = await env.NAMED.greet("jsrpc");
        return Response.json({ g });
      }
      return new Response("not found", { status: 404 });
    } catch (e) {
      return Response.json({ error: String(e && e.message || e) }, { status: 500 });
    }
  }
}
"#;

fn mk(module: &str) -> VersionBundle {
    VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "main.js",
            "modules": { "main.js": module },
            "compatibilityDate": "2026-09-08",
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap()
}

#[test]
#[ignore = "needs OF_WORKERD_BIN"]
fn service_binding_carries_jsrpc_end_to_end() {
    let Some(bin) = workerd_bin() else {
        eprintln!("SKIP: OF_WORKERD_BIN not set");
        return;
    };
    let Some(root) = smoke_root("of-jsrpc") else {
        return;
    };
    let dir = root.as_path().join("gen");
    std::fs::create_dir_all(&dir).unwrap();

    let b_callee = mk(MOD_CALLEE);
    let b_caller = mk(MOD_CALLER);
    let tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "t1",
        "workers": [
            {
                "workerId": W_CALLEE, "name": "callee",
                "activeVersion": {
                    "versionId": "v-callee-1",
                    "artifactDigest": b_callee.digest(),
                    "compatibilityDate": "2026-09-08",
                    "compatibilityFlags": []
                },
                "bindings": [],
                "routes": [{"hostname": "callee.test"}],
                "crons": [], "queueConsumers": [], "durableObjectClasses": [],
                "quotas": {"cpuMs": 50, "memoryMb": 128,
                           "subrequests": 100, "outboundConnections": 16}
            },
            {
                "workerId": W_CALLER, "name": "caller",
                "activeVersion": {
                    "versionId": "v-caller-1",
                    "artifactDigest": b_caller.digest(),
                    "compatibilityDate": "2026-09-08",
                    "compatibilityFlags": []
                },
                "bindings": [
                    {"type": "service", "name": "CALLEE", "workerId": W_CALLEE},
                    {"type": "service", "name": "NAMED", "workerId": W_CALLEE,
                     "entrypoint": "Named", "props": {"k": "v"}}
                ],
                "routes": [{"hostname": "caller.test"}],
                "crons": [], "queueConsumers": [], "durableObjectClasses": [],
                "quotas": {"cpuMs": 50, "memoryMb": 128,
                           "subrequests": 100, "outboundConnections": 16}
            }
        ]
    }))
    .unwrap();

    let params = smoke_params();
    let out = render_tenant_config(&TenantRenderInput {
        tenant: &tenant,
        revision: 1,
        bundles: &[b_callee.clone(), b_caller.clone()],
        params: &params,
    })
    .unwrap();

    // Structural assertions on the render itself: the plain binding is
    // a bare service designator, the named one carries entrypoint+props.
    for needle in [
        "(name = \"CALLEE\", service = (name = \"worker-wcallee\"))",
        "entrypoint = \"Named\"",
    ] {
        assert!(
            out.text.contains(needle),
            "render must contain {needle}:\n{}",
            out.text
        );
    }

    // Materialize every embed — system modules from the facade dist,
    // bundle modules per owning worker.
    let manifest_raw = std::fs::read_to_string(facade_root().join("manifest.json")).unwrap();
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
                    .unwrap_or_else(|| panic!("{service_name} missing from manifest"));
                let m = modules
                    .iter()
                    .find(|m| m["name"].as_str().unwrap() == module_name)
                    .unwrap_or_else(|| panic!("{service_name}/{module_name} not in manifest"));
                let src = facade_root().join("..").join(m["dist"].as_str().unwrap());
                let bytes =
                    std::fs::read(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
                assert_eq!(
                    format!("{:x}", Sha256::digest(&bytes)),
                    embed.digest,
                    "embed digest drift — regenerate facade/dist"
                );
                std::fs::write(&dst, bytes).unwrap();
            }
            EmbedKind::BundleModule {
                worker_id,
                module_name,
            } => {
                assert_eq!(module_name, "main.js");
                let m = match worker_id.as_str() {
                    W_CALLEE => MOD_CALLEE,
                    W_CALLER => MOD_CALLER,
                    other => panic!("unexpected worker embed {other}"),
                };
                std::fs::write(&dst, m).unwrap();
            }
            EmbedKind::VendoredModule { name } => {
                let bytes = of_config::workflows::vendored_bytes(name)
                    .unwrap_or_else(|| panic!("vendored module {name}"));
                std::fs::write(&dst, bytes).unwrap();
            }
        }
    }

    // Retarget both worker sockets onto TCP — the sandbox forbids unix binds.
    let p_caller = free_port();
    let mut text = out.text.clone();
    for (sock, port) in [
        (format!("unix:sock/{W_CALLEE}.sock"), free_port()),
        (format!("unix:sock/{W_CALLER}.sock"), p_caller),
    ] {
        assert!(text.contains(&sock), "{sock} missing:\n{text}");
        text = text.replace(&sock, &format!("127.0.0.1:{port}"));
    }
    // `limits`/`maxWorkers` are fork extensions irrelevant to RPC;
    // strip both so an unpinned upstream local binary still exercises
    // the RPC paths (CI's pinned fork parses them either way).
    text = strip_limits(&text);
    text = strip_scalar(&text, "maxWorkers");
    let cfg = dir.join("cfg.capnp");
    std::fs::write(&cfg, &text).unwrap();

    // The render declares the cell's binding-backend as an external
    // service; this test never touches KV/R2-style bindings, so a dead
    // address satisfies workerd's config check without a backend.
    let log_path = dir.join("workerd.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let err = log.try_clone().unwrap();
    std::fs::create_dir_all(dir.join("sock")).unwrap();
    let child = std::process::Command::new(&bin)
        .arg("serve")
        .arg(&cfg)
        .arg("--experimental")
        .arg("--external-addr=binding-backend=127.0.0.1:1")
        .current_dir(&dir)
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(err))
        .spawn()
        .unwrap();
    let proc = WorkerProc {
        child,
        log_path,
        dir: dir.clone(),
    };
    assert!(
        wait_ready(p_caller),
        "workerd did not come up:\n{}",
        log_text(&proc)
    );

    let (st, body) = http_get(p_caller, "/rpc");
    assert_eq!(st, 200, "/rpc status — log:\n{}", log_text(&proc));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["sum"], 5, "custom method over capnp RPC: {v}");
    assert_eq!(
        v["echo"],
        json!({"x": [1, {"y": 2}]}),
        "structured clone round-trip: {v}"
    );
    assert_eq!(
        v["body"], "callee-fetch",
        "fetch over the same RPC channel: {v}"
    );

    let (st, body) = http_get(p_caller, "/named");
    assert_eq!(st, 200, "/named status — log:\n{}", log_text(&proc));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["g"], "hello jsrpc props:{\"k\":\"v\"}",
        "named entrypoint method with ctx.props: {v}"
    );
}

/// Remove `limits = (…)` capnp field spans (balanced parens) — drops a
/// field an unpinned local binary cannot parse.
fn strip_limits(text: &str) -> String {
    let needle = "limits = (";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(needle) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + needle.len()..];
        let mut depth = 1usize;
        let mut end = 0usize;
        for (i, c) in after.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(end > 0, "unbalanced parens after limits");
        rest = &after[end..];
        let tail = rest.trim_start();
        if let Some(t) = tail.strip_prefix(',') {
            rest = t;
        } else if out.trim_end().ends_with(',') {
            out.truncate(out.trim_end().len() - 1);
        }
    }
    out.push_str(rest);
    out
}

/// Remove scalar `name = <digits>` spans — fork-only scalar fields like
/// `maxWorkers` inside `workerLoader = (…)`, where the stripped field is
/// the single member so no comma fixup is needed.
fn strip_scalar(text: &str, name: &str) -> String {
    let needle = format!("{name} = ");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + needle.len()..];
        let end = after
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after.len());
        assert!(end > 0, "{name} must carry digits");
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}
