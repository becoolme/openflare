//! Worker log collection: every tenant worker gets a platform tail
//! worker (`tails = [...]`), the shared `of-logsink` external is
//! emitted once, platform/system workers never get a tail, and the
//! disabled default renders byte-identically to the legacy output.

mod common;

use common::*;
use of_config::*;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

fn enabled_params() -> RuntimeParams {
    let mut p = runtime_params();
    p.log_tail = LogTailParams {
        sink_addr: "127.0.0.1:9494".into(),
        pepper: "pepper-1".into(),
        cell_id: String::new(),
    };
    p
}

#[test]
fn logs_disabled_emits_nothing() {
    let t = tenant();
    let params = runtime_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(!r.text.contains("of-tail"), "{}", r.text);
    assert!(!r.text.contains("tails ="), "{}", r.text);
    assert!(!r.text.contains("of-logsink"), "{}", r.text);
    assert!(r.external_addrs.iter().all(|a| a.service != "of-logsink"));
}

#[test]
fn logs_every_tenant_worker_has_tail_and_one_sink() {
    let t = tenant();
    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    let out = &r.text;
    assert_eq!(
        out.matches("name = \"of-logsink\", external = (").count(),
        1,
        "{out}"
    );
    for w in &t.workers {
        let id = &w.worker_id;
        assert!(
            out.contains(&format!("tails = [(name = \"of-tail-{id}\")]")),
            "worker {id} missing tails\n{out}"
        );
        assert!(
            out.contains(&format!("(name = \"of-tail-{id}\", worker = (")),
            "tail service for {id} missing"
        );
        // Identity + token bound from config, token == HMAC of id.
        let token = log_token("pepper-1", id);
        assert!(out.contains(&format!("(name = \"WORKER_ID\", text = \"{id}\")")));
        assert!(out.contains(&format!("(name = \"TOKEN\", text = \"{token}\")")));
    }
    assert_eq!(out.matches("tails = [").count(), t.workers.len());
    let addr = r
        .external_addrs
        .iter()
        .find(|a| a.service == "of-logsink")
        .expect("sink addr");
    assert_eq!(addr.address, "127.0.0.1:9494");
}

#[test]
fn logs_tail_workers_never_tail_themselves_or_system_workers() {
    let t = tenant();
    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    // Tail service blocks carry no `tails =` and use deny-all outbound.
    for w in &t.workers {
        let id = &w.worker_id;
        let start = r
            .text
            .find(&format!("(name = \"of-tail-{id}\", worker = ("))
            .unwrap();
        let rest = &r.text[start..];
        let end = rest.find("\n    )),").unwrap();
        let block = &rest[..end];
        assert!(!block.contains("tails ="), "{block}");
        assert!(
            block.contains(&format!(
                "globalOutbound = (name = \"{}\", entrypoint = \"{}\")",
                params.deny_outbound.service, params.deny_outbound.entrypoint
            )),
            "{block}"
        );
        // Only the sink service binding exists.
        assert_eq!(block.matches("service =").count(), 1, "{block}");
    }
    // Number of `tails =` equals the tenant worker count: system
    // workers (facades, egress, router) carry none.
    assert_eq!(r.text.matches("tails = [").count(), t.workers.len());
}

#[test]
fn logs_tokens_are_per_worker_and_per_pepper() {
    assert_ne!(log_token("p", "w1"), log_token("p", "w2"));
    assert_ne!(log_token("p", "w1"), log_token("q", "w1"));
    assert_eq!(log_token("p", "w1"), log_token("p", "w1"));
    assert_eq!(log_token("p", "w1").len(), 64);
}

#[test]
fn logs_sink_without_pepper_fails_closed() {
    let t = tenant();
    let mut params = enabled_params();
    params.log_tail.pepper = String::new();
    assert!(render_tenant_config(&input(&t, &bs(), &params)).is_err());
}

#[test]
fn logs_render_is_deterministic() {
    let t = tenant();
    let params = enabled_params();
    let a = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    let b = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert_eq!(a.digest, b.digest);
}

#[test]
fn logs_cell_id_binding_is_emitted_only_when_available() {
    let t = tenant();
    let mut params = enabled_params();
    params.log_tail.cell_id = "cell-1".into();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(
        r.text.contains("(name = \"CELL_ID\", text = \"cell-1\")"),
        "{}",
        r.text
    );

    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(!r.text.contains("(name = \"CELL_ID\","), "{}", r.text);
}

// Execute the exact embedded worker module with node when a node binary is
// available. This is a behavior test of the shipped artifact, not a string
// snapshot: redaction, correlation ids, metadata nulls, and field flattening.
#[test]
fn tail_worker_behavior_enriches_and_redacts_records() {
    let harness = of_config::logs::TAIL_WORKER_JS.replacen(
        "export default",
        "const tailWorker =",
        1,
    ) + r#"
const calls = [];
const env = {
  OBS: "{}",
  CELL_ID: "cell-a",
  WORKER_ID: "team:w",
  TOKEN: "tok",
  SINK: { async fetch(url, init) { calls.push({ url, init }); return new Response("ok"); } },
};
const fetchEvent = {
  eventTimestamp: 1700000000123,
  outcome: "ok",
  cpuTime: 3,
  wallTime: 8,
  scriptVersion: { id: "version-1" },
  entrypoint: "default",
  scriptName: null,
  logs: [{
    level: "log",
    timestamp: 1700000000100,
    message: [{ userId: "u1", nested: { depth2: "v", depth3: { x: 1 } }, long: "x".repeat(300) }],
  }],
  exceptions: [],
  event: {
    request: {
      method: "GET",
      url: "https://example.com/path?token=secret&x=1&token=again#frag",
      headers: {
        "cf-connecting-ip": "203.0.113.7",
        "user-agent": "ua",
        authorization: "REDACTED",
        "x-secret": "must-not-ship",
      },
      cf: { country: "US", city: "Austin", clientIp: "10.0.0.1" },
    },
    response: { status: 201 },
  },
};
const cronEvent = {
  eventTimestamp: 1700000000222,
  outcome: "ok",
  logs: [],
  exceptions: [],
  event: { cron: "*/5 * * * *", scheduledTime: 1700000000000 },
};
await tailWorker.tail([fetchEvent, cronEvent], env);
if (calls.length !== 1) throw new Error("expected one sink call");
const body = JSON.parse(calls[0].init.body);
const outcome = body.records.find((r) => r.kind === "outcome");
const cron = body.records.find((r) => r.kind === "cron" && r.meta);
const log = body.records.find((r) => r.kind === "log");
if (!outcome || !cron || !log) throw new Error("missing expected records");
if (!outcome.invocationId || log.invocationId !== outcome.invocationId) throw new Error("bad invocation correlation");
if (cron.invocationId === outcome.invocationId) throw new Error("invocation ids are not per invocation");
if (outcome.meta.url.includes("secret") || outcome.meta.url.includes("again")) throw new Error("query value leaked");
if (!outcome.meta.url.includes("token=[REDACTED]") || outcome.message.includes("secret")) throw new Error("query redaction missing");
if (outcome.meta.method !== "GET" || outcome.meta.status !== 201 || outcome.meta.cpuMs !== 3 || outcome.meta.wallMs !== 8) throw new Error("bad outcome metadata");
if (outcome.meta.scriptVersion !== "version-1" || outcome.meta.entrypoint !== "default" || outcome.meta.colo !== "cell-a") throw new Error("bad runtime identity metadata");
if (outcome.meta.clientIp !== "203.0.113.7") throw new Error("clientIp must come only from cf-connecting-ip");
if (outcome.meta.geo.country !== "US" || outcome.meta.geo.clientIp !== undefined) throw new Error("bad geo extraction");
if (outcome.meta.headers["user-agent"] !== "ua" || outcome.meta.headers.authorization || outcome.meta.headers["x-secret"]) throw new Error("header allowlist violated");
if (log.fields.userId !== "u1" || log.fields["nested.depth2"] !== "v" || typeof log.fields["nested.depth3"] !== "string") throw new Error("bad structured field flattening");
if (log.fields.long.length >= 300) throw new Error("structured field value was not bounded");
if (cron.meta.trigger !== "cron" || cron.meta.cron !== "*/5 * * * *" || cron.meta.method !== null || cron.meta.scriptVersion !== null) throw new Error("bad cron metadata/nulls");
console.log(JSON.stringify({ records: body.records.length }));
"#;
    let path = std::env::temp_dir().join(format!(
        "of-tail-worker-test-{}-{}.mjs",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, harness).unwrap();
    let out = std::process::Command::new("node").arg(&path).output();
    let _ = std::fs::remove_file(&path);
    let Ok(out) = out else {
        eprintln!("node is unavailable; skipping embedded tail-worker behavior test");
        return;
    };
    assert!(
        out.status.success(),
        "node harness failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
