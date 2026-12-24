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
        request_body_kill_switch: false,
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

fn obs_reqbody() -> snapshot_protocol::compute_desired::ObservabilityDesired {
    snapshot_protocol::compute_desired::ObservabilityDesired {
        enabled: true,
        logs_enabled: true,
        head_sampling_rate_ppm: 1_000_000,
        invocation_logs: true,
        request_body_capture: true,
        request_body_max_bytes: Some(1024),
        request_body_mask_contact: false,
        traffic_analytics: None,
    }
}

#[test]
fn reqbody_capture_renders_module_and_tail_token_only_when_effective() {
    let mut t = tenant();
    t.workers[0].observability = Some(obs_reqbody());
    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    let out = &r.text;
    let wid = t.workers[0].worker_id.clone();
    // Entry wrapper imports the capture module, configured bound and
    // contact setting baked in; tail gets the matching carrier token.
    assert!(out.contains("of-reqbody.mjs"), "{out}");
    assert!(out.contains("const __RB_MAX = 1024;"), "{out}");
    assert!(out.contains("const __RB_MASK_CONTACT = false;"), "{out}");
    let token = of_config::request_body::capture_token("pepper-1", &wid);
    assert!(
        out.contains(&format!("(name = \"BODY_TOKEN\", text = \"{token}\")")),
        "{out}"
    );
    // The second worker did not opt in: no token for it.
    let other = of_config::request_body::capture_token("pepper-1", &t.workers[1].worker_id);
    assert!(!out.contains(&other), "{out}");
}

#[test]
fn reqbody_capture_off_by_default_and_kill_switch_overrides() {
    // Default tenant (no observability opt-in): no capture module and
    // no BODY_TOKEN anywhere.
    let t = tenant();
    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(!r.text.contains("of-reqbody.mjs"), "{}", r.text);
    assert!(!r.text.contains("(name = \"BODY_TOKEN\""), "{}", r.text);

    // Kill switch on: even an opted-in worker renders legacy config.
    let mut t = tenant();
    t.workers[0].observability = Some(obs_reqbody());
    let mut params = enabled_params();
    params.log_tail.request_body_kill_switch = true;
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(!r.text.contains("of-reqbody.mjs"), "{}", r.text);
    assert!(!r.text.contains("(name = \"BODY_TOKEN\""), "{}", r.text);
    assert!(!r.text.contains("__ofCaptureRequestBody"), "{}", r.text);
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

#[test]
fn logs_disabled_worker_keeps_the_metering_tail_but_not_log_collection() {
    let mut t = tenant();
    let mut obs = obs_reqbody();
    obs.enabled = true;
    obs.logs_enabled = false;
    obs.request_body_capture = false;
    t.workers[0].observability = Some(obs);
    let params = enabled_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    let id = &t.workers[0].worker_id;
    assert!(
        r.text
            .contains(&format!("tails = [(name = \"of-tail-{id}\")]")),
        "metering tail must remain attached when tenant logs are off\n{}",
        r.text
    );
    assert!(
        r.text.contains("\\\"logsEnabled\\\":false"),
        "OBS must disable tenant log collection\n{}",
        r.text
    );
}

/// Execute the exact embedded worker module with node when a node binary is
/// available. Tests are behavior tests of the shipped artifact, not string
/// snapshots. A missing node prints a skip line instead of failing.
fn run_tail_worker(name: &str, body: &str) {
    let harness =
        of_config::logs::TAIL_WORKER_JS.replacen("export default", "const tailWorker =", 1)
            + "\n"
            + body;
    let path = std::env::temp_dir().join(format!(
        "of-tail-worker-{name}-{}-{}.mjs",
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

/// Shared preamble: one programmatic sink and a tiny assertion helper.
const HARNESS_HEAD: &str = r#"
const calls = [];
function makeEnv(obs = "{}", cell = "cell-a") {
  return {
    OBS: obs,
    CELL_ID: cell,
    WORKER_ID: "team:w",
    TOKEN: "tok",
    SINK: { async fetch(url, init) { calls.push({ url, init }); return new Response("ok"); } },
  };
}
function recordsOf(call) {
  return JSON.parse(call.init.body).records;
}
function meterOf(call) {
  return JSON.parse(call.init.body).meter;
}
function fail(msg) { throw new Error(msg); }
"#;

#[test]
fn tail_worker_behavior_enriches_and_redacts_records() {
    run_tail_worker(
        "enrich",
        &format!(
            r#"{HARNESS_HEAD}
const env = makeEnv();
const fetchEvent = {{
  eventTimestamp: 1700000000123,
  outcome: "ok",
  cpuTime: 3,
  wallTime: 8,
  scriptVersion: {{ id: "version-1" }},
  entrypoint: "default",
  scriptName: null,
  logs: [{{
    level: "log",
    timestamp: 1700000000100,
    message: [{{ userId: "u1", nested: {{ depth2: "v", depth3: {{ x: 1 }} }}, long: "x".repeat(300) }}],
  }}],
  exceptions: [],
  event: {{
    request: {{
      method: "GET",
      url: "https://example.com/path?token=secret&x=1&token=again#frag",
      headers: {{
        "cf-connecting-ip": "203.0.113.7",
        "user-agent": "ua",
        authorization: "REDACTED",
        "x-secret": "must-not-ship",
      }},
      cf: {{ country: "US", city: "Austin", clientIp: "10.0.0.1" }},
    }},
    response: {{ status: 201 }},
  }},
}};
const cronEvent = {{
  eventTimestamp: 1700000000222,
  outcome: "ok",
  logs: [],
  exceptions: [],
  event: {{ cron: "*/5 * * * *", scheduledTime: 1700000000000 }},
}};
await tailWorker.tail([fetchEvent, cronEvent], env);
if (calls.length !== 1) fail("expected one sink call");
const body = recordsOf(calls[0]);
const outcome = body.find((r) => r.kind === "outcome");
const cron = body.find((r) => r.kind === "cron" && r.meta);
const log = body.find((r) => r.kind === "log");
if (!outcome || !cron || !log) fail("missing expected records");
if (!outcome.invocationId || log.invocationId !== outcome.invocationId) fail("bad invocation correlation");
if (cron.invocationId === outcome.invocationId) fail("invocation ids are not per invocation");
if (outcome.meta.url.includes("secret") || outcome.meta.url.includes("again")) fail("query value leaked");
if (!outcome.meta.url.includes("token=[REDACTED]") || outcome.message.includes("secret")) fail("query redaction missing");
if (outcome.meta.method !== "GET" || outcome.meta.status !== 201 || outcome.meta.cpuMs !== 3 || outcome.meta.wallMs !== 8) fail("bad outcome metadata");
if (!meterOf(calls[0]) || meterOf(calls[0]).cpuMs !== 3) fail("bad cpu meter sideband");
if (outcome.meta.scriptVersion !== "version-1" || outcome.meta.entrypoint !== "default" || outcome.meta.colo !== "cell-a") fail("bad runtime identity metadata");
if (outcome.meta.clientIp !== "203.0.113.7") fail("clientIp must come only from cf-connecting-ip");
if (outcome.meta.geo.country !== "US" || outcome.meta.geo.clientIp !== undefined) fail("bad geo extraction");
if (outcome.meta.headers["user-agent"] !== "ua" || outcome.meta.headers.authorization || outcome.meta.headers["x-secret"]) fail("header allowlist violated");
if (log.fields.userId !== "u1" || log.fields["nested.depth2"] !== "v" || typeof log.fields["nested.depth3"] !== "string") fail("bad structured field flattening");
if (log.fields.long.length >= 300) fail("structured field value was not bounded");
if (cron.meta.trigger !== "cron" || cron.meta.cron !== "*/5 * * * *" || cron.meta.method !== null || cron.meta.scriptVersion !== null) fail("bad cron metadata/nulls");
if (cron.message !== "cron */5 * * * * scheduled 2023-11-14T22:13:20.000Z") fail("bad cron message: " + cron.message);
console.log(JSON.stringify({{ records: body.length }}));
"#
        ),
    );
}

#[test]
fn tail_worker_uses_a_valid_host_invocation_id() {
    run_tail_worker(
        "invocation-id",
        &format!(
            r#"{HARNESS_HEAD}
const env = makeEnv();
const hostId = "123e4567-e89b-42d3-a456-426614174000";
function invocation(headerValue) {{
  return {{
    eventTimestamp: 1700000000123,
    outcome: "exception",
    logs: [{{ level: "log", timestamp: 1700000000100, message: ["line"] }}],
    exceptions: [{{ name: "TypeError", message: "boom", timestamp: 1700000000110 }}],
    event: {{
      request: {{
        method: "GET",
        url: "https://example.com/",
        headers: {{ "x-of-invocation-id": headerValue }},
      }},
    }},
  }};
}}
await tailWorker.tail([invocation(hostId)], env);
let recs = recordsOf(calls[0]);
if (recs.length !== 3) fail("expected log, exception and outcome");
if (!recs.every((r) => r.invocationId === hostId)) fail("host invocation id not used verbatim: " + JSON.stringify(recs));
// A malformed value is not trusted: the invocation still gets one
// internally minted id shared by all of its records.
calls.length = 0;
await tailWorker.tail([invocation("not-a-uuid")], env);
recs = recordsOf(calls[0]);
if (recs.some((r) => r.invocationId === "not-a-uuid")) fail("malformed invocation id accepted");
if (!recs.every((r) => r.invocationId === recs[0].invocationId)) fail("fallback invocation id diverged");
console.log(JSON.stringify({{ invocationCorrelation: true }}));
"#
        ),
    );
}

#[test]
fn tail_worker_meta_never_fabricates_unavailable_values() {
    run_tail_worker(
        "nulls",
        &format!(
            r#"{HARNESS_HEAD}
const env = makeEnv();
const base = {{ eventTimestamp: 1700000000123, outcome: "ok", logs: [], exceptions: [], scriptName: null }};
// A fetch request with no injected cf-connecting-ip: `request.cf.clientIp`
// is not a substitute.
const noIp = Object.assign({{}}, base, {{ event: {{ request: {{ method: "GET", url: "https://e/", headers: {{}}, cf: {{ clientIp: "10.0.0.1", country: "US" }} }} }} }});
// Pinned-runtime cron dispatch: service-binding `scheduled()` shows up as
// a JsRpcEventInfo with no cron spec.
const scheduled = Object.assign({{}}, base, {{ event: {{ rpcMethod: "scheduled" }} }});
// Pinned-runtime DO alarm: scheduledTime is an ISO string.
const alarm = Object.assign({{}}, base, {{ event: {{ scheduledTime: "2026-12-11T01:39:33.490Z" }} }});
const queue = Object.assign({{}}, base, {{ event: {{ queue: "q", batchSize: 7 }} }});
const rpc = Object.assign({{}}, base, {{ event: {{ rpcMethod: "someMethod" }} }});
const noResponse = Object.assign({{}}, base, {{ outcome: "exception", event: {{ request: {{ method: "POST", url: "https://e/x", headers: {{}} }} }} }});
await tailWorker.tail([noIp, scheduled, alarm, queue, rpc, noResponse], env);
const recs = recordsOf(calls[0]);
const by = (t) => recs.filter((r) => r.meta && r.meta.trigger === t);
const fetchRec = by("fetch")[0];
if (!fetchRec) fail("missing fetch record");
if (fetchRec.meta.clientIp !== null) fail("clientIp must be null without cf-connecting-ip");
if (fetchRec.meta.geo.country !== "US") fail("geo must still come from request.cf");
if (fetchRec.meta.status !== null) fail("status must be null without a response object");
if (fetchRec.meta.cpuMs !== null || fetchRec.meta.wallMs !== null || fetchRec.meta.scriptVersion !== null || fetchRec.meta.entrypoint !== null) fail("absent runtime values must be null");
const cron = by("cron");
if (cron.length !== 1) fail("scheduled RPC must be classified as cron");
if (cron[0].kind !== "outcome") fail("scheduled RPC has no spec: no cron run line may be fabricated");
if (cron[0].meta.cron !== null || cron[0].meta.colo !== "cell-a") fail("bad scheduled RPC metadata");
if (recs.some((r) => r.kind === "cron")) fail("no cron run record without a spec");
const alarmRec = by("alarm")[0];
if (!alarmRec || alarmRec.meta.method !== null || alarmRec.meta.cron !== null) fail("bad alarm metadata");
const queueRec = by("queue")[0];
if (!queueRec || queueRec.meta.queue !== "q" || queueRec.meta.batchSize !== 7) fail("bad queue metadata");
if (by("rpc").length !== 1) fail("non-scheduled RPC must stay rpc");
console.log(JSON.stringify({{ records: recs.length }}));
"#
        ),
    );
}

#[test]
fn tail_worker_fields_flattening_is_bounded() {
    run_tail_worker(
        "fields",
        &format!(
            r#"{HARNESS_HEAD}
const env = makeEnv();
const wide = {{}};
for (let i = 0; i < 100; i++) wide["k" + i] = i;
const deep = {{ a: {{ b: {{ c: "leaf" }} }}, arr: [1, 2], nil: null, big: "y".repeat(400) }};
const ev = {{
  eventTimestamp: 1700000000123,
  outcome: "ok",
  logs: [
    {{ level: "log", timestamp: 1, message: [wide] }},
    {{ level: "log", timestamp: 2, message: [deep] }},
    {{ level: "log", timestamp: 3, message: ["plain", {{ not: "single-arg" }}] }},
  ],
  exceptions: [],
  event: {{ request: {{ method: "GET", url: "https://e/", headers: {{}} }} }},
}};
await tailWorker.tail([ev], env);
const recs = recordsOf(calls[0]);
const logs = recs.filter((r) => r.kind === "log");
if (logs.length !== 3) fail("expected three log records");
if (Object.keys(logs[0].fields).length !== 64) fail("key cap is not 64: " + Object.keys(logs[0].fields).length);
if (logs[1].fields["a.b"] !== '{{"c":"leaf"}}') fail("depth-2 objects must be JSON strings");
if (logs[1].fields["a.b"].includes("leaf") === false) fail("depth-2 value lost");
if (logs[1].fields["arr"] !== "[1,2]") fail("arrays must be JSON-formatted");
if (logs[1].fields["nil"] !== null) fail("null must survive");
if (logs[1].fields["big"].length !== 256) fail("value cap is not 256 bytes");
if (logs[2].fields !== undefined) fail("multi-argument console.log carries no fields");
console.log(JSON.stringify({{ fields: Object.keys(logs[0].fields).length }}));
"#
        ),
    );
}

#[test]
fn tail_worker_head_sampling_drops_the_whole_invocation() {
    run_tail_worker(
        "sampling",
        &format!(
            r#"{HARNESS_HEAD}
function invocation(ts, extra) {{
  return Object.assign({{
    eventTimestamp: ts,
    outcome: "ok",
    logs: [{{ level: "log", timestamp: ts, message: ["line"] }}],
    exceptions: [],
    event: {{ request: {{ method: "GET", url: "https://e/", headers: {{}} }} }},
  }}, extra);
}}
// rate 0 without measured CPU: no log record and no positive metering
// sideband means nothing needs to be sent at all.
await tailWorker.tail([invocation(1700000000001)], makeEnv('{{"headSamplingRate":0}}'));
if (calls.length !== 0) fail("rate 0 must drop the invocation");
// rate 0 still cannot drop measured CPU: the metering sideband rides
// an otherwise empty record batch.
calls.length = 0;
await tailWorker.tail([invocation(1700000000011, {{ cpuTime: 0.4 }}), invocation(1700000000012, {{ cpuTime: 0.7 }})], makeEnv('{{"headSamplingRate":0}}'));
if (calls.length !== 1) fail("sampled-out CPU must still reach the sink");
const meterOnly = recordsOf(calls[0]);
if (meterOnly.length !== 0) fail("sampling leaked log records");
if (!meterOf(calls[0]) || Math.abs(meterOf(calls[0]).cpuMs - 1.1) > 0.000001) fail("bad fractional cpu sum: " + JSON.stringify(meterOf(calls[0])));
// rate 1: both records of the invocation survive with one correlation id.
calls.length = 0;
await tailWorker.tail([invocation(1700000000002)], makeEnv('{{"headSamplingRate":1}}'));
if (calls.length !== 1) fail("rate 1 must keep the invocation");
const kept = recordsOf(calls[0]);
if (kept.length !== 2) fail("expected log + outcome");
if (kept[0].invocationId !== kept[1].invocationId) fail("records diverged");
// An explicit invocation_logs=false keeps only the console lines: it
// gates the outcome record, never the logs themselves.
calls.length = 0;
await tailWorker.tail([invocation(1700000000003)], makeEnv('{{"invocationLogs":false}}'));
const gated = recordsOf(calls[0]);
if (gated.length !== 1 || gated[0].kind !== "log") fail("invocationLogs gate changed");
// invocationLogs=false gates outcome LOG records only. Even when the
// invocation has no console lines, measured CPU still reaches the host.
calls.length = 0;
await tailWorker.tail([invocation(1700000000004, {{ cpuTime: 2.25, logs: [], exceptions: [] }})], makeEnv('{{"invocationLogs":false}}'));
if (calls.length !== 1) fail("gated CPU must still reach the sink");
if (recordsOf(calls[0]).length !== 0) fail("invocationLogs gate leaked an outcome");
if (!meterOf(calls[0]) || meterOf(calls[0]).cpuMs !== 2.25) fail("bad gated cpu meter");
// logsEnabled=false suppresses tenant log collection entirely but never
// the CPU measurement channel.
calls.length = 0;
await tailWorker.tail([invocation(1700000000005, {{ cpuTime: 1.5 }})], makeEnv('{{"logsEnabled":false}}'));
if (calls.length !== 1) fail("logs-disabled CPU must still reach the sink");
if (recordsOf(calls[0]).length !== 0) fail("logsEnabled=false leaked tenant records");
if (!meterOf(calls[0]) || meterOf(calls[0]).cpuMs !== 1.5) fail("bad logs-disabled cpu meter");
console.log(JSON.stringify({{ sampled: true }}));
"#
        ),
    );
}

#[test]
fn tail_worker_attaches_request_body_carriers() {
    run_tail_worker(
        "reqbody",
        &format!(
            r#"{HARNESS_HEAD}
function envWithToken(obs = "{{}}") {{
  const env = makeEnv(obs);
  env.BODY_TOKEN = "tok-body";
  return env;
}}
function evWithLogs(logs) {{
  return {{
    eventTimestamp: 1700000000123,
    outcome: "ok",
    logs,
    exceptions: [],
    event: {{ request: {{ method: "POST", url: "https://e/x", headers: {{}} }}, response: {{ status: 200 }} }},
  }};
}}
function carrier(token, requestBody) {{
  return {{ level: "log", timestamp: 1, message: [{{ __ofRequestBody: token, requestBody }}] }};
}}
const masked = {{ contentType: "application/json", size: 33, truncated: false, captured: true, masked: {{ key: 1 }}, body: "{{\"password\":\"[REDACTED]\"}}" }};
// Valid carrier: attaches to the outcome meta; the carrier line itself
// never becomes a log record.
await tailWorker.tail([evWithLogs([carrier("tok-body", masked), {{ level: "log", timestamp: 2, message: ["tenant line"] }}])], envWithToken());
let recs = recordsOf(calls[0]);
let outcome = recs.find((r) => r.kind === "outcome");
if (!outcome) fail("missing outcome");
if (!outcome.meta.requestBody || outcome.meta.requestBody.body !== masked.body) fail("requestBody not attached: " + JSON.stringify(outcome.meta));
if (outcome.meta.requestBody.masked.key !== 1) fail("masked counts lost");
if (recs.filter((r) => r.kind === "log").length !== 1) fail("carrier leaked as a log record: " + JSON.stringify(recs));
if (JSON.stringify(recs).includes("__ofRequestBody")) fail("carrier token leaked into records");
// Wrong token: an ordinary tenant log, no attachment (forgery path).
calls.length = 0;
await tailWorker.tail([evWithLogs([carrier("tok-WRONG", masked)])], envWithToken());
recs = recordsOf(calls[0]);
outcome = recs.find((r) => r.kind === "outcome");
if (outcome.meta.requestBody) fail("wrong-token carrier attached");
if (!recs.some((r) => r.kind === "log")) fail("wrong-token carrier must stay a tenant log");
// captured:false carrier: body/masked are stripped even if smuggled in.
calls.length = 0;
await tailWorker.tail([evWithLogs([carrier("tok-body", {{ contentType: "application/json", size: 9, truncated: false, captured: false, reason: "mask_error", masked: {{ key: 1 }}, body: "must-not-ship" }})])], envWithToken());
recs = recordsOf(calls[0]);
outcome = recs.find((r) => r.kind === "outcome");
if (!outcome.meta.requestBody || outcome.meta.requestBody.captured !== false) fail("mask_error record missing");
if ("body" in outcome.meta.requestBody || "masked" in outcome.meta.requestBody) fail("uncaptured record carried a body");
if (JSON.stringify(recs).includes("must-not-ship")) fail("smuggled body shipped");
// No BODY_TOKEN binding (capture off): carrier is a plain tenant log.
calls.length = 0;
await tailWorker.tail([evWithLogs([carrier("tok-body", masked)])], makeEnv());
recs = recordsOf(calls[0]);
outcome = recs.find((r) => r.kind === "outcome");
if (outcome.meta.requestBody) fail("capture attached without a token binding");
// invocationLogs=false drops the outcome record -- and the body with it.
calls.length = 0;
await tailWorker.tail([evWithLogs([carrier("tok-body", masked)])], envWithToken('{{"invocationLogs":false}}'));
if (calls.length !== 0) fail("gated invocation must not reach the sink (body included)");
console.log(JSON.stringify({{ reqbody: true }}));
"#
        ),
    );
}
