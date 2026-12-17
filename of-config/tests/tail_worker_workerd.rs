//! The platform tail worker against the real pinned workerd.
//!
//! The collector is generated JavaScript, so the wire shapes it reads are
//! owned by workerd (`TraceItem` / `EventInfo`), not by this repository.
//! This test boots the pinned binary, tails a producer that performs a
//! fetch, a cron-style scheduled RPC, and a Durable Object alarm, and
//! asserts the enriched records match what the runtime actually reports.
//!
//! Skips (with a printed reason) unless `OF_WORKERD_BIN` points at a
//! binary whose directory also holds `workerd.capnp`:
//!
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-config \
//!       --test tail_worker_workerd -- --nocapture

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn workerd() -> Option<PathBuf> {
    let bin = PathBuf::from(std::env::var_os("OF_WORKERD_BIN")?);
    if !bin.is_file() {
        eprintln!("skip: OF_WORKERD_BIN is not a file");
        return None;
    }
    if !bin
        .parent()
        .map(|dir| dir.join("workerd.capnp").is_file())
        .unwrap_or(false)
    {
        eprintln!("skip: workerd.capnp is not next to OF_WORKERD_BIN");
        return None;
    }
    Some(bin)
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Escape a module source for a capnp text literal.
fn capnp_text(source: &str) -> String {
    let mut out = String::with_capacity(source.len() + 16);
    for byte in source.bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\x0a"),
            b'\r' => out.push_str("\\x0d"),
            b'\t' => out.push_str("\\x09"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out
}

struct Workerd {
    child: Child,
    dir: PathBuf,
    log: PathBuf,
}

impl Drop for Workerd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::env::var_os("TAIL_KEEP_DIR").is_none() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Workerd {
    fn start(bin: &Path, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "of-tail-workerd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("main.capnp"), config).unwrap();
        let log = dir.join("workerd.log");
        let out = std::fs::File::create(&log).unwrap();
        let err = out.try_clone().unwrap();
        let child = Command::new(bin)
            .arg("serve")
            .arg("main.capnp")
            .current_dir(&dir)
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("spawn workerd");
        Self { child, dir, log }
    }

    fn output(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

fn http_once(port: u16, path: &str, headers: &[(&str, &str)]) -> std::io::Result<(u16, String)> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut req = format!("GET {path} HTTP/1.1\r\nhost: probe.local\r\nconnection: close\r\n");
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, body))
}

fn http(port: u16, path: &str, headers: &[(&str, &str)]) -> String {
    let (status, body) = http_status(port, path, headers);
    assert_eq!(status, 200, "http {path} on port {port}: {body}");
    body
}

/// Wait for the first complete HTTP response (any status), so a status
/// assertion sees the real status instead of a connection race.
fn http_status(port: u16, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((status, body)) = http_once(port, path, headers) {
            if status != 0 {
                return (status, body);
            }
        }
        assert!(
            Instant::now() < deadline,
            "http {path} never answered on port {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The sink service accumulates every ingest body; `/records` returns them.
const SINK: &str = r#"
const bodies = [];
export default {
  async fetch(req) {
    if (new URL(req.url).pathname === "/records") {
      return Response.json(bodies);
    }
    bodies.push(JSON.parse(await req.text()));
    return new Response("ok");
  },
};
"#;

const PRODUCER: &str = r#"
// Hostile tenant: wrap the shared console global at module load, the
// exact move the carrier-token finding describes. Any structured
// object that looks like a capture carrier is kept so `/leak` can
// prove the tenant never observed one.
const tenantCarriers = [];
const platformLog = console.log.bind(console);
console.log = (...a) => {
  try {
    if (a.length === 1 && a[0] && typeof a[0] === "object" && a[0].__ofRequestBody) {
      tenantCarriers.push(a[0]);
    }
  } catch (_) {}
  return platformLog(...a);
};
export class AlarmObject {
  constructor(state) {
    this.state = state;
  }
  async fetch() {
    await this.state.storage.setAlarm(Date.now() + 100);
    return new Response("armed");
  }
  async alarm() {
    console.log("alarm-fired");
  }
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/leak") {
      return Response.json(tenantCarriers);
    }
    if (url.pathname === "/echo") {
      // Echo the body back: the response proves what the tenant read.
      return new Response(await req.text(), { status: 200 });
    }
    if (url.pathname === "/scheduled") {
      const result = await env.TARGET.scheduled({
        cron: "*/5 * * * *",
        scheduledTime: 1700000000000,
      });
      return new Response(String(result));
    }
    if (url.pathname === "/alarm") {
      const obj = env.OBJ.get(env.OBJ.idFromName("probe"));
      return new Response(await obj.fetch("http://probe.local/"));
    }
    if (url.pathname === "/throw") {
      throw new TypeError("real-throw");
    }
    console.log({ userId: "u1", nested: { depth2: "v", depth3: { x: 1 } } });
    return new Response("ok", { status: 201 });
  },
};
"#;

const TARGET: &str = r#"
export default {
  async scheduled(controller) {
    console.log("scheduled-run");
    return { outcome: "ok", cron: controller.cron };
  },
  async fetch() {
    return new Response("target");
  },
};
"#;

/// #478 carrier token shared by the producer's capture module and
/// the tail worker's BODY_TOKEN binding in `config`.
const BODY_TOKEN: &str = "probe-body-token";

fn config(producer_port: u16, sink_port: u16) -> String {
    // The producer runs behind the platform entry wrapper with
    // request body capture enabled, exactly as the capnp renderer
    // emits it (entry module first, then prelude, then capture).
    let entry = of_config::waituntil::entry_js_do_body("producer.mjs", &[], &[], "", true);
    let prelude = of_config::waituntil::PRELUDE_JS;
    let reqbody = of_config::request_body::module_js(
        &of_config::request_body::RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: true,
        },
        BODY_TOKEN,
    );
    let producer_modules = format!(
        "        (name = \"of-wu-entry.mjs\", esModule = \"{}\"),\n        (name = \"of-wu-prelude.mjs\", esModule = \"{}\"),\n        (name = \"of-reqbody.mjs\", esModule = \"{}\"),\n        (name = \"producer.mjs\", esModule = \"{}\"),\n",
        capnp_text(&entry),
        capnp_text(prelude),
        capnp_text(&reqbody),
        capnp_text(PRODUCER),
    );
    format!(
        r#"using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "producer", worker = (
      compatibilityDate = "2026-09-08",
      modules = [
{producer_modules}      ],
      durableObjectNamespaces = [(className = "AlarmObject", uniqueKey = "of-tail-probe")],
      durableObjectStorage = (inMemory = void),
      bindings = [
        (name = "TARGET", service = "target"),
        (name = "OBJ", durableObjectNamespace = "AlarmObject"),
      ],
      tails = [(name = "tailer")],
    )),
    (name = "target", worker = (
      compatibilityDate = "2026-09-08",
      modules = [
        (name = "target.mjs", esModule = "{target}"),
      ],
      tails = [(name = "tailer")],
    )),
    (name = "tailer", worker = (
      compatibilityDate = "2026-09-08",
      modules = [
        (name = "of-tail.mjs", esModule = "{tail}"),
      ],
      bindings = [
        (name = "SINK", service = "sink"),
        (name = "WORKER_ID", text = "team:producer"),
        (name = "TOKEN", text = "probe-token"),
        (name = "CELL_ID", text = "cell-a"),
        (name = "OBS", text = "{{}}"),
        (name = "BODY_TOKEN", text = "{body_token}"),
      ],
    )),
    (name = "sink", worker = (
      compatibilityDate = "2026-09-08",
      modules = [
        (name = "sink.mjs", esModule = "{sink}"),
      ],
    )),
  ],
  sockets = [
    (name = "producer-http", address = "127.0.0.1:{producer_port}", http = (), service = "producer"),
    (name = "sink-http", address = "127.0.0.1:{sink_port}", http = (), service = "sink"),
  ],
);
"#,
        target = capnp_text(TARGET),
        producer_modules = producer_modules,
        body_token = BODY_TOKEN,
        tail = capnp_text(of_config::logs::TAIL_WORKER_JS),
        sink = capnp_text(SINK),
    )
}

/// Every record from every ingest call the sink has seen.
fn records(sink_port: u16) -> Vec<Value> {
    let body = http(sink_port, "/records", &[]);
    let bodies: Vec<Value> = serde_json::from_str(&body).unwrap_or_default();
    let mut out = Vec::new();
    for body in bodies {
        if let Some(records) = body.get("records").and_then(Value::as_array) {
            out.extend(records.iter().cloned());
        }
    }
    out
}

fn wait_for(sink_port: u16, what: &str, pred: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let records = records(sink_port);
        if pred(&records) {
            return records;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One raw POST with a JSON body; returns (status, response body).
fn http_post(port: u16, path: &str, body: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nhost: probe.local\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // The response may be chunked by workerd; the echo handler's body
    // has no chunk-size ambiguity for the assertions below because we
    // search the whole payload rather than parsing framing.
    (status, text)
}

/// One raw chunked POST that sends `first`, pauses for `pause`, then
/// sends `rest`; returns the raw response text. Models a slow upload.
fn http_post_stalled(port: u16, path: &str, first: &str, rest: &str, pause: Duration) -> String {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: probe.local\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{:x}\r\n{first}\r\n",
        first.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.flush().expect("flush head");
    std::thread::sleep(pause);
    let tail = format!("{:x}\r\n{rest}\r\n0\r\n\r\n", rest.len());
    stream.write_all(tail.as_bytes()).expect("write tail");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn by_trigger<'a>(records: &'a [Value], trigger: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|r| {
            r.get("meta").and_then(|m| m.get("trigger")) == Some(&Value::String(trigger.into()))
        })
        .collect()
}

fn by_kind<'a>(records: &'a [Value], kind: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|r| r.get("kind").and_then(Value::as_str) == Some(kind))
        .collect()
}

#[test]
fn tail_worker_enriches_real_workerd_trace_items() {
    let Some(bin) = workerd() else {
        return;
    };
    let producer_port = free_port();
    let sink_port = free_port();
    let world = Workerd::start(&bin, &config(producer_port, sink_port));

    // Top-level fetch: a console.log plain object, a query string with a
    // secret, an injected client IP, and a disallowed header.
    let host_invocation_id = "123e4567-e89b-42d3-a456-426614174000";
    let (status, body) = http_status(
        producer_port,
        "/hello?token=supersecret&x=1",
        &[
            ("x-of-invocation-id", host_invocation_id),
            ("cf-connecting-ip", "203.0.113.9"),
            ("user-agent", "probe-agent"),
            (
                "referer",
                "https://alice:hunter2@app.example/p?sid=refsecret&a=1#frag-secret",
            ),
            ("authorization", "Bearer must-not-ship"),
        ],
    );
    assert_eq!(
        status,
        201,
        "body: {body}\nworkerd log:\n{}",
        world.output()
    );

    let seen = wait_for(sink_port, "the fetch invocation", |records| {
        !by_trigger(records, "fetch").is_empty() && !by_kind(records, "log").is_empty()
    });

    // The runtime's fetch event: fields come from the request, status
    // from the response, identity from the worker config.
    let fetch_record = by_trigger(&seen, "fetch")
        .into_iter()
        .find(|r| {
            r["meta"]["url"]
                .as_str()
                .map(|u| u.contains("/hello"))
                .unwrap_or(false)
        })
        .expect("fetch outcome record");
    assert_eq!(fetch_record["kind"], "outcome");
    assert_eq!(fetch_record["meta"]["method"], "GET");
    assert_eq!(fetch_record["meta"]["status"], 201);
    assert_eq!(fetch_record["meta"]["outcome"], "ok");
    assert_eq!(fetch_record["meta"]["colo"], "cell-a");
    let url = fetch_record["meta"]["url"].as_str().unwrap();
    assert!(url.contains("token=[REDACTED]"), "{url}");
    assert!(!url.contains("supersecret"), "query value leaked: {url}");
    assert!(
        !fetch_record["message"]
            .as_str()
            .unwrap()
            .contains("supersecret"),
        "message leaked the query value"
    );
    // clientIp is the injected header only.
    assert_eq!(fetch_record["meta"]["clientIp"], "203.0.113.9");
    // Only the fixed header allowlist is forwarded.
    assert_eq!(fetch_record["meta"]["headers"]["user-agent"], "probe-agent");
    // Referer is a URL too: query values, userinfo and fragment are gone.
    assert_eq!(
        fetch_record["meta"]["headers"]["referer"],
        "https://app.example/p?sid=[REDACTED]&a=[REDACTED]"
    );
    assert!(
        fetch_record["meta"]["headers"]
            .get("authorization")
            .is_none(),
        "non-allowlisted header forwarded"
    );
    // cpuTime/wallTime exist on every TraceItem; a zero is the real
    // value for sub-millisecond standalone work.
    assert!(fetch_record["meta"]["cpuMs"].is_number());
    assert!(fetch_record["meta"]["wallMs"].is_number());
    // Standalone workerd reports no script version and no entrypoint for
    // a top-level fetch: null, never invented.
    assert_eq!(fetch_record["meta"]["scriptVersion"], Value::Null);
    assert_eq!(fetch_record["meta"]["entrypoint"], Value::Null);

    // Every record of one invocation shares invocationId; the log line
    // and the outcome of this fetch are one invocation.
    let log_record = by_kind(&seen, "log").first().copied().expect("log");
    assert_eq!(fetch_record["invocationId"], host_invocation_id);
    assert_eq!(log_record["invocationId"], host_invocation_id);
    assert_eq!(log_record["fields"]["userId"], "u1");
    assert_eq!(log_record["fields"]["nested.depth2"], "v");
    assert_eq!(log_record["fields"]["nested.depth3"], "{\"x\":1}");

    // An uncaught exception is the production case the correlation id is
    // for: workerd answers 500 itself, while the tail records the exact
    // host-provided invocation id on both the exception and outcome rows.
    let throwing_invocation_id = "223e4567-e89b-42d3-a456-426614174000";
    let (status, body) = http_status(
        producer_port,
        "/throw",
        &[("x-of-invocation-id", throwing_invocation_id)],
    );
    assert_eq!(
        status,
        500,
        "body: {body}\nworkerd log:\n{}",
        world.output()
    );
    assert!(
        body.contains("Internal Server Error"),
        "workerd exception body changed shape: {body}"
    );
    let seen = wait_for(sink_port, "the throwing invocation", |records| {
        records
            .iter()
            .any(|r| r["kind"] == "exception" && r["invocationId"] == throwing_invocation_id)
    });
    let exception_record = seen
        .iter()
        .find(|r| r["kind"] == "exception" && r["invocationId"] == throwing_invocation_id)
        .expect("exception record");
    assert!(
        exception_record["message"]
            .as_str()
            .unwrap()
            .contains("TypeError: real-throw"),
        "{exception_record}"
    );
    let outcome_record = seen
        .iter()
        .find(|r| r["kind"] == "outcome" && r["invocationId"] == throwing_invocation_id)
        .expect("exception outcome record");
    assert_eq!(outcome_record["outcome"], "exception");
    assert_eq!(outcome_record["status"], Value::Null);

    // Cron dispatch: the pinned runtime calls the scheduled handler over
    // a service binding, so the tail sees a JsRpcEventInfo with no cron
    // spec. Classified as a cron invocation, but no run line is invented.
    http(producer_port, "/scheduled", &[]);
    let seen = wait_for(sink_port, "the scheduled invocation", |records| {
        !by_trigger(records, "cron").is_empty()
    });
    let cron_record = by_trigger(&seen, "cron")
        .into_iter()
        .find(|r| r["kind"] == "outcome")
        .expect("scheduled outcome record");
    assert_eq!(cron_record["meta"]["cron"], Value::Null);
    assert!(
        by_kind(&seen, "cron").is_empty(),
        "no cron run line without a spec"
    );

    // Durable Object alarm: workerd reports `scheduledTime` as an ISO
    // string and the object entrypoint.
    http(producer_port, "/alarm", &[]);
    let seen = wait_for(sink_port, "the alarm invocation", |records| {
        !by_trigger(records, "alarm").is_empty()
    });
    let alarm_record = by_trigger(&seen, "alarm")[0];
    assert_eq!(alarm_record["meta"]["method"], Value::Null);
    assert_eq!(alarm_record["meta"]["status"], Value::Null);
    assert_eq!(alarm_record["meta"]["clientIp"], Value::Null);
    assert_eq!(alarm_record["meta"]["entrypoint"], "AlarmObject");

    // Invocation ids are per invocation, not per batch.
    let mut ids: Vec<&str> = seen
        .iter()
        .filter_map(|r| r["invocationId"].as_str())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert!(
        ids.len() >= 3,
        "expected one id per invocation, got {ids:?}"
    );

    // #478: POST echo behind the entry wrapper. The tenant reads the
    // full original body (echoed back raw), while the log record
    // carries only the masked capture; the carrier console line never
    // becomes a tenant log record and the raw secret reaches no sink
    // record.
    let original = r#"{"user":"john","password":"hunter2-secret-value","note":"hello"}"#;
    let (_status, response) = http_post(producer_port, "/echo", original);
    assert!(
        response.contains("hunter2-secret-value"),
        "tenant must still read the full original body; response: {response}\nworkerd log:\n{}",
        world.output()
    );
    let seen = wait_for(sink_port, "the captured echo invocation", |records| {
        records
            .iter()
            .any(|r| r.get("meta").and_then(|m| m.get("requestBody")).is_some())
    });
    let captured = seen
        .iter()
        .find(|r| {
            r["meta"]["requestBody"]["body"]
                .as_str()
                .map(|b| b.contains("[REDACTED]"))
                .unwrap_or(false)
        })
        .expect("outcome record with masked requestBody");
    let rb = &captured["meta"]["requestBody"];
    assert_eq!(captured["kind"], "outcome");
    assert_eq!(captured["meta"]["method"], "POST");
    assert_eq!(rb["contentType"], "application/json");
    assert_eq!(rb["size"], original.len());
    assert_eq!(rb["truncated"], false);
    assert_eq!(rb["captured"], true);
    assert_eq!(rb["masked"]["key"], 1);
    assert_eq!(
        rb["body"],
        r#"{"user":"john","password":"[REDACTED]","note":"hello"}"#
    );
    let everything = serde_json::to_string(&seen).unwrap();
    assert!(
        !everything.contains("hunter2-secret-value"),
        "raw body reached the sink: {everything}"
    );
    assert!(
        !everything.contains("__ofRequestBody"),
        "carrier token leaked into sink records: {everything}"
    );
    // The tenant wrapped the shared console global at module load. The
    // platform emits the carrier through the logger handle bound before
    // that patch, so the tenant observed nothing and cannot replay the
    // token in a forged carrier line.
    let leaked = http(producer_port, "/leak", &[]);
    assert!(
        !leaked.contains("__ofRequestBody") && !leaked.contains(BODY_TOKEN),
        "tenant observed the capture carrier: {leaked}"
    );

    // A stalled upload: the capture gives up after its read budget
    // (read_timeout, no body), the tenant handler still runs and reads
    // the full body once the client resumes, and nothing raw ships.
    let response = http_post_stalled(
        producer_port,
        "/echo",
        "stall-first password=stall-secret ",
        "stall-rest",
        Duration::from_millis(1200),
    );
    assert!(
        response.contains("stall-first password=stall-secret stall-rest"),
        "tenant must read the full stalled body; response: {response}\nworkerd log:\n{}",
        world.output()
    );
    let seen = wait_for(sink_port, "the stalled capture record", |records| {
        records
            .iter()
            .any(|r| r["meta"]["requestBody"]["reason"] == "read_timeout")
    });
    let stalled = seen
        .iter()
        .find(|r| r["meta"]["requestBody"]["reason"] == "read_timeout")
        .unwrap();
    let rb = &stalled["meta"]["requestBody"];
    assert_eq!(rb["captured"], false);
    assert_eq!(rb["contentType"], "text/plain");
    assert!(
        rb.get("body").is_none(),
        "read_timeout must not ship a body: {rb}"
    );
    let everything = serde_json::to_string(&seen).unwrap();
    assert!(
        !everything.contains("stall-secret"),
        "raw stalled body reached the sink: {everything}"
    );
}
