//! The unavailable-DO stand-in against the real pinned workerd.
//!
//! A worker keeps one live Durable Object class and binds a second one
//! through the stand-in `wrapped` binding exactly as the renderer emits
//! it. Ids still work, every stub call rejects with a retryable
//! `do_class_unavailable` error, and the live class is untouched.
//!
//! Skips (with a printed reason) unless `OF_WORKERD_BIN` is set:
//!
//!   OF_WORKERD_BIN=/path/to/workerd cargo test -p of-config \
//!       --test do_unavailable_workerd -- --nocapture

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
    Some(bin)
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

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
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Workerd {
    fn start(bin: &Path, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "of-do-unavailable-{}-{}",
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

fn http_once(port: u16, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req = format!("GET {path} HTTP/1.1\r\nhost: probe.local\r\nconnection: close\r\n\r\n");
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

/// The first complete response, retried while workerd is still binding.
fn get(port: u16, path: &str, w: &Workerd) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((status, body)) = http_once(port, path) {
            if status != 0 {
                assert_eq!(status, 200, "{path}: {body}\n{}", w.output());
                // workerd may chunk the body; the JSON is the first
                // `{`..last `}` span either way.
                let start = body.find('{').unwrap_or(0);
                let end = body.rfind('}').map(|i| i + 1).unwrap_or(body.len());
                return serde_json::from_str(&body[start..end])
                    .unwrap_or_else(|e| panic!("{path}: {e}: {body}"));
            }
        }
        assert!(
            Instant::now() < deadline,
            "{path} never answered\n{}",
            w.output()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

const PRODUCER: &str = r#"
export class Live {
  constructor(state) { this.state = state; }
  async fetch() {
    const n = ((await this.state.storage.get("n")) || 0) + 1;
    await this.state.storage.put("n", n);
    return new Response(String(n));
  }
}
export class Gone {
  async fetch() { return new Response("must never run"); }
}
async function caught(fn) {
  try {
    const value = await fn();
    return { ok: true, value: String(value) };
  } catch (e) {
    return { ok: false, message: String(e && e.message), retryable: e && e.retryable === true, code: e && e.code };
  }
}
export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (path === "/live") {
      const stub = env.LIVE.get(env.LIVE.idFromName("probe"));
      return Response.json({ n: await (await stub.fetch("http://do/")).text() });
    }
    if (path === "/ids") {
      const named = env.GONE.idFromName("probe");
      const unique = env.GONE.newUniqueId();
      const parsed = env.GONE.idFromString(unique.toString());
      return Response.json({
        namedLen: named.toString().length,
        name: named.name,
        uniqueLen: unique.toString().length,
        roundTrip: parsed.equals(unique),
        jurisdiction: typeof env.GONE.jurisdiction("eu").idFromName,
      });
    }
    if (path === "/calls") {
      const stub = env.GONE.get(env.GONE.idFromName("probe"));
      const awaited = await stub;
      return Response.json({
        fetch: await caught(() => stub.fetch("http://do/")),
        rpc: await caught(() => env.GONE.getByName("probe").increment(1)),
        awaitedIsStub: awaited === stub,
      });
    }
    return new Response("nf", { status: 404 });
  },
};
"#;

fn config(port: u16) -> String {
    let stand_in = of_config::do_unavailable::binding_entry("GONE", "Gone");
    let module = of_config::do_unavailable::extension_module();
    format!(
        r#"using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "producer", worker = (
      compatibilityDate = "2026-09-08",
      modules = [
        (name = "producer.mjs", esModule = "{producer}"),
      ],
      durableObjectNamespaces = [(className = "Live", uniqueKey = "of-do-unavailable-live")],
      durableObjectStorage = (inMemory = void),
      bindings = [
        (name = "LIVE", durableObjectNamespace = "Live"),
{stand_in}      ],
    )),
  ],
  sockets = [
    (name = "http", address = "127.0.0.1:{port}", http = (), service = "producer"),
  ],
  extensions = [ (modules = [
{module}  ]) ],
);
"#,
        producer = capnp_text(PRODUCER),
    )
}

#[test]
fn stand_in_namespace_rejects_calls_and_leaves_live_classes_alone() {
    let Some(bin) = workerd() else { return };
    let port = free_port();
    let w = Workerd::start(&bin, &config(port));

    let live = get(port, "/live", &w);
    assert_eq!(live["n"], "1", "{live}");

    let ids = get(port, "/ids", &w);
    assert_eq!(ids["namedLen"], 64, "{ids}");
    assert_eq!(ids["name"], "probe", "{ids}");
    assert_eq!(ids["uniqueLen"], 64, "{ids}");
    assert_eq!(ids["roundTrip"], true, "{ids}");
    assert_eq!(ids["jurisdiction"], "function", "{ids}");

    let calls = get(port, "/calls", &w);
    assert_eq!(calls["awaitedIsStub"], true, "{calls}");
    for kind in ["fetch", "rpc"] {
        let c = &calls[kind];
        assert_eq!(c["ok"], false, "{kind}: {calls}");
        assert_eq!(c["retryable"], true, "{kind}: {calls}");
        assert_eq!(c["code"], "do_class_unavailable", "{kind}: {calls}");
        assert!(
            c["message"]
                .as_str()
                .unwrap_or("")
                .contains("Durable Object class Gone"),
            "{kind}: {calls}"
        );
    }

    // The live class kept its state across requests.
    let again = get(port, "/live", &w);
    assert_eq!(again["n"], "2", "{again}");
}
