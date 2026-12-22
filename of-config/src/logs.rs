//! Worker log collection: the platform-owned per-worker tail worker.
//!
//! workerd (`Worker.tails`) delivers every invocation's `TraceItem`
//! (console logs, uncaught exceptions, request outcome) to a tail
//! handler AFTER the tenant request finished — a slow or broken
//! collector can never delay or fail a tenant request. Each tenant
//! worker gets its own `of-tail-<workerId>` service whose
//! `WORKER_ID` / `TOKEN` bindings are rendered from trusted config
//! (never derived from tenant-controlled data), so a log record can
//! only ever be attributed to the worker the tail was attached to.
//!
//! The tail worker has a deny-all `globalOutbound` and exactly one
//! service binding: the `of-logsink` external → of-host control
//! listener `/v1/logs/ingest`. The ingest body carries a small
//! platform metering sideband (`meter.cpuMs`) in addition to log
//! records. That sideband is summed from workerd's trace outcomes for
//! every invocation before head sampling or invocation-log settings are
//! applied, so tenant observability preferences never shrink the usage
//! measurement.

/// External service name for the of-host log sink.
pub const LOGSINK_SERVICE: &str = "of-logsink";

/// Hard per-message cap (bytes) applied by BOTH the tail worker and
/// the host hub (the hub is authoritative; the worker cap only keeps
/// the batch small).
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;

/// Max records the tail worker puts into a single ingest call.
pub const MAX_BATCH_RECORDS: usize = 100;

/// Internal request header carrying the ingress-minted invocation id.
/// Inbound copies are stripped by the ingress before this host-authored
/// value is written, so the tail worker can correlate a fetch invocation
/// with the `x-request-id` response header shown to the HTTP caller.
pub const INVOCATION_ID_HEADER: &str = "x-of-invocation-id";

/// Fail-closed sink parameters. Empty `sink_addr` => log collection
/// disabled and the render is byte-identical to the legacy output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LogTailParams {
    /// `host:port` of the of-host control listener.
    pub sink_addr: String,
    /// Host-process pepper for [`log_token`]. Required when
    /// `sink_addr` is set (validated at render).
    pub pepper: String,
    /// Cell identity exposed as outcome metadata `colo`. Empty means
    /// unavailable and is rendered as no binding (the worker emits null).
    pub cell_id: String,
    /// Instance-wide request body capture kill switch (#478): when
    /// true, no worker captures bodies even if its per-worker setting
    /// enables it (the entry wrapper renders without a capture module
    /// and the tail worker gets no `BODY_TOKEN` binding).
    pub request_body_kill_switch: bool,
}

impl LogTailParams {
    /// True when tail workers should be rendered.
    pub fn enabled(&self) -> bool {
        !self.sink_addr.is_empty()
    }
}

impl std::fmt::Debug for LogTailParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogTailParams")
            .field("sink_addr", &self.sink_addr)
            .field("pepper", &"<redacted>")
            .field("cell_id", &self.cell_id)
            .field("request_body_kill_switch", &self.request_body_kill_switch)
            .finish()
    }
}

/// `of-tail-<workerId>` capnp service name.
pub fn tail_service_name(worker_id: &str) -> String {
    format!("of-tail-{worker_id}")
}

/// Ingest token = HMAC-SHA256(pepper, "of-log:" + workerId), hex.
/// Per-process random pepper => rotates on host restart and cannot be
/// derived from any DB row.
pub fn log_token(pepper: &str, worker_id: &str) -> String {
    hex::encode(crate::workflows::hmac_sha256(
        pepper.as_bytes(),
        format!("of-log:{worker_id}").as_bytes(),
    ))
}

/// The tail handler. Never throws, bounds every string, and posts one
/// batch per invocation group. Identity comes from the config-rendered
/// `WORKER_ID` / `TOKEN` bindings only.
pub const TAIL_WORKER_JS: &str = r##"const MAX = 8192;
const MAX_RECORDS = 100;
const MAX_FIELD_KEYS = 64;
const MAX_FIELD_VALUE_BYTES = 256;
const MAX_META_STRING_BYTES = 1024;
const HEADER_ALLOWLIST = ["user-agent", "content-type", "referer"];
const INVOCATION_ID_HEADER = "x-of-invocation-id";
const INVOCATION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Hard capture bound (#478), mirrored from of-config request_body:
// a captured body is never forwarded longer than this.
const REQBODY_MAX = 16384;
function utf8Len(cp) {
  return cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
}
function cutBytes(v, max) {
  const s = String(v);
  let n = 0;
  let out = "";
  for (const ch of s) {
    const len = utf8Len(ch.codePointAt(0));
    if (n + len > max) break;
    n += len;
    out += ch;
  }
  return out;
}
function cut(s) {
  return cutBytes(s, MAX);
}
function fmt(v) {
  if (typeof v === "string") return v;
  try {
    const j = JSON.stringify(v);
    return j === undefined ? String(v) : j;
  } catch (_) {
    return "[unserializable]";
  }
}
function fnv1a(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = (h * 0x01000193) >>> 0;
  }
  return h;
}
// Head sampling, per invocation (one `ev` = one invocation): CF keeps
// or drops the WHOLE invocation. The pinned workerd exposes no
// traceId/spanId on tail() events, so the deterministic key is the
// invocation identity the TraceItem actually carries.
function keep(ev, rate) {
  if (rate >= 1) return true;
  if (rate <= 0) return false;
  const id =
    String(ev.scriptName || "") +
    "|" +
    String(ev.eventTimestamp || "") +
    "|" +
    String(ev.durableObjectId || "");
  const u = fnv1a(id) / 0x100000000;
  return u < rate;
}
function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20);
}
function isPlainObject(v) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null;
}
function finiteNumber(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function stringOrNull(v, max) {
  return typeof v === "string" ? cutBytes(v, max || MAX_META_STRING_BYTES) : null;
}
function scriptVersionId(v) {
  if (typeof v === "string") return cutBytes(v, 256);
  if (v && typeof v === "object" && typeof v.id === "string") return cutBytes(v.id, 256);
  return null;
}
// D2: query keys survive, every query VALUE is replaced. This parser is
// deliberately textual so a malformed URL cannot bypass redaction.
function redactQuery(raw) {
  if (typeof raw !== "string") return null;
  const q = raw.indexOf("?");
  if (q < 0) return cutBytes(raw, 2048);
  const h = raw.indexOf("#", q + 1);
  const end = h < 0 ? raw.length : h;
  const query = raw.slice(q + 1, end);
  const base = raw.slice(0, q);
  const hash = h < 0 ? "" : raw.slice(h);
  if (query.length === 0) return cutBytes(base + "?" + hash, 2048);
  const redacted = query
    .split("&")
    .map((part) => part.split("=", 1)[0] + "=[REDACTED]")
    .join("&");
  return cutBytes(base + "?" + redacted + hash, 2048);
}
function headerValue(headers, name) {
  if (!headers) return null;
  try {
    if (typeof headers.get === "function") {
      const v = headers.get(name);
      return typeof v === "string" ? v : null;
    }
    if (typeof headers === "object") {
      const v = headers[name];
      return typeof v === "string" ? v : null;
    }
  } catch (_) {
    return null;
  }
  return null;
}
function requestInvocationId(info) {
  const req = info && info.request;
  const v = req ? headerValue(req.headers, INVOCATION_ID_HEADER) : null;
  return typeof v === "string" && INVOCATION_ID_RE.test(v) ? v : null;
}
function requestGeo(cf) {
  if (!cf || typeof cf !== "object") return null;
  const out = {};
  let present = false;
  for (const k of ["country", "city", "region", "continent", "asn", "asOrganization", "timezone"]) {
    const v = cf[k];
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      out[k] = typeof v === "string" ? cutBytes(v, 256) : v;
      present = true;
    }
  }
  return present ? out : null;
}
// A Referer is a full URL from another page: drop its fragment and any
// userinfo, then redact query values the same way as the request URL.
function redactReferer(raw) {
  let s = String(raw);
  const h = s.indexOf("#");
  if (h >= 0) s = s.slice(0, h);
  s = s.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^\/?]*@/, "$1");
  return redactQuery(s);
}
function requestHeaders(headers) {
  const out = {};
  if (!headers) return out;
  for (const name of HEADER_ALLOWLIST) {
    const v = headerValue(headers, name);
    if (v === null) continue;
    const safe = name === "referer" ? redactReferer(v) : v;
    out[name] = cutBytes(safe, MAX_META_STRING_BYTES);
  }
  return out;
}
function triggerOf(info) {
  if (!info || typeof info !== "object") return "other";
  if (info.request) return "fetch";
  if (typeof info.cron === "string") return "cron";
  if (typeof info.queue === "string") return "queue";
  if (info.scheduledTime !== undefined) return "alarm";
  // The pinned runtime has no cron trigger of its own: the cron facade
  // invokes `env.TARGET.scheduled()` over a service binding, so a cron
  // run reaches the tail as a JsRpcEventInfo carrying only the method
  // name. It is still a cron invocation; the spec is not on the wire.
  if (info.rpcMethod === "scheduled") return "cron";
  if (typeof info.rpcMethod === "string") return "rpc";
  if (typeof info.mailFrom === "string" || typeof info.rcptTo === "string") return "email";
  if (Array.isArray(info.consumedEvents)) return "tail";
  return "other";
}
function isoTime(v) {
  const d =
    typeof v === "number"
      ? new Date(v)
      : typeof v === "string"
        ? new Date(Date.parse(v))
        : null;
  return d && !Number.isNaN(d.getTime()) ? d.toISOString() : null;
}
function metaFor(ev, info, trigger, cellId) {
  const req = info && info.request;
  const res = info && info.response;
  const hasReq = !!(req && typeof req === "object");
  const headers = hasReq ? req.headers : null;
  return {
    trigger,
    method: hasReq ? stringOrNull(req.method, 64) : null,
    url: hasReq ? redactQuery(req.url) : null,
    status: res && typeof res.status === "number" && Number.isFinite(res.status) ? res.status : null,
    outcome: typeof ev.outcome === "string" ? cutBytes(ev.outcome, 64) : null,
    cpuMs: finiteNumber(ev.cpuTime),
    wallMs: finiteNumber(ev.wallTime),
    scriptVersion: scriptVersionId(ev.scriptVersion),
    entrypoint: stringOrNull(ev.entrypoint, 256),
    colo: cellId,
    clientIp: hasReq ? stringOrNull(headerValue(headers, "cf-connecting-ip"), 128) : null,
    geo: hasReq ? requestGeo(req.cf) : null,
    headers: hasReq ? requestHeaders(headers) : null,
    cron: typeof info.cron === "string" ? cutBytes(info.cron, 128) : null,
    queue: typeof info.queue === "string" ? cutBytes(info.queue, 256) : null,
    batchSize: finiteNumber(info.batchSize),
  };
}
function flattenFields(input) {
  const out = {};
  let count = 0;
  function walk(obj, prefix, depth) {
    if (count >= MAX_FIELD_KEYS) return;
    for (const key of Object.keys(obj)) {
      if (count >= MAX_FIELD_KEYS) break;
      const name = prefix ? prefix + "." + key : key;
      const v = obj[key];
      if (isPlainObject(v) && depth < 2 && Object.keys(v).length > 0) {
        walk(v, name, depth + 1);
      } else {
        out[name] = typeof v === "string" ? cutBytes(v, MAX_FIELD_VALUE_BYTES) : v === undefined ? null : v;
        if (typeof out[name] !== "string" && out[name] !== null && typeof out[name] !== "number" && typeof out[name] !== "boolean") {
          out[name] = cutBytes(fmt(out[name]), MAX_FIELD_VALUE_BYTES);
        }
        count++;
      }
    }
  }
  walk(input, "", 1);
  return Object.keys(out).length ? out : null;
}
function onePlainObjectMessage(message) {
  return Array.isArray(message) && message.length === 1 && isPlainObject(message[0]) ? message[0] : null;
}
// Request body capture (#478): the platform entry wrapper emits one
// structured console log carrying the per-worker carrier token and an
// already-masked record. The token is rendered only when capture is
// effective for this worker, so tenant logs can never impersonate a
// carrier (they cannot derive the token). A carrier line is dropped
// as a log record either way -- fail closed: a malformed carrier must
// never ship as a tenant log line.
function sanitizeMasked(v) {
  const out = {};
  if (!isPlainObject(v)) return out;
  let n = 0;
  for (const k of Object.keys(v)) {
    if (n >= 32) break;
    const val = v[k];
    if (typeof val === "number" && Number.isFinite(val) && val >= 0) {
      out[cutBytes(k, 64)] = Math.floor(val);
      n++;
    }
  }
  return out;
}
function requestBodyRecord(v) {
  if (!isPlainObject(v) || typeof v.captured !== "boolean") return null;
  const out = {
    contentType: typeof v.contentType === "string" ? cutBytes(v.contentType, 128) : null,
    size: typeof v.size === "number" && Number.isFinite(v.size) && v.size >= 0 ? Math.floor(v.size) : null,
    truncated: v.truncated === true,
    captured: v.captured,
  };
  if (v.captured) {
    if (typeof v.body !== "string") return null;
    out.masked = sanitizeMasked(v.masked);
    out.body = cutBytes(v.body, REQBODY_MAX);
  } else {
    out.reason = typeof v.reason === "string" ? cutBytes(v.reason, 64) : "mask_error";
  }
  return out;
}
function captureCarrier(message, token) {
  if (!token) return null;
  const obj = onePlainObjectMessage(message);
  if (!obj || obj.__ofRequestBody !== token) return null;
  return obj;
}
function requestBodyMeta(meta, rb) {
  if (rb) meta.requestBody = rb;
  return meta;
}
export default {
  async tail(events, env) {
    try {
      let obs = {};
      try {
        obs = JSON.parse(env.OBS || "{}");
      } catch (_) {
        obs = {};
      }
      const logsEnabled = obs.logsEnabled !== false;
      const configuredRate = typeof obs.headSamplingRate === "number" ? obs.headSamplingRate : 1;
      const rate = logsEnabled ? configuredRate : 0;
      const il = obs.invocationLogs !== false;
      const cellId = typeof env.CELL_ID === "string" && env.CELL_ID ? cutBytes(env.CELL_ID, 128) : null;
      const bodyToken = typeof env.BODY_TOKEN === "string" && env.BODY_TOKEN ? env.BODY_TOKEN : null;
      const records = [];
      let meterCpuMs = 0;
      for (const ev of events || []) {
        const cpuMs = finiteNumber(ev.cpuTime);
        if (cpuMs !== null && cpuMs > 0) meterCpuMs += cpuMs;
        if (!keep(ev, rate)) continue;
        const base = ev.eventTimestamp || Date.now();
        const info = ev.event || {};
        const invocationId = requestInvocationId(info) || uuid();
        const trigger = triggerOf(info);
        // A cron RUN record (the run history line) needs the schedule
        // spec. The pinned runtime reaches the tail as a scheduled RPC
        // without one, so that case becomes a normal outcome record with
        // `meta.trigger` = "cron" and `meta.cron` = null instead of a
        // fabricated run line.
        const cronRun = trigger === "cron" && typeof info.cron === "string";
        let pendingBody = null;
        for (const l of ev.logs || []) {
          const carrier = captureCarrier(l.message, bodyToken);
          if (carrier) {
            if (pendingBody === null) {
              const rb = requestBodyRecord(carrier.requestBody);
              if (rb) pendingBody = rb;
            }
            continue;
          }
          if (records.length >= MAX_RECORDS) break;
          const msg = Array.isArray(l.message) ? l.message.map(fmt).join(" ") : fmt(l.message);
          const rec = {
            kind: cronRun ? "cron" : "log",
            level: String(l.level || "log"),
            ts: l.timestamp || base,
            message: cut(msg),
            invocationId,
          };
          const structured = onePlainObjectMessage(l.message);
          if (structured) {
            const fields = flattenFields(structured);
            if (fields) rec.fields = fields;
          }
          records.push(rec);
        }
        for (const x of ev.exceptions || []) {
          if (records.length >= MAX_RECORDS) break;
          const stack = typeof x.stack === "string" ? "\n" + x.stack : "";
          records.push({
            kind: cronRun ? "cron" : "exception",
            level: "error",
            ts: x.timestamp || base,
            message: cut(String(x.name || "Error") + ": " + String(x.message || "") + stack),
            invocationId,
          });
        }
        // The cron run record is always emitted (it is the run history);
        // `invocationLogs` only gates the other invocation outcome records.
        if ((il || cronRun) && records.length < MAX_RECORDS) {
          const req = info && info.request;
          const res = info && info.response;
          const safeUrl = req ? redactQuery(req.url) : null;
          const runAt = cronRun ? isoTime(info.scheduledTime) : null;
          const m = cronRun
            ? "cron " + String(info.cron || "") + (runAt ? " scheduled " + runAt : "")
            : req ? String(req.method || "") + " " + String(safeUrl || "") : "";
          records.push({
            kind: cronRun ? "cron" : "outcome",
            level: ev.outcome === "ok" ? "info" : "error",
            ts: base,
            message: cut(m),
            outcome: String(ev.outcome || ""),
            status: res && typeof res.status === "number" ? res.status : null,
            invocationId,
            meta: requestBodyMeta(metaFor(ev, info, trigger, cellId), pendingBody),
          });
        }
      }
      if (records.length === 0 && meterCpuMs <= 0) return;
      await env.SINK.fetch("http://of-logsink/v1/logs/ingest", {
        method: "POST",
        headers: { "content-type": "application/json", "x-of-log-worker": env.WORKER_ID, "x-of-log-token": env.TOKEN },
        body: JSON.stringify({ records, meter: { cpuMs: meterCpuMs } }),
      });
    } catch (_) {
      /* collection failure must never surface */
    }
  },
};
"##;

#[cfg(test)]
mod tail_js_tests {
    use super::*;

    #[test]
    fn missing_response_yields_null_status_never_a_fabricated_one() {
        // Uncaught exception / timeout / cancel: workerd gives no
        // `event.response`; the tail must report `status: null`.
        assert!(TAIL_WORKER_JS.contains(
            "status: res && typeof res.status === \"number\" && Number.isFinite(res.status) ? res.status : null"
        ));
        // The raw workerd outcome is forwarded, not remapped.
        assert!(TAIL_WORKER_JS.contains("outcome: String(ev.outcome || \"\")"));
    }

    #[test]
    fn tail_js_tags_cron_invocations() {
        // Scheduled events are identified by their cron spec; every
        // record of the run is kind "cron". Bare `scheduledTime` without
        // a cron string is an alarm, not cron history.
        assert!(TAIL_WORKER_JS.contains("typeof info.cron === \"string\""));
        assert!(TAIL_WORKER_JS.contains("kind: cronRun ? \"cron\" : \"outcome\""));
        assert!(TAIL_WORKER_JS.contains("info.cron"));
        // The pinned runtime dispatches cron over a service binding, so
        // the event carries no spec: classify it as cron but never
        // invent a run line for it.
        assert!(TAIL_WORKER_JS.contains("if (info.rpcMethod === \"scheduled\") return \"cron\";"));
        assert!(TAIL_WORKER_JS
            .contains("const cronRun = trigger === \"cron\" && typeof info.cron === \"string\";"));
    }

    #[test]
    fn tail_js_attaches_capture_carriers_fail_closed() {
        // The carrier token gates attachment; a captured:false record
        // never carries body/masked fields out of the tail worker.
        assert!(TAIL_WORKER_JS.contains("env.BODY_TOKEN"));
        assert!(TAIL_WORKER_JS.contains("obj.__ofRequestBody !== token"));
        assert!(TAIL_WORKER_JS.contains("meta.requestBody = rb"));
        assert!(TAIL_WORKER_JS.contains("cutBytes(v.body, REQBODY_MAX)"));
        assert!(!TAIL_WORKER_JS.contains("out.body = cutBytes(v.reason"));
        // A carrier line is consumed, never forwarded as a log record.
        assert!(TAIL_WORKER_JS.contains("if (pendingBody === null)"));
    }

    #[test]
    fn tail_js_reads_the_host_invocation_header_fail_closed() {
        assert!(TAIL_WORKER_JS.contains(INVOCATION_ID_HEADER));
        assert!(TAIL_WORKER_JS.contains("requestInvocationId(info) || uuid()"));
        assert!(TAIL_WORKER_JS.contains("INVOCATION_ID_RE.test(v)"));
    }

    #[test]
    fn tail_js_enforces_observability() {
        // CF `[observability]` — head sampling is per-INVOCATION (`ev`
        // granularity): a dropped `ev` loses all of its records. The
        // `invocation_logs` gates non-cron outcome records.
        assert!(TAIL_WORKER_JS.contains("function keep(ev, rate)"));
        assert!(TAIL_WORKER_JS.contains("fnv1a"));
        assert!(TAIL_WORKER_JS.contains("JSON.parse(env.OBS || \"{}\")"));
        assert!(TAIL_WORKER_JS.contains("if (!keep(ev, rate)) continue;"));
        assert!(TAIL_WORKER_JS.contains("if ((il || cronRun) && records.length < MAX_RECORDS)"));
        // Usage metering is upstream of those log gates: cpuMs is summed
        // before sampling and ships as a sideband even when records is empty.
        assert!(TAIL_WORKER_JS.contains("if (cpuMs !== null && cpuMs > 0) meterCpuMs += cpuMs;"));
        assert!(TAIL_WORKER_JS.contains("if (!keep(ev, rate)) continue;"));
        assert!(TAIL_WORKER_JS.contains("if (records.length === 0 && meterCpuMs <= 0) return;"));
        assert!(TAIL_WORKER_JS
            .contains("body: JSON.stringify({ records, meter: { cpuMs: meterCpuMs } })"));
    }
}
