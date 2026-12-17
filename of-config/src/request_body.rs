//! Opt-in request body capture (#478): a platform module, rendered
//! only for workers that enable it, which reads at most a bounded
//! prefix of `request.clone()`, masks sensitive data deterministically
//! on the host isolate, and hands the masked record to the entry
//! wrapper. The entry wrapper forwards it to the platform tail worker
//! as one structured console log carrying a per-worker token; the tail
//! worker (see [`crate::logs`]) verifies the token and attaches the
//! record to the outcome record's `meta.requestBody`. The carrier goes
//! through a platform logger handle bound when this module is
//! evaluated, which is before any tenant module evaluates, so tenant
//! code replacing the shared `console.log` global never observes the
//! carrier (and therefore never reads the token to replay it in a
//! forged line). Raw bodies are never read twice, never stored
//! unmasked, and never forwarded: any masking failure drops the body
//! (fail closed, `mask_error`).

/// Platform module name (reserved; tenant modules naming it fail the
/// render closed, exactly like the waitUntil pair).
pub const REQUEST_BODY_MODULE: &str = "of-reqbody.mjs";

/// Default capture bound when the worker does not configure one.
pub const DEFAULT_MAX_BYTES: u32 = 8192;
/// Hard upper bound for the configured capture bound. The signed-wire
/// validation in `snapshot-protocol` rejects anything above this.
pub const HARD_MAX_BYTES: u32 = 16384;

/// Effective capture settings baked into the rendered module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestBodyCapture {
    /// Bytes read at most (plus one detection byte for unknown-length
    /// bodies; see the module JS).
    pub max_bytes: u32,
    /// Partially mask email addresses / phone numbers.
    pub mask_contact: bool,
}

impl RequestBodyCapture {
    /// Effective settings for a worker: configured bound clamped to
    /// the hard max (defensive; the wire validation rejects
    /// out-of-range values first), absent bound means the default.
    pub fn effective(max_bytes: Option<u32>, mask_contact: bool) -> Self {
        let max_bytes = match max_bytes {
            Some(0) | None => DEFAULT_MAX_BYTES,
            Some(v) => v.min(HARD_MAX_BYTES),
        };
        Self {
            max_bytes,
            mask_contact,
        }
    }
}

/// Per-worker capture carrier token: hex SHA-256 of
/// `of-reqbody-v1:<pepper>:<workerId>`. The pepper is host-process
/// secret material (the same pepper that mints log ingest tokens), so
/// tenant code cannot derive the token. The rendered module carries it
/// only in its private scope and emits the carrier through a platform
/// logger bound before any tenant module evaluates, so a tenant that
/// patches the shared `console.log` cannot read the token and cannot
/// forge a capture carrier line. The same token is rendered into the
/// tail worker as its `BODY_TOKEN` binding.
pub fn capture_token(pepper: &str, worker_id: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("of-reqbody-v1:{pepper}:{worker_id}").as_bytes(),
    ))
}

fn js_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// The capture module with this worker's settings and carrier token
/// baked in (placeholders replaced, mirroring the waitUntil prelude).
pub fn module_js(cfg: &RequestBodyCapture, token: &str) -> String {
    REQUEST_BODY_JS
        .replace("__OF_REQBODY_MAX__", &cfg.max_bytes.to_string())
        .replace(
            "__OF_REQBODY_MASK_CONTACT__",
            if cfg.mask_contact { "true" } else { "false" },
        )
        .replace("\"__OF_REQBODY_TOKEN__\"", &js_str(token))
}

/// The platform request-body capture + masking module. Exported for
/// the entry wrapper (`__ofCaptureRequestBody` /
/// `__ofEmitRequestBody`) and for behavior tests (`__ofMaskBody`).
pub const REQUEST_BODY_JS: &str = r##"// of platform request body capture (#478). Platform-owned module --
// tenants cannot reach this scope; the render rejects tenant modules
// that name it. Capture reads request.clone() only, so the tenant
// still reads the full original body. Masking runs here, on the host
// isolate, before anything leaves the worker.
const __RB_MAX = __OF_REQBODY_MAX__;
const __RB_MASK_CONTACT = __OF_REQBODY_MASK_CONTACT__;
const __RB_TOKEN = "__OF_REQBODY_TOKEN__";
// The carrier must not travel through the shared `console.log` global:
// tenant modules run in this isolate and may replace it at module load
// to sniff every call. Bind the platform logger here, while this
// module evaluates, which is before any tenant module (the rendered
// module order is entry, prelude, this module, then the tenant graph).
// A tenant patch installed later therefore never sees the carrier or
// the token. When no platform logger exists, emission fails closed.
const __RB_LOG =
  typeof console === "object" && console !== null && typeof console.log === "function"
    ? console.log.bind(console)
    : null;
const __RB_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const __RB_BUDGET_MS = 250;
// Wall-clock bound on reading the clone (the same budget as masking).
const __RB_READ_MS = __RB_BUDGET_MS;
const __RB_MAX_DEPTH = 64;
// Key-name matching is case/separator-insensitive: a key matches when
// any alphanumeric segment (camelCase split, non-alphanumerics
// dropped) is sensitive, or when the joined segments are. The set
// holds both segment words and joined forms (api_key, sessionid,
// card_number, ...).
const __RB_SENSITIVE = new Set([
  "password", "passwd", "pwd", "secret", "token", "accesstoken",
  "refreshtoken", "idtoken", "authorization", "auth", "apikey",
  "clientsecret", "privatekey", "cookie", "session", "sessionid",
  "csrf", "otp", "pin", "card", "cardnumber", "cc", "cvv", "cvc",
  "ssn", "iban",
]);
export function __ofIsSensitiveKey(key) {
  if (typeof key !== "string") return false;
  const segs = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (!segs.length) return false;
  for (const s of segs) if (__RB_SENSITIVE.has(s)) return true;
  return __RB_SENSITIVE.has(segs.join(""));
}
function __rbDeadline(start) {
  if (Date.now() - start > __RB_BUDGET_MS) throw new Error("mask budget exceeded");
}
function __rbBump(counts, kind) {
  counts[kind] = (counts[kind] || 0) + 1;
}
function __rbLuhn(digits) {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return digits.length > 0 && sum % 10 === 0;
}
function __rbEntropy(s) {
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let e = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}
function __rbReplaceAll(out, re, kind, counts, start, make) {
  return out.replace(re, function () {
    __rbDeadline(start);
    const m = arguments[0];
    const r = make ? make(m) : "[REDACTED:" + kind + "]";
    if (r !== m) __rbBump(counts, kind);
    return r;
  });
}
function __rbMaskText(text, counts, start) {
  let out = text;
  out = __rbReplaceAll(out, /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "pem", counts, start, null);
  // A block cut by the capture bound has no END line: everything from
  // its BEGIN line to the end of the text is key material.
  out = __rbReplaceAll(out, /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$/g, "pem", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g, "jwt", counts, start, null);
  // A JWT cut by the capture bound (header plus a partial payload or
  // signature at the very end of the text).
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*)?$/g, "jwt", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9])Bearer[ \t]+[A-Za-z0-9._~+\-/]+=*/gi, "bearer", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g, "aws_key", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])/g, "github_key", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{10,}(?![A-Za-z0-9_])/g, "stripe_key", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_])xox[bpras]-[A-Za-z0-9-]{10,}/g, "slack_key", counts, start, null);
  out = __rbReplaceAll(out, /(?<![A-Za-z0-9_])sk-(?:ant-)?[A-Za-z0-9_-]{20,}/g, "sk_key", counts, start, null);
  __rbDeadline(start);
  out = __rbReplaceAll(out, /(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])/g, "card", counts, start, (m) => {
    const digits = m.replace(/[^0-9]/g, "");
    return digits.length >= 13 && digits.length <= 19 && __rbLuhn(digits) ? "[REDACTED:card]" : m;
  });
  if (__RB_MASK_CONTACT) {
    // Local part bounded at 64 (RFC 5321): an unbounded match
    // backtracks quadratically on a long token with no "@".
    out = __rbReplaceAll(out, /(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})/g, "email", counts, start, (m) => {
      const at = m.indexOf("@");
      return m.charAt(0) + "***@" + m.slice(at + 1);
    });
    out = __rbReplaceAll(out, /(?:\+\d{1,3}[ \-.]?\(?\d{3}\)?[ \-.]?\d{3}[ \-.]?\d{4}|\(\d{3}\)[ \-.]?\d{3}[ \-.]?\d{4}|\d{3}([ .\-])\d{3}\1\d{4})/g, "phone", counts, start, (m) => {
      let digitsFromEnd = 0;
      let res = "";
      for (let i = m.length - 1; i >= 0; i--) {
        const ch = m[i];
        if (ch >= "0" && ch <= "9") {
          res = (digitsFromEnd < 2 ? ch : "*") + res;
          digitsFromEnd += 1;
        } else {
          res = ch + res;
        }
      }
      return res;
    });
  }
  __rbDeadline(start);
  out = __rbReplaceAll(out, /[A-Za-z0-9_\-+/]{32,}={0,2}/g, "high_entropy", counts, start, (m) => {
    const tok = m.replace(/=+$/, "");
    // A normal UUID is an identifier, not a secret.
    if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(tok)) return m;
    if (/^[0-9]+$/.test(tok)) return m;
    let classes = 0;
    if (/[a-z]/.test(tok)) classes += 1;
    if (/[A-Z]/.test(tok)) classes += 1;
    if (/[0-9]/.test(tok)) classes += 1;
    if (classes < 2) return m;
    if (new Set(tok).size < 8) return m;
    const hexOnly = /^[0-9a-fA-F]+$/.test(tok);
    const threshold = hexOnly ? 3.7 : 4.3;
    return __rbEntropy(tok) >= threshold ? "[REDACTED:high_entropy]" : m;
  });
  // Key names in text that was not parsed structurally (JSON cut by the
  // capture bound or otherwise unparseable, text/* bodies, string
  // values that embed pairs): the same predicate as the structured
  // path, so a sensitive key's value never ships just because the body
  // did not parse.
  out = __rbMaskJsonKeys(out, counts, start);
  out = __rbMaskPairs(out, counts, start);
  return out;
}
// A value that is only redaction markers (an earlier pattern already
// replaced it) is left alone so its kind stays visible.
function __rbAlreadyMasked(v) {
  return v.replace(/\[REDACTED(?::[a-z_]+)?\]/g, "").replace(/["'\s]/g, "") === "";
}
// End index of the value starting at i: a quoted string up to its
// closing unescaped quote, a {...} / [...] group up to its balanced
// close (strings inside skipped), or a bare scalar up to the first
// stop character. Anything cut by the end of the text runs to the end.
function __rbValueEnd(text, i, stop) {
  const n = text.length;
  const c = text.charAt(i);
  if (c === '"' || c === "'") {
    let j = i + 1;
    while (j < n) {
      const d = text.charAt(j);
      if (d === "\\") { j += 2; continue; }
      if (d === c) return j + 1;
      j += 1;
    }
    return n;
  }
  if (c === "{" || c === "[") {
    let depth = 0;
    let j = i;
    while (j < n) {
      const d = text.charAt(j);
      if (d === '"') {
        j += 1;
        while (j < n && text.charAt(j) !== '"') j += text.charAt(j) === "\\" ? 2 : 1;
      } else if (d === "{" || d === "[") {
        depth += 1;
      } else if (d === "}" || d === "]") {
        depth -= 1;
        if (depth === 0) return j + 1;
      }
      j += 1;
    }
    return n;
  }
  let j = i;
  while (j < n && !stop.test(text.charAt(j))) j += 1;
  return j;
}
function __rbRedactAt(text, valueStart, valueEnd, counts) {
  const v = text.slice(valueStart, valueEnd);
  if (v === "" || __rbAlreadyMasked(v)) return null;
  __rbBump(counts, "key");
  const q = v.charAt(0);
  return q === '"' || q === "'" ? q + "[REDACTED]" + q : "[REDACTED]";
}
// JSON-shaped `"key": value` pairs, found by walking string literals
// in order (so a string value is never mistaken for a key). Handles
// escaped keys, nested values, and a value cut by the end of the text.
function __rbMaskJsonKeys(text, counts, start) {
  const strRe = /"((?:[^"\\]|\\[\s\S])*)("?)/g;
  const colonRe = /\s*:\s*/y;
  let out = "";
  let last = 0;
  let m;
  while ((m = strRe.exec(text)) !== null) {
    __rbDeadline(start);
    if (m[2] !== '"') break;
    colonRe.lastIndex = strRe.lastIndex;
    const c = colonRe.exec(text);
    if (!c) continue;
    let key = m[1];
    try { key = JSON.parse('"' + m[1] + '"'); } catch (_) {}
    if (!__ofIsSensitiveKey(key)) continue;
    const valueStart = colonRe.lastIndex;
    const valueEnd = __rbValueEnd(text, valueStart, /[,}\]\r\n]/);
    const r = __rbRedactAt(text, valueStart, valueEnd, counts);
    strRe.lastIndex = Math.max(valueEnd, valueStart);
    if (r === null) continue;
    out += text.slice(last, valueStart) + r;
    last = valueEnd;
  }
  return last === 0 ? text : out + text.slice(last);
}
// Free-text `key=value` and `key: value` pairs (query strings, form
// text, headers, YAML-ish lines, JSON whose quoting is off). An
// unquoted `=` value stops at `&`, whitespace, `;` or `,`; an unquoted
// `:` value runs to the end of the line (or `,` / `}` / `]`, or a `"`
// closing the JSON string the pair sits in).
function __rbMaskPairs(text, counts, start) {
  const re = /(?<![A-Za-z0-9_])["']?([A-Za-z0-9_.\-]{1,128})["']?[ \t]*([:=])[ \t]*/g;
  let out = "";
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    __rbDeadline(start);
    if (!__ofIsSensitiveKey(m[1])) continue;
    const valueStart = re.lastIndex;
    // An apostrophe never ends an unquoted value ("it's" stays whole).
    const stop = m[2] === "=" ? /[&\s;,"}\]]/ : /[\r\n,}\]"]/;
    const valueEnd = __rbValueEnd(text, valueStart, stop);
    const r = __rbRedactAt(text, valueStart, valueEnd, counts);
    re.lastIndex = Math.max(valueEnd, valueStart);
    if (r === null) continue;
    out += text.slice(last, valueStart) + r;
    last = valueEnd;
  }
  return last === 0 ? text : out + text.slice(last);
}
function __rbMaskValue(v, counts, start, depth) {
  if (depth > __RB_MAX_DEPTH) throw new Error("mask depth exceeded");
  if (typeof v === "string") return __rbMaskText(v, counts, start);
  if (Array.isArray(v)) {
    const out = [];
    for (const item of v) {
      __rbDeadline(start);
      out.push(__rbMaskValue(item, counts, start, depth + 1));
    }
    return out;
  }
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v)) {
      __rbDeadline(start);
      if (__ofIsSensitiveKey(k)) {
        __rbBump(counts, "key");
        out[k] = "[REDACTED]";
      } else {
        out[k] = __rbMaskValue(v[k], counts, start, depth + 1);
      }
    }
    return out;
  }
  return v;
}
function __rbMaskBody(text, contentType) {
  const counts = {};
  const start = Date.now();
  const ct = typeof contentType === "string" ? contentType : "";
  if (ct === "application/json" || ct.endsWith("+json")) {
    let parsed;
    let ok = false;
    try {
      parsed = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
      ok = true;
    } catch (_) {
      ok = false;
    }
    if (ok) return { body: JSON.stringify(__rbMaskValue(parsed, counts, start, 0)), masked: counts };
    return { body: __rbMaskText(text, counts, start), masked: counts };
  }
  if (ct === "application/x-www-form-urlencoded") {
    const params = new URLSearchParams(text);
    const out = new URLSearchParams();
    for (const pair of params) {
      __rbDeadline(start);
      const k = pair[0];
      const v = pair[1];
      if (__ofIsSensitiveKey(k)) {
        __rbBump(counts, "key");
        out.append(k, "[REDACTED]");
      } else {
        out.append(k, __rbMaskText(v, counts, start));
      }
    }
    return { body: out.toString().replaceAll("%5BREDACTED%5D", "[REDACTED]"), masked: counts };
  }
  return { body: __rbMaskText(text, counts, start), masked: counts };
}
export function __ofMaskBody(text, contentType) {
  return __rbMaskBody(text, contentType);
}
function __rbHeader(req, name) {
  try {
    const h = req.headers;
    if (!h) return null;
    if (typeof h.get === "function") {
      const v = h.get(name);
      return typeof v === "string" ? v : null;
    }
    if (typeof h === "object") {
      const v = h[name] !== undefined ? h[name] : h[name.toUpperCase()];
      return typeof v === "string" ? v : null;
    }
  } catch (_) {}
  return null;
}
// Reads at most the cap (plus one detection byte for unknown-length
// bodies, so an exactly-cap body is not misreported as truncated; an
// oversized body is never drained past that), and waits at most
// __RB_READ_MS for it (read_timeout otherwise). Returns null when no
// record should be attached (ineligible method, no body). Never
// throws: every failure is a captured:false record with no body.
export async function __ofCaptureRequestBody(req) {
  let contentType = null;
  let size = null;
  let truncated = false;
  try {
    if (!req || typeof req !== "object") return null;
    const method = typeof req.method === "string" ? req.method.toUpperCase() : "";
    if (!__RB_METHODS.has(method)) return null;
    const ctRaw = __rbHeader(req, "content-type");
    contentType = ctRaw ? ctRaw.split(";")[0].trim().toLowerCase() || null : null;
    const lenRaw = __rbHeader(req, "content-length");
    let declared = null;
    if (lenRaw !== null) {
      const n = Number(lenRaw);
      if (Number.isFinite(n) && n >= 0) declared = Math.floor(n);
    }
    size = declared;
    if (declared === 0) return null;
    if (!req.body) return null;
    const isJson = contentType === "application/json" || (contentType !== null && contentType.endsWith("+json"));
    const isForm = contentType === "application/x-www-form-urlencoded";
    const isText = contentType !== null && contentType.indexOf("text/") === 0;
    if (!isJson && !isForm && !isText) {
      return { contentType, size, truncated: false, captured: false, reason: "unsupported_content_type" };
    }
    if (declared !== null && declared > __RB_MAX) {
      return { contentType, size, truncated: false, captured: false, reason: "too_large" };
    }
    if (typeof req.clone !== "function") {
      return { contentType, size, truncated: false, captured: false, reason: "read_error" };
    }
    let clone;
    try {
      clone = req.clone();
    } catch (_) {
      return { contentType, size, truncated: false, captured: false, reason: "read_error" };
    }
    const stream = clone && clone.body;
    if (!stream || typeof stream.getReader !== "function") {
      return { contentType, size, truncated: false, captured: false, reason: "read_error" };
    }
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    let done = false;
    let stopped = false;
    // The whole read is bounded in time as well as size: the tenant
    // handler waits on this capture, so a slow or stalled upload must
    // not hold it. The read loop never rejects (it resolves "error").
    const readAll = (async () => {
      try {
        for (;;) {
          const step = await reader.read();
          if (stopped) return "stopped";
          if (step.done) {
            done = true;
            return "ok";
          }
          const chunk = step.value;
          if (!chunk || !chunk.length) continue;
          const room = __RB_MAX + 1 - total;
          if (room <= 0) return "ok";
          if (chunk.length <= room) {
            chunks.push(chunk);
            total += chunk.length;
          } else {
            chunks.push(chunk.subarray(0, room));
            total += room;
          }
          if (total > __RB_MAX) return "ok";
        }
      } catch (_) {
        return "error";
      }
    })();
    let timer = null;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => resolve("timeout"), __RB_READ_MS);
    });
    let outcome;
    try {
      outcome = await Promise.race([readAll, timeout]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
    if (outcome !== "ok") {
      stopped = true;
      // Cancelling the clone's tee branch only detaches that branch;
      // the original body keeps streaming to the tenant. Not awaited.
      try { reader.cancel().catch(() => {}); } catch (_) {}
      const reason = outcome === "timeout" ? "read_timeout" : "read_error";
      return { contentType, size, truncated: false, captured: false, reason };
    }
    // Fire-and-forget: awaiting cancel of one tee branch can stall on
    // runtimes where the other branch is unread; the capture result
    // is already decided and the tenant handler must not wait on it.
    try { reader.cancel().catch(() => {}); } catch (_) {}
    truncated = total > __RB_MAX || !done || (declared !== null && done && total < declared);
    if (total === 0 && !truncated) return null;
    const kept = Math.min(total, __RB_MAX);
    const buf = new Uint8Array(kept);
    let off = 0;
    for (const c of chunks) {
      if (off >= kept) break;
      const take = Math.min(c.length, kept - off);
      buf.set(c.subarray(0, take), off);
      off += take;
    }
    const text = new TextDecoder("utf-8").decode(buf);
    if (size === null) size = truncated ? null : total;
    let result;
    try {
      result = __rbMaskBody(text, contentType);
    } catch (_) {
      return { contentType, size, truncated, captured: false, reason: "mask_error" };
    }
    return { contentType, size, truncated, captured: true, masked: result.masked, body: result.body };
  } catch (_) {
    return { contentType, size, truncated, captured: false, reason: "read_error" };
  }
}
// One structured console log is the carrier from this isolate to the
// platform tail worker (TraceItem carries no request body, and the
// tail worker is the only component that builds outcome records).
// Emit through __RB_LOG (the platform logger bound at module load),
// never the tenant-observable console global. The tail worker
// verifies the token, attaches the record to meta.requestBody, and
// drops the carrier line itself.
export function __ofEmitRequestBody(record) {
  if (!__RB_LOG || !record || typeof record !== "object") return false;
  try {
    __RB_LOG({ __ofRequestBody: __RB_TOKEN, requestBody: record });
    return true;
  } catch (_) {
    return false;
  }
}
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_capture_clamps_and_defaults() {
        assert_eq!(RequestBodyCapture::effective(None, true).max_bytes, 8192);
        assert_eq!(RequestBodyCapture::effective(Some(0), true).max_bytes, 8192);
        assert_eq!(
            RequestBodyCapture::effective(Some(1024), false).max_bytes,
            1024
        );
        assert_eq!(
            RequestBodyCapture::effective(Some(999_999), true).max_bytes,
            HARD_MAX_BYTES
        );
        assert!(!RequestBodyCapture::effective(Some(10), false).mask_contact);
    }

    #[test]
    fn token_is_per_worker_and_per_pepper() {
        assert_ne!(capture_token("p", "w1"), capture_token("p", "w2"));
        assert_ne!(capture_token("p", "w1"), capture_token("q", "w1"));
        assert_eq!(capture_token("p", "w1").len(), 64);
    }

    #[test]
    fn module_js_bakes_settings_and_token() {
        let js = module_js(
            &RequestBodyCapture {
                max_bytes: 4096,
                mask_contact: false,
            },
            "tok-1",
        );
        assert!(js.contains("const __RB_MAX = 4096;"), "{js}");
        assert!(js.contains("const __RB_MASK_CONTACT = false;"));
        assert!(js.contains("const __RB_TOKEN = \"tok-1\";"));
        assert!(
            !js.contains("__OF_REQBODY_"),
            "placeholders must not survive"
        );
    }

    #[test]
    fn module_js_emits_through_a_bound_platform_logger() {
        let js = module_js(
            &RequestBodyCapture {
                max_bytes: 4096,
                mask_contact: false,
            },
            "tok-1",
        );
        // The logger handle is bound at module evaluation, and the
        // emitter uses it instead of the tenant-patchable global.
        assert!(js.contains("const __RB_LOG ="), "{js}");
        assert!(js.contains("console.log.bind(console)"), "{js}");
        assert!(
            js.contains("__RB_LOG({ __ofRequestBody: __RB_TOKEN"),
            "{js}"
        );
        assert!(
            !js.contains("console.log({ __ofRequestBody"),
            "carrier must not go through the shared console global: {js}"
        );
    }
}
