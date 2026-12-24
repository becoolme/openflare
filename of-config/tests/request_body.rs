//! Request body capture (#478): execute the exact embedded capture
//! module with node and assert masking + capture behavior. A missing
//! node prints a skip line instead of failing (same pattern as the
//! tail-worker behavior tests in `logs_emit.rs`).

use of_config::request_body::{module_js, RequestBodyCapture};

fn run_reqbody(name: &str, cfg: RequestBodyCapture, body: &str) {
    let harness = module_js(&cfg, "tok-body-1").replace("export function __of", "function __of")
        + "\n"
        + body;
    run_reqbody_script(name, &harness);
}

fn run_reqbody_script(name: &str, script: &str) {
    let path = std::env::temp_dir().join(format!(
        "of-reqbody-{name}-{}-{}.mjs",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, script).unwrap();
    let out = std::process::Command::new("node").arg(&path).output();
    let _ = std::fs::remove_file(&path);
    let Ok(out) = out else {
        eprintln!("node is unavailable; skipping embedded request-body behavior test");
        return;
    };
    assert!(
        out.status.success(),
        "node harness failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const HEAD: &str = r#"
function fail(msg) { throw new Error(msg); }
function eq(got, want, what) {
  if (got !== want) fail(what + ": got " + JSON.stringify(got) + " want " + JSON.stringify(want));
}
function mask(body, ct) { return __ofMaskBody(body, ct); }
"#;

#[test]
fn reqbody_masking_table() {
    run_reqbody(
        "mask",
        RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: true,
        },
        &format!(
            r#"{HEAD}
// Key names: case/separator-insensitive, any depth, any JSON type.
for (const k of ["password","Password","passwd","pwd","secret","token","access_token","AccessToken","refresh_token","id_token","authorization","auth","api_key","apiKey","apikey","client_secret","private_key","privateKey","cookie","session","sessionId","sessionid","csrf","csrf_token","otp","pin","card","card_number","cardNumber","cc","cvv","cvc","ssn","iban","token_count","pinCode"]) {{
  if (!__ofIsSensitiveKey(k)) fail("key should be sensitive: " + k);
}}
for (const k of ["user","author","tokenizer","count","cardinal","monkey","pass","tokens","authentic"]) {{
  if (__ofIsSensitiveKey(k)) fail("key should not be sensitive: " + k);
}}
let r = mask(JSON.stringify({{user:"john", password:"hunter2", deep:{{arr:[{{secret:"s"}},{{note:"Bearer abcdefghij-klm"}}]}}, token_count:5, count:5, pin:1234}}), "application/json");
let parsed = JSON.parse(r.body);
eq(parsed.password, "[REDACTED]", "password key");
eq(parsed.deep.arr[0].secret, "[REDACTED]", "nested secret key");
eq(parsed.deep.arr[1].note, "[REDACTED:bearer]", "bearer value");
eq(parsed.token_count, "[REDACTED]", "token_count number key-matched still redacted");
eq(parsed.count, 5, "count untouched");
eq(parsed.pin, "[REDACTED]", "pin number redacted");
eq(r.masked.key, 4, "key count");
eq(r.masked.bearer, 1, "bearer count");

// Value patterns anywhere in free text.
function only(text, want, kind) {{
  const out = mask(text, "text/plain");
  if (!out.body.includes(want)) fail("pattern " + kind + " missing in: " + out.body);
  eq(out.masked[kind], 1, kind + " count");
  return out.body;
}}
only("t eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturepart123 t", "[REDACTED:jwt]", "jwt");
only("h Authorization: Bearer abcDEF1234567890._-x t", "[REDACTED:bearer]", "bearer");
only("x -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY----- y", "[REDACTED:pem]", "pem");
only("x AKIAIOSFODNN7EXAMPLE y", "[REDACTED:aws_key]", "aws_key");
only("x ASIAIOSFODNN7EXAMPLE y", "[REDACTED:aws_key]", "aws_key");
only("x ghp_1234567890abcdefghijklmnopqrstuvwxyzAB y", "[REDACTED:github_key]", "github_key");
only("x gho_1234567890abcdefghijklmnopqrstuvwxyzAB y", "[REDACTED:github_key]", "github_key");
only("x github_pat_11ABCDEFG0aBcDeFgHiJkL y", "[REDACTED:github_key]", "github_key");
only("x sk_live_51H7exampleStripeKey99 y", "[REDACTED:stripe_key]", "stripe_key");
only("x rk_live_51H7exampleStripeKey99 y", "[REDACTED:stripe_key]", "stripe_key");
only("x xoxb-123456789012-abcdefghijkl y", "[REDACTED:slack_key]", "slack_key");
only("x sk-ant-api03-1234567890abcdefghijklmnop y", "[REDACTED:sk_key]", "sk_key");
only("x sk-proj-1234567890abcdefghijklmnopqrstuv y", "[REDACTED:sk_key]", "sk_key");
only("pay 4111 1111 1111 1111 now", "[REDACTED:card]", "card");
only("pay 4111111111111111 now", "[REDACTED:card]", "card");
only("tok xK9fQ2mZ8pL4vR7tYw3N5bH6sD1gJ0aZuXcV9eKq end", "[REDACTED:high_entropy]", "high_entropy");
only("hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 end", "[REDACTED:high_entropy]", "high_entropy");
let em = only("mail john.doe@example.com now", "j***@example.com", "email");
if (em.includes("john")) fail("email local part leaked");
let ph = mask("call (555) 123-4567 now", "text/plain");
if (!ph.body.includes("67") || ph.body.includes("555")) fail("phone not partially masked: " + ph.body);
eq(ph.masked.phone, 1, "phone count");

// Negatives: nothing below may be flagged.
for (const neg of [
  "pay 4111 1111 1111 1112 now",
  "id 550e8400-e29b-41d4-a716-446655440000 end",
  "value the-quick-brown-fox-jumps-over-the-lazy-dog end",
  "tok abababababababababababababababab end",
  "tok aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa end",
  "short token abc123 end",
  "x sk_test_51H7exampleStripeKey99 y",
  "x AKIA123 y",
  "a normal sentence with several ordinary words in it",
]) {{
  const out = mask(neg, "text/plain");
  eq(out.body, neg, "negative must pass through: " + neg);
  eq(Object.keys(out.masked).length, 0, "negative counts");
}}

// Form fields: keys matched like JSON, values get the pattern pass.
r = mask("user=john&password=hunter2&note=hello&note=Bearer abcdefghij", "application/x-www-form-urlencoded");
if (!r.body.includes("user=john")) fail("form user lost: " + r.body);
if (!r.body.includes("password=[REDACTED]")) fail("form password not redacted: " + r.body);
if (!r.body.includes("note=%5BREDACTED%3Abearer%5D") && !r.body.includes("[REDACTED:bearer]") && !r.body.includes("note=hello")) fail("form note pass broken: " + r.body);
eq(r.masked.key, 1, "form key count");

// Broken JSON gets the value-pattern pass plus key-name masking.
r = mask("{{password: hunter2, note: Bearer abcdefghij-klm}}", "application/json");
if (!r.body.includes("[REDACTED:bearer]")) fail("broken json bearer: " + r.body);
if (r.body.includes("hunter2")) fail("broken json password leaked: " + r.body);
r = mask("hello john.doe@example.com", "text/csv");
if (!r.body.includes("j***@example.com")) fail("text email: " + r.body);

console.log("masking ok");
"#
        ),
    );
}

#[test]
fn reqbody_mask_contact_off_leaves_contact_unmasked() {
    run_reqbody(
        "nocontact",
        RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: false,
        },
        &format!(
            r#"{HEAD}
let r = mask("mail john.doe@example.com call (555) 123-4567", "text/plain");
eq(r.body, "mail john.doe@example.com call (555) 123-4567", "contact off passthrough");
eq(Object.keys(r.masked).length, 0, "contact off counts");
console.log("nocontact ok");
"#
        ),
    );
}

#[test]
fn reqbody_capture_reads_clone_and_bounds() {
    run_reqbody(
        "capture",
        RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: true,
        },
        &format!(
            r#"{HEAD}
function fakeReq(opts) {{
  const enc = new TextEncoder();
  const text = opts.bodyText || "";
  const step = opts.chunkSize || 65536;
  let pos = 0;
  const stream = new ReadableStream({{ pull(c) {{
    if (pos >= text.length) {{ c.close(); return; }}
    c.enqueue(enc.encode(text.slice(pos, pos + step)));
    pos += step;
  }} }});
  const hdrs = new Headers(opts.headers || {{}});
  if (opts.declared !== undefined && opts.declared !== null) hdrs.set("content-length", String(opts.declared));
  const req = {{ method: opts.method || "POST", headers: hdrs, body: stream, clones: 0,
    clone() {{ req.clones++; const branches = stream.tee(); req.body = branches[1]; return {{ method: req.method, headers: hdrs, body: branches[0] }}; }} }};
  return req;
}}
async function tenantText(req) {{ return await new Response(req.body).text(); }}

// Tenant still reads the full original body after capture.
{{
  const original = JSON.stringify({{password:"hunter2", msg:"hi"}});
  const req = new Request("https://e/x", {{method:"POST", headers:{{"content-type":"application/json"}}, body: original}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, true, "captured");
  eq(rec.body, JSON.stringify({{password:"[REDACTED]", msg:"hi"}}), "masked body");
  eq(rec.masked.key, 1, "masked key count");
  eq(await req.text(), original, "tenant body intact");
}}
// Known oversized: not read at all (clone never called).
{{
  const req = fakeReq({{headers:{{"content-type":"text/plain"}}, declared: 9000, bodyText:"x".repeat(9000)}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, false, "oversized captured");
  eq(rec.reason, "too_large", "oversized reason");
  eq(rec.size, 9000, "oversized size");
  eq(req.clones, 0, "oversized must not clone/read");
  if ("body" in rec) fail("oversized must not carry a body");
}}
// Unsupported content types: metadata only, body never read.
for (const ct of ["multipart/form-data; boundary=----x", "application/octet-stream"]) {{
  const req = fakeReq({{headers:{{"content-type":ct}}, declared: 5, bodyText:"hello"}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, false, ct);
  eq(rec.reason, "unsupported_content_type", ct);
  eq(req.clones, 0, ct + " must not be read");
}}
// Chunked/unknown length over the cap: read at most the cap, mark truncated.
{{
  const req = fakeReq({{headers:{{"content-type":"text/plain"}}, bodyText:"x".repeat(9000), chunkSize: 1024}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, true, "chunked captured");
  eq(rec.truncated, true, "chunked truncated");
  eq(rec.size, null, "chunked oversized size unknown");
  eq(rec.body.length, 8192, "chunked body capped");
  eq((await tenantText(req)).length, 9000, "tenant reads full chunked body");
}}
// Exactly at the cap is not truncated.
{{
  const req = fakeReq({{headers:{{"content-type":"text/plain"}}, bodyText:"y".repeat(8192), chunkSize: 1024}});
  const rec = await __ofCaptureRequestBody(req);
  if (!rec || rec.captured !== true) fail("exactly cap record: " + JSON.stringify(rec && {{...rec, body: rec.body && rec.body.length}}));
  eq(rec.truncated, false, "exactly cap not truncated");
  eq(rec.size, 8192, "exactly cap size");
  eq(rec.body.length, 8192, "exactly cap body");
}}
// Stream ending before the declared length: truncated, no padding.
{{
  const req = fakeReq({{headers:{{"content-type":"text/plain"}}, declared: 100, bodyText:"1234567890", chunkSize: 4}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, true, "short body captured");
  eq(rec.truncated, true, "short body truncated");
  eq(rec.body, "1234567890", "short body not padded");
}}
// Methods: only POST/PUT/PATCH/DELETE produce a record.
for (const m of ["GET","HEAD","OPTIONS"]) {{
  const req = new Request("https://e/x", {{method:m}});
  eq(await __ofCaptureRequestBody(req), null, m + " no record");
}}
{{
  const req = new Request("https://e/x", {{method:"POST", headers:{{"content-type":"text/plain"}}, body:"plain body"}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, true, "POST captured");
  eq(rec.body, "plain body", "POST body");
}}
// Mask failure (depth budget) fails closed: no body emitted.
{{
  const deep = "[".repeat(200) + "]".repeat(200);
  const req = new Request("https://e/x", {{method:"POST", headers:{{"content-type":"application/json"}}, body: deep}});
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, false, "mask_error captured");
  eq(rec.reason, "mask_error", "mask_error reason");
  if ("body" in rec) fail("mask_error must not carry a body");
  eq(await req.text(), deep, "tenant body intact after mask_error");
}}
// Carrier emission carries the token and the record, but only
// through the platform logger bound at module load (see the
// dedicated regression test below).
{{
  const seen = [];
  const orig = console.log;
  console.log = (...a) => seen.push(a);
  const ok = __ofEmitRequestBody({{captured:true, body:"x"}});
  console.log = orig;
  eq(ok, true, "emit ok");
  eq(seen.length, 0, "tenant console patch must not see the carrier");
  eq(__ofEmitRequestBody(null), false, "null record not emitted");
}}
console.log("capture ok");
"#
        ),
    );
}

#[test]
fn reqbody_carrier_ignores_tenant_console_patch() {
    // Regression for the carrier-token exposure: the platform logger is
    // bound while the capture module evaluates, which precedes tenant
    // module evaluation, so a tenant that replaces the shared console
    // global at module load never observes the carrier (and therefore
    // cannot read the per-worker token to replay it in a forged line).
    let cfg = RequestBodyCapture {
        max_bytes: 8192,
        mask_contact: true,
    };
    let module = module_js(&cfg, "tok-body-1").replace("export function __of", "function __of");
    let script = format!(
        r#"// Before the capture module evaluates: the platform logger exists.
globalThis.__platformCarrier = [];
console.log = (...a) => globalThis.__platformCarrier.push(a);
{module}
function fail(msg) {{ throw new Error(msg); }}
function eq(got, want, what) {{
  if (got !== want) fail(what + ": got " + JSON.stringify(got) + " want " + JSON.stringify(want));
}}
// Tenant module load: replace the shared console global and sniff
// every call that still goes through it.
const tenantSeen = [];
const tenantForward = console.log;
console.log = (...a) => {{ tenantSeen.push(a); return tenantForward(...a); }};
const ok = __ofEmitRequestBody({{ captured: true, body: "x" }});
eq(ok, true, "emit ok");
eq(tenantSeen.length, 0, "tenant console patch must not see the carrier");
eq(globalThis.__platformCarrier.length, 1, "platform logger must carry the record");
const carrier = globalThis.__platformCarrier[0][0];
eq(carrier.__ofRequestBody, "tok-body-1", "carrier token");
eq(carrier.requestBody.body, "x", "carrier record");
eq(__ofEmitRequestBody(null), false, "null record not emitted");
// Ordinary tenant lines still flow through the tenant patch; only the
// platform carrier bypasses it.
console.log("tenant-visible");
eq(tenantSeen.length, 1, "tenant logs still flow");
console.log("carrier-bound ok");
"#
    );
    run_reqbody_script("carrier-bound", &script);
}

#[test]
fn reqbody_unparsed_bodies_mask_sensitive_keys() {
    run_reqbody(
        "unparsed",
        RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: true,
        },
        &format!(
            r#"{HEAD}
function noLeak(out, secrets, what) {{
  for (const s of secrets) if (out.body.includes(s)) fail(what + " leaked " + s + ": " + out.body);
}}
// JSON cut by the capture bound: JSON.parse fails, keys still masked.
let r = mask('{{"user":"john","password":"hunter2","pin":1234,"auth":{{"user":"u","pass":"p-inner"}},"pad":"' + "x".repeat(200), "application/json");
noLeak(r, ["hunter2", "1234", "p-inner"], "truncated json");
if (!r.body.includes('"user":"john"')) fail("truncated json non-sensitive key lost: " + r.body);
if (!r.body.includes('"password":"[REDACTED]"')) fail("truncated json password shape: " + r.body);
eq(r.masked.key, 3, "truncated json key count");
// Cut inside the sensitive value itself.
r = mask('{{"note":"a","refresh_token":"abc12', "application/json");
noLeak(r, ["abc12"], "cut value");
// Escaped key name and a string value that looks like a key.
r = mask('{{"pass\\u0077ord":"s3cret-1","x":"password","y":1,', "application/json");
noLeak(r, ["s3cret-1"], "escaped key");
if (!r.body.includes('"x":"password"')) fail("string value mistaken for key: " + r.body);
// BOM-prefixed JSON still parses structurally.
r = mask("﻿" + JSON.stringify({{password:"bom-secret", ok:1}}), "application/json");
eq(r.body, JSON.stringify({{password:"[REDACTED]", ok:1}}), "bom json parsed");

// text/* bodies: key=value and key: value pairs.
r = mask("user=john&password=hunter2&count=5", "text/plain");
eq(r.body, "user=john&password=[REDACTED]&count=5", "text pair =");
eq(r.masked.key, 1, "text pair = count");
r = mask("Password: hunter2 two words\nnote: hello\nclient_secret = 'quoted value' tail", "text/plain");
noLeak(r, ["hunter2", "two words", "quoted value"], "text pair :");
if (!r.body.includes("note: hello")) fail("text non-sensitive line lost: " + r.body);
if (!r.body.includes("tail")) fail("text quoted value overran: " + r.body);
r = mask("pin: it's 4321 really", "text/plain");
noLeak(r, ["4321", "really"], "apostrophe in value");
r = mask('he said "password": "hunter2" ok', "text/plain");
noLeak(r, ["hunter2"], "quoted pair in text");
r = mask("GET /cb?code=1&token=abc123&state=x", "text/plain");
noLeak(r, ["abc123"], "query token");
if (!r.body.includes("state=x")) fail("query state lost: " + r.body);
// Pairs embedded in a parsed JSON string value are masked too.
r = mask(JSON.stringify({{q:"password=hunter2"}}), "application/json");
noLeak(r, ["hunter2"], "pair in json string");
// Negatives: no sensitive key, nothing changes.
for (const neg of ["user=john&count=5", "note: hello world", "time 12:30 ok", "see https://example.com/a?b=c"]) {{
  const out = mask(neg, "text/plain");
  eq(out.body, neg, "pair negative: " + neg);
  eq(Object.keys(out.masked).length, 0, "pair negative counts: " + neg);
}}
// An already-redacted value keeps its kind and is not double counted.
r = mask("Authorization: Bearer abcDEF1234567890xyz", "text/plain");
eq(r.body, "Authorization: [REDACTED:bearer]", "bearer kept");
eq(r.masked.key, undefined, "bearer not double counted");

// PEM block and JWT cut by the capture bound.
r = mask("k -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAabc", "text/plain");
noLeak(r, ["MIIEowIBAAKCAQEAabc"], "cut pem");
eq(r.masked.pem, 1, "cut pem count");
r = mask("t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx", "text/plain");
noLeak(r, ["eyJzdWIiOiIx"], "cut jwt");
eq(r.masked.jwt, 1, "cut jwt count");
console.log("unparsed ok");
"#
        ),
    );
}

#[test]
fn reqbody_truncated_capture_and_read_timeout() {
    run_reqbody(
        "timeout",
        RequestBodyCapture {
            max_bytes: 8192,
            mask_contact: true,
        },
        &format!(
            r#"{HEAD}
const enc = new TextEncoder();
function reqOf(stream, ct) {{
  const hdrs = new Headers({{"content-type": ct}});
  const req = {{ method: "POST", headers: hdrs, body: stream,
    clone() {{ const b = stream.tee(); req.body = b[1]; return {{ method: "POST", headers: hdrs, body: b[0] }}; }} }};
  return req;
}}
// A ~9 KiB JSON body with an unknown length is cut at 8 KiB: the
// prefix does not parse, the password is still masked.
{{
  const original = JSON.stringify({{password: "hunter2-cut", pad: "x".repeat(9000)}});
  let pos = 0;
  const stream = new ReadableStream({{ pull(c) {{
    if (pos >= original.length) {{ c.close(); return; }}
    c.enqueue(enc.encode(original.slice(pos, pos + 1024)));
    pos += 1024;
  }} }});
  const req = reqOf(stream, "application/json");
  const rec = await __ofCaptureRequestBody(req);
  eq(rec.captured, true, "cut json captured");
  eq(rec.truncated, true, "cut json truncated");
  if (rec.body.includes("hunter2-cut")) fail("cut json leaked password: " + rec.body.slice(0, 80));
  eq(rec.masked.key, 1, "cut json key count");
  eq(await new Response(req.body).text(), original, "tenant reads full cut body");
}}
// A stalled upload: the capture gives up after the read budget with
// read_timeout and no body, and the tenant still reads everything once
// the client resumes.
{{
  let release;
  const gate = new Promise((r) => (release = r));
  let step = 0;
  const stream = new ReadableStream({{ async pull(c) {{
    if (step === 0) {{ step = 1; c.enqueue(enc.encode("password=hunter2&a=")); return; }}
    if (step === 1) {{ step = 2; await gate; c.enqueue(enc.encode("rest")); return; }}
    c.close();
  }} }});
  const req = reqOf(stream, "text/plain");
  const t0 = Date.now();
  const rec = await __ofCaptureRequestBody(req);
  const took = Date.now() - t0;
  eq(rec.captured, false, "stalled captured");
  eq(rec.reason, "read_timeout", "stalled reason");
  if ("body" in rec) fail("read_timeout must not carry a body");
  if (took < 200 || took > 2000) fail("read budget not applied: " + took + "ms");
  const tenant = new Response(req.body).text();
  setTimeout(() => release(), 50);
  eq(await tenant, "password=hunter2&a=rest", "tenant reads full stalled body");
}}
// A stream that errors mid-read stays read_error.
{{
  let step = 0;
  const stream = new ReadableStream({{ pull(c) {{
    if (step === 0) {{ step = 1; c.enqueue(enc.encode("abc")); return; }}
    c.error(new Error("boom"));
  }} }});
  const rec = await __ofCaptureRequestBody(reqOf(stream, "text/plain"));
  eq(rec.captured, false, "errored captured");
  eq(rec.reason, "read_error", "errored reason");
}}
console.log("timeout ok");
"#
        ),
    );
}
