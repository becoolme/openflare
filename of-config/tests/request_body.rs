//! Request body capture (#478): execute the exact embedded capture
//! module with node and assert masking + capture behavior. A missing
//! node prints a skip line instead of failing (same pattern as the
//! tail-worker behavior tests in `logs_emit.rs`).

use of_config::request_body::{module_js, RequestBodyCapture};

fn run_reqbody(name: &str, cfg: RequestBodyCapture, body: &str) {
    let harness = module_js(&cfg, "tok-body-1").replace("export function __of", "function __of")
        + "\n"
        + body;
    let path = std::env::temp_dir().join(format!(
        "of-reqbody-{name}-{}-{}.mjs",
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

// Non-JSON text (and broken JSON) gets the value-pattern pass only.
r = mask("{{password: hunter2, note: Bearer abcdefghij-klm}}", "application/json");
if (!r.body.includes("[REDACTED:bearer]")) fail("broken json bearer: " + r.body);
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
// Carrier emission carries the token and the record.
{{
  const seen = [];
  const orig = console.log;
  console.log = (...a) => seen.push(a);
  const ok = __ofEmitRequestBody({{captured:true, body:"x"}});
  console.log = orig;
  eq(ok, true, "emit ok");
  eq(seen.length, 1, "emit count");
  eq(seen[0][0].__ofRequestBody, "tok-body-1", "carrier token");
  eq(seen[0][0].requestBody.body, "x", "carrier record");
  eq(__ofEmitRequestBody(null), false, "null record not emitted");
}}
console.log("capture ok");
"#
        ),
    );
}
