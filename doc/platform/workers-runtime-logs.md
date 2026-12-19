# Worker runtime logs

This document is the runtime-side contract for worker log collection. It
covers the path from the pinned `workerd` tail event to the control plane;
the control-plane storage and query implementation is documented in the
control-plane repository.

## Pipeline

1. `of-config` renders one platform tail worker (`of-tail-<workerId>`) for
   every tenant worker when log collection is enabled. The tail worker is
   identity-bound by config-rendered `WORKER_ID` and `TOKEN` values and
   posts bounded batches to `of-host` at `POST /v1/logs/ingest`.
2. `of-host` authenticates the worker token, redacts tenant secrets,
   bounds the record, and stores it in a bounded per-worker ring.
   Platform-generated records use `level=platform` and a stable `code`;
   tenant input can never forge that level or kind.
3. `cell-controller` drains pods with ack-by-cursor and pushes accepted
   batches to `POST /api/internal/clusters/{cell}/of/logs`. A failed push
   leaves the pod cursor unchanged, so the next drain is idempotently
   redelivered.
4. The control plane deduplicates by `(workerId, bootId, seq)`, stores the
   records, and serves query and live-tail APIs.

Collection is fail-open for tenant traffic: a tail, ingest, drain, or push
failure must never throw into the tenant invocation or block ingress.

## Record shape

Records use camelCase on the wire. Core fields are:

| field | meaning |
|---|---|
| `seq`, `workerId`, `bootId` | pod-local ordering and redelivery identity (`bootId` is outside the individual record in the drain response) |
| `tsMs` | event time in milliseconds since the Unix epoch |
| `level` | `debug`, `info`, `log`, `warn`, `error`, or `platform` |
| `kind` | `log`, `exception`, `outcome`, `cron`, or `platform` |
| `message` | bounded human-readable text |
| `outcome`, `status`, `code` | optional outcome, HTTP status, or stable platform reason |
| `truncated` | true when the hub cut any part of the record for size |
| `invocationId` | optional UUID shared by all logs, exceptions, and outcome/cron records for one runtime invocation; for an ingress-handled fetch it is the host-minted correlation id also exposed as `x-request-id` on a worker 500 response, otherwise the tail worker mints a random UUID |
| `meta` | optional structured invocation metadata on outcome/cron records |
| `fields` | optional structured fields extracted from a single-plain-object `console.log` |

Optional fields are absent when unavailable. Missing runtime information is
serialized as `null` inside `meta` when the key is part of that schema; it
is never invented.

### Control characters

`message`, the string values in `meta`/`fields`, `invocationId` and `outcome`
are untrusted tenant text. Ingest neutralizes control characters before
storage: NUL is dropped and every other C0/C1 control (including DEL) is
replaced with its visible `\u{..}` escape. `\n` and `\t` are kept because
exception stack traces are multi-line; the CLI renderers escape every
remaining control, including `\n` and `\t`, so tenant text cannot forge a log
line or send terminal escape sequences to an operator running `of logs` /
`of dev`.

## Outcome and cron metadata

`meta` currently contains:

- `trigger`: `fetch`, `cron`, `queue`, `alarm`, `rpc`, `email`, `tail`,
  or `other`, derived by duck-typing the pinned `TraceItem.event` shape.
  The pinned workerd exposes these event objects (verified against the
  binary in `deploy/docker/workerd.lock`):
  `{request, response}` for fetch, `{cron, scheduledTime}` for a real
  scheduled event, `{rpcMethod}` for a service-binding call,
  `{scheduledTime}` (an ISO string, not a number) for a Durable Object
  alarm, `{queue, batchSize}`, `{mailFrom, rcptTo, rawSize}`,
  `{consumedEvents}`, and empty objects for connect/hibernate events.
- `method`, `url`, `status`, `outcome`: request/response facts. `status`
  is null when workerd reports no response (for example an uncaught
  exception).
- `cpuMs`, `wallMs`: workerd-reported values, or null when absent. The
  pinned standalone runtime often reports zero for sub-millisecond work;
  zero is the runtime value, not an interpolation.
- `scriptVersion`, `entrypoint`: version id and entrypoint when workerd
  exposes them, otherwise null. A standalone deployment usually has no
  script version, and only Durable Object methods and named entrypoints
  carry an `entrypoint`.
- `colo`: the OpenFlare cell id when the host renders it into the tail
  worker, otherwise null. This is cell identity, not a Cloudflare edge
  colo.
- `clientIp`: only the value of the injected `cf-connecting-ip` header,
  or null. The tail worker never uses the TCP peer and never uses
  `request.cf.clientIp` as a substitute.
- `geo`: a sparse object copied from primitive `request.cf` values
  (`country`, `city`, `region`, `continent`, `asn`, `asOrganization`,
  `timezone`). Missing fields are omitted and no geo value is guessed.
  `cf.colo` is not copied because `meta.colo` already names the cell.
- `headers`: the fixed allowlist `user-agent`, `content-type`, and
  `referer` only. workerd additionally redacts credential-looking header
  names, and the tail worker never forwards anything outside this list.
- `cron`, `queue`, `batchSize`: trigger-specific values when present,
  otherwise null.
- `requestBody`: opt-in masked request body capture (next section);
  absent unless capture produced a record for this invocation.

### Cron runs on the pinned runtime

The pinned workerd has no cron trigger of its own. The platform cron
facade invokes the Worker's `scheduled()` handler through a service
binding, so the tail event is `{rpcMethod: "scheduled"}` and carries no
cron spec or scheduled time. Those invocations are reported with
`meta.trigger` `cron` and `meta.cron` null, and they produce a normal
outcome record: the collector never invents a `kind: "cron"` run line
with a fabricated schedule. A `kind: "cron"` history line is emitted
only when the runtime event itself carries `event.cron` and a usable
`event.scheduledTime`.

### Sampling and correlation

Head sampling is evaluated once per invocation before any record is
built. A sampled-out invocation contributes nothing. For a fetch that
entered through the host ingress, the invocation id is minted there,
passed to workerd as the internal `x-of-invocation-id` header, and used
verbatim by the tail worker; other invocations get one random id from the
tail worker. Every log, exception, and outcome/cron record of the
invocation carries the same value, so the console can group a run without
parsing messages. When workerd turns an uncaught exception into a 500,
the ingress also exposes that value to the HTTP caller as `x-request-id`.

Query keys remain visible in `url`, but every query value is replaced by
`[REDACTED]` before the record leaves the tail worker. The legacy
human-readable outcome `message` uses the same redacted URL. This textual
redaction is deliberate: a malformed URL must not bypass it.

### Request body capture (opt-in)

`TraceItem` carries no request body, so capture happens in the
platform entry wrapper (`of-config/src/waituntil.rs` plus the
`of-reqbody.mjs` module rendered only for opted-in workers). It reads
`request.clone()` only, before the tenant handler runs, so the
original request stream is unaffected and the tenant still reads the
full original body. Masking runs in the worker isolate: a raw body
never leaves the worker unmasked.

Settings (all under `[observability.logs]` in wrangler config):

- `request_body_capture` (default false): enable capture for this
  worker. Effective only when log collection is on for the host and
  the instance-wide kill switch (`requestBodyCaptureKillSwitch` in
  the host config) is off; the kill switch renders no capture module
  at all.
- `request_body_max_bytes` (default 8192, hard max 16384, validated
  1..=16384): capture bound.
- `request_body_mask_contact` (default true): partially mask email
  addresses and phone numbers inside captured bodies.

Eligibility: methods POST/PUT/PATCH/DELETE only, content types
`application/json` (including `+json`), `application/x-www-form-urlencoded`,
and `text/*` only. A declared `content-length` over the bound is
never read. A chunked/unknown-length body is read at most the bound
(plus one detection byte) and marked `truncated` when more data
remains. The whole read is also bounded in time (250 ms): a slow or
stalled upload does not hold the tenant handler; the capture gives up,
cancels only its cloned copy of the stream (the tenant still reads the
full original body), and records `captured: false, reason:
"read_timeout"`. Multipart, binary, and oversized bodies record only
`{contentType, size, captured: false, reason}`.

Masking is deterministic:

- Sensitive key names (case/separator-insensitive, matched per
  camelCase/non-alphanumeric segment or joined form, at any JSON
  depth and for form fields): password/passwd/pwd, secret, token and
  its access/refresh/id forms, authorization/auth, api-key forms,
  client-secret and private-key forms, cookie, session/session-id,
  csrf, otp, pin, card/card-number/cc, cvv/cvc, ssn, iban. The whole
  value becomes `[REDACTED]` whatever its JSON type.
- Value patterns anywhere in text: JWTs, `Bearer` credentials, PEM
  private key blocks, AWS/GitHub/Stripe-live/Slack/`sk-` prefixed
  keys, credit card numbers passing the Luhn check, and long
  (>= 32 chars) high-entropy tokens. Each becomes
  `[REDACTED:<kind>]`. A normal UUID is not flagged as high-entropy,
  and Luhn-invalid digit strings are not cards. Kinds counted in
  `masked`: `key`, `jwt`, `bearer`, `pem`, `aws_key`, `github_key`,
  `stripe_key`, `slack_key`, `sk_key`, `card`, `high_entropy`,
  `email`, `phone`.
- Email/phone partial masking (when enabled): `j***@example.com`;
  phone digits are masked except the final two.
- Text that is not parsed structurally (JSON cut by the bound or
  otherwise invalid, `text/*` bodies, and string values) gets the
  value-pattern pass plus a key-name pass with the same sensitive-key
  rule: JSON-shaped `"key": value` pairs (string, scalar, or nested
  value, including a value cut at the end of the text) and
  `key=value` / `key: value` pairs have the value replaced by
  `[REDACTED]`. A PEM private key block or a JWT cut by the bound is
  redacted through to the end of the text.
- Any masking failure (budget exceeded, depth exceeded, exception)
  fails closed: the body is dropped and the record is
  `captured: false, reason: "mask_error"`.

Record shape on the outcome record:
`meta.requestBody = {contentType, size, truncated, captured, masked, body}`
for captures, and `{contentType, size, truncated, captured: false, reason}`
otherwise (`size` is the declared content-length when known, else
the bytes read, or null for a truncated unknown-length body). Reasons:
`too_large`, `unsupported_content_type`, `read_error`, `read_timeout`,
`mask_error`.

Transport: the entry wrapper emits one structured console line
carrying a per-worker token (derived from the host log pepper, so
tenant code cannot forge it). The capture module binds the platform
logger handle while it evaluates, which precedes tenant module
evaluation in the rendered module order, so the carrier never goes
through the tenant-visible `console.log` global: a tenant that
replaces that global (at module load or later) cannot observe the
carrier or read the token. The tail worker verifies the token,
attaches the sanitized record to the outcome `meta`, and drops the
carrier line itself. Head sampling and `invocationLogs=false` apply
as usual: a dropped invocation or outcome record takes its captured
body with it. The host hub bounds `meta.requestBody.body` at the
16 KiB hard max and strips body/masked fields from any record that
is not `captured: true` (defense in depth behind the tail worker).

Capture covers the default entrypoint's `fetch` handlers (object,
WorkerEntrypoint class, and service-worker-syntax fallback).
Durable Object `fetch` invocations are not captured.

## Structured console fields

When a `console.log` call has exactly one argument and that argument is a
plain object, the tail worker copies it to `fields`:

- objects are flattened with dotted keys to depth 2;
- deeper or non-primitive values are JSON-formatted as strings;
- at most 64 keys are kept;
- string values are cut to 256 bytes in the tail worker.

The hub is still authoritative: it treats `meta` and `fields` as
untrusted tenant input, drops non-object attachments, bounds nested
structure, and includes both attachments plus `invocationId` in ring size
accounting.

## Redaction and client IP privacy

Tenant secret values registered for the generation (and bounded previous
values across rotation) are replaced by `[REDACTED]` before truncation and
storage. This applies recursively to every string value in `meta` and
`fields`, including the JSON-escaped form of a secret, exactly as it does
to `message`. Object keys are schema field names and are not treated as
log payloads.

`[ingress.clientIp]` controls whether ingress synthesizes a trustworthy
`cf-connecting-ip` header at all:

- `mode = "none"` (default): no header is injected, so log
  `meta.clientIp` is null.
- `mode = "trusted-xff"`: a trusted proxy may supply the client IP through
  the XFF chain; upstream `cf-connecting-ip`/`true-client-ip` are not
  honored directly.
- `mode = "cloudflare"`: upstream `cf-connecting-ip` (with
  `true-client-ip` fallback) is honored only when the trusted-peer and
  Cloudflare-adjacent-hop checks both pass; otherwise the XFF-derived
  value is used.

Thus the log pipeline does not make its own trust decision: it records
only the validated header that ingress chose to inject. Runtime collection
keeps the full value by default. The approved plane-side privacy mode
`PLANE_LOGS_CLIENT_IP=full|truncate|off` is applied by the control plane
at write time; `truncate` and `off` are not runtime redaction modes and do
not change `[ingress.clientIp]` semantics.

## Live tail acceleration

The plane may include optional `fastDrain: string[]` in a successful log
push response. A missing field means legacy behavior. A non-empty list is
advisory and has a 60 second TTL: while active, the controller drains the
pod that is producing records for a listed worker every 500 ms instead of
waiting for the normal 2 second tick. An empty array clears the state.
Malformed response metadata is ignored; it never turns an accepted push
into a retry.

The pod drain API is pod-wide rather than worker-selective. The controller
therefore activates the fast pod drain only when the pushed batch actually
contained one of the listed workers, which is the closest safe runtime
implementation of the worker-level signal.

## CLI

`of logs` keeps its existing meanings:

- `of logs --root <dir> <worker>` reads the local standalone host ring.
- `of logs --worker <name>` reads a bounded control-plane snapshot. It
  prints one compact human-readable line per record by default (the
  `of tail` pretty shape: `YYYY-MM-DDTHH:MM:SS.mmm+HH:MM LEVEL message`,
  local time with UTC offset); `--json` prints the snapshot document as
  pretty-printed JSON instead.

`of logs --json` preserves `invocationId` verbatim when a record carries
one. Human log lines omit it, so the `of dev` console format is unchanged.

`of tail <worker>` is the control-plane live tail. It uses the selected
`of login` profile and connects to:

```text
GET /api/v1/observability/tail?workers=<team:worker>&level=&status=&q=
```

Flags:

- `--format pretty|json` (default `pretty`): human lines
  (`YYYY-MM-DDTHH:MM:SS.mmm+HH:MM LEVEL message`, local time with a
  numeric UTC offset) or the exact SSE JSON payload per line (a safe
  JSON payload stays byte-exact; ESC/C0/C1 control bytes are escaped
  so a relayed record cannot drive the terminal);
- `--status <status>`: server-side status filter such as `5xx`;
- `--search <text>`: server-side text filter (`q`);
- `--level <level>`: server-side level filter.

The CLI reconnects interrupted streams and uses `Last-Event-ID` whenever
the server supplies event ids. Auth, authorization, and missing-endpoint
failures are terminal; transport interruptions retry with bounded backoff.
