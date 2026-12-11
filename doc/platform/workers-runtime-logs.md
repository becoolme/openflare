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
| `invocationId` | optional random UUID minted once per runtime invocation; all logs, exceptions, and outcome/cron records for that invocation carry the same value |
| `meta` | optional structured invocation metadata on outcome/cron records |
| `fields` | optional structured fields extracted from a single-plain-object `console.log` |

Optional fields are absent when unavailable. Missing runtime information is
serialized as `null` inside `meta` when the key is part of that schema; it
is never invented.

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
built. A sampled-out invocation contributes nothing; a sampled-in
invocation gets one random `invocationId`, and every log, exception, and
outcome/cron record of that invocation carries the same value, so the
console can group a run without parsing messages.

Query keys remain visible in `url`, but every query value is replaced by
`[REDACTED]` before the record leaves the tail worker. The legacy
human-readable outcome `message` uses the same redacted URL. This textual
redaction is deliberate: a malformed URL must not bypass it.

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
- `of logs --worker <name>` reads a bounded control-plane snapshot.

`of tail <worker>` is the control-plane live tail. It uses the selected
`of login` profile and connects to:

```text
GET /api/v1/observability/tail?workers=<team:worker>&level=&status=&q=
```

Flags:

- `--format pretty|json` (default `pretty`): human lines or the exact SSE
  JSON payload per line;
- `--status <status>`: server-side status filter such as `5xx`;
- `--search <text>`: server-side text filter (`q`);
- `--level <level>`: server-side level filter.

The CLI reconnects interrupted streams and uses `Last-Event-ID` whenever
the server supplies event ids. Auth, authorization, and missing-endpoint
failures are terminal; transport interruptions retry with bounded backoff.
