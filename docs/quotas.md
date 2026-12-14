# Per-worker quotas (`limits`)

Every worker runs with a declared quota set — CPU budget, isolate memory,
outbound subrequests and outbound connections. The values travel in the
signed `compute.desired` snapshot (`quotas { cpuMs, memoryMb, subrequests,
outboundConnections }`). This page documents how a declaration becomes an
enforced limit, and what "not enforced" looks like.

## Declaring limits

### Wrangler (`wrangler.toml` / `wrangler.jsonc`)

Cloudflare's `limits` block maps onto the snapshot quotas:

```toml
[limits]
cpu_ms = 200
subrequests = 150
```

| wrangler key | quota | range |
| --- | --- | --- |
| `cpu_ms` | `quotas.cpuMs` | 1..300000 ms (5 min, the Cloudflare cap) |
| `subrequests` | `quotas.subrequests` | 0..10000 (platform cap; Cloudflare paid allows more) |

`limits` is a partial override: an absent dimension keeps the platform
default. Unknown keys (`limits.memory_mb`, ...) are rejected with
`OF_CONFIG_UNSUPPORTED_FIELD`, out-of-range values with
`OF_CONFIG_INVALID` naming the exact path (`limits.cpu_ms`). Nothing is
clamped.

### `of.toml` (standalone)

```toml
[quotas]
cpuMs = 200
memoryMb = 192
subrequests = 150
outboundConnections = 16
```

Every field is optional; absent dimensions take the platform default
(50 ms CPU / 128 MiB / 50 subrequests / 16 outbound connections). Values
outside the protocol bounds fail the deploy with the field name
(`quotas.cpuMs`, ...); `outboundConnections` is capped at 1000, the
bound the pinned workerd enforces at config load.

### Platform API

The deploy request accepts a `quotas` object with the same four dimensions.
Omitting it means "no declaration" (platform defaults). On a cell that does
not report the `quotas` capability, declaring a non-default quota is a
`409 OF_CAPABILITY_UNSUPPORTED`.

## How a declaration is rendered

For each worker `of-config` emits a workerd `limits` group — an OF fork
extension (`Worker.limits` in `workerd.capnp`):

```capnp
worker = (
  compatibilityDate = "2026-11-01",
  limits = (cpuMs = 200, subRequests = 150),
  ...
)
```

Rules:

- **Only declared dimensions are emitted.** A dimension equal to the
  platform default is "not declared" and is omitted — an upgraded cell
  renders byte-identically for a worker that never set limits, so stock
  workerd behaviour (no limit) is preserved.
- **0 is never emitted.** `0` means "no declared budget" (`subrequests = 0`);
  workerd reads an absent dimension as unlimited, so the config never claims
  a limit of zero.
- All four dimensions reach workerd. `memoryMb` bounds the V8 heap plus
  external bytes (ArrayBuffer/WASM backing stores, including decoded image
  bitmaps) — not native/SQLite memory — and startup evaluation is not
  CPU-limited. `outboundConnections` bounds simultaneous outbound
  connections per invocation: the (N+1)th open *queues* until a slot frees
  (a slot is held until the caller is done with the client — in practice
  until the response body is read) instead of failing, matching
  Cloudflare's documented semantics. Calls into internally-provided
  services (KV, R2, actor storage) open no outbound connection and are
  exempt.

### System workers (`cpuMs`, `memoryMb`, `subRequests`)

System workers (facades, `of-egress`, `of-no-network`) carry
**platform-declared** budgets from `facade/manifest.json` — the same
`limits` group, sourced by `gen-manifest.mjs` instead of a tenant
declaration. A service-binding call creates an invocation on the callee,
so the callee's own limits bound work burned inside a facade (image
decode/encode, text rasterization, multipart scans); the tenant's quota
does not cover it. Budgets are tiered: `facade-kitesurf` (300s CPU,
1024MB, 10000 subrequests — the vendored browser engine: every CDP
session spans `env.LOADER` page isolates whose per-page wasm, font
fetches and frame renders all burn the engine worker's budget),
`facade-images` (10s CPU, 768MB, 64 subrequests — decoded frames and
transform temporaries live in V8 external memory; src + draw overlays +
fonts fan out), `of-egress`
(2s, 192MB, 64 subrequests — buffered multipart plus payload),
`facade-kitesurf-front` and the other thin RPC facades plus
`of-no-network` (1s, 128MB, 8 subrequests — ≤2 binding-backend calls
per invocation).
`subRequests` counts outbound fetches through `globalOutbound` and
service-binding calls (binding-backend included); calls into
internally-provided services are exempt. `0`/absent keeps a dimension
unbounded. The memory check runs at `enterJs` boundaries, so it bounds
residency and accumulation — a single turn's transient spike can
overshoot before the next check.

Dynamic dispatch workers rendered outside `emit_system_worker` carry
**emit-site** budgets: `facade-cron-<id>` and `facade-wfops-<id>` get
the thin tier with `subRequests = 2` (one binding call per trigger/op);
`facade-qconsumer-<id>` and `facade-router-<id>` inherit their manifest
entry's budgets; `of-heartbeat` gets thin cpu/mem and no `subRequests`
(it makes zero outbound calls); `of-wu-probe` gets 2s/128MB and
`subRequests = max(2 × tenant workers, 16)` — it fans out one
service-binding call per tenant worker. The workflow engine, DO
storage service, secrets store, tail worker and workflow loopback
remain unlimited: they are tenant-facing compute or internal plumbing,
not dispatch glue.

## Cell capability (`quotas`)

The capability bit is reported in every desired-state ACK
(`capabilities.quotas`), like `workerLoader`. Semantics:

| cell state | declared non-default quota | undeclared (defaults) |
| --- | --- | --- |
| `quotas: true` (pinned fork) | rendered and enforced | no `limits`, platform default not enforced — surfaced as `quotasEnforced: false` |
| `quotas` absent/false (stock workerd / pre-fork cell) | **409 `OF_CAPABILITY_UNSUPPORTED`** at deploy (control plane); if it still reaches the host, assembly fails with `CONFIG_QUOTA_UNSUPPORTED` and the previous generation keeps serving | allowed; the deploy response carries a `WRANGLER_FIELD_UNENFORCED` warning (control-plane side) |

The bit is opt-in (`quotas = true` in the cell-controller config) and is
**omitted from the ACK while false**, so a control plane whose strict schema
does not know the key yet keeps accepting acks. Enable it per cell only after
the control-plane schema ships; until then a declared non-default quota is
refused with 409 (fail closed). The of-host side (`[render] quotas`) defaults
ON because the pinned workerd
([`deploy/docker/workerd.lock`](../deploy/docker/workerd.lock)) carries the
patch; set it to `false` only for a stock-workerd host.

`quotasOutboundConnections` is a separate sub-bit for rolling workerd
upgrades: the original `quotas` bit proves the first three dimensions render,
while only the newer pinned fork accepts and enforces
`limits.outboundConnections`. A cell running this runtime generation reports
the sub-bit whenever `quotas = true`; older cells never carry the key, so the
control plane can tell the two fork generations apart. A worker declaring an
outbound-connections deviation needs both capability bits at admission.

Fail-closed layers, in order:

1. control plane: capability missing + declared non-default quota → 409;
2. `of-config::ensure_quotas_enforceable` (host assemble / standalone
   preflight) → `CONFIG_QUOTA_UNSUPPORTED`, no new generation is written;
3. `workerd test` config dry-run: an unknown `limits` field fails the load,
   the previous generation keeps serving.

## Diagnostics

`of status` reports, per worker:

```json
"workers": [
  {
    "name": "api",
    "workerId": "w_...",
    "quotas": { "cpuMs": 200, "memoryMb": 128, "subrequests": 150, "outboundConnections": 16 },
    "quotasEnforced": true
  }
]
```

- `quotas` is the declared set (platform defaults when nothing was declared).
- `quotasEnforced` is `true` only when the root's host renders `limits`
  (`render.quotas`) **and** the worker declared at least one enforceable
  dimension. Platform defaults are never rendered, so a worker that declared
  nothing reads `false` — the diagnostic never claims an enforcement that
  did not happen.

`of-host` writes the pod-level flag to `<workDir>/host-status.json` as
`quotasEnforced`, which `of status` merges under `host.status`.

## Testing

| layer | test |
| --- | --- |
| render | `cargo test -p of-config` — golden (`tests/golden/tenant.capnp`), declared-dimension emit, 0/default omission, out-of-bounds rejection, capability gate |
| host | `cargo test -p of-host --lib`; `tests/assemble.rs::quotas_capability_off_fails_closed` |
| standalone | `cargo test -p of-local` — wrangler `limits` normalization, partial `[quotas]`, `of status` diagnostics |
| cell | `cargo test -p cell-controller` — ACK `quotas` bit (omit while false) |

Real-workerd enforcement (CPU 1102 / subrequest / isolate OOM) lives in the
fork's own test suite.
