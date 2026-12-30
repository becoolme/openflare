# Rate limiting

Workers-style `[[ratelimits]]` bindings — an in-process fixed-window
limiter inside the `facade-ratelimit` system worker.

**Status: Partial**

## Wrangler configuration

```toml
[[ratelimits]]
name = "LIMITER"
namespace_id = "1001"
simple = { limit = 1500, period = 60 }
```

- `name` — `env.<name>` binding name (required).
- `namespace_id` — a decimal-digit string of 1–32 digits, kept a string
  on the wire like Cloudflare (required).
- `simple.limit` — units per period; a call counts as its `delta`
  (default 1), 1–1,000,000 (required).
- `simple.period` — window length, 10 or 60 seconds only (required).
- At most 16 `[[ratelimits]]` entries per worker.

## Control-plane deploy

`of deploy` against a control plane translates the normalized rate-limit
binding to a plane `RATELIMIT` record whose `resourceId` is the strict
`<namespaceId>:<limit>:<period>` encoding consumed by the cell. The CLI
re-validates digit-only `namespaceId` (1–32 digits), `limit` (1–1,000,000)
and `period` (10 or 60) before submission; malformed values fail before a
worker is created or a version is uploaded. No separate rate-limit resource
is provisioned — the counter remains owned by the cell runtime.

Native `of.toml` equivalent:

```toml
[bindings.ratelimit]
LIMITER = { namespaceId = "1001", limit = 1500, period = 60 }
```

## Where it runs

- The tenant binding is a plain service binding to `facade-ratelimit`'s
  `RateLimiter` entrypoint; `env.LIMITER.limit({ key, delta })` is a
  `WorkerEntrypoint` RPC (`facade/facade-ratelimit.ts`).
- Identity and limits come only from host-injected `ctx.props` — a
  tenant can pass nothing but `key` and `delta`. The counter scope is
  tenant + `namespace_id` + `simple.period`, so two tenants never share
  a counter.
- As on Cloudflare, Workers of one tenant that use the same
  `namespace_id` and period share counters for a given `key`, each
  checked against its own `simple.limit`. Use a different `namespace_id`
  to keep a binding separate.
- A call succeeds while the count is below the limit, even if its
  `delta` takes the count past it. A failed call adds nothing.

## Backends

None — counters live in the facade system worker's process memory
(`RateLimitStore`), fixed-window semantics.

## Known differences from Cloudflare

- **Process-local.** Cloudflare's counters are approximate, eventually
  consistent and separate per Cloudflare location. Here they are exact
  within one tenant workerd process, but a restarted process resets the
  window, and with multiple cells each enforces the full limit on its
  own.
- **Bounded memory.** A process keeps at most 25,000 live keys per
  namespace and period and 100,000 in total. Past that the oldest key is
  dropped and its count restarts.
- `simple.period` accepts only 10 or 60 (the same rule Cloudflare
  documents); everything else fails at deploy.
- `key` semantics: the limiter partitions on `key` inside the tenant's
  counter scope; `limit({ key })` returns `{ success }` like
  Cloudflare's binding.

## Unsupported keys and error shape

- `ratelimits[]` accepts only `name`, `namespace_id`, `simple` — e.g.
  `ratelimits[0].extra` → `OF_CONFIG_UNSUPPORTED_FIELD`.
- `simple` accepts only `limit` and `period` — e.g.
  `ratelimits[0].simple.burst` → `OF_CONFIG_UNSUPPORTED_FIELD`.
- Non-digit / numeric / oversized `namespace_id`, `limit` outside
  1–1,000,000, `period` outside {10, 60} → `OF_CONFIG_INVALID`.

## Examples and tests

- `facade/test/ratelimit.test.mjs` — facade rate-limit contract tests.
- `of-local/tests/local_ops.rs` — standalone Wrangler projection into
  the signed rate limit binding.
- `shared/of-project-config-vectors.json` — golden vectors covering
  `ratelimits` normalization and every rejected field/bounds case.

## Changelog

- 2026-12-30: counters are shared by all Workers of a tenant that use the
  same `namespace_id` and period; before, each Worker had its own. Give
  bindings different `namespace_id` values to keep them separate. `delta`
  may now take the count past the limit, as on Cloudflare. Bindings that
  share a namespace but use different periods no longer reset each other.
- 2026-11-20: Standalone Wrangler projection carries rate-limit settings into the signed desired state.
