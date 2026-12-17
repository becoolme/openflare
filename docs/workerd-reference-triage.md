# Bundled-workerd reference-module triage

`conformance/reference.mjs` executes selected conformance cases against workerd's own bundled modules (`/workerd/kv.js`, `/workerd/d1.js`, `/workerd/r2.js`, `/workerd/ratelimit.js`) using local disk state. It is a differential oracle, not a source of passes: when the bundled reference and OpenFlare disagree, the difference must be classified against independent source evidence.

The pinned local run used digest-verified workerd `vrt-20261125-31ed629` and produced **7 passed, 2 failed, 12 skipped**. The failing case registrations live in `conformance/reference-divergences.v1.json`; `scripts/contract/check-reference-divergences.mjs` fails if any registered step stops appearing as a failed bundled-reference step without an explicit registry update.

## D1 `dump()` / very large results

Observed bundled behavior:

- `dump()` returns `D1_DUMP_ERROR: Status + 404`.
- A query-result test above 50 MB first hits workerd's RPC serialization cap: `Serialized RPC arguments or return values are limited to 32MiB`.

Source-backed classification:

- cloudflare/workerd PR #8486 says bundled D1 serves the `query()` RPC method plus POST `/query` and `/execute`; `/dump` is not listed as a served endpoint.
- The same PR says `PRAGMA miniflare_d1_export` is the export path used by `wrangler d1 export --local`, while `cloudflare-internal:d1-api` implements deprecated `dump()` by POSTing `/dump`.
- PR #8486 also says D1 size limits are not included in the initial bundled implementation.

Target contract: these are reference-harness/transport limitations, not evidence that OpenFlare's Workers-facing `dump()` behavior is correct or incorrect. OpenFlare keeps its existing compatibility assertions; real Cloudflare edge differential evidence is still required before declaring those assertions externally calibrated.

## KV validation-error envelope

Observed bundled behavior for invalid TTL/list-limit/key-size inputs:

- `name` is `Error`;
- messages are upstream service envelopes such as `KV PUT failed: 400 Invalid expiration_ttl of 30...`.

OpenFlare conformance currently expects Workers-facing `TypeError` plus stable codes such as `KV_INVALID_OPTIONS` / `KV_KEY_TOO_LARGE`.

Source-backed classification:

- cloudflare/workerd PR #8172 says built-in KV makes no change to the API surface Workers see.
- workers-sdk Miniflare tests expect `Error` objects with the upstream `KV PUT failed` service-envelope message.

Therefore the bundled result is **not sufficient evidence** that OpenFlare's TypeError/code contract is correct, and OpenFlare's current expectation is also **not yet externally proven**. This remains an open target-contract divergence requiring real Cloudflare edge evidence or stronger authoritative source evidence. The mismatch is intentionally kept visible rather than weakening assertions.

The real-workerd CI job checks the divergence registry immediately after
generating its bundled report. The offline parser matrix does not consume
this runtime artifact; a missing report still fails the real-workerd check.
