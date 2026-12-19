# PG (of-native Postgres)

Typed Postgres access over the tenant HTTP gateway. The worker holds only a
binding object; the tenant token and endpoint live provider-side in the PG
credential channel and never enter the isolate or the worker bundle.

**Status: Partial**

## Wrangler configuration

```toml
[[pg]]
binding = "DB"
id = "my-db"                    # logical tenant/resource name
endpoint = "https://pg.example.com"
tenant_slug = "tenant-prod"
read_only = false
```

`endpoint`, `tenant_slug` and `read_only` are accepted wrangler-shape keys,
but they are not credential material and are not authoritative in the packed
worker. The signed credential payload delivered to the provider is
authoritative: `{token, endpoint, tenantSlug, credentialVersion, readOnly}`.
Credentials are never read from TOML.

## Where it runs

The isolate sees only the binding facade. SQL execution happens in the
trusted provider path: `facade-pg` → the provider internal binding route →
the configured tenant HTTP gateway. Token material is read only from the
0600 provider credential file, never from the bundle, TOML, env, or desired
state.

## Runtime surface

`env.DB` exposes the of-native typed query surface through `facade-pg` and
the provider's internal binding route:

- `query` / `execute` for one parameterized statement;
- `transaction` for a bounded batch;
- a `fetch` adapter for Neon-compatible callers;
- `prepare()` rejects with `BINDING_CAPABILITY_UNSUPPORTED`.
- TCP `connect()` is unavailable — use [Hyperdrive](hyperdrive.md) for
  Postgres wire-protocol sessions. The isolate binding is a Fetcher: its
  native `connect(address)` socket entrypoint takes precedence over the
  facade RPC method, so its rejection need not carry the facade stable code.
  The native socket may resolve `opened` for the facade channel before
  I/O fails. It does not provide a PostgreSQL wire session: an SSLRequest
  write/read fails rather than negotiating with the database.

The provider posts Neon-compatible SQL requests to
`{endpoint}/v1/tenants/<tenantSlug>/sql` with the token from
`pg-credentials.json`. `readOnly` is enforced database-side by issuing the
batch with `neon-batch-read-only: true`; it is not a SQL-text filter.

Batch transaction headers are forwarded only after value validation: the
provider re-emits `neon-batch-isolation-level` only for the four canonical
isolation levels (`read uncommitted`, `read committed`, `repeatable read`,
`serializable`; the compact driver spellings such as `ReadCommitted` are
accepted and normalized to these), and `neon-batch-deferrable` /
`neon-batch-read-only` only for `true`/`false`. Any other value is dropped
rather than forwarded to the gateway, including under a read-only grant.

The endpoint is tenant-chosen credential material, so the provider always
resolves it under the public-only egress policy: loopback, private,
link-local (cloud metadata) and other non-public addresses are refused at
request time and again at connect time. An operator that terminates the
platform tenant gateway at a cluster-internal address pins that exact base
URL in provider configuration:

```toml
[pg]
credentialsFile = "/run/of/render-inputs/pg-credentials.json"
tenantGatewayEndpoint = "http://pg-gateway.openflare-data.svc:8080"
```

Only a credential endpoint that exactly matches the pin may use the
non-public path; every other endpoint remains public-only. Do not disable
the guard process-wide for a tenant-chosen endpoint.

## Backends

The backend is a Neon-compatible tenant HTTP gateway endpoint
(`POST {endpoint}/v1/tenants/<tenantSlug>/sql`). There is no embedded
PostgreSQL server in this binding path and no direct TCP backend selection
by the worker. Hyperdrive is the separate wire-protocol backend path.

## Standalone credentials

In standalone mode `[[pg]].id` is the logical tenant id. The provider reads
the matching entry from `secrets/pg-credentials.json` under
`ofpgcred:<id>`; desired state carries only the reference. A missing or
malformed credential fails closed.

## Control-plane deploy and resource management

Control-plane deploy supports `[[pg]]` / `[bindings.pg]`. In that mode the
wrangler `id` (or the `[bindings.pg]` value) is resolved as a plane PG tenant
resource **name or server-minted id** in the deploy team and cell. The version
carries only `ofpg:<server-id>` plus permissions; token material never enters
the version or desired state.

Manage resources with:

```sh
printf '%s\n' "$PG_TOKEN" | of pg create edge-pg \
  --endpoint https://pg.example.com \
  --tenant-slug tenant-prod --profile prod
of pg list --profile prod
of pg get edge-pg --profile prod
of pg update edge-pg --read-only --profile prod
of pg update edge-pg --read-write --endpoint https://pg2.example.com \
  --tenant-slug tenant-prod --profile prod
printf '%s\n' "$NEW_PG_TOKEN" | of pg credential edge-pg --profile prod
of pg delete edge-pg --profile prod --yes
```

Tokens are read from stdin only and are never printed back. `create` requires
an initial token because a credential-less PG tenant is not deployable.
Creation is not idempotent: an existing resource name returns 409 because the
write-only token cannot prove whether a resubmitted token was applied; use
`credential` intentionally for rotation.

Deploy resolves the tenant before creating the worker or version, requires it
to be in the same team/cell, and fails closed when no credential is
configured. The plane applies the same ownership and credential checks at its
version write boundary, so direct API clients cannot bind another team's
tenant or a credential-less row. `delete` is rejected while any retained
worker version still references the tenant. PG deletion is catalog-only: the
database endpoint is external/platform infrastructure, not cell-local storage
purged by the plane.

`--endpoint` must be an `http`/`https` URL without embedded credentials, query, or
fragment. `--tenant-slug` accepts ASCII alphanumeric characters plus `_` and `-`
up to 100 characters. `update` is the intentional lifecycle path for endpoint,
tenant slug, or read-only fencing changes; token rotations use `credential`.
Both increment the provider credential version, and runtime enforcement remains
the credential payload's `readOnly` bit.

## Known differences from Cloudflare

- This is not Cloudflare Hyperdrive. It is the of-native typed HTTP SQL
  binding; use Hyperdrive for `postgres://` driver compatibility.
- No MySQL, no wire-protocol `connect()`, no transaction pinning beyond the
  provider batch semantics.
- Credential rotation converges through cell render-inputs; existing provider
  processes pick it up on the normal render-inputs refresh path.
- `endpoint`, `tenant_slug` and `read_only` in TOML are accepted for the
  wrangler shape but do not override the plane/provider credential payload.

## Unsupported keys and error shape

`pg[]` accepts `binding`, `id`, `endpoint`, `tenant_slug` and `read_only` —
anything else fails closed with `OF_CONFIG_UNSUPPORTED_FIELD`. Missing or
malformed `binding`/`id` fails normalization. Because credentials are never
read from TOML, there is no `token` or password key: adding one is an
unsupported-field error rather than a secret accepted into the bundle.

Provider-side failures are typed: a missing credential reference fails closed
as credential unavailable; malformed credential payloads fail provider load;
upstream HTTP/query failures are surfaced through the binding error path
without leaking the token.

## Examples and tests

- `facade/test/pg.test.mjs` — facade transport contract.
- `of-provider/src/pg.rs` — provider-side credential parsing, request caps
  and read-only batch enforcement.
- `scripts/test/control-plane-cli-e2e.mjs` — control-plane CLI lifecycle and
  deploy translation contract.

## Changelog

- 2026-12-13: Validate `neon-batch-isolation-level`, `neon-batch-deferrable`
  and `neon-batch-read-only` header values against their fixed vocabularies
  provider-side (dropping invalid values) so caller text cannot reach the
  gateway's transaction setup.
- 2026-12-02: Control-plane deploy/resource management: team/cell-scoped
  plane PG tenant resolution, write-only token rotation, credential
  fail-closed validation, and referenced-resource delete protection.
