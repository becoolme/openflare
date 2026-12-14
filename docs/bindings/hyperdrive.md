# Hyperdrive

Hyperdrive-compatible Postgres access: a `postgres://` connection string
visible to the worker, routed through the egress layer to a loopback
proxy — real credentials never enter the isolate.

**Status: Partial**

## Wrangler configuration

```toml
[[hyperdrive]]
binding = "DB"
database_tenant = "my-db"   # required — a of database tenant name
id = "cf-hyperdrive-id"     # accepted, never used as an identity
```

`database_tenant` is an OpenFlare extension (not a Cloudflare key): it
names a `of` DatabaseTenant resolved server-side — lowercase letters,
digits, `-`/`_`, ≤ 63 chars.

## Where it runs

- The worker sees a `json` binding
  `{connectionString, host, port, user, password, database}` whose host
  is a platform-minted unresolvable `hd<hex24>.hyperdrive.of.internal`
  name (`of-config/src/capnp.rs`, MIG-15).
- The tenant's egress policy gains the synthetic host as an internal TCP
  target; `connect()`/`postgres` drivers land on `of-provider`'s
  `pg_proxy` listener (loopback only — `pgproxy.listen` must be a
  loopback address or config load fails).
- `of-provider` proxies the Postgres wire protocol to the real upstream
  using the credential payload held under `credentialRef`
  (`ofpgcred:<id>` in `secrets/pg-credentials.json`) — the isolate only
  ever sees placeholder credentials.

## Backends

Postgres upstreams only, through `of-provider`'s `pg_proxy` listener.
The listener plus per-session limits are configured in `[pgProxy]`
(`connectTimeoutMs`, `idleTimeoutMs` 90 s, `maxSessionMs` 1 h,
`maxSessions` 256, `maxSessionsPerBinding` 8, and `maxSessionsPerTenant`
— unset by default, deriving to half of `maxSessions` so one tenant
cannot fill the global session semaphore with many bindings; defaults in
`of-provider/src/config.rs`).

### Upstream TLS (`sslmode`)

The proxy honors libpq-style `sslmode` semantics on the upstream
connection to the origin database. The posture travels inside the
provider-held credential payload (`tcp.sslmode` in
`pg-credentials.json`, render-inputs channel or hand-written in
standalone mode) — never in the isolate. The vocabulary is exactly
libpq's; an unknown value fails the credential file closed rather than
being silently reinterpreted:

| `sslmode` | upstream transport |
| --- | --- |
| `disable` | plaintext only; a server mandating SSL rejects the startup |
| `allow` | plaintext first, TLS (encryption-only) when that fails |
| `prefer` | TLS when the server offers it, plaintext on an explicit `N` — **default when absent** |
| `require` | TLS mandatory, encryption-only — with `sslrootcert` present it verifies the chain like `verify-ca` (libpq's legacy upgrade) |
| `verify-ca` | TLS mandatory; the certificate chain must verify against the trusted roots, the name is NOT checked |
| `verify-full` | TLS mandatory; chain plus hostname verification against the origin host |

`tcp.sslrootcert` (optional) is a PEM-encoded CA certificate bundle
pinning the upstream's chain: when present it replaces the platform
root store (Mozilla roots, same source as the provider's other TLS
egress) — it is never additive, or pinning would be meaningless. A
present-but-unparseable pin fails the connection closed.

Security properties enforced in `of-provider/src/pgwire.rs`:

- No silent downgrade. Once the server answers `S` to the SSLRequest,
  every TLS failure is terminal even under `prefer` — plaintext retry
  after `S` would be exactly the downgrade an SSL-stripping attacker
  triggers. `prefer`'s plaintext fallback exists only on the server's
  explicit `N` answer (the libpq semantics), plus a pre-answer retry
  for servers too old to know the packet.
- `prefer` as the default mirrors libpq and is the only non-breaking
  posture for cluster-internal plaintext endpoints; users who paste a
  provider connection string with `sslmode=require`/`verify-full` get
  exactly what they asked for.
- Encryption-only modes (`prefer`/`require`/`allow` without a pin)
  verify TLS handshake signatures but not the certificate chain —
  the documented libpq meaning, protection against passive observers,
  not active MITM.
- `verify-full` uses the origin host verbatim as the expected name:
  IP literals match IP SANs, anything else must be a valid DNS name.
- TLS failures surface as a typed session error
  (`of pgproxy PG_UPSTREAM_TLS`), distinct from connect/auth failures
  — a mismatched origin TLS posture is debuggable at the client.
- Pool keys include the sslmode and the CA pin: a `verify-full`
  session never inherits a plaintext or differently-verified parked
  backend connection.

Known limitation: SCRAM channel binding (`channel_binding=require` in
some provider strings) is not implemented — `verify-ca`/`verify-full`
already bind the session to the authenticated upstream, but a strict
`channel_binding` contract is a control-plane validation decision, not
something the runtime silently drops.

### Upstream TLS (`sslmode`)

The proxy honors libpq-style `sslmode` semantics on the upstream
connection to the origin database. The posture travels inside the
provider-held credential payload (`tcp.sslmode` in
`pg-credentials.json`, render-inputs channel or hand-written in
standalone mode) — never in the isolate. The vocabulary is exactly
libpq's; an unknown value fails the credential file closed rather than
being silently reinterpreted:

| `sslmode` | upstream transport |
| --- | --- |
| `disable` | plaintext only; a server mandating SSL rejects the startup |
| `allow` | plaintext first, TLS (encryption-only) when that fails |
| `prefer` | TLS when the server offers it, plaintext on an explicit `N` — **default when absent** |
| `require` | TLS mandatory, encryption-only — with `sslrootcert` present it verifies the chain like `verify-ca` (libpq's legacy upgrade) |
| `verify-ca` | TLS mandatory; the certificate chain must verify against the trusted roots, the name is NOT checked |
| `verify-full` | TLS mandatory; chain plus hostname verification against the origin host |

`tcp.sslrootcert` (optional) is a PEM-encoded CA certificate bundle
pinning the upstream's chain: when present it replaces the platform
root store (Mozilla roots, same source as the provider's other TLS
egress) — it is never additive, or pinning would be meaningless. A
present-but-unparseable pin fails the connection closed.

Security properties enforced in `vrt-provider/src/pgwire.rs`:

- No silent downgrade. Once the server answers `S` to the SSLRequest,
  every TLS failure is terminal even under `prefer` — plaintext retry
  after `S` would be exactly the downgrade an SSL-stripping attacker
  triggers. `prefer`'s plaintext fallback exists only on the server's
  explicit `N` answer (the libpq semantics), plus a pre-answer retry
  for servers too old to know the packet.
- `prefer` as the default mirrors libpq and is the only non-breaking
  posture for cluster-internal plaintext endpoints; users who paste a
  provider connection string with `sslmode=require`/`verify-full` get
  exactly what they asked for.
- Encryption-only modes (`prefer`/`require`/`allow` without a pin)
  verify TLS handshake signatures but not the certificate chain —
  the documented libpq meaning, protection against passive observers,
  not active MITM.
- `verify-full` uses the origin host verbatim as the expected name:
  IP literals match IP SANs, anything else must be a valid DNS name.
- TLS failures surface as a typed session error
  (`vrt pgproxy PG_UPSTREAM_TLS`), distinct from connect/auth failures
  — a mismatched origin TLS posture is debuggable at the client.
- Pool keys include the sslmode and the CA pin: a `verify-full`
  session never inherits a plaintext or differently-verified parked
  backend connection.

Known limitation: SCRAM channel binding (`channel_binding=require` in
some provider strings) is not implemented — `verify-ca`/`verify-full`
already bind the session to the authenticated upstream, but a strict
`channel_binding` contract is a control-plane validation decision, not
something the runtime silently drops.

### Binding grants (read-only enforcement)

The signed binding's `permissions` and the credential payload's
`readOnly` flag bound every TCP session (#553). Neither source can
grant what the other denied:

- **No read permission, no session.** A binding with
  `permissions.read=false` (write-only or no-access) is denied typed
  (`PG_PERMISSION_DENIED`) before any upstream dial. A pg-wire
  session cannot be kept from reading — drivers probe with `SELECT`
  during startup and most writes read too (`RETURNING`,
  `INSERT ... SELECT`) — so write-only is refused rather than
  silently admitted.
- **Effective read-only = `!permissions.write || credential.readOnly`.**
  For such a session the proxy pins the backend with
  `default_transaction_read_only = on` after upstream auth and
  before the client is admitted, so PostgreSQL itself rejects
  writes, DDL, data-modifying CTEs and prepared inserts in a
  read-only transaction (SQLSTATE `25006`). The pin also sets
  `client_encoding = UTF8` and is verified through the backend's
  own `ParameterStatus` report; it is re-asserted on every checkout,
  pooled or direct. If it fails or cannot be verified the session is
  denied (`PG_READ_ONLY_UNAVAILABLE`) instead of running unpinned.
- **Only allowlisted statements reach the backend.** Client SQL in
  Simple Query and extended-protocol Parse messages is tokenized
  following PostgreSQL's lexical rules (comments, quoted, escape,
  dollar-quoted and continued string constants); constructs whose
  reading is ambiguous are rejected rather than guessed. Every
  statement must begin with
  an allowlisted command: `SELECT`, `VALUES`, `WITH`, `TABLE`,
  `SHOW`, `EXPLAIN` (without `ANALYZE`), cursor commands
  (`DECLARE`/`FETCH`/`MOVE`/`CLOSE`), `DEALLOCATE`, transaction
  control (`BEGIN`/`START TRANSACTION` with read-only-compatible
  modes, `COMMIT`/`ROLLBACK`/`END`/`ABORT` without `AND CHAIN`,
  savepoints), and `SET`/`RESET` of a short list of client settings
  (`application_name`, `search_path`, `statement_timeout`,
  `lock_timeout`, `idle_in_transaction_session_timeout`,
  `idle_session_timeout`, `DateStyle`, `IntervalStyle`, `TimeZone`,
  `extra_float_digits`, `bytea_output`, `client_min_messages`,
  `SET TRANSACTION` with read-only-compatible modes). A small set of
  functions that change settings, run SQL text inside the server,
  signal or lock against other sessions, or change state a read-only
  transaction does not protect (`set_config`, `pg_notify`,
  `pg_terminate_backend`, advisory locks, `nextval`/`setval`,
  transaction-id assignment, `pg_stat_reset*`, replication slots,
  `dblink`, `pg_background` and similar) is rejected wherever it
  appears. The list is a best-effort backstop, not a complete
  inventory: user-defined and extension functions are not
  inspected, so the database role behind a read-only binding must
  not be able to execute functions with side effects (see below).
  Anything else — including `COPY`, `DO`, `CALL`, `PREPARE`,
  Unicode-escaped (`U&`) literals and text the lexer cannot classify
  — is rejected, and multi-statement text passes only when every
  statement does. FunctionCall (`F`) messages are rejected.
- **A rejected statement is an ordinary error.** It never reaches
  PostgreSQL as written: the backend answers with an `ErrorResponse`
  whose message names `PG_READ_ONLY_VIOLATION`, with PostgreSQL's own
  transaction and extended-protocol semantics (an open transaction is
  marked failed; a batch is skipped until `Sync`). The session and
  its backend continue.
- **Uncertain state ends the session.** The proxy holds further
  client messages while a statement is outstanding and watches the
  backend's `ParameterStatus` reports. This check detects a session
  that left read-only mode after the fact; it is not a barrier:
  reports arrive only at the end of a cycle, so it cannot stop later
  statements in the same Query, and `transaction_read_only` is not
  reported at all. If the backend ever reports
  `default_transaction_read_only` as anything but `on`, or the
  client sends a message sequence whose effect on the
  transaction cannot be determined in advance (for example a
  statement executed after a transaction end inside one pipelined
  extended batch), the client receives a FATAL
  `PG_READ_ONLY_VIOLATION` frame and the backend connection is
  discarded instead of returned to the pool. A single client message
  larger than 1 MiB ends the session the same way with
  `PG_READ_ONLY_MESSAGE_TOO_LARGE`.
- **The grant is pool-key material.** Read-only and read-write
  sessions of the same tenant/endpoint/user/database never share a
  backend socket, so a parked socket's transaction mode can neither
  leak into nor be inherited by the other grant.
- **Grant changes kill live sessions.** The sweeper compares each
  live session's admitted grant with the route's current effective
  grant (credential included): revoking write, turning the
  credential read-only, or removing read aborts the session within
  one sweep interval, like a revoked binding.

Requirements and known limits: the pin assumes the upstream honors
session-level GUCs (direct PostgreSQL, or session-mode pooling in
front of it) and forwards `ParameterStatus` reports, which PostgreSQL
sends for `default_transaction_read_only` from version 14. Older
servers, or poolers that drop those reports, fail the pin with
`PG_READ_ONLY_UNAVAILABLE`. A transaction-mode pooler that resets
GUCs per transaction would need a read-only upstream role instead;
the credential payload has no separate read-only login today.

The statement allowlist and the pin are defense in depth, not a
substitute for database privileges. Point read-only bindings at a
role that has no write privileges (only `SELECT` grants, no table
ownership, no `CREATE` on schemas, and no membership in roles that
can write); that role is what guarantees a read-only binding cannot
change data even if a statement slips past the proxy.

### Session pooling

`[hyperdrive.pool]` turns on a proxy-side **session pool**: when a
client session ends, its backend connection is reset and parked, and the
next session of the same `(tenant, upstream endpoint, user, database,
read-only grant)`
continues on it. Without the section every session dials its own
connection (the pre-r3 shape).

```toml
[pgProxy]
listen = "127.0.0.1:19543"        # loopback only — enforced at startup

[hyperdrive.pool]
maxConnections = 8                # live backend sockets, per process
# maxConnectionsPerTenant = 4     # per-tenant share of the pool (default: half of maxConnections, rounded up)
acquireTimeoutMs = 5000           # bounded queue, then a typed denial
idleTimeoutMs = 30000             # reclaim unused sockets
maxLifetimeMs = 1800000           # retire a socket even under steady use
resetOnReturn = true              # DISCARD ALL before reuse
```

Every value is validated at load: `maxConnections` must be 1..=1024,
`maxConnectionsPerTenant` (when set) 1..=`maxConnections`,
`acquireTimeoutMs`/`idleTimeoutMs` 100..=300000 ms, `maxLifetimeMs`
1000..=2592000000 ms. A zero, negative, out-of-range or unknown key fails
startup (`OF_CONFIG_INVALID` or a TOML decode error) instead of falling
back to a default, and `[hyperdrive]` without `[pgProxy]` (or `[pgProxy]`
without `[pg]`) is refused.

Semantics:

- **Session pooling only.** One client session owns one backend
  connection for its whole life. Statements are never multiplexed over a
  shared connection between sessions (no transaction pooling), and there
  is no query or result cache.
- **`maxConnections` is per process.** Standalone runs one
  `of-provider`, so there it is the global ceiling. With `N` replicas
  the cluster-wide ceiling is `N x maxConnections`, i.e. PostgreSQL sees
  up to that many backend sessions from the cell.
- **One tenant cannot exhaust the shared pool (#652).** A tenant may
  hold at most `maxConnectionsPerTenant` live backend sockets (idle +
  in use, across all of its pool keys); unset, the share is half of
  `maxConnections` rounded up — with the defaults, 4 of 8, so a single
  binding (per-binding session cap 8) can no longer take the whole
  pool. A new dial over the share queues for `acquireTimeoutMs`
  without holding a global slot, then gets the same typed `53300`
  denial; other tenants keep their share throughout. Reusing one of
  the tenant's own idle sockets needs no new share and is always
  allowed, and a tenant at its share that has idle sockets parked
  under another pool key (other binding or database) closes its own
  oldest one and dials instead of queueing. The same idea bounds proxy sessions:
  `[pgProxy] maxSessionsPerTenant` (default half of `maxSessions`)
  caps a tenant's concurrent sessions across all its bindings, so
  many bindings cannot fill the global `maxSessions` semaphore
  either; over-share sessions are refused with `PG_SESSION_LIMIT`
  before any upstream dial. Operators who run a single tenant per
  process can set either share equal to its global cap explicitly.
- **Over the cap is queued, then denied.** A session that cannot get a
  connection waits at most `acquireTimeoutMs` — an independent deadline,
  not charged against `connectTimeoutMs` — and is then refused with
  SQLSTATE `53300` and `hyperdrive: connection limit reached`. The waiter
  queue is bounded: it never waits indefinitely.
- **Reuse needs a clean boundary.** A connection returns to the pool only
  when the session ended exactly on a `ReadyForQuery` with no client
  request outstanding, the checkout probe (`SELECT 1`) still succeeds,
  and the reset succeeded. An open transaction is rolled back first; then
  `DISCARD ALL` runs (`resetOnReturn`); any failure closes the socket
  instead of handing dirty state on. `idleTimeoutMs` reclaims unused
  sockets and `maxLifetimeMs` retires them even under steady use.
- **No cross-tenant reuse.** The tenant is part of the key, so a
  different tenant, database or role always gets its own connection, and
  `DISCARD ALL` clears temp tables, GUCs and prepared statements between
  sessions of the same key.
- **Client `Terminate` is not forwarded.** The proxy ends the client
  session and keeps the backend socket for the next session of that key —
  that is what makes reuse observable in `pg_backend_pid()`.
- The pool is in-memory: a process restart drops every backend
  connection. Credential rotation does not flush parked connections; they
  keep running as the role they authenticated as until `maxLifetimeMs`
  retires them.
- Idle connections of a tenant whose binding leaves desired state are
  closed by the same sweeper interval as live sessions (5 s).

Pool metrics (internal metrics listener):
`of_provider_pgproxy_pool_in_use`, `of_provider_pgproxy_pool_idle`,
`of_provider_pgproxy_pool_acquire_wait_ms`,
`of_provider_pgproxy_pool_acquire_timeout_total`,
`of_provider_pgproxy_pool_tenant_quota_total`,
`of_provider_pgproxy_pool_reset_failed_total`,
`of_provider_pgproxy_pool_reused_total`,
`of_provider_pgproxy_pool_opened_total`,
`of_provider_pgproxy_pool_closed_total{reason}` with reason in
`broken|idle|lifetime|tenant_revoked`.

The related `[[pg]]` binding (of-native) exposes a Neon-compatible
query surface — `env.DB.query/.execute/.transaction` plus a `fetch`
adapter — over `facade-pg` and the provider's
`/internal/bindings/v1/pg/{bindingId}/sql` route. `env.DB.connect()` is
explicitly `BINDING_CAPABILITY_UNSUPPORTED`.

## Known differences from Cloudflare

- `database_tenant` is required and is an OpenFlare key — Cloudflare's
  account `id` is accepted and type-checked but never used as an
  identity (the server mints `ofhd:<tenant>:<workerId>:<name>` binding ids).
- `localConnectionString` and `remote` are dev-only keys accepted and
  dropped.
- Postgres wire protocol only — no MySQL.
- Sessions are bounded by `[pgProxy]` caps and torn down at
  `maxSessionMs` regardless of activity.
- With `[hyperdrive.pool]` the proxy pools backend connections
  (`maxConnections` per process). It is session pooling only — no
  transaction pooling, no query cache — so a worker that opens many
  short sessions still consumes one backend connection at a time per
  concurrent session.
- Credentials and rotation live entirely provider-side; a worker sees a
  static placeholder connection string.

## Control-plane deploy and resource management

Control-plane deploy supports `[[hyperdrive]]` / `[bindings.hyperdrive]`.
In that mode `database_tenant` is interpreted as a plane Hyperdrive resource
**name or server-minted id** in the deploy team and cell. This differs from
standalone mode, where the same key names a provider-side database tenant
credential entry. The plane never accepts credential material in the worker
version: the binding carries only `ofdb:<server-id>`, and the upstream TCP
credential is delivered to the cell through the render-inputs channel.

Manage resources with:

```sh
printf '%s
' "$PGPASSWORD" | of hyperdrive create edge-db \
  --origin 'postgres://db.internal:5432/app?sslmode=verify-full' \
  --user app_user --profile prod
of hyperdrive list --profile prod
of hyperdrive get edge-db --profile prod
printf '%s
' "$NEW_PGPASSWORD" | of hyperdrive credential edge-db \
  --user app_user --profile prod
of hyperdrive delete edge-db --profile prod --yes
```

The `--origin` URL accepts only two query parameters, `sslmode` and
`sslrootcert`, matching the runtime's upstream TLS controls. Because
`of hyperdrive create` is the operator path to the origin database,
`sslmode` must require encryption: `require`, `verify-ca` or
`verify-full` (the default when omitted is still the libpq `prefer`
posture). `disable`, `allow`, `prefer`, an unknown value, a repeated
parameter or any other query parameter is refused before a request is
sent, instead of storing a posture that permits plaintext or is silently
ineffective. `sslrootcert` carries percent-encoded PEM certificate
content (not a file path) and requires a verifying `sslmode`; it replaces
the platform root store for that origin. The plane itself still accepts
the full libpq vocabulary verbatim for direct API clients.

Passwords are read from stdin only and are never printed back. `create`
requires an initial credential because a credential-less Hyperdrive row is
not deployable. Creation is not idempotent: an existing resource name returns
409 because the write-only credential cannot prove whether a resubmitted
password was applied; use `credential` intentionally for rotation. Deploy
resolves the resource before creating the worker or
version, requires it to be in the same team/cell, and fails closed when no
credential is configured. The plane applies the same checks at its write
boundary, so direct API clients cannot bind another team's resource or a
credential-less row. `delete` is rejected while any worker version still
references the resource.

## Unsupported keys and error shape

`hyperdrive[]` accepts `binding`, `id`, `database_tenant`,
`localConnectionString`, `remote` — anything else (e.g.
`hyperdrive_id`) → `OF_CONFIG_UNSUPPORTED_FIELD`. A missing or
malformed `database_tenant` → `OF_CONFIG_INVALID`.

Provider-side pool exhaustion is surfaced over the wire, not as a
generic failure: `SQLSTATE 53300` with the message
`hyperdrive: connection limit reached` (`PG_CONNECTION_LIMIT`), so a
driver classifies it as a capacity error instead of a syntax or protocol
error.

## Examples and tests

- `shared/of-project-config-vectors.json` — golden vectors covering
  `hyperdrive` normalization (`hyperdrive binds by database_tenant`,
  `hyperdrive external id is never identity`, rejected cases).
- `of-local/tests/local_ops.rs` — standalone Wrangler projection and
  server-minted binding identity/credential reference.
- `of-host/tests/common/hyperdrive.rs` — e2e harness for Hyperdrive
  paths.
- `of-provider/tests/pgproxy_pool.rs` — session pool against a real
  PostgreSQL 16: backend reuse via `pg_backend_pid()`, `DISCARD ALL`
  state reset, `maxConnections = 1` queue timeout and tenant isolation.
- `of-provider/tests/pgproxy_tls.rs` — sslmode against a real
  SSL-enabled PostgreSQL 16: `pg_stat_ssl` proof of the negotiated
  transport per mode, verify-full CA pinning, SCRAM over TLS.
- `of-provider/src/pgwire.rs` (tests) — the full sslmode negotiation
  matrix against TLS-capable mock upstreams, including the no-downgrade-
  after-`S` guarantee.
- `of-provider/tests/startup_config_rv72.rs` — `[hyperdrive.pool]`
  bounds, unknown keys and orphan sections fail closed.
- `facade/test/pg.test.mjs` — `pg` facade contract tests.

## Changelog

- 2026-12-12: Hyperdrive binding identities are worker-scoped
  (`ofhd:<tenant>:<workerId>:<name>`) in standalone mode, and the
  proxy refuses a synthetic-host label that maps to different
  routes instead of overwriting one route with another; workers
  sharing an identical route under one label stay routed (#691).
- 2026-12-12: `of hyperdrive create` accepts the upstream TLS query
  parameters `sslmode` and `sslrootcert` (#669), so an origin can use
  `require`/`verify-ca`/`verify-full` and pin a CA instead of being stuck on
  the plaintext-fallback `prefer` default. The CLI refuses
  `disable`/`allow`/`prefer`, unknown or repeated parameters and a CA pin
  without a verifying mode before contacting the plane.
- 2026-12-12: Per-tenant shares for Hyperdrive sessions and pooled
  backend connections (#652): `maxConnectionsPerTenant` (default half
  of `maxConnections`) bounds one tenant's live pool sockets with a
  bounded queue and the existing typed `53300` denial, and
  `[pgProxy] maxSessionsPerTenant` (default half of `maxSessions`)
  bounds one tenant's concurrent proxy sessions across bindings.
  One binding/tenant can no longer exhaust the shared pool or the
  global session semaphore for other tenants.
- 2026-12-13: Read-only sessions use a fail-closed statement
  allowlist instead of a pattern list. Rejected statements return an
  ordinary `PG_READ_ONLY_VIOLATION` error without ending the session;
  only uncertain backend state ends it. The pin is verified through
  `ParameterStatus` (PostgreSQL 14+), and read-only client messages
  are capped at 1 MiB (`PG_READ_ONLY_MESSAGE_TOO_LARGE`). Extended
  protocol statement and portal tracking follows the backend's
  completion replies, so messages the backend skipped never count. String
  continuation across newlines is lexed in the constant's own mode,
  messages the backend skips after a rejected Parse no longer count
  toward batch tracking, and more session- and replication-control
  functions are denied. A read-only database role is now a documented
  requirement for read-only bindings.
- 2026-12-12: Binding grants enforced on the TCP path (#553): routes
  carry the signed `permissions`, intersected with the credential
  `readOnly` flag. No-read bindings are denied typed; read-only
  sessions are pinned with `default_transaction_read_only` in
  PostgreSQL (escape attempts end the session with
  `PG_READ_ONLY_VIOLATION` and discard the backend), the grant is
  part of the pool key, and mid-session grant tightening is swept
  like a revocation.
- 2026-12-02: Upstream TLS honors libpq `sslmode`/`sslrootcert` from the
  provider-held credential (`disable`/`allow`/`prefer`/`require`/
  `verify-ca`/`verify-full`, default `prefer`), with verify-full hostname
  checking, CA pinning, no post-`S` plaintext fallback, a typed
  `PG_UPSTREAM_TLS` session error, and TLS posture in the pool key.
- 2026-12-01: Control-plane deploy/resource management: team/cell-scoped
  plane Hyperdrive resolution, write-only credential rotation, credential
  fail-closed validation, and referenced-resource delete protection.
- 2026-11-23: Per-process session pool (`[hyperdrive.pool]`, MIG-15 r3):
  `maxConnections` with a bounded acquire queue, checkout probe, rollback +
  `DISCARD ALL` on return, idle/lifetime reclamation, tenant-keyed reuse,
  client `Terminate` interception, pool metrics and a typed `53300` denial.
  Session pooling only — still no transaction pooling or query cache.
- 2026-11-20: Standalone Wrangler projection carries Hyperdrive into the signed desired state.
