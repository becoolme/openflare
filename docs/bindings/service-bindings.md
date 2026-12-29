# Service bindings

Worker-to-worker bindings inside one tenant: `env.SVC.fetch()` and RPC
methods reach the named worker's default entrypoint, or a named
`WorkerEntrypoint` export when `entrypoint` is set. A JSON `props`
object, when declared, is surfaced to the target as `ctx.props`.

**Status: Partial**

## Wrangler configuration

```toml
[[services]]
binding = "SVC"
service = "other-worker"   # worker name in the same tenant

[[services]]
binding = "GREETER"
service = "other-worker"
entrypoint = "Greeter"     # named WorkerEntrypoint export (optional)
props = { region = "eu", flags = { beta = true } }   # ctx.props (optional)
```

Native `of.toml` equivalent:

```toml
[bindings.service]
SVC = "other-worker"
GREETER = { service = "other-worker", entrypoint = "Greeter" }
REGIONAL = { service = "other-worker", props = { region = "eu" } }
```

The plain-string form is the default entrypoint and keeps its original
wire bytes; the table form accepts exactly `service`, `entrypoint` and
`props` (unknown keys fail closed). `entrypoint` and `props` are both
optional inside the table.

## Where it runs

At pack time the `service` name is resolved to an already-deployed
worker of the same tenant (`of-local/src/worker_pkg.rs`) — a miss fails
closed. The emitted workerd binding is a service designator to
`worker-<workerId>` (`of-config/src/capnp.rs`), with
`entrypoint = "<name>"` added only when a named entrypoint is set, so
`fetch()`, `connect()` and RPC work against either the default export or
the named class. When `props` is declared it is emitted as
`props = (json = "<canonical compact JSON>")` on the same designator and
arrives as `ctx.props` in the target entrypoint. Cross-tenant service
bindings are impossible by construction (the target must exist in the
same tenant's worker list, enforced both at pack and in snapshot
validation).

Named entrypoints reach workerd because the platform `waitUntil`
wrapper re-exports the user module (`export * from <main>`).

## JSRPC (RPC methods)

Because the binding is a native workerd service designator, it carries
capability RPC — not just HTTP. Calling a method on the binding
(`env.SVC.add(2, 3)`) invokes the same-named method on the target's
entrypoint class without any HTTP round trip:

```js
export default {
  async fetch(req, env) {
    const sum = await env.SVC.add(2, 3);          // direct RPC, not fetch
    const obj = await env.SVC.echo({ x: [1, 2] }); // structured clone both ways
    return Response.json({ sum, obj });
  }
}
```

The target class extends `WorkerEntrypoint` from `cloudflare:workers`
(plain exported classes work too — workerd treats any exported class
method as callable). Verified end to end on real workerd by
`of-host/tests/jsrpc_workerd.rs`:

- custom methods on the **default** entrypoint with structured-clone
  arguments and return values (nested objects/arrays round-trip);
- `env.SVC.fetch(request)` traversing the **same** RPC channel to the
  target's fetch handler;
- methods on a **named** entrypoint with `ctx.props` delivered — the
  signed props payload crosses the wire.

What may cross the RPC boundary follows workerd's structured-clone
semantics: plain objects, arrays, strings, numbers, booleans, `null`,
`Date`, typed arrays, `Map`/`Set`, `Blob`/`File`, and `Request`/`Response`
/`Headers`/`URL` pass by capability or serialization as in Cloudflare.
Class instances arrive as plain objects (the prototype chain does not
cross). Anything beyond the verified matrix above — `RpcTarget` live
capability returns, pipelining, session semantics — follows whatever the
pinned workerd build provides and is not yet covered by platform tests;
treat it as unverified rather than guaranteed.

## Entrypoint rules

`entrypoint` is optional; when present it must be:

- a JS identifier of at most 64 characters;
- not `default` (omit the field for the default export);
- not starting with `Of` / `of` — that prefix is reserved for
  platform-injected entrypoints such as `OfWaituntilProbe`.

The rules are enforced three times: at pack
(`OF_CONFIG_UNSUPPORTED_FIELD`, field `bindings.<name>.entrypoint`), at
snapshot validation (`DESIRED_INVALID_IDENTIFIER`,
`bindings.entrypoint`), and again at render
(`CONFIG_SERVICE_TARGET_SCOPE`; the offending caller worker is excluded
from the generation while its siblings keep serving). Older hosts that
predate the field reject it via `deny_unknown_fields` — fail closed, not
silently routed to the default export.

## Props rules

`props` is optional. When present it must be:

- a JSON **object** (Cloudflare's documented `ctx.props` shape; scalars,
  arrays and `null` are rejected — an explicit `null` is not treated as
  absent);
- at most **8 KiB** (8192 bytes) as compact JSON;
- free of sibling keys inside the `[bindings.service]` table — the table
  itself accepts only `service`, `entrypoint` and `props`.

Nested objects, arrays, strings, numbers, booleans and `null` are legal
*inside* the object. The value is canonicalized (object keys sorted by
UTF-16 code unit order, no insignificant whitespace) before it is written
into the signed workerd designator, so identical declarations always
render identical bytes. The rules are enforced at wrangler normalization
(`services[].props`), at pack for both config paths
(`LocalError::Worker("service props")`), at snapshot validation
(`DESIRED_SERVICE_PROPS`), and again at render
(`CONFIG_CAPACITY_EXCEEDED`). Snapshots that predate the field stay
byte-identical because absent `props` is omitted from the wire.

## Backends

None — a service binding is direct workerd-to-workerd service dispatch
inside the tenant's process.

## Known differences from Cloudflare

- **Missing named export fails at publish, not at call time.** workerd
  validates the entrypoint when the generation starts; if the target
  does not export the class, the generation fails to start and the
  publish rolls back. Cloudflare instead returns an error when the
  binding is first called.
- **`ctx.waitUntil()` inside a named `WorkerEntrypoint` class is not
  tracked** by the platform drain probe (only the default export is
  wrapped); pending promises there may be cut short on hibernation or
  rollout.
- The target must be deployed before the referencing worker (deploy
  order matters); there is no Cloudflare-style account-wide registry —
  only the tenant's own workers.
  A Worker may bind itself (usually to a named entrypoint); that
  target resolves on its first deploy too.

## Control-plane deploy

Control-plane `of deploy` translates `[bindings.service]` / `[[services]]`
into plane `SERVICE` bindings. The target `service` may only name an existing
worker in the same team; the CLI validates the control-plane worker-name shape,
fetches the target before submission, and sends the deterministic plane worker
id (`team:name`). A missing target fails before the deploying worker is created
or replaced.

`entrypoint` uses the same rules as standalone deploy. `props` is serialized as
canonical compact JSON **text**, because that is the plane/database wire shape;
the CLI enforces the cell's 8 KiB limit rather than the looser control-plane
ingress check. The target can still be deleted concurrently after validation;
in that race the plane publish fails closed instead of creating a dangling
runtime binding.

## Unsupported keys and error shape

- `services[]` accepts only `binding`, `service`, `entrypoint` and
  `props` — anything else → `OF_CONFIG_UNSUPPORTED_FIELD`
  (`services[0].<key>`).
- An `entrypoint` that breaks the rules above →
  `OF_CONFIG_UNSUPPORTED_FIELD` (`bindings.<name>.entrypoint`), or
  `OF_CONFIG_INVALID` for an empty string.
- A `props` that is not an object or exceeds 8 KiB →
  `OF_CONFIG_INVALID` (`services[0].props`) at normalization, or
  `LocalError::Worker("service props")` for the native `of.toml`
  table/library path; snapshot validation reports
  `DESIRED_SERVICE_PROPS` and render uses
  `CONFIG_CAPACITY_EXCEEDED`.
- A `service` that does not resolve to a deployed worker →
  `LocalError::Worker("service target")` at deploy.

## Examples and tests

- `shared/of-project-config-vectors.json` — golden vectors covering
  `services` normalization (`service binding keeps entrypoint`).
- `of-local/src/project_cfg.rs` — normalization tests (golden vector
  harness `golden_vectors_match_typescript`), the standalone entrypoint
  tests (`service_entrypoint_into_pack_shape`,
  `service_entrypoint_rules_fail_closed`, `of_toml_service_table_shape`),
  and the props tests (`service_props_fail_closed`,
  `native_service_props_reach_pack_and_fail_closed`).
- `snapshot-protocol/src/compute_desired.rs` —
  `service_entrypoint_wire_shape`, `service_entrypoint_rules`,
  `service_props_wire_shape`, `service_props_rules`.
- `of-config/tests/render.rs` —
  `service_binding_named_entrypoint_renders`,
  `service_binding_reserved_entrypoint_is_refused`,
  `service_binding_props_render_only_when_declared`,
  `service_binding_invalid_props_is_refused_at_render`.

## Changelog

- 2026-12-03: documented JSRPC semantics verified end to end by the real-workerd smoke (`jsrpc_workerd.rs`): custom methods, structured-clone round-trips, fetch over the RPC channel, named entrypoints with ctx.props.

- 2026-11-29: documented control-plane service-binding deploy translation, target existence validation, entrypoint rules, and the JSON-text props wire shape.
