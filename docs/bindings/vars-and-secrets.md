# Vars and secrets

`vars` from wrangler become workerd `text` bindings; secrets are
`secretRef` handles resolved host-side and injected as `fromEnvironment`
bindings — values never sit in the bundle.

**Status: Partial**

## Wrangler configuration

From `examples/standalone-wrangler/wrangler.jsonc`:

```jsonc
{
  "vars": { "GREETING": "hello" },
  "compatibility_date": "2024-09-01"
}
```

Secret values never appear in any config file. In a `of.toml` project
the `[secrets]` table maps binding name → secretRef, and the value is
stored separately (`examples/standalone-hello/of.toml`):

```toml
[vars]
LOG_LEVEL = "info"

[secrets]
GREETING_SECRET = "greeting-secret"   # secretRef; value via:
# printf 'my-secret' | of secret put --root <root> greeting-secret
```

## Where it runs

- Standalone `vars` → `BindingDesired::Var` in the signed snapshot,
  resolved to workerd `text` bindings by `of-config`
  (`of-config/src/capnp.rs`). Standalone `var_ref` is
  `var:{name}:{vhash8}:{binding}` — the value is part of the version
  identity (`of-local/src/worker_pkg.rs`). Control-plane typed non-string
  vars instead arrive as `BindingDesired::Json` and render as workerd
  `json` bindings, so the runtime exposes their original JavaScript types.
- `[secrets]` → `BindingDesired::Secret`; the capnp emitter renders a
  `fromEnvironment` binding named
  `OF_S_<enc(workerId)>__<enc(bindingName)>` and hands `of-host` a
  sealed env map — the value is injected into the workerd process
  environment at launch, never into the config text or its digest
  (`of-config/src/capnp.rs`).

## Backends

In standalone mode, secret values live in `secrets/secrets.json` (mode
`0600`, `of-local/src/layout.rs`), managed by `of secret put|ls|rm` with
`--root`. `put` reads the value from stdin only — never argv.

Against a control-plane profile, `of secret put|ls|rm --worker <name>`
manages per-worker secret binding keys through the plane API. The plane
stores values encrypted at rest, exposes only keys in list/detail responses,
and synthesizes `secret` desired bindings for those keys. Secret writes and
deletes publish configuration revisions; runtime convergence is asynchronous.

`of secret bulk --worker <name> [file|-] [--format json|dotenv]` is the
`wrangler secret bulk` equivalent. Input is a JSON object
(`{"NAME":"value"}`; a `null` value deletes that key, matching wrangler) or
dotenv text (`KEY=VALUE` lines, `#` comments, optional `export ` prefix,
single/double quotes — dotenv cannot express deletion). The format is picked
by `--format`, then a `.json` file extension, then whether the first
non-whitespace character is `{`. Limits: at most 100 entries per run, values
at most 64 KiB, input at most 1 MiB, empty values rejected. Every entry is
parsed and validated **before the first write** — one bad entry means zero
writes. The run itself is not atomic: entries apply sequentially through the
single-secret endpoints and the run stops at the first failure, reporting
which keys were created, deleted, skipped (never attempted) and which key
failed; re-running is safe because `put` is an upsert. Values are never
printed, embedded in error messages, or written to logs.

Control-plane deploys also accept `--secrets-file` (`.dev.vars` syntax).
Keys are uploaded as secret binding names directly, except that a key exactly
matching a configured `[secrets]` secretRef is uploaded under that binding's
name. Because the dotenv parser only accepts `[A-Za-z_][A-Za-z0-9_]*` keys,
a secretRef outside that grammar cannot be supplied through `--secrets-file`;
use `of secret put` for it instead. Values never appear in CLI output, argv, bundle content, or version
metadata. Deploy fails closed if a declared `[secrets]` binding has no value
in either the upload input or the existing control-plane worker secrets.

## Known differences from Cloudflare

- Standalone `vars` values arrive as **strings**. Cloudflare injects
  non-string `vars` (numbers, booleans, objects) as typed JSON values;
  standalone OpenFlare JSON-encodes them into text bindings, so `env.NUM` is
  `"42"` not `42` — read with `JSON.parse` or coercion
  (`of-local/src/project_cfg.rs` standalone var conversion). Control-plane
  deploys preserve the typed values as version-scoped `jsonVars`, so
  `env.NUM` is `42` there; `--var` overrides are still strings because that
  is the CLI input shape.
- There is still no secret value in the wrangler file. Standalone uses
  `secretRef` names plus `of secret put`; control-plane mode manages secret
  binding keys directly with `of secret put|rm|ls --worker`.
- `keep_vars = true` keeps remote-only vars on control-plane deploys:
  local `[vars]` still overwrite same-name remote vars, and version
  creation sends `keepVars: true` so the plane merges per key. Without
  it, the local `[vars]` set is authoritative and remote-only vars are
  removed. Before uploading, control-plane `of deploy` fetches the worker
  detail and prints a vars diff (removed, changed, added, and configured
  secret keys missing remotely; values that look like secrets or are long
  are redacted). On an interactive terminal it prompts when vars would be
  removed or changed; `--yes` skips the prompt, non-interactive deploys
  print the diff and continue, and `--strict` fails when vars would be
  removed. The diff's `varsRevision` is sent as `expectedVarsRevision`;
  on HTTP 409 an interactive deploy refetches and re-confirms, while
  `--yes` and non-interactive deploys fail with a clear retry message.
  Standalone deploys ignore `keep_vars`.
- `.dev.vars` is read by `of dev` only (never by `of deploy`, matching
  wrangler): keys declared in `[secrets]` fill their secret refs, the
  rest merge into vars. With `--env <env>` an existing `.dev.vars.<env>`
  is used instead — outright, the two files never merge — falling back
  to `.dev.vars` when absent. `.env` files and `process.env` lookups are
  not consulted.

## Unsupported keys and error shape

- `secrets_store_secrets` is a separate binding — see
  [Secrets Store](secrets-store.md) (`env.<binding>.get()`, value
  resolved from the tenant secret map under the derived
  `secrets-store:{store_id}:{secret_name}` ref).
- Values are redacted from TOML error messages — a secret-looking
  `vars` value cannot leak into an error.

## Examples and tests

- `examples/standalone-hello` — one `vars` entry + one `secretRef`.
- `examples/standalone-wrangler` — `vars` in `wrangler.jsonc`.
- `of-local/src/project_cfg.rs` — wrangler `vars` normalization.
- `of-local/src/worker_pkg.rs` — `var:`/`secret:` ref derivation.
- `of-local/src/bin/of.rs` — `of secret put|ls|rm|bulk` implementation.
- `of-local/src/secret_bulk.rs` — bulk input parsing/validation (JSON + dotenv).
