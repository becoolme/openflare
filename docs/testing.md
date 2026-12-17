# Testing Workers with @openflare/test-server

`@openflare/test-server` runs your Worker on the real OpenFlare
runtime (the same `of dev` stack: host, provider, SQL store, and
workerd) from a test runner, so OpenFlare-specific behavior —
runtime limits, our Queues/Workflows/Durable Object persistence,
and the divergences in `docs/compatibility.md` — is exercised
instead of a simulator's. Moving an existing suite is mostly an
import swap.

The package lives in `packages/test-server/` in this repository
and is backed by a non-interactive mode of the CLI,
`of dev --test`. A runnable example is in
`examples/test-server/`; its test drives the full lifecycle
(fetch, KV writes, `console.log` capture, and `reset()`) on the
real runtime.

## Quick start

```js
import { createTestServer } from "@openflare/test-server";

const server = createTestServer({
  workers: [{ projectDir: "./my-worker" }],
});

await server.listen();

const res = await server.fetch("/hello");
console.log(await res.text());

await server.close();
```

Under Vitest, Node's built-in test runner, or any other runner,
the shape is the same — everything is plain promises and `fetch`:

```js
import { afterAll, beforeAll, test, expect } from "vitest";

let server;
beforeAll(async () => {
  server = createTestServer({ workers: [{ projectDir: "." }] });
  await server.listen();
});
afterAll(() => server.close());

test("greets", async () => {
  const res = await server.fetch("/");
  expect(await res.json()).toEqual({ greeting: "hello" });
});
```

## API

`createTestServer(options)` accepts one worker:

- `workers: [{ projectDir | configPath, env?, vars? }]`, or the
  shorthand `{ projectDir }` at the top level. `projectDir`
  defaults to the current directory; `configPath` uses its
  directory.
- `ofBin` — the `of` binary to run (default `$OF_BIN`, then `of`
  on PATH). In this repository's CI the example passes
  `target/debug/of`.
- `devArgs` — extra `of dev` flags appended verbatim (for example
  `--stub`, `--workerd <path> --allow-unpinned-workerd`).
- `stateRoot` — dedicated state directory. By default each
  server gets a fresh `mkdtemp` root that `close()` removes.
- `readyTimeoutMs` (default 120000), `closeTimeoutMs`
  (default 10000), and `processEnv` for the `of` process.

Returned server:

- `listen()` — spawn `of dev --test`, wait for the ready line.
  Startup failure (bad config, missing binary) rejects with the
  child's stderr instead of hanging. Idempotent while listening.
- `fetch(pathOrRequest, init?)` — fetch from the worker. Paths,
  URLs, and `Request` objects are retargeted to the server's
  origin.
- `reset()` — stop the stack, wipe the state root (KV/D1/R2/DO
  data under it), clear captured logs, and start again with the
  original options. This is a restart, not an in-place clear:
  correct, but slower than a simulator's reset.
- `close()` — SIGTERM the stack (SIGKILL after the grace
  period) and remove the owned state root. Idempotent.
- `url` / `baseUrl` / `mgmt` — from the ready line.
- `logs`, `getLogs()`, `clearLogs()`,
  `waitForLog(match, { timeoutMs })` — captured worker logs for
  assertions. `match` is a substring of the log message or a
  predicate over the record.

Two servers can run in parallel: each gets its own ephemeral
loopback port and state root.

## `of dev --test` contract

The CLI mode the package drives is also directly usable:

```text
of dev --test [<worker_dir>] [--root <dir>] [--env <name>]
         [--var K=V]... [--listen <addr>] [dev flags]
```

- No file watching; the worker is deployed once.
- The listen port is ephemeral unless `--listen` is given
  (a `[dev]` port in config does not pin a test server).
- Without `--root`, state goes to a fresh temporary root that is
  removed when the process exits. With `--root`, the directory
  must be a dedicated test state root: the session never deletes
  it, so the caller can wipe it between restarts (`reset()`).
  `--root` requires `--test`.
- `--var K=V` (or `K:V`, repeatable) applies after the config
  and `.dev.vars`, so explicit test values win.
- Worker logs always stream as JSON lines in test mode;
  `--no-logs` has no effect there.
- Stdout carries exactly one machine-readable ready line, then
  one JSON log record per line; all human diagnostics stay on
  stderr:

```json
{"ready":true,"url":"http://127.0.0.1:51234","mgmt":"http://127.0.0.1:51235","root":"/tmp/of-test-123-0","worker":"my-worker"}
```

  `url` is where the worker serves; `mgmt` is the host control
  listener. Log lines are the hub records described in
  `docs/log-codes.md` (`seq`, `workerId`, `tsMs`, `level`,
  `kind`, `message`, ...).
- The build pipeline is the same as `of dev`: vite projects and
  `[build]` commands run before the first deploy, and framework
  adapters build once when their output is missing. For a
  prebuilt worker, point `projectDir` at the build output or run
  `of build` first, as you would for `of dev`.
- Shutdown is SIGTERM/SIGINT: the whole stack stops and an
  auto-created test root is removed.
- workerd is the pinned runtime (`workerd.lock`), fetched and
  verified on first use — CI does not need a manual workerd
  install. `--workerd` / `--stub` work as in `of dev`.

## Migration from the upstream test servers

The goal is that moving a suite is an import swap. The first
slice supports the lifecycle core; the rest is deliberately
explicit rather than silently different.

| Capability | `@cloudflare/test-server` / `createTestHarness()` | `@openflare/test-server` |
| --- | --- | --- |
| `listen()` / `close()` | Yes | Yes |
| `fetch(pathOrRequest, init?)` | Yes | Yes |
| `reset()` (empty storage) | Yes | Yes (restart with a wiped state root) |
| Captured `console.log` for assertions | Yes | Yes (`logs`, `waitForLog`) |
| `projectDir` / `configPath` | Yes | Yes |
| Named env (`--env`) | Yes | Yes (`env`) |
| Vars | Yes | Yes (`vars`, plus config/`.dev.vars`) |
| Runs build output (`of build` step) | Yes | Yes (same build pipeline as `of dev`) |
| Multi-worker setups | Yes | Not yet — `createTestServer` throws |
| Binding/storage replacement and direct binding access | Yes | Not yet — passing `bindings` throws |
| Event dispatch (`scheduled`, `queue`) | Yes | Not yet |
| Workflows control helpers | Yes | Not yet |
| Outbound fetch mocking (MSW etc.), Playwright integration | Yes | Not yet |

Unsupported options throw at `createTestServer()` time rather
than being silently ignored, so a half-migrated suite fails
loudly at the import swap instead of passing against the wrong
semantics.

## Example

`examples/test-server/worker.test.mjs` runs against a
`wrangler.toml` worker with a KV binding. With a built `of`:

```text
OF_BIN=$PWD/target/debug/of node --test examples/test-server/worker.test.mjs
```

It fetches the greeting (with a `vars` override winning over the
config), increments a KV counter across requests, asserts the
captured `console.log`, then calls `reset()` and shows the
counter starting from zero again. Set `OF_WORKERD_BIN` to pass a
specific workerd through; otherwise `of dev` resolves the pinned
runtime itself.
