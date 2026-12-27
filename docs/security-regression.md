# Runtime security regression suite

`conformance/security/` replays published workerd, V8, Cap'n Proto and
Brotli vulnerability reproductions against the runtime pinned in
`deploy/docker/workerd.lock`. A green run is evidence that the binary we
ship is fixed for each case, not just that its version string is newer than
the advisory's "patched" version.

Version comparison is insufficient on its own: a fork can backport one fix
and not another, a custom build can report a release it does not match, and
a wrong pin can look current. Each case here exercises the actual code path
on the actual binary.

## What runs

- `conformance/security/run.mjs` starts one `workerd serve` process per
  case and replays the case's steps over loopback.
- Every worker must answer `GET /health` with `200 ok`. The harness probes
  it before the steps and again after them, so a successful response
  followed by a crashed or wedged process is still a failure.
- A crash, a non-zero exit, a hang past the case budget, an unexpected
  status/body or a missing health response fails the case. The report is
  written to `conformance/results/security.json` and `.md` (gitignored;
  uploaded by CI).
- Cases never need the network. `sandbox.json` points `globalOutbound` at
  the production egress shape, which denies private, loopback, unix and
  abstract-unix destinations.

Initial corpus (2026-12-08):

| case | component | identifiers | safe outcome |
| --- | --- | --- | --- |
| `v8-cve-2025-6554-tdz-hole` | V8 | CVE-2025-6554 | the TDZ read throws `ReferenceError` |
| `v8-cve-2024-7971-wasm-liftoff-loop` | V8 | CVE-2024-7971 | the Wasm import throws `Error: finished` |
| `workerd-cve-2023-48230-websocket-compression` | workerd | GHSA-g76q-p3jj-mm56, CVE-2023-48230 | uncompressed messages after `permessage-deflate` are delivered |
| `brotli-cve-2026-111497-decoder-oob` | Brotli | CVE-2026-111497 | a malformed chunked `Content-Encoding: br` body decodes without memory corruption |

The list is deliberately small: a case is only added when a public
reproduction exists, so the suite can be trusted rather than guessed.

## Sandbox parity

`sandbox.json` is the single description of the sandbox the harness renders:

- `network.service` / `allow` / `deny` — the `outbound-network` policy from
  `of-config`: allow `public`, deny `private`, `local`, `unix`,
  `unix-abstract`, trust browser CAs.
- `worker.compatibilityDate` / `compatibilityFlags` — the defaults for a
  case; a case may override them.
- `worker.quotas` — CPU, isolate memory, subrequests and outbound
  connections. The renderer uses the same rule as
  `of-config::capnp::emit_worker_limits`: a dimension equal to the platform
  default (50 ms / 128 MiB / 50 / 16) is omitted, `0` is omitted, everything
  else becomes `limits = (...)`.

`of-config/tests/security_sandbox.rs` renders a tenant with those exact
declarations through the production `render_tenant_config` and fails when
the production document no longer contains the same network block or quota
line. Changing the shipped egress policy or quota rendering therefore
requires updating `sandbox.json` (and reviewing whether the security cases
still model the tenant sandbox).

The harness renders a deliberately small config: one worker, no bindings,
no facade services, no Durable Objects. That is the same sandbox mechanism
tenant code runs in (egress network policy, quota limits, workerd isolation)
without unrelated product surfaces that would make a failure ambiguous.

## Process isolation

Crash-type reproductions can abort the runtime, exhaust CPU or grow a file.
Each case runs as its own process in a new process group and is bounded by:

- a wall-clock budget (`timeoutMs` in the case, 30 s by default);
- `ulimit -t` CPU seconds (at least 30, twice the wall-clock budget);
- `ulimit -f` 128 MiB of file growth and `ulimit -n` 512 descriptors;
- core dumps disabled (`ulimit -c 0`);
- `SIGTERM`, then `SIGKILL` to the whole group on timeout or shutdown.

Address-space limits are intentionally not used. The pinned runtime's
tcmalloc reserves tens of gigabytes of virtual address space per process
(the `real-workerd` CI job sets `vm.overcommit_memory=1` for the same
reason); `ulimit -v` would kill a healthy runtime. Isolate memory is bounded
by the case's `memoryMb` quota inside workerd instead.

A reproduction that escapes the worker and takes down its workerd process
only takes down that case's process, not the harness or the CI host.

## Case format

```
conformance/security/cases/<id>/
  case.json      metadata, modules, steps and expectations
  worker.js      the probe worker (must answer /health)
  probe.mjs      optional step driver for a protocol the runner cannot
                 express declaratively (WebSocket frames, chunked bodies)
  *.wasm         optional Wasm modules imported by the worker
```

`case.json`:

```json
{
  "schemaVersion": 1,
  "id": "v8-cve-2025-6554-tdz-hole",
  "title": "TDZ hole escapes through optional delete (V8 type confusion)",
  "advisory": {
    "identifiers": ["CVE-2025-6554"],
    "component": "v8",
    "affected": "Chrome < 138.0.7204.96",
    "fixed": "Chrome 138.0.7204.96",
    "source": "https://chromereleases.googleblog.com/...",
    "reproduction": "https://github.com/..."
  },
  "compatibilityDate": "2026-09-08",
  "timeoutMs": 30000,
  "quotas": { "cpuMs": 5000, "memoryMb": 256 },
  "modules": [
    { "name": "worker.js", "type": "esModule" },
    { "name": "repro.wasm", "type": "wasm" }
  ],
  "steps": [
    {
      "name": "reading the TDZ binding throws ReferenceError",
      "request": { "path": "/probe" },
      "expect": { "status": 200, "bodyMatches": "^ReferenceError:" }
    }
  ]
}
```

| field | meaning |
| --- | --- |
| `id` | lower-kebab-case; must equal the directory name |
| `advisory.identifiers` | CVE and/or GHSA identifiers; at least one |
| `advisory.component` | `v8`, `workerd`, `capnproto` or `brotli` |
| `advisory.affected` / `fixed` | version range and first fixed version, copied from the advisory |
| `advisory.source` | https URL of the advisory or upstream release |
| `advisory.reproduction` | optional https URL of the public reproduction |
| `compatibilityDate` / `compatibilityFlags` | override the sandbox defaults |
| `modules` | files copied next to `config.capnp`; `esModule`, `wasm`, `text`, `data` or `json` |
| `quotas` | partial override merged onto `sandbox.json`'s quotas |
| `timeoutMs` | per-case wall clock (default 30 s) |
| `platforms` | optional `<os>-<arch>` allowlist; a mismatch reports `skipped` |
| `steps` | one or more HTTP steps or script steps |

A step has exactly one of:

- `request`: `{ method, path, headers, body | bodyBase64 }`, sent with
  `fetch` to the case worker.
- `script`: a relative module path whose `run(ctx)` returns
  `{ status, body?, headers? }`. `ctx` exposes `baseUrl`, `host`, `port`,
  `timeoutMs`, `sleep(ms)` and `http(request)`. Scripts run in the harness
  process and may use Node's `net`, `http`, `zlib` or `crypto`; they must not
  reach outside loopback.

`expect` supports `status` (integer or list), `body` (exact),
`bodyContains`, `bodyMatches` (regex) and `json` (recursive subset). At
least one assertion is required. The harness always verifies the process is
still answering `/health` afterwards; that is not optional.

## Adding a case when an advisory is published

1. Read the upstream advisory (workerd GHSA, Chrome/V8 release note,
   Cap'n Proto or Brotli advisory) and take the identifiers, affected/fixed
   versions, source URL and public reproduction from it. Never infer a fixed
   version from a date or a release cadence.
2. Reduce the reproduction to the smallest input that reaches the affected
   code path. Remove shell-only helpers (`%DebugPrint`, `d8.file.execute`,
   `gc`), replace dynamic Wasm compilation with an imported `.wasm` module
   (workerd disallows `new WebAssembly.Module` from bytes), and keep the
   original source link in `advisory.reproduction`.
3. Decide the safe outcome a fixed runtime must produce: a specific
   exception, a delivered message, a decoded length. "It did not crash" is
   not sufficient on its own, but a surviving process is always required.
4. Add `conformance/security/cases/<id>/`. The worker must answer
   `/health`; put the repro behind `/probe` or a script step.
5. If the trigger is generated (rather than checked in), pin its digest in
   the script and assert it before sending, as the Brotli case does.
6. Run it against the pinned binary. Where possible, also run the same case
   against the last affected build in a scratch environment and confirm it
   fails; record that in the PR. Do not claim an affected-build result you
   did not observe.
7. Validate the metadata and the unit tests:

   ```sh
   node conformance/security/run.mjs --validate
   npm run test:conformance
   cargo test -p of-config --test security_sandbox --offline
   ```

8. Run the corpus with the verified pin (see below), update the initial
   corpus table and changelog on this page, and include the advisory and the
   observed result in the commit message.

## Running locally

```sh
scripts/fetch-workerd.sh --out .ci/workerd
node conformance/security/run.mjs --workerd .ci/workerd/workerd --fail-on-skip
```

`--only <regex>` selects a subset, `--list` prints metadata without running
anything, `--validate` checks every manifest, and `--keep-tmp` keeps the
rendered config and logs. The binary should come from
`scripts/fetch-workerd.sh`; that script verifies every digest in
`deploy/docker/workerd.lock`.

## CI and the pin bump

- The required `Real-workerd tests` job in `.github/workflows/ci.yml` runs
  the corpus after the Rust real-workerd tests, against the same verified
  binary. Every pull request therefore reports it, and an automated pin-bump
  PR cannot merge with a failing reproduction.
- `.github/workflows/pin-workerd.yml` opens its pin PR with a dedicated
  GitHub App installation token, so the PR's normal `pull_request` checks
  start on their own. The workflow's `GITHUB_TOKEN` stays read-only; the App
  client id and private key are stored in the
  `APP_WORKERD_PIN_CLIENT_ID` and `APP_WORKERD_PIN_PRIVATE_KEY` Actions
  secrets, and the workflow fails with a clear error when either is missing.
- `.github/workflows/security-regression.yml` runs the corpus nightly
  against the pinned binary and uploads `security.json`/`security.md`. It is
  useful when no pin bump was proposed, and for rerunning the corpus after an
  infrastructure change.
- A failure is a release blocker. Investigate whether the pin regressed, the
  reproduction is invalidated by a legitimate behaviour change, or the case
  metadata is wrong; do not delete a failing case to make the pin merge.
  If the pinned runtime is vulnerable, file the fix and hold the pin.

## Limits

- The suite covers advisories with a public reproduction. Advisories without
  one stay on the tracking issue; a version string claim is not evidence.
- A passing case proves that input did not trigger the bug on this build,
  architecture and compatibility date. It is not proof that the component is
  free of other bugs.
- Architecture-specific cases declare `platforms`; a skip on another
  architecture is expected and `--fail-on-skip` treats any other skip as a
  failure.
- The cases do not exercise control-plane, storage or network-policy code;
  they cover the runtime sandbox and the pinned components it links.
- Memory is bounded per isolate by `memoryMb`; native allocations outside the
  isolate are bounded by the OS limits above, not by an address-space cap.

## Changelog

- 2026-12-08: Initial suite: WASM Liftoff loop type confusion
  (CVE-2024-7971), V8 TDZ hole (CVE-2025-6554), workerd WebSocket
  compression underrun (CVE-2023-48230), Brotli decoder out-of-bounds write
  (CVE-2026-111497). Added the parity test against the production renderer,
  the `real-workerd` CI step and the nightly workflow.
