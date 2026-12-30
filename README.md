# OpenFlare

[![CI](https://github.com/becoolme/openflare/actions/workflows/ci.yml/badge.svg)](https://github.com/becoolme/openflare/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-docs.openflare.app-f38020)](https://docs.openflare.app)

**Documentation: [docs.openflare.app](https://docs.openflare.app)** — install
guides, the `of` CLI, bindings and operations.

OpenFlare is a self-hostable runtime for Cloudflare Workers–style applications.
It runs unmodified [`workerd`](https://github.com/cloudflare/workerd) (the
official open-source Workers runtime) and adds what workerd alone does not
provide: a management plane, signed deployments, bindings (KV, R2, D1, Queues,
Durable Objects, Workflows, Cron, Hyperdrive, Analytics Engine, Images,
Vectorize, rate limiting, static assets and more) and per-tenant process
isolation.

You can deploy a project straight from its `wrangler.toml` / `wrangler.json`.
The standalone mode runs the whole stack with one `docker compose up`.

> Status: early, actively developed. The wire formats and CLI may still change.

## Releases and project policies

- [CHANGELOG.md](CHANGELOG.md) records user-visible runtime and CLI changes,
  breaking changes and migration notes for each release.
- [GOVERNANCE.md](GOVERNANCE.md) explains how decisions, reviews, releases
  and security reports are handled.
- [AI-DECLARATION.md](AI-DECLARATION.md) discloses where AI assistance is
  used, how maintainer accountability is enforced and which release checks
  apply.

## Deployment modes

| | Standalone | With a control plane |
| --- | --- | --- |
| Good for | local development, CI, a single owner on one machine | multi-cell, multi-team, production deployments |
| Control plane | `of-local` in this repo (`of` CLI, `docker compose`) | [`openflare-control`](https://github.com/becoolme/openflare-control): web console, signed desired snapshots, Postgres store, cell API |
| State | a local directory or S3 | Postgres plus S3/filesystem |
| Deploy | `docker compose up` or `of dev` | `of login` + `of deploy` against the control plane |
| Trust | one trusted owner | one owner per control plane; cells verify Ed25519-signed snapshots |

Both modes run the same `of-host`, `of-provider`, `of-sql` and
`cell-controller` components and the same signed-snapshot wire format.

- **Standalone** — the fastest way to try the runtime: `docker compose -f
  deploy/standalone/docker-compose.yml up --build --wait` (see
  [Quick start](#quick-start-docker-standalone)), or `of dev` for a
  no-container loop.
- **With a control plane** — a Postgres-backed plane publishes signed
  `compute.desired` documents to one or more cells. The plane, the console
  and the cell API live in
  [`openflare-control`](https://github.com/becoolme/openflare-control), which
  releases on its own cadence; see the
  [installation guide](https://docs.openflare.app) for setting one up.

## Why

- **Real workerd, not an emulator.** Workers run on the same runtime
  Cloudflare open-sources, pinned by digest (`deploy/docker/workerd.lock`).
- **Signed desired state.** Every deployment is a content-addressed version
  bundle referenced by a signed, revision-fenced snapshot. Components verify
  signatures before applying anything and fail closed. A replayed or tampered
  envelope is rejected, not applied.
- **Per-tenant isolation.** `of-host` supervises one workerd process per
  tenant, with its own config, sockets and limits. Ingress routes by `Host`.
  Outbound `fetch` / `connect()` is filtered by a shared deny-range table:
  private, link-local and metadata ranges are blocked.
- **State lives outside the worker process.** KV, R2, D1 and Durable Object
  storage go through a binding provider. A worker process can be restarted,
  rescheduled or scaled to zero without losing data.

## Cloudflare compatibility

OpenFlare runs the real `workerd`, so the JavaScript runtime APIs behave as on
Cloudflare. The platform-level bindings differ where noted; the authoritative,
per-binding detail (wrangler config, backends, every known difference) lives in
[`docs/bindings/README.md`](docs/bindings/README.md), and platform-wide
differences in [`docs/compatibility.md`](docs/compatibility.md).

Legend: **Drop-in** — same API and configuration, differences limited to where
the data lives. **Partial** — runs with the differences listed below.
Anything not listed here is rejected at deploy with
`OF_CONFIG_UNSUPPORTED_FIELD`; the complete matrix (including unsupported
bindings) is in [`docs/bindings/README.md`](docs/bindings/README.md).

| Service / binding | Status | Notes |
| --- | --- | --- |
| [KV](docs/bindings/kv.md) | ✅ Drop-in | Full `KVNamespace` on filesystem or Kvrocks; `cacheTtl` drives a process-local read cache, not an edge cache. |
| [R2](docs/bindings/r2.md) | 🟡 Partial | Objects, ranges, multipart, checksums; conditional writes depend on the S3 backend. `jurisdiction`/`storage_class` rejected; SSE-C on the S3 backend only (fs/memory fail closed). |
| [D1](docs/bindings/d1.md) | 🟡 Partial | workerd's `d1-api` on `of-sql` (single-writer SQLite, fs/S3 persistence); opt-in read-only follower with bookmark-routed `/query` reads ([details](docs/d1-follower.md)); Time Travel restore by time/bookmark, online via `of d1 time-travel` or offline ([details](docs/d1-time-travel.md)); writes/`dump` stay on the writer; no failover. |
| [Durable Objects](docs/bindings/durable-objects.md) | 🟡 Partial | SQLite + KV storage, alarms, RPC, WebSockets, native WebSocket hibernation, same-tenant `script_name`; tenant scale-to-zero needs the cell controller's alarm gate; `transferred_classes` rejected. |
| [Queues](docs/bindings/queues.md) | 🟡 Partial | Producers/consumers, retries, delay (including queue-level defaults), concurrency, DLQ; HTTP pull consumers with their own dead-letter forwarding. |
| [Cron Triggers](docs/bindings/cron-triggers.md) | ✅ Drop-in | 5-field `triggers.crons` → `scheduled()`, at-most-once per `(worker, version, scheduledTime)`; wakes hibernated tenants. |
| [Workflows](docs/bindings/workflows.md) | 🟡 Partial | Cloudflare engine (miniflare lineage) as a DO; `limits.steps` capped at 100,000. |
| [Cache API](docs/bindings/cache-api.md) | 🟡 Partial | Per-tenant in-memory `caches.default`/`caches.open`; not persistent, requires `[cache]` in host config. |
| [Service bindings](docs/bindings/service-bindings.md) | 🟡 Partial | Worker-to-worker fetch/RPC plus named `WorkerEntrypoint` (`services[].entrypoint`) and JSON `props` (`ctx.props`, max 8 KiB), same tenant. |
| [Hyperdrive](docs/bindings/hyperdrive.md) | 🟡 Partial | Postgres wire protocol through the egress layer; credentials never enter the isolate. PostgreSQL only. |
| [Analytics Engine](docs/bindings/analytics-engine.md) | 🟡 Partial | Native `writeDataPoint`; full-fidelity Parquet (no sampling), synced to the object store, SQL via `of analytics query`, day-partition retention. |
| [Secrets Store](docs/bindings/secrets-store.md) | 🟡 Partial | `SecretsStoreSecret.get()` resolves through the environment; the value never enters config. |
| [Images](docs/bindings/images.md) | 🟡 Partial | `info()`/`transform()`, `/cdn-cgi/image/` and `cf.image` on a WASM engine (same-origin sources); `hosted.*` and animated output fail closed. |
| [Vectorize](docs/bindings/vectorize.md) | 🟡 Partial | All v2 operations on per-index sqlite-vec files; exact KNN. |
| [Workers AI](docs/bindings/ai.md) | 🟡 Partial | Chat + embeddings relayed to an operator-configured OpenAI-compatible upstream (AI Gateway/OpenRouter/…); streaming passes through unbuffered; vision/audio/raw-input surfaces fail closed. |
| [Rate limiting](docs/bindings/rate-limiting.md) | 🟡 Partial | `[[ratelimits]]` fixed-window counter in the per-tenant process; not shared across hosts or Workers. |
| [Static assets](docs/bindings/static-assets.md) | 🟡 Partial | All four `html_handling` modes, `not_found_handling`, `run_worker_first`; content-addressed store; Cloudflare-aligned 20,000 files / 25 MiB each, plus a configurable total guard. |
| [WebSockets](docs/bindings/websockets.md) | 🟡 Partial | HTTP/1.1 upgrades to workers and DOs; 300 s idle, 4 h max, 4096 per ingress, 256 per tenant. |
| [Vars and secrets](docs/bindings/vars-and-secrets.md) | 🟡 Partial | String vars are `text` bindings; non-strings stay typed on control-plane deploys but arrive JSON-encoded in standalone; secrets are `of secret put` name→ref maps. |
| [Tail Workers](docs/bindings/tail-workers.md) | 🟡 Partial | `tail_consumers` render as native workerd `tails`; `streaming_tail_consumers` as `streamingTails`; same-tenant, best effort. |
| [Worker loaders](docs/bindings/worker-loaders.md) | 🟡 Partial | Native `WorkerLoader` (`get`/`load`, named caches, dynamic entrypoints, DO facets); quota-bounded per loader. |

Also partially supported: [Browser Rendering](docs/bindings/browser.md),
[Email sending](docs/bindings/send-email.md), [PG](docs/bindings/pg.md),
[Flagship](docs/bindings/flagship.md), [K2](docs/bindings/k2.md),
[`unsafe_eval`](docs/bindings/unsafe.md) and
[version metadata](docs/bindings/version-metadata.md) (drop-in). Containers
(`ctx.container` on a Durable Object) run through `of-container-agent`; they
are experimental and still closed for plain wrangler deploys — see
[`docs/container-agent.md`](docs/container-agent.md). The runtime-comparison
benchmark and its methodology are in
[`docs/container-runtime-performance.md`](docs/container-runtime-performance.md). The
platform benchmark for raw workerd, OpenFlare ingress and Miniflare is in
[`docs/benchmark.md`](docs/benchmark.md).

Platform-wide differences (no edge network, server-minted resource ids,
structural scale-to-zero, a whitelisted `request.cf`, WebSocket session
limits) are documented in [`docs/compatibility.md`](docs/compatibility.md).

Per-worker usage metering — deltas of the trusted counters shipped to the
control plane — is documented in [`docs/metering.md`](docs/metering.md).

## Components

| crate / dir | role |
| --- | --- |
| `snapshot-protocol` | signed desired-state snapshot protocol (Ed25519, revision fencing) |
| `of-config` | deploy manifest → workerd capnp config + content-addressed version bundles; wrangler config mapping |
| `of-host` | per-tenant workerd supervisor, HTTP ingress, scale-to-zero wake, logs, cron/queue delivery |
| `of-provider` | binding provider: KV, R2, Queues, rate limiting (memory / filesystem / Kvrocks / S3 backends) |
| `of-sql` | D1 and Durable Object SQL storage service |
| `cell-controller` | consumes signed desired state and orchestrates hosts (cron, queues, leases, assignment) |
| `of-local` | standalone management plane and `of` CLI (init, dev, deploy, rollback, secrets, hostnames, logs, doctor) |
| `of-container-agent` | per-tenant Docker API proxy that runs Durable Object containers (experimental) |
| `of-container-gateway` | project-network DNS and container → Worker gateway for standalone containers (experimental) |
| `of-securefs` | hardened shared-filesystem helpers (0700 dirs, atomic writes, safe path segments) |
| `of-tls` | operator-supplied extra TLS trust anchors (`OF_TLS_EXTRA_CA_FILE`) for outbound HTTPS from `of-host` and `cell-controller` |
| `of-objstore`, `of-metrics` | shared object-store and metrics helpers |
| `facade/` | TypeScript system workers that expose bindings to user code inside workerd |
| `contract/` | cross-language contract fixtures (TS ⇄ Rust) and drift checks |
| `third_party/open-compute` | vendored upstream code (Apache-2.0, see its `LICENSE` and `UPSTREAM.md`) |
| `third_party/kitesurf` | vendored browser engine metadata (Apache-2.0); the payload lives under `facade/dist/kitesurf/` + `facade/kitesurf-public/` |
| `deploy/` | Dockerfiles, the standalone Docker Compose stack and alert rules |
| `examples/` | example workers: hello, KV + assets, D1, R2, queues, cron, Durable Objects, workflows, wrangler projects |

## Install the `of` CLI

Prebuilt binaries for linux-x64/arm64 and macOS x64/arm64 are on the
[releases page](https://github.com/becoolme/openflare/releases)
(`of-v*` tags). New releases carry per-binary sha256 digests in
`manifest.json`, plus keyless sigstore bundles, SPDX SBOMs and
build-provenance attestations:

```sh
curl -fsSL https://raw.githubusercontent.com/becoolme/openflare/main/scripts/install-of.sh -o install-of.sh
sh install-of.sh            # latest of-v* release; or pass an explicit tag: sh install-of.sh of-vX.Y.Z
of --version
```

The installer detects linux-x64/arm64 and macOS x64/arm64, downloads the
matching asset plus its `.sha256`, refuses checksum mismatches or non-executing
binaries, and installs to `/usr/local/bin/of` (override with `OF_PREFIX`).
Manual install is also possible: download the platform asset from a specific
`of-v*` release, compare it with the asset's `.sha256` or `manifest.json`, then
`install -m0755 <asset> /usr/local/bin/of`.

The installer and `of upgrade` do not run cosign themselves. The installer
script is a convenience download protected only by transport security, and a
sha256 is an integrity check, not a signature. To authenticate the release
workflow before executing anything downloaded, follow the exact cosign and
provenance verification steps in
[`docs/release-verification.md`](docs/release-verification.md).

Once installed, `of upgrade` (alias `of update`) replaces the binary in place
with the latest release, or a given tag (`of upgrade of-vX.Y.Z`), after the same
sha256 and run checks; `of upgrade --check` only reports. Interactive `of`
commands print a one-line notice when a newer release exists (checked at most
daily; disable with `OF_NO_UPDATE_CHECK=1`).

Or build from source (Rust stable):

```sh
cargo build --release -p of-local --bin of
install -m0755 target/release/of /usr/local/bin/of
```

## Quick start (Docker, standalone)

workerd is never downloaded by the image build. You supply a pinned binary
and its digest is checked against `deploy/docker/workerd.lock`. For Linux
hosts the lock can also fetch it for you, verifying the same digests CI
does:

```sh
scripts/fetch-workerd.sh --out .workerd          # binary + workerd.capnp
cp .workerd/workerd deploy/standalone/workerd
```

or supply your own build of the pinned version:

```sh
cp /path/to/workerd deploy/standalone/workerd
WORKERD_SHA256=$(node -p "JSON.parse(require('fs').readFileSync('deploy/docker/workerd.lock','utf8')).artifacts['linux-x64'].binarySha256")
[ "$(shasum -a256 deploy/standalone/workerd | cut -d' ' -f1)" = "$WORKERD_SHA256" ] || echo "workerd does not match workerd.lock"

WORKERD_SOURCE=file WORKERD_SHA256=$WORKERD_SHA256 \
  docker compose -f deploy/standalone/docker-compose.yml up --build --wait
```

The compose stack is a single-machine quick start (dev/CI), not the
production topology. Because Docker named volumes share one device, it
passes the dev-only `of init --dev-allow-same-device-durability`
exemption; production must keep the D1 object store on a separate device
or use the s3 backend. Use `deploy/standalone/up.sh` in place of the bare
compose command to get per-service logs when the stack fails to boot.

Deploy the hello example. The management API reads a path local to the
server, so copy the project into the container first (or deploy from the
host — see "Local development and remote deploy" below). The example
declares a secret binding, so seed the secret before deploying:

```sh
dc="docker compose -f deploy/standalone/docker-compose.yml"
$dc exec of mkdir -p /tmp/examples
$dc cp examples/standalone-hello of:/tmp/examples/
printf 'my-secret' | $dc exec -T of of secret put --root /data greeting-secret
$dc exec of of deploy --root /data /tmp/examples/standalone-hello
curl -H 'Host: hello.of.local' http://127.0.0.1:8080/
```

To smoke-test without workerd, use the stub runtime:

```sh
WORKERD_SOURCE=stub docker compose \
  -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.stub.yml up --build --wait
```

[`deploy/standalone/README.md`](deploy/standalone/README.md) covers the rest:
day-2 operations (rollback, secrets, versions), backup, host-directory storage
and the end-to-end acceptance script `deploy/standalone/e2e.sh`.

## Local development and remote deploy

`of dev` runs the whole stack (of-local + of-host + of-provider +
of-sql) directly on your machine — no compose — with state under
`<worker_dir>/.of` (add it to your `.gitignore`). It deploys on
start, redeploys on file changes, streams worker logs to the terminal,
and binds a loopback ingress where the loopback names (and configured
`dev.host`) route to your worker:

```sh
of dev examples/standalone-hello        # real workerd, downloaded on first run
of dev examples/standalone-hello --stub # of-stub-workerd, no binary needed
curl http://127.0.0.1:8787/              # dev catch-all routes loopback Hosts
```

A released `of` needs no source checkout and no Rust toolchain. On first
run it downloads, verifies (sha256) and caches the pinned `workerd` and
the local runtime pack for its own release (`of-runtime-<platform>.tar.gz`:
of-host, of-provider, of-sql and the facade bundle). Later runs work
offline: every run re-verifies the cached pack (owner, mode and a digest
manifest written at install) before using it, and a tampered or legacy
pack is downloaded again. `of doctor` shows what is cached;
`OF_WORKERD_DOWNLOAD=0` turns downloads off (then supply binaries via
`--workerd`, `OF_WORKERD`, `OF_<NAME>_BIN` or `PATH`). Builds from source
use the sibling binaries from the same `cargo build`.

A real `workerd` is verified against `deploy/docker/workerd.lock`;
platforms without a pinned digest need the explicit
`--allow-unpinned-workerd` opt-out. `.dev.vars` in the project dir is
picked up as secrets/vars (`.dev.vars.<env>` with `--env <env>`, as in
wrangler). `--no-watch`, `--no-logs`, `--no-color`,
`--listen <addr>` are supported. Child-process logs stay quiet unless
something goes wrong; `--verbose` shows them. Ctrl+C (or SIGTERM/SIGHUP)
shuts every child down. `of <command> --help` prints one command's usage.

`of deploy --url <http://host:port> --token-file <path> <worker_dir>`
deploys a local project to a remote management endpoint without
copying it first. The listener is off by default — `of serve`
enables it with `--mgmt-tcp-listen <addr>
--mgmt-tcp-token-file <path>` (0600, 64-hex token, bearer auth,
request-size cap, per-source-IP rate limit, connection cap and
header-read timeout). Bind loopback and reach it over an SSH tunnel or
a TLS-terminating proxy — the API is HTTP only. `--secrets-file <f|->`
(dotenv), `--var KEY:VALUE`, `--name`, and `--dry-run` work in both
modes:

```sh
of deploy --root /data --dry-run ./my-worker      # pack + validate only
of deploy --url http://127.0.0.1:9090 --token-file ~/.of-mgmt-token ./my-worker
```

To deploy to a control plane instead, sign in once with `of login`
(`of login --browser --console-url <url>` opens a browser sign-in and
targets that console's origin; `--site <url>` targets a self-hosted plane,
default is the local all-in-one at http://127.0.0.1:8787) and then run
`of deploy <worker_dir>`; the [CLI reference](docs/cli-reference.md) covers
login profiles, hostnames, secrets, logs and analytics queries. Run
`of doctor` from a directory without a standalone `.of/` root to check the
selected control-plane profile's config file permissions, plane reachability
and credential introspection (the same check `of whoami` prints), or pass
`--root <dir>` to diagnose a standalone root instead.

Other operator commands: `of logs --root <dir> <worker> [--follow]
[--since 5m] [--level error] [--json]` (read-only tail, never consumes
the drain cursor) and `of doctor [--root <dir>] [--json] [--strict]`
(standalone: workerd pin, root/key permissions, disk, ports, facade
manifest, service health, project config; control plane without `--root`
and no `.of/`: profile permissions, plane reachability, credential).

## Building and testing

Requirements: a recent stable Rust toolchain and Node.js 24.x. The root
package is pinned to the Node 24 major because the facade generator uses
Node 24's built-in TypeScript transform (`mode: "transform"`) and the
committed manifest bytes are tied to that Node major; other majors fail
early with a diagnostic.

```sh
npm run facade:build      # regenerate facade/dist + facade/manifest.json
npm test                  # facade + contract checks + cargo test --workspace
```

Some integration tests need a real `workerd` binary, or `workerd.capnp` for
the schema checks (`WORKERD_CAPNP=/path/to/workerd.capnp`). They skip
when it is missing. To run the whole `OF_WORKERD_BIN` batch locally
against a binary you already verified against `deploy/docker/workerd.lock`:

```sh
scripts/ci-real-workerd.sh /path/to/workerd [/path/to/workerd.capnp]
```

CI runs the same script in the `real-workerd` job. Both CI and local runs
get the binary from `scripts/fetch-workerd.sh`, which is the only code that
turns `deploy/docker/workerd.lock` into bytes:

| `source` | Where the binary comes from | Digests checked |
| --- | --- | --- |
| `npm` (default) | `@cloudflare/workerd-linux-64@<version>` tarball | sha512 tarball `integrity`, `binarySha256` |
| `github-release` | a GitHub release asset of this project's workerd fork | `archiveSha256`, `binarySha256` |

Both sources also materialize `workerd.capnp` for the schema tests. Fetching
workerd there is a test-only exception to the "the image build never
downloads workerd" rule; Docker build and runtime paths still require an
operator-supplied binary.

A `github-release` pin is generated from the release manifest, never typed by
hand:

```sh
gh release download <of-tag> --pattern manifest.json --repo becoolme/workerd -O manifest.json
node scripts/update-workerd-lock.mjs --manifest manifest.json
node scripts/update-workerd-lock.mjs --manifest manifest.json --check  # what CI can verify
```

The lock records the workerd release the fork is based on (`upstream.version`), because the
compat-flag generator parses it as a workerd version. A release cut from an upstream commit that
carries no release tag yet has an empty `upstream.tag` in its manifest; name the version
explicitly then:

```sh
node scripts/update-workerd-lock.mjs --manifest manifest.json --upstream-version 1.20261120.1
```

A manual bump also refreshes the compat table, because
`of-config/compat/gen_compat_flags.py` pins its vendored snapshot to the lock's
`upstream.version`:

```sh
commit="$(node -p 'JSON.parse(require("fs").readFileSync("deploy/docker/workerd.lock","utf8")).upstream.commit')"
curl -fsSL "https://raw.githubusercontent.com/cloudflare/workerd/$commit/src/workerd/io/compatibility-date.capnp" -o compat.capnp
node scripts/vendor-workerd-compat.mjs --capnp compat.capnp
python3 of-config/compat/gen_compat_flags.py
python3 of-config/compat/gen_compat_flags.py --check
```

`.github/workflows/pin-workerd.yml` does the same for an automated pin PR and
lists the flag-list change in the PR body. The generator itself never
downloads, so `--check` fails on a stale snapshot instead of following
upstream.

`conformance/` holds the binding-layer conformance suite: declarative
golden-behavior cases (worker + HTTP steps + expectations citing
Cloudflare docs) executed against a running stack — see
[`conformance/README.md`](conformance/README.md). Its manifest/report
unit tests run as part of `npm test` and need no workerd.

If you keep your own deployment manifests, point `OF_DEPLOY_TOML_DIRS` at
them (one or more directories, separated like `PATH`). The `deploy_toml`
tests then load every `of-host.toml`, `of-provider.toml`, `of-sql.toml`
and `cell-controller.toml` below those directories through the real config
loaders:

```sh
OF_DEPLOY_TOML_DIRS=/path/to/your/manifests cargo test --workspace --offline --test deploy_toml
```

## Compatibility notes

OpenFlare accepts standard wrangler configuration. Cloudflare-specific
resource IDs, such as a KV namespace `id`, are accepted and ignored: bindings
resolve to the namespace local to the deployment. A field that cannot be
honoured is reported as a typed warning or a deploy-time error. It is never
silently dropped. Per-binding support tiers and known differences are listed in
[`docs/bindings/`](docs/bindings/README.md), every wrangler key's behavior in
[`docs/wrangler-config.md`](docs/wrangler-config.md), and the platform-level
summary in [`docs/compatibility.md`](docs/compatibility.md). Platform error
codes returned by the ingress are listed in
[`docs/log-codes.md`](docs/log-codes.md). WebSocket upgrade passthrough is
described in [`docs/ingress-websocket.md`](docs/ingress-websocket.md).
Per-worker CPU/memory/subrequest quotas (`limits`) and their cell capability
bit are described in [`docs/quotas.md`](docs/quotas.md).

## License

[MIT](LICENSE). Code under `third_party/open-compute`, `third_party/kitesurf`,
`facade/dist/kitesurf/` and `facade/kitesurf-public/` keeps its upstream
Apache-2.0 and MPL-2.0 terms (see each `UPSTREAM.md`). Release binaries,
runtime packs and container images ship the aggregated third-party license
texts and notices in `THIRD_PARTY_NOTICES`; local image builds at
`/usr/share/doc/openflare/THIRD_PARTY_NOTICES`. Regenerate the file with
`python3 scripts/release/generate-third-party-notices.py` after dependency
changes.
