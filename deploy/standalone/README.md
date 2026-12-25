# OF standalone — one-compose quick start

One `docker compose up` runs the whole standalone runtime:

```
of-init ──▶ of (mgmt API + renewal on unix socket)
         └─▶ of-host (workerd supervisor + ingress :8080)
         └─▶ of-provider (KV/R2 bindings on local FS)
```

All four services share the `of-data` named volume (`0700`, same
non-root uid — Docker seeds it from the image's `/data`, no manual
chown). Only the ingress port is published — bound to `127.0.0.1`
by default; the management socket never leaves the container.

## Bring-up with diagnostics: `up.sh`

`deploy/standalone/up.sh` runs the same bring-up as the conformance
gate and makes a failed boot diagnosable:

```sh
WORKERD_SOURCE=file WORKERD_SHA256=$WORKERD_SHA256 deploy/standalone/up.sh
```

It calls `docker compose up --build --wait`; on failure it prints
`docker compose ps -a` plus the last 200 log lines of every unhealthy
or non-zero-exit service. Compose itself only reports
`container ... is unhealthy` — the real error (for example a rejected
`of-sql.toml`) is in that service's logs. Knobs: `COMPOSE_FILE`,
`COMPOSE_PROJECT`, `COMPOSE_EXTRA` (overlays), `LOG_TAIL`.

## Durability in this stack (dev/CI only)

`of-sql` fails closed when the fs persistence root (`/data/objstore`)
shares a device with `dbRoot` (`/data/sql/data`): one disk loss would
destroy the db and its backup copy together. All Docker named volumes
live on one device, so this quick-start stack passes
`of init --dev-allow-same-device-durability`, which writes
`persistence.allowSameDeviceDurability = true` into the generated
`of-sql.toml`.

- Both `of init` and `of-sql` print a warning (“durability is NOT
  guaranteed”); the generated file carries a `DEV ONLY` comment.
- **Production must not pass this flag.** Put the persistence root on a
  genuinely separate device, or use `backend = "s3"`. Nothing else in
  the repo injects the key (enforced by
  `of-sql/tests/startup_config_rv66.rs`).
- Upgrading a pre-existing volume: the old `of-sql.toml` has no
  exemption, so `of init` now reports `config differs on: …` and
  asks for `--reconfigure`. Add `--reconfigure` to the `of-init`
  service `command:` once (or recreate the volume) — otherwise
  `of-sql` exits with `OF_SQL_DURABILITY_SAME_DEVICE`.

## Experimental containers overlay

`docker-compose.containers.yml` wires the per-tenant container-agent supervisor
into the standalone stack without exposing the real Docker socket to workerd:

```sh
# On Linux read the host socket group; on Docker Desktop/Orbstack use 0.
OF_DOCKER_SOCKET_GID=$(stat -Lc %g /var/run/docker.sock) \
OF_CONTAINER_INTERCEPTOR_IMAGE=example/proxy@sha256:<64 hex> \
WORKERD_SOURCE=file WORKERD_SHA256=$WORKERD_SHA256 \
docker compose \
  -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.containers.yml \
  up --build
```

The overlay makes `of init` render the three container-agent directories plus
the digest-pinned interceptor image into `of-host.toml`. Only the
`of-container-agent` service mounts `/var/run/docker.sock`; of-host and
workerd see only derived per-tenant agent sockets in the shared `/data` volume.
The supervisor reads of-host's dynamic placement holder from
`/data/container-agent/descriptors/lease-holder` and watches the fs placement
root `/data/objstore/do` for lease-linked reclamation.

The overlay also puts `of-host` on Docker host networking. This is not a
cosmetic simplification: workerd discovers the sidecar's published ingress port
but dials it as `127.0.0.1:<port>`, so workerd must share the Docker host
network namespace for `getTcpPort()` to be truthful. Compose port publishing is
disabled in the overlay and the ingress binds directly on
`${OF_BIND:-127.0.0.1}:${OF_PORT}` (default 8080; the e2e uses 18089 to avoid
collisions). Host networking makes every listen address a real host interface,
so the ingress and the three unauthenticated metrics listeners (`9494`, `9493`
and `9492`) default to loopback instead of the base file's bridge-internal
`0.0.0.0` binds. Set `OF_BIND=0.0.0.0` to expose the ingress, or
`OF_METRICS_BIND=0.0.0.0` to expose the metrics ports, only when that is
deliberate. The optional `monitoring` profile runs on the compose bridge
network, so it cannot scrape loopback-bound listeners from this overlay: using
it needs that metrics opt-in plus scrape targets that point at the host rather
than the usual `of-host:9494` service name. Production already runs of-host
on the host network; do not treat the bridge-network base compose topology as a
valid containers topology.

`e2e-containers.sh` is the executable acceptance gate. It builds the stack,
deploys `examples/standalone-container` (digest-pinned nginx), verifies the
unchanged CF-style `startAndWaitForPort`/`getTcpPort(80).fetch` path, and
asserts exactly one initial app+sidecar pair for the invocation's isolated tenant
session. With the example's `max_instances = 1`, it then verifies that a second
Durable Object actor is rejected before its application container reaches
Docker, that the original application container identity survives that rejection
(so quota denial did not enter workerd's destructive same-name 409 retry path),
that destroying the first application releases the cell-local quota,
and that the second actor can subsequently start. Because workerd intentionally
keeps per-actor network sidecars warm after failed or destroyed application
starts, later assertions follow the sidecar actually joined by the active
application rather than assuming those warm sidecars cannot exist. It also
verifies the ownership-aware reaper end to end: the tenant
descriptor must enable `reaper`, the managed pair must survive past the
short development backstop timeout while workerd's automatic monitor wait is
open, and an abrupt SIGKILL of of-host must cause the orphaned pair to be
reclaimed. The development defaults are `OF_REAPER_INACTIVITY_TIMEOUT_MS=5000`
and `OF_REAPER_SWEEP_INTERVAL_MS=1000`; operator overrides intentionally make
the acceptance wait longer. Container workers must enable the
`containers_pid_namespace` compatibility semantics (compatibility date
`2026-04-01` or newer, or the explicit enable flag); the legacy host PID
namespace shape is rejected at deploy time because the agent must never allow
it.

`e2e-private-registry-pull.sh` is the focused private-registry preparation
acceptance. It starts a digest-pinned local registry requiring htpasswd auth,
pushes a per-invocation private digest reference, installs a wrong runtime
credential plus a v5 descriptor, proves that unauthorized preparation neither
exposes the tenant socket nor creates exact private `RepoDigest` evidence,
rotates the credential file without changing the descriptor, proves that the
supervisor authenticates the real pull, then rotates to a second valid registry
user, requires the healthy tenant agent to restart from the credential content
hash, removes exact local evidence so the rotated credential must authenticate
a fresh pull, and asserts that no password appears in logs. The test is
deliberately supervisor-only descriptor injection: it validates live registry
auth, pull evidence, rotation and redaction, but it is not a full control-plane
or of-host artifact-distribution acceptance. Its default path is a full
`up --build` acceptance; `OF_PRIVATE_PULL_USE_EXISTING_IMAGE=1` (compose
`--no-build`) is only a same-source development iteration hook after that image
has already been built.

The script's default path is a full zero-injection `up --build` acceptance.
`OF_USE_EXISTING_IMAGE=1` plus `OF_BINARY`, `OF_HOST_BINARY`, or
`OF_AGENT_SUPERVISOR_BINARY` are explicit development iteration hooks only;
they are useful when debugging one same-source binary without rebuilding the
whole image, but they are not the final acceptance posture.

This is development wiring, not production isolation: the default container
runtime is `runc` because Docker Desktop/Orbstack does not install `runsc`;
the overlay passes `--allow-runc-dev` as an explicit development acknowledgement.
Set `OF_CONTAINER_RUNTIME=runsc` only on a host where runsc is installed;
production must use runsc or fail closed. `OF_DOCKER_SOCKET_GID` is required
by the overlay: it is the gid that can access `/var/run/docker.sock` inside
the agent container. On Linux the bind mount preserves the host socket group
(usually `docker`, readable with `stat -Lc %g /var/run/docker.sock`), while
Docker Desktop/Orbstack present the mounted socket as root:root 0660, so the
container-visible gid is `0` there. Raw `docker compose` fails fast when the
variable is unset; `up.sh`, `e2e-containers.sh` and
`e2e-private-registry-pull.sh` derive it when unset.
The interceptor image must be pinned by
digest; the supervisor derives the bare policy digest from the same full
reference at process start so the two authorities cannot diverge.

## Container persistence during recreation

`of-container-runner` recreates long-lived container instances for ordinary
deploys and for host-level runtime or disk-quota rollouts. Every recreate
discards the container's writable layer. Declared data volumes are preserved
and reattached to the replacement; they are not removed or recreated during a
rollout. Only the runner-owned per-instance secret volume is replaced. Store
persistent application state in declared data volumes, never in the writable
container filesystem.

Replica count, routes, health checks, restart policy and public TCP
exposures are applied in place and never recreate an instance: exposures only
rewrite the `of-tcp-ingress` map. When a recreate does happen, the runner
stops the old instance with the image's own stop signal and a grace of
`--stop-grace-secs` (default 60, host migrations of volume containers use
`--volume-stop-grace-secs`) before Docker escalates to SIGKILL, so a slow
shutdown — a database flushing its volume, an entrypoint still in first-boot
initialization — is not cut off at ten seconds.

## Third-party image pins

The optional TLS and monitoring profiles pin third-party images as
`tag@sha256:<digest>`. The digest is the registry manifest-list/index digest,
not a local image ID. Resolve it without pulling the image:

```sh
docker buildx imagetools inspect traefik:v3.3 --format '{{.Manifest.Digest}}'
```

The production Dockerfiles under `deploy/docker/` pin their default base
images the same way, including the Rust builders, Debian runtime stages, and
the container-runtime `dockerd`/Docker-in-Docker base. Build automation may
still override the `*_IMAGE` build arguments, but every override must use
`tag@sha256:<digest>` to preserve the same supply-chain property.

When refreshing one of these dependencies, update the compose or Dockerfile
reference and `scripts/test/image-pinning.test.mjs` in the same commit, then
run `npm run test:pin`. Operator-supplied `TRAEFIK_IMAGE`, `VM_IMAGE`,
`ALERTMANAGER_IMAGE`, or `VMALERT_IMAGE` overrides must be digest-pinned to
preserve the same supply-chain property; the regression test covers the
shipped defaults.

## Monitoring and alerting (`--profile monitoring`)

`docker compose --profile monitoring up` adds VictoriaMetrics, vmalert
and Alertmanager on loopback:

- VictoriaMetrics: `http://127.0.0.1:8428`
- vmalert (rules + firing state): `http://127.0.0.1:8880`
- Alertmanager: `http://127.0.0.1:9093`

vmalert mounts the canonical `deploy/alerts/openflare-runtime.yaml`;
Alertmanager ships a silent default receiver so the lifecycle is visible
without paging anyone.

For real notifications, keep the config outside the repository, fill
`monitoring/alertmanager.webhook.example.yml`, and point compose at it:

```sh
ALERTMANAGER_CONFIG=/etc/openflare/alertmanager.yml \
  docker compose --profile monitoring up -d
```

For an external vmalert datasource/notifier (for example an existing
VictoriaMetrics + Alertmanager pair), set `VMALERT_DATASOURCE_URL`,
`VMALERT_REMOTE_WRITE_URL` and `VMALERT_NOTIFIER_URL`; the defaults stay on the
local compose services.

`deploy/standalone/alerts-e2e.sh` is the gate: `promtool` validates the
rules, then vmalert must report every group/rule and Alertmanager must
answer its health/status API. CI runs it in the `runtime-alerts` job.

## Acceptance entry point: `e2e.sh`

`deploy/standalone/e2e.sh` is the real-machine acceptance gate —
run it after building with a REAL workerd:

```sh
# Either fetch the pinned binary (verifies digests from workerd.lock):
scripts/fetch-workerd.sh --out .workerd && cp .workerd/workerd deploy/standalone/workerd
# or bring your own build of the pinned version:
cp /path/to/workerd deploy/standalone/workerd            # pinned binary
# RV-R25: take the expected value from the in-repo pin, never from the same file.
WORKERD_SHA256=$(node -p "JSON.parse(require('fs').readFileSync('deploy/docker/workerd.lock','utf8')).artifacts['linux-x64'].binarySha256")
[ "$(shasum -a256 deploy/standalone/workerd | cut -d' ' -f1)" = "$WORKERD_SHA256" ] || { echo "workerd does not match workerd.lock"; exit 1; }
WORKERD_SOURCE=file WORKERD_SHA256=$WORKERD_SHA256 \
  deploy/standalone/e2e.sh
```

It brings the stack up exactly as below (no overlay), deploys
`examples/standalone-hello` + `examples/standalone-kv-assets`,
asserts Host-header 200s, KV read/write, assets ETag/304 + SPA
fallback, `of status`, and restart recovery — then `down -v`.
Failures dump every service's logs.

## Version lifecycle acceptance: `scripts/e2e-versioning.sh`

The deploy-version lifecycle has its own real-machine gate. It uses the
same compose stack and the same pinned workerd, enables
`[preview] domain` + `tokenSecretFile` before `of-host` starts, and
then drives one worker through deploy v1 → `--preview` v2 → `promote`
v2 → `rollback` v1 → `versions prune` (dry run and real) →
`versions share` (200 with a token, 403 without or after expiry):

```sh
WORKERD_SOURCE=file WORKERD_SHA256=$WORKERD_SHA256 \
  scripts/e2e-versioning.sh
```

It builds/uses the stack itself and tears it down (`down -v`) on
failure after dumping the version list, the active pointer, recorded
HTTP statuses and the service logs. Preview URLs carry a bearer token,
so every diagnostic is token-redacted. See
[deploy versions](../../docs/versioning.md) for the rules it asserts.

## Smoke (stub runtime — no workerd)

```sh
WORKERD_SOURCE=stub docker compose \
  -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.stub.yml \
  up --build --wait
# `of init` publishes a SIGNED EMPTY envelope, so all services go
# healthy before the first deploy — deploy whenever ready:
docker compose -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.stub.yml exec of \
  of status --root /data
```

The stub overlay pins `WORKERD_SOURCE=stub` + `--mode stub`; `of
init` verifies the binary is really `of-stub-workerd` (`--version`
marker) — a mode/binary mismatch fails closed instead of silently
running the wrong runtime.

To deploy the hello worker, copy `examples/standalone-hello/` into
the container volume first (the management API takes a server-local
path), or mount it: add `- ../examples:/examples:ro` under the
`of` service volumes, then `of deploy --root /data
/examples/standalone-hello`. You can also deploy straight from the
host — see "Remote deploy over TCP" below.

## Real workerd

workerd is **never** downloaded or built by this repo — bring a
pinned artifact. The image builds from the single canonical
`deploy/docker/Dockerfile.of-local` (`deploy/standalone/Dockerfile`
is a pointer to it; one build shared by all four services via
`of-standalone:local`, `pull_policy: never` on consumers):

1. `cp /path/to/fixed-version-workerd deploy/standalone/workerd`
   (git-ignored — never commit it)
2. `sha256sum deploy/standalone/workerd`
3. `.env`: `WORKERD_SOURCE=file`, `WORKERD_SHA256=<hex>`
4. `docker compose -f deploy/standalone/docker-compose.yml up --build`
   — the build fails on digest mismatch or a missing binary/arg.

Or keep your own pinned image with `/usr/local/bin/workerd` and set
`WORKERD_SOURCE=image` + `WORKERD_IMAGE=ref@sha256:...`.

The image ships `facade/dist` + `facade/manifest.json` under
`/usr/share/of/facade` — `of init` seeds system modules from
there automatically (manifest digests are verified at seed time;
bare-metal installs can pass `--facade-dist`).

It also co-installs the `of-bundler` helper at
`/usr/local/bin/of-bundler`, beside `of`. `of deploy` bundles each
worker project by shelling out to that helper (rolldown); release
binaries embed it, but a source-built `of` does not, so the image — not
the host — provides it. Nothing here needs an `OF_BUNDLER` override or
a host `of-bundler/target/` build directory, and the image build fails
closed if the helper is ever missing from that path.

With the real-workerd stack up, the binding-layer conformance suite
can run against it — it deploys each case worker through `of deploy`
inside the `of` container and checks responses at the ingress:

```sh
node conformance/run.mjs \
  --url http://127.0.0.1:8080 \
  --deploy-cmd ./conformance/deploy-standalone.sh
```

See [`conformance/README.md`](../../conformance/README.md) for
options (`--stub` against the stub compose, `--only`, `--no-deploy`)
and report format.

## Day-2 ops

```sh
compose="docker compose -f deploy/standalone/docker-compose.yml exec of"
$compose of status --root /data
$compose of deploy --root /data <dir>
$compose of deploy --root /data --env staging <dir>
$compose of deploy --root /data --preview <dir>
$compose of promote --root /data <worker> <version_id>
$compose of rollback --root /data <worker> <version_id>
$compose of hostnames add --root /data <worker> <host>
printf 's3cret' | $compose of secret put --root /data <ref>
$compose of versions list --root /data <worker>
$compose of logs --root /data <worker> --follow --since 10m --level error
$compose of doctor --root /data          # add --json or --strict
```

`deploy --preview` stores an immutable version without moving traffic;
`promote` switches the worker's active version through the same signed
desired revision path as `rollback`. With `[preview] domain` AND
`tokenSecretFile` set in `/data/config/of-host.toml`, the preview is
reachable at
`https://<versionId>--<worker>.<domain>/?__of_preview_token=…` (off by
default → `previewUrl` is `null`; the returned URL is signed and expires
after an hour; `of versions share` mints a longer one). See
[deploy versions](../../docs/versioning.md) for lifecycle, preview
access, retention, concurrency and current limits.

`of logs` is a read-only tail of the host log hub (console.log,
exceptions, platform codes; secrets are already redacted at ingest).
It never consumes the cell-controller drain cursor — `--follow`
polls the `controlListen` endpoint, `--since`/`--level` filter
client-side, `--json` prints one record per line.

The `controlListen` endpoint only answers `/healthz`, `/readyz` and
`/metrics` without credentials. Every other control route (log tail,
workflow ops, DO snapshot/migrate/fence, cron and queue dispatch)
requires `Authorization: Bearer <token>`. `of-host` creates the token
on first start as `desired/control-token` under the data root (mode
0600) and reuses it afterwards; `of serve`, `of logs`, `of wfop` and
the `of do-*` commands read it from there, so no setup is needed.
Deleting the file rotates the token on the next `of-host` restart.

`of-init` is idempotent: rerunning `up` with unchanged settings is
a no-op. If settings drifted (e.g. you changed `OF_CELL`), `of
init` exits non-zero and names the differing config fields — apply
the change with `--reconfigure` (rewrites `config/` only; keys and
state are never regenerated). `of-init` compose service: edit its
`command:` to add `--reconfigure`, or exec it manually.

### Per-database SQL size cap

`of-sql` caps every D1 database at 10 GiB by default (`PRAGMA
max_page_count` of 2,621,440 pages at 4 KiB), matching Cloudflare D1's
per-database limit. To change it, set `OF_SQL_MAX_PAGE_COUNT` (in pages,
at least 16; invalid values fall back to the default) on the `of-sql`
service. The base compose file sets no environment for `of-sql`; the
`docker-compose.sql-cap.yml` overlay passes the variable through (unset,
it keeps the 10 GiB default):

```sh
export OF_SQL_MAX_PAGE_COUNT=5242880 # 20 GiB at 4 KiB pages
docker compose -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.sql-cap.yml up -d of-sql
# or: COMPOSE_EXTRA="-f deploy/standalone/docker-compose.sql-cap.yml" deploy/standalone/up.sh
```

- The value is read when a database is opened, so it only applies after
  the `of-sql` container is recreated. `docker compose restart` keeps the
  old environment; use `up -d` as above. Keep passing the overlay and
  the variable on every later `up` (a `.env` file next to the compose
  files works), or the next recreate drops the setting.
- Recreating `of-sql` is a short D1 outage: queries fail until the
  container is healthy again. Plan it like an `of-sql` upgrade.
- Raising the cap is safe. Lowering it below a database's current size
  makes every write to that database fail with `database or disk is
  full` (reads keep working) until the cap is raised again or the data
  shrinks. Check sizes before lowering it.

## Remote deploy over TCP

The management API normally lives on the container's unix socket.
`of serve` can additionally bind a TCP listener so a host-side `of`
CLI can deploy a local directory without copying it in:

```sh
printf '%s' "$(openssl rand -hex 32)" > /etc/of-mgmt-token && chmod 600 /etc/of-mgmt-token
docker compose -f deploy/standalone/docker-compose.yml exec of   of serve --root /data --supervise     --mgmt-tcp-listen 127.0.0.1:9090 --mgmt-tcp-token-file /etc/of-mgmt-token

of deploy --url http://127.0.0.1:9090 --token-file /etc/of-mgmt-token --env staging ./my-worker
```

The client packs the bundle locally (same validation, digests and
size caps as `--root` deploys) and uploads it; the server re-verifies
everything through the signed-envelope path, so a tampered bundle is
rejected exactly like a bad local deploy.

Security notes — the listener is **off by default** and only enabled
by the flags above:

- Bearer-token auth on every request. The token file must be `0600`
  and contain the same 64-hex string on both sides; comparison is
  constant-time. This token is independent of the unix-socket
  `mgmt/token`.
- Request bodies are capped (64 KiB default; uploads allow up to the
  packed-bundle cap) and per-source-IP rate limited.
- Pre-authentication work is bounded before any token is checked: at
  most 128 concurrent connections are served (further connections wait
  in the kernel backlog), and a client has 10 seconds to send a
  complete request head, including on an idle keep-alive connection.
- The transport is plain HTTP — bind `127.0.0.1` and reach it over an
  SSH tunnel or a TLS-terminating proxy when the CLI runs elsewhere.
- Secret values travel only inside the upload body
  (`--secrets-file <f|->`, dotenv format) or stdin — never on argv,
  in logs, or in error text. `--var KEY:VALUE` is for non-secret
  vars.

`of deploy --dry-run` (both modes) prints the pack summary — worker
name, module count, bundle bytes/digest, binding list, rejected keys —
without calling the API.

## Public TLS: the `tls` profile

`--profile tls` adds Traefik owning `:80`/`:443` in front of the
of-host ingress — the same shape Dokploy uses:

```sh
docker compose -f deploy/standalone/docker-compose.yml --profile tls up -d
# OF_TLS_EMAIL=you@example.com is optional — it only enables LE expiry notices.
```

- DNS: point every worker hostname (and `[preview] domain` wildcard)
  at this host. Traefik issues one **Let's Encrypt cert per SNI
  hostname at first handshake** — `of hostnames add` and preview
  subdomains need no reloads, no extra config.
- The catch-all router (`deploy/standalone/traefik/dynamic/of-ingress.yml`)
  forwards any Host to `of-host:8080`, which keeps doing the
  hostname→worker routing itself. To restrict certificate issuance to
  your own base domain, narrow the rule to
  `HostSuffix(`.apps.example.com`)`.
- `OF_TLS_CA=https://acme-staging-v02.api.letsencrypt.org/directory`
  exercises the flow against the LE staging CA.
- of-host's own port stays on `OF_BIND=127.0.0.1` for local
  `of`/conformance; the public path is Traefik → 443 → ingress.
- Certs + the LE account key persist in the `traefik-acme` volume.

## Bare-metal dev without compose: `of dev`

On a machine with the `of-*` binaries on PATH (or `--of-*-bin`
flags):

```sh
of dev ./my-worker                    # 127.0.0.1:8787, watch+redeploy, live logs
of dev ./my-worker --env staging     # select wrangler env.staging
of dev ./my-worker --stub --no-watch  # stub runtime, redeploy by hand
```

State lands in `./my-worker/.of` (add it to `.gitignore`) and ingress
is loopback-only. `of dev` writes `ingress.devCatchAll` plus an explicit
`ingress.devAllowedHosts` list (`127.0.0.1`, `localhost`, `::1`, and a
configured `dev.host`) into the generated config, and only those Hosts
(plus `*.localhost` names, which always resolve to loopback) route to the
one deployed worker. Browser requests that present
cross-site `Sec-Fetch-Site` or `Origin` metadata are refused. The flag
exists only to make `of dev` work; production `of-host.toml` files must
not set it (ingress keeps strict exact-Host routing). Ctrl+C SIGTERMs
every child (of-host/provider/sql) before exiting.

## Backup

Back up the whole `of-data` volume — it contains the signing seed
and secrets (`0600`, owner-only). Restoring the volume restores the
full control plane; revision fencing makes replayed envelopes
harmless.

## Host-directory storage (optional)

Prefer a host dir over a named volume? Docker will NOT chown it —
create and own it yourself, then use the overlay:

```sh
sudo mkdir -p /srv/of-data && sudo chown 10001:10001 /srv/of-data
docker compose -f deploy/standalone/docker-compose.yml \
  -f deploy/standalone/docker-compose.host-dir.yml up --build
```

## Upgrades

Rebuild the image, `up -d` — the same volume carries all state; the
first `of-init` pass is a no-op. Roll back by restoring a volume
backup.
