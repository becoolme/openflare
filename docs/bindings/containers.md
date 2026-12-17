# Containers

Durable Object-connected container declarations in wrangler form, limited to
the strict digest-pinned subset the deploy producer can represent truthfully.

**Status: Partial**

## Wrangler configuration

The minimum declaration accepted by the standalone packaging path is:

```toml
name = "container-demo"
main = "main.js"
compatibility_date = "2026-04-01"

[durable_objects]
bindings = [{ name = "CONTAINER_ACTOR", class_name = "ContainerActor" }]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["ContainerActor"]

[[containers]]
class_name = "ContainerActor"
image = "nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae"
```

At runtime the entrypoint must export the named Durable Object class
(`ContainerActor` here); the container declaration attaches to that class
rather than creating it.

Every container declaration must satisfy all of these packaging rules:

- `class_name` names a same-worker SQLite Durable Object class in the
  migration-derived class set. On the first deploy that introduces the class,
  declare it through `new_sqlite_classes` as shown; `new_classes` does not
  qualify. Migrations are cumulative: keep that introducing migration in
  later deploys rather than repeating the same class under another tag. The
  class name must be an ASCII JavaScript identifier of at most
  64 bytes, container class names cannot repeat within the worker, and one
  worker can declare at most 32 containers.
- The same class has a Durable Object binding that resolves to the same
  worker. A binding that resolves to another worker through `script_name` is
  not accepted for containers.
- The worker uses isolated container PID-namespace semantics:
  `compatibility_date` `2026-04-01` or newer, or the
  `containers_pid_namespace` compatibility flag. The
  `no_containers_pid_namespace` flag makes the deploy fail closed.
- Every image reference carries an immutable digest:
  `<reference>@sha256:<64 lowercase hex>`. A tag-only reference is rejected
  because it can change meaning; the digest is the identity the signed version
  carries. References are capped at 512 bytes, and whitespace, ASCII control
  characters, quotes, backslashes and URL schemes are rejected.

With the default scheduling policy (`scheduling_policy` omitted or
`"default"`):

- `image` is required and must be digest-pinned.
- `instance_type` is optional. Named values are `lite`, `dev`, `basic`,
  `standard`, and `standard-1` through `standard-4`; a table with `vcpu`,
  `memory_mib`, and `disk_mb` is also accepted at micro-vCPU granularity
  inside the platform bounds (0.0625-4 vCPU, 256-12288 MiB memory,
  2000-20000 MB disk).
- `max_instances` is an optional integer in `0..=1024`; the pack default is
  20.
- Named `[containers.images]` entries are not valid for this policy.

With `scheduling_policy = "durable_object"`:

```toml
[[containers]]
class_name = "ContainerActor"
scheduling_policy = "durable_object"

[containers.images]
web = { image = "registry.example/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
```

Named images must be digest-pinned. At most 100 names are accepted; each
non-empty name is capped at 128 bytes and cannot contain ASCII control
characters. This policy does not accept the top-level `image`, static
`instance_type`, or `max_instances`; runtime-selected instance sizing is not
implemented.

## Where it runs

- The Durable Object and its container runtime hook render into the tenant's
  workerd configuration. workerd talks to the per-tenant
  `of-container-agent` socket, never directly to the host Docker socket.
- Standalone deployments can run this shape when the host was initialized with
  container support and a digest-pinned egress interceptor image. The
  executable acceptance path is `deploy/standalone/e2e-containers.sh`, which
  deploys `examples/standalone-container` and fetches through the container.
- `of dev` never wires the container data plane. Use a standalone deployment
  for live container behavior.
- `of check` performs offline packaging and desired-state validation only. It
  does not pull the image, contact Docker, start a container, or prove that the
  local host is wired for containers.
- Control-plane rollout for this wrangler/Durable Object form remains pending.
  Control-plane deploys and `of build --format openflare-artifact` fail
  closed rather than dropping the declaration. Do not read a successful
  package validation as control-plane container deployment support.

## Backends

The only runtime backend is the workerd `containerEngine.localDocker` client
mediated by `of-container-agent`. The agent authorizes immutable image
digests, rewrites dangerous Docker create shapes, applies resource and instance
ceilings, and isolates tenants behind per-tenant sockets and sessions. There is
no image-build backend in the wrangler deploy path: build an image elsewhere,
pin its digest, and then deploy the reference.

## Known differences from Cloudflare

- Only same-worker SQLite Durable Object container classes are represented.
- Image references must already be digest-pinned; Dockerfile/source builds and
  tag-only mutable references are outside the deploy contract.
- The `default` policy uses static instance ceilings. Runtime-selected
  `durable_object` instance sizing is not implemented.
- Rollout policy, placement constraints, SSH access, application names, and
  build variables are not represented and fail closed rather than being
  silently ignored.
- Control-plane rollout of this wrangler/Durable Object form is pending;
  control-plane deploys and `of build --format openflare-artifact` fail
  closed. The implemented live acceptance is the standalone container-enabled
  host path.
- A successful `of check` is packaging evidence only, not evidence that a
  container started.

## Unsupported keys and error shape

Normalization rejects these `[[containers]]` keys with
`OF_CONFIG_UNSUPPORTED_FIELD`:

- `name`
- `image_build_context`
- `image_vars`
- `rollout`
- `constraints`
- `ssh`
- any unknown key

Inside `[containers.images.<name>]`, `dockerfile`, `build_context`, and
`build_vars` fail with the same typed error, as do unknown nested keys.

Shape and bounds errors use `OF_CONFIG_INVALID` with the exact field path, for
example an unknown `scheduling_policy`, `max_instances` above 1024, an unknown
or out-of-bounds `instance_type`, or a non-table `images` value. Errors that
depend on the whole package fail at pack/validation time instead: a tag-only
image, a missing default-policy image, a class that is not a same-worker SQLite
Durable Object, a missing same-worker binding, duplicate container classes, or
legacy host PID-namespace compatibility.

## Examples and tests

- `examples/standalone-container` — minimal digest-pinned nginx worker using
  the configuration shape above.
- `deploy/standalone/e2e-containers.sh` — executable standalone acceptance:
  deploy, container fetch, instance ceiling enforcement, and reaper behavior.
- `of-local/src/project_cfg.rs` — normalization tests for the strict container
  shape and fail-closed build/rollout keys.
- `of-local/src/worker_pkg.rs` — package validation tests for digest pinning,
  same-worker SQLite Durable Object prerequisites, PID-namespace compatibility,
  instance ceilings, and named images.
- `shared/of-project-config-vectors.json` — golden vectors covering the
  normalized container rows and representative unsupported build/rollout keys.
- `of-local/tests/openflare_artifact.rs` and
  `scripts/test/control-plane-cli-e2e.mjs` — fail-closed artifact and
  control-plane deploy regression coverage while control-plane rollout is
  pending.
- `docs/container-agent.md` — agent/render boundary and the detailed runtime
  threat model.

## Changelog

- 2026-12-17: initial user-facing support page for the strict wrangler
  `[[containers]]` packaging subset, including the minimum valid declaration,
  the build/rollout keys that remain unsupported, and the fail-closed
  control-plane deploy/artifact behavior while rollout is pending.
