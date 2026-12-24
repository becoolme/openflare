# Container agent Docker API surface inventory

Status: M1 complete locally; M2 render, signed version wiring, per-tenant provisioning, standalone strict deploys, and digest-pinned end-to-end validation are implemented. Production runsc/network isolation, image build/pinning supply chain, sizing/quotas/metering, and control-plane rollout remain pending.

Source of truth: the pinned workerd fork `vrt-20261125-31ed629`
(upstream workerd `1.20261123.1` plus the fork's of patches), especially
`src/workerd/server/docker-api.capnp`, `src/workerd/server/container-client.c++`,
`src/workerd/server/container-client.h`, and
`src/workerd/server/factory/worker-factory-actor.c++`.

This document is the compatibility contract for `of-container-agent`. It lists
every Docker daemon endpoint the pinned workerd client can call, what the client
expects from it, whether the operation is idempotent, and where the agent must
authenticate, rewrite, or reject the request in a multi-tenant deployment.

## 1. Boundary and trust model

workerd's `containerEngine.localDocker` client speaks unversioned Docker HTTP
endpoints over `socketPath`. There is no API version negotiation, authentication
header, TLS, or tenant identity field in the Docker request itself. Requests use
paths such as `/containers/create`, not `/v1.xx/containers/create`.

Therefore the agent's trust boundary cannot be the Docker payload:

- Identity must come from a per-tenant unix socket, unix peer credentials, or an
  authenticated handshake established before the first Docker request.
- The fixed container names and the `dev.workerd.session` label are useful
  metadata for adoption and cleanup, but they are not proof of identity.
- Docker API input is platform-generated, not direct tenant input. Some fields
  are still tenant-influenced (image reference, command, environment, exec
  command, labels at the workerd RPC layer), so the agent must validate them as
  untrusted input.
- The agent is not a general Docker daemon. It only has to preserve the wire
  behavior enumerated here. Any other Docker endpoint should fail closed.

The upstream local-docker topology is a pair of containers per Durable Object
container instance:

1. an infrastructure sidecar named `<containerName>-proxy`, using the
   configured egress interceptor image; and
2. the application container named `<containerName>`, with
   `HostConfig.NetworkMode = "container:<sidecarName>"` so it shares the
   sidecar's network namespace.

`containerName` is derived in workerd as
`workerd-[<sessionId>-]<uniqueKey>-<actorId>` and then URI-component-encoded
once by `ContainerClient` before being used in Docker name query parameters and
path segments. As part of HTTP request parsing the agent must percent-decode
exactly once and use the decoded byte string as the object key; mixing raw-wire
and decoded forms would create aliasing and cross-object authorization bugs.

## 2. High-level operation sequences

This table maps workerd container operations to the Docker-side sequence. It is
the useful mental model for implementing a transparent proxy before adding
policy.

| workerd operation | Docker-side sequence |
| --- | --- |
| `status()` / adoption after workerd restart | inspect app -> if running, inspect sidecar -> start local egress listener -> `PUT /egress` with only the listener port -> `GET /ca` |
| cold `start()` | optional snapshot/image checks -> inspect bridge network -> delete old sidecar -> create sidecar -> start sidecar -> inspect sidecar -> `PUT /egress` retry loop -> `GET /ca` -> refresh `PUT /egress` -> create app -> optional CA injection through archive write -> start app |
| `start()` with directory snapshots | inspect each source snapshot volume -> create clone volume -> create/start/wait/delete copy-helper container -> mount clone volume into app create request |
| `monitor()` | long-poll `POST /containers/<name>/wait`; expect a JSON `StatusCode` |
| `destroy()` | force-delete app container and wait for removal if needed; delete clone volumes; keep sidecar warm for reuse |
| `ContainerClient` destruction / shutdown | remove app -> delete clone volumes -> remove sidecar; all best effort and cancellation-aware |
| `signal(signo)` | `POST /containers/<name>/kill?signal=<name>`; 409 is accepted as already stopped |
| `exec()` | create exec -> start exec with TCP upgrade -> poll exec inspect for pid/exit state; process kill uses a detached helper exec inside the same container |
| `resize()` | `POST /exec/<id>/resize?h=<rows>&w=<cols>` |
| `snapshotDirectory()` | read directory tar from app -> create snapshot volume -> create temp volume container -> write tar into it -> delete temp container |
| `snapshotContainer()` | `POST /commit` -> inspect resulting image size; delete image only if the operation fails before success is returned |
| `setEgressHttp/Https/Tcp()` | local workerd mapping update plus sidecar `PUT /egress`; HTTPS may also inject the sidecar CA into the app filesystem |
| `setInactivityTimeout()` | no immediate Docker API call; it only retains the `ContainerClient` for the requested duration, so any later container deletion is an indirect client-lifetime side effect rather than a wire-visible timeout directive |
| `setLabels()` | no Docker API call; labels are held in workerd memory only |
| `getTcpPort()` | no Docker API call; it uses the sidecar ingress host port learned by inspection |
| `listenTcp()` | unimplemented in the Docker backend |

A transparent proxy that wants byte-for-byte M0 compatibility must preserve the
ordering-visible state transitions and status codes, not just implement isolated
endpoints. For example, sidecar startup is not complete until the sidecar
inspection exposes a host port and `PUT /egress` succeeds.

## 3. Docker endpoint inventory

JSON bodies are produced with Cap'n Proto's `JsonCodec` in its default
`NON_NULL` mode. Primitive scalar fields are therefore serialized even when
they equal their schema default, while pointer-like fields (text, lists,
structs, and raw JSON values) appear only after the client initializes them.
Consequently the wire body can contain default-valued keys not listed below
(for example false booleans, zero resource fields, or `StopTimeout: 10`).
Those defaults are codec noise, not independent tenant intent; policy decisions
should key on the semantically initialized fields described for each endpoint.
JSON member names are the Docker-style names assigned with `$Json.name` in
`docker-api.capnp`.

Legend for the injection column:

- **auth**: authorize the object against the authenticated tenant/session scope.
- **rewrite**: the agent may alter the request before forwarding or may
  synthesize a compatible response.
- **reject**: fail closed for input outside the enumerated workerd-generated
  shape.

### 3.1 Networks

#### `GET /networks/bridge`

- **Semantics**: inspect Docker's default bridge. workerd parses
  `IPAM.Config[0].Gateway` and `.Subnet` to choose the egress listener address
  and to pass `--docker-gateway-cidr` to the sidecar. It scans all IPAM entries
  for a subnet containing `:` to infer daemon IPv6 support.
- **Expected response**: 200 with `IPAM.Config[]`; non-200 fails bridge lookup,
  while IPv6 detection degrades to `false`.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth + rewrite**. Do not leak real host topology into
  tenant-visible behavior. The returned gateway/subnet must be consistent with
  the sidecar network implementation, even if the agent synthesizes a logical
  per-tenant bridge instead of using Docker's `bridge` network.

### 3.2 Container lifecycle

#### `POST /containers/create?name=<name>` - application container

- **Semantics**: create the application container. The body is a Docker
  `ContainerCreateRequest` with:
  - `Image` set to the effective image after workerd's built-in alias rewrite;
  - `Labels` containing only `dev.workerd.session` when a session is configured;
  - `Cmd` populated from the workerd RPC `entrypoint` parameter (despite the
    field name, the client writes it to Docker `Cmd`);
  - `Env` containing tenant-selected entries plus workerd's default
    `CLOUDFLARE_*` placeholder variables;
  - `HostConfig.RestartPolicy.Name = "on-failure"`;
  - `HostConfig.NetworkMode = "container:<sidecarName>"`;
  - optional `HostConfig.PidMode = "host"` when the
    `containers_pid_namespace` compatibility flag is not enabled;
  - optional snapshot clone mounts (`Type="volume"`, `NoCopy=true`); and
  - optional configured privileges in `CapAdd`, `Devices`, and `SecurityOpt`.
- **Expected status**: 201. 404 means the image is missing. On 409 workerd
  force-deletes the conflicting app container and retries creation up to three
  times before surfacing `Container already exists`.
- **Idempotency**: not idempotent. Name collision is a conflict, and workerd's
  retry loop is a compensating action rather than a safe replay.
- **Agent injection**: **auth + rewrite + reject**. This is the primary policy
  point: enforce object ownership, image digest policy, runtime class, resource
  limits, private PID namespace, network policy, snapshot mount ownership, and
  sidecar pairing. Reject tenant-controlled privileged host access. The upstream
  privileges fields (`CapAdd`, `Devices`, `SecurityOpt`) and `PidMode="host"`
  must never survive as tenant-controllable input.

#### `POST /containers/create?name=<name>-proxy` - network sidecar

- **Semantics**: create the egress/network sidecar. workerd sets the interceptor
  image, fixed command flags (`--http-egress-port`, `--http-ingress-address
  0.0.0.0:39001`, `--docker-gateway-cidr`, `--dns-enabled`, `--tls-intercept`,
  and optionally `--disable-ipv6`), exposes `39001/tcp`, and uses host config
  `PublishAllPorts=true`, `NetworkMode="bridge"`, DNS `1.1.1.1`/`8.8.8.8`,
  `host.docker.internal:host-gateway`, and `CapAdd=["NET_ADMIN"]`.
- **Expected status**: 201; 409 is treated as success because the desired
  sidecar already exists or raced creation.
- **Idempotency**: logically idempotent by fixed name at the workerd layer, but
  the Docker operation itself still returns 409 on replay.
- **Agent injection**: **auth + rewrite**. NET_ADMIN is acceptable only because
  this is agent-controlled infrastructure, never because it appears in a user
  image or tenant input. The agent removes workerd's `PublishAllPorts` and
  replaces it with an explicit `39001/tcp` binding on `127.0.0.1` with an empty
  `HostPort`; Docker therefore allocates an ephemeral loopback-only host port
  whose inspect shape remains exactly what workerd parses. For every other
  container, `PublishAllPorts=true` is rejected like non-empty `PortBindings`
  and any remaining `PublishAllPorts` value is stripped before forwarding, so
  a tenant cannot publish its exposed ports on host interfaces by combining
  top-level `ExposedPorts` with `PublishAllPorts`. The supervisor also
  pre-creates a session-scoped bridge network labelled with the exact workerd
  session and agent ownership. The agent rewrites the sidecar onto that network
  and maps workerd's hard-coded `GET /networks/bridge` probe to it, preserving
  the response shape while giving workerd the scoped network's real gateway and
  subnet for its egress listener and sidecar configuration. This is the first
  production ingress/network boundary, not complete zero-host-port isolation:
  workerd's pinned client still dials a host loopback port, so the long-term
  agent-internal data path remains open.

#### `POST /containers/create` - unnamed helper containers

- **Semantics**: creates short-lived infrastructure helpers used for snapshot
  volume copy or for writing a snapshot tar into a volume. They use the
  interceptor image, session labels, and `HostConfig.Binds` such as
  `<sourceVolume>:/src:ro` plus `<cloneVolume>:/dst`. Snapshot-copy helpers set
  `Entrypoint=["/bin/cp"]` and `Cmd=["-a", "/src/.", "/dst/"]`; tar-write
  helpers bind one volume at `/mnt`. Copy helpers are started and waited on;
  tar-write helpers are never started, yet the client still PUTs the archive
  into that created container. No `name` query parameter is supplied; Docker
  assigns an ID.
- **Expected status**: 201 with `Id` in the response body.
- **Idempotency**: not idempotent; every call creates a new helper. Callers
  compensate with force deletion.
- **Agent injection**: **auth + rewrite + reject**. Helpers are internal control
  operations. Bind mounts must reference only agent-owned volumes; arbitrary
  host paths or tenant-supplied bind specifications are invalid. The agent may
  replace this implementation with an internal copy mechanism only if all
  externally visible statuses and cleanup behavior remain compatible.

#### `GET /containers/<id-or-name>/json`

- **Semantics**: inspect the app or sidecar. For the app, workerd parses
  `State.Status` (`running` and `restarting` both mean alive) and
  `Config.Image`. For the sidecar it additionally parses
  `NetworkSettings.Ports["39001/tcp"][0].HostPort`.
- **Expected status**: 200; 404 means absent and is a normal negative result.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth + rewrite**. Never allow cross-tenant inspection
  by guessing a name or helper ID. Responses may be synthesized, but the exact
  fields above must remain type-correct. If the ingress data path is rewritten,
  the reported host port must still be the port workerd can actually dial.

#### `POST /containers/<id-or-name>/start`

- **Semantics**: start app, sidecar, or copy-helper container. The client sends
  an empty body for named containers and helpers.
- **Expected status**: app: 204 only; 304 becomes the user-visible error
  `Container already started`. Sidecar: 204 or 304. Copy helper: 204.
- **Idempotency**: semantically repeatable but not status-idempotent: Docker
  uses 304 for an already-started object, and the three call sites treat that
  status differently.
- **Agent injection**: **auth + rewrite**. Re-check admission at start time, not
  only at create time: image digest drift, runtime availability, quota, lease
  state, and policy revocation must fail closed. Preserve the distinct status
  behavior because workerd depends on it.

#### `POST /containers/<id-or-name>/stop`

- **Semantics**: defined in `ContainerClient::stopContainer()` but currently not
  called anywhere in the client.
- **Expected status** if used: 204 or 304.
- **Idempotency**: idempotent enough for replay; 304 means already stopped.
- **Agent injection**: **auth**. Implement for completeness, but it is not part
  of the active M0/M1 compatibility path. Agent-initiated reaping may use an
  internal control path instead.

#### `POST /containers/<id-or-name>/kill?signal=<signalName>`

- **Semantics**: signal the app's root process. workerd converts numeric signals
  1-31 to canonical names and maps unknown values to `SIGKILL`; the JS layer
  accepts numbers up to 64.
- **Expected status**: 204; 409 is accepted as a no-op when the container is not
  running.
- **Idempotency**: repeating the same signal is generally safe but not globally
  idempotent because signal delivery can have application-visible effects.
- **Agent injection**: **auth + reject**. Scope strictly to the authenticated
  app's main container. Do not allow this endpoint to target the sidecar,
  helpers, another tenant, or host processes. Signal semantics must not become a
  confused-deputy path for platform shutdown.

#### `DELETE /containers/<id-or-name>?force=true`

- **Semantics**: force-remove app, sidecar, or helper containers. The normal
  `removeContainer()` helper accepts 204 (removed), 404 (already absent), and
  409 (removal already in progress). Temp-helper deletion accepts only 204/404.
- **Follow-up**: after 204/409, normal removal waits with
  `POST /containers/<name>/wait?condition=removed`; 200 or 404 is success.
- **Idempotency**: effectively idempotent because 404 is success, but a
  concurrent create can make replay ordering significant.
- **Agent injection**: **auth + rewrite**. Enforce ownership and lifecycle. The
  agent may cascade implementation resources, but must preserve the visible
  independent app/sidecar deletion behavior. Deleting the app must not imply
  deleting long-lived snapshot volumes.

#### `POST /containers/<id-or-name>/wait`

- **Semantics**: `monitor()` waits for the app container and parses
  `StatusCode` from the response. No explicit `condition` parameter is sent.
- **Variants**: copy helpers use `?condition=not-running`; removal uses
  `?condition=removed`.
- **Expected status**: 200 with `StatusCode`; for removal waits, 404 is also
  accepted. Copy helpers require exit status zero.
- **Idempotency**: read-ish long polling; repeating after completion is safe,
  but concurrent waiters must all observe the same terminal state.
- **Agent injection**: **auth**. This is a long-lived connection: bound the
  number of waiters per tenant, propagate cancellation, and do not let one
  tenant exhaust agent connections. The terminal exit code must be accurate
  because `monitor()` and snapshot copy correctness depend on it.

### 3.3 Container filesystem archive

#### `GET /containers/<name>/archive?path=<path>`

- **Semantics**: read a tar archive from the app container for
  `snapshotDirectory()`. workerd appends `/.` to the directory so tar entries
  are relative to the directory contents rather than wrapped in the directory
  name. The response is binary tar, capped by the client at 1 GiB.
- **Expected status**: 200; 404 maps to the user-facing "directory not found"
  error.
- **Idempotency**: read-only, but not a consistent snapshot unless the agent or
  runtime provides additional filesystem consistency.
- **Agent injection**: **auth + reject**. Validate path encoding and tar size,
  prevent symlink/path escape behavior, and account for disk/network bandwidth.
  Snapshot bytes can contain secrets; access is authorized only for the owning
  tenant's running app container.

#### `PUT /containers/<id-or-name>/archive?path=<path>`

- **Semantics**: write a tar archive into a container filesystem. Two active
  uses exist: injecting the sidecar CA into the app at `/etc` as
  `cloudflare/certs/cloudflare-containers-ca.crt`, and writing snapshot tar
  bytes into a temp helper mounted at `/mnt`. Content-Type is
  `application/x-tar`.
- **Expected status**: 200.
- **Idempotency**: writing identical bytes is often repeatable, but Docker tar
  extraction semantics make this a mutation, not a safe generic replay.
- **Agent injection**: **auth + rewrite + reject**. Accept only the narrow
  workerd-generated control shapes unless a broader API is explicitly designed.
  Validate tar entries for traversal, links, device nodes, ownership, size, and
  overwrite behavior before extraction. Never expose this as arbitrary tenant
  filesystem write outside the owning container.

### 3.4 Exec

#### `POST /containers/<name>/exec`

- **Semantics**: create an exec instance in the running app container. Normal
  execs attach stdin/stdout/stderr, set `Tty` when requested, wrap the user
  command in `/bin/sh -c 'echo $$ > /tmp/.workerd-exec-<token>.pid; exec "$@"'
  sh ...`, and may carry env, working directory, and user. Detached helper execs
  use attach flags false and are used to signal the recorded process PID.
- **Expected status**: 201 with `Id`.
- **Idempotency**: not idempotent; every call creates a new process.
- **Agent injection**: **auth + rewrite + reject**. This is arbitrary command
  execution inside the tenant container. It must never target sidecars/helpers
  or cross tenant boundaries. Enforce concurrency, process, environment length,
  working directory, and user policy. The wrapper PID-file behavior is part of
  compatibility because process kill depends on it.

#### `POST /exec/<id>/start`

- **Semantics**: starts an exec. Interactive execs use `Detach=false` and an
  explicit HTTP upgrade (`Connection: Upgrade`, `Upgrade: tcp`); success is
  exactly 101, after which the same bidirectional stream carries stdin and
  output. When a PTY has explicit initial dimensions, the JSON body carries
  `ConsoleSize` as `[rows, cols]`; a zero dimension means Docker's default.
  Non-TTY output uses Docker's 8-byte multiplexed frames (stream 1 for stdout,
  2 for stderr); PTY output is one raw merged stream. Helper execs use
  `Detach=true`, no upgrade, and expect plain 200.
- **Expected status**: 101 for interactive; 200 for detached helpers.
- **Idempotency**: not idempotent. Starting the same exec twice must remain an
  error consistent with Docker behavior.
- **Agent injection**: **auth + rewrite**. The exec ID must be scoped to the
  owning tenant and container. Preserve half-close behavior, backpressure,
  cancellation, and frame boundaries. Do not buffer unbounded output in the
  agent; stream it or apply an explicit documented limit.

#### `GET /exec/<id>/json`

- **Semantics**: inspect exec state. workerd parses `Running`, `Pid`, and
  `ExitCode` (a non-number `ExitCode` is treated as zero). It polls this after
  stream close because Docker state can lag behind EOF.
- **Expected status**: 200.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth + rewrite**. Return accurate terminal state within
  the client's bounded retry window (20 attempts at 50 ms in the wait path). A
  permanently lagging implementation causes user-visible exec failures.

#### `POST /exec/<id>/resize?h=<rows>&w=<cols>`

- **Semantics**: resize a PTY exec. Rows are `h`, columns are `w`; both are
  non-zero `UInt16` values at the RPC layer.
- **Expected status**: 200 or 201.
- **Idempotency**: setting identical dimensions is harmless, but it is still a
  mutation of terminal state.
- **Agent injection**: **auth + reject**. Validate ownership, PTY mode, and
  dimension bounds. Resize is fire-and-forget from JS, so abuse protection must
  not depend on the client observing errors.

### 3.5 Volumes and snapshots

#### `POST /volumes/create`

- **Semantics**: create snapshot and snapshot-clone volumes. workerd sets `Name`
  and labels `dev.workerd.snapshot-created-at` plus optional
  `dev.workerd.session`. Snapshot volumes use `workerd-snap-<uuid>`; clone
  volumes use `workerd-snap-clone-<uuid>`.
- **Expected status**: 201 for a new volume or 200 for an existing one.
- **Idempotency**: intended to be idempotent by name, but the agent must detect
  same-name/different-owner or different-config collisions rather than blindly
  adopting them.
- **Agent injection**: **auth + rewrite + reject**. Names are predictable and
  must not be a cross-tenant capability. Bind ownership to the authenticated
  tenant independently of labels. Enforce volume count/size quotas and preserve
  the distinction that snapshot volumes outlive sessions while clone volumes do
  not.

#### `GET /volumes/<name>`

- **Semantics**: existence check for a source snapshot volume before restoring a
  directory snapshot. The response body is not parsed.
- **Expected status**: 200; anything else becomes snapshot-not-found/failure.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth**. This is a critical restore authorization point:
  a tenant must not restore another tenant's snapshot by UUID guessing. Return
  the same status class as nonexistence rather than leaking existence through a
  distinct unauthorized response.

#### `GET /volumes?filters=<urlencoded-json>`

- **Semantics**: best-effort stale snapshot volume scan, scheduled at most once
  per workerd process. The encoded filter is shaped like
  `{"name":["workerd-snap-"]}`. The response parser reads `Volumes[].Name` and
  `Volumes[].Labels`, then warns when `dev.workerd.snapshot-created-at` is at
  least 30 days old.
- **Expected status**: 200. Non-200 is ignored by design.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth + rewrite**. Return only volumes in the caller's
  scope. This scan is observability, not a correctness dependency; the agent's
  own inventory and garbage collection must not rely on workerd running it.

#### `DELETE /volumes/<name>`

- **Semantics**: delete clone volumes during destroy/shutdown/failure cleanup
  and delete partially created snapshot volumes after a failed snapshot.
- **Expected status**: 204 or 404. Some best-effort cleanup paths only warn on
  other statuses.
- **Idempotency**: idempotent because 404 is success.
- **Agent injection**: **auth + rewrite**. Enforce ownership and reference
  counts. Deletion must not race an active clone/restore or remove a snapshot
  still referenced by a tenant-visible snapshot handle.

### 3.6 Images and commit

#### `GET /images/<image-ref>/json`

- **Semantics**: three uses: check whether a pinned system alias image exists,
  validate that a full-container snapshot image exists before restore, and read
  `Size` after committing a container snapshot.
- **Expected status**: 200. For the system-image preflight, 404 triggers a pull;
  other statuses fail.
- **Idempotency**: read-only and idempotent.
- **Agent injection**: **auth + rewrite**. Scope snapshot images by tenant. For
  ordinary application images this endpoint is part of supply-chain validation:
  local existence must not imply the image is allowed, and platform policy may
  require immutable digest references.

#### `POST /images/create?fromImage=<image-ref>`

- **Semantics**: pulls a missing built-in system alias image. In the pinned
  client this path applies only to images produced by
  `cloudflare/debian-trixie` alias resolution, not to arbitrary tenant images.
  The client expects 200 and then re-inspects the image; it does not parse the
  pull progress body.
- **Idempotency**: operationally repeatable, but it consumes network and disk.
  Concurrent pulls need singleflight or equivalent deduplication.
- **Agent injection**: **auth + rewrite + reject**. Do not let this become an
  arbitrary internet pull primitive. Restrict refs, registries, digests, size,
  and concurrency. In production the intended source is the platform supply
  chain/cache, not a tenant-selected external registry. The supervisor's
  descriptor-driven preparation path is separate from tenant-invoked Docker
  API calls: it may pull only signed `imageReferences` before exposing the
  tenant socket, currently without registry credentials; it must never accept a
  pull target supplied ad hoc by workerd or tenant code.

#### `POST /commit?container=<name>&pause=true&repo=<image-ref>`

- **Semantics**: commit the running app container as image
  `workerd-container-snap-<uuid>` for `snapshotContainer()`. The empty request
  body is required by the client helper. The response body is not parsed.
- **Expected status**: 201.
- **Idempotency**: not idempotent; each snapshot has a fresh UUID/image ref.
- **Agent injection**: **auth + rewrite**. Snapshots may contain secrets and
  large writable-layer bytes. Enforce ownership, quota, retention, encryption at
  rest if required, and image-store isolation. `pause=true` consistency
  semantics must either be honored or explicitly documented as weaker.

#### `DELETE /images/<image-ref>?noprune=true`

- **Semantics**: cleanup for a committed snapshot image only when the snapshot
  operation fails before returning success. There is no active tenant-visible
  snapshot delete RPC in the pinned client.
- **Expected status**: 200 or 404.
- **Idempotency**: idempotent because 404 is success.
- **Agent injection**: **auth + rewrite**. Use ownership and reference counting.
  Since successful snapshots have no upstream delete path, the agent needs its
  own metadata/GC design rather than treating this endpoint as lifecycle
  management.

## 4. Response-shape minimums

The pinned decoder only consumes the following fields. A compatible agent may
implement a much smaller response model than Docker as long as these exact JSON
names and types are present when semantically required:

| Response | Fields workerd consumes |
| --- | --- |
| container create | `Id` (unnamed helpers); named creates only need status |
| container inspect | `State.Status`, `Config.Image`; for sidecar also `NetworkSettings.Ports["39001/tcp"][0].HostPort` |
| wait | `StatusCode` |
| network inspect | `IPAM.Config[].Gateway`, `IPAM.Config[].Subnet` |
| image inspect | `Size` (only for committed snapshot size; other paths often need only status) |
| exec create | `Id` |
| exec inspect | `Running`, `Pid`, `ExitCode` |
| volume list | `Volumes[].Name`, `Volumes[].Labels` |

All normal JSON response bodies are capped by the client at 16 MiB. Streamed
response headers are capped at 64 KiB. Snapshot tar reads are capped at 1 GiB.
These are client-side caps, not a substitute for agent-side bounds.

## 5. Sidecar companion surface (not Docker API)

`getTcpPort()` and egress do not terminate at the Docker daemon. They depend on
the proxy-everything sidecar's own HTTP surface, reached through the host port
published for sidecar port 39001. A transparent agent has to reproduce or
deliberately replace this companion surface even though it is outside
`docker-api.capnp`.

### `GET http://127.0.0.1:<sidecar-host-port>/ca`

- **Semantics**: fetch the PEM CA certificate used for HTTPS interception.
  workerd expects 200 and stores the body for injection into the app container.
- **Idempotency**: read-only while the sidecar identity is stable.
- **Agent injection**: scope and lifetime must match the owning container pair.
  Returning a shared or incorrect CA breaks TLS interception and can weaken the
  security model; a missing CA must fail closed for HTTPS interception.

### `PUT http://127.0.0.1:<sidecar-host-port>/egress`

- **Semantics**: update sidecar egress configuration. Two bodies occur:
  `{ "port": <egressListenerPort> }` during reconnect/adoption, and the fuller
  `{ "port": ..., "dns": { "allowHostnames": [...] }, "internet": { "enabled":
  bool } }` during startup and egress mapping updates.
- **Expected status**: any 2xx. Startup uses this endpoint as the sidecar ready
  probe, with up to 10 attempts, 200 ms apart, each bounded by 2 s.
- **Idempotency**: intended to be an atomic, idempotent configuration replace;
  workerd relies on a second refresh push being harmless.
- **Agent injection**: this is the egress policy enforcement point. The agent
  must validate scope, atomically replace config, fail closed on partial
  application, and expose enough observability to distinguish sidecar not-ready
  from policy rejection.

### CONNECT ingress through the sidecar

- **Semantics**: `getTcpPort(port)` creates a raw tunnel by connecting to
  `127.0.0.1:<sidecar-host-port>` and issuing HTTP CONNECT for
  `127.0.0.1:<container-port>` with `X-Dst-Addr` set to the same destination.
  Because the app shares the sidecar network namespace, `127.0.0.1` is correct
  for the application listener.
- **Expected status**: 400 means the container is not listening on the port and
  is mapped to a specific JS error; other non-2xx statuses are generic proxy
  failures; 2xx means the tunnel is established.
- **Idempotency**: each CONNECT is a new stream, not an idempotent operation.
- **Agent injection**: this is the data plane. The agent must scope it to the
  owning tenant/container pair, avoid host-port exposure, enforce connection
  limits/timeouts, and preserve streaming and half-close behavior.

## 6. Wire-visible gaps and non-goals

These semantics exist above the Docker client (or in `docker-api.capnp`) but do
not arrive as useful Docker API input. They must be carried by the of control
plane/shim or explicitly designed later; the agent cannot infer them by
inspecting Docker traffic.

1. **Tenant identity and authorization**: not in the payload. `sessionId` is a
   local-dev adoption label, not a tenant credential.
2. **Instance shape**: `StartParams.instance` (named or custom vCPU/memory/disk)
   is accepted by `io/container.capnp`, but the pinned Docker client never reads
   it. Docker `HostConfig` CPU/memory/disk fields therefore carry only
   codec-default zero values, which Docker treats as unset, rather than the
   requested shape.
3. **Hard timeout**: `hardTimeoutMs` is likewise accepted at the RPC layer but
   never implemented by the Docker client.
4. **Inactivity timeout**: `setInactivityTimeout()` performs no Docker call.
   The duration is invisible to the agent. Reaping needs an out-of-band control
   signal or shim heartbeat.
5. **User labels**: start labels and `setLabels()` are stored in workerd memory
   for `inspect()`; they are not Docker labels. The only Docker label normally
   emitted is `dev.workerd.session`.
6. **DO placement lease / migration ownership**: absent from the wire. Lease
   invalidation and migration-triggered destruction must come from of-host or
   the control plane.
7. **`listenTcp()`**: present in the RPC interface but unimplemented in the
   Docker backend.
8. **Container stats/logs**: no Docker stats or logs endpoint is used, so usage
   metering cannot be derived from this surface without an agent-side collector.
9. **Network creation**: `NetworkCreateRequest/Response` exist in
   `docker-api.capnp` but no `/networks/create` call exists in the pinned
   client.
10. **Unused schema types**: `ContainerCommitResponse`, the nested `Command`
    types, `EndpointSettings`, `GraphDriverData`, `MountPoint`, and several
    HostConfig resource/device types are schema-only or not consumed by the
    pinned client. They must not be mistaken for active compatibility surface.

## 7. Multi-tenant policy matrix

| Surface | Upstream local-docker behavior | Required agent behavior |
| --- | --- | --- |
| identity | fixed names + optional session label | authenticate per socket/peer/handshake; names and labels are metadata only |
| image reference | local Docker image ref; only system alias auto-pulls | immutable digest policy, registry allowlist, cache provenance, fail closed on missing/invalid image |
| runtime | Docker default runtime | force the configured isolation runtime; fail closed when unavailable |
| app privileges | config can pass `CapAdd`, `Devices`, `SecurityOpt`; old compat can use host PID namespace | reject tenant-controlled privilege escalation; always private PID namespace; only agent-controlled sidecar may receive NET_ADMIN |
| network | app shares sidecar netns; sidecar uses a session-scoped agent-owned bridge, with 39001 published only on host loopback | host DOCKER-USER forward-path isolation per tenant bridge, with direct cross-tenant negative acceptance; agent-internal ingress or strict zero-host-port exposure and complete egress-policy enforcement remain open |
| mounts | snapshot clone volumes and infra helper binds | only agent-owned volumes; no host path binds; validate ownership and lifecycle |
| resources | only codec-default zero CPU/memory/disk values; no effective shape on the wire | enforce out-of-band instance shape or a strict default clamp; meter actual usage independently |
| archive | broad Docker filesystem read/write primitives | narrow to workerd control shapes, validate tar and enforce size/bandwidth limits |
| exec | arbitrary process in the tenant container | allow only the owning app container, cap concurrency/processes, preserve streaming semantics |
| snapshots | local Docker volumes/images with predictable names | tenant-scoped metadata, quotas, reference counting, restore authorization, explicit retention/GC |
| egress | proxy-everything config pushed by workerd | atomic policy application, deny by default, observable partial failure, no bypass through direct network access |

## 8. M1 implementation consequences

For the M1 transparent-proxy milestone, the proxy must at minimum pass through
or emulate every active endpoint in section 3 and the companion surface in
section 5. Pure byte forwarding is enough only for the single-tenant M0
compatibility proof; it is not a production security boundary.

Before M1 policy injection can be considered correct, the agent needs typed
inventory/state for these object relationships:

- tenant/session -> app container -> sidecar container;
- app container -> exec IDs and active streams;
- snapshot volume -> clone volume -> mounted app container;
- snapshot image -> owning tenant; and
- sidecar ingress endpoint -> owning container pair.

The fixed names and labels help adoption, but the authoritative mapping must be
agent-owned and tenant-scoped. All lifecycle transitions need compare-and-swap
or equivalent serialization because workerd can restart, adopt existing objects,
cancel cleanup, and race a new client with an old deletion.

## 9. M1.3 policy-enforcement implementation

`of-container-agent` keeps M1.2 transparent byte forwarding as the default.
Policy enforcement is explicit (`AgentConfig::policy` / CLI `--enforce-policy`)
because unauthenticated local development and the initial compatibility proof
must remain distinguishable from a hardened deployment.

When enabled, the agent interprets the request head and bounded
`/containers/create` JSON body. Every request target is validated and matched
against an explicit allowlist before any byte reaches upstream. Responses,
upgrade streams, trailing input, and non-create request bodies of allowed
requests remain opaque forwarded bytes. The implementation deliberately does
not become a general HTTP proxy:

- the request target must be origin-form (`/...`): absolute-form targets,
  backslashes, control or non-ASCII bytes, empty segments (`//`), `.`/`..`
  segments, malformed percent escapes, and escapes that decode to `/`, `\`,
  `%`, `.`, or a control/non-ASCII byte are rejected with 400. Routing then
  uses the once-decoded segments, which is exactly what Docker dispatches on;
- only these calls are forwarded, with or without a `/vX.Y` prefix, and
  everything else is answered 403 without contacting Docker:
  `GET /_ping`, `GET /version`, `GET /networks/bridge` (rewritten to the
  tenant network when one is configured), `POST /containers/create?name=<n>`,
  and on a container `<n>`: `GET .../json`, `POST .../start`, `.../stop`,
  `.../kill`, `.../wait`, `PUT .../archive` (CA injection for HTTPS egress),
  and `DELETE /containers/<n>`;
- `<n>` must be a valid Docker object name of this agent's workerd session
  (`workerd-<session>-...`, including its `-proxy` sidecar). The session comes
  from the supervisor (`--policy-session-id` on the standalone CLI); without
  one no container is addressable. Unnamed creates and repeated `name`
  parameters are refused, so every forwarded container call names an object
  the session owns. exec, attach, logs, archive reads, volumes, images,
  networks other than the bridge probe, commit, and all daemon-wide endpoints
  are outside the tenant API;

- fixed-length and chunked create bodies are bounded (default 1 MiB decoded);
- conflicting or duplicate body-framing headers fail closed;
- rewritten creates use `Content-Length`; unchanged creates retain their
  original wire framing byte-for-byte;
- policy rejections return a JSON Docker-style error with status 403 and are
  logged by reason without logging tenant request bodies;
- images are node-local shared state prepared only by the supervisor, so no
  image endpoint (pull/import, load, build, commit, tag, push, delete, prune)
  is on the allowlist;
- malformed or oversized framing fails the connection rather than falling back
  to uninspected forwarding.

The enforced create policy is fail closed:

- `Image` must be an immutable `sha256:<64 lowercase hex>` reference whose
  digest is in the configured exact-match allowlist;
- `HostConfig.Runtime` is always rewritten to the configured runtime. `runsc`
  is the only production runtime; `runc` starts only with an explicit
  `--allow-runc-dev` acknowledgement, and every other runtime fails closed;
- `Privileged`, host/shared namespace modes (`PidMode`, `UsernsMode`,
  `IpcMode`, `UTSMode`, `CgroupnsMode`), host network mode, tenant-controlled
  `CapAdd`, `SecurityOpt`, devices, host port bindings, and host path bind
  mounts are rejected;
- non-empty `HostConfig.MaskedPaths`, `ReadonlyPaths`, `CgroupParent`,
  `DeviceCgroupRules`, and `StorageOpt` are rejected (empty values are
  stripped), and a top-level `NetworkingConfig` is accepted only when absent,
  null, `{}`, or carrying an empty `EndpointsConfig`;
- case-insensitive duplicate JSON keys are rejected because Docker's Go JSON
  decoder does not treat differently-cased keys as distinct safe fields;
- `NetworkMode=container:<target>` is accepted only when `<target>` is the
  paired `<name>-proxy` sidecar implied by the create name;
- tenant-image containers that do not join their paired sidecar namespace
  (an explicit `NetworkMode="bridge"` or an absent `NetworkMode`) are
  rewritten to `NetworkMode="none"`, so a tenant container never sits directly
  on the Docker default bridge; unnamed platform helpers on the default bridge
  are moved to the session's agent-owned network when one is provisioned,
  like the sidecar;
- `NanoCpus` and `Memory` values above the configured clamp are rejected;
  absent/zero values are rewritten to that strict clamp because the pinned
  client cannot distinguish tenant intent from codec-default zero;
- relative/host-pinning CPU controls (`CpuShares`, quotas, periods, and CPU
  sets) are stripped so `NanoCpus` is the single CPU control at this layer.

Sidecar capability rule: workerd's proxy-everything sidecar legitimately needs
`NET_ADMIN`, but request shape alone is not the authorization input. The policy
allows that single capability only when all independent facts match: the object
is the canonical `<name>-proxy` sidecar, the host config has workerd's
bridge/publish-all-ports sidecar shape, and the image digest is explicitly
configured as a platform-owned sidecar digest. A tenant image digest that
mimics the shape is rejected, and a platform sidecar image may not be adopted
as a named application container. (The create policy itself still accepts
unnamed snapshot/copy helper bodies with the platform image without NET_ADMIN,
but the transport no longer forwards unnamed creates.)

This is still not a cryptographic operation identity inside Docker HTTP: the
deployment must ensure tenant code cannot open the per-tenant socket outside
workerd's sandboxed container API. Within that boundary, however, NET_ADMIN is
no longer authorized by shape heuristic alone.

## 10. M1.4 inactivity-reaper implementation

The reaper deliberately does **not** infer tenant activity from ordinary
Docker API traffic. Docker lifecycle calls are control-plane operations: a
workerd restart, adoption probe, image check, or cleanup retry is not tenant
dataplane activity. The truthful production signal is narrower: workerd
automatically opens one long-lived `POST /containers/<app>/wait` monitor RPC
after every container start/adoption, even when tenant code never calls
`monitor()`. While that exact connection is open, a live workerd
`ContainerClient` still owns the container lifecycle. The agent tracks that
ownership connection and refreshes the backstop baseline; when it closes, the
last baseline ages out and the bounded backstop applies. `/wait?condition=removed`
cleanup probes, proxy-sidecar waits, malformed names, and other Docker control
traffic do not count. Ownership is released when the client side of that
monitor connection reaches EOF, independently of whether Docker promptly
cancels or closes the upstream `/wait` response; otherwise a dead workerd could
remain artificially owned forever behind a hung upstream wait. This does not
replace workerd's `setInactivityTimeout` semantics; it only prevents the
resource-hygiene backstop from killing containers that remain under active
workerd management. Signed activity claims remain a separate optional
control-plane channel, not the source of this ownership truth.

When `AgentConfig::reaper` / the CLI reaper flags are enabled, the agent opens
a second private unix socket (`0600`) for shim control traffic:

- `POST /v1/activity` with JSON `{"container":"<canonical-app-name>"}` records
  activity at receipt time. Client-supplied timestamps are not trusted.
- `GET /v1/health` is a local liveness probe.
- Control bodies are small and fixed-length only; chunked framing, malformed
  JSON, `%`/path aliases, and the reserved `-proxy` suffix fail closed.
- The socket is filesystem-protected in M1. This is **not** an authentication
  boundary. M2 signed identity injection must replace same-uid filesystem
  trust before this API is production-authoritative.

Enforcement uses a small internal Docker control client rather than the
transparent tenant path. Container enumeration is filtered and then rechecked
client-side against the exact `dev.workerd.session=<session-id>` label. The
reaper never widens beyond that exact session scope. Control responses are
size-bounded and conflicting response body framing is rejected.

The state machine is fail closed:

1. At agent startup, every already-running session-scoped container group is
   quarantined and stopped before it can receive a new baseline. This is the
   deliberate restart-recovery tradeoff: losing an unknown generation is safer
   than letting untracked containers become immortal.
2. A running group seen after startup receives a baseline at first observation
   unless shim activity already supplied one. Activity refreshes that baseline.
3. When the baseline age reaches the configured timeout, the reaper stops the
   app and its paired `<name>-proxy` sidecar. Docker stop uses the container ID
   when available to avoid name-reuse races and uses the configured SIGTERM
   grace before Docker's SIGKILL behavior.
4. Stop failures are logged and retried on later sweeps; they are not treated
   as success. Docker list failures keep the reaper retrying instead of
   silently disabling enforcement.
5. Activity is merged again after each Docker list round trip, immediately
   before expiry decisions, reducing false positives from control-plane latency.
6. Activity baselines for absent groups are retained only as a short
   pre-creation buffer and evicted after the timeout, preventing object-name
   churn from becoming unbounded memory growth.

CLI shape:

```text
--reaper-session-id <exact-session-id>
--reaper-control-socket <path>
--reaper-inactivity-timeout-ms <n>   # default 300000
--reaper-sweep-interval-ms <n>       # default 5000
--reaper-stop-grace-seconds <n>      # default 10
```

Transitional limitations that must be resolved in later milestones:

- M1 scopes one exact workerd session per agent. Production rollout needs the
  control plane to assign/manage those scopes rather than relying on ad hoc
  local development sessions.
- Pairing currently uses workerd's `<app>` / `<app>-proxy` naming invariant.
  This is a compatibility heuristic, not authenticated object identity.
- Canonical activity names containing characters outside the conservative
  object-name alphabet cannot yet be refreshed by the shim. They still time
  out rather than becoming immortal; M2 must define the canonical escaping or
  use agent-issued opaque object IDs.
- As documented in the platform design, the first implementation approximates
  DO inactivity by the last facade/container activity report. Exact DO
  hibernation signals require of-host integration.

## 11. M1.5 placement-lease-linked reclamation

Inactivity expiry is not sufficient for migration: when a DO placement lease
moves to another cell, the old cell must destroy the container pair even if
tenant traffic recently kept it active. The agent therefore supports a second,
independent enforcement path scoped by the same exact workerd session label.

The implementation reads the of-host placement object-store key surface
(`do/<uniqueKey>/placement`) read-only through the shared typed `ObjectStore`
interface. Both the fs backend and S3-compatible backends use the same lease
projection. The watcher never writes or consensus-mutates a lease. A container
group is allowed only when all of the following hold:

- the app container name matches `workerd-<session>-<uniqueKey>-<actorId>`;
- `<uniqueKey>` is matched against the known lease-key set by longest prefix,
  because uniqueKey may itself contain hyphens;
- `<actorId>` is exactly 64 hexadecimal characters;
- the placement record holder equals the configured local holder identity;
- the lease is still within `expires_at_ms + clock_skew_margin`.

Missing records, foreign holders, expired leases, and malformed mappings all
fail closed: the running session-scoped container group is stopped. This is
deliberately conservative; an unverifiable lease is not evidence of ownership.

A stop needs positive, complete evidence, so the lease view is built once per
reaper pass before anything is stopped. The watcher enumerates lease classes
with a delimiter listing of `do/` (one entry per class, independent of how many
snapshot or WAL objects each class holds), paging through continuation tokens
until the listing is complete, and then reads each `do/<uniqueKey>/placement`.
A listing that cannot be completed within its item bound, an object-store list
or read failure, an invalid placement record, or a lease view that does not
finish within 30 seconds makes the reaper skip the whole pass: nothing is
stopped (including inactivity stops), a warning with a running
`skipped_passes` count is logged, and the next pass retries. A partial view is
never treated as "no lease".

The watcher uses JavaScript/workerd URI-component encoding when comparing class
keys with Docker object names. Stop enforcement reuses the reaper's ID-based
Docker stop path, so both app and paired sidecar are stopped and failures are
retried observably.

CLI shape:

```text
--lease-store-fs-root <path>       # fs backend, or use the s3 flags below
--lease-store-s3-endpoint <url>    # S3 endpoint (https, loopback, or k8s service http)
--lease-store-s3-region <region>
--lease-store-s3-bucket <bucket>
--lease-store-s3-access-key-file <path>   # owner-only 0600 credential file
--lease-store-s3-secret-key-file <path>   # owner-only 0600 credential file
--lease-store-s3-timeout-ms <n>           # default 5000
--lease-store-s3-retries <n>              # default 2
--lease-store-s3-prefix <prefix>          # optional shared-bucket prefix
--lease-holder-id <id>             # static identity, tests/dev only
--lease-holder-id-file <path>      # production dynamic identity file
--lease-clock-skew-margin-ms <n>   # default 5000
```

Exactly one holder source is required. Production uses the file form because
of-host mints a process-generation-unique holder (`cell:host:pid:nanos`) on
every startup. of-host writes that current value to
`<containerAgentDescriptorDir>/lease-holder` with owner-only `0600` permissions;
the agent re-reads and revalidates it on every sweep, so a host restart cannot
leave the agent pinned to a dead holder generation. A missing, loose, or
malformed holder file is indistinguishable from unverifiable placement state and
fails closed.

Lease reclamation is independent of the authenticated inactivity control plane:
it can run without a control socket or activity secret, and in that lease-only
mode missing activity reports are not treated as inactivity evidence. When both
planes are configured they remain separate enforcement paths; lease loss stops a
group even if it was recently active.

Exactly one backend (`--lease-store-fs-root` or the complete `--lease-store-s3-*`
set) may be configured. S3 endpoints use the same endpoint policy as of-host:
HTTPS, loopback HTTP for development, or an in-cluster Service HTTP endpoint;
credentials are loaded only from owner-only `0600` files. The deployment should
issue credentials whose bucket policy is read-only for the agent even though the
agent implementation itself never writes. Production k8s projection is
implemented by the openflare `containers-lease-projection` opt-in component:
endpoint/region/bucket are overlay-injected literals pinned equal to the host's
`[placement].s3` values by `of-k8s-check`, and the read-only credential files
are copied out of the operator-managed `of-lease-store` Secret by a root init
container into the shared emptyDir as uid 10001 `0600` regular files (direct
secret projections are always root-owned and can never satisfy the owner-only
check). The standalone overlay continues to use the fs backend.

## M2.2 render topology

`compute.desired` now carries version-scoped `workers[].containers` only as
runtime-ready typed data: one entry per SQLite Durable Object class, an explicit
`schedulingPolicy`, immutable digest-pinned image references, and — for the
`default` scheduling policy — explicit instance resource and `maxInstances`
concurrency ceilings. Dockerfile paths, mutable tags, rollout policy, and Docker
privileges are not representable on this wire. Privileges are deliberately absent rather than
validated: the renderer emits the platform constant empty
`privileges = (capabilities = [], devices = [], securityOpt = [])` into every
container-enabled namespace, so tenant input can never widen Docker HostConfig.

`of-config` renders `containerEngine.localDocker` only for workers declaring
containers. The socket is the per-tenant `of-container-agent` unix socket, never
the host Docker socket; the egress interceptor image must be digest-pinned; and
`sessionId` is `session_id_for_tenant(tenantId)`, shared by renderer and reaper.
`of-host` derives both the socket (`<containerAgentDir>/<seg(tenant)>.sock`) and
session per tenant. A tenant declaring containers with missing or partial runtime
configuration fails closed before a generation is written.

Default-policy `maxInstances` admission is enforced at the application
`/containers/create` boundary before the request reaches upstream Docker. A
quota denial is deliberately reported as HTTP 429, not Docker's 409: the pinned
workerd client treats create 409 as a same-name conflict, force-deletes that
container, and retries, while quota denial must be non-destructive and fail
closed. Legitimate Docker-generated 409 name conflicts still pass through
unchanged and keep workerd's existing conflict-compensation semantics. The
standalone live acceptance captures the original application container id before
triggering quota denial and requires that exact instance to remain running,
rather than inferring non-destruction merely from the surviving container count.

Current boundary: render/control-plane wiring now includes the of-host writer
for per-tenant descriptors and activity secrets (below), and standalone
`of deploy`/`of check` parse wrangler/native `[[containers]]` into the same
signed-wire shape. That deploy path is deliberately narrow: only same-worker
SQLite Durable Object classes with a same-worker binding, immutable
digest-pinned registry references, `default` image/static-instance/max-instance
declarations, and `durable_object` named-image declarations are accepted.
Dockerfile sources, mutable tags, application names, rollout/constraints/SSH,
runtime-selected durable-object instances, and unknown fields fail closed. of-host still does
not spawn the supervisor itself, truthful activity reporting is still pending,
and the image build/pinning supply chain is a later M2/M4 item, so this is a
deploy-producer slice rather than a completed end-to-end containers feature.

## M2.3 authenticated activity claims

The reaper control socket no longer treats filesystem reachability as proof of
infrastructure identity. `POST /v1/activity` requires exactly one
`X-Of-Activity-Sha256` header containing lowercase-hex HMAC-SHA256 over the
exact bounded request body. The body is a typed schema-v1 claim with
`tenantId`, `workerId`, `className`, `uniqueKey`, `actorId`, `container`, and
`expiresAtUnixMs`.

Verification order is deliberate: signature first, JSON second, typed identity
third. The tenant must exactly match the per-tenant agent configuration; the
container must canonicalize to
`workerd-<session>-<uniqueKey>-<actorId>`; proxy-suffixed and encoded-alias
object identities fail closed. Claim expiry is bounded to 30 seconds in the
future, so a captured claim cannot indefinitely refresh activity. Expiry is a
replay bound only — receipt time at the agent remains the sole last-active
timestamp.

The HMAC secret is loaded with the shared `of_securefs::load_service_secret`
rules: regular file, owner-only `0600`, correct owner, bounded size, printable
non-space ASCII, minimum 32 bytes, no known placeholder or repeated-byte key.
CLI wiring requires `--control-tenant-id` and `--control-auth-secret-file`
together with the reaper socket/session flags; partial configuration fails
startup. Secret rotation is applied by restarting the affected tenant agent;
the dynamic supervisor detects content changes and performs that restart.

Remaining boundary: this commits the verifier/protocol side. Production use of
the activity channel, secret rotation orchestration, and supervisor deployment
are still pending. The sidecar NET_ADMIN rule is now bound to platform image
digests rather than shape alone.

## Dynamic per-tenant provisioning

`of-container-agent-supervisor` is the node-local lifecycle owner for tenant
agents. It polls a host-owned descriptor directory and starts one independent
agent runtime per tenant. The descriptor is deliberately small and typed:

```json
{
  "schema": "of-container-tenant/v5",
  "tenantId": "tenant:alpha",
  "imageDigests": ["sha256:<64 lowercase hex>"],
  "imageReferences": {
    "sha256:<64 lowercase hex>": "registry.example/app@sha256:<64 lowercase hex>"
  },
  "imageCredentials": {
    "sha256:<64 lowercase hex>": "platform-registry"
  },
  "imageResources": {},
  "containerQuotas": {},
  "reaper": true
}
```

The file name must be `<segment_encode(tenantId)>.json`, must be a regular
owner-only `0600` file, and must be owned by the supervisor runtime user. The
supervisor derives all security-sensitive paths itself:

- workerd-facing Docker API socket: `<socketDir>/<seg(tenant)>.sock`
- control socket: `<controlSocketDir>/<seg(tenant)>.sock`
- HMAC secret: `<secretDir>/<seg(tenant)>`
- workerd session: `of_config::session_id_for_tenant(tenantId)`

Descriptors therefore cannot choose arbitrary paths, sessions, secrets,
runtimes, privileges, or resource limits. `imageDigests` is the signed desired
state's authorization input to the Docker create boundary: tenant-controlled
`start({image})` values may resolve only to those exact immutable digests, plus
explicit platform digests such as the egress interceptor. This list is required
because workerd accepts arbitrary image strings under the `durable_object`
scheduling policy. `imageReferences` must exactly cover `imageDigests` and map
each digest to the signed immutable repository reference; it carries no registry
credential material. It is the image-preparation input because a bare digest does
not identify which registry/repository can serve the manifest. Multiple signed
uses of one digest are allowed only through the exact same reference; different
repositories for the same digest are ambiguous registry/credential authority
and fail closed.

Optional `imageCredentials` is a digest → `credentialRef` authorization map,
not a secret store. Keys must be authorized `imageDigests`; values are bounded
opaque references resolved only by the supervisor in a dedicated owner-only
registry credential directory (`--registry-credential-dir`). Each credential
file is typed `of-container-registry-credential/v1` JSON (`registry`,
`username`, `password`), regular owner-only `0600`, at most 4 KiB, and its
`registry` must exactly match the Docker-normalized registry identity of the
authorized image reference. The supervisor converts it in memory to Docker's
`X-Registry-Auth` (base64url-encoded auth JSON whose `serveraddress` is the
protocol-less normalized registry host) only for the upstream preparation pull
of that exact digest. Authenticated pull error details are redacted because
registry-controlled responses may echo request material. The auth value is
never written into the descriptor, tenant config, workerd environment, logs,
or the tenant-facing Docker proxy. Credential content hashes join the runtime
fingerprint, so rotation restarts/retries preparation while raw credential
bytes do not. Absent files, loose permissions, schema/registry mismatch, or a
descriptor reference without a configured credential directory fail closed.
On one node, all tenants using the same immutable reference must use the same
credential authority (or all use none); mixed anonymous/credentialed or
different credentialRef uses fail closed because the shared image store and
singleflight cannot distinguish them. cell-controller materializes the
control plane's host-only `containerRegistry` render-inputs projection into
`container-registry-credentials.json` (0600, atomic, separate from the
isolate-facing render-inputs file), preserving `tenantId`, `repositoryPrefix`
and `credentialRevision` as distribution metadata. `tenantId` is the owning
tenant, not a hint: of-host authorizes a signed credential reference only for
that tenant, and the standalone runner keys its lookup by tenant plus
credentialRef. cell-controller does not redistribute an entry without ownership
evidence, and consumers treat such an entry in a pre-existing artifact as
unusable rather than cell-global. of-host re-reads that artifact on every
reconcile, requires the artifact registry plus `/`-terminated repository
prefix to cover each signed reference, writes only the narrow runtime schema
into the supervisor's dedicated credential directory, emits descriptor
`imageCredentials` solely from signed provenance, and prunes stale
credentialRef files only after descriptor reconciliation succeeds. Missing,
malformed, wrongly owned, out-of-scope, or unsigned credential use rejects
provisioning for that tenant only: its existing descriptor, secret, and runtime
credential files are retained, so the container agent keeps the previously
provisioned image, while every other tenant still adopts the new snapshot. The
refused tenant's workers still converge to the new snapshot; if they depend on
a container change from that snapshot, that tenant's containers stay on the old
descriptor (fail-closed, scoped to that tenant) until a valid declaration is
published. Host-local failures such as an unwritable descriptor directory still
block the whole reconcile.

`deploy/standalone/e2e-private-registry-pull.sh` is the live preparation
acceptance for this contract. It uses a digest-pinned local registry with
htpasswd auth, a wrong-credential negative phase, rotation without descriptor
change, a second-valid-credential rekey of the healthy tenant agent, exact
private `RepoDigest` evidence before and after that rotation, and log redaction
assertions. That acceptance intentionally injects only the supervisor-facing
runtime credential and v5 descriptor; it proves the live Docker/registry
boundary but does not replace end-to-end control-plane → of-host artifact
acceptance.

Before binding the workerd-facing socket, each tenant agent task prepares every
distinct signed `imageReferences` value through the upstream Docker daemon:
inspect first, pull only on a miss, then inspect again. Pulls use exact
immutable references, `quiet=1`, a per-image total timeout, node-local
per-reference singleflight, and a bounded node-wide concurrency semaphore.
Local presence requires the same digest and Docker-normalized
registry/repository identity in `RepoDigests`; an image ID, tag hit, or a
same-digest image from a different repository is not evidence. Docker Hub
shorthand is normalized only for identity comparison (`nginx`,
`library/nginx`, and `docker.io/library/nginx` are equivalent); the original
signed reference remains the pull input. Pull failure or missing post-pull
proof terminates the tenant task before socket exposure, and the existing
scan-cadence crash restart retries while the descriptor remains current.
Preparation can use the explicitly authorized brokered credential described
above; otherwise it remains an anonymous public-registry pull. Control-plane
credential distribution, control-plane readiness feedback, image-size/disk
accounting, and platform-cache air-gap support remain open.

Provisioning is fail closed. Malformed descriptors, descriptor/file-name
mismatch, invalid digest shape, capacity overflow, invalid or missing control
secrets, and tenants without a registered isolation uid remove or refuse the affected tenant
instead of keeping a stale authority boundary. Descriptor digest changes and
control-secret content rotation rekey the tenant agent. Descriptor removal
stops it, removes both sockets, and stops the tenant session's running
containers (best-effort, scoped by the exact session label re-checked
client-side) so a revoked tenant keeps no unattended workload after its
agent and reaper are gone. The same session stop runs when a tenant agent
fails to start or restart, because then no agent owns the session either; a
successful rekey instead hands the session to the new agent's reaper.
Tenant tasks that exit are restarted on the
bounded scan cadence; a hung shutdown is aborted after the configured grace.

When of-host per-tenant uid isolation is enabled, the supervisor must be
configured with the same uid base/span and the same uid registry file
(`--isolation-uid-registry`, of-host's `isolation.uidRegistry`). of-host
allocates every tenant's uid into that registry before launching it; the
supervisor only reads it and does not provision a tenant that holds no uid
yet. The workerd-facing socket root is `0711` (traversable but not listable),
and each socket is chowned to exactly that tenant's registered uid/gid while
remaining mode `0600`. Control sockets and
secret/descriptor directories stay owner-only. The current contract therefore
requires the descriptor writer, secret writer, control reporter, and supervisor
to share the runtime user or an explicitly provisioned equivalent; cross-user
secret distribution is not yet implemented.

of-host is the writer side of this contract. On every verified, assignment-
filtered snapshot convergence it extracts the tenant digest union and signed
credential provenance from `workers[].containers` declarations, writes the
tenant descriptor, and generates
any missing per-tenant activity HMAC secret as 32 bytes of `/dev/urandom`
entropy encoded as 64 lowercase hex characters in an owner-only `0600` file.
Existing secrets are revalidated with the shared service-secret rules and never
silently overwritten. Provisioning failure blocks snapshot adoption before
rendering, because a container-enabled worker must never start without its
enforcement authority.

Removal is deliberately not immediate. A descriptor/secret that leaves the
signed desired set is first marked stale and removed only after the host's
workerd drain budget (`drainTimeoutMs + waitUntilGraceMs + killGraceMs + 5s`).
This keeps the agent reachable while workerd generations drain and issue their
own container cleanup; immediate removal would strand containers precisely when
workerd was still responsible for deleting them. Reappearance in the signed set
cancels retirement.

The host now emits `"reaper": true`. This enables the bounded inactivity
backstop because the agent has a truthful ownership signal: workerd's automatic
long-lived monitor wait connection. The backstop still does not implement CF
inactivity semantics and does not treat container process activity, ordinary
Docker control traffic, or absent activity claims as tenant activity. Lease-linked
reclamation remains an independent enforcement path when the supervisor is
configured with `--lease-store-fs-root` and `--lease-holder-id-file
<descriptorDir>/lease-holder`. Secret files are still provisioned for the
signed control channel, but the ownership backstop does not depend on a production
activity reporter. Secret rotation remains the content-rekey mechanism: replacing
a valid secret restarts that tenant agent, and because restart recovery is
fail-closed that restart can stop the tenant's existing container generation.

of-host does not spawn `of-container-agent-supervisor`; deployment must run
it as a co-located platform component with the same runtime user and the three
dedicated directories. Credential-capable deployments additionally configure
of-host `containerRegistryCredentialsFile` +
`containerAgentRegistryCredentialDir` and pass the same runtime directory to
supervisor `--registry-credential-dir`; the cell ACK sub-bit
`containerRegistryCredentials` remains a separate operator opt-in and must not
be enabled before that wiring exists. For fs placement backends the deployment should pass the
same placement root to `--lease-store-fs-root` and the descriptor-dir holder
file to `--lease-holder-id-file`. For S3 placement backends it should project
the endpoint/bucket/region/prefix and read-only credential files through the
`--lease-store-s3-*` flags instead. Control-plane rollout for that projection
remains open.

The standalone compose overlay `deploy/standalone/docker-compose.containers.yml`
is the reference development wiring. `of init --enable-containers` renders the
three directories and digest-pinned interceptor image into `of-host.toml`; only
the supervisor service mounts the real `/var/run/docker.sock`, while of-host
and workerd see only derived per-tenant sockets. Because the overlay uses host
networking, the ingress and the three unauthenticated metrics listeners bind
loopback by default (`OF_BIND` and `OF_METRICS_BIND` opt in to broader binds);
the optional monitoring profile needs such an explicit metrics bind and a
host-facing scrape target because its bridge containers cannot reach host
loopback. The overlay requires `OF_DOCKER_SOCKET_GID` to be the gid that can
access `/var/run/docker.sock` inside the agent container and fails fast when it
is unset; `up.sh` and the containers e2e scripts derive it from the socket
(`stat -Lc %g` on Linux; `0` on Docker Desktop/Orbstack, where the mounted
socket is root:root). The overlay defaults to `runc` because local Docker
Desktop/Orbstack lacks runsc; that is an explicit development
exception guarded by `--allow-runc-dev`, not the production isolation posture. Secret rotation remains the
already implemented content-rekey mechanism: replacing a valid secret file causes
the supervisor to restart that tenant agent. No independent control-plane
rotation trigger exists yet.


Production runtime packaging is now explicit. `deploy/docker/Dockerfile.container-runtime`
builds the pod-local Docker API daemon image: pinned dockerd base, pinned gVisor
`runsc` plus the complete `gvisor-bin/` tree, and a daemon config that registers
`runsc` with `--network=host`. `deploy/docker/Dockerfile.container-agent` builds
the non-root image for `of-container-agent-supervisor` and the standalone
`of-container-runner` (iptables-nft and nft carry a `cap_net_admin` file
capability, effective only when the runtime grants `NET_ADMIN`). The runtime image is a
high-privilege infrastructure container by necessity; the raw Docker API socket
it creates must be visible only to that supervisor container.

The `--network=host` runtime argument has a precise topology meaning here:
Docker first places the tenant application container into the sidecar-owned
network namespace, so runsc uses that enclosing namespace rather than the node
root network namespace. A nested-runtime smoke test of the built image verified
that the tenant process still reports the gVisor kernel while interceptor
netfilter egress enforcement remains effective. With runsc's default netstack,
the same test bypassed the interceptor and reached a public HTTP endpoint.

The platform egress interceptor itself is a narrow runtime exception. The
current `cloudflare/proxy-everything` image manipulates rtnetlink/netfilter and
fails under gVisor (`RTNETLINK answers: Not supported`). Create policy therefore
forces `runsc` for tenant application containers, but keeps exact platform
interceptor digests in the exact workerd sidecar shape on `runc`. A tenant image
that merely mimics the sidecar shape does not receive that exception. This is
not a weakening of tenant kernel isolation: the application container still runs
under runsc; only the trusted platform-owned network interceptor runs on the
host runtime.

Cell capability rollout is deliberately explicit: the cell controller has a
`containers` ACK bit, defaulting false and enabled only after the per-tenant
agent socket runtime triple is provisioned. A false/absent bit makes
control-plane container deploys fail closed instead of rendering an inert
declaration on a host without its data plane.

## Standalone runner image authority

The standalone runner (`of-container-runner`) shares one node-local Docker
image store across tenants. Local presence of an image is therefore never
treated as permission to run it.

Docker does not report which credential pulled a local image, so the runner
keeps `<standalone.dir>/image-authority.json` (owner-only `0600`, atomic). It
maps each image, keyed by its Docker-normalized `registry/repository@digest`
identity so alias spellings share one entry, to the set of credential
authorities whose own registry pull succeeded (`null` = an anonymous pull;
a credentialed pull is recorded as `tenantId/credentialRef`, because a
credentialRef is owned by one tenant and the same name in another tenant is a
different authority).
A container reuses a local copy only when its declared authority (its
`imageCredentialRef`, or anonymous) is already in that set. Otherwise the
runner forces a registry pull with exactly that authority before the first
start, and records it only when the pull succeeds. A tenant that cannot pull
the image itself gets a status error; other tenants' running containers are
not affected.

Within one tenant, declaring the same image under different authorities is
ambiguous and fails closed for that tenant's affected containers, mirroring
the supervisor's per-tenant rule.

A missing state file (a runner upgraded from an older generation) starts empty:
existing containers keep running, and each new instance start re-verifies
access with a fresh pull, so public images keep working. An unreadable or
invalid state file disables image preparation entirely rather than forgetting
recorded authority.

## Changelog
- 2026-12-18: close the mediated container-exec filesystem TOCTOU race. The
  runner now installs one digest-pinned static `of-container-exec-helper`
  through a runner-owned read-only volume before a business container starts.
  Each instance mounts it at an unpredictable root-level `/ofx-<128 bits>`
  directory, so the tenant image cannot pre-create the destination as a
  symlink and the workload cannot replace the mount by renaming an ancestor.
  The runner rejects a helper ELF with an interpreter because a dynamic
  loader or library could otherwise come from the tenant image. `readFile`
  and `listDirectory` invoke exactly that trusted helper once; it opens the
  requested object, validates the canonical path of the open
  descriptor, and reads/lists only that descriptor, so an in-container
  symlink or rename swap cannot substitute a forbidden target after
  validation. Instances without the current helper mount are not used for
  filesystem exec and are replaced through the bounded host-migration rollout.
  Tenant-owned mounts cannot occupy `/run/secrets` or the helper-mount
  prefix. The controller marker is version 2 and requires
  `atomicFilesystemReads`; version-1 runners are never handed filesystem ops.
  `postgresDump` remains available across that runner rollout because it
  uses the same fixed non-filesystem argv in both contract versions.
  Roll out the controller before or together with the runner: a version-1
  controller does not recognize the version-2 marker and defers exec ops
  until they expire rather than executing them. `listDirectory` still emits
  a close `ls -la`-shaped byte stream, but it is generated by the helper
  rather than by any tenant image binary.
- 2026-12-16: tighten the policy proxy to an explicit allowlist. Request
  targets must be canonical origin-form paths (400 otherwise), only the Docker
  calls workerd's container client makes are forwarded, and every
  per-container call and named create must address a container of the
  agent's own workerd session (403 otherwise, without contacting Docker). This
  replaces the network and image-mutation denylist. The create policy also
  rejects non-empty `NetworkingConfig`, `MaskedPaths`, `ReadonlyPaths`,
  `CgroupParent`, `DeviceCgroupRules`, and `StorageOpt`. The standalone CLI
  gains `--policy-session-id`.
- 2026-12-13: scope host-only registry credentials to their owning tenant.
  The distribution artifact carries `tenantId` as ownership evidence, of-host
  authorizes signed image credential use only for that tenant, and the
  standalone runner resolves credentials through the tenant plus credentialRef
  key. Entries without ownership evidence are not redistributed and fail closed
  instead of becoming cell-global capabilities. The runner's image authority
  record is tenant-qualified too, so a same-named credentialRef in another
  tenant must prove registry access itself.
- 2026-12-13: stop a removed tenant's session containers. Descriptor removal
  previously stopped only the tenant agent, leaving its running containers
  executing with no inactivity or lease reaper behind. The supervisor now
  stops the exact session's running containers on removal and when a tenant
  agent fails to start or restart, reusing the label-scoped list/stop the
  firewall quarantine uses.
- 2026-12-12: isolate container provisioning failures per tenant. A tenant
  whose signed image reference or registry credential provenance cannot be
  validated is now reported and skipped by itself; its previously written
  descriptor, secret, and required runtime credential files are retained. Other
  tenants adopt the same snapshot, so one malformed tenant declaration no
  longer blocks the pod-wide control plane. Host-local I/O failures still fail
  the whole reconcile.
- 2026-12-12: reject tenant `PublishAllPorts=true` at container create. The
  default-policy create path now rejects any `PublishAllPorts=true` outside
  the exact platform sidecar shape and platform image digest, and strips any
  remaining `PublishAllPorts` value before forwarding, closing the bypass of
  the host port-binding prohibition via top-level `ExposedPorts`. The exact
  sidecar keeps its stripped `PublishAllPorts` plus explicit loopback-only
  `39001/tcp` binding rewrite.
- 2026-12-12: enforce standalone image credential authority. The runner
  records which registry authorities proved access to each locally present
  image in `image-authority.json` and forces a pull with the requested
  authority before any other authority may use a local copy.
- 2026-12-10: paginate object listings and make placement-lease reaping require
  a complete lease view. `ObjectStore::list_children_complete` pages through S3
  continuation tokens (bounded by an explicit item limit that errors instead of
  truncating). The lease watcher enumerates classes by delimiter listing and
  reads each placement record, and the reaper skips a pass, stopping nothing,
  when the lease view errors, is incomplete, or times out, instead of stopping
  every running group.
- 2026-12-05: add production runtime packaging and narrow the runsc boundary
  after live nested-runtime evidence. `Dockerfile.container-runtime` bundles
  dockerd with a sha512-pinned gVisor release (including `gvisor-bin/`) and
  registers runsc with `--network=host`; the built image smoke test proved a
  runsc tenant container reports the gVisor kernel while the egress interceptor
  still resets direct outbound HTTP. `Dockerfile.container-agent` packages the
  non-root supervisor. The exact platform interceptor sidecar now remains on
  runc because the current interceptor requires rtnetlink operations unsupported
  by gVisor; tenant applications and shape-mimicking tenant images still run
  under runsc.
- 2026-12-05: validate authenticated private-registry preparation in live
  standalone acceptance. The focused supervisor-only harness proves wrong
  credentials fail closed, rotation without a descriptor change rekeys the
  healthy tenant agent through the credential content hash, a second valid
  credential authenticates a fresh pull after exact local evidence is removed,
  and registry passwords stay out of logs.
- 2026-12-05: complete host-only registry credential distribution. of-host
  consumes the cell-controller credential artifact, re-reads it on every
  reconcile for rotation, enforces registry plus namespace-prefix scope against
  signed provenance, emits descriptor `imageCredentials`, synchronizes narrow
  supervisor runtime credential files ahead of descriptor writes, and prunes
  revoked refs only after successful reconciliation. The cell reports
  `containerRegistryCredentials` only through an explicit operator config bit.
- 2026-12-01: close tenant-initiated shared image mutation at the Docker
  proxy. Pull/import (`/images/create`), load, build, commit, tag, push,
  delete, and prune are rejected before upstream on exact decoded endpoint
  classification; read-only image inspection remains available. This prevents
  tenants from bypassing supervisor credential authority, corrupting the shared
  node image store, or using unmeasured image writes as a disk-consumption
  channel. Encoded structural path aliases are decoded once for classification
  while monitor ownership remains exact raw-name authority.
- 2026-12-01: fixed monitor ownership lifetime after live acceptance showed
  orphaned containers surviving abrupt workerd loss. The proxy now drops the
  ownership guard when the workerd/client side of the monitor connection reaches
  EOF instead of waiting for Docker's upstream `/wait` response to finish;
  upstream-half-close behavior still proxies response bytes while they remain
  meaningful. A regression test covers a hung upstream wait.
- 2026-12-01: corrected local quota denial semantics from Docker 409 to HTTP
  429. Docker create 409 is explicitly reserved for workerd's same-name
  conflict compensation (delete/retry); using it for admission failure could
  destroy an existing same-name application container. The 429 response is not
  retried by that path and remains fail closed.
- 2026-12-01: implement cell-controller host-only registry credential
  artifact distribution. The render-inputs payload may carry a top-level
  `containerRegistry` map keyed by bounded credentialRef; cell-controller
  validates the typed credential shape and atomically writes it to
  `container-registry-credentials.json` as owner-only `0600`. The artifact
  preserves `repositoryPrefix`/`credentialRevision` for host-side scoped
  authorization while remaining separate from isolate-facing
  `render-inputs.json`; absent credentials produce an empty map. of-host
  consumption, descriptor `imageCredentials` generation, and supervisor
  wiring remain open.
- 2026-12-01: implement descriptor-driven unauthenticated image preparation.
  Tenant agent tasks now inspect/pull every signed immutable `imageReferences`
  value before binding the workerd-facing socket, verify post-pull local
  presence by digest plus Docker-normalized repository identity, bound each
  pull and node-wide pull concurrency, dedupe same-reference pulls with a
  swept node-local singleflight lock table, and use `quiet=1` streaming pulls
  without buffering progress bodies. The crash-restart path was fixed so a
  failed preparation task can actually restart while its descriptor remains
  current. Private registry credentials, control-plane readiness feedback,
  image-size/disk accounting, and platform-cache air-gap support are still not
  implemented.
- 2026-12-01: implement descriptor schema `of-container-tenant/v5` and the
  agent-local registry credential broker primitive. `imageCredentials` maps an
  authorized digest only to a bounded credentialRef; typed owner-only credential
  files are validated against the image's exact Docker-normalized registry,
  used solely as upstream preparation-pull `X-Registry-Auth`, and fingerprinted
  by content hash for rotation-driven rekeying. Crash restart now preserves
  reaper control secrets instead of consuming them. Control-plane/of-host
  credential distribution, tenant-owned registry credential APIs, and readiness
  feedback remain unimplemented.
- 2026-12-01: implement descriptor schema `of-container-tenant/v4` image
  reference projection. `imageDigests` remains the enforcement key, while the
  new exact `imageReferences` map preserves registry/repository identity needed
  for future authenticated image preparation. Conflicting repositories for one
  digest fail closed; no pull or registry credential brokering is implemented yet.
- 2026-12-01: implement descriptor schema `of-container-tenant/v3` and local
  default-policy `maxInstances` admission. of-host projects quotas by
  server-minted DO `uniqueKey` plus governed image digest; the agent recognizes
  exact `workerd-<session>-<uniqueKey>-<actorId>` app names, excludes `-proxy`
  sidecars, counts only `created/running/restarting/paused`, and serializes
  same-key admission across the Docker create response head. Docker list failure
  or malformed governed identity fails closed. The pinned workerd client opens a
  new Docker connection per API request, so first-request interception covers
  create admission for the current data plane. This is exact only within one
  tenant agent/host; cross-host placement is an approximation domain, not a
  global exact quota.
- 2026-12-01: wired the runtime ACK sub-capability `containerInstanceTypes`.
  It is reported only under the same operator opt-in as `containers`, because
  the signed instance ceiling is meaningful only when the per-tenant agent
  enforcement path is provisioned; false/absent remains fail closed for
  rolling upgrades.
- 2026-12-01: closed the standalone sizing producer gap: wrangler/native
  `instance_type` now resolves through the same named/alias/custom resource
  table as the control-plane deploy path, emits explicit signed `instance`
  ceilings (defaulting to `lite`), rejects out-of-range/non-micro-precision
  custom sizes, and keeps durable-object runtime-selected instances plus
  `max_instances` fail closed.
- 2026-12-01: define descriptor schema `of-container-tenant/v2`. of-host now
  projects signed default-policy instance ceilings as digest-keyed
  `imageResources` (`vcpuMicros`, `memoryMib`, `diskMb`); the agent enforces the
  CPU/memory portion at Docker create. `diskMb` remains declared metering
  intent, not an enforcement claim, because Docker/local overlay filesystems do
  not provide a portable per-container disk quota boundary. If the same digest
  is used by multiple declarations, of-host conservatively projects the
  per-resource maximum; runtime-selected durable-object `start({instance})`
  remains unsupported/fail-closed because the upstream Docker wire does not
  carry it.

- 2026-11-29: recorded the container `enableInternet` trust-boundary finding: workerd's upstream Docker backend stores the tenant-controlled start option in `ContainerClient` and, when no explicit egress mapping matches, `passThroughConnection()` uses the factory/root `kj::Network` to dial the destination directly. That path is not the tenant worker's `globalOutbound`/`of-egress` service-binding path, so host/NP controls can still bound ports and IP ranges but cannot enforce the tenant hostname-level egress policy. The current default remains fail closed only because `enableInternet` defaults false; a tenant can nevertheless pass `enableInternet:true` at runtime. Closing M3.3 therefore requires a pinned workerd fork/runtime boundary that rejects or disables tenant-controlled passthrough (or an equivalent runtime-enforced redirect), plus acceptance that an explicit true start fails closed. Docker-agent rewrites, sidecar configuration, and host firewall rules alone cannot close this gap.
- 2026-11-29: implemented host forward-path tenant network isolation: after proving that cross-bridge traffic is source-NATed and therefore indistinguishable inside the destination netns, the supervisor now reconciles exact owned `DOCKER-USER` DROP rules for each agent-owned bridge (`-o br+` and `-o docker0`), inserts rules before exposing a tenant socket, retries reconciliation every scan, removes owned rules only after the corresponding bridge disappears, and fail-closed quarantines exact session containers plus tenant agents when active firewall reconciliation cannot be verified. The proxy also rejects every Docker network API other than workerd’s exact bridge inspect probe so tenants cannot forge or alter supposedly ownership-labelled bridges. The standalone agent runs in the host network namespace with scoped NET_ADMIN; the runtime image installs iptables and uses a file capability so the non-root agent can reconcile firewall rules without privileged mode or a permissive root fallback. Direct peer-tenant negative connectivity, peer-to-host and host-origin positive controls, and network lifecycle assertions are wired into the standalone e2e. The same acceptance exposed that workerd does not automatically open monitor RPCs, so the example now starts `container.monitor()` explicitly; applications that never monitor do not receive monitor-based reaper protection.
- 2026-11-29: recorded a critical network-isolation negative result: on the current Orbstack Docker development topology, two independently created bridge networks can still reach each other over TCP, and `com.docker.network.bridge.enable_icc=false` did not block that cross-bridge traffic. Session-scoped bridges are therefore a namespace/scoping primitive, not a sufficient cross-tenant firewall boundary; sidecar/netns or host firewall enforcement must be implemented and proven before claiming tenant network isolation.
- 2026-11-29: documented session-scoped tenant bridge provisioning: the supervisor creates a labelled per-session bridge network before starting a tenant agent, the create policy moves workerd sidecars from the default bridge onto that network, and the transport rewrites workerd's exact `/networks/bridge` inspect probe to the scoped network so gateway/subnet-dependent egress setup remains truthful. Same-name networks without exact ownership labels fail closed. Reconcile also scans agent-labelled networks and deletes only exact canonical session-shaped networks that are no longer desired, using immutable Docker network IDs to avoid delete/recreate races; in-use deletes are retried by later scans. Direct cross-tenant reachability acceptance remains open.
- 2026-11-29: documented default container egress fail-closed acceptance: with workerd `enableInternet` at its default false, the standalone e2e proves a host-network public TCP/43 control is reachable while the shared app/sidecar network namespace cannot connect to the same public endpoint on TCP/43 or TCP/80. This validates the current default-deny posture only; `enableInternet:true` passthrough, explicit `setEgress*` mapping supply-chain semantics, and full worker egress-policy composition remain open.
- 2026-11-29: documented loopback-only sidecar ingress rewriting: the create policy now removes workerd `PublishAllPorts` for the platform sidecar shape and substitutes an explicit ephemeral `127.0.0.1` binding for `39001/tcp`, preserving the inspect contract while preventing ingress publication on non-loopback host interfaces. Tenant-supplied non-empty PortBindings remain rejected before rewriting. Per-tenant bridge isolation and a true agent-internal ingress path remain open.
- 2026-11-29: documented the explicit runsc/runc boundary: production accepts only runsc, runc requires `--allow-runc-dev`, other runtime names fail closed, and the standalone overlay carries the development acknowledgement explicitly rather than making runc an accidental default.
- 2026-11-29: documented S3/shared placement lease projection: fs and S3-compatible backends now share the same read-only typed object-store watcher, truncation/malformed-record fail-closed behavior, endpoint/credential validation, CLI backend mutual exclusion, and a mock-S3 wire regression. Control-plane deployment projection and read-only bucket credentials remain operator/control-plane responsibilities.
- 2026-11-29: documented the first clean standalone containers acceptance: digest-pinned nginx deployed through `of deploy`, workerd `startAndWaitForPort`/`getTcpPort(80).fetch` returned the nginx body through the per-tenant agent and egress sidecar, exactly one app+sidecar pair existed in the invocation-isolated session, and the preflight isolated variant was fixed to rewrite the container Docker endpoint without corrupting capnp. The deploy producer now also rejects compatibility configurations that would request the legacy host PID namespace; containers require `containers_pid_namespace` semantics (date `2026-04-01` or explicit enable, without the disable flag).
- 2026-11-29: documented the standalone deploy-preflight container projection fix: the workerd load check now derives the same per-tenant agent socket/session and carries the digest-pinned interceptor image from `of-host.toml`, while partial container runtime wiring fails closed before publish.
- 2026-11-29: documented the standalone strict `[[containers]]` deploy producer: wrangler/native parsing, digest-only images, same-worker SQLite DO/binding validation, rollback-preserving version state, check projection, and explicit fail-closed exclusions for build/sizing/rollout semantics.
- 2026-11-29: documented standalone containers compose wiring: the image carries the supervisor, `of init --enable-containers` renders the host triple/image config, only the supervisor sees the real Docker socket, and lease watching consumes the dynamic holder file; runc is explicitly a local-development exception, with runsc still required for production.
- 2026-11-29: documented decoupled lease/inactivity reclamation: lease-only mode needs no control secret, dynamic of-host holder identities are distributed through `<descriptorDir>/lease-holder` and re-read every sweep, and `reaper=false` now means only the inactivity backstop is disabled while lease enforcement remains independently deployable.
- 2026-11-29: documented platform-digest-bound sidecar NET_ADMIN authorization: tenant digests cannot mimic the sidecar shape, named applications cannot adopt the platform interceptor image, unnamed workerd control helpers remain compatible, and Docker HTTP still requires deployment-level prevention of direct tenant socket access.
- 2026-11-29: documented of-host descriptor/secret generation from verified assigned state, fail-closed snapshot adoption, drain-budgeted deprovisioning, and why platform wiring emits `reaper=false` until truthful activity reporting exists.
- 2026-11-29: documented dynamic per-tenant agent provisioning: typed digest-authorizing descriptors, derived sockets/secrets/session, uid-isolation ownership handoff, digest/secret rekeying, fail-closed deprovisioning, and the remaining of-host descriptor generation boundary.
- 2026-11-29: documented the explicit `containers` cell capability bit: default false, operator-enabled only after per-tenant agent provisioning, so container deploys fail closed on unprovisioned cells.
- 2026-11-29: documented M2.3 authenticated activity claims: exact-body HMAC, typed tenant/worker/class/container identity, canonical container binding, bounded replay expiry, 0600 secret loading, and the remaining shim provisioning boundary.
- 2026-11-29: documented the M2.2 typed render protocol, per-tenant agent socket/session derivation, digest-only image invariant, and platform-owned empty container privileges.
- 2026-11-29: documented M1.5 placement-lease-linked reclamation: read-only
  fs lease watching, longest-prefix uniqueKey/actorId mapping, local holder and
  expiry checks, fail-closed store/mapping behavior, and the remaining
  shared-backend wiring boundary.
- 2026-11-29: documented the M1.4 inactivity reaper: out-of-band shim
  activity control socket, exact session-label enforcement scope, startup
  fail-closed quarantine, app/sidecar pair stop, ID-based stop targeting,
  stop-failure retries, bounded Docker control responses, and transitional
  identity/naming limitations.
- 2026-11-29: documented the M1.3 explicit policy-enforcement layer, including
  bounded create-body inspection, immutable digest allowlist, forced runtime,
  dangerous HostConfig rejection, resource clamps, transparent-mode boundary,
  and the transitional sidecar NET_ADMIN shape heuristic.
- 2026-11-28: initial M1.1 inventory from pinned workerd `vrt-20261125-31ed629`;
  enumerated active Docker endpoints, sidecar companion surface, idempotency,
  response-shape minimums, wire-visible gaps, and multi-tenant injection policy.
