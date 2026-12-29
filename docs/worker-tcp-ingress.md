# Inbound TCP for Workers

A Worker that exports a `connect(socket, env, ctx)` handler can accept raw
TCP connections on a node that opts in. It is off by default: a node with no
TCP ingress port range renders the same workerd config, opens no extra
socket and reports no extra capability.

## Node opt-in

Set the port range on the `of-host` node, either in the config file:

```toml
[tcpIngress]
ports = "20000-20099"
```

or with `OF_TCP_INGRESS_PORTS=20000-20099`. The environment variable takes
precedence over the file. An empty value leaves the file setting alone.

Validation rules:

- `FROM-TO`, both ends included.
- Both ends must be >= 1024.
- `FROM <= TO`.
- At most 8192 ports.

A bad range stops `of-host` at startup. Only once the socket directory and
the empty map are in place does the node report the `tcpIngress` capability
(`/readyz` `capabilities.tcpIngress`). The cell then ACKs `tcpIngress: true`
and `tcpIngressPorts.portRange`. A node without the bit is never sent TCP
routes.

| Key | Default | Bounds |
| --- | --- | --- |
| `ports` | none | required |
| `dir` | `/run/openflare/worker-tcp` | absolute path |
| `idleTimeoutMs` | 300000 (5 min) | 1 s .. 7 d |
| `maxLifetimeMs` | 86400000 (24 h) | 1 s .. 30 d |
| `acceptTimeoutMs` | 30000 | 100 ms .. 120 s |
| `maxConnectionsPerTenant` | 256 | 1 .. 65536 |
| `maxConnections` | 4096 | 1 .. 65536 |

## Data path

```text
client ──TCP──> of-tcp-ingress (host network, port from the map)
         ──unix──> <dir>/wtcp-<port>.sock  (of-host)
         ──unix──> <socket dir>/<worker>-tcp.sock  (workerd `tcp = ()` socket)
         ──> the Worker's connect() handler
```

- `of-config` emits one `tcp = ()` socket per Worker that has `tcpRoutes`
  in the snapshot. Workers without routes render exactly as before.
- For every accepted route, `of-host` binds `<dir>/wtcp-<port>.sock`
  (mode 0660). It writes `<dir>/public-tcp.json` in the `of-tcp-ingress` map
  format (`of-container-gateway/src/public_tcp.rs`).
- A separate `of-tcp-ingress` instance owns the public listeners. Start it
  with `--map-dir <dir>` and its own `--status-dir`. It mounts `<dir>` at the
  same path that `of-host` uses, read-only. It applies each route's
  `allowCidrs`, the per-IP limits (64 concurrent and 20 new connections per
  second per address) and the per-port cap of 1024.
- Every accepted connection wakes a scaled-to-zero tenant, then rides the
  Worker's dispatch slot. A generation switch waits for it like any other
  in-flight work, and a forced switch closes it.

## Snapshot validation

`WorkerDesired.tcpRoutes` holds at most 16 entries per Worker:
`{ port, allowCidrs: [cidr, ...] }`.

The protocol rejects the whole snapshot when any of these holds:

- two routes in the cell share a port (`DESIRED_DUPLICATE`);
- a Worker has more than 16 routes (`DESIRED_CAPACITY_EXCEEDED`);
- a preview Worker carries routes.

The host skips individual routes and serves the rest. It logs each skipped
route once and counts it in `of_host_worker_tcp_routes_rejected`. A route is
skipped when:

- the port is below 1024, or outside the node's range;
- `allowCidrs` is empty, has more than 32 entries, or holds a bad CIDR;
- another Worker already holds the port.

## Limits

| Limit | Default | On hit |
| --- | --- | --- |
| Accept (wake + connect to workerd) | 30 s | close, `accept_timeout` |
| Idle (no bytes either way) | 5 min | close, `idle_timeout` |
| Lifetime | 24 h | close, `max_lifetime` |
| Per tenant | 256 | close, `tenant_cap` |
| Per node | 4096 | close, `node_cap` |
| Per port | 1024 | close, `port_cap` |

A connection never queues: when a limit is hit, it is closed at once.
`of_host_worker_tcp_connections_total{outcome}` counts each end reason.
Half-close is preserved: EOF from one side shuts down the write half of the
other.

## Local development (`of dev`)

`of dev` reads wrangler's local-only `connect` entries:

```toml
[[connect]]
protocol = "tcp"
port = 8788
```

Each port is bound on the dev IP (`[dev] ip`, loopback by default). A
connection to it reaches the Worker's `connect` handler through the same
`[tcpIngress]` path a node uses, with half-close preserved. The rules:

- `protocol` must be `tcp`; there are at most 16 entries; each `port` is
  1024..65535 and appears once.
- `address` may be given, but only as a loopback address (`127.0.0.1`,
  `::1`, `localhost`). The port is still bound on the dev IP, and only
  loopback peers are admitted.
- Only the active Worker gets the routes. Preview versions get none.
- The ports are fixed for the session. Changing `connect` needs an
  `of dev` restart; a redeploy keeps the ports it started with.
- `of deploy`, `of build` and `of check` drop the entries. Public ports
  come from control-plane TCP routes, never from the project file.

`conformance/tcp/` runs echo, half-close, Durable Object hand-off and
service-binding hand-off cases through `of dev`, with `wrangler dev` as the
reference. See [conformance/README.md](../conformance/README.md#inbound-tcp-connect-handler).

## Known gaps

- `socket.opened.remoteAddress` is `undefined`. Cloudflare documents that
  it may be. The Worker only sees the unix-socket peer.
- There is no edge TLS termination. Bytes pass through unchanged.
  `startTls()` on an inbound socket is unsupported, as on Cloudflare.
- There is no UDP ingress.
