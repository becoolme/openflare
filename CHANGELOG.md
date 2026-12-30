# Changelog

All notable changes to the OpenFlare runtime and the `of` CLI are documented
in this file. Entries are concise release summaries, not exhaustive
per-pull-request lists; every version links to its full GitHub release.
The `of-v0.1.0` tag has no published GitHub release, so 0.1.1 is the
first release listed here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the project is in the `0.x` series, breaking changes may appear in patch
or minor releases and are called out explicitly.

## [Unreleased]

### Added

- `queues.consumers[].type = "worker"` is accepted in wrangler configs.
- Workflow `concurrency.limit` and `default_retention` in wrangler configs
  now take effect on standalone and control-plane deploys.

### Changed

- **Breaking:** non-string `vars` keep their JSON type on standalone deploys,
  as on Cloudflare: `env.NUM` is `42`, not `"42"`. Remove `JSON.parse` around
  such vars. A non-string var larger than 16 KiB as JSON is now rejected.
- **Breaking:** rate-limit bindings with the same `namespace_id` and period
  now share counters across all Workers of a tenant, as on Cloudflare. Use
  different `namespace_id` values to keep Workers separate.
- `limit()` succeeds while the count is below the limit, even when `delta`
  takes the count past it, as on Cloudflare.

### Fixed

- `of deploy --url` no longer fails when the wrangler config has non-string
  `vars`.
- Rate-limit bindings that share a `namespace_id` but use different periods
  no longer reset each other's counters, which let calls exceed the limit.

## [0.1.23] - 2026-12-28

### Added

- Added `of features list|impact|enable|disable|reset` to read and switch
  control-plane features for a team or, with the master admin token, the
  installation.
- Added the runtime side of lost-cell recovery: cross-cell Durable Object
  failover fences relayed by the cell-controller, object-store D1 writer
  takeover, container migration prepare ops, and placement generation, D1
  takeover and storage-domain fingerprint capabilities in the ACK.
- Added shared object-store cron leases bound to cell instances, with a
  bound on concurrent scoped lease claims.
- Exported Durable Objects from cold storage.

### Changed

- Pinned workerd to the OpenFlare build `of-20261227-69fd2c2`
  (upstream `v1.20261223.1`).
- A tenant cold start after a host restart now holds ingress requests
  instead of answering `503 host_starting`, and fails fast when a tenant
  launch keeps failing.
- A Durable Object class that fails to launch is left out behind a
  stand-in that answers with a retryable error, and a background probe
  switches back to the full generation once it passes. Restore time no
  longer counts against the launch budget, the integrity check has a
  per-class deadline, and unfinished checks raise an alert and are
  re-checked.
- Releases ship third-party license texts and notices, checked on pull
  requests.

### Security

- Required a bearer token on control listener admin routes.
- Confined the container create network mode to sidecar or session
  networks.
- Redacted credentials from cell-controller and SQL Debug output and
  tightened secret file checks.
- Verified the upload identity before confirming an R2 multipart write,
  and required evidence for multipart retries.

### Fixed

- Accepted the GitHub release-assets CDN host for GeoIP downloads, so
  country analytics no longer fall back to unknown.
- Bounded Durable Object snapshot disk use, the local restore scan and S3
  list metadata HEAD fanout; fsynced parent directories in WAL replay.
- Kept R2 delimiter groups unique across pages, excluded lock-only
  directories from filesystem listings, fenced delayed KV cache fills,
  preserved the expired queue retention boundary and retired expired HTTP
  DLQ outbox rows.
- Hardened SQL writer takeover retries and reclaimed idle snapshots with a
  timer and byte budget.

## [0.1.22] - 2026-12-22

### Added

- Added `of apps deploy` for upload-backed app builds, a read-only JSON output
  contract for CLI commands, worker source map uploads with control-plane
  versions, and a vars diff on deploy that honors `keep_vars`.
- Added Durable Object snapshots before deploy, relayed through the
  cell-controller, and generation switches that activate a standby workerd.
- Added HTTP firewall rules, rate limits and scoped firewall exceptions on
  the host, per-tenant OS resource limits, and use of free memory above
  `maxRssBytes`.
- Added mTLS certificate bindings for outbound fetch, `trafficSplit` routing
  across worker versions, configurable queue message retention, workflow
  queue admission, D1 session bookmarks and container data volume usage
  reports.
- Forwarded per-worker CPU milliseconds and cold starts to meter batches.

### Changed

- Pinned workerd to the OpenFlare build `of-20261222-8b7727e`.
- Release artifacts are now signed with SBOMs, and releases are gated on a
  green conformance run.

### Security

- Canonicalized IPv4-mapped IPv6 peers, numeric IPv4 literals, CIDRs, and
  firewall path and query matching before trust and rate-limit decisions.
- Hardened mTLS request handling, hop-by-hop header stripping, email
  upstream redirects, asset manifest paths, hidden asset and bundled
  externals uploads, Wrangler config sandboxing and mediated container exec
  paths.
- Verified bookmark HMACs in constant time and isolated per-tenant mTLS
  client caches.

### Fixed

- Bounded buffering, streams and concurrency across the host, SQL, provider,
  container and cell-controller paths, and fixed a batch of restart,
  persistence and Durable Object stability issues.
- Made the CLI reject unknown flags and extra arguments, name mistyped
  subcommands, make `of doctor` mode-aware for control-plane profiles, and
  restore terminal echo after interrupted hidden input.

## [0.1.21] - 2026-12-14

### Added

- Defined the staged container volume restore protocol for control-plane
  restore operations.

### Security

- Hardened management, log, host, provider, SQL and container boundaries:
  bounded pre-authentication and streaming bodies, capped cursor, SSE and
  usage parsing, made conditional R2 writes atomic, rejected reserved
  object-store keys and unsafe container socket paths, scoped registry
  credentials to their owning tenant, enforced read-only PG session
  allowlists, and redacted secrets and control characters before terminal or
  log output.
- Pinned release workflow actions to immutable commit SHAs.
- Restricted development ingress catch-all hosts, validated static-asset
  handling and facade paths before use, and failed closed when log-ingest
  entropy or selector identity was ambiguous.

### Fixed

- Improved readiness, routing, cache purging, orphaned-object cleanup,
  bounded commits, K2 record expiry and filesystem KV maintenance across the
  runtime.
- Fixed `run_worker_first` matching to use the normalized request path.

## [0.1.20] - 2026-12-09

### Added

- Added a CLI command catalog with confirmation for destructive operations,
  and documented every cataloged flag in the CLI reference.
- Added mediated read-only container exec, host-setting rollout throttling,
  per-host traffic analytics counters and a container runtime benchmark
  harness.

### Security

- Hardened host isolation across containers, providers, workerd and SQL;
  constrained external R2/S3 mount egress, browser sign-in, the TCP
  management listener, Vectorize cache and KNN queries, SMTP attachment
  headers and buffered AI upstream reads.
- Added the runtime security regression suite that replays published
  vulnerability reproductions against the pinned workerd binary.

### Fixed

- Corrected SMTP MIME structure, cell acknowledgements during pod switches,
  typed JSON variables, D1 dump round-trips, VACUUM prechecks and
  time-travel epoch preservation.
- Kept standalone container overlay listeners on loopback, recovered stale
  bundler caches, and made control-plane redeploys update an existing worker
  instead of attempting to create it again.

## [0.1.19] - 2026-12-07

### Added

- Added opt-in public TCP for standalone containers, container volume backup
  execution, container management verbs in the CLI and CSV import into D1
  tables.
- Added reporting of durable queue acknowledgements and live instance
  statistics.

### Changed

- `of` now auto-builds framework output and starts or swaps development
  sessions faster.

### Removed

- Removed the experimental WebSocket detach/reattach revival path.

### Fixed

- Fixed Vectorize `describe` dispatch, workflow waiting-state persistence,
  D1 time-travel restore epoch handling, duplicated Durable Object cleanup
  and loopback bundle-host comparison.

## [0.1.18] - 2026-12-06

### Added

- Added a Workers AI binding backed by operator-configured upstream
  providers.
- Added end-to-end D1 export and import through of-sql transfer endpoints,
  the cell executor and the CLI.
- Added runtime capture for per-database D1 query insights.

## [0.1.17] - 2026-12-06

### Added

- Added support for wrangler `[build]` custom build commands.
- `of check` now validates Durable Object and Workflow projects offline,
  and `of dev` reports when a new generation is actually serving traffic.

### Fixed

- Fixed package-manager detection, `.dev.vars`-only redeploys and stale
  copied framework output.
- Included the container runner and gateway in the of-local image.

## [0.1.16] - 2026-12-06

### Added

- Added framework-adapter auto-builds, an entry-in-assets exemption and
  watch-mode rebuilds for generated framework output.

## [0.1.15] - 2026-12-06

### Changed

- **Breaking:** renamed the runtime crates, binaries, images, environment
  variables, headers, error codes, configuration files, database objects,
  metrics, state directory and data-identity strings from the old `vrt`
  spelling to `of`. There is no compatibility fallback or automatic
  migration, and existing data written under the old identities is not
  readable by this release.
- Extended Vite project orchestration from `of dev` to `of check`,
  `of build` and `of deploy`.

### Added

- Added per-database D1 query metrics end to end.

### Fixed

- Moved large browser operation results into artifacts and renamed the
  remaining browser-run artifact path.
- Fixed reserved `_of_` object-prefix enforcement, container session network
  name validation and whole-word matching for reserved entrypoint prefixes.

## [0.1.14] - 2026-12-05

### Added

- Added the browser run operation bridge and usage reporting for hosts and
  standalone containers.
- `of dev` now orchestrates projects that use the Vite plugin.

### Fixed

- Made browser-run authentication survive cell delivery.
- Corrected wrangler environment default semantics, R2 preview bucket names
  and compatibility coverage for community templates.

## [0.1.13] - 2026-12-05

### Fixed

- Fixed bundling of Wasm rule modules outside the module root, including the
  layout used by Rust worker projects.

## [0.1.12] - 2026-12-05

### Fixed

- Accepted dots inside module-name segments and made `of dev` fall back to a
  free port when its preferred port is occupied.

## [0.1.11] - 2026-12-05

### Added

- Added the container gateway for project DNS and container-to-worker calls,
  per-network internal ingress, standalone container log shipping and runner
  status relay.

### Changed

- Made CLI output friendlier, added a shorter default help view, let the
  worker directory default to the current directory, and consistently
  skipped Workers AI bindings that the local runtime cannot serve.

## [0.1.10] - 2026-12-05

### Added

- Introduced standalone containers in signed desired state, the container
  runner, standalone container routing and `containerService` bindings.
- `of whoami` now renders scoped-key introspection when the control plane
  supports it.

### Fixed

- Fixed local development socket relocation for deep project paths, D1 exec
  batching, assets-only workers, WebSocket hibernation relay bytes, Wasm
  inside packages, dual-package `require()` handling and local development
  with AI or Analytics Engine bindings.

## [0.1.9] - 2026-12-04

### Added

- Added credential verification at login, honest `of whoami` output, scoped
  API key support and explicit control-plane deploy target resolution.
- Added libpq `sslmode` handling for Hyperdrive upstream connections and
  manual cron-run cell operations.

### Fixed

- Hardened wrangler parity and scoped-key behavior for KV, R2, D1 and
  Queues, including binary object operations, migrations and asynchronous
  queue operations.
- Hardened release installation and upgrade edge cases, classified upstream
  R2 authentication rejections and fixed the repeated `.gitignore` hint in
  `of dev`.

## [0.1.8] - 2026-12-04

### Added

- Released `of dev` sessions now work without a source checkout by
  downloading and verifying the matching runtime pack on first use.

### Fixed

- Bad CLI commands now print only the error instead of the full usage text.

## [0.1.7] - 2026-12-03

### Added

- Added the first stages of Durable Object unplanned failover.
- Added `of upgrade` for self-updating the CLI.

## [0.1.6] - 2026-12-03

### Fixed

- Made Durable Object WebSocket hibernation work end to end and fixed
  framework builds from dot-directories, CommonJS builtin imports and unenv
  polyfills.

## [0.1.5] - 2026-12-03

### Added

- `of dev` now downloads the pinned workerd binary into a verified cache.
- Interactive CLI commands can report when a newer release is available.

## [0.1.4] - 2026-12-03

### Added

- Added the macOS arm64 workerd download pin and digest.

### Fixed

- Fixed exact arbitrary-precision D1 migration ordering and a false
  certificate trust-store error on macOS.

## [0.1.3] - 2026-12-03

### Added

- Introduced the experimental container agent and container-enabled Durable
  Objects, including deployment policy, image preparation, scoped registry
  credentials, tenant network isolation, resource ceilings, reclamation and
  loopback-only sidecar ingress.
- Added per-environment `.dev.vars.<env>` selection matching wrangler
  behavior.

### Fixed

- Made interactive `of login` prompt for a token when none is supplied.

## [0.1.2] - 2026-12-03

### Fixed

- Browser sign-in now probes the control plane first and keeps the selected
  key when no cell can be selected.

## [0.1.1] - 2026-12-03

### Added

- First published `of` CLI release: real workerd execution, signed desired
  state, per-tenant process isolation, standalone Docker deployment and the
  `of dev` local loop.
- Included bindings for KV, R2, D1, Queues, Durable Objects, Workflows,
  Cron, Hyperdrive, rate limiting, static assets, service bindings, Cache
  API, WebSockets, vars and secrets, tail workers and worker loaders.
- Published Linux and macOS CLI binaries with checksums and the installer
  script.

[0.1.23]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.23
[0.1.22]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.22
[0.1.21]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.21
[0.1.20]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.20
[0.1.19]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.19
[0.1.18]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.18
[0.1.17]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.17
[0.1.16]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.16
[0.1.15]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.15
[0.1.14]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.14
[0.1.13]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.13
[0.1.12]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.12
[0.1.11]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.11
[0.1.10]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.10
[0.1.9]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.9
[0.1.8]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.8
[0.1.7]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.7
[0.1.6]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.6
[0.1.5]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.5
[0.1.4]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.4
[0.1.3]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.3
[0.1.2]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.2
[0.1.1]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.1
