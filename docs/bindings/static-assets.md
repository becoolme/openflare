# Static assets

An asset directory packed at deploy, content-addressed, and served
through `facade-assets` — optionally routed assets-first by
`facade-router`.

**Status: Partial**

## Wrangler configuration

From `examples/standalone-wrangler/wrangler.jsonc`:

```jsonc
{
  "assets": {
    "directory": "public",
    "binding": "ASSETS",
    "not_found_handling": "404-page"
  }
}
```

Any of Cloudflare's four `html_handling` modes can be added to that
block (the example keeps the default `auto-trailing-slash`):

```jsonc
{
  "assets": {
    "directory": "public",
    "html_handling": "drop-trailing-slash" // auto-trailing-slash (default) | force-trailing-slash | drop-trailing-slash | none
  }
}
```

Native `of.toml` equivalent (`examples/standalone-kv-assets/of.toml`):

```toml
[assets]
dir = "public"
binding = "ASSETS"                    # optional — defaults to ASSETS
notFoundHandling = "single-page-application"
htmlHandling = "auto-trailing-slash"  # optional — same four modes
# assetsFirst = true                  # opt into Cloudflare assets-first routing
# basePath = "/blog/"                 # mount the manifest under a URL prefix
```

`base_path` (Wrangler 4.148+) mounts the whole manifest under a public
URL prefix: `base_path = "/blog"` (normalized to `/blog/`) serves
`public/x.txt` at `/blog/x.txt`. Only manifest lookups strip the
prefix — `_headers`, `_redirects`, `_routes.json` and
`run_worker_first` still match the full public path, so a rule
`/blog/old → /blog/new` is written with the prefix in it. Requests
outside the prefix never reach the assets service (404 /
worker-routed); `/blog` and `/blog/` land on the mount root and
canonicalize like `/` would when `/index.html` exists. Accepted forms
are relative or absolute pathnames (`.`/`..`/empty segments resolve);
URLs, backslashes, control characters, `?`/`#`, `%` escapes and empty
input are rejected.

## Where it runs

- At deploy, `[assets]` is scanned into a canonical manifest plus
  per-file sha256 objects in the content-addressed store shared by
  `of-local` and `of-provider` (`of-local/src/worker_pkg.rs`).
- `facade-assets` (`AssetTransport`) serves `env.<binding>.fetch()` —
  GET/HEAD only — from the provider's `/internal/assets/v1/fetch`,
  `route-index` and `can-fetch` routes.
- `facade-router` (`AssetsRouter`) sits in front of the user worker when
  the deployment opts into assets-first routing: route-index hit → the
  assets binding; miss → the worker; index/RPC failures fail closed into
  typed platform codes (`route_index_*`, `can_fetch_*` in
  `docs/log-codes.md`).

## Backends

Content-addressed fs store (`[assets] dir` on both `of-provider` and
`of-host`): `<dir>/<tenant>/manifests/<digest>.json` and
`<dir>/<tenant>/objects/<sha256>`. Deploy writes are verified — a digest
that does not match the bytes is never committed.


## Control-plane deploy

`of deploy --profile …` supports directory-backed `[assets]` / wrangler
`assets` configuration. The CLI performs the normal local scan, verifies the
manifest against the plane schema before any upload, uploads each unique
content-addressed object, then uploads the manifest and submits the version
with an `ASSETS` binding. Uploads are idempotent, so retrying the same deploy
is safe.

The control-plane ingress is stricter than the standalone packer: at most
8192 files, 8 MiB per object, a 1 MiB manifest body, and the plane's 512 MiB
team asset quota. `OF_ASSET_MAX_*` overrides do not widen those plane limits.
The CLI also validates the plane's decoded request-path rules before upload
(for example, a literal `%2e%2e` path component is rejected because the plane
decodes it as `..`).

`assetsFirst = true` maps to the plane's version-scoped assets routing.
`runWorkerFirst = true` maps to worker-first invocation ahead of assets;
rule lists are validated with the same limits as the standalone snapshot and
passed through. `runWorkerFirst = false` is the default assets-first behavior.
`basePath` is normalized by the CLI to canonical `/` or `/seg/…/` form and
carried as the version-scoped `assetsBasePath`; the default `/` is omitted
from the wire for compatibility with older planes. Because the mount is
router behavior, a non-root `basePath` requires `assetsFirst = true` on
control-plane deploy.

`[bindings].assets` precomputed manifest digests are deployable as read-only
`ASSETS` bindings. The digest must be the lowercase hex sha256 of a manifest
already uploaded for the same team; the plane validates manifest existence
when the version is created, and manifest upload had already verified every
referenced object digest and size. If the digest is missing, version creation
fails closed; the idempotent worker shell may already have been ensured, but
no version is activated and rerunning the deploy after uploading the manifest
converges. Because plane assets routing is currently version-scoped rather
than per-binding, precomputed asset bindings cannot be combined with
`assetsFirst` / `runWorkerFirst` routing in the same deploy; that combination
fails closed instead of applying the router to the wrong manifest.

Asset writes are ordered objects → manifest → version. If a later step fails,
earlier content-addressed rows may remain temporarily; the plane retention
sweeper removes unreferenced manifests/objects after the retention window.
The CLI intentionally does not delete them during rollback because the same
content may have pre-existed or may be shared by another concurrent deploy.

## Known differences from Cloudflare

- `html_handling` accepts all four Cloudflare modes
  (`auto-trailing-slash`, `force-trailing-slash`, `drop-trailing-slash`,
  `none`) and follows Cloudflare's resolver
  (`asset-worker/src/handler.ts`) row for row: the request *form*
  (`.html`, `/index`, trailing slash, bare path) picks the candidate
  order, overlapping `/foo.html` + `/foo/index.html` keep their own
  URLs, and a canonical rewrite is only emitted when its destination
  resolves back to the same asset (`safeRedirect`) — otherwise the
  exact URL is served. Non-canonical forms return **307** with a
  `Location` header built from the percent-encoded path plus the
  original query string; dotted stems (`/release-1.2` →
  `/release-1.2.html`) and exact extensionless files (`/api/index`) are
  served normally. Non-HTML assets (`/app.js`) are served verbatim and
  never rewritten. Redirect targets are always origin-relative:
  repeated slashes are collapsed like Cloudflare's `decodePath`, so
  `/%2Fevil.com` redirects to `/evil.com` and never to a
  protocol-relative `//evil.com`.
- `not_found_handling` accepts `none`, `404-page`,
  `single-page-application`.
- `_redirects` is parsed and applied before asset lookup (Cloudflare
  order): static rules first, then dynamic ones; 301/302/303/307/308,
  one trailing `*` (`:splat`), segment placeholders (`:name`), and
  `200` proxying to a relative path. Query-parameter/country/cookie
  conditions, domain-level rules and rewrites other than 200 are not
  supported. `_headers` is supported: rules apply in file order to
  asset responses (not Worker responses) — including `304`
  revalidations and html-handling / `_redirects` `3xx` redirects, which
  keep their `Location` and still get the configured headers, matching
  Cloudflare's `attachCustomHeaders` tail. Multiple matches accumulate,
  `! Name` detaches earlier values, `:splat`/`:name` substitute in
  values (in one pass, `:name` may be combined with a trailing `*`),
  and duplicates are comma-joined. Placeholder expansion is bounded
  while it is built: a value whose expansion would pass 8 KiB (the
  joined-value bound) is skipped, `Set-Cookie` appends share an 8 KiB
  total across at most 256 values, and a `_redirects` destination
  whose expansion passes 8 KiB is skipped, so a short repeated token
  against a long captured segment cannot amplify one request into
  unbounded copying. The `can-fetch` existence probe applies the same
  bound but checks only whether a rule fires, without building the
  `Location`. `_headers`/`_redirects` are
  configuration and are never served as assets — neither directly nor
  through a `200` rewrite destination. The assets facade only forwards
  the names the provider marks as `_headers`-touched, so
  backend-internal headers can never leak.
- `_headers`/`_redirects` are validated at pack time
  (`of-local/src/worker_pkg.rs`, both the directory scan and the
  upload path): ≤ 512 KiB, valid UTF-8, and — for `_headers` — at most
  1,000 header operations, and at most 256 distinct / 4 KiB of forwarded
  header names. The provider reads these files with those smaller caps
  (and re-applies the operation cap when parsing, so a manifest published
  before validation existed still cannot make asset responses perform
  unbounded header work), so shipping an unusable one would otherwise
  fail closed on every asset request (or silently drop the whole
  forwarding list) after a successful deploy.
- `_redirects` matching runs on the raw (still percent-encoded) request
  path, like Cloudflare: capture values are substituted into `Location`
  verbatim, so `/en/%2Fevil.com` rewrites to `/%2Fevil.com` instead of a
  protocol-relative `//evil.com`, and `%3F`/`%23` inside a filename keep
  their meaning. A capture that starts a new segment is never allowed to
  turn a relative destination into a protocol-relative URL
  (`/en//evil.com` + `/:splat` → `/evil.com`); an explicitly authored
  `//host/...` destination is preserved. Placeholders are
  substituted in one pass (longest-match, inserted values never
  rescanned). `facade-router` matches the same raw pathname so routing
  and serving agree.
- `_routes.json` (Cloudflare Pages invocation routes) is honoured when
  the deployment is routed through `facade-router`: `version` must be
  `1`, `include` routes invoke the Worker and `exclude` routes are
  served by assets, with `exclude` always winning. A path matching
  neither list is served by assets (Pages default). `*` is a trailing
  wildcard matching any number of segments (`/users/*`), everything
  else is an exact path, and matching uses the normalized
  (percent-decoded) request pathname — the same path the manifest
  lookup uses — so an encoded spelling such as `/ad%6din/x` gets the
  same route decision as `/admin/x` and cannot evade an `include` rule
  to be served as a static asset. (Unlike `_redirects`, which matches
  the raw pathname on purpose.)
  Limits match Pages: at least one `include` rule, ≤ 100
  `include`+`exclude` rules combined, ≤ 100 characters per rule,
  `version` must be `1`, and unknown top-level fields are rejected. The
  policy rides the `route-index` response (and `can-fetch` in the
  `tooLarge` degradation path), so routing and serving agree. An invalid
  or unreadable `_routes.json` fails closed
  (`ASSET_STORAGE_UNAVAILABLE` / 503 from the router) instead of
  guessing a side; the packer rejects it before publish.
  `_routes.json` is configuration and is never served. It only picks the
  side that answers a path; the asset side still applies `html_handling`,
  so `/index.html` (matching neither list) is served by assets and
  answers the documented `307 to /` instead of a 200. An explicit
  `run_worker_first` policy (`true` or a rule list) takes precedence and
  ignores the file, mirroring Workers config authority;
  `run_worker_first: false`/absent leaves `_routes.json` in control.
  Non-GET/HEAD requests keep the existing worker-first rule (assets only
  serve GET/HEAD), so an excluded POST still reaches the Worker.
  Native `of.toml` deployments that never opt into `assetsFirst` have
  no router, so the file only applies to assets-first deployments.
- `run_worker_first`: `true`/`false` or a list of `/`-prefixed globs
  with `!` asset-first exclusions — at most 100 rules × 100 bytes, no
  duplicates, at least one non-`!` rule (validated identically in the
  packer and the snapshot validator). Rules match the normalized
  (percent-decoded, slash-collapsed) request pathname — the same path
  the manifest lookup uses — so `/ad%6din/x` and `//admin/x` get the
  same decision as `/admin/x`. A worker rule also matches the raw
  pathname (a rule written with a literal `%` escape keeps invoking the
  Worker), and a path that does not normalize (for example one that
  decodes to a `\` or NUL byte) always runs the Worker.
- Routing defaults differ by config source: a wrangler-family deploy
  behaves like Cloudflare (assets-first, `run_worker_first` overrides);
  native `of.toml` defaults to worker-first unless `assetsFirst = true`
  — preserving pre-T31c standalone behavior.
- Pack-time caps: ≤ 20,000 files and ≤ 25 MiB per file (Cloudflare's free-plan limits). Cloudflare documents no total-size limit; the packer keeps a 512 MiB total guard for memory safety. Override any dimension with `OF_ASSET_MAX_FILES`, `OF_ASSET_MAX_FILE_BYTES`, `OF_ASSET_MAX_TOTAL_BYTES` (invalid or zero values fall back to the default).
  (`of-local/src/worker_pkg.rs`). Symlinks are rejected; dotfiles and
  hidden directories are skipped, except `.well-known/` (RFC 8615),
  which is published so ACME challenges, `security.txt` and app-link
  files keep working. A configured `directory` must not
  resolve through a hidden directory: `.git`, `.of` and unrelated dot
  trees are refused at pack time. The one exception is a framework
  build root that `main` already lives under (Nitro `.output`, OpenNext
  `.open-next`), so `directory = ".output/public"` still deploys while
  `.of/keys/signing.seed` and `.git/config` can never be published.
- MIME types come from a fixed extension table; unknown extensions map
  to `application/octet-stream`.
- `_headers`/`_redirects`/`_routes.json` are validated at pack time
  (`of-local/src/worker_pkg.rs`, both the directory scan and the
  upload path) so an unusable configuration fails the deploy instead of
  503ing every asset/routed request afterwards.

## Unsupported keys and error shape

`assets` accepts only `directory`, `binding`, `html_handling`,
`not_found_handling`, `run_worker_first`, `base_path` — anything else →
`OF_CONFIG_UNSUPPORTED_FIELD` (`assets.<key>`). A missing `directory` →
`OF_CONFIG_INVALID`; invalid `run_worker_first` rules →
`OF_CONFIG_INVALID` (`assets.run_worker_first`); a `base_path` that is
not a plain pathname → `OF_CONFIG_INVALID` (`assets.base_path`).

## Examples and tests

- `examples/standalone-kv-assets` — assets dir + SPA fallback on
  `of.toml`.
- `examples/standalone-wrangler` — `assets` block in `wrangler.jsonc`
  with `404-page` handling.
- `facade/test/assets.test.mjs`, `facade/test/router.test.mjs`,
  `facade/test/router-contract.test.mjs` — facade asset/router contract
  tests.
- `of-provider/tests/assets_fetch.rs` — provider assets route tests,
  including `_routes.json` policies and fail-closed invalid config.
- `conformance/cases/assets/assets-routes-json` — end-to-end
  include/exclude routing on the standalone stack.
