# mTLS certificates

Client-certificate authenticated outbound fetch. `env.<binding>` is a
fetcher-like object whose `fetch()` presents the binding's client
certificate on the upstream TLS handshake. The certificate chain and the
private key never enter the isolate or the worker bundle: they live in the
provider-side credential channel and only the provider terminates the TLS
handshake that uses them.

**Status: Partial**

## Wrangler configuration

```toml
[[mtls_certificates]]
binding = "MTLS"
certificate_id = "a1b2c3d4e5f6g7h8i9j0k1l2m3"
```

`certificate_id` is the server-minted certificate reference (26 lowercase
alphanumeric characters, the same alphabet as D1, queue and Vectorize
ids). Key material is never configuration: it is delivered to the provider
through the render-inputs credential channel (`mtls-certificates.json`,
0600) and desired state carries only the reference plus a rotation fence.

## Where it runs

The tenant sees `facade-mtls`, a thin system worker wired as a plain
service binding. It:

1. evaluates the target URL against the same egress policy the tenant's
   plain `fetch()` faces (`OF_EGRESS_POLICY`) — the mTLS path is never a
   policy bypass, and a denial answers with the same 403 `EGRESS_DENIED`
   surface;
2. strips forgery headers (`x-of-*`, `x-open-compute-*`) and hop-by-hop /
   framing headers, exactly like the other facades;
3. forwards the method, URL, timeout and filtered headers to the
   provider's `/internal/bindings/v1/mtls/<bindingId>/fetch` route over
   `BINDING_BACKEND`;
4. relays the upstream response, or rejects the tenant's `fetch()` with a
   typed error code.

The provider re-authorizes every request against verified desired state,
looks the certificate up by tenant and id in its 0600 credential file,
checks the rotation fence and the certificate validity window, and then
performs the upstream request with the client identity attached.

## Runtime surface

`env.<binding>.fetch(input, init)` accepts the fetch-spec shapes:

- `input` is a URL string or a `Request`; `init.method`, `init.headers`
  and `init.body` override it. The wire request to the provider is always
  a `POST`; the upstream method travels in trusted metadata.
- `GET`/`HEAD` with a body is rejected (`MTLS_BODY_NOT_ALLOWED`).
  `CONNECT`, `TRACE`, `TRACK` and non-token methods are rejected
  (`MTLS_METHOD_INVALID`).
- The request body streams to the upstream — it is never buffered whole —
  and the response body streams back.
- Redirects are not followed. The 3xx response returns to the tenant
  unchanged (`manual` semantics, same as the egress worker): following it
  could smuggle a request to a denied address, and the tenant's re-issued
  fetch at the redirect target re-runs the whole policy evaluation.
- The timeout is the egress policy's `requestTimeoutMs`, clamped to the
  binding protocol bounds; a provider timeout rejects with
  `MTLS_UPSTREAM_TIMEOUT`.

Typed errors reject the `fetch()` promise (the facade mints them from the
provider's stable error marker, which the provider strips from every
relayed upstream response so an upstream host cannot forge one):

| Code | Meaning |
| --- | --- |
| `MTLS_URL_INVALID` | target is not an absolute `http`/`https` URL, or carries userinfo |
| `MTLS_METHOD_INVALID` | method is not an RFC 9110 token, or is `CONNECT`/`TRACE`/`TRACK` |
| `MTLS_BODY_NOT_ALLOWED` | `GET`/`HEAD` with a request body |
| `MTLS_CERTIFICATE_UNAVAILABLE` | no credential material for this certificate id and tenant, unreadable/over-permissive credential file, malformed chain or key, or a rotation-fence mismatch |
| `MTLS_CERTIFICATE_EXPIRED` | the leaf certificate's validity window has ended |
| `MTLS_CERTIFICATE_NOT_YET_VALID` | the leaf certificate's validity window has not started |
| `MTLS_TARGET_DENIED` | the target resolved to a non-public address under the public-only guard |
| `MTLS_UPSTREAM_TIMEOUT` | the upstream did not answer within the timeout |
| `MTLS_UPSTREAM_CONNECT` | the TLS/TCP connection failed (including a rejected client certificate) |
| `MTLS_UPSTREAM_ERROR` | any other upstream transport failure |

## Backends

The upstream is whatever the tenant names: any `http`/`https` endpoint.
For `https` targets the provider presents the configured client
certificate; `http` targets work too (no client identity is involved),
which keeps local fixtures and plaintext internal endpoints usable.

Certificate material is read only from the provider's
`mtls-certificates.json`, keyed by tenant and certificate id:

```json
{
  "tenants": {
    "<tenantId>": {
      "<certificateId>": {
        "revision": 4,
        "certificatePem": "-----BEGIN CERTIFICATE-----\n...",
        "privateKeyPem": "-----BEGIN PRIVATE KEY-----\n..."
      }
    }
  }
}
```

`certificatePem` is the leaf-first chain; `privateKeyPem` is an unencrypted
PKCS#8, SEC1 or PKCS#1 key. The provider stats the file on every lookup,
revalidates its permission bits every time, and re-reads it when its device,
inode, length, timestamps or permission bits change. A missing, unparseable
or oversized file, or one with any group/other permission bits, fails every
mTLS binding closed — other binding families are unaffected.

## Rotation and deletion

Desired state pins `certificateRevision`; the credential payload carries
the matching `revision`. A rotation or deletion propagates as one
render-inputs generation, and the provider refuses to use material whose
revision does not match the signed binding — the binding fails closed
rather than presenting a stale certificate. Cached TLS clients are keyed
by a digest of the key material itself, so a rotation always mints a fresh
client and a deleted certificate stops serving immediately.

Hand-written standalone credential files may omit `revision`; those
entries are unfenced and rotation is a plain file edit picked up by hot
reload. Standalone deploys pin `certificateRevision` to `1`, so an entry
that does carry `revision` must use `1`.

## Cell capability

Desired-state ACKs report `capabilities.mtlsCertificates` only from cell
generations that understand both the signed `mtlsCertificate` binding shape
and the tenant `mtls` render-inputs credential payload. A cell that omits the
bit or reports false must not receive a worker using this binding; control-plane
admission must refuse publication with `OF_CELL_CAPABILITY_MISSING` instead of
letting an older cell reject the whole snapshot as an unknown binding type.

## Known differences from Cloudflare

- The binding is a fetch relay, not an in-isolate TLS identity: the
  handshake happens in the provider, so the isolate never holds key
  material. `cf` object properties of the request (for example
  `resolveOverride`) have no effect.
- Only the target URL's own TLS is affected. A redirect to another host is
  returned to the tenant rather than followed; re-issuing the fetch at the
  redirect target presents the certificate again (same certificate, new
  policy evaluation).
- Private, loopback and link-local targets are refused by the provider's
  public-only resolution guard unless the operator allowlists that exact
  `(host, port)` pair in the egress policy; allowlisted targets reach the
  provider with an internal grant. The guard also re-checks resolved
  addresses at connect time, so a DNS answer that changes between
  evaluation and connect cannot reach a private address.
- No conformance worker case yet: coverage is the facade unit suite, the
  provider's mutual-TLS integration tests and the render/desired-state
  tests.

## Unsupported keys and error shape

Inside `[[mtls_certificates]]` only `binding` and `certificate_id` are
accepted; any other key fails closed with `OF_CONFIG_UNSUPPORTED_FIELD`
naming the path (`mtls_certificates[0].<key>`). A `certificate_id` that is
not 26 lowercase alphanumeric characters fails at pack time. Key material
in TOML or in signed desired state is rejected by the binding schema
(`deny_unknown_fields`).

## Examples and tests

- `examples/standalone-of-provider.toml` — the `[mtls]` provider section
  (`certificatesFile`).
- `facade/facade-mtls.ts`, `facade/test/mtls.test.mjs` — policy parity,
  forgery stripping, method/body validation, typed errors, response relay.
- `of-provider/src/mtls.rs` — credential store, validity window, rotation
  fence, public-only guard, request framing and mutual-TLS integration
  tests against a client-auth TLS server; `of-provider/src/mtls_route.rs`
  is the wire route and `of-provider/tests/mtls_http.rs` the dispatch
  boundary.
- `cell-controller/src/render_inputs.rs` — the provider-only credential
  file writer (atomic generation, 0600, key material never in
  `render-inputs.json`).
- `snapshot-protocol/src/mtls_binding.rs` — `mtlsCertificate` binding
  schema and validation; `snapshot-protocol/tests/mtls_binding.rs` the
  schema tests.
- `of-local/src/mtls_bindings.rs` — wrangler normalization, projection
  and standalone packing; `of-local/tests/mtls_pack.rs` the packing tests.
- `of-config/tests/render_mtls.rs` — the rendered facade binding and the
  facade system worker's policy/backend wiring.
