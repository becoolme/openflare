// facade-mtls system worker — CF `[[mtls_certificates]]` binding.
//
// The tenant's `env.<binding>` is this entrypoint with host-injected
// ctx.props; `env.MTLS.fetch(input, init)` behaves like workerd fetch
// except the upstream TLS handshake presents the binding's client
// certificate. The certificate chain and private key NEVER enter any
// isolate: they live only in the provider's credential file
// (`mtls-certificates.json`, 0600) and the handshake terminates in the
// provider. This facade is a thin policy-and-transport shim:
//
//   1. evaluate the target URL against the same egress policy the
//      tenant's plain fetch() would face (OF_EGRESS_POLICY — the mTLS
//      path must never be a policy bypass);
//   2. strip forgery headers (`x-of-*`, `x-open-compute-*`) exactly
//      like the other facades;
//   3. forward method/headers/body to the provider's mtls route over
//      BINDING_BACKEND, with the target metadata in `x-of-mtls-*`
//      headers the tenant cannot reach;
//   4. relay the upstream response; typed provider errors reject the
//      tenant's fetch() with the stable code (CF parity: an
//      unreachable upstream rejects fetch, it never answers a
//      synthetic 5xx).
//
// Redirects: responses pass back unhandled (`manual` semantics) — the
// same posture as the egress worker for plain fetch(): a followed
// redirect could otherwise smuggle a request to a denied address, and
// the tenant can re-issue the fetch at the redirect target, which
// re-runs the full policy evaluation.
import { WorkerEntrypoint } from "cloudflare:workers";
import { bindingError } from "../third_party/open-compute/facade/loader/shared.js";
import { backendCallWithTimeout, BACKEND_TIMEOUT } from "./deadline.js";
import {
  resourceProps,
  wrapBindingBackend,
  type ResourceProps,
} from "./props.js";
import { evaluateTarget, hostKey, parseEgressPolicy, type EgressPolicy } from "./egress/policy.js";
import { POLICY_BINDING } from "./egress/shared.js";

const MTLS_PROVIDER_PREFIX = "/internal/bindings/v1/mtls/";

// Hop-by-hop headers (RFC 9110 §7.6.1) plus `host`/`content-length`:
// the provider rebuilds framing and authority from the target URL, so
// these are never the tenant's to set.
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

// Provider-internal namespaces are forgery here — the facade mints
// what the provider needs and the provider strips them from anything
// upstream-facing.
const INTERNAL_PREFIXES = ["x-of-", "x-open-compute-"];

// Ceiling on serialized tenant header bytes. Normal API traffic is a
// handful of small headers; the cap keeps the metadata + identity +
// tenant header block inside the provider's inbound header budget.
const MAX_HEADERS_BYTES = 16 * 1024;
const MAX_HEADER_COUNT = 128;
// Body-independent timeout slack: the provider's own clock is the
// policy timeout; the facade deadline adds margin so the provider
// answers first with its typed timeout.
const BACKEND_SLACK_MS = 5_000;
const MIN_TIMEOUT_MS = 1;
const MAX_TIMEOUT_MS = 120_000;
// Methods with no defined fetch semantics — workerd fetch rejects
// CONNECT/TRACE/TRACK outright.
const FORBIDDEN_METHODS = new Set(["CONNECT", "TRACE", "TRACK"]);
// RFC 9110 token charset — a loop instead of a regex literal: the
// manifest scanner does not parse regexes, and the token alphabet
// contains both quote characters.
const METHOD_TOKEN_CHARS = new Set("!#$%&'*+-.^_`|~0123456789");
for (let i = 0; i < 26; i++) {
  METHOD_TOKEN_CHARS.add(String.fromCharCode(97 + i));
  METHOD_TOKEN_CHARS.add(String.fromCharCode(65 + i));
}
function isMethodToken(method) {
  if (method.length === 0 || method.length > 64) return false;
  for (const c of method) {
    if (!METHOD_TOKEN_CHARS.has(c)) return false;
  }
  return true;
}

interface FetchLike {
  fetch(input: unknown, init?: { headers?: unknown; [key: string]: unknown }): unknown;
}

function denied(code: string, detail?: string): Response {
  return new Response(
    JSON.stringify({
      error: "EGRESS_DENIED",
      code,
      ...(detail === undefined ? {} : { detail }),
    }),
    {
      status: 403,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
      },
    },
  );
}

/** Header names nominated by all `Connection` values, lowercased. */
function connectionTokens(headers: Headers): Set<string> {
  const tokens = new Set<string>();
  headers.forEach((value, key) => {
    if (key.toLowerCase() !== "connection") return;
    for (const part of value.split(",")) {
      const token = part.trim().toLowerCase();
      if (token.length > 0) tokens.add(token);
    }
  });
  return tokens;
}

/** Tenant headers minus hop-by-hop/framing and internal namespaces. */
function upstreamHeaders(headers: Headers): Headers {
  const nominated = connectionTokens(headers);
  const out = new Headers();
  let count = 0;
  let bytes = 0;
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP.has(lower) || nominated.has(lower)) return;
    if (INTERNAL_PREFIXES.some((p) => lower.startsWith(p))) return;
    count += 1;
    bytes += key.length + value.length;
    out.append(key, value);
  });
  if (count > MAX_HEADER_COUNT || bytes > MAX_HEADERS_BYTES) {
    throw bindingError("BINDING_LIMIT_EXCEEDED");
  }
  return out;
}

/** Headers a relayed upstream response may keep — the provider already
 * strips its internal namespaces, but defense in depth: never hand the
 * tenant `x-of-*`/`x-open-compute-*` or hop-by-hop bytes back. */
function downstreamHeaders(headers: Headers): Headers {
  const nominated = connectionTokens(headers);
  const out = new Headers();
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP.has(lower) || nominated.has(lower)) return;
    if (INTERNAL_PREFIXES.some((p) => lower.startsWith(p))) return;
    out.append(key, value);
  });
  return out;
}

export class MtlsCertificate extends WorkerEntrypoint {
  readonly #props: ResourceProps;
  readonly #backend: FetchLike;
  readonly #policy: EgressPolicy | null;

  constructor(ctx: { props?: unknown }, env: unknown) {
    super(ctx, env);
    this.#props = resourceProps(ctx?.props);
    this.#backend = wrapBindingBackend(
      (env as { BINDING_BACKEND?: FetchLike } | undefined)?.BINDING_BACKEND,
      ctx?.props,
    );
    const raw = (env as Record<string, unknown> | undefined)?.[POLICY_BINDING];
    this.#policy = parseEgressPolicy(raw);
  }

  /** CF binding surface: `env.<name>.fetch(input, init)`. */
  async fetch(input: unknown, init?: { [key: string]: unknown }): Promise<Response> {
    // Normalize input/init like the fetch() spec's request construction,
    // keeping only what the relay needs. A Request input contributes
    // method/headers/body unless init overrides them.
    const source = input instanceof Request ? input : null;
    let rawUrl: string;
    try {
      rawUrl = source !== null ? source.url : new URL(String(input)).href;
    } catch {
      throw bindingError("MTLS_URL_INVALID");
    }
    const method = String(init?.method ?? source?.method ?? "GET").toUpperCase();
    if (!isMethodToken(method) || FORBIDDEN_METHODS.has(method)) {
      throw bindingError("MTLS_METHOD_INVALID");
    }
    const headers = new Headers(source?.headers);
    if (init?.headers !== undefined) {
      // init headers REPLACE the input's, per the fetch spec's request
      // constructor merge semantics for the fields it carries.
      const override = new Headers(init.headers as HeadersInit);
      override.forEach((value, key) => headers.set(key, value));
    }
    const body = init?.body !== undefined ? init.body : source?.body ?? null;
    if ((method === "GET" || method === "HEAD") && body !== null && body !== undefined) {
      throw bindingError("MTLS_BODY_NOT_ALLOWED");
    }

    // The mTLS path is never an egress-policy bypass: same evaluation
    // as the tenant's plain fetch(). Denials answer with the same 403
    // surface the egress worker returns.
    const decision = evaluateTarget(rawUrl, this.#policy);
    if (!decision.allow) return denied(decision.code, decision.detail);

    // Whitelisted (host, port) targets may be operator-intended
    // internal endpoints — tell the provider (trusted metadata) to
    // skip its public-only resolution guard for exactly this target.
    let allowNonPublic = false;
    if (this.#policy !== null && this.#policy.allow.length > 0) {
      try {
        const url = new URL(rawUrl);
        const port =
          url.port === "" ? (url.protocol === "http:" ? 80 : 443) : Number(url.port);
        const key = hostKey(url.hostname);
        allowNonPublic =
          key !== null &&
          this.#policy.allow.some((e) => e.key === key && e.port === port);
      } catch {
        allowNonPublic = false;
      }
    }

    const timeoutMs = Math.min(
      Math.max(this.#policy?.requestTimeoutMs ?? 30_000, MIN_TIMEOUT_MS),
      MAX_TIMEOUT_MS,
    );
    const target = new URL(
      `${MTLS_PROVIDER_PREFIX}${this.#props.bindingId}/fetch`,
      "http://mtls.internal",
    ).href;
    const forward = upstreamHeaders(headers);
    forward.set("x-of-mtls-url", rawUrl);
    forward.set("x-of-mtls-method", method);
    forward.set("x-of-mtls-timeout-ms", String(timeoutMs));
    if (allowNonPublic) forward.set("x-of-mtls-allow-nonpublic", "1");

    // The wire request is always a POST (the binding protocol's
    // uniform shape — the upstream method travels in x-of-mtls-method);
    // the request id is facade-minted per call like the other facades.
    forward.set("x-open-compute-request-id", crypto.randomUUID());
    const resp = await backendCallWithTimeout(
      this.#backend,
      target,
      {
        method: "POST",
        headers: forward,
        body: body ?? null,
      },
      timeoutMs + BACKEND_SLACK_MS,
    );
    if (resp === BACKEND_TIMEOUT) throw bindingError("MTLS_UPSTREAM_TIMEOUT");
    if (resp instanceof Error) throw bindingError("BINDING_BACKEND_UNAVAILABLE");

    // Typed provider errors reject the tenant's fetch with the stable
    // code — distinguishable per upstream condition (the certificate
    // validity window errors among them). The provider strips its
    // error-marker namespace from relayed upstream bytes, so the
    // header is unforgeable by the upstream host.
    const errorCode = resp.headers.get("x-open-compute-error-code");
    if (errorCode !== null) throw bindingError(errorCode);

    // 101/204/304 carry no body; reconstructing them with the stream
    // would throw, so detach (and cancel) first.
    if (resp.status === 101 || resp.status === 204 || resp.status === 304) {
      resp.body?.cancel().catch(() => {});
      return new Response(null, {
        status: resp.status,
        statusText: resp.statusText,
        headers: downstreamHeaders(resp.headers),
      });
    }
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: downstreamHeaders(resp.headers),
    });
  }
}
