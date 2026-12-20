// facade-mtls: target metadata forwarding, forgery stripping, egress
// policy parity, typed error propagation and response relay.
// Tests import the PUBLISHED dist bytes — never the .ts sources.
import "./shims/register.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {
  makeBackend,
  makeProps,
  jsonResponse,
  errorResponse,
  facadeModule,
} from "./helpers.mjs";

const { MtlsCertificate } = await import(facadeModule("facade-mtls.js"));

// Canonical wire shape — the full key set the host renders (the parser
// fails closed on partial documents).
const POLICY = {
  allowedPorts: [80, 443],
  allow: [{ host: "mtls.internal.example", port: 443 }],
  denyNames: ["blocked.example"],
  internalTcpAllow: [],
  internalTcpTargets: [],
  requestTimeoutMs: 45_000,
  tcpAllowedPorts: [],
  tcpConnectTimeoutMs: 10_000,
  tcpIdleTimeoutMs: 60_000,
  tcpMaxConcurrent: 4,
};
const POLICY_JSON = JSON.stringify(POLICY);

function mtls(
  props = makeProps({
    bindingId: "w-alpha-1~MTLS",
    namespaceResourceId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
  }),
  handler,
  env = {},
) {
  const { fetcher, requests } = makeBackend(
    handler ??
      (() =>
        new Response("upstream-body", {
          status: 200,
          headers: { "content-type": "text/plain", "x-upstream": "yes" },
        })),
  );
  const binding = new MtlsCertificate(
    { props },
    { BINDING_BACKEND: fetcher, OF_EGRESS_POLICY: POLICY_JSON, ...env },
  );
  return { binding, requests };
}

const PROVIDER_PATH = "/internal/bindings/v1/mtls/w-alpha-1~MTLS/fetch";

test("fetch forwards target metadata and body to the provider route", async () => {
  const { binding, requests } = mtls();
  const out = await binding.fetch("https://api.example.com/thing?q=1", {
    method: "post",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ a: 1 }),
  });
  assert.equal(out.status, 200);
  assert.equal(requests.length, 1);
  const req = requests[0];
  assert.equal(req.method, "POST");
  assert.ok(req.url.endsWith(PROVIDER_PATH), req.url);
  assert.equal(req.headers["x-of-mtls-url"], "https://api.example.com/thing?q=1");
  assert.equal(req.headers["x-of-mtls-method"], "POST");
  assert.equal(req.headers["x-of-mtls-timeout-ms"], "45000");
  assert.equal(req.headers["x-of-mtls-allow-nonpublic"], undefined);
  assert.ok(req.headers["x-open-compute-request-id"]);
  // tenant headers ride along, minus framing
  assert.equal(req.headers["content-type"], "application/json");
  assert.equal(new TextDecoder().decode(req.body), JSON.stringify({ a: 1 }));
});

test("input Request object contributes method, headers and body", async () => {
  const { binding, requests } = mtls();
  const source = new Request("https://api.example.com/", {
    method: "PUT",
    headers: { "x-tenant": "1" },
    body: "abc",
  });
  await binding.fetch(source);
  const req = requests[0];
  assert.equal(req.headers["x-of-mtls-method"], "PUT");
  assert.equal(req.headers["x-tenant"], "1");
  assert.equal(new TextDecoder().decode(req.body), "abc");
});

test("init.headers replaces rather than merges input Request headers", async () => {
  const { binding, requests } = mtls();
  const source = new Request("https://api.example.com/", {
    method: "PUT",
    headers: {
      authorization: "Bearer old",
      "x-tenant": "1",
      "content-type": "text/plain",
    },
    body: "abc",
  });
  await binding.fetch(source, { headers: { "x-init": "2" } });
  const req = requests[0];
  assert.equal(req.headers["x-init"], "2");
  assert.equal(req.headers.authorization, undefined);
  assert.equal(req.headers["x-tenant"], undefined);
  assert.equal(req.headers["content-type"], undefined);
  // The body still comes from the input Request when init does not carry one.
  assert.equal(new TextDecoder().decode(req.body), "abc");
});

test("forgery headers never reach the provider", async () => {
  const { binding, requests } = mtls();
  await binding.fetch("https://api.example.com/", {
    headers: {
      "x-of-mtls-url": "https://evil.example/",
      "x-of-mtls-allow-nonpublic": "1",
      "x-open-compute-tenant-id": "other-tenant",
      "x-open-compute-request-id": "forged",
    },
  });
  const req = requests[0];
  assert.equal(req.headers["x-of-mtls-url"], "https://api.example.com/");
  assert.equal(req.headers["x-of-mtls-allow-nonpublic"], undefined);
  assert.equal(req.headers["x-open-compute-tenant-id"], undefined);
  assert.notEqual(req.headers["x-open-compute-request-id"], "forged");
});

test("hop-by-hop and framing headers are stripped", async () => {
  const { binding, requests } = mtls();
  await binding.fetch("https://api.example.com/", {
    headers: {
      host: "forged.example",
      "content-length": "1",
      connection: "keep-alive",
      "keep-alive": "timeout=5",
      "transfer-encoding": "chunked",
      upgrade: "h2c",
    },
  });
  const req = requests[0];
  for (const h of ["host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade"]) {
    assert.equal(req.headers[h], undefined, h);
  }
});

test("Connection-nominated hop-by-hop headers are stripped", async () => {
  const { binding, requests } = mtls();
  const headers = new Headers({
    "x-kept": "yes",
    "x-custom-hop": "drop-me",
    "x-second-hop": "drop-me-too",
  });
  headers.append("connection", "x-custom-hop, X-Second-Hop");
  headers.append("connection", "x-third-hop");
  headers.set("x-third-hop", "drop-me-three");
  await binding.fetch("https://api.example.com/", { headers });
  const req = requests[0];
  assert.equal(req.headers["connection"], undefined);
  assert.equal(req.headers["x-custom-hop"], undefined);
  assert.equal(req.headers["x-second-hop"], undefined);
  assert.equal(req.headers["x-third-hop"], undefined);
  assert.equal(req.headers["x-kept"], "yes");
});

test("Connection-nominated response headers are stripped", async () => {
  const { binding } = mtls(undefined, () =>
    new Response("payload", {
      status: 200,
      headers: {
        connection: "x-upstream-hop, x-other-hop",
        "x-upstream-hop": "drop-me",
        "x-other-hop": "drop-me-too",
        "x-kept-hop": "yes",
      },
    }),
  );
  const out = await binding.fetch("https://api.example.com/");
  assert.equal(out.headers.get("connection"), null);
  assert.equal(out.headers.get("x-upstream-hop"), null);
  assert.equal(out.headers.get("x-other-hop"), null);
  assert.equal(out.headers.get("x-kept-hop"), "yes");
});

test("GET and HEAD reject a body", async () => {
  const { binding } = mtls();
  await assert.rejects(() => binding.fetch("https://api.example.com/", { body: "x" }), /MTLS_BODY_NOT_ALLOWED/);
});

test("CONNECT/TRACE/TRACK and non-token methods are rejected", async () => {
  const { binding, requests } = mtls();
  for (const method of ["CONNECT", "TRACE", "TRACK", "bad method"]) {
    await assert.rejects(
      () => binding.fetch("https://api.example.com/", { method }),
      /MTLS_METHOD_INVALID/,
      method,
    );
  }
  assert.equal(requests.length, 0);
});

test("an invalid target url rejects before any backend call", async () => {
  const { binding, requests } = mtls();
  await assert.rejects(() => binding.fetch("not a url"), /MTLS_URL_INVALID/);
  assert.equal(requests.length, 0);
});

test("egress-denied targets answer the 403 surface without a backend call", async () => {
  const { binding, requests } = mtls();
  const out = await binding.fetch("https://blocked.example/");
  assert.equal(out.status, 403);
  const body = await out.json();
  assert.equal(body.error, "EGRESS_DENIED");
  assert.equal(requests.length, 0);
});

test("denied ports answer 403 like plain fetch would", async () => {
  const { binding, requests } = mtls();
  const out = await binding.fetch("https://api.example.com:8443/");
  assert.equal(out.status, 403);
  assert.equal(requests.length, 0);
});

test("allowlisted (host,port) targets mint the non-public grant", async () => {
  const { binding, requests } = mtls();
  await binding.fetch("https://mtls.internal.example/");
  assert.equal(requests[0].headers["x-of-mtls-allow-nonpublic"], "1");
});

test("non-allowlisted targets never mint the grant", async () => {
  const { binding, requests } = mtls();
  await binding.fetch("https://api.example.com/");
  assert.equal(requests[0].headers["x-of-mtls-allow-nonpublic"], undefined);
});

test("typed provider errors reject the tenant fetch with the stable code", async () => {
  const { binding } = mtls(
    undefined,
    () => errorResponse("MTLS_CERTIFICATE_EXPIRED", 422),
  );
  await assert.rejects(
    () => binding.fetch("https://api.example.com/"),
    /MTLS_CERTIFICATE_EXPIRED/,
  );
});

test("upstream response status, headers and body relay to the tenant", async () => {
  const { binding } = mtls(undefined, () =>
    new Response("payload", {
      status: 418,
      headers: {
        "content-type": "text/plain",
        "x-upstream-marker": "yes",
        // upstream must never smuggle internal namespaces at the tenant
        // (x-open-compute-error-code cannot appear here in production:
        // the provider strips its whole namespace from relayed bytes,
        // which is what makes the facade's error check unforgeable)
        "x-of-debug": "nope",
        connection: "close",
      },
    }),
  );
  const out = await binding.fetch("https://api.example.com/");
  assert.equal(out.status, 418);
  assert.equal(await out.text(), "payload");
  assert.equal(out.headers.get("x-upstream-marker"), "yes");
  assert.equal(out.headers.get("x-of-debug"), null);
  assert.equal(out.headers.get("connection"), null);
});

test("redirects pass through unhandled (manual semantics)", async () => {
  const { binding, requests } = mtls(undefined, () =>
    new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } }),
  );
  const out = await binding.fetch("https://api.example.com/");
  assert.equal(out.status, 302);
  assert.equal(out.headers.get("location"), "https://elsewhere.example/");
  assert.equal(requests.length, 1);
});

test("204/304 responses relay without a body", async () => {
  const { binding } = mtls(undefined, () => new Response(null, { status: 204 }));
  const out = await binding.fetch("https://api.example.com/");
  assert.equal(out.status, 204);
  assert.equal(await out.text(), "");
});
