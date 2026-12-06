import "./shims/register.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { makeProps, makeBackend, facadeModule } from "./helpers.mjs";

const { AiFacade } = await import(facadeModule("facade-ai.js"));

function makeFacade(propsOverrides = {}, handler = null) {
  const backend = makeBackend(
    handler ?? (async () => new Response('{"response":"ok"}', {
      headers: { "content-type": "application/json" },
    })),
  );
  const env = { BINDING_BACKEND: backend.fetcher };
  const facade = new AiFacade({ props: makeProps(propsOverrides) }, env);
  return { facade, backend };
}

function runRequest(body = { inputs: { prompt: "hi" }, options: {} }) {
  return new Request("http://ai/run?version=3", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "cf-consn-model-id": "@cf/meta/llama-3.1-8b-instruct",
    },
    body: JSON.stringify(body),
  });
}

test("POST /run forwards to provider with signed identity headers", async () => {
  let seen;
  const { facade } = makeFacade({}, async (record) => {
    seen = record;
    return new Response('{"response":"hello"}', {
      headers: { "content-type": "application/json" },
    });
  });
  const resp = await facade.fetch(runRequest());
  assert.equal(resp.status, 200);
  assert.equal(await resp.text(), '{"response":"hello"}');
  // bindingId from signed props, route leaf `run`, query preserved.
  assert.match(seen.url, /\/internal\/bindings\/v1\/ai\/w-alpha-1~KV\/run\?version=3/);
  assert.equal(seen.headers["x-open-compute-binding-id"], "w-alpha-1~KV");
  assert.equal(seen.headers["x-open-compute-worker-id"], "w-alpha-1");
  assert.equal(seen.headers["x-open-compute-version-id"], "w-alpha-1:v3");
  // model id header preserved — the provider's adapter needs it.
  assert.equal(seen.headers["cf-consn-model-id"], "@cf/meta/llama-3.1-8b-instruct");
  // request id minted.
  assert.ok(seen.headers["x-open-compute-request-id"]);
  assert.equal(JSON.parse(new TextDecoder().decode(seen.body)).inputs.prompt, "hi");
});

test("inbound x-of-*/x-open-compute-* forgery headers are stripped", async () => {
  let seen;
  const { facade } = makeFacade({}, async (record) => {
    seen = record;
    return new Response("{}", { headers: { "content-type": "application/json" } });
  });
  const req = runRequest();
  req.headers.set("x-of-evil", "1");
  req.headers.set("x-open-compute-instance-id", "forged");
  await facade.fetch(req);
  assert.equal(seen.headers["x-of-evil"], undefined);
  // the forged identity header is stripped; the props-signed set carries
  // no instance id and the forged value never survives.
  assert.equal(seen.headers["x-open-compute-instance-id"], undefined);
});

test("POST /ai-gateway/run maps to the same provider run op", async () => {
  let seen;
  const { facade } = makeFacade({}, async (record) => {
    seen = record;
    return new Response("{}", { headers: { "content-type": "application/json" } });
  });
  const req = new Request("http://ai/ai-gateway/run?version=3", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ inputs: {}, options: {} }),
  });
  const resp = await facade.fetch(req);
  assert.equal(resp.status, 200);
  assert.match(seen.url, /\/run\?version=3/);
});

test("GET /ai-api/models/search forwards as models op without a body", async () => {
  let seen;
  const { facade } = makeFacade({}, async (record) => {
    seen = record;
    return new Response('{"models":[]}', {
      headers: { "content-type": "application/json" },
    });
  });
  const resp = await facade.fetch(new Request("http://ai/ai-api/models/search"));
  assert.equal(resp.status, 200);
  assert.match(seen.url, /\/internal\/bindings\/v1\/ai\/w-alpha-1~KV\/models/);
  assert.equal(seen.method, "GET");
  assert.equal(seen.body, null);
});

test("unknown route returns typed 404", async () => {
  const { facade } = makeFacade();
  const resp = await facade.fetch(new Request("http://ai/bogus", { method: "POST" }));
  assert.equal(resp.status, 404);
  const body = await resp.json();
  assert.equal(body.errors[0].code, 5002);
});

test("websocket upgrade is rejected", async () => {
  const { facade } = makeFacade();
  const resp = await facade.fetch(
    new Request("http://ai/run", { method: "POST", headers: { upgrade: "websocket" } }),
  );
  assert.equal(resp.status, 400);
});

test("oversize POST body returns typed 413", async () => {
  const { facade } = makeFacade();
  const huge = "x".repeat(9 * 1024 * 1024);
  const resp = await facade.fetch(
    new Request("http://ai/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ inputs: { prompt: huge } }),
    }),
  );
  assert.equal(resp.status, 413);
  const body = await resp.json();
  assert.equal(body.errors[0].code, 5001);
});

test("backend transport error surfaces as typed 502", async () => {
  const failing = makeFacade({}, async () => {
    throw new Error("connection reset");
  });
  const resp = await failing.facade.fetch(runRequest());
  assert.equal(resp.status, 502);
  const body = await resp.json();
  assert.equal(body.errors[0].code, 5003);
});

test("streaming provider response passes through unbuffered", async () => {
  const sse = 'data: {"response":"tok"}\n\ndata: [DONE]\n\n';
  const { facade } = makeFacade({}, async () => {
    return new Response(sse, { headers: { "content-type": "text/event-stream" } });
  });
  const resp = await facade.fetch(runRequest());
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("content-type"), "text/event-stream");
  assert.equal(await resp.text(), sse);
});
