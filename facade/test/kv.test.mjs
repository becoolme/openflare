import "./shims/register.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {
  DIGEST,
  assertBindingError,
  assertIdentityHeaders,
  bytes,
  errorResponse,
  jsonResponse,
  kvb1,
  kvs1,
  kvJson,
  makeBackend,
  makeProps,
  facadeModule,
} from "./helpers.mjs";

const { KVNamespace } = await import(facadeModule("facade-kv.js"));

function kv(handler, props = makeProps()) {
  const { fetcher, requests } = makeBackend(handler);
  const ns = new KVNamespace({ props }, { BINDING_BACKEND: fetcher });
  return { ns, requests };
}

const KV_PATH = (props, op) =>
  `http://binding-backend/internal/bindings/v1/kv/${props.bindingId}/${op}`;

test("get(text) issues POST get with identity headers and decodes KVS1", async () => {
  const props = makeProps();
  const { ns, requests } = kv(() => kvs1(bytes("hello")), props);
  assert.equal(await ns.get("k1"), "hello");
  assert.equal(requests.length, 1);
  const req = requests[0];
  assert.equal(req.url, KV_PATH(props, "get"));
  assert.equal(req.method, "POST");
  assert.equal(
    req.headers["content-type"],
    "application/vnd.open-compute.kv.v1+frame",
  );
  assertIdentityHeaders(req.headers, props);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(req.body)), {
    keys: ["k1"],
  });
});

test("get(json/arrayBuffer/stream) decode paths", async () => {
  const { ns } = kv(() => kvs1(bytes('{"a":1}')));
  assert.deepEqual(await ns.get("k", { type: "json" }), { a: 1 });
  const { ns: ns2 } = kv(() => kvs1(bytes("abc")));
  const buf = await ns2.get("k", { type: "arrayBuffer" });
  assert.deepEqual(new Uint8Array(buf), bytes("abc"));
  const { ns: ns3 } = kv(() => kvs1(bytes("xy")));
  const stream = await ns3.get("k", "stream");
  const text = await new Response(stream).text();
  assert.equal(text, "xy");
});

test("get miss returns null", async () => {
  const { ns } = kv(() => kvs1(null));
  assert.equal(await ns.get("missing"), null);
});

test("get many issues get-many and decodes KVB1 into Map", async () => {
  const props = makeProps();
  const { ns, requests } = kv(
    () => kvb1([{ value: bytes("v1") }, { value: null }, { value: bytes('{"x":2}'), meta: { m: 1 } }]),
    props,
  );
  const result = await ns.get(["a", "b", "c"]);
  assert.ok(result instanceof Map);
  assert.equal(result.get("a"), "v1");
  assert.equal(result.get("b"), null);
  assert.equal(result.get("c"), '{"x":2}');
  assert.equal(requests[0].url, KV_PATH(props, "get-many"));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(requests[0].body)), {
    keys: ["a", "b", "c"],
  });
});

test("getWithMetadata returns value+metadata from KVS1", async () => {
  const { ns } = kv(() => kvs1(bytes("v"), { meta: { tag: "t" }, expiresMs: 1893456000000n }));
  const result = await ns.getWithMetadata("k");
  assert.deepEqual(result, {
    value: "v",
    metadata: { tag: "t" },
    cacheStatus: null,
  });
});

test("put sends framed header+value and honors options", async () => {
  const props = makeProps();
  const { ns, requests } = kv(() => new Response(null, { status: 200 }), props);
  await ns.put("k", "value-9", { expirationTtl: 120, metadata: { a: 1 } });
  assert.equal(requests.length, 1);
  const req = requests[0];
  assert.equal(req.url, KV_PATH(props, "put"));
  const view = new DataView(req.body.buffer, req.body.byteOffset, req.body.byteLength);
  const headerLen = view.getUint32(0);
  const header = JSON.parse(
    new TextDecoder().decode(req.body.subarray(4, 4 + headerLen)),
  );
  assert.deepEqual(header, {
    key: "k",
    expirationTtl: 120,
    metadata: { a: 1 },
    metadataPresent: true,
  });
  assert.deepEqual(req.body.subarray(4 + headerLen), bytes("value-9"));
});

test("delete sends delete op with key json", async () => {
  const props = makeProps();
  const { ns, requests } = kv(() => new Response(null, { status: 200 }), props);
  await ns.delete("k");
  assert.equal(requests[0].url, KV_PATH(props, "delete"));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(requests[0].body)), {
    key: "k",
  });
});

test("list sends prefix/limit/cursor and maps response", async () => {
  const props = makeProps();
  const { ns, requests } = kv(
    () =>
      kvJson({
        keys: [
          { name: "a", expiration: 1893456000, metadata: { x: 1 } },
          { name: "b", expiration: null, metadata: null },
        ],
        list_complete: false,
        cursor: "cursor-1",
      }),
    props,
  );
  const result = await ns.list({ prefix: "a", limit: 10 });
  assert.equal(requests[0].url, KV_PATH(props, "list"));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(requests[0].body)), {
    prefix: "a",
    limit: 10,
    cursor: null,
  });
  assert.deepEqual(result, {
    keys: [{ name: "a", expiration: 1893456000, metadata: { x: 1 } }, { name: "b" }],
    list_complete: false,
    cursor: "cursor-1",
    cacheStatus: null,
  });
});

test("backend error code maps to typed binding error", async () => {
  const { ns, requests } = kv(() => errorResponse("KV_KEY_INVALID", 400));
  await assertBindingError(ns.get("k"), "KV_KEY_INVALID");
  assert.equal(requests.length, 1);
});

test("backend failure without error header maps to BINDING_PROTOCOL_ERROR", async () => {
  const { ns } = kv(() => new Response("oops", { status: 500 }));
  await assertBindingError(ns.get("k"), "BINDING_PROTOCOL_ERROR");
});

test("permissions.read=false rejects before any request", async () => {
  const props = makeProps({ permissions: { read: false, write: true } });
  const { ns, requests } = kv(() => kvs1(bytes("v")), props);
  await assertBindingError(ns.get("k"), "BINDING_PERMISSION_DENIED");
  assert.equal(requests.length, 0);
});

test("permissions.write=false rejects put before any request", async () => {
  const props = makeProps({ permissions: { read: true, write: false } });
  const { ns, requests } = kv(() => new Response(null, { status: 200 }), props);
  await assertBindingError(ns.put("k", "v"), "BINDING_PERMISSION_DENIED");
  assert.equal(requests.length, 0);
});

test("missing props fail closed at construction, no request issued", async () => {
  for (const bad of [
    undefined,
    {},
    makeProps({ workerId: 1 }),
    makeProps({ namespaceResourceId: "" }),
    makeProps({ bindingId: null }),
    makeProps({ versionId: 42 }),
    makeProps({ descriptorSha256: "AB".repeat(32) }),
    makeProps({ descriptorSha256: "z".repeat(64) }),
    makeProps({ resourceSpecGeneration: 0 }),
    makeProps({ resourceSpecGeneration: 1.5 }),
    makeProps({ resourceSpecGeneration: "9" }),
    makeProps({ instanceId: "" }),
    { ...makeProps(), permissions: { read: "yes", write: true } },
  ]) {
    const { fetcher, requests } = makeBackend(() => kvs1(bytes("v")));
    assert.throws(
      () => new KVNamespace({ props: bad }, { BINDING_BACKEND: fetcher }),
      (error) => error.stableCode === "BINDING_PROTOCOL_ERROR",
      `props ${JSON.stringify(bad)} must be rejected`,
    );
    assert.equal(requests.length, 0);
  }
});

test("client-side validation errors never reach the backend", async () => {
  const { ns, requests } = kv(() => kvs1(bytes("v")));
  await assertBindingError(ns.get(""), "KV_KEY_INVALID");
  await assertBindingError(ns.get("."), "KV_KEY_INVALID");
  await assertBindingError(ns.get("k", { type: "bogus" }), "KV_INVALID_OPTIONS");
  await assertBindingError(ns.list({ limit: 0 }), "KV_INVALID_OPTIONS");
  assert.equal(requests.length, 0);
});

test("fetch() entrypoint serves the native KV wire (list)", async () => {
  const { ns } = kv(() =>
    kvJson({ keys: [{ name: "a", expiration: null, metadata: null }], list_complete: true, cursor: null }),
  );
  const response = await ns.fetch(
    new Request("http://fake-host/?key_count_limit=10"),
  );
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.keys.length, 1);
  assert.equal(body.keys[0].name, "a");
});

test("explicit cacheTtl caches reads and writes invalidate them", async () => {
  const props = makeProps();
  let gets = 0;
  const { ns } = kv((req) => {
    if (req.url.endsWith("/get")) {
      gets++;
      return kvs1(bytes("cached"));
    }
    return new Response(null, { status: 200 });
  }, props);
  assert.equal(await ns.get("k", { cacheTtl: 60 }), "cached");
  assert.equal(await ns.get("k", { cacheTtl: 60 }), "cached");
  assert.equal(gets, 1);
  await ns.put("k", "next");
  assert.equal(await ns.get("k", { cacheTtl: 60 }), "cached");
  assert.equal(gets, 2);
});

for (const method of ["get", "getWithMetadata"]) {
  for (const [label, keyLifetimeMs, cacheTtl] of [
    ["key expiration", 60_000, 300],
    ["shorter cacheTtl", 120_000, 30],
    ["cacheTtl on a persistent key", null, 30],
  ]) {
    test(`${method} stops serving the cached entry at ${label}`, async (t) => {
      const start = Date.UTC(2030, 0, 1);
      let now = start;
      t.mock.method(Date, "now", () => now);
      const expiresAt = keyLifetimeMs === null ? null : start + keyLifetimeMs;
      const deadline = Math.min(expiresAt ?? Infinity, start + cacheTtl * 1000);
      const key = `${method}-${label}`;
      const { ns, requests } = kv((_req, index) => {
        if (expiresAt !== null && now >= expiresAt) return kvs1(null);
        const version = index + 1;
        return kvs1(bytes(JSON.stringify({ version })), {
          expiresMs: expiresAt ?? -1,
          meta: { version },
        });
      });
      const read = () => ns[method](key, { type: "json", cacheTtl });
      const expected = (version) => {
        const value = version === null ? null : { version };
        return method === "get" ? value : { value, metadata: value, cacheStatus: null };
      };
      assert.deepEqual(await read(), expected(1));
      now = deadline - 1;
      assert.deepEqual(await read(), expected(1));
      assert.equal(requests.length, 1);
      now = deadline;
      assert.deepEqual(await read(), expected(now === expiresAt ? null : 2));
      assert.equal(requests.length, 2);
    });
  }
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function readJsonBody(req) {
  return JSON.parse(new TextDecoder().decode(req.body));
}

function readPutBody(req) {
  const view = new DataView(
    req.body.buffer,
    req.body.byteOffset,
    req.body.byteLength,
  );
  const headerLen = view.getUint32(0);
  const header = JSON.parse(
    new TextDecoder().decode(req.body.subarray(4, 4 + headerLen)),
  );
  const value = new TextDecoder().decode(req.body.subarray(4 + headerLen));
  return { key: header.key, value };
}

function expectedResult(method, value, metadata = null) {
  return method === "get" ? value : { value, metadata, cacheStatus: null };
}

function pausedReadBackend(paused, release) {
  let stored = "old";
  let reads = 0;
  let delayNext = true;
  const handler = async (req) => {
    if (req.url.endsWith("/get") || req.url.endsWith("/get-with-metadata")) {
      const snapshot = stored;
      reads++;
      if (delayNext) {
        delayNext = false;
        paused.resolve();
        await release.promise;
      }
      return kvs1(snapshot === null ? null : bytes(snapshot));
    }
    if (req.url.endsWith("/put")) {
      stored = "new";
      return new Response(null, { status: 200 });
    }
    if (req.url.endsWith("/delete")) {
      stored = null;
      return new Response(null, { status: 200 });
    }
    assert.fail(`unexpected request ${req.url}`);
  };
  return { handler, readCount: () => reads };
}

for (const method of ["get", "getWithMetadata"]) {
  for (const write of ["put", "delete"]) {
    test(`${write} stops a paused ${method} read from caching the old value`, async () => {
      const props = makeProps({
        namespaceResourceId: `ns-paused-${method}-${write}`,
      });
      const paused = deferred();
      const release = deferred();
      const backend = pausedReadBackend(paused, release);
      const { ns } = kv(backend.handler, props);
      const options = { cacheTtl: 60 };

      const delayed = ns[method]("k", options);
      await paused.promise;
      if (write === "put") await ns.put("k", "new");
      else await ns.delete("k");
      release.resolve();
      assert.deepEqual(await delayed, expectedResult(method, "old"));

      const expected = write === "put" ? "new" : null;
      const beforeRead = backend.readCount();
      assert.deepEqual(await ns[method]("k", options), expectedResult(method, expected));
      assert.equal(backend.readCount(), beforeRead + 1);
      if (write === "put") {
        const beforeCached = backend.readCount();
        assert.deepEqual(await ns[method]("k", options), expectedResult(method, expected));
        assert.equal(backend.readCount(), beforeCached);
      }
      const beforeUncached = backend.readCount();
      assert.deepEqual(await ns[method]("k"), expectedResult(method, expected));
      assert.equal(backend.readCount(), beforeUncached + 1);
    });
  }
}

for (const method of ["get", "getWithMetadata"]) {
  for (const write of ["put", "delete"]) {
    test(`a fresh cached ${method} read is not overwritten by an older paused read after ${write}`, async () => {
      const props = makeProps({
        namespaceResourceId: `ns-fresh-${method}-${write}`,
      });
      const paused = deferred();
      const release = deferred();
      const backend = pausedReadBackend(paused, release);
      const { ns } = kv(backend.handler, props);
      const options = { cacheTtl: 60 };

      const delayed = ns[method]("k", options);
      await paused.promise;
      if (write === "put") await ns.put("k", "new");
      else await ns.delete("k");

      const expected = write === "put" ? "new" : null;
      assert.deepEqual(await ns[method]("k", options), expectedResult(method, expected));
      const readCount = backend.readCount();
      release.resolve();
      assert.deepEqual(await delayed, expectedResult(method, "old"));
      assert.deepEqual(await ns[method]("k", options), expectedResult(method, expected));
      if (write === "put") assert.equal(backend.readCount(), readCount);
    });
  }
}

for (const method of ["get", "getWithMetadata"]) {
  for (const write of ["put", "delete"]) {
    test(`a write on another reader of the same scope fences a paused ${method} read (${write})`, async () => {
      const props = makeProps({
        namespaceResourceId: `ns-shared-${method}-${write}`,
      });
      const stored = new Map([
        ["k", "old"],
        ["other", "kept"],
      ]);
      const paused = deferred();
      const release = deferred();
      let reads = 0;
      let delayNext = true;
      const handler = async (req) => {
        if (req.url.endsWith("/get") || req.url.endsWith("/get-with-metadata")) {
          const [key] = readJsonBody(req).keys;
          const snapshot = stored.get(key);
          reads++;
          if (key === "k" && delayNext) {
            delayNext = false;
            paused.resolve();
            await release.promise;
          }
          return kvs1(snapshot === undefined ? null : bytes(snapshot));
        }
        if (req.url.endsWith("/put")) {
          const { key, value } = readPutBody(req);
          stored.set(key, value);
          return new Response(null, { status: 200 });
        }
        if (req.url.endsWith("/delete")) {
          stored.delete(readJsonBody(req).key);
          return new Response(null, { status: 204 });
        }
        assert.fail(`unexpected request ${req.url}`);
      };
      const { ns: reader } = kv(handler, props);
      const { ns: writer } = kv(handler, props);
      const options = { cacheTtl: 60 };

      assert.deepEqual(
        await reader[method]("other", options),
        expectedResult(method, "kept"),
      );
      const delayed = reader[method]("k", options);
      await paused.promise;
      if (write === "put") await writer.put("k", "new");
      else await writer.delete("k");
      release.resolve();
      assert.deepEqual(await delayed, expectedResult(method, "old"));

      const expected = write === "put" ? "new" : null;
      assert.deepEqual(
        await writer[method]("k", options),
        expectedResult(method, expected),
      );
      assert.deepEqual(
        await reader[method]("k", options),
        expectedResult(method, expected),
      );
      const beforeOther = reads;
      assert.deepEqual(
        await reader[method]("other", options),
        expectedResult(method, "kept"),
      );
      assert.equal(reads, beforeOther);
    });
  }
}

test("a write preserves unrelated cached keys and their expiration deadlines", async (t) => {
  const start = Date.UTC(2030, 0, 1);
  let now = start;
  t.mock.method(Date, "now", () => now);
  const props = makeProps({ namespaceResourceId: "ns-unrelated-deadline" });
  const stored = new Map([
    ["keep", "kept"],
    ["target", "old"],
  ]);
  const reads = [];
  const { ns } = kv((req) => {
    if (req.url.endsWith("/get")) {
      const [key] = readJsonBody(req).keys;
      reads.push(key);
      const value = stored.get(key);
      return kvs1(value === undefined ? null : bytes(value));
    }
    if (req.url.endsWith("/put")) {
      const { key, value } = readPutBody(req);
      stored.set(key, value);
      return new Response(null, { status: 200 });
    }
    assert.fail(`unexpected request ${req.url}`);
  }, props);
  const ttl = 30;
  const options = { cacheTtl: ttl };

  assert.equal(await ns.get("keep", options), "kept");
  assert.equal(await ns.get("target", options), "old");
  await ns.put("target", "new");
  assert.equal(await ns.get("target", options), "new");

  now = start + ttl * 1000 - 1;
  const beforeUnrelated = reads.length;
  assert.equal(await ns.get("keep", options), "kept");
  assert.equal(reads.length, beforeUnrelated);
  now = start + ttl * 1000;
  assert.equal(await ns.get("keep", options), "kept");
  assert.equal(reads.length, beforeUnrelated + 1);
});

test("write invalidation preserves a cached key that ends with the target key", async () => {
  const props = makeProps({ namespaceResourceId: "ns-separator-key" });
  let reads = 0;
  const { ns } = kv((req) => {
    if (req.url.endsWith("/get")) {
      reads++;
      return kvs1(bytes("value"));
    }
    if (req.url.endsWith("/put")) return new Response(null, { status: 200 });
    assert.fail(`unexpected request ${req.url}`);
  }, props);
  const key = "a\u0001b";
  assert.equal(await ns.get(key, { cacheTtl: 60 }), "value");
  assert.equal(reads, 1);
  await ns.put("b", "other");
  assert.equal(await ns.get(key, { cacheTtl: 60 }), "value");
  assert.equal(reads, 1);
});

for (const method of ["get", "getWithMetadata"]) {
  for (const write of ["put", "delete"]) {
    test(`failed ${write} does not fence a paused ${method} read`, async () => {
      const props = makeProps({
        namespaceResourceId: `ns-failed-${method}-${write}`,
      });
      const paused = deferred();
      const release = deferred();
      const backend = pausedReadBackend(paused, release);
      const { ns } = kv(async (req, index) => {
        if (
          req.url.endsWith("/put") ||
          req.url.endsWith("/delete")
        ) {
          return new Response("oops", { status: 500 });
        }
        return backend.handler(req, index);
      }, props);
      const options = { cacheTtl: 60 };

      const delayed = ns[method]("k", options);
      await paused.promise;
      await assertBindingError(
        write === "put" ? ns.put("k", "new") : ns.delete("k"),
        "BINDING_PROTOCOL_ERROR",
      );
      release.resolve();
      assert.deepEqual(await delayed, expectedResult(method, "old"));
      const beforeRead = backend.readCount();
      assert.deepEqual(
        await ns[method]("k", options),
        expectedResult(method, "old"),
      );
      assert.equal(backend.readCount(), beforeRead);
    });
  }
}
