// @openflare/test-server lifecycle tests against a fake `of`
// binary (test/fake-of.mjs) that speaks the `of dev --test`
// contract. These run anywhere Node does; the real-stack proof is
// examples/test-server under the real-workerd CI job.

import assert from "node:assert/strict";
import { chmod, copyFile, mkdtemp, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { createTestServer } from "../index.js";

const here = dirname(fileURLToPath(import.meta.url));

async function fakeOfBin(t) {
  const dir = await mkdtemp(join(tmpdir(), "of-fake-bin-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = join(dir, "of");
  await copyFile(join(here, "fake-of.mjs"), bin);
  await chmod(bin, 0o755);
  return bin;
}

async function fakeServer(t, extra = {}) {
  const bin = await fakeOfBin(t);
  const server = createTestServer({
    workers: [{ projectDir: here, vars: { GREETING: "hi" } }],
    ofBin: bin,
    readyTimeoutMs: 15_000,
    closeTimeoutMs: 2_000,
    ...extra,
  });
  t.after(() => server.close());
  return server;
}

async function bodyJson(res) {
  return JSON.parse(await res.text());
}

test("listen, fetch, captured logs, and close remove the owned root", async (t) => {
  const server = await fakeServer(t);
  await assert.rejects(server.fetch("/"), /not listening/);

  await server.listen();
  // Idempotent while listening.
  await server.listen();
  assert.match(server.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.match(server.mgmt, /^http:\/\/127\.0\.0\.1:\d+$/);
  const root = server.root;
  assert.ok(root && existsSync(join(root, "state.json")), `root kept state: ${root}`);

  assert.deepEqual(await bodyJson(await server.fetch("/")), { count: 1 });
  assert.deepEqual(await bodyJson(await server.fetch("/")), { count: 2 });

  // Request inputs are retargeted onto this server's origin.
  assert.deepEqual(
    await bodyJson(await server.fetch(new Request("http://localhost:9999/"))),
    { count: 3 },
  );
  assert.deepEqual(
    await bodyJson(
      await server.fetch(new Request("http://localhost:9999/"), {
        method: "POST",
        body: "payload",
      }),
    ),
    { count: 4 },
  );

  const logged = await server.fetch("/log");
  assert.equal(await logged.text(), "logged");
  const record = await server.waitForLog("hello from worker");
  assert.equal(record.level, "log");
  assert.equal(server.getLogs().length, 1);
  assert.equal(server.logs.length, 1);

  const url = server.url;
  await server.close();
  assert.equal(server.url, null);
  assert.equal(server.root, null);
  assert.ok(!existsSync(root), "owned temp root must be removed on close");
  await assert.rejects(globalThis.fetch(url), "port must be closed after close");
  // close() is idempotent.
  await server.close();
});

test("reset wipes state and clears logs, then serves again", async (t) => {
  const server = await fakeServer(t);
  await server.listen();
  assert.deepEqual(await bodyJson(await server.fetch("/")), { count: 1 });
  await server.fetch("/log");
  await server.waitForLog("hello from worker");

  await server.reset();
  assert.equal(server.getLogs().length, 0, "reset clears captured logs");
  assert.ok(server.url, "server is listening again after reset");
  assert.deepEqual(await bodyJson(await server.fetch("/")), { count: 1 });
});

test("startup failure rejects listen() with the child stderr, quickly", async (t) => {
  const bin = await fakeOfBin(t);
  const server = createTestServer({
    workers: [{ projectDir: here }],
    ofBin: bin,
    devArgs: ["--fake-fail"],
    readyTimeoutMs: 15_000,
  });
  t.after(() => server.close());
  await assert.rejects(server.listen(), /fake: bad config/);
});

test("close() during a hung startup settles listen() promptly", async (t) => {
  const bin = await fakeOfBin(t);
  const server = createTestServer({
    workers: [{ projectDir: here }],
    ofBin: bin,
    devArgs: ["--fake-hang"],
    readyTimeoutMs: 60_000,
    closeTimeoutMs: 2_000,
  });
  t.after(() => server.close());
  // Capture the rejection up front so it is never unhandled while
  // close() is in flight.
  const listening = server.listen().catch((e) => e);
  // Let the child spawn, then close underneath it: close must not
  // wait for the 60s ready timeout.
  await new Promise((res) => setTimeout(res, 300));
  const closed = Promise.race([
    server.close().then(() => "closed"),
    new Promise((res) => {
      const t = setTimeout(() => res("hung"), 10_000);
      t.unref?.();
    }),
  ]);
  assert.equal(await closed, "closed");
  const err = await listening;
  assert.match(String(err && err.message), /exited before ready/);
});

test("a missing of binary rejects listen() instead of hanging", async (t) => {
  const server = createTestServer({
    workers: [{ projectDir: here }],
    ofBin: join(here, "no-such-of-binary"),
    readyTimeoutMs: 15_000,
  });
  t.after(() => server.close());
  await assert.rejects(server.listen(), /failed to start/);
});

test("two servers in parallel get distinct urls and roots", async (t) => {
  const a = await fakeServer(t);
  const b = await fakeServer(t);
  await Promise.all([a.listen(), b.listen()]);
  assert.notEqual(a.url, b.url);
  assert.notEqual(a.root, b.root);
  assert.deepEqual(await bodyJson(await a.fetch("/")), { count: 1 });
  assert.deepEqual(await bodyJson(await b.fetch("/")), { count: 1 });
  await a.close();
  // Closing one must not disturb the other.
  assert.deepEqual(await bodyJson(await b.fetch("/")), { count: 2 });
});

test("unsupported shapes fail fast at create time", () => {
  assert.throws(
    () => createTestServer({ workers: [{ projectDir: here }, { projectDir: here }] }),
    /multi-worker/,
  );
  assert.throws(
    () => createTestServer({ workers: [{ projectDir: here, bindings: { KV: {} } }] }),
    /binding replacement is not supported/,
  );
  assert.throws(() => createTestServer({ workers: [] }), /non-empty array/);
});
