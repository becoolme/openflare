// Real-stack example for @openflare/test-server: drives the worker
// in this directory on the actual OpenFlare runtime via
// `of dev --test`.
//
// Run it with a built `of` binary:
//
//   OF_BIN=<repo>/target/debug/of node --test examples/test-server/worker.test.mjs
//
// Set OF_WORKERD_BIN to a workerd binary to pass it through;
// otherwise `of dev` resolves the pinned runtime itself. The test
// skips (rather than failing) when OF_BIN is unset, so a plain
// `node --test` sweep over examples/ stays green; CI runs it in the
// real-workerd job where both are provided.
//
// The same lifecycle works unchanged under Vitest or any other
// runner: createTestServer() is plain promises plus fetch.

import assert from "node:assert/strict";
import { dirname } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { createTestServer } from "../../packages/test-server/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const ofBin = process.env.OF_BIN;
const workerd = process.env.OF_WORKERD_BIN;

test(
  "worker on the real runtime: fetch, KV, reset, logs",
  { skip: ofBin ? false : "OF_BIN unset (build of-local --bin of first)" },
  async (t) => {
    const devArgs = workerd
      ? ["--workerd", workerd, "--allow-unpinned-workerd"]
      : [];
    const server = createTestServer({
      workers: [{ projectDir: here, vars: { GREETING: "hello from test" } }],
      ofBin,
      devArgs,
    });
    t.after(() => server.close());

    await server.listen();
    assert.match(server.url, /^http:\/\/127\.0\.0\.1:\d+$/);

    // The explicit var wins over the config var.
    const greeting = await (await server.fetch("/")).json();
    assert.deepEqual(greeting, { greeting: "hello from test" });

    // KV persists across requests on the real stack...
    assert.equal(await (await server.fetch("/kv")).text(), "1");
    assert.equal(await (await server.fetch("/kv")).text(), "2");

    // ...console.log is captured for assertions...
    assert.equal(await (await server.fetch("/log")).text(), "logged");
    const record = await server.waitForLog("hello from worker", {
      timeoutMs: 15_000,
    });
    assert.equal(record.kind, "log");

    // ...and reset() empties storage again.
    await server.reset();
    assert.equal(server.getLogs().length, 0);
    assert.equal(await (await server.fetch("/kv")).text(), "1");
  },
);
