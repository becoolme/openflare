import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  expectationFailures,
  limitedCommand,
  loadCases,
  loadSandbox,
  quotaDims,
  renderConfig,
  renderMarkdown,
  validateCase,
} from "../run.mjs";
import { triggerStream } from "../cases/brotli-cve-2026-111497-decoder-oob/probe.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SANDBOX = path.join(HERE, "..", "sandbox.json");

function sandboxDoc(overrides = {}) {
  const doc = JSON.parse(fs.readFileSync(SANDBOX, "utf8"));
  return { ...doc, ...overrides };
}

function baseCase(overrides = {}) {
  return {
    schemaVersion: 1,
    id: "synthetic-case",
    title: "synthetic",
    advisory: {
      identifiers: ["CVE-0000-0000"],
      component: "v8",
      affected: "< 1",
      fixed: "1",
      source: "https://example.com/advisory",
    },
    steps: [
      {
        name: "probe",
        request: { path: "/probe" },
        expect: { status: 200 },
      },
    ],
    ...overrides,
  };
}

function entryFor(doc, { dir, modules = [] } = {}) {
  return { id: doc.id, doc, ok: true, dir: dir ?? "/nonexistent", modules };
}

test("sandbox.json denies private and local egress", () => {
  const sandbox = loadSandbox(SANDBOX);
  assert.equal(sandbox.network.service, "outbound-network");
  assert.deepEqual(sandbox.network.allow, ["public"]);
  assert.deepEqual(sandbox.network.deny, ["private", "local", "unix", "unix-abstract"]);
  assert.equal(sandbox.network.trustBrowserCas, true);
});

test("loadSandbox rejects a profile that allows private addresses", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "of-sec-test-"));
  const file = path.join(dir, "sandbox.json");
  const doc = sandboxDoc();
  doc.network.deny = ["unix"];
  fs.writeFileSync(file, JSON.stringify(doc));
  assert.throws(() => loadSandbox(file), /must cover private and local/);
});

test("validateCase accepts every checked-in case", () => {
  const entries = loadCases();
  assert.ok(entries.length >= 4, `expected at least 4 cases, found ${entries.length}`);
  for (const entry of entries) {
    assert.equal(entry.ok, true, `${entry.id}: ${entry.errors?.join("; ")}`);
    assert.ok(entry.doc.advisory.identifiers.length > 0);
    assert.match(entry.doc.advisory.source, /^https:\/\//);
    assert.ok(entry.doc.advisory.affected);
    assert.ok(entry.doc.advisory.fixed);
  }
});

test("validateCase rejects a mismatched id, missing source and empty steps", () => {
  const verdict = validateCase(
    baseCase({
      id: "other-id",
      advisory: { ...baseCase().advisory, source: "http://insecure.example" },
      steps: [],
    }),
    "synthetic-case",
  );
  assert.equal(verdict.ok, false);
  assert.ok(verdict.errors.some((e) => /does not match directory/.test(e)));
  assert.ok(verdict.errors.some((e) => /https URL/.test(e)));
  assert.ok(verdict.errors.some((e) => /steps/.test(e)));
});

test("validateCase rejects a step with both a request and a script", () => {
  const verdict = validateCase(
    baseCase({
      steps: [
        {
          name: "ambiguous",
          request: { path: "/probe" },
          script: "probe.mjs",
          expect: { status: 200 },
        },
      ],
    }),
    "synthetic-case",
  );
  assert.equal(verdict.ok, false);
  assert.ok(verdict.errors.some((e) => /exactly one of request or script/.test(e)));
});

test("validateCase rejects a protocol-relative request path", () => {
  const verdict = validateCase(
    baseCase({
      steps: [
        {
          name: "escape",
          request: { path: "//example.com/probe" },
          expect: { status: 200 },
        },
      ],
    }),
    "synthetic-case",
  );
  assert.equal(verdict.ok, false);
  assert.ok(verdict.errors.some((e) => /protocol-relative/.test(e)));
});

test("renderConfig emits the shipped sandbox policy and quota limits", () => {
  const doc = baseCase();
  const rendered = renderConfig(entryFor(doc), { port: 18080, sandbox: sandboxDoc() });
  assert.equal(rendered.ok, true);
  assert.match(rendered.text, /\(name = "outbound-network", network = \(/);
  assert.match(rendered.text, /allow = \["public"\]/);
  assert.match(rendered.text, /deny = \["private", "local", "unix", "unix-abstract"\]/);
  assert.match(rendered.text, /tlsOptions = \(trustBrowserCas = true\)/);
  assert.match(rendered.text, /globalOutbound = \(name = "outbound-network"\)/);
  assert.match(rendered.text, /limits = \(cpuMs = 5000, memoryMb = 256\)/);
  assert.match(rendered.text, /sockets = \[\(name = "http", address = "127\.0\.0\.1:18080"/);
  assert.match(rendered.text, /compatibilityDate = "2026-09-08"/);
});

test("renderConfig omits limits equal to the platform defaults", () => {
  const doc = baseCase({
    quotas: { cpuMs: 50, memoryMb: 128, subrequests: 50, outboundConnections: 16 },
  });
  const rendered = renderConfig(entryFor(doc), { port: 1, sandbox: sandboxDoc() });
  assert.ok(!rendered.text.includes("limits ="));
});

test("renderConfig emits a wasm module exactly as declared", () => {
  const doc = baseCase({
    modules: [
      { name: "worker.js", type: "esModule" },
      { name: "repro.wasm", type: "wasm" },
    ],
  });
  const rendered = renderConfig(entryFor(doc), { port: 1, sandbox: sandboxDoc() });
  assert.match(rendered.text, /\(name = "worker\.js", esModule = embed "worker\.js"\)/);
  assert.match(rendered.text, /\(name = "repro\.wasm", wasm = embed "repro\.wasm"\)/);
});

test("quotaDims mirrors the platform-default omission rule", () => {
  assert.deepEqual(quotaDims({ cpuMs: 50, memoryMb: 128, subrequests: 50, outboundConnections: 16 }), []);
  assert.deepEqual(quotaDims({ cpuMs: 5000, memoryMb: 256, subrequests: 0, outboundConnections: 0 }), [
    "cpuMs = 5000",
    "memoryMb = 256",
  ]);
  assert.deepEqual(quotaDims({ cpuMs: 50, memoryMb: 128, subrequests: 100, outboundConnections: 32 }), [
    "subRequests = 100",
    "outboundConnections = 32",
  ]);
});

test("expectationFailures checks status, body and recursive JSON subsets", () => {
  const actual = {
    status: 200,
    body: JSON.stringify({ ok: true, list: [1, 2], extra: "ignored" }),
  };
  assert.deepEqual(expectationFailures(actual, { status: [200, 204] }), []);
  assert.deepEqual(expectationFailures(actual, { json: { ok: true, list: [1, 2] } }), []);
  assert.match(
    expectationFailures(actual, { json: { list: [1, 3] } }).join("\n"),
    /JSON body does not contain/,
  );
  assert.match(
    expectationFailures(actual, { status: 500 }).join("\n"),
    /status 200, expected 500/,
  );
  assert.deepEqual(expectationFailures({ status: 200, body: "hello" }, { bodyContains: "ell" }), []);
  assert.match(
    expectationFailures({ status: 200, body: "hello" }, { bodyMatches: "^bye" }).join("\n"),
    /does not match/,
  );
});

test("limitedCommand bounds CPU, file size and descriptors before exec", () => {
  const cmd = limitedCommand("/usr/bin/workerd", ["serve", "config.capnp"], { timeoutMs: 30_000 });
  assert.equal(cmd.limited, true);
  assert.equal(cmd.cmd, "/bin/sh");
  assert.ok(cmd.args.includes("-c"));
  const script = cmd.args[cmd.args.indexOf("-c") + 1];
  assert.match(script, /ulimit -c 0/);
  assert.match(script, /ulimit -f 262144/);
  assert.match(script, /ulimit -n 512/);
  assert.match(script, /ulimit -t 60/);
  assert.match(script, /exec "\$0" "\$@"/);
  // No address-space limit: the pinned runtime reserves large virtual ranges.
  assert.ok(!script.includes("ulimit -v"));
  assert.equal(cmd.args[cmd.args.indexOf("-c") + 2], "/usr/bin/workerd");
});

test("the brotli trigger generator still matches the published digest", () => {
  const stream = triggerStream();
  assert.equal(stream.length, 23068690);
  assert.equal(
    crypto.createHash("sha256").update(stream).digest("hex"),
    "b7a6508eb39ef57ae5e3fdf9aa85540071a06eff5d5b5a2d359fc8e1768e4df4",
  );
});

test("renderMarkdown lists failed steps and scrubs nothing into paths", () => {
  const md = renderMarkdown({
    schemaVersion: 1,
    generatedAt: "2026-01-01T00:00:00.000Z",
    workerd: { version: "workerd test" },
    cases: [
      {
        id: "case-a",
        advisory: { component: "v8", identifiers: ["CVE-1"] },
        status: "failed",
        reason: "status 500, expected 200",
        steps: [{ name: "probe", status: "failed", failures: ["status 500, expected 200"] }],
      },
      {
        id: "case-b",
        advisory: { component: "v8", identifiers: ["CVE-2"] },
        status: "passed",
        steps: [],
      },
    ],
  });
  assert.match(md, /\| case-a \| v8 \| CVE-1 \| failed \|/);
  assert.match(md, /### case-a/);
  assert.match(md, /`probe`: status 500, expected 200/);
});
