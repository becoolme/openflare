import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { loadCases, parseArgs, runStep, stageCase, targetCommand, validateCase } from "../run.mjs";

function goodCase() {
  return {
    schemaVersion: 1,
    id: "tcp-x",
    title: "t",
    evidence: ["https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/"],
    steps: [{ name: "s", exchange: [{ send: "a", reply: "a" }], final: "" }],
  };
}

/** A loopback server whose per-connection behaviour is `onConn(socket)`. */
async function serve(onConn) {
  const open = new Set();
  const srv = net.createServer({ allowHalfOpen: true }, (s) => {
    open.add(s);
    s.on("close", () => open.delete(s));
    s.on("error", () => {});
    onConn(s);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const close = () =>
    new Promise((r) => {
      for (const s of open) s.destroy();
      srv.close(r);
    });
  return { port: srv.address().port, close };
}

/** Reads to EOF, then writes `reply(text)` and closes. */
const replyAfterFin = (reply) => (s) => {
  let text = "";
  s.on("data", (d) => (text += d));
  s.on("end", () => s.end(reply(text)));
};

test("the shipped corpus loads and validates", () => {
  const ids = loadCases().map((c) => c.id);
  assert.deepEqual(ids, ["tcp-do-handoff", "tcp-echo", "tcp-half-close", "tcp-service-handoff"]);
});

test("validateCase accepts a minimal case and rejects bad shapes", () => {
  assert.deepEqual(validateCase(goodCase(), "tcp-x"), []);
  const bad = [
    [{ ...goodCase(), id: "x" }, "tcp-<slug>"],
    [goodCase(), "does not match directory", "tcp-y"],
    [{ ...goodCase(), evidence: [] }, "evidence"],
    [{ ...goodCase(), evidence: ["http://x"] }, "https"],
    [{ ...goodCase(), steps: [] }, "non-empty"],
    [{ ...goodCase(), steps: [{ name: "s", exchange: [{ send: "" }], final: "" }] }, "send"],
    [{ ...goodCase(), steps: [{ name: "s", exchange: [{ send: "a", reply: "" }], final: "" }] }, "reply"],
    [{ ...goodCase(), steps: [{ name: "s", exchange: [], final: "", close: true }] }, "unknown keys"],
    [{ ...goodCase(), steps: [{ name: "s", exchange: [] }] }, "final"],
  ];
  for (const [c, want, dir = "tcp-x"] of bad) {
    const errors = validateCase(c, dir).join("; ");
    assert.match(errors, new RegExp(want), JSON.stringify(c));
  }
});

test("stageCase fills the port and leaves case.json behind", () => {
  const [entry] = loadCases().filter((c) => c.id === "tcp-echo");
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), "oftcp-stage-"));
  try {
    stageCase(entry, dest, 23456);
    assert.deepEqual(fs.readdirSync(dest).sort(), ["worker.js", "wrangler.toml"]);
    assert.match(fs.readFileSync(path.join(dest, "wrangler.toml"), "utf8"), /^port = 23456$/m);
  } finally {
    fs.rmSync(dest, { recursive: true, force: true });
  }
});

test("runStep passes a streaming echo and a reply after FIN", async () => {
  const echo = await serve((s) => s.pipe(s));
  const late = await serve(replyAfterFin((t) => `len=${t.length}:${t}`));
  try {
    const step = { name: "e", exchange: [{ send: "hello", reply: "hello" }, { send: "x", reply: "x" }], final: "" };
    assert.deepEqual(await runStep(echo.port, step), { ok: true, detail: "ok" });
    const half = { name: "h", exchange: [{ send: "ping " }, { send: "pong" }], final: "len=9:ping pong" };
    assert.deepEqual(await runStep(late.port, half), { ok: true, detail: "ok" });
  } finally {
    await echo.close();
    await late.close();
  }
});

test("runStep fails when half-close is lost or bytes arrive early", async () => {
  // Closes both directions on FIN without replying: a lost half-close.
  const dropped = await serve((s) => s.resume().on("end", () => s.end()));
  // Writes before the client's FIN.
  const early = await serve((s) => s.write("too soon"));
  // Never answers a round trip.
  const silent = await serve(() => {});
  try {
    const half = { name: "h", exchange: [{ send: "ping" }], final: "len=4:ping" };
    const r1 = await runStep(dropped.port, half);
    assert.equal(r1.ok, false);
    assert.match(r1.detail, /after FIN/);
    const r2 = await runStep(early.port, { name: "e", exchange: [{ send: "a" }], final: "" }, { timeoutMs: 2000 });
    assert.equal(r2.ok, false);
    const r3 = await runStep(silent.port, { name: "s", exchange: [{ send: "a", reply: "a" }], final: "" }, { timeoutMs: 300 });
    assert.equal(r3.ok, false);
    assert.match(r3.detail, /timed out/);
  } finally {
    await dropped.close();
    await early.close();
    await silent.close();
  }
});

test("runStep reports a refused connection", async () => {
  const s = await serve(() => {});
  const { port } = s;
  await s.close();
  const r = await runStep(port, { name: "x", exchange: [], final: "" }, { timeoutMs: 2000 });
  assert.equal(r.ok, false);
  assert.match(r.detail, /socket error/);
});

test("parseArgs needs a target and builds both commands", () => {
  assert.throws(() => parseArgs([]), /at least one target/);
  assert.throws(() => parseArgs(["--bogus"]), /unknown argument/);
  const opts = parseArgs(["--of", "/bin/of", "--workerd", "/bin/workerd", "--wrangler", "/bin/wrangler", "--only", "tcp-echo"]);
  assert.deepEqual(opts.only, ["tcp-echo"]);
  const of = targetCommand("of", opts, "/d", 9000);
  assert.equal(of.cmd, "/bin/of");
  assert.deepEqual(of.args.slice(0, 5), ["dev", "/d", "--listen", "127.0.0.1:9000", "--no-watch"]);
  assert.ok(of.args.includes("--allow-unpinned-workerd"));
  const wr = targetCommand("wrangler", opts, "/d", 9000);
  assert.deepEqual(wr.args, ["dev", "--ip", "127.0.0.1", "--port", "9000"]);
});
