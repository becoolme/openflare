#!/usr/bin/env node
// Fake `of` for @openflare/test-server unit tests: speaks just the
// `of dev --test` contract the JS client drives —
//   argv:   dev --test <worker_dir> --root <dir> [--fake-fail]
//   stdout: one {"ready":true,...} line, then JSON log records
//   state:  a counter persisted under --root/state.json, so a wiped
//           root (reset) visibly restarts from zero
//   stops:  cleanly on SIGTERM/SIGINT

import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";

const args = process.argv.slice(2);
const flagValue = (name) => {
  const eq = args.find((a) => a.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

if (args[0] !== "dev" || !args.includes("--test")) {
  console.error("fake-of: expected `dev --test`");
  process.exit(2);
}
if (args.includes("--fake-fail")) {
  console.error("of: fake: bad config: missing worker name");
  process.exit(3);
}
if (args.includes("--fake-hang")) {
  // Never become ready; only a signal ends this process.
  setInterval(() => {}, 1_000);
  process.on("SIGTERM", () => process.exit(0));
  process.on("SIGINT", () => process.exit(0));
} else {

const root = flagValue("--root");
if (!root) {
  console.error("fake-of: --root required");
  process.exit(2);
}
mkdirSync(root, { recursive: true });
const stateFile = join(root, "state.json");
if (!existsSync(stateFile)) {
  writeFileSync(stateFile, JSON.stringify({ count: 0 }));
}
const readState = () => JSON.parse(readFileSync(stateFile, "utf8"));
const writeState = (s) => writeFileSync(stateFile, JSON.stringify(s));

let seq = 0;
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (url.pathname === "/") {
    const state = readState();
    state.count += 1;
    writeState(state);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ count: state.count }));
    return;
  }
  if (url.pathname === "/log") {
    seq += 1;
    process.stdout.write(
      JSON.stringify({
        seq,
        workerId: "fake",
        tsMs: Date.now(),
        level: "log",
        kind: "log",
        message: "hello from worker",
      }) + "\n",
    );
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("logged");
    return;
  }
  res.writeHead(404);
  res.end("not found");
});

server.listen(0, "127.0.0.1", () => {
  const port = server.address().port;
  process.stdout.write(
    JSON.stringify({
      ready: true,
      url: `http://127.0.0.1:${port}`,
      mgmt: `http://127.0.0.1:${port}`,
      root,
      worker: "fake",
    }) + "\n",
  );
});

const stop = () => {
  server.close(() => process.exit(0));
  // Do not hang the test client if a keep-alive socket lingers.
  setTimeout(() => process.exit(0), 250).unref();
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
}
