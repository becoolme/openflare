#!/usr/bin/env node
// Soak/scale growth harness: runs the ignored `growth_soak` tests across
// the runtime crates, samples their bounded-resource observations
// (OF_SOAK_SAMPLE lines), checks every threshold / constant-growth bound,
// and writes results.json + report.md for the workflow artifact.
//
//   node scripts/soak/run.mjs [--quick] [--ops N] [--out DIR]
//
// --quick sets a small OF_SOAK_OPS so the plumbing (compile, sample
// parsing, bound checks) is exercised end to end in a few minutes;
// full runs (nightly) use each test's default scale or --ops.

import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { assess, parseSamples, parseTestResults, renderMarkdown } from "./report.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");

function parseArgs(argv) {
  const args = { quick: false, ops: null, out: join(repoRoot, "soak-results") };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--quick") args.quick = true;
    else if (a === "--ops") args.ops = argv[++i] ?? null;
    else if (a.startsWith("--ops=")) args.ops = a.slice("--ops=".length);
    else if (a === "--out") args.out = resolve(repoRoot, argv[++i] ?? args.out);
    else if (a.startsWith("--out=")) args.out = resolve(repoRoot, a.slice("--out=".length));
    else if (a === "--help" || a === "-h") {
      console.log(
        "usage: soak [--quick] [--ops N] [--out DIR]\n" +
          "  --quick   small OF_SOAK_OPS (default 250) for a fast end-to-end smoke\n" +
          "  --ops N   OF_SOAK_OPS override passed to the growth tests\n" +
          "  --out DIR artifact directory (default soak-results/)",
      );
      process.exit(0);
    } else {
      console.error(`soak: unknown argument ${a} (try --help)`);
      process.exit(2);
    }
  }
  if (args.ops !== null && !/^\d+$/.test(args.ops)) {
    console.error(`soak: --ops must be a non-negative integer, got ${args.ops}`);
    process.exit(2);
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
const mode = args.quick ? "quick" : "full";
const ops = args.ops ?? (args.quick ? "250" : null);

const cargoArgs = [
  "test",
  "--locked",
  "-p", "of-metrics",
  "-p", "of-sql",
  "-p", "of-provider",
  "-p", "of-host",
  "growth_soak",
  "--",
  "--ignored",
  "--nocapture",
];

mkdirSync(args.out, { recursive: true });
const started = Date.now();
const startedAt = new Date(started).toISOString();
console.log(`soak: mode=${mode} ops=${ops ?? "default"} running: cargo ${cargoArgs.join(" ")}`);

const env = { ...process.env, CARGO_TERM_COLOR: "never" };
if (ops !== null) env.OF_SOAK_OPS = ops;
else delete env.OF_SOAK_OPS;

const chunks = [];
const child = spawn("cargo", cargoArgs, { cwd: repoRoot, env });
child.stdout.on("data", (d) => {
  chunks.push(d);
  process.stdout.write(d);
});
child.stderr.on("data", (d) => {
  chunks.push(d);
  process.stderr.write(d);
});
const cargoExit = await new Promise((resolvePromise) => {
  child.on("error", (e) => {
    console.error(`soak: failed to spawn cargo: ${e.message}`);
    resolvePromise(1);
  });
  child.on("close", (code) => resolvePromise(code ?? 1));
});
const durationMs = Date.now() - started;
const log = Buffer.concat(chunks).toString("utf8");
writeFileSync(join(args.out, "cargo-test.log"), log);

const { samples, malformed } = parseSamples(log);
const violations = assess(samples);
if (malformed > 0) {
  violations.push({
    kind: "malformed",
    metric: "<samples>",
    value: malformed,
    max: 0,
  });
}
const results = {
  schema: 1,
  started_at: startedAt,
  duration_ms: durationMs,
  mode,
  ops: ops === null ? null : Number(ops),
  cargo_exit_code: cargoExit,
  samples,
  violations,
  tests: parseTestResults(log),
};
writeFileSync(join(args.out, "results.json"), JSON.stringify(results, null, 2) + "\n");
writeFileSync(join(args.out, "report.md"), renderMarkdown(results));

const passed = cargoExit === 0 && violations.length === 0;
console.log(
  `soak: ${passed ? "PASS" : "FAIL"} (${samples.length} samples, ${violations.length} violations, ${(durationMs / 1000).toFixed(1)}s)`,
);
for (const v of violations) console.log(`soak: violation ${JSON.stringify(v)}`);
process.exit(passed ? 0 : 1);
