import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_BASELINE_PATH,
  evaluateRatchet,
  formatReport,
  loadBaseline,
  parseCargoMessages,
} from "../check-clippy-ratchet.mjs";

const SCRIPT = fileURLToPath(
  new URL("../check-clippy-ratchet.mjs", import.meta.url),
);

function compilerMessage(lint, { level = "warning", message = "lint fired" } = {}) {
  return JSON.stringify({
    reason: "compiler-message",
    message: {
      level,
      code: lint === null ? null : { code: lint },
      message,
      rendered: `${level}: ${message}\n  --> crate/src/lib.rs:1:1\n`,
    },
  });
}

function buildFinished(success) {
  return JSON.stringify({ reason: "build-finished", success });
}

function runCli(args, input) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: "utf8",
    input,
  });
}

test("parseCargoMessages counts warnings by lint and keeps errors separate", () => {
  const parsed = parseCargoMessages(
    [
      compilerMessage("clippy::collapsible_if"),
      compilerMessage("clippy::collapsible_if"),
      compilerMessage("unused_imports"),
      compilerMessage(null),
      compilerMessage("clippy::undocumented_unsafe_blocks", { level: "error" }),
      buildFinished(false),
      "not json from a build script",
    ].join("\n"),
  );
  assert.equal(parsed.counts.get("clippy::collapsible_if"), 2);
  assert.equal(parsed.counts.get("unused_imports"), 1);
  assert.equal(parsed.counts.get("(uncoded)"), 1);
  assert.equal(parsed.counts.has("clippy::undocumented_unsafe_blocks"), false);
  assert.equal(parsed.errors.length, 1);
  assert.equal(parsed.errors[0].lint, "clippy::undocumented_unsafe_blocks");
  assert.equal(parsed.buildSuccess, false);
});

test("evaluateRatchet allows flat and shrinking counts", () => {
  const baseline = { "clippy::a": 2, "clippy::b": 1 };
  const flat = evaluateRatchet(
    new Map([
      ["clippy::a", 2],
      ["clippy::b", 1],
    ]),
    baseline,
  );
  assert.equal(flat.ok, true);
  assert.deepEqual(flat.regressions, []);
  assert.deepEqual(flat.shrunk, []);

  const shrink = evaluateRatchet(new Map([["clippy::a", 1]]), baseline);
  assert.equal(shrink.ok, true);
  assert.deepEqual(shrink.shrunk, [
    { lint: "clippy::a", count: 1, baseline: 2 },
    { lint: "clippy::b", count: 0, baseline: 1 },
  ]);
});

test("evaluateRatchet fails only when a baselined lint exceeds its count", () => {
  const baseline = { "clippy::a": 2 };
  const regression = evaluateRatchet(new Map([["clippy::a", 3]]), baseline);
  assert.equal(regression.ok, false);
  assert.deepEqual(regression.regressions, [
    { lint: "clippy::a", count: 3, baseline: 2 },
  ]);

  const unknown = evaluateRatchet(new Map([["clippy::new_toolchain_lint", 4]]), baseline);
  assert.equal(unknown.ok, true);
  assert.equal(unknown.unknownTotal, 4);
  assert.deepEqual(unknown.unknown, [
    { lint: "clippy::new_toolchain_lint", count: 4 },
  ]);
});

test("formatReport names unknown lints and shows offending diagnostics", () => {
  const baseline = { "clippy::a": 1 };
  const evaluation = evaluateRatchet(
    new Map([
      ["clippy::a", 2],
      ["clippy::new_toolchain_lint", 1],
    ]),
    baseline,
  );
  const diagnostics = parseCargoMessages(
    compilerMessage("clippy::a", { message: "a fired twice" }),
  ).diagnostics;
  const report = formatReport(evaluation, diagnostics);
  assert.match(report, /FAIL: 1 lint\(s\) exceed the baseline/);
  assert.match(report, /clippy::a: 2 > 1 \(\+1\)/);
  assert.match(report, /unknown-lints: 1 warning\(s\)/);
  assert.match(report, /clippy::new_toolchain_lint=1/);
  assert.match(report, /a fired twice/);
});

test("CLI writes, accepts, shrinks, ignores new lints and rejects regressions", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-test-"));
  const baselinePath = path.join(dir, "baseline.json");
  const inputPath = path.join(dir, "clippy.json");
  try {
    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a"),
        compilerMessage("clippy::a"),
        compilerMessage("clippy::b"),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const written = runCli([
      "--write",
      "--baseline",
      baselinePath,
      inputPath,
    ]);
    assert.equal(written.status, 0, written.stderr);
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
    assert.equal(baseline.schemaVersion, 1);
    assert.match(baseline.purpose, /Shrink-only baseline/);
    assert.match(baseline.purpose, /never grow/i);
    assert.deepEqual(baseline.lints, { "clippy::a": 2, "clippy::b": 1 });

    const passing = runCli(["--baseline", baselinePath, inputPath]);
    assert.equal(passing.status, 0, passing.stderr);
    assert.match(passing.stdout, /baseline 3/);

    writeFileSync(
      inputPath,
      `${[compilerMessage("clippy::a"), buildFinished(true)].join("\n")}\n`,
    );
    const shrinking = runCli(["--baseline", baselinePath, inputPath]);
    assert.equal(shrinking.status, 0, shrinking.stderr);
    assert.match(shrinking.stdout, /shrink: clippy::b 1 -> 0/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a"),
        compilerMessage("clippy::b"),
        compilerMessage("clippy::new_toolchain_lint"),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const unknown = runCli(["--baseline", baselinePath, inputPath]);
    assert.equal(unknown.status, 0, unknown.stderr);
    assert.match(unknown.stdout, /unknown-lints: 1 warning\(s\)/);
    assert.match(unknown.stdout, /clippy::new_toolchain_lint=1/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a", { message: "regressed lint" }),
        compilerMessage("clippy::a"),
        compilerMessage("clippy::a"),
        compilerMessage("clippy::b"),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const regression = runCli(["--baseline", baselinePath, inputPath]);
    assert.equal(regression.status, 1);
    assert.match(regression.stdout, /clippy::a: 3 > 2 \(\+1\)/);
    assert.match(regression.stdout, /regressed lint/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::undocumented_unsafe_blocks", {
          level: "error",
          message: "missing safety comment",
        }),
        buildFinished(false),
      ].join("\n")}\n`,
    );
    const failedBuild = runCli(["--baseline", baselinePath, inputPath]);
    assert.equal(failedBuild.status, 1);
    assert.match(failedBuild.stderr, /missing safety comment/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI refuses to write a baseline from empty clippy output", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-empty-"));
  const baselinePath = path.join(dir, "baseline.json");
  try {
    const result = runCli(["--write", "--baseline", baselinePath], "");
    assert.equal(result.status, 1);
    assert.match(result.stderr, /refusing to write a baseline from empty clippy output/);
    const missing = runCli(["--write", "--baseline"], "");
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /--baseline requires a value/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI check mode fails when clippy output has no build-finished message", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-truncated-"));
  const baselinePath = path.join(dir, "baseline.json");
  try {
    writeFileSync(baselinePath, JSON.stringify({ schemaVersion: 1, purpose: "test", lints: {} }));
    const result = runCli(["--baseline", baselinePath], "not json\n");
    assert.equal(result.status, 1);
    assert.match(result.stderr, /no build-finished message/);
    const ok = runCli(["--baseline", baselinePath], `${buildFinished(true)}\n`);
    assert.equal(ok.status, 0, ok.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("checked-in clippy baseline has a purpose header and positive counts", () => {
  const baseline = loadBaseline(DEFAULT_BASELINE_PATH);
  assert.match(baseline.purpose, /never grow/i);
  assert.ok(Object.keys(baseline.lints).length > 0);
  for (const [lint, count] of Object.entries(baseline.lints)) {
    assert.ok(Number.isInteger(count) && count > 0, `${lint} has invalid count ${count}`);
  }
});

test("CI clippy command denies zero-count lints without denying baselined ones", () => {
  const workflow = readFileSync(
    new URL("../../.github/workflows/ci.yml", import.meta.url),
    "utf8",
  );
  const jobStart = workflow.indexOf("  clippy:");
  assert.ok(jobStart > 0, "clippy job not found");
  const jobEnd = workflow.indexOf("\n  # The repo never downloads workerd", jobStart);
  const job = workflow.slice(jobStart, jobEnd);
  const denied = [...job.matchAll(/-D (clippy::[a-z0-9_]+)/g)].map(
    (match) => match[1],
  );
  assert.ok(denied.includes("clippy::undocumented_unsafe_blocks"));
  assert.equal(new Set(denied).size, denied.length, "duplicate -D lint");
  assert.match(job, /--message-format=json/);
  assert.match(job, /node scripts\/check-clippy-ratchet\.mjs/);
  const baseline = loadBaseline(DEFAULT_BASELINE_PATH);
  for (const lint of Object.keys(baseline.lints)) {
    assert.equal(
      denied.includes(lint),
      false,
      `${lint} is baselined and must stay a warning, not be denied`,
    );
  }
});
