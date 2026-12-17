import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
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
  baselineKey,
  DEFAULT_BASELINE_PATH,
  evaluateRatchet,
  formatReport,
  loadBaseline,
  parseCargoMessages,
} from "../check-clippy-ratchet.mjs";

const SCRIPT = fileURLToPath(
  new URL("../check-clippy-ratchet.mjs", import.meta.url),
);

const VERSION_1 = "clippy 0.1.100 (0ef1bc3860 2026-11-09)";
const VERSION_2 = "clippy 0.1.101 (1111111111 2026-12-01)";

function compilerMessage(lint, {
  crate = "of-host",
  level = "warning",
  message = "lint fired",
} = {}) {
  return JSON.stringify({
    reason: "compiler-message",
    package_id: `path+file:///workspace/${crate}#${crate}@0.1.0`,
    manifest_path: `/workspace/${crate}/Cargo.toml`,
    target: { name: crate },
    message: {
      level,
      code: lint === null ? null : { code: lint },
      message,
      rendered: `${level}: ${message}\n  --> ${crate}/src/lib.rs:1:1\n`,
    },
  });
}

function buildFinished(success) {
  return JSON.stringify({ reason: "build-finished", success });
}

function runCli(args, input, extraEnv = {}) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: "utf8",
    input,
    env: { ...process.env, ...extraEnv },
  });
}

test("parseCargoMessages counts warnings by crate::lint and keeps errors separate", () => {
  const parsed = parseCargoMessages(
    [
      compilerMessage("clippy::collapsible_if", { crate: "of-host" }),
      compilerMessage("clippy::collapsible_if", { crate: "of-host" }),
      compilerMessage("clippy::collapsible_if", { crate: "of-sql" }),
      compilerMessage("unused_imports", { crate: "of-host" }),
      compilerMessage(null, { crate: "of-provider" }),
      compilerMessage("clippy::undocumented_unsafe_blocks", {
        crate: "of-host",
        level: "error",
      }),
      buildFinished(false),
      "not json from a build script",
    ].join("\n"),
  );
  assert.equal(
    parsed.counts.get(baselineKey("of-host", "clippy::collapsible_if")),
    2,
  );
  assert.equal(
    parsed.counts.get(baselineKey("of-sql", "clippy::collapsible_if")),
    1,
  );
  assert.equal(parsed.counts.get(baselineKey("of-host", "unused_imports")), 1);
  assert.equal(parsed.counts.get(baselineKey("of-provider", "(uncoded)")), 1);
  assert.equal(
    parsed.counts.has(
      baselineKey("of-host", "clippy::undocumented_unsafe_blocks"),
    ),
    false,
  );
  assert.equal(parsed.errors.length, 1);
  assert.equal(parsed.errors[0].crate, "of-host");
  assert.equal(parsed.errors[0].lint, "clippy::undocumented_unsafe_blocks");
  assert.equal(parsed.buildSuccess, false);
});

test("parseCargoMessages resolves crate names without name@ in package_id", () => {
  const pathId = JSON.stringify({
    reason: "compiler-message",
    package_id: "path+file:///workspace/of-metrics#0.1.0",
    message: {
      level: "warning",
      code: { code: "unused_variables" },
      message: "unused",
    },
  });
  const manifestOnly = JSON.stringify({
    reason: "compiler-message",
    manifest_path: "/workspace/of-config/Cargo.toml",
    message: {
      level: "warning",
      code: { code: "unused_variables" },
      message: "unused",
    },
  });
  const targetOnly = JSON.stringify({
    reason: "compiler-message",
    target: { name: "of-local" },
    message: {
      level: "warning",
      code: { code: "unused_imports" },
      message: "unused",
    },
  });
  const parsed = parseCargoMessages(
    [pathId, manifestOnly, targetOnly, buildFinished(true)].join("\n"),
  );
  assert.equal(parsed.counts.get(baselineKey("of-metrics", "unused_variables")), 1);
  assert.equal(parsed.counts.get(baselineKey("of-config", "unused_variables")), 1);
  assert.equal(parsed.counts.get(baselineKey("of-local", "unused_imports")), 1);
});

test("evaluateRatchet allows flat counts and fails stale shrinking baselines", () => {
  const baseline = {
    [baselineKey("of-host", "clippy::a")]: 2,
    [baselineKey("of-host", "clippy::b")]: 1,
  };
  const flat = evaluateRatchet(
    new Map([
      [baselineKey("of-host", "clippy::a"), 2],
      [baselineKey("of-host", "clippy::b"), 1],
    ]),
    baseline,
  );
  assert.equal(flat.ok, true);
  assert.deepEqual(flat.regressions, []);
  assert.deepEqual(flat.shrunk, []);

  const shrink = evaluateRatchet(
    new Map([[baselineKey("of-host", "clippy::a"), 1]]),
    baseline,
  );
  assert.equal(shrink.ok, false);
  assert.deepEqual(shrink.regressions, []);
  assert.deepEqual(
    shrink.shrunk.map((entry) => [entry.key, entry.count, entry.baseline]),
    [
      [baselineKey("of-host", "clippy::a"), 1, 2],
      [baselineKey("of-host", "clippy::b"), 0, 1],
    ],
  );
});

test("evaluateRatchet fails growth in one crate even when another crate shrinks", () => {
  const baseline = {
    [baselineKey("of-host", "clippy::a")]: 2,
    [baselineKey("of-sql", "clippy::a")]: 5,
  };
  const evaluation = evaluateRatchet(
    new Map([
      [baselineKey("of-host", "clippy::a"), 3],
      [baselineKey("of-sql", "clippy::a"), 1],
    ]),
    baseline,
  );
  assert.equal(evaluation.ok, false);
  assert.equal(evaluation.total, 4);
  assert.equal(evaluation.baselineTotal, 7);
  assert.deepEqual(evaluation.regressions, [
    {
      crate: "of-host",
      lint: "clippy::a",
      key: baselineKey("of-host", "clippy::a"),
      count: 3,
      baseline: 2,
    },
  ]);
  assert.deepEqual(evaluation.shrunk, [
    {
      crate: "of-sql",
      lint: "clippy::a",
      key: baselineKey("of-sql", "clippy::a"),
      count: 1,
      baseline: 5,
    },
  ]);
});

test("evaluateRatchet treats crate::lint entries absent from baseline as zero", () => {
  const baseline = { [baselineKey("of-host", "clippy::a")]: 2 };
  const newLint = evaluateRatchet(
    new Map([
      [baselineKey("of-host", "clippy::a"), 2],
      [baselineKey("of-host", "clippy::new_toolchain_lint"), 4],
    ]),
    baseline,
  );
  assert.equal(newLint.ok, false);
  assert.equal(newLint.unknown.length, 1);
  assert.deepEqual(newLint.regressions, [
    {
      crate: "of-host",
      lint: "clippy::new_toolchain_lint",
      key: baselineKey("of-host", "clippy::new_toolchain_lint"),
      count: 4,
      baseline: 0,
    },
  ]);

  // The same lint appearing in a different crate is absent from the baseline
  // for that crate and must not ride on another crate's allowance.
  const otherCrate = evaluateRatchet(
    new Map([[baselineKey("of-sql", "clippy::a"), 1]]),
    baseline,
  );
  assert.equal(otherCrate.ok, false);
  assert.equal(otherCrate.regressions.length, 1);
  assert.equal(otherCrate.regressions[0].baseline, 0);

  const renamed = evaluateRatchet(
    new Map([[baselineKey("of-host", "clippy::renamed"), 1]]),
    baseline,
  );
  assert.equal(renamed.ok, false);
  assert.equal(renamed.shrunk.length, 1);
  assert.equal(renamed.regressions.length, 1);
});

test("formatReport names crate::lint entries and stale shrinking baselines", () => {
  const baseline = { [baselineKey("of-host", "clippy::a")]: 1 };
  const evaluation = evaluateRatchet(
    new Map([
      [baselineKey("of-host", "clippy::a"), 2],
      [baselineKey("of-host", "clippy::new_toolchain_lint"), 1],
    ]),
    baseline,
  );
  const diagnostics = parseCargoMessages(
    compilerMessage("clippy::a", { message: "a fired twice" }),
  ).diagnostics;
  const report = formatReport(evaluation, diagnostics);
  assert.match(report, /FAIL: 2 crate::lint entry\(ies\) exceed the baseline/);
  assert.match(report, /of-host::clippy::a: 2 > 1 \(\+1\)/);
  assert.match(
    report,
    /of-host::clippy::new_toolchain_lint: 1 > 0 \(\+1\) \(not in baseline\)/,
  );
  assert.match(report, /a fired twice/);

  const stale = evaluateRatchet(new Map(), baseline);
  const staleReport = formatReport(stale);
  assert.match(staleReport, /shrink: of-host::clippy::a 1 -> 0/);
  assert.match(staleReport, /FAIL: 1 crate::lint count\(s\) shrank below the baseline/);
  assert.match(staleReport, /regenerate scripts\/clippy-baseline\.json/);
});

test("CLI writes per-crate baseline with clippy version, rejects regressions and stale shrinks", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-test-"));
  const baselinePath = path.join(dir, "baseline.json");
  const inputPath = path.join(dir, "clippy.json");
  try {
    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a", { crate: "of-host" }),
        compilerMessage("clippy::a", { crate: "of-host" }),
        compilerMessage("clippy::a", { crate: "of-sql" }),
        compilerMessage("clippy::b", { crate: "of-host" }),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const written = runCli([
      "--write",
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(written.status, 0, written.stderr);
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
    assert.equal(baseline.schemaVersion, 2);
    assert.equal(baseline.clippyVersion, VERSION_1);
    assert.match(baseline.purpose, /Shrink-only baseline/);
    assert.match(baseline.purpose, /never grow/i);
    assert.match(baseline.purpose, /crate::lint/);
    assert.deepEqual(baseline.lints, {
      "of-host::clippy::a": 2,
      "of-host::clippy::b": 1,
      "of-sql::clippy::a": 1,
    });

    const passing = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(passing.status, 0, passing.stderr);
    assert.match(passing.stdout, /baseline 4/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a", { crate: "of-host" }),
        compilerMessage("clippy::a", { crate: "of-sql" }),
        compilerMessage("clippy::b", { crate: "of-host" }),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const shrinking = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(shrinking.status, 1);
    assert.match(shrinking.stdout, /shrink: of-host::clippy::a 2 -> 1/);
    assert.match(shrinking.stdout, /FAIL: 1 crate::lint count\(s\) shrank/);

    // Regenerating the baseline in the same change makes the exact counts pass.
    const rewritten = runCli([
      "--write",
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(rewritten.status, 0, rewritten.stderr);
    const afterShrink = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(afterShrink.status, 0, afterShrink.stderr);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a", { crate: "of-host" }),
        compilerMessage("clippy::a", { crate: "of-sql" }),
        compilerMessage("clippy::b", { crate: "of-host" }),
        compilerMessage("clippy::new_toolchain_lint", { crate: "of-host" }),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const unknown = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(unknown.status, 1);
    assert.match(unknown.stdout, /of-host::clippy::new_toolchain_lint: 1 > 0/);
    assert.match(unknown.stdout, /not in baseline/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::a", { crate: "of-host", message: "regressed lint" }),
        compilerMessage("clippy::a", { crate: "of-host" }),
        compilerMessage("clippy::a", { crate: "of-sql" }),
        compilerMessage("clippy::b", { crate: "of-host" }),
        buildFinished(true),
      ].join("\n")}\n`,
    );
    const regression = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(regression.status, 1);
    assert.match(regression.stdout, /of-host::clippy::a: 2 > 1 \(\+1\)/);
    assert.match(regression.stdout, /regressed lint/);

    writeFileSync(
      inputPath,
      `${[
        compilerMessage("clippy::undocumented_unsafe_blocks", {
          crate: "of-host",
          level: "error",
          message: "missing safety comment",
        }),
        buildFinished(false),
      ].join("\n")}\n`,
    );
    const failedBuild = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(failedBuild.status, 1);
    assert.match(failedBuild.stderr, /missing safety comment/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI refuses to compare across clippy versions until the baseline is refreshed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-version-"));
  const baselinePath = path.join(dir, "baseline.json");
  const inputPath = path.join(dir, "clippy.json");
  try {
    writeFileSync(
      inputPath,
      `${[compilerMessage("clippy::a"), buildFinished(true)].join("\n")}\n`,
    );
    const written = runCli([
      "--write",
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(written.status, 0, written.stderr);

    const mismatch = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_2,
      inputPath,
    ]);
    assert.equal(mismatch.status, 1);
    assert.match(mismatch.stderr, /refusing to compare across clippy versions/);
    assert.match(mismatch.stderr, /baseline was generated with/);

    const refreshed = runCli([
      "--write",
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_2,
      inputPath,
    ]);
    assert.equal(refreshed.status, 0, refreshed.stderr);
    const oldClippy = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_1,
      inputPath,
    ]);
    assert.equal(oldClippy.status, 1);
    const matching = runCli([
      "--baseline",
      baselinePath,
      "--clippy-version",
      VERSION_2,
      inputPath,
    ]);
    assert.equal(matching.status, 0, matching.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI detects the clippy version from cargo clippy --version", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-detect-"));
  const baselinePath = path.join(dir, "baseline.json");
  const inputPath = path.join(dir, "clippy.json");
  const binDir = path.join(dir, "bin");
  try {
    mkdirSync(binDir);
    const fakeCargo = path.join(binDir, "cargo");
    writeFileSync(
      fakeCargo,
      '#!/bin/sh\nif [ "$1" = "clippy" ] && [ "$2" = "--version" ]; then\n' +
        '  echo "clippy 0.1.100 (fake 2026-01-01)"\n  exit 0\nfi\nexit 1\n',
    );
    chmodSync(fakeCargo, 0o755);
    writeFileSync(
      inputPath,
      `${[compilerMessage("clippy::a"), buildFinished(true)].join("\n")}\n`,
    );
    const env = {
      PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ""}`,
    };
    const written = runCli(
      ["--write", "--baseline", baselinePath, inputPath],
      undefined,
      env,
    );
    assert.equal(written.status, 0, written.stderr);
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
    assert.equal(baseline.clippyVersion, "clippy 0.1.100 (fake 2026-01-01)");

    const passing = runCli(["--baseline", baselinePath, inputPath], undefined, env);
    assert.equal(passing.status, 0, passing.stderr);
    const mismatch = runCli(
      ["--baseline", baselinePath, "--clippy-version", VERSION_1, inputPath],
      undefined,
      env,
    );
    assert.equal(mismatch.status, 1);
    assert.match(mismatch.stderr, /refusing to compare across clippy versions/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("loadBaseline rejects old schemas, missing versions and malformed keys", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-schema-"));
  const baselinePath = path.join(dir, "baseline.json");
  try {
    writeFileSync(
      baselinePath,
      JSON.stringify({ schemaVersion: 1, purpose: "test", lints: {} }),
    );
    assert.throws(() => loadBaseline(baselinePath), /unsupported schemaVersion 1/);

    writeFileSync(
      baselinePath,
      JSON.stringify({ schemaVersion: 2, purpose: "test", lints: {} }),
    );
    assert.throws(() => loadBaseline(baselinePath), /clippyVersion must record/);

    writeFileSync(
      baselinePath,
      JSON.stringify({
        schemaVersion: 2,
        clippyVersion: VERSION_1,
        purpose: "test",
        lints: { "not-a-crate-lint-key": 1 },
      }),
    );
    assert.throws(() => loadBaseline(baselinePath), /invalid crate::lint baseline key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI refuses to write a baseline from empty clippy output and validates options", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-empty-"));
  const baselinePath = path.join(dir, "baseline.json");
  try {
    const result = runCli(
      ["--write", "--baseline", baselinePath, "--clippy-version", VERSION_1],
      "",
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /refusing to write a baseline from empty clippy output/);
    const missing = runCli(["--write", "--baseline"], "");
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /--baseline requires a value/);
    const missingVersion = runCli(["--write", "--clippy-version"], "");
    assert.equal(missingVersion.status, 1);
    assert.match(missingVersion.stderr, /--clippy-version requires a value/);
    const badVersion = runCli(
      ["--write", "--baseline", baselinePath, "--clippy-version", "not-clippy"],
      `${buildFinished(true)}\n`,
    );
    assert.equal(badVersion.status, 1);
    assert.match(badVersion.stderr, /--clippy-version must look like/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI check mode fails when clippy output has no build-finished message", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "clippy-ratchet-truncated-"));
  const baselinePath = path.join(dir, "baseline.json");
  try {
    writeFileSync(
      baselinePath,
      JSON.stringify({
        schemaVersion: 2,
        clippyVersion: VERSION_1,
        purpose: "test",
        lints: {},
      }),
    );
    const result = runCli(
      ["--baseline", baselinePath, "--clippy-version", VERSION_1],
      "not json\n",
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /no build-finished message/);
    const ok = runCli(
      ["--baseline", baselinePath, "--clippy-version", VERSION_1],
      `${buildFinished(true)}\n`,
    );
    assert.equal(ok.status, 0, ok.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("checked-in clippy baseline has a purpose header, version and per-crate keys", () => {
  const baseline = loadBaseline(DEFAULT_BASELINE_PATH);
  assert.equal(baseline.schemaVersion, 2);
  assert.match(baseline.clippyVersion, /^clippy \d+\.\d+\.\d+/);
  assert.match(baseline.purpose, /never grow/i);
  assert.match(baseline.purpose, /crate::lint/);
  assert.ok(Object.keys(baseline.lints).length > 0);
  for (const [key, count] of Object.entries(baseline.lints)) {
    const separator = key.indexOf("::");
    assert.ok(separator > 0, `${key} is not a crate::lint key`);
    assert.ok(Number.isInteger(count) && count > 0, `${key} has invalid count ${count}`);
  }
});

test("CI clippy job pins the toolchain and denies zero-count lints without denying baselined ones", () => {
  const workflow = readFileSync(
    new URL("../../.github/workflows/ci.yml", import.meta.url),
    "utf8",
  );
  const jobStart = workflow.indexOf("  clippy:");
  assert.ok(jobStart > 0, "clippy job not found");
  const jobEnd = workflow.indexOf("\n  # The repo never downloads workerd", jobStart);
  const job = workflow.slice(jobStart, jobEnd);
  const toolchain = job.match(/^\s+toolchain:\s*["']?([^"'\s]+)["']?/m);
  assert.ok(toolchain, "clippy job must pin an explicit toolchain version");
  assert.match(toolchain[1], /^\d+\.\d+\.\d+$/, "clippy toolchain must be a version, not a channel");
  assert.match(job, /components:\s*clippy\b/, "clippy job must install the clippy component");
  const denied = [...job.matchAll(/-D (clippy::[a-z0-9_]+)/g)].map(
    (match) => match[1],
  );
  assert.ok(denied.includes("clippy::undocumented_unsafe_blocks"));
  assert.equal(new Set(denied).size, denied.length, "duplicate -D lint");
  assert.match(job, /--message-format=json/);
  assert.match(job, /node scripts\/check-clippy-ratchet\.mjs/);
  const baseline = loadBaseline(DEFAULT_BASELINE_PATH);
  const toolchainParts = toolchain[1].split(".");
  const clippyMinor = baseline.clippyVersion.match(/^clippy \d+\.\d+\.(\d+)/);
  assert.ok(clippyMinor, "baseline clippyVersion has no minor version");
  assert.equal(
    clippyMinor[1],
    toolchainParts[1],
    "baseline clippyVersion must match the pinned clippy toolchain",
  );
  for (const key of Object.keys(baseline.lints)) {
    const lint = key.slice(key.indexOf("::") + 2);
    assert.equal(
      denied.includes(lint),
      false,
      `${key} is baselined and must stay a warning, not be denied`,
    );
  }
});
