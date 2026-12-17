#!/usr/bin/env node
// Shrink-only ratchet for the warning counts emitted by the workspace clippy
// job. The current counts are compared against scripts/clippy-baseline.json:
// any baselined lint whose count grows fails, a shrink is accepted, and lints
// absent from the baseline (new toolchain lints) are reported under the
// synthetic `unknown-lints` bucket without failing so a floating stable
// toolchain cannot break the job on new style lints.
//
// Input is cargo's `--message-format=json` output (a file argument, or stdin
// when omitted). `--write` rewrites the baseline from that same input; treat
// baseline regeneration as a deliberate commit, never grow it deliberately.

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_BASELINE_PATH = path.join(SCRIPT_DIR, "clippy-baseline.json");
export const BASELINE_PURPOSE =
  "Shrink-only baseline of `cargo clippy --locked --workspace --lib --bins` " +
  "warning counts per lint. CI fails when a lint count grows above its entry. " +
  "Fix lints instead of adding entries; never grow this baseline deliberately. " +
  "Regenerate it after a shrink with " +
  "`node scripts/check-clippy-ratchet.mjs --write <clippy-json>` in a " +
  "deliberate commit.";

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Count warning diagnostics by lint id from cargo's JSON message stream.
// Errors are collected separately: a denied lint or compile failure is not a
// warning-count regression and must fail the job immediately.
export function parseCargoMessages(text) {
  const counts = new Map();
  const diagnostics = [];
  const errors = [];
  let buildSuccess = true;
  let sawBuildFinished = false;

  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      // Cargo writes status lines to stderr. Any stray non-JSON line on
      // stdout is not a compiler diagnostic and is ignored.
      continue;
    }
    if (message.reason === "build-finished") {
      sawBuildFinished = true;
      if (message.success === false) buildSuccess = false;
      continue;
    }
    if (message.reason !== "compiler-message") continue;
    const diagnostic = message.message;
    if (!diagnostic) continue;
    if (diagnostic.level !== "warning" && diagnostic.level !== "error") {
      continue;
    }
    const lint = diagnostic.code?.code ?? "(uncoded)";
    const entry = {
      lint,
      level: diagnostic.level,
      rendered:
        diagnostic.rendered ?? `${diagnostic.level}: ${diagnostic.message ?? ""}`,
    };
    diagnostics.push(entry);
    if (diagnostic.level === "error") {
      errors.push(entry);
    } else {
      counts.set(lint, (counts.get(lint) ?? 0) + 1);
    }
  }

  return { counts, diagnostics, errors, buildSuccess, sawBuildFinished };
}

export function loadBaseline(file) {
  const baseline = JSON.parse(readFileSync(file, "utf8"));
  if (baseline.schemaVersion !== 1) {
    throw new Error(
      `${file}: unsupported schemaVersion ${JSON.stringify(baseline.schemaVersion)}`,
    );
  }
  if (typeof baseline.purpose !== "string" || baseline.purpose.trim() === "") {
    throw new Error(`${file}: missing purpose header`);
  }
  if (
    baseline.lints === null ||
    typeof baseline.lints !== "object" ||
    Array.isArray(baseline.lints)
  ) {
    throw new Error(`${file}: lints must be an object of lint id to count`);
  }
  for (const [lint, count] of Object.entries(baseline.lints)) {
    if (!Number.isInteger(count) || count < 0) {
      throw new Error(
        `${file}: baseline count for ${lint} must be a non-negative integer`,
      );
    }
  }
  return baseline;
}

export function evaluateRatchet(counts, baselineLints) {
  const regressions = [];
  const shrunk = [];
  const unknown = new Map();
  let total = 0;

  for (const [lint, count] of counts) {
    total += count;
    if (Object.hasOwn(baselineLints, lint)) {
      const baseline = baselineLints[lint];
      if (count > baseline) {
        regressions.push({ lint, count, baseline });
      } else if (count < baseline) {
        shrunk.push({ lint, count, baseline });
      }
    } else {
      unknown.set(lint, count);
    }
  }
  for (const [lint, baseline] of Object.entries(baselineLints)) {
    if (!counts.has(lint)) {
      // Dropping to zero is a shrink, but not a new unknown lint.
      if (baseline > 0) shrunk.push({ lint, count: 0, baseline });
    }
  }

  regressions.sort((a, b) => compareStrings(a.lint, b.lint));
  shrunk.sort((a, b) => compareStrings(a.lint, b.lint));
  const unknownSorted = [...unknown.entries()]
    .sort(([a], [b]) => compareStrings(a, b))
    .map(([lint, count]) => ({ lint, count }));
  const unknownTotal = unknownSorted.reduce((sum, entry) => sum + entry.count, 0);

  return {
    ok: regressions.length === 0,
    total,
    lintCount: counts.size,
    baselineTotal: Object.values(baselineLints).reduce(
      (sum, count) => sum + count,
      0,
    ),
    regressions,
    shrunk,
    unknown: unknownSorted,
    unknownTotal,
  };
}

export function formatReport(evaluation, diagnostics = []) {
  const lines = [];
  lines.push(
    `clippy ratchet: ${evaluation.total} warning(s) across ${evaluation.lintCount} lint(s); baseline ${evaluation.baselineTotal}`,
  );
  for (const entry of evaluation.shrunk) {
    lines.push(
      `  shrink: ${entry.lint} ${entry.baseline} -> ${entry.count}`,
    );
  }
  lines.push(
    `  unknown-lints: ${evaluation.unknownTotal} warning(s)` +
      (evaluation.unknown.length > 0
        ? ` (${evaluation.unknown
            .map((entry) => `${entry.lint}=${entry.count}`)
            .join(", ")}; not in baseline, not failing)`
        : ""),
  );
  if (!evaluation.ok) {
    lines.push(
      `  FAIL: ${evaluation.regressions.length} lint(s) exceed the baseline:`,
    );
    for (const entry of evaluation.regressions) {
      lines.push(
        `    ${entry.lint}: ${entry.count} > ${entry.baseline} (+${entry.count - entry.baseline})`,
      );
    }
    const regressed = new Set(evaluation.regressions.map((entry) => entry.lint));
    const rendered = diagnostics.filter((entry) =>
      regressed.has(entry.lint),
    );
    if (rendered.length > 0) {
      lines.push("  offending diagnostics:");
      for (const entry of rendered) {
        for (const line of entry.rendered.trimEnd().split("\n")) {
          lines.push(`    ${line}`);
        }
      }
    }
  }
  return lines.join("\n");
}

function buildBaselineDocument(counts) {
  const lints = {};
  for (const [lint, count] of [...counts.entries()].sort(([a], [b]) =>
    compareStrings(a, b),
  )) {
    if (count > 0) lints[lint] = count;
  }
  return { schemaVersion: 1, purpose: BASELINE_PURPOSE, lints };
}

function parseArgs(argv) {
  const options = { write: false, baseline: DEFAULT_BASELINE_PATH, input: null };
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === "--write") {
      options.write = true;
    } else if (arg === "--baseline" || arg === "--input") {
      const value = argv[++index];
      if (value === undefined) throw new Error(`${arg} requires a value`);
      if (arg === "--baseline") options.baseline = path.resolve(value);
      else options.input = value;
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown option: ${arg}`);
    } else if (options.input === null) {
      options.input = arg;
    } else {
      throw new Error(`unexpected argument: ${arg}`);
    }
  }
  return options;
}

function main(argv) {
  const options = parseArgs(argv);
  const text =
    options.input === null || options.input === "-"
      ? readFileSync(0, "utf8")
      : readFileSync(options.input, "utf8");
  const parsed = parseCargoMessages(text);

  if (parsed.errors.length > 0 || !parsed.buildSuccess) {
    for (const entry of parsed.errors) {
      console.error(entry.rendered.trimEnd());
    }
    if (parsed.errors.length === 0) {
      console.error("clippy build finished with success=false");
    }
    console.error("clippy ratchet: clippy failed (errors are fatal, not baseline warnings)");
    process.exitCode = 1;
    return;
  }

  if (options.write) {
    if (parsed.diagnostics.length === 0 && !parsed.sawBuildFinished) {
      throw new Error(
        "refusing to write a baseline from empty clippy output (expected --message-format=json)",
      );
    }
    const document = buildBaselineDocument(parsed.counts);
    writeFileSync(options.baseline, `${JSON.stringify(document, null, 2)}\n`);
    console.log(
      `clippy ratchet: wrote ${Object.keys(document.lints).length} lint(s), ` +
        `${Object.values(document.lints).reduce((sum, count) => sum + count, 0)} warning(s) to ${options.baseline}`,
    );
    return;
  }

  if (!parsed.sawBuildFinished) {
    console.error(
      "clippy ratchet: no build-finished message in clippy output (expected --message-format=json)",
    );
    process.exitCode = 1;
    return;
  }

  const baseline = loadBaseline(options.baseline);
  const evaluation = evaluateRatchet(parsed.counts, baseline.lints);
  console.log(formatReport(evaluation, parsed.diagnostics));
  if (!evaluation.ok) {
    process.exitCode = 1;
    return;
  }
  if (evaluation.shrunk.length > 0) {
    console.log(
      "clippy ratchet: counts shrank; regenerate scripts/clippy-baseline.json deliberately with --write",
    );
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`check-clippy-ratchet: ${error.message}`);
    process.exitCode = 1;
  }
}
