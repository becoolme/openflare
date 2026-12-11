import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  assess,
  parseSamples,
  parseTestResults,
  renderMarkdown,
  REQUIRED_METRICS,
} from "../soak/report.mjs";

function sampleLine(obj) {
  return `OF_SOAK_SAMPLE ${JSON.stringify(obj)}`;
}

const fullLog = [
  sampleLine({ metric: "of_metrics_counter_series", value: 1025, max: 1025, round: 0, constant: true, max_growth: 0 }),
  sampleLine({ metric: "of_metrics_counter_series", value: 1025, max: 1025, round: 1, constant: true, max_growth: 0 }),
  ...REQUIRED_METRICS.filter((m) => m !== "of_metrics_counter_series").map((m, i) =>
    sampleLine({ metric: m, value: i, max: 1000, round: 0 }),
  ),
].join("\n");

test("parseSamples extracts valid samples and counts malformed lines", () => {
  const log = [
    "noise line",
    sampleLine({ metric: "m1", value: 3, max: 5, round: 1, constant: true }),
    "OF_SOAK_SAMPLE {not json",
    sampleLine({ metric: "m2" }),
    sampleLine({ metric: "m3", value: "x" }),
    `  ${sampleLine({ metric: "m4", value: 1 })}  `,
  ].join("\n");
  const { samples, malformed } = parseSamples(log);
  assert.deepEqual(
    samples.map((s) => s.metric),
    ["m1", "m4"],
  );
  assert.equal(samples[0].constant, true);
  assert.equal(malformed, 3);
});

test("assess passes a full in-bound sample set", () => {
  const { samples } = parseSamples(fullLog);
  assert.deepEqual(assess(samples), []);
});

test("assess flags threshold violations", () => {
  const { samples } = parseSamples(
    sampleLine({ metric: "of_metrics_counter_series", value: 2000, max: 1025, round: 2 }),
  );
  const violations = assess(samples, []);
  assert.equal(violations.length, 1);
  assert.equal(violations[0].kind, "threshold");
  assert.equal(violations[0].round, 2);
});

test("assess flags growth in constant series beyond slack", () => {
  const log = [
    sampleLine({ metric: "seg", value: 10, max: 24, round: 1, constant: true, max_growth: 8 }),
    sampleLine({ metric: "seg", value: 19, max: 24, round: 2, constant: true, max_growth: 8 }),
  ].join("\n");
  const { samples } = parseSamples(log);
  const violations = assess(samples, []);
  assert.equal(violations.length, 1);
  assert.equal(violations[0].kind, "growth");
  assert.equal(violations[0].max, 18);
});

test("assess tolerates constant series within slack and non-constant growth", () => {
  const log = [
    sampleLine({ metric: "seg", value: 10, max: 24, round: 1, constant: true, max_growth: 8 }),
    sampleLine({ metric: "seg", value: 18, max: 24, round: 2, constant: true, max_growth: 8 }),
    sampleLine({ metric: "chunks", value: 5, round: 1 }),
    sampleLine({ metric: "chunks", value: 50, round: 2 }),
  ].join("\n");
  const { samples } = parseSamples(log);
  assert.deepEqual(assess(samples, []), []);
});

test("assess flags missing required metrics", () => {
  const violations = assess([], ["of_sql_dedup_expired_rows"]);
  assert.deepEqual(violations, [
    { kind: "missing", metric: "of_sql_dedup_expired_rows", value: null, max: null },
  ]);
});

test("parseTestResults picks growth soak test outcomes", () => {
  const log = [
    "test backoff::tests::growth_soak_relaunch_spread_and_failure_window_stay_bounded ... ok",
    "test growth_soak_kv_fs_churn_returns_to_baseline ... FAILED",
    "test some_regular_test ... ok",
  ].join("\n");
  assert.deepEqual(parseTestResults(log), [
    {
      name: "backoff::tests::growth_soak_relaunch_spread_and_failure_window_stay_bounded",
      result: "ok",
    },
    { name: "growth_soak_kv_fs_churn_returns_to_baseline", result: "FAILED" },
  ]);
});

test("renderMarkdown shows verdict, samples and violations", () => {
  const md = renderMarkdown({
    mode: "full",
    ops: null,
    duration_ms: 1234,
    cargo_exit_code: 0,
    samples: [{ metric: "m1", value: 3, max: 5, round: 0 }],
    violations: [{ kind: "threshold", metric: "m1", value: 9, max: 5, round: 0 }],
    tests: [{ name: "growth_soak_x", result: "ok" }],
  });
  assert.match(md, /# Soak growth report/);
  assert.match(md, /Verdict: FAIL/);
  assert.match(md, /\| m1 \| 0 \| 3 \| 5 \|/);
  assert.match(md, /m1 round 0: 9 over bound 5/);
  assert.match(md, /\| growth_soak_x \| ok \|/);
});

test("soak workflow is scheduled, uploads artifacts, and is not a PR gate", () => {
  const workflow = readFileSync(
    new URL("../../.github/workflows/soak.yml", import.meta.url),
    "utf8",
  );
  assert.match(workflow, /schedule:/);
  assert.match(workflow, /cron:/);
  assert.match(workflow, /scripts\/soak\.sh/);
  assert.match(workflow, /actions\/upload-artifact/);
  assert.match(workflow, /soak-results/);
  // A scheduled-only workflow must not require a pull_request check: the
  // PR trigger is path-filtered to the harness itself (quick mode).
  assert.match(workflow, /pull_request:/);
  assert.match(workflow, /scripts\/soak\/\*\*/);
});
