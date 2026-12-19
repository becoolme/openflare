import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  aggregateRuns,
  bindingOverhead,
  percentile,
  renderMarkdown,
  siteDocument,
  updateGeneratedSection,
  validateResults,
  GENERATED_BEGIN,
  GENERATED_END,
} from "../bench/platform/report.mjs";
import { parseArgs } from "../bench/platform/run.mjs";

function run(overrides = {}) {
  return {
    requests: 100,
    errors: 0,
    elapsed_ms: 1000,
    requests_per_second: 100,
    latency_ms: { p50: 10, p95: 20, p99: 30, mean: 12 },
    rss_mib: { workerd_median: 40, workerd_peak: 44, tree_median: 80, tree_peak: 90 },
    ...overrides,
  };
}

function fixtures() {
  return {
    schema_version: 1,
    generated_at: "2026-12-11T00:00:00.000Z",
    environment: {
      os: "linux 6.8.0",
      arch: "x64",
      cpu_model: "Example CPU",
      cpu_count: 4,
      memory_mib: 8192,
      node_version: "v24.22.1",
      git_commit: "abc1234",
      workerd: { version: "2026-11-23", sha256: "deadbeef", pinned: true },
    },
    config: {
      quick: true,
      duration_ms: 1000,
      warmup_ms: 200,
      connections: 8,
      repetitions: 1,
      payload_bytes: 19,
      scenarios: ["plain", "kv", "d1"],
      targets: ["workerd", "openflare"],
    },
    targets: [
      {
        id: "workerd",
        label: "raw workerd",
        kind: "workerd",
        runtime: "workerd 2026-11-23",
        cold_start_ms: 400,
        scenarios: { plain: aggregateRuns([run(), run({ requests_per_second: 120 })]) },
      },
      {
        id: "openflare",
        label: "OpenFlare ingress (one tenant)",
        kind: "openflare",
        runtime: "of 0.1.0",
        cold_start_ms: 1800,
        scenarios: {
          plain: aggregateRuns([run()]),
          kv: aggregateRuns([
            run({
              requests_per_second: 80,
              latency_ms: { p50: 14, p95: 28, p99: 40, mean: 18 },
            }),
          ]),
          d1: aggregateRuns([
            run({
              requests_per_second: 60,
              latency_ms: { p50: 18, p95: 33, p99: 55, mean: 22 },
            }),
          ]),
        },
      },
    ],
    skipped_targets: [],
    binding_overhead: [],
    caveats: ["Shared runner.", "Small responses."],
  };
}

test("percentile uses linear interpolation and ignores non-finite values", () => {
  assert.equal(percentile([1, 2, 3, 4], 0.5), 2.5);
  assert.ok(Math.abs(percentile([1, 2, 3, 4], 0.95) - 3.85) < 1e-9);
  assert.equal(percentile([], 0.5), null);
  assert.equal(percentile([Number.NaN, 5], 0.5), 5);
});

test("aggregateRuns takes the median of per-repetition percentiles", () => {
  const stats = aggregateRuns([
    run({ requests: 100, latency_ms: { p50: 10, p95: 20, p99: 30, mean: 12 } }),
    run({ requests: 300, latency_ms: { p50: 20, p95: 40, p99: 50, mean: 22 } }),
    run({ requests: 200, latency_ms: { p50: 30, p95: 60, p99: 70, mean: 32 } }),
  ]);
  assert.equal(stats.status, "ok");
  assert.equal(stats.requests, 600);
  assert.equal(stats.requests_per_second, 100);
  assert.equal(stats.latency_ms.p50, 20);
  assert.equal(stats.latency_ms.p95, 40);
  assert.equal(stats.repetitions, 3);
});

test("aggregateRuns reports partial status when a run had errors and handles no samples", () => {
  const partial = aggregateRuns([run({ errors: 2 })]);
  assert.equal(partial.status, "partial");
  assert.equal(partial.errors, 2);
  const missing = aggregateRuns([]);
  assert.equal(missing.status, "missing");
  assert.equal(missing.latency_ms.p50, null);
});

test("bindingOverhead compares the binding scenario with plain on the same target", () => {
  const results = fixtures();
  const rows = bindingOverhead(results.targets);
  assert.equal(rows.length, 2);
  const kv = rows.find((row) => row.binding === "kv");
  assert.equal(kv.target, "openflare");
  assert.equal(kv.added_p50_ms, 4);
  assert.equal(kv.added_p95_ms, 8);
  assert.equal(kv.requests_per_second_ratio, 0.8);
});

test("renderMarkdown includes the recorded environment, scenarios and caveats", () => {
  const text = renderMarkdown(fixtures());
  assert.match(text, /Example CPU \(4 logical cores\)/);
  assert.match(text, /### Plain fetch/);
  assert.match(text, /### KV read on the request path/);
  assert.match(text, /### D1 read on the request path/);
  assert.match(text, /Shared runner/);
  assert.match(text, /OpenFlare ingress \(one tenant\)/);
});

test("siteDocument drops per-repetition samples and recomputes binding overhead", () => {
  const results = fixtures();
  const site = siteDocument(results);
  assert.equal(site.targets[0].scenarios.plain.runs, undefined);
  assert.equal(site.binding_overhead.length, 2);
  assert.equal(site.method_url, "https://github.com/becoolme/openflare/blob/main/docs/benchmark.md");
});

test("updateGeneratedSection only replaces the marked region", () => {
  const text = `# Method\n\nKeep this.\n\n${GENERATED_BEGIN}\nold\n${GENERATED_END}\n\nKeep this too.\n`;
  const updated = updateGeneratedSection(text, "## Recorded run\n\nnew\n");
  assert.match(updated, /^# Method\n\nKeep this\./);
  assert.match(updated, /## Recorded run\n\nnew/);
  assert.match(updated, /Keep this too\.\n$/);
  assert.doesNotMatch(updated, /\nold\n/);
});

test("updateGeneratedSection rejects a document without markers", () => {
  assert.throws(() => updateGeneratedSection("# Method\n", "new"), /markers not found/);
});

test("validateResults rejects an incomplete publish", () => {
  assert.deepEqual(validateResults(fixtures()), []);
  const broken = fixtures();
  broken.targets = [];
  broken.caveats = [];
  const errors = validateResults(broken);
  assert.match(errors.join("\n"), /targets must not be empty/);
  assert.match(errors.join("\n"), /caveats must not be empty/);
});

test("workflow is scheduled and uploads generated results", () => {
  const workflow = readFileSync(
    new URL("../../.github/workflows/platform-bench.yml", import.meta.url),
    "utf8",
  );
  assert.match(workflow, /schedule:/);
  assert.match(workflow, /cron:/);
  assert.match(workflow, /scripts\/bench\/platform-bench\.sh/);
  assert.match(workflow, /actions\/upload-artifact/);
  assert.match(workflow, /bench-results\/platform/);
  assert.match(workflow, /docs\/benchmark\.md/);
});

test("docs and site page point at the generated benchmark data", () => {
  const docs = readFileSync(new URL("../../docs/benchmark.md", import.meta.url), "utf8");
  assert.match(docs, /BEGIN GENERATED BENCHMARK/);
  assert.match(docs, /END GENERATED BENCHMARK/);
  assert.match(docs, /scripts\/bench\/platform-bench\.sh/);
  const page = readFileSync(
    new URL("../../site/src/pages/benchmark.astro", import.meta.url),
    "utf8",
  );
  assert.match(page, /data\/benchmark\.json/);
  assert.match(page, /docs\/benchmark\.md/);
});

test("parseArgs applies quick defaults and validates target names", () => {
  const quick = parseArgs(["--quick", "--targets", "workerd"]);
  assert.equal(quick.duration, 1);
  assert.equal(quick.warmup, 0.2);
  assert.equal(quick.connections, 8);
  assert.equal(quick.repetitions, 1);
  assert.deepEqual(quick.targets, ["workerd"]);
  assert.throws(() => parseArgs(["--targets", "other"]), /unknown target/);
  assert.throws(() => parseArgs(["--targets", "cloudflare"]), /--cloudflare-url/);
  assert.throws(() => parseArgs(["--duration", "0.1"]), /at least 0.5/);
});
