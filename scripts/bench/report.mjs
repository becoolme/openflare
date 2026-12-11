#!/usr/bin/env node
// Turn raw container-runtime benchmark observations into a comparison report.
//
// `scripts/bench/runtime-compare.sh` writes `results.json` with one observation
// per workload sample. This module owns the parts that must stay stable when
// the harness changes: median/percentile selection, exclusion of failed runs,
// the runsc/runc ratio, and the Markdown rendering. It is deliberately free of
// Docker calls so the unit tests can exercise it with fixture data.
//
//   node scripts/bench/report.mjs --input bench-results/results.json \
//     --out bench-results

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEFAULT_OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bench-results");

/**
 * Numeric median. Returns null for an empty list. The caller is responsible
 * for sorting; this accepts any finite numbers.
 */
export function median(values) {
  const sorted = values.filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[middle];
  return (sorted[middle - 1] + sorted[middle]) / 2;
}

/**
 * Linear-interpolation percentile (the same definition as numpy's default).
 * `p` is a fraction in (0, 1); p50 over a sample set is the median.
 */
export function percentile(values, p) {
  const sorted = values.filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  if (sorted.length === 1) return sorted[0];
  const clamped = Math.min(1, Math.max(0, p));
  const position = clamped * (sorted.length - 1);
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  if (lower === upper) return sorted[lower];
  const weight = position - lower;
  return sorted[lower] * (1 - weight) + sorted[upper] * weight;
}

function runtimeNames(results) {
  const configured = results?.config?.runtimes;
  if (Array.isArray(configured) && configured.length > 0) return configured;
  return ["runsc", "runc"];
}

function observationsOf(results) {
  return Array.isArray(results?.observations) ? results.observations : [];
}

function isCompatibility(observation) {
  return observation?.kind === "compatibility";
}

function statsFor(observations) {
  const ok = observations.filter(
    (observation) => observation.status !== "failed" && Number.isFinite(observation.value),
  );
  const failed = observations.filter((observation) => observation.status === "failed");
  const values = ok.map((observation) => observation.value);
  return {
    ok: ok.length,
    failed: failed.length,
    median: median(values),
    p50: percentile(values, 0.5),
    p95: percentile(values, 0.95),
    values,
  };
}

/**
 * Group observations by workload and metric, then by runtime. Rows keep the
 * order of first appearance so the report follows the harness run order.
 */
export function summarize(results) {
  const runtimes = runtimeNames(results);
  const groups = new Map();
  const compatibility = [];

  for (const observation of observationsOf(results)) {
    if (isCompatibility(observation)) {
      compatibility.push(observation);
      continue;
    }
    if (!observation || typeof observation.workload !== "string") continue;
    if (typeof observation.metric !== "string" || typeof observation.runtime !== "string") continue;
    const key = `${observation.workload}\u0000${observation.metric}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        workload: observation.workload,
        label: observation.workload_label ?? observation.workload,
        metric: observation.metric,
        unit: observation.unit ?? "",
        direction: observation.direction === "lower" ? "lower" : "higher",
        distribution: observation.distribution === true,
        runtimes: {},
      };
      groups.set(key, group);
    }
    group.distribution ||= observation.distribution === true;
    if (!group.runtimes[observation.runtime]) group.runtimes[observation.runtime] = [];
    group.runtimes[observation.runtime].push(observation);
  }

  const candidate = runtimes[0];
  const baseline = runtimes[1];
  const rows = [];
  for (const group of groups.values()) {
    const byRuntime = {};
    for (const runtime of runtimes) {
      byRuntime[runtime] = statsFor(group.runtimes[runtime] ?? []);
    }
    // Keep a runtime that was requested but produced no observation visible,
    // so a missing workload is not silently dropped from the table.
    for (const [runtime, observations] of Object.entries(group.runtimes)) {
      if (!byRuntime[runtime]) byRuntime[runtime] = statsFor(observations);
    }
    const candidateMedian = candidate ? byRuntime[candidate]?.median : null;
    const baselineMedian = baseline ? byRuntime[baseline]?.median : null;
    const ratio =
      Number.isFinite(candidateMedian) &&
      Number.isFinite(baselineMedian) &&
      baselineMedian !== 0
        ? candidateMedian / baselineMedian
        : null;
    rows.push({
      ...group,
      runtimes: byRuntime,
      ratio,
      change_percent: ratio === null ? null : (ratio - 1) * 100,
    });
  }

  const failures = observationsOf(results)
    .filter((observation) => !isCompatibility(observation) && observation.status === "failed")
    .map((observation) => ({
      workload: observation.workload,
      label: observation.workload_label ?? observation.workload,
      metric: observation.metric,
      runtime: observation.runtime,
      repetition: observation.repetition,
      error: observation.error ?? "run failed",
    }));

  return { runtimes, rows, compatibility, failures };
}

function formatNumber(value) {
  if (!Number.isFinite(value)) return "-";
  const abs = Math.abs(value);
  const digits = abs >= 1000 ? 0 : abs >= 100 ? 1 : abs >= 10 ? 2 : 3;
  return value.toFixed(digits);
}

function formatRatio(value) {
  if (!Number.isFinite(value)) return "-";
  return value.toFixed(3);
}

function formatChange(value) {
  if (!Number.isFinite(value)) return "-";
  const sign = value > 0 ? "+" : "";
  return `${sign}${value.toFixed(1)}%`;
}

function cellFor(stats, distribution) {
  if (!stats || stats.median === null) return "-";
  if (!distribution) return formatNumber(stats.median);
  return `${formatNumber(stats.p50)} / ${formatNumber(stats.p95)}`;
}

function markdownEscape(value) {
  return String(value).replaceAll("|", "\\|").replaceAll("\n", " ");
}

function renderEnvironment(environment) {
  if (!environment) return [];
  const rows = [
    ["Kernel", environment.kernel],
    ["CPU", environment.cpu_model],
    ["CPU count", environment.cpus],
    ["Memory", environment.memory_mib ? `${formatNumber(environment.memory_mib)} MiB` : undefined],
    ["Docker", environment.docker_version],
    ["Storage driver", environment.docker_storage_driver],
    ["Backing filesystem", environment.docker_backing_filesystem],
    ["runsc", environment.runsc_version],
    ["gVisor platform", environment.gvisor_platform],
    ["KVM device", environment.kvm_device === true ? "present" : "absent"],
  ].filter(([, value]) => value !== undefined && value !== null && value !== "");
  if (rows.length === 0) return [];
  return [
    "## Environment",
    "",
    "| Item | Value |",
    "| --- | --- |",
    ...rows.map(([item, value]) => `| ${item} | ${markdownEscape(value)} |`),
    "",
  ];
}

/**
 * Render the comparison as Markdown. No hostnames, usernames or host paths are
 * written: the harness records only generic hardware and software metadata.
 */
export function renderMarkdown(results) {
  const summary = summarize(results);
  const config = results?.config ?? {};
  const [candidate = "runsc", baseline = "runc"] = summary.runtimes;
  const mode = config.mode ?? "unknown";
  const repetitions = config.repetitions ?? "unknown";
  const distributions = config.distributions ?? {};
  const lines = [
    `# Container runtime comparison: ${candidate} vs ${baseline}`,
    "",
    `Mode: **${mode}**. Repetitions: **${repetitions}**. ` +
      `Each value is the median across successful runs unless the metric is marked as a distribution.`,
    "",
    ...renderEnvironment(results?.environment),
    "## Results",
    "",
    `Values are medians. The ratio is \`${candidate} / ${baseline}\`; a value below 1 means ` +
      `${candidate} reported less of the metric than ${baseline}, which is better for throughput and ` +
      `worse for latency and startup time. Distribution metrics show p50 / p95 across all samples.`,
    "",
    `| Workload | Metric | ${baseline} | ${candidate} | ${candidate}/${baseline} | Change | Direction | Samples (${candidate}) |`,
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
  ];

  for (const row of summary.rows) {
    const baselineStats = row.runtimes[baseline];
    const candidateStats = row.runtimes[candidate];
    const unit = row.unit ? ` (${row.unit})` : "";
    const samples =
      candidateStats === undefined
        ? "-"
        : `${candidateStats.ok} ok / ${candidateStats.failed} failed`;
    lines.push(
      `| ${markdownEscape(row.label)} | ${markdownEscape(row.metric)}${unit} | ` +
        `${cellFor(baselineStats, row.distribution)} | ` +
        `${cellFor(candidateStats, row.distribution)} | ` +
        `${formatRatio(row.ratio)} | ${formatChange(row.change_percent)} | ` +
        `${row.direction === "lower" ? "lower is better" : "higher is better"} | ${samples} |`,
    );
  }

  if (summary.compatibility.length > 0) {
    lines.push("", "## Compatibility smoke", "");
    const probes = [...new Set(summary.compatibility.map((item) => item.probe ?? "probe"))];
    const observed = [...new Set(summary.compatibility.map((item) => item.runtime).filter(Boolean))];
    const runtimes = [baseline, candidate, ...observed].filter(
      (runtime, index, all) =>
        runtime && all.indexOf(runtime) === index && observed.includes(runtime),
    );
    lines.push(
      `| Probe | ${runtimes.join(" | ")} |`,
      `| --- | ${runtimes.map(() => "---").join(" | ")} |`,
    );
    for (const probe of probes) {
      const cells = runtimes.map((runtime) => {
        const item = summary.compatibility.find(
          (entry) => (entry.probe ?? "probe") === probe && entry.runtime === runtime,
        );
        if (!item) return "-";
        const status = item.status === "ok" ? "works" : item.status;
        const detail = item.detail ? `: ${markdownEscape(item.detail)}` : "";
        return `${status}${detail}`;
      });
      lines.push(`| ${markdownEscape(probe)} | ${cells.join(" | ")} |`);
    }
  }

  if (summary.failures.length > 0) {
    lines.push("", "## Failed runs", "");
    lines.push(
      "These runs were excluded from the medians. A workload with no successful run is shown with `-`.",
      "",
      "| Workload | Metric | Runtime | Repetition | Error |",
      "| --- | --- | --- | --- | --- |",
    );
    for (const failure of summary.failures) {
      lines.push(
        `| ${markdownEscape(failure.label)} | ${markdownEscape(failure.metric)} | ` +
          `${markdownEscape(failure.runtime)} | ${failure.repetition ?? "-"} | ` +
          `${markdownEscape(failure.error)} |`,
      );
    }
  }

  const durationLines = Object.entries(distributions).map(([key, value]) => `${key}=${value}`);
  lines.push(
    "",
    "## Method notes",
    "",
    "- Containers use the standalone runner's security shape: the same dropped and added " +
      "capability sets, `no-new-privileges`, memory/swap, CPU and PID limits, and json-file logs.",
    "- Every workload creates its own server container; repetitions alternate the runtime order.",
    "- Latency percentiles in the PostgreSQL and HTTP workloads are measured by the load " +
      "generator on the server workload, not by a web dashboard.",
    "- fio uses direct I/O with cache invalidation. gVisor can still satisfy reads and " +
      "fsync-off writes from the Sentry cache, and its rootfs is sandbox-backed, so those " +
      "rows are cache-sensitive; the named-volume fsync-on write rows are the disk-path " +
      "comparison.",
    "- Failed runs are listed above and excluded from medians; the harness exits non-zero when a " +
      "workload has no successful sample for a requested runtime.",
  );
  if (durationLines.length > 0) lines.push("", `Workload parameters: ${durationLines.join(", ")}.`);
  lines.push("");
  return { markdown: lines.join("\n"), summary, config };
}

export function writeReport(results, outDir) {
  const { markdown, summary } = renderMarkdown(results);
  const markdownPath = join(outDir, "report.md");
  const summaryPath = join(outDir, "summary.json");
  writeFileSync(markdownPath, markdown);
  writeFileSync(
    summaryPath,
    `${JSON.stringify(
      {
        schema: 1,
        environment: results.environment ?? null,
        config: results.config ?? null,
        runtimes: summary.runtimes,
        rows: summary.rows,
        compatibility: summary.compatibility,
        failures: summary.failures,
      },
      null,
      2,
    )}\n`,
  );
  return { markdownPath, summaryPath, summary };
}

function parseArgs(argv) {
  const args = { input: null, out: DEFAULT_OUT };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--input") args.input = argv[++index];
    else if (arg === "--out") args.out = argv[++index];
    else if (arg === "--help" || arg === "-h") args.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.input) {
    console.log("usage: node scripts/bench/report.mjs --input results.json [--out dir]");
    process.exit(args.help ? 0 : 2);
  }
  const results = JSON.parse(readFileSync(args.input, "utf8"));
  const { markdownPath, summaryPath, summary } = writeReport(results, args.out);
  console.log(`wrote ${markdownPath}`);
  console.log(`wrote ${summaryPath}`);
  const unusable = summary.failures.length > 0;
  console.log(
    `rows=${summary.rows.length} failures=${summary.failures.length}` +
      (unusable ? " (failed runs are excluded from medians)" : ""),
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
