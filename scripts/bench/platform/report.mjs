#!/usr/bin/env node
// Statistics and rendering for the platform benchmark.
//
// `run.mjs` writes one observation per scenario repetition. This module owns
// the parts that must stay stable and testable without starting workerd:
// percentile selection, aggregation across repetitions, the Markdown report,
// the site JSON shape and the checked-in docs update. It never reads host
// paths, environment variables or process state.

import { readFileSync, writeFileSync } from "node:fs";

export const GENERATED_BEGIN = "<!-- BEGIN GENERATED BENCHMARK -->";
export const GENERATED_END = "<!-- END GENERATED BENCHMARK -->";

const SCENARIO_LABELS = {
  plain: "Plain fetch",
  kv: "KV read on the request path",
  d1: "D1 read on the request path",
};

/**
 * Linear-interpolation percentile (same definition as numpy's default).
 * `values` may contain non-finite entries; they are ignored.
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

/** Numeric median. Returns null for an empty list. */
export function median(values) {
  return percentile(values, 0.5);
}

function finite(value) {
  return typeof value === "number" && Number.isFinite(value);
}

function medianOf(runs, pick) {
  return median(runs.map(pick).filter(finite));
}

/**
 * Aggregate the per-repetition observations for one target/scenario.
 *
 * Each repetition already reports its own p50/p95/p99 over its request
 * samples. The aggregate is the median of those per-run percentiles, which
 * keeps a slow repetition from dominating and is the same rule the report
 * explains to readers.
 */
export function aggregateRuns(runs) {
  const usable = Array.isArray(runs) ? runs.filter((run) => run && run.requests > 0) : [];
  if (usable.length === 0) {
    return {
      status: "missing",
      requests: 0,
      errors: 0,
      requests_per_second: null,
      latency_ms: { p50: null, p95: null, p99: null, mean: null },
      rss_mib: {
        workerd_median: null,
        workerd_peak: null,
        tree_median: null,
        tree_peak: null,
      },
      repetitions: 0,
    };
  }
  const errors = usable.reduce((sum, run) => sum + (Number(run.errors) || 0), 0);
  return {
    status: errors === 0 ? "ok" : "partial",
    requests: usable.reduce((sum, run) => sum + (Number(run.requests) || 0), 0),
    errors,
    requests_per_second: median(usable.map((run) => run.requests_per_second).filter(finite)),
    latency_ms: {
      p50: medianOf(usable, (run) => run.latency_ms?.p50),
      p95: medianOf(usable, (run) => run.latency_ms?.p95),
      p99: medianOf(usable, (run) => run.latency_ms?.p99),
      mean: medianOf(usable, (run) => run.latency_ms?.mean),
    },
    rss_mib: {
      workerd_median: medianOf(usable, (run) => run.rss_mib?.workerd_median),
      workerd_peak: medianOf(usable, (run) => run.rss_mib?.workerd_peak),
      tree_median: medianOf(usable, (run) => run.rss_mib?.tree_median),
      tree_peak: medianOf(usable, (run) => run.rss_mib?.tree_peak),
    },
    repetitions: usable.length,
  };
}

/**
 * Compare each binding scenario with `/plain` on the same target. A positive
 * `added_p50_ms` is the extra median latency one binding call adds on this
 * run; it is not a provider-only number, it includes the facade hop.
 */
export function bindingOverhead(targets) {
  const rows = [];
  for (const target of Array.isArray(targets) ? targets : []) {
    const plain = target?.scenarios?.plain;
    if (!plain || !finite(plain.latency_ms?.p50)) continue;
    for (const binding of ["kv", "d1"]) {
      const scenario = target.scenarios[binding];
      if (!scenario || !finite(scenario.latency_ms?.p50)) continue;
      const throughputRatio = finite(scenario.requests_per_second)
        ? scenario.requests_per_second / plain.requests_per_second
        : null;
      rows.push({
        target: target.id,
        target_label: target.label,
        binding,
        baseline: "plain",
        added_p50_ms: scenario.latency_ms.p50 - plain.latency_ms.p50,
        added_p95_ms:
          finite(scenario.latency_ms.p95) && finite(plain.latency_ms.p95)
            ? scenario.latency_ms.p95 - plain.latency_ms.p95
            : null,
        requests_per_second_ratio: throughputRatio,
      });
    }
  }
  return rows;
}

function formatNumber(value, digits = 0) {
  if (!finite(value)) return "-";
  return value.toFixed(digits);
}

function formatFixed(value, digits) {
  if (!finite(value)) return "-";
  return value.toFixed(digits);
}

function runtimeCell(target) {
  if (!target.runtime) return "-";
  return String(target.runtime);
}

function memoryCell(stats) {
  if (!stats || !finite(stats.workerd_median)) return "-";
  return `${formatFixed(stats.workerd_median, 1)} / ${formatFixed(stats.workerd_peak, 1)}`;
}

function scenarioTable(results, scenario) {
  const rows = [];
  for (const target of results.targets ?? []) {
    const stats = target.scenarios?.[scenario];
    if (!stats || stats.status === "missing") continue;
    rows.push(
      `| ${target.label} | ${runtimeCell(target)} | ${formatFixed(stats.requests_per_second, 1)} | ` +
        `${formatFixed(stats.latency_ms?.p50, 3)} | ${formatFixed(stats.latency_ms?.p95, 3)} | ` +
        `${formatFixed(stats.latency_ms?.p99, 3)} | ${stats.errors} |`,
    );
  }
  if (rows.length === 0) return `_No ${SCENARIO_LABELS[scenario] ?? scenario} samples were recorded._\n`;
  return [
    "| Target | Runtime | Requests/s | p50 ms | p95 ms | p99 ms | Errors |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ...rows,
    "",
  ].join("\n");
}

function environmentTable(environment) {
  const rows = [
    ["Operating system", environment.os],
    ["CPU", `${environment.cpu_model} (${environment.cpu_count} logical cores)`],
    ["Memory", `${formatFixed(environment.memory_mib, 0)} MiB`],
    ["Node.js", environment.node_version],
    ["Git commit", environment.git_commit ?? "-"],
    [
      "workerd",
      environment.workerd
        ? `${environment.workerd.version ?? "-"} (sha256 ${String(environment.workerd.sha256 ?? "-").slice(0, 12)}..., pin ${environment.workerd.pinned ? "match" : "mismatch"})`
        : "-",
    ],
  ];
  return [
    "| Item | Value |",
    "| --- | --- |",
    ...rows.map(([key, value]) => `| ${key} | ${value ?? "-"} |`),
    "",
  ].join("\n");
}

function coldStartTable(results) {
  const rows = [];
  for (const target of results.targets ?? []) {
    if (!finite(target.cold_start_ms)) continue;
    const plain = target.scenarios?.plain ?? {};
    rows.push(
      `| ${target.label} | ${runtimeCell(target)} | ${formatFixed(target.cold_start_ms, 1)} | ${memoryCell(plain.rss_mib)} | ${formatFixed(plain.rss_mib?.tree_median, 1)} |`,
    );
  }
  if (rows.length === 0) return "_No cold-start samples were recorded._\n";
  return [
    "| Target | Runtime | Spawn to first 200 ms | workerd RSS p50 / peak MiB | Process-tree RSS p50 MiB |",
    "| --- | --- | ---: | ---: | ---: |",
    ...rows,
    "",
  ].join("\n");
}

function overheadTable(results) {
  const rows = [];
  for (const row of bindingOverhead(results.targets)) {
    rows.push(
      `| ${row.target_label} | ${row.binding.toUpperCase()} | ${formatFixed(row.added_p50_ms, 3)} | ${formatFixed(row.added_p95_ms, 3)} | ${formatFixed(row.requests_per_second_ratio, 3)} |`,
    );
  }
  if (rows.length === 0) return "_No paired binding samples were recorded._\n";
  return [
    "| Target | Binding | Added p50 ms | Added p95 ms | Throughput vs plain |",
    "| --- | --- | ---: | ---: | ---: |",
    ...rows,
    "",
  ].join("\n");
}

/**
 * Render the complete generated report. `title` is omitted for the section
 * embedded in docs/benchmark.md, which supplies its own heading.
 */
export function renderMarkdown(results, { title = "# Platform benchmark results" } = {}) {
  const config = results.config ?? {};
  const lines = [];
  if (title) lines.push(title, "");
  lines.push(
    `Generated: ${results.generated_at ?? "-"}`,
    "",
    `Config: ${config.connections} connections, ${formatFixed(config.duration_ms / 1000, 1)} s per sample, ` +
      `${formatFixed(config.warmup_ms / 1000, 1)} s warm-up, ${config.repetitions} repetition(s), ` +
      `${config.payload_bytes} byte response.`,
    "",
    "## Environment",
    "",
    environmentTable(results.environment ?? {}),
    "## Throughput and latency",
    "",
  );
  for (const scenario of ["plain", "kv", "d1"]) {
    const recorded = (results.targets ?? []).some((target) => target.scenarios?.[scenario]);
    const requested = Array.isArray(results.config?.scenarios)
      ? results.config.scenarios.includes(scenario)
      : true;
    if (!recorded && !requested) continue;
    lines.push(`### ${SCENARIO_LABELS[scenario]}`, "", scenarioTable(results, scenario));
  }
  lines.push("## Cold start and memory", "", coldStartTable(results));
  lines.push("## Binding hop cost", "", overheadTable(results));
  if (Array.isArray(results.skipped_targets) && results.skipped_targets.length > 0) {
    lines.push("## Skipped targets", "");
    for (const skipped of results.skipped_targets) {
      lines.push(`- ${skipped.label}: ${skipped.reason}`);
    }
    lines.push("");
  }
  lines.push("## Caveats", "");
  for (const caveat of results.caveats ?? []) lines.push(`- ${caveat}`);
  lines.push("");
  return `${lines.join("\n").trimEnd()}\n`;
}

/** Drop the per-repetition samples from the JSON the site imports. */
export function siteDocument(results) {
  const targets = (results.targets ?? []).map((target) => {
    const scenarios = {};
    for (const [name, stats] of Object.entries(target.scenarios ?? {})) {
      const clone = { ...stats };
      delete clone.runs;
      scenarios[name] = clone;
    }
    return { ...target, scenarios };
  });
  return {
    schema_version: results.schema_version,
    generated_at: results.generated_at,
    environment: results.environment,
    config: results.config,
    targets,
    skipped_targets: results.skipped_targets ?? [],
    binding_overhead: bindingOverhead(targets),
    caveats: results.caveats ?? [],
    method_url: "https://github.com/becoolme/openflare/blob/main/docs/benchmark.md",
  };
}

/** Replace the marked generated region in docs/benchmark.md. */
export function updateGeneratedSection(text, generated) {
  const begin = text.indexOf(GENERATED_BEGIN);
  const end = text.indexOf(GENERATED_END);
  if (begin < 0 || end < 0 || end <= begin) {
    throw new Error(`generated markers not found or out of order (${GENERATED_BEGIN} ... ${GENERATED_END})`);
  }
  const before = text.slice(0, begin + GENERATED_BEGIN.length);
  const after = text.slice(end);
  return `${before}\n\n${generated.trimEnd()}\n\n${after}`;
}

/**
 * Minimal shape check used before writing anything. It catches a broken run
 * (empty target or missing environment) instead of publishing a page full of
 * dashes.
 */
export function validateResults(results) {
  const errors = [];
  if (!results || typeof results !== "object") return ["results is not an object"];
  if (results.schema_version !== 1) errors.push("schema_version must be 1");
  if (!results.generated_at) errors.push("generated_at is missing");
  if (!results.environment) errors.push("environment is missing");
  if (!Array.isArray(results.targets) || results.targets.length === 0) {
    errors.push("targets must not be empty");
  }
  for (const target of results.targets ?? []) {
    if (!target.id) errors.push("target id is missing");
    if (!target.scenarios || typeof target.scenarios !== "object") {
      errors.push(`target ${target.id ?? "?"} has no scenarios`);
      continue;
    }
    if (!target.scenarios.plain) errors.push(`target ${target.id} has no plain scenario`);
  }
  if (!Array.isArray(results.caveats) || results.caveats.length === 0) {
    errors.push("caveats must not be empty");
  }
  return errors;
}

export function writeSiteDocument(results, path) {
  const errors = validateResults(results);
  if (errors.length > 0) throw new Error(`refusing to publish invalid results: ${errors.join("; ")}`);
  writeFileSync(path, `${JSON.stringify(siteDocument(results), null, 2)}\n`);
}

// The docs page supplies its own `## Recorded run` heading, so the generated
// report's headings move one level down to stay inside that section.
function demoteHeadings(markdown) {
  return markdown
    .split("\n")
    .map((line) => {
      if (line.startsWith("#### ")) return `##### ${line.slice(5)}`;
      if (line.startsWith("### ")) return `#### ${line.slice(4)}`;
      if (line.startsWith("## ")) return `### ${line.slice(3)}`;
      return line;
    })
    .join("\n");
}

export function writeDocsSection(results, path) {
  const errors = validateResults(results);
  if (errors.length > 0) throw new Error(`refusing to update docs from invalid results: ${errors.join("; ")}`);
  const current = readFileSync(path, "utf8");
  const generated = demoteHeadings(renderMarkdown(results, { title: "" }));
  writeFileSync(path, updateGeneratedSection(current, generated));
}
