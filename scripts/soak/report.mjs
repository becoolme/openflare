// Soak sample parsing and bound assessment (pure functions, no I/O).
//
// Growth tests print one sample per observation as
//   OF_SOAK_SAMPLE {"metric":"...","value":123,"max":456,"round":1,
//                   "constant":true,"max_growth":8}
// `max` is the hard threshold for that observation. `constant:true`
// additionally asserts the series does not grow across rounds by more
// than `max_growth` (default 0). Samples without `max` are informational
// (reported in the artifact, not gated).

export const SAMPLE_PREFIX = "OF_SOAK_SAMPLE ";

// Every metric the harness requires a sample for. A missing metric means
// a growth test did not run (or did not report), which must fail the run
// rather than silently pass.
export const REQUIRED_METRICS = [
  "of_metrics_counter_series",
  "of_metrics_gauge_series",
  "of_metrics_histogram_series",
  "of_sql_dedup_readonly_lsn_delta",
  "of_sql_dedup_expired_rows",
  "of_sql_dedup_rows_after_drain",
  "of_sql_persist_segment_objects",
  "of_sql_persist_snapshot_objects",
  "of_sql_persist_chain_len",
  "of_provider_kv_files_after_delete_churn",
  "of_provider_kv_live_rows_after_expiry",
  "of_host_relaunch_spread_ms",
  "of_host_failure_window_events",
];

export function parseSamples(logText) {
  const samples = [];
  let malformed = 0;
  for (const line of String(logText).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith(SAMPLE_PREFIX)) continue;
    try {
      const parsed = JSON.parse(trimmed.slice(SAMPLE_PREFIX.length).trim());
      if (
        typeof parsed?.metric !== "string" ||
        typeof parsed?.value !== "number" ||
        !Number.isFinite(parsed.value)
      ) {
        malformed++;
        continue;
      }
      samples.push({
        metric: parsed.metric,
        value: parsed.value,
        ...(typeof parsed.max === "number" ? { max: parsed.max } : {}),
        ...(typeof parsed.round === "number" ? { round: parsed.round } : {}),
        ...(parsed.constant === true ? { constant: true } : {}),
        ...(typeof parsed.max_growth === "number"
          ? { max_growth: parsed.max_growth }
          : {}),
      });
    } catch {
      malformed++;
    }
  }
  return { samples, malformed };
}

export function assess(samples, required = REQUIRED_METRICS) {
  const violations = [];
  for (const sample of samples) {
    if (typeof sample.max === "number" && sample.value > sample.max) {
      violations.push({
        kind: "threshold",
        metric: sample.metric,
        value: sample.value,
        max: sample.max,
        ...(sample.round !== undefined ? { round: sample.round } : {}),
      });
    }
  }
  const byMetric = new Map();
  for (const sample of samples) {
    const group = byMetric.get(sample.metric) ?? [];
    group.push(sample);
    byMetric.set(sample.metric, group);
  }
  for (const [metric, group] of byMetric) {
    if (group.length < 2) continue;
    const first = group[0];
    const last = group[group.length - 1];
    const constant = group.some((s) => s.constant === true);
    if (!constant) continue;
    const slack = last.max_growth ?? first.max_growth ?? 0;
    if (last.value > first.value + slack) {
      violations.push({
        kind: "growth",
        metric,
        value: last.value,
        max: first.value + slack,
        ...(last.round !== undefined ? { round: last.round } : {}),
      });
    }
  }
  for (const metric of required) {
    if (!byMetric.has(metric)) {
      violations.push({ kind: "missing", metric, value: null, max: null });
    }
  }
  return violations;
}

function violationLine(v) {
  if (v.kind === "missing") return `missing sample for ${v.metric}`;
  const round = v.round !== undefined ? ` round ${v.round}` : "";
  if (v.kind === "growth") {
    return `${v.metric}${round}: grew to ${v.value} (allowed ${v.max})`;
  }
  return `${v.metric}${round}: ${v.value} over bound ${v.max}`;
}

export function renderMarkdown(results) {
  const lines = [
    "# Soak growth report",
    "",
    `- Mode: ${results.mode}`,
    `- Ops override: ${results.ops ?? "default"}`,
    `- Duration: ${(results.duration_ms / 1000).toFixed(1)}s`,
    `- Cargo exit code: ${results.cargo_exit_code}`,
    `- Verdict: ${results.violations.length === 0 && results.cargo_exit_code === 0 ? "PASS" : "FAIL"}`,
    "",
    "## Samples",
    "",
    "| Metric | Round | Value | Bound |",
    "| --- | --- | --- | --- |",
  ];
  for (const s of results.samples) {
    lines.push(
      `| ${s.metric} | ${s.round ?? "-"} | ${s.value} | ${s.max ?? "-"} |`,
    );
  }
  lines.push("", "## Violations", "");
  if (results.violations.length === 0) {
    lines.push("None.");
  } else {
    for (const v of results.violations) lines.push(`- ${violationLine(v)}`);
  }
  lines.push(
    "",
    "## Tests",
    "",
    "| Test | Result |",
    "| --- | --- |",
  );
  for (const t of results.tests) {
    lines.push(`| ${t.name} | ${t.result} |`);
  }
  lines.push("");
  return lines.join("\n");
}

export function parseTestResults(logText) {
  const tests = [];
  for (const line of String(logText).split(/\r?\n/)) {
    const m = line.match(/^test\s+(\S+)\s+\.\.\.\s+(ok|FAILED|ignored)$/);
    if (m && m[1].includes("growth_soak")) {
      tests.push({ name: m[1], result: m[2] });
    }
  }
  return tests;
}
