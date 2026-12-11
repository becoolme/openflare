import assert from "node:assert/strict";
import { test } from "node:test";

import {
  median,
  percentile,
  renderMarkdown,
  summarize,
} from "../bench/report.mjs";

function observation(overrides) {
  return {
    workload: "workload",
    workload_label: "Workload",
    metric: "throughput",
    unit: "ops/s",
    direction: "higher",
    runtime: "runc",
    repetition: 0,
    status: "ok",
    value: 100,
    ...overrides,
  };
}

function results(observations) {
  return {
    schema: 1,
    environment: {
      kernel: "test-kernel",
      cpu_model: "test-cpu",
      cpus: 4,
      memory_mib: 8192,
      docker_version: "test-docker",
      docker_storage_driver: "overlay2",
      docker_backing_filesystem: "ext4",
      runsc_version: "test-runsc",
      gvisor_platform: "systrap",
      kvm_device: false,
    },
    config: { mode: "quick", repetitions: 3, runtimes: ["runsc", "runc"] },
    observations,
  };
}

test("median uses the middle value and averages even counts", () => {
  assert.equal(median([3, 1, 2]), 2);
  assert.equal(median([4, 1, 3, 2]), 2.5);
  assert.equal(median([]), null);
  assert.equal(median([Number.NaN, 5]), 5);
});

test("percentile interpolates between ranks", () => {
  const values = [10, 20, 30, 40, 50];
  assert.equal(percentile(values, 0.5), 30);
  assert.equal(percentile(values, 0.95), 48);
  assert.equal(percentile([42], 0.99), 42);
  assert.equal(percentile([], 0.5), null);
});

test("summarize reports medians and the candidate/baseline ratio", () => {
  const summary = summarize(
    results([
      observation({ runtime: "runc", value: 100, repetition: 0 }),
      observation({ runtime: "runc", value: 120, repetition: 1 }),
      observation({ runtime: "runc", value: 110, repetition: 2 }),
      observation({ runtime: "runsc", value: 90, repetition: 0 }),
      observation({ runtime: "runsc", value: 100, repetition: 1 }),
      observation({ runtime: "runsc", value: 95, repetition: 2 }),
    ]),
  );
  assert.equal(summary.rows.length, 1);
  const row = summary.rows[0];
  assert.equal(row.runtimes.runc.median, 110);
  assert.equal(row.runtimes.runsc.median, 95);
  assert.equal(row.ratio, 95 / 110);
  assert.equal(row.change_percent, (95 / 110 - 1) * 100);
  assert.equal(summary.failures.length, 0);
});

test("failed runs are excluded and counted per runtime", () => {
  const summary = summarize(
    results([
      observation({ runtime: "runc", value: 100 }),
      observation({ runtime: "runsc", value: 90 }),
      observation({ runtime: "runsc", status: "failed", error: "boom" }),
      observation({ runtime: "runsc", value: 70, repetition: 1 }),
    ]),
  );
  const row = summary.rows[0];
  assert.equal(row.runtimes.runsc.ok, 2);
  assert.equal(row.runtimes.runsc.failed, 1);
  assert.equal(row.runtimes.runsc.median, 80);
  assert.equal(summary.failures.length, 1);
  assert.equal(summary.failures[0].error, "boom");
  assert.equal(row.ratio, 0.8);
});

test("a runtime with only failed runs yields a dash, not a bogus ratio", () => {
  const summary = summarize(
    results([
      observation({ runtime: "runc", value: 100 }),
      observation({ runtime: "runsc", status: "failed", error: "sandbox failed" }),
    ]),
  );
  const row = summary.rows[0];
  assert.equal(row.runtimes.runsc.ok, 0);
  assert.equal(row.runtimes.runsc.median, null);
  assert.equal(row.ratio, null);
  assert.equal(row.change_percent, null);
  const markdown = renderMarkdown(results([
    observation({ runtime: "runc", value: 100 }),
    observation({ runtime: "runsc", status: "failed", error: "sandbox failed" }),
  ])).markdown;
  assert.match(markdown, /\| - \| - \| - \|/);
  assert.doesNotMatch(markdown, /NaN|undefined|Infinity/);
});

test("distribution metrics render p50 and p95 from all samples", () => {
  const samples = [100, 120, 140, 160, 180];
  const summary = summarize(
    results(
      samples.flatMap((value, repetition) => [
        observation({
          workload: "startup",
          workload_label: "Startup",
          metric: "ready_ms",
          unit: "ms",
          direction: "lower",
          distribution: true,
          runtime: "runc",
          repetition,
          value,
        }),
        observation({
          workload: "startup",
          workload_label: "Startup",
          metric: "ready_ms",
          unit: "ms",
          direction: "lower",
          distribution: true,
          runtime: "runsc",
          repetition,
          value: value * 2,
        }),
      ]),
    ),
  );
  const row = summary.rows[0];
  assert.equal(row.distribution, true);
  assert.equal(row.runtimes.runc.p50, 140);
  assert.equal(row.runtimes.runc.p95, 176);
  const markdown = renderMarkdown(
    results(
      samples.flatMap((value, repetition) => [
        observation({
          workload: "startup",
          workload_label: "Startup",
          metric: "ready_ms",
          unit: "ms",
          direction: "lower",
          distribution: true,
          runtime: "runc",
          repetition,
          value,
        }),
        observation({
          workload: "startup",
          workload_label: "Startup",
          metric: "ready_ms",
          unit: "ms",
          direction: "lower",
          distribution: true,
          runtime: "runsc",
          repetition,
          value: value * 2,
        }),
      ]),
    ),
  ).markdown;
  assert.match(markdown, /140\.0 \/ 176\.0/);
});

test("markdown includes environment, ratio, failures and compatibility", () => {
  const summary = renderMarkdown(
    results([
      observation({ runtime: "runc", value: 100 }),
      observation({ runtime: "runsc", value: 80 }),
      observation({ runtime: "runsc", status: "failed", error: "sandbox failed" }),
      {
        kind: "compatibility",
        probe: "io_uring_setup",
        runtime: "runc",
        status: "ok",
        exit_code: 0,
      },
      {
        kind: "compatibility",
        probe: "io_uring_setup",
        runtime: "runsc",
        status: "unsupported",
        detail: "io_uring_setup: Function not implemented",
        exit_code: 1,
      },
    ]),
  );
  assert.match(summary.markdown, /Container runtime comparison: runsc vs runc/);
  assert.match(summary.markdown, /test-kernel/);
  assert.match(summary.markdown, /0\.800/);
  assert.match(summary.markdown, /Failed runs/);
  assert.match(summary.markdown, /Compatibility smoke/);
  assert.match(summary.markdown, /\| Probe \| runc \| runsc \|/);
  assert.match(summary.markdown, /works/);
  assert.match(summary.markdown, /unsupported/);
});

test("unknown workloads still produce a row instead of being dropped", () => {
  const summary = summarize(
    results([
      observation({ workload: "custom", workload_label: "Custom", runtime: "runc", value: 5 }),
      observation({ workload: "custom", workload_label: "Custom", runtime: "runsc", value: 10 }),
    ]),
  );
  assert.equal(summary.rows.length, 1);
  assert.equal(summary.rows[0].ratio, 2);
});
