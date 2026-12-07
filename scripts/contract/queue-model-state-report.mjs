#!/usr/bin/env node
/** Run the real queue state-machine test and preserve its seed-level evidence. */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const command = [
  "test",
  "--locked",
  "-p",
  "vrt-sql",
  "--test",
  "queue_model_state",
  "--offline",
  "--",
  "--nocapture",
];
const started = new Date().toISOString();
const child = spawnSync("cargo", command, {
  cwd: root,
  encoding: "utf8",
  env: { ...process.env, CARGO_NET_OFFLINE: "true" },
  maxBuffer: 16 * 1024 * 1024,
});
const output = `${child.stdout ?? ""}\n${child.stderr ?? ""}`;
/** Real fault probes outside the sequential state machine. These are not
 * counted as model-sequence operations: they prove concurrent-claimer,
 * retention, cross-backend restart, and cross-queue DLQ behavior against the
 * same real SQLite backend using targeted test filters. */
const faultProbeFilters = [
  "concurrent_claimers_no_duplicate_delivery",
  "message_retention_purges_after_four_days",
  "dead_letter_retention_purges_after_four_days",
  "claim_recovers_across_registry_restart",
  "http_pull_concurrency_restart_and_retry_budget",
  "http_dlq_preserves_source_on_failure_then_recovers_and_replays",
  "http_dlq_visibility_expiry_forwards_after_service_restart_without_source_poll",
];
const faultProbes = [];
for (const filter of faultProbeFilters) {
  const probeCommand = [
    "test",
    "--locked",
    "-p",
    "vrt-sql",
    "--test",
    "queue_tests",
    "--offline",
    filter,
    "--",
    "--exact",
    "--nocapture",
  ];
  const probe = spawnSync("cargo", probeCommand, {
    cwd: root,
    encoding: "utf8",
    env: { ...process.env, CARGO_NET_OFFLINE: "true" },
    maxBuffer: 8 * 1024 * 1024,
  });
  const probeOutput = `${probe.stdout ?? ""}\n${probe.stderr ?? ""}`;
  faultProbes.push({
    filter,
    command: `cargo ${probeCommand.join(" ")}`,
    exitCode: probe.status,
    ok: probe.status === 0,
    outputTail: probeOutput.slice(-2500),
  });
}
function statsObject(text) {
  const out = {};
  for (const match of text.matchAll(/(\w+): (\d+)/g))
    out[match[1]] = Number(match[2]);
  return out;
}
const seedStats = [];
for (const line of output.split("\n")) {
  const match = line.match(/^queue-model seed (\d+) stats: RunStats \{(.+)\}/);
  if (match)
    seedStats.push({ seed: Number(match[1]), ...statsObject(match[2]) });
}
const aggregateLine = output
  .split("\n")
  .find((line) => line.startsWith("queue-model aggregate stats: RunStats {"));
const aggregate = aggregateLine
  ? statsObject(
      aggregateLine.slice(
        aggregateLine.indexOf("{") + 1,
        aggregateLine.lastIndexOf("}"),
      ),
    )
  : null;
const corpusPath = path.join(root, "contract/queue-model-seeds.v1.json");
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  startedAt: started,
  command: `cargo ${command.join(" ")}`,
  exitCode: child.status,
  ok: false, // finalized after fault probes below
  seedCorpus: {
    path: "contract/queue-model-seeds.v1.json",
    sha256: createHash("sha256").update(readFileSync(corpusPath)).digest("hex"),
  },
  coveredMechanisms: [
    "send delay/visibility",
    "claim leases and attempt accounting",
    "ack deletion",
    "retry delayed redelivery",
    "release/platform-fault attempt refund",
    "lease-expiry visibility",
    "dead-letter audit count",
    "invalid lease rejection atomicity",
    "registry restart persistence on real SQLite files",
    "deterministic seed replay",
    "greedy failure shrinking",
  ],
  faultProbeEvidence: {
    scope:
      "real SQLite backend targeted probes; complements but is distinct from sequential independent-model evidence",
    probes: faultProbes,
    passed: faultProbes.filter((probe) => probe.ok).length,
    failed: faultProbes.filter((probe) => !probe.ok).length,
  },
  wrongModelControls: [
    "RetryDoesNotDelay",
    "ReleaseDoesNotRefund",
    "AckKeepsMessage",
    "DeadNotCounted",
    "RestartDropsInFlight",
    "LeaseExpiryIgnored",
  ],
  seedStats,
  aggregate,
  outputTail: output.slice(-5000),
};
report.ok = child.status === 0 && faultProbes.every((probe) => probe.ok);
mkdirSync(path.join(root, "contract/reports"), { recursive: true });
writeFileSync(
  path.join(root, "contract/reports/queue-model-state.json"),
  `${JSON.stringify(report, null, 2)}\n`,
);
console.log(
  JSON.stringify(
    {
      ok: report.ok,
      seeds: seedStats.length,
      aggregate,
      faultProbes: { passed: report.faultProbeEvidence.passed, failed: report.faultProbeEvidence.failed },
      report: "contract/reports/queue-model-state.json",
    },
    null,
    2,
  ),
);
if (!report.ok) process.exit(1);
