#!/usr/bin/env node
import { historicalRunPassed, historicalMutationDetected } from './historical-evidence.mjs'
/**
 * Historical regression sensitivity control for 0b5532eb.
 *
 * Copies the runtime workspace to an isolated temporary checkout, reintroduces
 * the historical flat vars lookup mutation in resolve_var(), and requires the
 * quota-boundary regression test to fail there. The product checkout is never
 * edited. Exit 0 means the regression test is sensitive to the historical bug;
 * exit 1 means either the copy/build failed or the mutation survived.
 */
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const root = process.cwd();
const keep = process.argv.includes("--keep");
const outPath = path.join(
  root,
  "contract/reports/0b5532eb-mutation-control.json",
);
const fixed = `pub const MAX_OUTBOUND_CONNECTIONS: u32 = 1000;`;
const mutated = `pub const MAX_OUTBOUND_CONNECTIONS: u32 = 1024;`;

const started = Date.now();
const copyRoot = mkdtempSync(
  path.join(tmpdir(), "openflare-0b5532eb-mutation-"),
);
const report = {
  schemaVersion: 1,
  mechanism: "L/0b5532eb-outbound-cap-mutation-control",
  startedAt: new Date(started).toISOString(),
  mutation:
    "MAX_OUTBOUND_CONNECTIONS is relaxed from workerd hard maximum 1000 back to historical 1024",
  targetTest: "snapshot-protocol validate_table_driven/quota-conns-high",
  copyRoot,
};
try {
  execFileSync(
    "rsync",
    [
      "-a",
      "--exclude",
      ".git",
      "--exclude",
      "target",
      "--exclude",
      "node_modules",
      "--exclude",
      "conformance/results",
      `${root}/`,
      `${copyRoot}/`,
    ],
    { stdio: "pipe" },
  );
  const patchPath = path.join(
    root,
    "contract/regressions/0b5532eb-outbound-cap.patch",
  );
  const patchText = readFileSync(patchPath, "utf8");
  for (const anchor of [
    "MAX_OUTBOUND_CONNECTIONS: u32 = 1000",
    "MAX_OUTBOUND_CONNECTIONS: u32 = 1024",
  ]) {
    if (!patchText.includes(anchor))
      throw new Error(`regression patch is missing anchor ${anchor}`);
  }
  const sourcePath = path.join(
    copyRoot,
    "snapshot-protocol/src/compute_desired.rs",
  );
  const source = readFileSync(sourcePath, "utf8");
  if (!source.includes(fixed))
    throw new Error("fixed tenant-scoped lookup anchor not found");
  const targetDir =
    process.env.OPENFLARE_MUTATION_TARGET_DIR ??
    path.join(copyRoot, ".cargo-target");
  mkdirSync(targetDir, { recursive: true });
  const baseline = spawnSync('cargo', ["test", "-p", "snapshot-protocol", "validate_table_driven", "--offline"], {
    cwd: copyRoot, env: { ...process.env, CARGO_TARGET_DIR: targetDir }, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024,
  })
  report.baselinePassed = historicalRunPassed(baseline, 'compute_desired::tests::table::validate_table_driven')
  if (!report.baselinePassed) throw new Error(`historical baseline failed or test missing: ${baseline.stdout}${baseline.stderr}`)
  const applied = spawnSync("patch", ["-p1", "-i", patchPath, "-s"], {
    cwd: copyRoot,
    encoding: "utf8",
  });
  if (applied.status !== 0) {
    throw new Error(
      `historical regression patch no longer applies: ${applied.stderr || applied.stdout}`,
    );
  }
  const mutatedSource = readFileSync(sourcePath, "utf8");
  if (!mutatedSource.includes(mutated))
    throw new Error(
      "historical regression patch applied but mutation is absent",
    );
  const run = spawnSync(
    "cargo",
    ["test", "-p", "snapshot-protocol", "validate_table_driven", "--offline"],
    {
      cwd: copyRoot,
      env: { ...process.env, CARGO_TARGET_DIR: targetDir },
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
    },
  );
  report.command =
    "cargo test -p snapshot-protocol validate_table_driven --offline";
  report.exitCode = run.status;
  report.durationMs = Date.now() - started;
  report.outputTail = `${run.stdout ?? ""}${run.stderr ?? ""}`
    .split("\n")
    .slice(-40)
    .join("\n");
  report.mutationDetected = historicalMutationDetected(run, 'compute_desired::tests::table::validate_table_driven', 'quota-conns-high')
  report.assertionOutput = (run.stdout ?? '').split('\n').slice(-35).join('\n');
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
  if (!report.mutationDetected) {
    console.error(
      "0b5532eb mutation survived: quota-boundary regression test is not sensitive",
    );
    process.exit(1);
  }
  console.log(
    `0b5532eb mutation detected: regression test failed in mutated copy (exit ${run.status})`,
  );
} finally {
  if (!keep && existsSync(copyRoot))
    rmSync(copyRoot, { recursive: true, force: true });
}
