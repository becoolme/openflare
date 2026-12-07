#!/usr/bin/env node
/** Execute registered mutation/historical sensitivity controls and enforce
 * the shrink-only survivor baseline. This is the K/L pilot harness; it is not
 * yet a full Stryker/cargo-mutants denominator. */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const root = process.cwd();
const manifestPath = path.join(root, "contract/mutation-controls.v1.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
if (!Array.isArray(manifest.survivors))
  throw new Error("survivors must be an array");
for (const survivor of manifest.survivors) {
  if (
    !survivor.id ||
    !survivor.classification ||
    !survivor.owner ||
    !survivor.evidence
  ) {
    throw new Error(
      `survivor baseline entry lacks id/classification/owner/evidence: ${JSON.stringify(survivor)}`,
    );
  }
  if (
    !["survived-contract-gap", "survived-approved-equivalent"].includes(
      survivor.classification,
    )
  ) {
    throw new Error(`survivor has invalid classification: ${survivor.id}`);
  }
}
// Shrink-only comparison applies once this manifest exists at HEAD; the
// current dirty-worktree initial baseline is explicitly registered evidence.
import { spawnSync } from "node:child_process";
const baseShow = spawnSync(
  "git",
  ["show", "HEAD:contract/mutation-controls.v1.json"],
  {
    cwd: root,
    encoding: "utf8",
  },
);
if (baseShow.status === 0) {
  const base = JSON.parse(baseShow.stdout);
  const current = new Set(manifest.survivors.map((s) => s.id));
  for (const survivor of base.survivors ?? [])
    if (!current.has(survivor.id))
      throw new Error(
        `survivor baseline entry removed without executable evidence: ${survivor.id}`,
      );
  for (const survivor of manifest.survivors)
    if (!(base.survivors ?? []).some((s) => s.id === survivor.id))
      throw new Error(
        `new survivor baseline entry requires owner review: ${survivor.id}`,
      );
}
const results = [];
for (const control of manifest.controls) {
  if (!existsSync(path.join(root, control.patch)))
    throw new Error(`missing patch ${control.patch}`);
  const started = Date.now();
  execFileSync(process.execPath, [control.script], {
    cwd: root,
    stdio: "pipe",
  });
  results.push({
    id: control.id,
    detected: true,
    durationMs: Date.now() - started,
  });
}
const report = {
  schemaVersion: 1,
  mechanism: "K/L-mutation-and-historical-sensitivity-pilot",
  generatedAt: new Date().toISOString(),
  survivorBaselineCount: manifest.survivors.length,
  survivorClassifications: manifest.survivors.map((s) => ({
    id: s.id,
    classification: s.classification,
    owner: s.owner,
  })),
  controls: results,
  completeMutationDenominator: false,
};
mkdirSync(path.join(root, "contract/reports"), { recursive: true });
writeFileSync(
  path.join(root, "contract/reports/mutation-controls.json"),
  `${JSON.stringify(report, null, 2)}\n`,
);
console.log(
  `mutation/historical controls passed: ${results.map((r) => r.id).join(", ")}`,
);
