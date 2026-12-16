import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const workflow = readFileSync(new URL("../../.github/workflows/release.yml", import.meta.url), "utf8");

function linuxRunner(target) {
  const pattern = new RegExp(`\\{ os: ([^,]+), target: ${target}, name: linux-[^ }]+ \\}`);
  const match = workflow.match(pattern);
  assert.ok(match, `release matrix is missing the ${target} linux leg`);
  return match[1];
}

function jobBlock(name) {
  const marker = `  ${name}:\n`;
  const start = workflow.indexOf(`\n${marker}`);
  assert.notEqual(start, -1, `release workflow is missing the ${name} job`);
  const bodyStart = start + 1;
  const afterMarker = bodyStart + marker.length;
  const next = workflow.slice(afterMarker).search(/\n  [a-zA-Z0-9_-]+:\n/);
  return next === -1 ? workflow.slice(bodyStart) : workflow.slice(bodyStart, afterMarker + next);
}

test("linux release legs keep the glibc-compatible Ubuntu baseline", () => {
  // The release binaries dynamically link glibc. Building either GNU/Linux
  // leg on Ubuntu 24.04 makes it fail to start on Debian 12 and Ubuntu
  // 22.04; both architectures have native 22.04 GitHub-hosted runners.
  assert.equal(linuxRunner("x86_64-unknown-linux-gnu"), "ubuntu-22.04");
  assert.equal(linuxRunner("aarch64-unknown-linux-gnu"), "ubuntu-22.04-arm");
});

test("release gates on a recent green conformance run before building", () => {
  const gate = jobBlock("conformance-gate");
  const build = jobBlock("build");
  const release = jobBlock("release");

  assert.match(workflow, /workflow_dispatch:[\s\S]*conformance_override_reason:/);
  assert.match(build, /\n    needs: conformance-gate\n/);
  assert.match(release, /\n    needs: \[build, conformance-gate\]\n/);
  assert.match(gate, /\n      contents: read\n/);
  assert.match(gate, /\n      actions: read\n/);
  assert.match(gate, /node scripts\/check-conformance-gate\.mjs/);
  assert.match(gate, /--workflow conformance\.yml/);
  assert.match(gate, /CONFORMANCE_MAX_AGE_DAYS: "14"/);
  assert.match(
    gate,
    /CONFORMANCE_OVERRIDE_REASON: \$\{\{ inputs\.conformance_override_reason \}\}/,
  );
  const runScript = gate.slice(gate.indexOf("        run: |"));
  assert.ok(
    !runScript.includes("${{ inputs."),
    "workflow_dispatch inputs must reach the gate through env, never shell interpolation",
  );
  for (const output of [
    "status",
    "run_url",
    "run_id",
    "run_sha",
    "run_branch",
    "run_completed_at",
    "override_reason",
  ]) {
    assert.match(gate, new RegExp(`\\n      ${output}: \\$\\{\\{ steps\\.gate\\.outputs\\.${output} \\}\\}`));
  }
});

test("release manifest and notes cite the conformance gate result", () => {
  const release = jobBlock("release");
  assert.match(
    release,
    /CONFORMANCE_STATUS: \$\{\{ needs\.conformance-gate\.outputs\.status \}\}/,
  );
  assert.match(
    release,
    /CONFORMANCE_RUN_URL: \$\{\{ needs\.conformance-gate\.outputs\.run_url \}\}/,
  );
  assert.match(
    release,
    /CONFORMANCE_OVERRIDE_REASON: \$\{\{ needs\.conformance-gate\.outputs\.override_reason \}\}/,
  );
  assert.match(release, /conformance,/);
  assert.match(release, /Conformance: green run/);
  assert.match(release, /Conformance: recent green default-branch run/);
  assert.match(release, /Conformance gate: OVERRIDDEN/);
});
