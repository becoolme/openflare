import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../../", import.meta.url);
const workflow = readFileSync(new URL(".github/workflows/pin-workerd.yml", root), "utf8");
const generator = readFileSync(new URL("of-config/compat/gen_compat_flags.py", root), "utf8");

// The pin PR has to carry the compat re-vendor: the generator asserts that its snapshot
// version equals the lock's upstream version, so a lock-only bump fails CI. These assertions
// keep the workflow from regressing to the lock-only shape that needed a manual follow-up.
test("pin workflow fetches the compat table at the lock's upstream commit", () => {
  assert.match(
    workflow,
    /raw\.githubusercontent\.com\/cloudflare\/workerd\/\$commit\/src\/workerd\/io\/compatibility-date\.capnp/,
  );
  assert.match(workflow, /upstream\.commit/);
  assert.match(workflow, /refusing to open a pin PR whose compat table cannot be re-vendored/);
});

test("pin workflow re-vendors and regenerates the compat outputs", () => {
  assert.match(workflow, /node scripts\/vendor-workerd-compat\.mjs/);
  assert.match(workflow, /python3 of-config\/compat\/gen_compat_flags\.py\b(?! --check)/);
  assert.match(workflow, /python3 of-config\/compat\/gen_compat_flags\.py --check/);
  for (const path of [
    "deploy/docker/workerd.lock",
    "of-config/compat/compatibility-date.capnp",
    "of-config/compat/gen_compat_flags.py",
    "of-config/src/compat_flags.rs",
  ]) {
    assert.ok(workflow.includes(path), `pin workflow must commit ${path}`);
  }
});

test("pin PR body carries the flag-list change", () => {
  assert.match(workflow, /node scripts\/render-workerd-compat-diff\.mjs/);
  assert.match(workflow, /--compat "\$RUNNER_TEMP\/pin\/compat-diff\.json"/);
});

// RV-R83: the generator is offline, so a stale snapshot fails --check instead of silently
// following upstream. Only the workflow downloads.
test("the compat generator stays offline", () => {
  assert.doesNotMatch(generator, /^\s*(?:import|from)\s+(?:urllib|http|socket|requests)\b/m);
  assert.doesNotMatch(generator, /\burlopen\b|\brequests\.(?:get|post)\b/);
});
