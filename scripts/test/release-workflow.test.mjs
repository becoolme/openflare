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

test("linux release legs keep the glibc-compatible Ubuntu baseline", () => {
  // The release binaries dynamically link glibc. Building either GNU/Linux
  // leg on Ubuntu 24.04 makes it fail to start on Debian 12 and Ubuntu
  // 22.04; both architectures have native 22.04 GitHub-hosted runners.
  assert.equal(linuxRunner("x86_64-unknown-linux-gnu"), "ubuntu-22.04");
  assert.equal(linuxRunner("aarch64-unknown-linux-gnu"), "ubuntu-22.04-arm");
});
