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

test("release smoke tests programmatic and static configs with the installed artifact", () => {
  const smoke = workflow.match(
    /- name: Smoke test installed artifact\n        run: \|(?<body>[\s\S]*?)\n      - name: Checksums/,
  )?.groups?.body;
  assert.ok(smoke, "release workflow is missing the installed-artifact smoke step");
  for (const required of [
    "scripts/install-of.sh",
    "$smoke/release",
    "wrangler.config.ts",
    "wrangler.config.js",
    "wrangler.toml",
    "checkout-loader.mjs",
    "of-bundler/target.artifact-smoke",
    "test ! -e scripts/load-wrangler-config.mjs",
    "test ! -e of-bundler/target",
    "unset OF_WRANGLER_CONFIG_LOADER OF_NODE_BIN",
    "upgrade \"$OF_RELEASE_TAG\" --force",
    "$smoke/upgrade-prefix/of",
    "Node.js >= 22.6",
    "install Node.js 24+",
    "failing-node-bin",
    "no-node-path",
    "OF_NODE_BIN",
  ]) {
    assert.ok(smoke.includes(required), `smoke step is missing ${required}`);
  }
  assert.match(smoke, /for ofbin in "\$smoke\/prefix\/of" "\$smoke\/upgrade-prefix\/of"/);
  assert.match(smoke, /"\$ofbin" check \./);
  assert.match(smoke, /"\$ofbin" build \./);
  const staticControl = /PATH="\$smoke\/failing-node-bin:\$PATH" OF_NODE_BIN="\$smoke\/missing-node" \\\n\s+"\$smoke\/prefix\/of" (check|build) \./g;
  assert.equal(
    smoke.match(staticControl)?.length,
    2,
    "static-config control must keep the bad PATH/OF_NODE_BIN assignments on the check and build commands",
  );
  const smokeStart = workflow.indexOf("      - name: Smoke test installed artifact");
  assert.notEqual(smokeStart, -1, "release workflow is missing the installed-artifact smoke step");
  const beforeSmoke = workflow.slice(0, smokeStart);
  assert.match(beforeSmoke, /actions\/setup-node@[0-9a-f]{40} # v5\.0\.0/);
  assert.match(beforeSmoke, /node-version: "24\.22\.1"/);
});
