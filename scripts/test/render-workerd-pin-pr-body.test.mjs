import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { renderBody } from "../render-workerd-pin-pr-body.mjs";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const CAPNP = "c".repeat(64);

function lock(overrides = {}) {
  return {
    source: "github-release",
    version: "of-20261121-abc1234",
    upstream: { version: "1.20261120.1", commit: "7545be644952d71d76b904b37ae71b10c0ba8cad" },
    artifacts: {
      "linux-x64": {
        url: "https://github.com/becoolme/workerd/releases/download/of-20261121-abc1234/workerd-linux-x64.gz",
        archiveSha256: SHA_A,
        binarySha256: SHA_B,
        capnpUrl: "https://github.com/becoolme/workerd/releases/download/of-20261121-abc1234/workerd.capnp",
        capnpSha256: CAPNP,
      },
      "linux-arm64": {
        url: "https://github.com/becoolme/workerd/releases/download/of-20261121-abc1234/workerd-linux-arm64.gz",
        archiveSha256: SHA_B,
        binarySha256: SHA_A,
        capnpUrl: "https://github.com/becoolme/workerd/releases/download/of-20261121-abc1234/workerd.capnp",
        capnpSha256: CAPNP,
      },
    },
    ...overrides,
  };
}

const BASE = { tag: "of-20261121-abc1234", previousVersion: "of-20261120-2d52b58" };

test("renders the bump, the upstream workerd and every digest", () => {
  const body = renderBody({ ...BASE, lock: lock() });
  assert.match(body, /`of-20261120-2d52b58` -> `of-20261121-abc1234`/);
  assert.match(
    body,
    /\[`of-20261121-abc1234`\]\(https:\/\/github\.com\/becoolme\/workerd\/releases\/tag\/of-20261121-abc1234\)/,
  );
  assert.match(body, /`1\.20261120\.1` at `7545be644952`/);
  assert.match(body, new RegExp(`\\| \`linux-x64\` \\| \`${SHA_A}\` \\| \`${SHA_B}\` \\|`));
  assert.match(body, new RegExp(`\\| \`linux-arm64\` \\| \`${SHA_B}\` \\| \`${SHA_A}\` \\|`));
  assert.match(body, new RegExp(`\`workerd.capnp\` sha256: \`${CAPNP}\``));
  // The reproduce command has to name the version the lock records.
  assert.match(body, /--upstream-version 1\.20261120\.1 --check/);
  assert.match(body, /GitHub App installation token/);
  assert.doesNotMatch(body, /gh workflow run|dispatches `ci\.yml`/);
});

test("takes the upstream version from the lock when no override is given", () => {
  const body = renderBody({ ...BASE, lock: lock() });
  assert.match(body, /`1\.20261120\.1` at/);
});

test("rejects a lock that is not the release being pinned", () => {
  assert.throws(
    () => renderBody({ ...BASE, tag: "of-20261121-fffffff", lock: lock() }),
    /does not match/,
  );
});

test("rejects a lock without a linux-x64 artifact", () => {
  const bad = lock();
  delete bad.artifacts["linux-x64"];
  assert.throws(() => renderBody({ ...BASE, lock: bad }), /linux-x64/);
});

test("rejects a lock without an upstream pin", () => {
  const bad = lock();
  delete bad.upstream;
  assert.throws(() => renderBody({ ...BASE, lock: bad }), /upstream commit\/version/);
});

const COMPAT = {
  newlyStable: ["new_flag"],
  graduated: ["graduated_flag"],
  demoted: [],
  retired: ["retired_flag"],
};

test("lists the compat-surface change of the re-vendor", () => {
  const body = renderBody({ ...BASE, lock: lock(), compat: COMPAT });
  assert.match(body, /### Compatibility surface/);
  assert.match(body, /- Newly stable: `new_flag`/);
  assert.match(body, /- Graduated from experimental: `graduated_flag`/);
  assert.match(body, /- Moved to experimental: _none_/);
  assert.match(body, /- Retired: `retired_flag`/);
  // The section names the commit the table was fetched at, before the checklist.
  const start = body.indexOf("### Compatibility surface");
  assert.ok(start >= 0 && start < body.indexOf("### Verification"));
  assert.match(body.slice(start, body.indexOf("### Verification")), /`7545be644952`/);
});

test("says so when the compat table changed no tenant-visible flags", () => {
  const body = renderBody({
    ...BASE,
    lock: lock(),
    compat: { newlyStable: [], graduated: [], demoted: [], retired: [] },
  });
  assert.match(body, /adds no tenant-visible flag change/);
});

test("omits the compat section when no report is given", () => {
  assert.doesNotMatch(renderBody({ ...BASE, lock: lock() }), /### Compatibility surface/);
});

test("rejects a malformed compat report", () => {
  assert.throws(
    () => renderBody({ ...BASE, lock: lock(), compat: { newlyStable: "new_flag" } }),
    /compat\.newlyStable/,
  );
});

test("reads the compat report from --compat", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "of-pin-body-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lockPath = join(dir, "workerd.lock");
  const compatPath = join(dir, "compat-diff.json");
  writeFileSync(lockPath, JSON.stringify(lock()));
  writeFileSync(compatPath, JSON.stringify(COMPAT));
  const script = fileURLToPath(new URL("../render-workerd-pin-pr-body.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [
    script,
    "--lock",
    lockPath,
    "--tag",
    BASE.tag,
    "--previous",
    BASE.previousVersion,
    "--compat",
    compatPath,
  ]);
  assert.equal(result.status, 0, result.stderr?.toString());
  assert.match(result.stdout.toString(), /- Retired: `retired_flag`/);
});
