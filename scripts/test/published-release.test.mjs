import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

const execFileP = promisify(execFile);
const script = "scripts/release/check-published-release.py";

function sha256(data) {
  return `sha256:${createHash("sha256").update(data).digest("hex")}`;
}

function asset(name, data, overrides = {}) {
  return { name, state: "uploaded", digest: sha256(data), ...overrides };
}

function fixture(t, files, remoteAssets) {
  const root = mkdtempSync(join(tmpdir(), "openflare-published-release-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dist = join(root, "dist");
  mkdirSync(join(dist, "sboms"), { recursive: true });
  for (const [name, data] of Object.entries(files)) {
    writeFileSync(join(dist, name), data);
  }
  const releaseJson = join(root, "release.json");
  writeFileSync(releaseJson, JSON.stringify({ assets: remoteAssets }));
  return { dist, releaseJson };
}

async function check(dist, releaseJson) {
  return execFileP("python3", [script, dist, releaseJson]);
}

test("published release check accepts an exact asset and digest match", async (t) => {
  const files = {
    "of-linux-x64": "binary",
    "of-linux-x64.sigstore.json": "bundle",
    "sboms/of-linux-x64.spdx.json": "sbom",
  };
  const remoteAssets = [
    asset("of-linux-x64", "binary"),
    asset("of-linux-x64.sigstore.json", "bundle"),
    asset("of-linux-x64.spdx.json", "sbom"),
  ];
  const { dist, releaseJson } = fixture(t, files, remoteAssets);
  const { stdout } = await check(dist, releaseJson);
  assert.match(stdout, /3 assets match local bytes/);
});

test("published release check rejects missing, extra, stale and mismatched assets", async (t) => {
  const files = { "of-linux-x64": "binary" };
  for (const remoteAssets of [
    [],
    [asset("of-linux-x64", "binary"), asset("extra", "extra")],
    [asset("of-linux-x64", "binary", { state: "starter" })],
    [asset("of-linux-x64", "different")],
    [asset("of-linux-x64", "binary", { digest: null })],
  ]) {
    const { dist, releaseJson } = fixture(t, files, remoteAssets);
    await assert.rejects(check(dist, releaseJson));
  }
});

test("published release check rejects asset names that collide after flattening", async (t) => {
  const files = {
    "of-linux-x64": "binary",
    "sboms/of-linux-x64": "colliding sbom output",
  };
  const { dist, releaseJson } = fixture(t, files, []);
  await assert.rejects(check(dist, releaseJson), /duplicate flattened release asset name/);
});
