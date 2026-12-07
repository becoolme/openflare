import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { harnessDigest } from "../run.mjs";

test("harness digests bind probe bytes and stay stable across checkout paths", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "conformance-provenance-"));
  try {
    const roots = ["checkout-a", "checkout-b"].map((name) => path.join(temp, name));
    const files = roots.map((root) => {
      fs.mkdirSync(path.join(root, "case"), { recursive: true });
      const worker = path.join(root, "case", "worker.js");
      const manifest = path.join(root, "case", "case.json");
      fs.writeFileSync(worker, "export default {}");
      fs.writeFileSync(manifest, '{"id":"probe"}');
      return [worker, manifest];
    });
    const first = harnessDigest(files[0], roots[0]);
    assert.equal(first, harnessDigest(files[1].toReversed(), roots[1]));
    fs.writeFileSync(files[1][0], "export default { changed: true }");
    assert.notEqual(first, harnessDigest(files[1], roots[1]));
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
