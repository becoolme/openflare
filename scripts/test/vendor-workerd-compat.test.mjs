import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  assertCompatTable,
  lockUpstream,
  rewriteProvenance,
  vendorCompat,
} from "../vendor-workerd-compat.mjs";

const SHA = "a".repeat(64);
const COMMIT = "7545be644952d71d76b904b37ae71b10c0ba8cad";
const CAPNP = [
  "@0x8f3e0b0b0b0b0b0b;",
  "struct CompatibilityFlags @0x8f3e0b0b0b0b0b0c {",
  '  nodejsCompat @1 :Void $compatEnableFlag("nodejs_compat") $compatEnableDate("2026-08-04");',
  "}",
  "",
].join("\n");

function generatorSource() {
  return [
    "# pinned compat snapshot",
    'SOURCE_WORKERD_VERSION = "1.20261123.1"',
    `SOURCE_CAPNP_SHA256 = "${SHA}"`,
    "",
    "_lock = json.loads(LOCK.read_text())",
    "",
  ].join("\n");
}

function lockFile(overrides = {}) {
  return {
    source: "github-release",
    version: "of-20261121-abc1234",
    upstream: { version: "1.20261120.1", commit: COMMIT },
    ...overrides,
  };
}

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "of-vendor-compat-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("pins the version and capnp digest without touching anything else", () => {
  const updated = rewriteProvenance(generatorSource(), {
    version: "1.20261201.2",
    sha256: "b".repeat(64),
  });
  assert.match(updated, /^SOURCE_WORKERD_VERSION = "1\.20261201\.2"$/m);
  assert.match(updated, new RegExp(`^SOURCE_CAPNP_SHA256 = "${"b".repeat(64)}"$`, "m"));
  assert.doesNotMatch(updated, /1\.20261123\.1/);
  assert.match(updated, /_lock = json\.loads/);
});

test("refuses a generator without exactly one provenance declaration", () => {
  const missing = generatorSource().replace(/^SOURCE_CAPNP_SHA256 = .*$/m, "");
  assert.throws(
    () => rewriteProvenance(missing, { version: "1.20261201.2", sha256: SHA }),
    /SOURCE_CAPNP_SHA256 exactly once, found 0/,
  );
  const duplicated = `${generatorSource()}SOURCE_WORKERD_VERSION = "1.20261123.1"\n`;
  assert.throws(
    () => rewriteProvenance(duplicated, { version: "1.20261201.2", sha256: SHA }),
    /SOURCE_WORKERD_VERSION exactly once, found 2/,
  );
});

test("takes the upstream version and commit from the lock", () => {
  assert.deepEqual(lockUpstream(lockFile()), { version: "1.20261120.1", commit: COMMIT });
  assert.throws(
    () => lockUpstream(lockFile({ upstream: { version: "vrt-20261125", commit: COMMIT } })),
    /1\.YYYYMMDD\.N/,
  );
  assert.throws(
    () => lockUpstream(lockFile({ upstream: { version: "1.20261120.1" } })),
    /upstream\.commit/,
  );
});

test("rejects a download that is not the compat table", () => {
  assert.throws(
    () => assertCompatTable(Buffer.from("<!DOCTYPE html><html>404</html>"), "compat.capnp"),
    /does not look like workerd's compatibility-date\.capnp/,
  );
  assert.throws(
    () => assertCompatTable(Buffer.from([0x00, 0x01]), "compat.capnp"),
    /NUL bytes|not UTF-8/,
  );
  assert.match(assertCompatTable(Buffer.from(CAPNP), "compat.capnp"), /nodejs_compat/);
});

test("writes the vendored table and pins its digest", (t) => {
  const dir = tempDir(t);
  const lockPath = join(dir, "workerd.lock");
  const capnpPath = join(dir, "downloaded.capnp");
  const capnpOut = join(dir, "compatibility-date.capnp");
  const generatorPath = join(dir, "gen_compat_flags.py");
  writeFileSync(lockPath, `${JSON.stringify(lockFile(), null, 2)}\n`);
  writeFileSync(capnpPath, CAPNP);
  writeFileSync(generatorPath, generatorSource());

  const result = vendorCompat({ lockPath, capnpPath, capnpOut, generatorPath });

  assert.equal(result.version, "1.20261120.1");
  assert.equal(result.commit, COMMIT);
  assert.equal(readFileSync(capnpOut, "utf8"), CAPNP);
  const generator = readFileSync(generatorPath, "utf8");
  assert.match(generator, /^SOURCE_WORKERD_VERSION = "1\.20261120\.1"$/m);
  assert.match(generator, new RegExp(`^SOURCE_CAPNP_SHA256 = "${result.sha256}"$`, "m"));
});

test("writes nothing when the download is not the compat table", (t) => {
  const dir = tempDir(t);
  const lockPath = join(dir, "workerd.lock");
  const capnpPath = join(dir, "downloaded.capnp");
  const capnpOut = join(dir, "compatibility-date.capnp");
  const generatorPath = join(dir, "gen_compat_flags.py");
  writeFileSync(lockPath, JSON.stringify(lockFile()));
  writeFileSync(capnpPath, "<html>not found</html>");
  writeFileSync(generatorPath, generatorSource());

  assert.throws(
    () => vendorCompat({ lockPath, capnpPath, capnpOut, generatorPath }),
    /compatibility-date\.capnp/,
  );
  assert.throws(() => readFileSync(capnpOut, "utf8"), /ENOENT/);
  assert.equal(readFileSync(generatorPath, "utf8"), generatorSource());
});
