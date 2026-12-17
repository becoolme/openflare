import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { diffCompatSurface, parseFlagLists } from "../render-workerd-compat-diff.mjs";

function generated(stable, experimental) {
  const rows = (flags) => flags.map((flag) => `    "${flag}",`).join("\n");
  return [
    "pub const STABLE_COMPAT_FLAGS: &[&str] = &[",
    rows(stable),
    "];",
    "",
    "pub const EXPERIMENTAL_COMPAT_FLAGS: &[&str] = &[",
    rows(experimental),
    "];",
    "",
  ].join("\n");
}

const before = {
  stable: ["a", "b", "c"],
  experimental: ["d", "e"],
};

test("parses both generated flag lists", () => {
  assert.deepEqual(parseFlagLists(generated(before.stable, before.experimental)), before);
});

test("rejects a file without the generated lists", () => {
  assert.throws(() => parseFlagLists("pub const OTHER: &[&str] = &[];"), /STABLE_COMPAT_FLAGS/);
  assert.throws(
    () => parseFlagLists(generated([], ["e"])),
    /empty STABLE_COMPAT_FLAGS/,
  );
});

test("reports newly stable, graduated, demoted and retired flags", () => {
  const after = {
    stable: ["a", "b", "e", "f"],
    experimental: ["c", "g"],
  };
  assert.deepEqual(diffCompatSurface(before, after), {
    newlyStable: ["f"],
    graduated: ["e"],
    demoted: ["c"],
    retired: ["d"],
  });
});

test("reports nothing when the surface is unchanged", () => {
  assert.deepEqual(diffCompatSurface(before, before), {
    newlyStable: [],
    graduated: [],
    demoted: [],
    retired: [],
  });
});

test("sorts every list so the report is stable", () => {
  const after = { stable: ["a", "b", "c", "z", "y"], experimental: ["d", "e"] };
  assert.deepEqual(diffCompatSurface(before, after).newlyStable, ["y", "z"]);
});

test("writes the JSON report to --out", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "of-compat-diff-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const beforePath = join(dir, "before.rs");
  const afterPath = join(dir, "after.rs");
  const outPath = join(dir, "diff.json");
  writeFileSync(beforePath, generated(before.stable, before.experimental));
  writeFileSync(afterPath, generated(["a", "b", "e"], ["d"]));

  const script = fileURLToPath(new URL("../render-workerd-compat-diff.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [
    script,
    "--before",
    beforePath,
    "--after",
    afterPath,
    "--out",
    outPath,
  ]);
  assert.equal(result.status, 0, result.stderr?.toString());
  assert.deepEqual(JSON.parse(readFileSync(outPath, "utf8")), {
    newlyStable: [],
    graduated: ["e"],
    demoted: [],
    retired: ["c"],
  });
});
