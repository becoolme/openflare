import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const ci = readFileSync(new URL("../../.github/workflows/ci.yml", import.meta.url), "utf8");

function jobBlock(name) {
  const start = ci.search(new RegExp(`^  ${name}:[ \\t]*$`, "m"));
  assert.notEqual(start, -1, `missing ${name} job`);
  const rest = ci.slice(start + 1);
  const next = rest.search(/^  [A-Za-z0-9_-]+:[ \t]*$/m);
  return next === -1 ? ci.slice(start) : ci.slice(start, start + 1 + next);
}

test("clippy job enforces cargo fmt before clippy", () => {
  const clippy = jobBlock("clippy");
  assert.match(
    clippy,
    /^\s+name: Unsafe blocks are documented$/m,
    "the required check name must stay unchanged",
  );
  assert.match(clippy, /components:\s*clippy,\s*rustfmt\b/, "rustfmt must be installed");
  const fmt = clippy.indexOf("cargo fmt --all -- --check");
  const lint = clippy.indexOf("cargo clippy --locked");
  assert.notEqual(fmt, -1, "clippy job must run cargo fmt --check");
  assert.notEqual(lint, -1, "clippy job must run clippy");
  assert.ok(fmt < lint, "cargo fmt --check must run before clippy");
});
