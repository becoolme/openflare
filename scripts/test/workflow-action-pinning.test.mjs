import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const pinWorkflow = readFileSync(
  new URL("../../.github/workflows/pin-workerd.yml", import.meta.url),
  "utf8",
);
const releaseWorkflow = readFileSync(
  new URL("../../.github/workflows/release.yml", import.meta.url),
  "utf8",
);

// The pin job can push branches, open pull requests and dispatch workflows
// with GITHUB_TOKEN, and the release workflow publishes artifacts with a
// write-scoped token. Every action those workflows run must therefore be an
// immutable commit, not a tag the action's owner can move.
function actionUses(source) {
  const entries = [];
  for (const [index, line] of source.split("\n").entries()) {
    const match = line.match(/^\s*(?:-\s*)?uses:\s*(\S+)\s*(?:#.*)?$/);
    if (match) entries.push({ line: index + 1, value: match[1] });
  }
  return entries;
}

function unpinnedActions(source) {
  return actionUses(source).filter(({ value }) => {
    const separator = value.lastIndexOf("@");
    return separator <= 0 || !/^[0-9a-f]{40}$/.test(value.slice(separator + 1));
  });
}

test("pin-workerd keeps the write scope that makes action pinning necessary", () => {
  for (const permission of ["contents: write", "pull-requests: write", "actions: write"]) {
    assert.match(
      pinWorkflow,
      new RegExp(`^\\s+${permission.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "m"),
      `pin-workerd must still grant ${permission}; review this test if the job no longer writes`,
    );
  }
});

test("pin-workerd pins every action to a full commit SHA", () => {
  const entries = actionUses(pinWorkflow);
  assert.ok(entries.length >= 2, "the pin workflow must run checkout and setup-node");
  assert.deepEqual(
    entries.map(({ value }) => value.slice(0, value.lastIndexOf("@"))).sort(),
    ["actions/checkout", "actions/setup-node"],
  );
  assert.deepEqual(unpinnedActions(pinWorkflow), []);
});

test("release keeps the write scope that makes action pinning necessary", () => {
  assert.match(
    releaseWorkflow,
    /^\s+contents: write\b/m,
    "release must still grant contents: write; review this test if it no longer publishes releases",
  );
});

test("release pins every action to a full commit SHA", () => {
  const entries = actionUses(releaseWorkflow);
  assert.ok(entries.length >= 6, "the release workflow must run its build and release actions");
  assert.deepEqual(unpinnedActions(releaseWorkflow), []);
});

test("the pin guard rejects the mutable tag form from the audit", () => {
  const fixture = [
    "    steps:",
    "      - uses: actions/checkout@v5",
    "        with:",
    "          ref: main",
    "      - uses: actions/setup-node@main",
    "      - uses: actions/cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9",
  ].join("\n");
  assert.deepEqual(
    unpinnedActions(fixture).map(({ value }) => value),
    ["actions/checkout@v5", "actions/setup-node@main"],
  );
});
