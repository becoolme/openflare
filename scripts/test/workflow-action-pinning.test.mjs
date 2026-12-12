import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const workflow = readFileSync(
  new URL("../../.github/workflows/pin-workerd.yml", import.meta.url),
  "utf8",
);

// The pin job can push branches, open pull requests and dispatch workflows
// with GITHUB_TOKEN. Every action it runs must therefore be an immutable
// commit, not a tag the action's owner can move.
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
      workflow,
      new RegExp(`^\\s+${permission.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "m"),
      `pin-workerd must still grant ${permission}; review this test if the job no longer writes`,
    );
  }
});

test("pin-workerd pins every action to a full commit SHA", () => {
  const entries = actionUses(workflow);
  assert.ok(entries.length >= 2, "the pin workflow must run checkout and setup-node");
  assert.deepEqual(
    entries.map(({ value }) => value.slice(0, value.lastIndexOf("@"))).sort(),
    ["actions/checkout", "actions/setup-node"],
  );
  assert.deepEqual(unpinnedActions(workflow), []);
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
