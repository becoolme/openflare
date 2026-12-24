import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const workflowsDir = new URL("../../.github/workflows/", import.meta.url);
const workflows = readdirSync(workflowsDir)
  .filter((name) => /\.ya?ml$/.test(name))
  .sort()
  .map((name) => ({
    name,
    source: readFileSync(new URL(name, workflowsDir), "utf8"),
  }));
const byName = new Map(workflows.map(({ name, source }) => [name, source]));
const pinWorkflow = byName.get("pin-workerd.yml");
const releaseWorkflow = byName.get("release.yml");

// The pin job mints a write-scoped GitHub App token for the push and pull
// request, and the release workflow publishes artifacts with a write-scoped
// token. Every action those workflows run must therefore be an immutable
// commit, not a tag the action's owner can move.
function actionUses(source) {
  const entries = [];
  for (const [index, line] of source.split("\n").entries()) {
    const match = line.match(/^\s*(?:-\s*)?uses:\s*(\S+)(?:\s+#\s*(.*?))?\s*$/);
    if (match) {
      entries.push({
        line: index + 1,
        value: match[1],
        comment: (match[2] ?? "").trim(),
      });
    }
  }
  return entries;
}

function unpinnedActions(source) {
  return actionUses(source).filter(({ value }) => {
    const separator = value.lastIndexOf("@");
    return separator <= 0 || !/^[0-9a-f]{40}$/.test(value.slice(separator + 1));
  });
}

function missingVersionComments(source) {
  return actionUses(source).filter(
    ({ comment }) => !/^(?:v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?|stable)\b/i.test(comment),
  );
}

test("pin-workerd mints its write scope through a pinned GitHub App action", () => {
  for (const permission of ["permission-contents: write", "permission-pull-requests: write"]) {
    assert.match(
      pinWorkflow,
      new RegExp(`^\\s+${permission.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "m"),
      `pin-workerd must still request ${permission}; review this test if the job no longer writes`,
    );
  }
});

test("pin-workerd pins every action to a full commit SHA", () => {
  const entries = actionUses(pinWorkflow);
  assert.ok(entries.length >= 3, "the pin workflow must run checkout, setup-node and create-github-app-token");
  assert.deepEqual(
    entries.map(({ value }) => value.slice(0, value.lastIndexOf("@"))).sort(),
    ["actions/checkout", "actions/create-github-app-token", "actions/setup-node"],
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

test("every workflow action is pinned to a full commit SHA with a version comment", () => {
  assert.ok(workflows.length > 0, "no workflow files found");
  for (const { name, source } of workflows) {
    assert.deepEqual(unpinnedActions(source), [], `${name} has a mutable action reference`);
    assert.deepEqual(
      missingVersionComments(source),
      [],
      `${name} has an action pin without a version comment`,
    );
  }
});

test("dtolnay/rust-toolchain pins the stable ref with a stable note", () => {
  let count = 0;
  for (const { name, source } of workflows) {
    for (const { line, value, comment } of actionUses(source)) {
      if (!value.startsWith("dtolnay/rust-toolchain@")) continue;
      count += 1;
      assert.equal(
        comment,
        "stable",
        `${name}:${line} must keep the # stable note beside the pinned SHA`,
      );
    }
  }
  assert.ok(count > 0, "expected at least one dtolnay/rust-toolchain reference");
});

test("the pin guard rejects mutable tags and missing or non-version comments", () => {
  const fixture = [
    "    steps:",
    "      - uses: actions/checkout@v5",
    "        with:",
    "          ref: main",
    "      - uses: actions/setup-node@main",
    "      - uses: actions/cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9",
    "      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2",
    "      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # pinned",
  ].join("\n");
  assert.deepEqual(
    unpinnedActions(fixture).map(({ value }) => value),
    ["actions/checkout@v5", "actions/setup-node@main"],
  );
  assert.deepEqual(
    missingVersionComments(fixture).map(({ value }) => value),
    [
      "actions/checkout@v5",
      "actions/setup-node@main",
      "actions/cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9",
      "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
    ],
  );
});
