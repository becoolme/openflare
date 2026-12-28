import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const workflow = readFileSync(
  new URL("../../.github/workflows/pin-workerd.yml", import.meta.url),
  "utf8",
);
const prStep = workflow.slice(workflow.indexOf("name: Create the pin branch and pull request"));

test("pin workflow mints a GitHub App token for the push and pull request", () => {
  assert.match(workflow, /uses: actions\/create-github-app-token@[0-9a-f]{40} # v3\.\d+\.\d+/);
  assert.match(workflow, /client-id: \$\{\{ secrets\.APP_WORKERD_PIN_CLIENT_ID \}\}/);
  assert.match(workflow, /private-key: \$\{\{ secrets\.APP_WORKERD_PIN_PRIVATE_KEY \}\}/);
  assert.match(workflow, /^\s+permission-contents: write\b/m);
  assert.match(workflow, /^\s+permission-pull-requests: write\b/m);
});

test("pin workflow fails clearly when the App secrets are missing", () => {
  assert.match(workflow, /CLIENT_ID: \$\{\{ secrets\.APP_WORKERD_PIN_CLIENT_ID \}\}/);
  assert.match(workflow, /PRIVATE_KEY: \$\{\{ secrets\.APP_WORKERD_PIN_PRIVATE_KEY \}\}/);
  assert.match(workflow, /if \[ -z "\$CLIENT_ID" \] \|\| \[ -z "\$PRIVATE_KEY" \]; then/);
  assert.match(
    workflow,
    /::error::Configure APP_WORKERD_PIN_CLIENT_ID and APP_WORKERD_PIN_PRIVATE_KEY/,
  );
});

test("pin workflow uses the App token for the push and gh pr create", () => {
  assert.match(workflow, /persist-credentials: false/);
  assert.match(prStep, /GH_TOKEN: \$\{\{ steps\.app-token\.outputs\.token \}\}/);
  assert.match(prStep, /gh auth setup-git/);
  assert.ok(
    prStep.indexOf("gh auth setup-git") < prStep.indexOf("git push"),
    "authenticate git before pushing",
  );
  assert.ok(
    prStep.indexOf("gh auth setup-git") < prStep.indexOf("gh pr create"),
    "authenticate gh before creating the PR",
  );
});

test("pin workflow keeps the job token read-only and drops the dispatch fallback", () => {
  assert.match(workflow, /\n    permissions:\n      contents: read\n/);
  assert.doesNotMatch(workflow, /^\s+contents: write\b/m);
  assert.doesNotMatch(workflow, /^\s+pull-requests: write\b/m);
  assert.doesNotMatch(workflow, /^\s+actions: write\b/m);
  assert.doesNotMatch(workflow, /^\s+checks: read\b/m);
  assert.doesNotMatch(workflow, /gh workflow run|gh pr comment|dispatches `ci\.yml`/);
});
