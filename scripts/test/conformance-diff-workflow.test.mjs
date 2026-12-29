import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const workflow = readFileSync(
  new URL("../../.github/workflows/conformance-diff.yml", import.meta.url),
  "utf8",
);
const toolingManifest = JSON.parse(
  readFileSync(new URL("../../conformance/cf-tooling/package.json", import.meta.url), "utf8"),
);
const toolingLock = JSON.parse(
  readFileSync(new URL("../../conformance/cf-tooling/package-lock.json", import.meta.url), "utf8"),
);

function stepBlock(name) {
  const marker = `      - name: ${name}\n`;
  const start = workflow.indexOf(marker);
  assert.notEqual(start, -1, `workflow is missing the step named ${name}`);
  const rest = workflow.slice(start);
  const next = rest.indexOf("\n      - ", marker.length);
  return next === -1 ? rest : rest.slice(0, next);
}

function stepIndex(name) {
  const index = workflow.indexOf(`      - name: ${name}\n`);
  assert.notEqual(index, -1, `workflow is missing the step named ${name}`);
  return index;
}

function owningStep(lines, index) {
  for (let cursor = index; cursor >= 0; cursor -= 1) {
    const match = lines[cursor].match(/^ {6}- name: (.+)$/);
    if (match) return match[1];
  }
  return "<outside steps>";
}

function credentialReferences(source) {
  const lines = source.split("\n");
  return lines
    .map((line, index) => ({ line, index }))
    .filter(
      ({ line }) =>
        line.includes("secrets.CF_API_TOKEN") || line.includes("secrets.CF_ACCOUNT_ID"),
    )
    .map(({ index }) => owningStep(lines, index));
}

test("conformance-diff installs wrangler from a fully pinned npm lockfile", () => {
  const wrangler = toolingManifest.dependencies.wrangler;
  assert.match(wrangler, /^\d+\.\d+\.\d+$/, "wrangler must be pinned to an exact version");
  assert.equal(toolingLock.lockfileVersion, 3);
  assert.equal(toolingLock.packages[""].dependencies.wrangler, wrangler);
  assert.equal(toolingLock.packages["node_modules/wrangler"].version, wrangler);
  assert.match(
    toolingLock.packages["node_modules/wrangler"].integrity,
    /^sha512-[A-Za-z0-9+/=]+$/,
  );

  for (const [path, entry] of Object.entries(toolingLock.packages)) {
    if (path === "") continue;
    assert.match(entry.resolved, /^https:\/\//, `${path} must resolve to a fixed tarball`);
    assert.match(entry.integrity, /^sha512-/, `${path} must carry sha512 integrity`);
  }
});

test("conformance-diff disables install scripts and never uses a floating wrangler range", () => {
  const install = stepBlock("Install wrangler");
  assert.match(
    install,
    /run: npm ci --prefix conformance\/cf-tooling --ignore-scripts --no-audit --no-fund/,
  );
  assert.doesNotMatch(workflow, /npm install -g wrangler@4(?:\s|$)/);
  assert.doesNotMatch(workflow, /wrangler@4(?:\s|$)/);
});

test("Cloudflare credentials are scoped to the trusted credential check and wrangler steps", () => {
  const allowedSteps = [
    "Check Cloudflare configuration",
    "Record the Cloudflare pass",
    "Tear down Cloudflare resources",
  ];
  const expected = allowedSteps.flatMap((step) => [step, step]).sort();
  assert.deepEqual(credentialReferences(workflow).sort(), expected);

  for (const step of allowedSteps) {
    const block = stepBlock(step);
    assert.match(block, /CLOUDFLARE_API_TOKEN: \$\{\{ secrets\.CF_API_TOKEN \}\}/);
    assert.match(block, /CLOUDFLARE_ACCOUNT_ID: \$\{\{ secrets\.CF_ACCOUNT_ID \}\}/);
  }

  for (const step of ["Record the Cloudflare pass", "Tear down Cloudflare resources"]) {
    assert.match(
      stepBlock(step),
      /WRANGLER: \.\/conformance\/cf-tooling\/node_modules\/\.bin\/wrangler/,
    );
  }

  assert.doesNotMatch(stepBlock("Install wrangler"), /CLOUDFLARE_(API_TOKEN|ACCOUNT_ID)/);
  assert.doesNotMatch(workflow, /^ {2}CLOUDFLARE_(API_TOKEN|ACCOUNT_ID):/m);
});

test("the scheduled comparison reads credentials through the approved environment", () => {
  assert.match(workflow, /^  schedule:\n(?:    .*\n)+    - cron: "17 5 \* \* 1"$/m);
  assert.match(workflow, /^    environment: cloudflare-conformance$/m);
  assert.match(workflow, /^concurrency:\n  group: conformance-diff-cloudflare\n  cancel-in-progress: false$/m);
});

test("comparison steps do not run when Cloudflare configuration is unavailable", () => {
  const gated = [
    "Install wrangler",
    "Read the pinned workerd version and digest",
    "Cache workerd binary",
    "Fetch the pinned workerd binary",
    "Verify the binary and stage it for the compose build",
    "Build and start the standalone stack",
    "Record the openflare pass",
    "Record the Cloudflare pass",
    "Diff the recordings",
  ];
  for (const step of gated) {
    assert.match(
      stepBlock(step),
      /if: steps\.cloudflare-config\.outputs\.configured == 'true'/,
      `${step} must be gated on the credential preflight`,
    );
  }

  const preflight = stepBlock("Check Cloudflare configuration");
  assert.match(preflight, /echo "configured=false" >> "\$GITHUB_OUTPUT"/);
  assert.match(preflight, /echo "configured=true" >> "\$GITHUB_OUTPUT"/);
  assert.match(preflight, /echo "missing=\$missing" >> "\$GITHUB_OUTPUT"/);

  assert.match(
    stepBlock("Tear down Cloudflare resources"),
    /if: always\(\) && steps\.cloudflare-config\.outputs\.configured == 'true'/,
    "teardown must not receive a partial credential set when deployment never started",
  );
});

test("missing configuration publishes an explicit diagnostic before failing the job", () => {
  const publish = stepBlock("Publish configuration-unavailable report");
  assert.match(publish, /if: steps\.cloudflare-config\.outputs\.configured == 'false'/);
  assert.match(publish, /node conformance\/report-unavailable\.mjs/);
  assert.match(publish, /--environment cloudflare-conformance/);
  assert.match(
    publish,
    /--missing "\$\{\{ steps\.cloudflare-config\.outputs\.missing \}\}"/,
  );

  const fail = stepBlock("Fail when Cloudflare configuration is unavailable");
  assert.match(fail, /if: always\(\) && steps\.cloudflare-config\.outputs\.configured == 'false'/);
  assert.match(fail, /not a parity result/);
  assert.match(fail, /exit 1/);

  const publishIndex = stepIndex("Publish configuration-unavailable report");
  const uploadIndex = stepIndex("Upload the report");
  const failIndex = stepIndex("Fail when Cloudflare configuration is unavailable");
  assert.ok(publishIndex < uploadIndex, "the diagnostic artifact must exist before upload");
  assert.ok(uploadIndex < failIndex, "the artifact must upload before the job is marked failed");
});
