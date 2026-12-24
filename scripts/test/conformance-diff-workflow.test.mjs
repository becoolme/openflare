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
    "Fail fast when Cloudflare credentials are not configured",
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
