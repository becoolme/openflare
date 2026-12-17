import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { promisify } from "node:util";

const execFileP = promisify(execFile);
const script = "scripts/release/write-release-notes.py";
const identity =
  "^https://github\\.com/becoolme/openflare/\\.github/workflows/release\\.yml@refs/(heads/main|tags/of-v[^/]+)$";
const env = {
  ...process.env,
  TAG: "of-v0.1.2",
  GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
  GITHUB_REPOSITORY: "becoolme/openflare",
  CERTIFICATE_IDENTITY_REGEXP: identity,
  CONFORMANCE_STATUS: "exact",
  CONFORMANCE_RUN_URL: "https://github.com/becoolme/openflare/actions/runs/12345",
  CONFORMANCE_RUN_SHA: "0123456789abcdef0123456789abcdef01234567",
  CONFORMANCE_RUN_COMPLETED_AT: "2026-12-16T00:00:00Z",
};

async function render(extraEnv = {}) {
  return execFileP("python3", [script], { env: { ...env, ...extraEnv } });
}

test("release notes carry exact signature, SBOM and provenance verification steps", async () => {
  const { stdout } = await render();
  assert.match(stdout, /of CLI build from 0123456789abcdef0123456789abcdef01234567\./);
  assert.match(stdout, /Conformance: green run https:\/\/github\.com\/becoolme\/openflare\/actions\/runs\/12345 for this commit/);
  assert.match(stdout, /tag=of-v0\.1\.2/);
  assert.match(stdout, /cosign verify-blob/);
  assert.match(stdout, /--certificate-identity-regexp/);
  assert.ok(stdout.includes(`--certificate-identity-regexp '${identity}'`));
  assert.match(stdout, /certificate-oidc-issuer https:\/\/token\.actions\.githubusercontent\.com/);
  assert.match(stdout, /<artifact>\.spdx\.json/);
  assert.match(stdout, /sboms\.manifest\.txt/);
  assert.match(stdout, /gh attestation verify <asset> --repo becoolme\/openflare --cert-identity-regex/);
  assert.ok(stdout.includes(`--cert-identity-regex '${identity}'`));
  assert.ok(stdout.includes('--cert-oidc-issuer https://token.actions.githubusercontent.com'));
  assert.match(stdout, /docs\/release-verification\.md/);
  assert.match(stdout, /authenticates neither the installer script nor the downloaded binary/);
  assert.deepEqual([...stdout].filter((char) => char.codePointAt(0) > 127), []);
});

test("release verification docs use the same constrained identity and attestation check", () => {
  const docs = readFileSync("docs/release-verification.md", "utf8");
  assert.ok(docs.includes(`identity_re='${identity}'`));
  assert.ok(docs.includes("--cert-identity-regex \"$identity_re\""));
  assert.ok(docs.includes("scripts/install-of.sh` and `of upgrade` currently verify"));
  assert.ok(docs.includes("GitHub CLI 2.49.0 or newer"));
  assert.ok(docs.includes("authenticates its matching runtime pack transitively"));
});

test("release identity regexp accepts only the release workflow on main or of-v tags", () => {
  const re = new RegExp(identity);
  assert.match(
    "https://github.com/becoolme/openflare/.github/workflows/release.yml@refs/heads/main",
    re,
  );
  assert.match(
    "https://github.com/becoolme/openflare/.github/workflows/release.yml@refs/tags/of-v0.1.2",
    re,
  );
  for (const bad of [
    "https://github.com/becoolme/openflare/.github/workflows/ci.yml@refs/heads/main",
    "https://github.com/becoolme/openflare/.github/workflows/release.yml@refs/heads/feature",
    "https://github.com/becoolme/openflare/.github/workflows/release.yml@refs/tags/other-v0.1.2",
    "https://github.com/evil/openflare/.github/workflows/release.yml@refs/heads/main",
  ]) {
    assert.doesNotMatch(bad, re);
  }
});

test("release notes fail closed on malformed release coordinates", async () => {
  for (const extraEnv of [
    { TAG: "../bad" },
    { GITHUB_SHA: "not-a-sha" },
    { GITHUB_REPOSITORY: "not a repo" },
    { CERTIFICATE_IDENTITY_REGEXP: "" },
    { CONFORMANCE_STATUS: "missing" },
    { CONFORMANCE_STATUS: "override", CONFORMANCE_OVERRIDE_REASON: "" },
  ]) {
    await assert.rejects(render(extraEnv));
  }
});
