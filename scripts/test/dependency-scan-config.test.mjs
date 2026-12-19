import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";

function readIfExists(path) {
  const url = new URL(`../../${path}`, import.meta.url);
  return existsSync(url) ? readFileSync(url, "utf8") : null;
}

const dependabot = readIfExists(".github/dependabot.yml");
const ci = readIfExists(".github/workflows/ci.yml");
const nightly = readIfExists(".github/workflows/dependency-scan.yml");
const deny = readIfExists("deny.toml");

function updateEntry(source, ecosystem) {
  const marker = `  - package-ecosystem: "${ecosystem}"\n`;
  const start = source.indexOf(marker);
  assert.notEqual(start, -1, `dependabot.yml is missing the ${ecosystem} ecosystem`);
  const rest = source.slice(start + marker.length);
  const next = rest.indexOf("\n  - package-ecosystem:");
  return rest.slice(0, next === -1 ? rest.length : next);
}

test("dependabot covers every lockfile and image ecosystem", () => {
  assert.ok(dependabot, ".github/dependabot.yml must exist");
  assert.match(dependabot, /^version: 2\n/m);
  assert.equal(dependabot.match(/^  - package-ecosystem:/gm)?.length, 5);
  for (const path of [
    "Cargo.lock",
    "of-bundler/Cargo.lock",
    "pnpm-lock.yaml",
    "site/package-lock.json",
    "conformance/cf-tooling/package-lock.json",
    "deploy/docker/Dockerfile.of-local",
    "deploy/standalone/docker-compose.yml",
  ]) {
    assert.ok(existsSync(new URL(`../../${path}`, import.meta.url)), `${path} must exist`);
  }

  const cargo = updateEntry(dependabot, "cargo");
  for (const directory of ['- "/"', '- "/of-bundler"']) {
    assert.ok(cargo.includes(directory), `cargo entry is missing ${directory}`);
  }

  const npm = updateEntry(dependabot, "npm");
  for (const directory of ['- "/"', '- "/site"', '- "/conformance/cf-tooling"']) {
    assert.ok(npm.includes(directory), `npm entry is missing ${directory}`);
  }

  assert.ok(updateEntry(dependabot, "github-actions").includes('directory: "/"'));
  assert.ok(updateEntry(dependabot, "docker").includes('directory: "/deploy/docker"'));
  assert.ok(updateEntry(dependabot, "docker-compose").includes('directory: "/deploy/standalone"'));
});

test("dependabot updates are weekly, bounded, and grouped", () => {
  assert.ok(dependabot, ".github/dependabot.yml must exist");
  for (const ecosystem of ["cargo", "npm", "github-actions", "docker", "docker-compose"]) {
    const entry = updateEntry(dependabot, ecosystem);
    for (const required of [
      'interval: "weekly"',
      'day: "monday"',
      'timezone: "Etc/UTC"',
      "open-pull-requests-limit: 5",
      "applies-to: version-updates",
      "applies-to: security-updates",
      'patterns: ["*"]',
    ]) {
      assert.ok(entry.includes(required), `${ecosystem} entry is missing ${required}`);
    }
    if (["cargo", "npm", "github-actions"].includes(ecosystem)) {
      assert.ok(entry.includes('"minor"'), `${ecosystem} must group minor version updates`);
      assert.ok(entry.includes('"patch"'), `${ecosystem} must group patch version updates`);
    } else {
      assert.ok(entry.includes("all-images:"), `${ecosystem} must group image updates`);
    }
  }
});

test("pull-request and nightly scans check both Rust workspaces", () => {
  assert.ok(ci, ".github/workflows/ci.yml must exist");
  assert.ok(nightly, ".github/workflows/dependency-scan.yml must exist");
  assert.match(nightly, /^  schedule:\n(?:    #.*\n)*    - cron: "/m);
  assert.match(nightly, /^  workflow_dispatch:\n/m);
  for (const source of [ci, nightly]) {
    assert.match(source, /tool: cargo-deny@0\.22\.3/);
    assert.match(
      source,
      /cargo deny --locked check advisories bans licenses sources/,
      "root workspace scan must run all cargo-deny gates",
    );
    assert.match(
      source,
      /cargo deny --manifest-path of-bundler\/Cargo\.toml --config deny\.toml --locked check -A advisory-not-detected advisories bans licenses sources/,
      "of-bundler scan must run all cargo-deny gates",
    );
  }
});

test("cargo-deny gates vulnerabilities, yanked crates, licences, bans, and sources", () => {
  assert.ok(deny, "deny.toml must exist");
  for (const section of ["[advisories]", "[bans]", "[licenses]", "[sources]"]) {
    assert.ok(deny.includes(section), `deny.toml is missing ${section}`);
  }
  assert.match(deny, /^unmaintained = "workspace"$/m);
  assert.match(deny, /^yanked = "deny"$/m);
  assert.match(deny, /^patched = "deny"$/m);
  assert.match(deny, /^unknown-registry = "deny"$/m);
  assert.match(deny, /^unknown-git = "deny"$/m);
  for (const license of [
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "Unicode-3.0",
    "Zlib",
  ]) {
    assert.ok(deny.includes(`"${license}"`), `licence allow list is missing ${license}`);
  }

  assert.doesNotMatch(
    deny,
    /^\s*"RUSTSEC-[^"]+"\s*,?\s*(?:#.*)?$/m,
    "advisory ignores must be objects so the reason and review expiry are explicit",
  );
  const ignores = [...deny.matchAll(/\{ id = "(RUSTSEC-[^"]+)"[^}]+\}/g)];
  for (const [entry, id] of ignores) {
    assert.ok(entry.includes("reason = "), `${id} has no reason`);
    assert.match(entry, /expiry = "\d{4}-\d{2}-\d{2}"/, `${id} has no review expiry date`);
  }
});
