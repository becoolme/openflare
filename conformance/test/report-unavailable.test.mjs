import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  configurationUnavailableReport,
  main,
  parseMissing,
  renderUnavailableMarkdown,
} from "../report-unavailable.mjs";

test("parseMissing accepts a comma-separated list and rejects empty input", () => {
  assert.deepEqual(parseMissing("CF_API_TOKEN, CF_ACCOUNT_ID"), [
    "CF_API_TOKEN",
    "CF_ACCOUNT_ID",
  ]);
  assert.deepEqual(parseMissing(["CF_API_TOKEN", "CF_API_TOKEN"]), ["CF_API_TOKEN"]);
  assert.throws(() => parseMissing(""), /at least one/);
  assert.throws(() => parseMissing("not a secret"), /invalid configuration name/);
});

test("configurationUnavailableReport is explicitly not comparison evidence", () => {
  const report = configurationUnavailableReport({
    environment: "cloudflare-conformance",
    missing: "CF_API_TOKEN,CF_ACCOUNT_ID",
    generatedAt: "2026-12-29T00:00:00.000Z",
  });

  assert.equal(report.schemaVersion, 1);
  assert.equal(report.type, "conformance-diff-unavailable");
  assert.equal(report.status, "configuration-unavailable");
  assert.equal(report.comparisonCompleted, false);
  assert.deepEqual(report.cases, []);
  assert.deepEqual(report.summary, {});
  assert.equal(report.a.generatedAt, null);
  assert.equal(report.b.generatedAt, null);
  assert.deepEqual(report.configuration.missingSecrets, [
    "CF_API_TOKEN",
    "CF_ACCOUNT_ID",
  ]);
  assert.equal(report.configuration.environment, "cloudflare-conformance");
});

test("renderUnavailableMarkdown distinguishes configuration absence from parity failure", () => {
  const report = configurationUnavailableReport({
    environment: "cloudflare-conformance",
    missing: "CF_API_TOKEN",
    generatedAt: "2026-12-29T00:00:00.000Z",
  });
  const markdown = renderUnavailableMarkdown(report);

  assert.match(markdown, /No comparison ran/);
  assert.match(markdown, /not a parity result/);
  assert.match(markdown, /not a\s+Cloudflare parity failure/);
  assert.match(markdown, /`CF_API_TOKEN`/);
  assert.match(markdown, /`cloudflare-conformance`/);
  assert.match(markdown, /restrict deployments to `main`/);
  assert.match(markdown, /Do not add\s+same-named repository or organization secrets/);
  assert.match(markdown, /Do not require\s+manual environment approval/);
  assert.match(markdown, /complete field-by-field\s+comparison/);
});

test("CLI writes distinct diagnostic files in the report directory", () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "of-diff-unavailable-"));
  try {
    const out = path.join(tmp, "diff");
    const messages = [];
    const code = main([
      "--out",
      out,
      "--environment",
      "cloudflare-conformance",
      "--missing",
      "CF_API_TOKEN,CF_ACCOUNT_ID",
    ], { log: (message) => messages.push(message) });

    assert.equal(code, 0);
    assert.equal(messages.length, 1);
    const report = JSON.parse(readFileSync(path.join(out, "configuration-unavailable.json"), "utf8"));
    const markdown = readFileSync(path.join(out, "configuration-unavailable.md"), "utf8");
    assert.equal(report.status, "configuration-unavailable");
    assert.equal(report.comparisonCompleted, false);
    assert.match(markdown, /No comparison ran/);
    assert.equal(existsSync(path.join(out, "diff.json")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
