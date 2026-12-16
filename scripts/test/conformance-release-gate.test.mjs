import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_OVERRIDE_REASON_LENGTH,
  checkConformanceGate,
  evaluateConformanceGate,
  normalizeOverrideReason,
} from "../check-conformance-gate.mjs";

const SCRIPT = fileURLToPath(new URL("../check-conformance-gate.mjs", import.meta.url));
const NOW = Date.parse("2026-12-16T12:00:00Z");
const RELEASE_SHA = "1".repeat(40);
const OTHER_SHA = "2".repeat(40);

function workflowRun(overrides = {}) {
  return {
    id: 1001,
    status: "completed",
    conclusion: "success",
    head_sha: RELEASE_SHA,
    head_branch: "main",
    updated_at: "2026-12-15T03:02:00Z",
    html_url: "https://github.com/becoolme/openflare/actions/runs/1001",
    ...overrides,
  };
}

function evaluate(runs, options = {}) {
  return evaluateConformanceGate({
    runs,
    releaseSha: RELEASE_SHA,
    defaultBranch: "main",
    now: NOW,
    maxAgeDays: 14,
    ...options,
  });
}

function runScript(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("accepts a green run for the exact release commit regardless of age", () => {
  const old = workflowRun({ updated_at: "2026-01-02T00:00:00Z" });
  const result = evaluate([old]);
  assert.equal(result.ok, true);
  assert.equal(result.status, "exact");
  assert.equal(result.run.id, old.id);
  assert.equal(result.completedAt, "2026-01-02T00:00:00.000Z");
});

test("accepts a recent green default-branch run as the fallback", () => {
  const result = evaluate([
    workflowRun({
      id: 2002,
      head_sha: OTHER_SHA,
      head_branch: "main",
      updated_at: "2026-12-10T04:00:00Z",
      html_url: "https://github.com/becoolme/openflare/actions/runs/2002",
    }),
  ]);
  assert.equal(result.ok, true);
  assert.equal(result.status, "recent");
  assert.equal(result.run.id, 2002);
});

test("prefers a matching release-commit run over a newer fallback run", () => {
  const exact = workflowRun({ id: 1001, updated_at: "2026-12-01T00:00:00Z" });
  const recent = workflowRun({ id: 3003, head_sha: OTHER_SHA, updated_at: "2026-12-16T00:00:00Z" });
  const result = evaluate([recent, exact]);
  assert.equal(result.status, "exact");
  assert.equal(result.run.id, 1001);
});

test("rejects a stale default-branch run and green runs on other branches", () => {
  const stale = evaluate([
    workflowRun({ head_sha: OTHER_SHA, updated_at: "2026-12-01T00:00:00Z" }),
  ]);
  assert.equal(stale.ok, false);
  assert.match(stale.reason, /within the last 14 days/);

  const featureBranch = evaluate([
    workflowRun({ head_sha: OTHER_SHA, head_branch: "feature/conformance", updated_at: "2026-12-15T00:00:00Z" }),
  ]);
  assert.equal(featureBranch.ok, false);
});

test("rejects failed, cancelled, unfinished, untimestamped or future runs", () => {
  for (const bad of [
    workflowRun({ conclusion: "failure" }),
    workflowRun({ conclusion: "cancelled" }),
    workflowRun({ conclusion: null, status: "in_progress" }),
    workflowRun({ updated_at: undefined, run_started_at: undefined, created_at: undefined }),
    // completed_at is a job field, not a workflow-run field; it must not count.
    workflowRun({
      updated_at: undefined,
      run_started_at: undefined,
      created_at: undefined,
      completed_at: "2026-12-15T03:02:00Z",
    }),
    workflowRun({
      head_sha: OTHER_SHA,
      updated_at: new Date(NOW + 2 * 24 * 60 * 60 * 1000).toISOString(),
    }),
  ]) {
    const result = evaluate([bad]);
    assert.equal(result.ok, false, JSON.stringify(bad));
  }
});

test("accepts a run completed exactly at the cutoff boundary", () => {
  const atCutoff = new Date(NOW - 14 * 24 * 60 * 60 * 1000).toISOString();
  const result = evaluate([workflowRun({ head_sha: OTHER_SHA, updated_at: atCutoff })]);
  assert.equal(result.ok, true);
  assert.equal(result.status, "recent");
});

test("override reasons are single-line and whitespace-only is not an override", () => {
  assert.equal(normalizeOverrideReason("  waited \n for the fix\t "), "waited for the fix");
  assert.equal(normalizeOverrideReason("   \n\t"), "");
  assert.equal(normalizeOverrideReason(undefined), "");
});

test("override bypasses the API and rejects malformed reasons", async () => {
  let fetchCalled = false;
  const result = await checkConformanceGate({
    repo: "becoolme/openflare",
    sha: RELEASE_SHA,
    overrideReason: "  urgent security hotfix \n ",
    token: "unused",
    fetchImpl: async () => {
      fetchCalled = true;
      throw new Error("should not fetch");
    },
  });
  assert.deepEqual(result, { ok: true, status: "override", overrideReason: "urgent security hotfix" });
  assert.equal(fetchCalled, false);

  await assert.rejects(
    checkConformanceGate({
      repo: "becoolme/openflare",
      sha: RELEASE_SHA,
      overrideReason: "x".repeat(MAX_OVERRIDE_REASON_LENGTH + 1),
      token: "unused",
    }),
    /longer than/,
  );
  await assert.rejects(
    checkConformanceGate({
      repo: "becoolme/openflare",
      sha: RELEASE_SHA,
      overrideReason: "bad\u0000reason",
      token: "unused",
    }),
    /control characters/,
  );
});

test("queries the workflow runs API with the release commit's default branch", async () => {
  const calls = [];
  const listing = {
    workflow_runs: [
      workflowRun({
        id: 4004,
        head_sha: OTHER_SHA,
        updated_at: new Date(NOW - 60_000).toISOString(),
        html_url: "https://github.com/becoolme/openflare/actions/runs/4004",
      }),
    ],
  };
  const result = await checkConformanceGate({
    repo: "becoolme/openflare",
    sha: RELEASE_SHA,
    workflow: "conformance.yml",
    maxAgeDays: 14,
    token: "ghs_token_value",
    apiUrl: "https://api.example.test/",
    now: NOW,
    fetchImpl: async (url, init) => {
      calls.push({ url, headers: init.headers });
      if (url === "https://api.example.test/repos/becoolme/openflare") {
        return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 });
      }
      if (url.includes("head_sha=")) {
        return new Response(JSON.stringify({ workflow_runs: [] }), { status: 200 });
      }
      return new Response(JSON.stringify(listing), { status: 200 });
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, "recent");
  assert.equal(result.defaultBranch, "main");
  assert.equal(calls.length, 3);
  assert.equal(calls[0].url, "https://api.example.test/repos/becoolme/openflare");
  assert.equal(
    calls[1].url,
    `https://api.example.test/repos/becoolme/openflare/actions/workflows/conformance.yml/runs?head_sha=${RELEASE_SHA}&status=success&per_page=100`,
  );
  assert.equal(
    calls[2].url,
    "https://api.example.test/repos/becoolme/openflare/actions/workflows/conformance.yml/runs?branch=main&status=success&per_page=100",
  );
  for (const call of calls) {
    assert.equal(call.headers.Authorization, "Bearer ghs_token_value");
    assert.equal(call.headers.Accept, "application/vnd.github+json");
  }
});

test("API failures fail closed without leaking the token", async () => {
  const token = "ghs_do_not_leak_this";
  await assert.rejects(
    checkConformanceGate({
      repo: "becoolme/openflare",
      sha: RELEASE_SHA,
      token,
      fetchImpl: async () =>
        new Response(JSON.stringify({ message: "Bad credentials" }), { status: 401 }),
    }),
    (error) => {
      assert.match(error.message, /HTTP 401/);
      assert.ok(!error.message.includes(token));
      return true;
    },
  );
  await assert.rejects(
    checkConformanceGate({
      repo: "becoolme/openflare",
      sha: RELEASE_SHA,
      token,
      fetchImpl: async () => new Response("not json", { status: 200 }),
    }),
    /did not return JSON/,
  );
});

test("finds the exact release run even when the branch listing would not contain it", async () => {
  const branchRuns = Array.from({ length: 100 }, (_, i) =>
    workflowRun({
      id: 9000 + i,
      head_sha: OTHER_SHA,
      updated_at: "2026-10-01T00:00:00Z",
    }),
  );
  const result = await checkConformanceGate({
    repo: "becoolme/openflare",
    sha: RELEASE_SHA,
    workflow: "conformance.yml",
    maxAgeDays: 14,
    token: "ghs_token_value",
    apiUrl: "https://api.example.test",
    now: NOW,
    fetchImpl: async (url) => {
      if (url === "https://api.example.test/repos/becoolme/openflare") {
        return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 });
      }
      if (url.includes(`head_sha=${RELEASE_SHA}`)) {
        return new Response(
          JSON.stringify({ workflow_runs: [workflowRun({ id: 1001, updated_at: "2026-09-01T00:00:00Z" })] }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ workflow_runs: branchRuns }), { status: 200 });
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, "exact");
  assert.equal(result.run.id, 1001);
});

test("CLI writes GitHub outputs and a citation summary", async () => {
  const requests = [];
  const recentIso = new Date(Date.now() - 60_000).toISOString();
  const server = createServer((req, res) => {
    requests.push({ url: req.url, auth: req.headers.authorization });
    res.setHeader("content-type", "application/json");
    if (req.url === "/repos/becoolme/openflare") {
      res.end(JSON.stringify({ default_branch: "main" }));
      return;
    }
    if (
      req.url ===
      `/repos/becoolme/openflare/actions/workflows/conformance.yml/runs?head_sha=${RELEASE_SHA}&status=success&per_page=100`
    ) {
      res.end(
        JSON.stringify({
          workflow_runs: [
            {
              id: 5005,
              status: "completed",
              conclusion: "success",
              head_sha: RELEASE_SHA,
              head_branch: "main",
              updated_at: recentIso,
              html_url: "https://github.com/becoolme/openflare/actions/runs/5005",
            },
          ],
        }),
      );
      return;
    }
    if (
      req.url ===
      "/repos/becoolme/openflare/actions/workflows/conformance.yml/runs?branch=main&status=success&per_page=100"
    ) {
      res.end(JSON.stringify({ workflow_runs: [] }));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ message: "Not Found" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const dir = mkdtempSync(join(tmpdir(), "conformance-gate-"));
  try {
    const outputPath = join(dir, "output");
    const summaryPath = join(dir, "summary");
    writeFileSync(outputPath, "");
    writeFileSync(summaryPath, "");
    const token = "ghs_cli_test_token";
    const result = await runScript(
      [
        "--repo",
        "becoolme/openflare",
        "--sha",
        RELEASE_SHA,
        "--api-url",
        `http://127.0.0.1:${port}`,
        "--max-age-days",
        "14",
      ],
      {
        ...process.env,
        GITHUB_TOKEN: token,
        GH_TOKEN: "",
        CONFORMANCE_OVERRIDE_REASON: "",
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
      },
    );
    assert.equal(result.status, 0, result.stderr);
    const outputs = readFileSync(outputPath, "utf8");
    assert.match(outputs, /status<<[^\n]+\nexact\n/);
    assert.match(outputs, /run_url<<[^\n]+\nhttps:\/\/github\.com\/becoolme\/openflare\/actions\/runs\/5005\n/);
    assert.match(outputs, /run_id<<[^\n]+\n5005\n/);
    assert.match(outputs, /run_completed_at<<[^\n]+\n/);
    assert.ok(!outputs.includes(token));
    const summary = readFileSync(summaryPath, "utf8");
    assert.match(summary, /Release conformance gate: passed/);
    assert.match(summary, /actions\/runs\/5005/);
    assert.ok(!summary.includes(token));
    assert.equal(requests.length, 3);
    assert.ok(requests.every((request) => request.auth === `Bearer ${token}`));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI fails with actionable instructions when no green run qualifies", async () => {
  const server = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.url === "/repos/becoolme/openflare") {
      res.end(JSON.stringify({ default_branch: "main" }));
      return;
    }
    res.end(JSON.stringify({ workflow_runs: [] }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const dir = mkdtempSync(join(tmpdir(), "conformance-gate-"));
  try {
    const summaryPath = join(dir, "summary");
    writeFileSync(summaryPath, "");
    const result = await runScript(
      [
        "--repo",
        "becoolme/openflare",
        "--sha",
        RELEASE_SHA,
        "--api-url",
        `http://127.0.0.1:${port}`,
      ],
      {
        ...process.env,
        GITHUB_TOKEN: "ghs_cli_failure_token",
        GH_TOKEN: "",
        CONFORMANCE_OVERRIDE_REASON: "",
        GITHUB_OUTPUT: join(dir, "output"),
        GITHUB_STEP_SUMMARY: summaryPath,
      },
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Conformance gate failed/);
    assert.match(result.stderr, /gh workflow run conformance\.yml/);
    assert.match(result.stderr, /conformance_override_reason/);
    assert.match(readFileSync(summaryPath, "utf8"), /Release conformance gate: failed/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI override succeeds without a token and records the reason", async () => {
  const dir = mkdtempSync(join(tmpdir(), "conformance-gate-"));
  try {
    const outputPath = join(dir, "output");
    const summaryPath = join(dir, "summary");
    writeFileSync(outputPath, "");
    writeFileSync(summaryPath, "");
    const result = await runScript(
      [
        "--repo",
        "becoolme/openflare",
        "--sha",
        RELEASE_SHA,
        "--override-reason",
        "  hotfix \n pending upstream fix ",
      ],
      {
        ...process.env,
        GITHUB_TOKEN: "",
        GH_TOKEN: "",
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
      },
    );
    assert.equal(result.status, 0, result.stderr);
    const outputs = readFileSync(outputPath, "utf8");
    assert.match(outputs, /status<<[^\n]+\noverride\n/);
    assert.match(outputs, /override_reason<<[^\n]+\nhotfix pending upstream fix\n/);
    assert.match(outputs, /run_url<<[^\n]+\n\n/);
    const summary = readFileSync(summaryPath, "utf8");
    assert.match(summary, /Release conformance gate: overridden/);
    assert.match(summary, /hotfix pending upstream fix/);
    assert.match(result.stdout, /::warning::Conformance gate overridden/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
