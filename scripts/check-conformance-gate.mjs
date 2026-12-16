// check-conformance-gate.mjs -- gate runtime releases on a green Binding
// conformance run.
//
// .github/workflows/release.yml runs this before the build matrix. A release
// is allowed when the repository has a successful conformance workflow run
// either for the exact release commit or, as the recent-run fallback, on the
// default branch completed within the last CONFORMANCE_MAX_AGE_DAYS days.
// A deliberate override must carry a non-empty reason; the reason is recorded
// in manifest.json and in the release notes instead of being silent.
//
// API access uses GITHUB_TOKEN (actions: read and contents: read). The script
// exits 1 when no qualifying run exists or the API cannot be queried, and
// prints the manual dispatch / override commands for the operator.

import { appendFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";

export const DEFAULT_WORKFLOW = "conformance.yml";
export const DEFAULT_MAX_AGE_DAYS = 14;
export const MAX_OVERRIDE_REASON_LENGTH = 500;

const DAY_MS = 24 * 60 * 60 * 1000;
const FUTURE_SKEW_MS = 5 * 60 * 1000;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_RE = /^[0-9a-fA-F]{40}$/;

function fail(message) {
  throw new Error(message);
}

/**
 * Collapse an override reason to a single printable line. Whitespace-only
 * input is not an override.
 */
export function normalizeOverrideReason(value) {
  if (typeof value !== "string") return "";
  return value.trim().replace(/\s+/g, " ");
}

function validateOverrideReason(rawReason) {
  const reason = normalizeOverrideReason(rawReason);
  if (!reason) return "";
  if (/[\u0000-\u001f\u007f]/.test(reason)) {
    fail("override reason contains control characters");
  }
  if (reason.length > MAX_OVERRIDE_REASON_LENGTH) {
    fail(`override reason is longer than ${MAX_OVERRIDE_REASON_LENGTH} characters`);
  }
  return reason;
}

function validateMaxAgeDays(value) {
  const days = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(days) || days <= 0) {
    fail(`max age days must be a positive number, got ${JSON.stringify(value)}`);
  }
  return days;
}

// The workflow-runs API has no completion timestamp. For a completed run,
// updated_at is the last state change (its completion); a re-run refreshes
// it, but a re-run that ends green is itself fresh evidence for that commit.
function completionTime(run) {
  for (const field of ["updated_at", "run_started_at", "created_at"]) {
    const value = run?.[field];
    if (typeof value === "string" && value) {
      const ms = Date.parse(value);
      if (Number.isFinite(ms)) return ms;
    }
  }
  return NaN;
}

function newer(current, candidate) {
  if (!current) return candidate;
  if (candidate.completedMs !== current.completedMs) {
    return candidate.completedMs > current.completedMs ? candidate : current;
  }
  const candidateId = Number(candidate.run?.id ?? 0);
  const currentId = Number(current.run?.id ?? 0);
  return candidateId > currentId ? candidate : current;
}

/**
 * Pick the qualifying green run from a workflow-runs listing.
 *
 * Exact release-commit runs win over recent default-branch runs. An exact run
 * can be older than the recent window because it proves the released commit
 * itself; the fallback run must be on the default branch and finish within
 * maxAgeDays of now.
 */
export function evaluateConformanceGate({
  runs,
  releaseSha,
  defaultBranch,
  now = Date.now(),
  maxAgeDays = DEFAULT_MAX_AGE_DAYS,
}) {
  if (!Array.isArray(runs)) fail("workflow runs response did not contain a runs array");
  if (typeof releaseSha !== "string" || !SHA_RE.test(releaseSha)) {
    fail(`release sha is not a full commit SHA: ${JSON.stringify(releaseSha)}`);
  }
  if (typeof defaultBranch !== "string" || !defaultBranch) {
    fail("repository default branch is missing");
  }
  const days = validateMaxAgeDays(maxAgeDays);
  if (!Number.isFinite(now)) fail("now must be a timestamp in milliseconds");

  const sha = releaseSha.toLowerCase();
  const cutoff = now - days * DAY_MS;
  let exact = null;
  let recent = null;

  for (const run of runs) {
    if (!run || typeof run !== "object") continue;
    if (run.conclusion !== "success") continue;
    const completedMs = completionTime(run);
    if (!Number.isFinite(completedMs)) continue;
    if (completedMs > now + FUTURE_SKEW_MS) continue;
    const headSha = typeof run.head_sha === "string" ? run.head_sha.toLowerCase() : "";
    const entry = { run, completedMs };
    if (headSha === sha) {
      exact = newer(exact, entry);
      continue;
    }
    if (run.head_branch !== defaultBranch) continue;
    if (completedMs < cutoff) continue;
    recent = newer(recent, entry);
  }

  const selected = exact ?? recent;
  if (!selected) {
    return {
      ok: false,
      reason:
        `no successful Binding conformance run for commit ${sha} or on ` +
        `${defaultBranch} completed within the last ${days} day${days === 1 ? "" : "s"}`,
    };
  }
  if (!selected.run.html_url && (selected.run.id == null || selected.run.id === "")) {
    fail("qualifying conformance run has neither html_url nor id");
  }
  return {
    ok: true,
    status: exact ? "exact" : "recent",
    run: selected.run,
    completedAt: new Date(selected.completedMs).toISOString(),
  };
}

async function apiGet(url, token, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(url, {
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "openflare-conformance-release-gate",
      },
    });
  } catch (error) {
    fail(`GitHub API request failed: ${error.message}`);
  }
  const text = await response.text();
  if (!response.ok) {
    const detail = text
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 300);
    fail(
      `GitHub API GET ${url} failed with HTTP ${response.status}` +
        (detail ? `: ${detail}` : ""),
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    fail(`GitHub API GET ${url} did not return JSON`);
  }
}

export async function checkConformanceGate({
  repo,
  sha,
  workflow = DEFAULT_WORKFLOW,
  maxAgeDays = DEFAULT_MAX_AGE_DAYS,
  overrideReason = "",
  token,
  apiUrl = process.env.GITHUB_API_URL || "https://api.github.com",
  fetchImpl = fetch,
  now = Date.now(),
}) {
  if (typeof repo !== "string" || !REPO_RE.test(repo)) {
    fail(`repository must be owner/name, got ${JSON.stringify(repo)}`);
  }
  if (typeof sha !== "string" || !SHA_RE.test(sha)) {
    fail(`release sha is not a full commit SHA: ${JSON.stringify(sha)}`);
  }
  if (typeof workflow !== "string" || !/^[A-Za-z0-9_.-]+$/.test(workflow)) {
    fail(`workflow name is not a workflow file name: ${JSON.stringify(workflow)}`);
  }
  const days = validateMaxAgeDays(maxAgeDays);
  const reason = validateOverrideReason(overrideReason);
  if (reason) {
    return { ok: true, status: "override", overrideReason: reason };
  }
  if (typeof token !== "string" || !token) {
    fail("GITHUB_TOKEN is required to query the conformance workflow runs");
  }
  if (typeof apiUrl !== "string" || !apiUrl) fail("GitHub API URL is required");
  const base = apiUrl.replace(/\/+$/, "");

  const repository = await apiGet(`${base}/repos/${repo}`, token, fetchImpl);
  const defaultBranch = repository?.default_branch;
  if (typeof defaultBranch !== "string" || !defaultBranch) {
    fail("repository response did not include default_branch");
  }
  // Query each qualifying set directly, filtered to green runs, so neither
  // depends on falling inside one page of every completed (including failed)
  // run: the exact release commit, then the newest default-branch runs.
  const runsBase = `${base}/repos/${repo}/actions/workflows/${encodeURIComponent(workflow)}/runs`;
  const runs = [];
  for (const query of [
    `head_sha=${sha}`,
    `branch=${encodeURIComponent(defaultBranch)}`,
  ]) {
    const listing = await apiGet(`${runsBase}?${query}&status=success&per_page=100`, token, fetchImpl);
    if (!Array.isArray(listing?.workflow_runs)) {
      fail("workflow runs response did not contain a runs array");
    }
    runs.push(...listing.workflow_runs);
  }
  const result = evaluateConformanceGate({
    runs,
    releaseSha: sha,
    defaultBranch,
    now,
    maxAgeDays: days,
  });
  if (!result.ok) return result;
  const runUrl = runUrlFor(result.run, repo);
  if (!runUrl) fail("qualifying conformance run could not be cited (missing id and html_url)");
  return { ...result, runUrl, defaultBranch };
}

function runUrlFor(run, repo) {
  if (typeof run?.html_url === "string" && run.html_url) return run.html_url;
  if (run?.id != null && run.id !== "") {
    return `https://github.com/${repo}/actions/runs/${run.id}`;
  }
  return "";
}

function writeOutputs(result) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  const values = {
    status: result.status,
    run_url: result.runUrl ?? "",
    run_id: result.run?.id != null ? String(result.run.id) : "",
    run_sha: result.run?.head_sha ?? "",
    run_branch: result.run?.head_branch ?? "",
    run_completed_at: result.completedAt ?? "",
    override_reason: result.overrideReason ?? "",
  };
  const delimiter = `openflare_gate_${randomUUID()}`;
  let text = "";
  for (const [key, value] of Object.entries(values)) {
    if (String(value).includes(delimiter)) fail("output value collides with delimiter");
    text += `${key}<<${delimiter}\n${value}\n${delimiter}\n`;
  }
  appendFileSync(file, text);
}

function appendSummary(markdown) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) appendFileSync(file, `${markdown}\n`);
}

function markdownValue(value) {
  return String(value ?? "").replace(/[\r\n]+/g, " ").trim();
}

function failureInstructions(args, reason) {
  return [
    `Conformance gate failed: ${reason}`,
    "",
    "A release requires a green Binding conformance run (.github/workflows/conformance.yml) either",
    `for the release commit ${args.sha} or on the default branch completed within the last ${args.maxAgeDays} days.`,
    "",
    "Dispatch the workflow on a branch or tag at the release commit, wait for it to finish green,",
    "then re-run the release:",
    `  gh workflow run ${args.workflow} --repo ${args.repo} --ref <branch-or-tag-at-release-commit>`,
    "",
    "Deliberate override (recorded in manifest.json and the release notes):",
    `  gh workflow run release.yml --repo ${args.repo} --ref <ref> -f release_tag=<tag> -f conformance_override_reason="<why>"`,
  ].join("\n");
}

function parseArgs(argv) {
  const args = {
    repo: process.env.GITHUB_REPOSITORY ?? "",
    sha: process.env.GITHUB_SHA ?? "",
    workflow: DEFAULT_WORKFLOW,
    maxAgeDays: DEFAULT_MAX_AGE_DAYS,
    overrideReason: process.env.CONFORMANCE_OVERRIDE_REASON ?? "",
    apiUrl: process.env.GITHUB_API_URL || "https://api.github.com",
  };
  const take = (index, flag) => {
    if (index + 1 >= argv.length) fail(`${flag} requires a value`);
    return argv[index + 1];
  };
  for (let i = 0; i < argv.length; i += 1) {
    let arg = argv[i];
    if (!arg.startsWith("--")) fail(`unexpected argument: ${arg}`);
    let inline;
    const eq = arg.indexOf("=");
    if (eq !== -1) {
      inline = arg.slice(eq + 1);
      arg = arg.slice(0, eq);
    }
    const value = () => {
      if (inline !== undefined) return inline;
      const next = take(i, arg);
      i += 1;
      return next;
    };
    switch (arg) {
      case "--repo":
        args.repo = value();
        break;
      case "--sha":
        args.sha = value();
        break;
      case "--workflow":
        args.workflow = value();
        break;
      case "--max-age-days":
        args.maxAgeDays = value();
        break;
      case "--override-reason":
        args.overrideReason = value();
        break;
      case "--api-url":
        args.apiUrl = value();
        break;
      default:
        fail(`unknown argument: ${arg}`);
    }
  }
  if (!args.repo) fail("--repo <owner/name> (or GITHUB_REPOSITORY) is required");
  if (!args.sha) fail("--sha <commit> (or GITHUB_SHA) is required");
  return args;
}

async function main(argv) {
  const args = parseArgs(argv);
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "";
  const result = await checkConformanceGate({
    repo: args.repo,
    sha: args.sha,
    workflow: args.workflow,
    maxAgeDays: args.maxAgeDays,
    overrideReason: args.overrideReason,
    token,
    apiUrl: args.apiUrl,
  });

  if (!result.ok) {
    const instructions = failureInstructions(
      { ...args, maxAgeDays: validateMaxAgeDays(args.maxAgeDays) },
      result.reason,
    );
    console.error(instructions);
    appendSummary(`## Release conformance gate: failed\n\n${instructions}`);
    process.exitCode = 1;
    return;
  }

  writeOutputs(result);
  if (result.status === "override") {
    const warning = `Conformance gate overridden: ${result.overrideReason}`;
    console.log(`::warning::${markdownValue(warning)}`);
    appendSummary(
      `## Release conformance gate: overridden\n\n` +
        `No green Binding conformance run was cited. Reason: ${markdownValue(result.overrideReason)}`,
    );
    return;
  }

  const run = result.run;
  const link = result.runUrl ? `[run ${run.id}](${result.runUrl})` : `run ${run.id}`;
  const basis =
    result.status === "exact"
      ? `for the release commit \`${args.sha}\``
      : `recent default-branch fallback (release commit \`${args.sha}\`, run commit \`${run.head_sha}\`)`;
  console.log(`Conformance gate passed: ${result.status} green run ${result.runUrl} ${basis}`);
  appendSummary(
    `## Release conformance gate: passed\n\n` +
      `Green Binding conformance ${link}: commit \`${run.head_sha}\`, branch ` +
      `\`${run.head_branch}\`, completed \`${result.completedAt}\` (${basis}).`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(`check-conformance-gate: ${error.message}`);
    process.exitCode = 1;
  });
}
