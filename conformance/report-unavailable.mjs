#!/usr/bin/env node
/**
 * report-unavailable.mjs - write a conformance diff diagnostic artifact when
 * the comparison cannot start because required external configuration is
 * absent.
 *
 * The output deliberately uses distinct configuration-unavailable file names
 * so a consumer cannot mistake it for a completed zero-divergence diff. The
 * `configuration-unavailable` status means "no evidence either way": it is not
 * a parity pass and it is not a parity failure.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const NAME_PATTERN = /^[A-Z][A-Z0-9_]*$/;
const ENVIRONMENT_PATTERN = /^[A-Za-z0-9_-]+$/;

export function parseMissing(value) {
  const input = Array.isArray(value) ? value : String(value ?? "").split(",");
  const missing = [...new Set(input.map((name) => name.trim()).filter(Boolean))];
  if (!missing.length) throw new Error("at least one missing configuration name is required");
  for (const name of missing) {
    if (!NAME_PATTERN.test(name)) {
      throw new Error(`invalid configuration name ${JSON.stringify(name)}`);
    }
  }
  return missing;
}

export function configurationUnavailableReport({
  environment,
  missing,
  generatedAt = new Date().toISOString(),
}) {
  if (!ENVIRONMENT_PATTERN.test(environment ?? "")) {
    throw new Error("environment must be a GitHub environment name");
  }
  const missingSecrets = parseMissing(missing);
  return {
    schemaVersion: 1,
    type: "conformance-diff-unavailable",
    status: "configuration-unavailable",
    comparisonCompleted: false,
    generatedAt,
    a: { url: "http://127.0.0.1:8080", stack: "openflare", generatedAt: null },
    b: { url: "https://workers.dev", stack: "cloudflare", generatedAt: null },
    configuration: {
      environment,
      missingSecrets,
      remediation:
        `Configure ${missingSecrets.join(" and ")} as secrets on the ` +
        `${environment} GitHub environment, then rerun the conformance diff workflow.`,
    },
    cases: [],
    summary: {},
  };
}

export function renderUnavailableMarkdown(report) {
  const missing = report.configuration.missingSecrets.map((name) => `\`${name}\``).join(", ");
  return [
    `# Conformance diff - configuration unavailable`,
    "",
    "**Status: `configuration-unavailable`. No comparison ran.**",
    "",
    "This artifact records missing workflow configuration, not a parity result. " +
      "It is not evidence that openflare matches Cloudflare, and it is not a " +
      "Cloudflare parity failure.",
    "",
    `- Intended openflare target: \`${report.a.url}\` (${report.a.stack})`,
    `- Intended Cloudflare target: \`${report.b.url}\` (${report.b.stack})`,
    `- Required GitHub environment: \`${report.configuration.environment}\``,
    `- Missing configuration: ${missing}`,
    "",
    "## Required maintainer action",
    "",
    `Add the missing secrets to the \`${report.configuration.environment}\` ` +
      "GitHub environment and restrict deployments to `main`. Do not add " +
      "same-named repository or organization secrets: they are also visible " +
      "to the job and bypass the environment boundary. Do not require manual " +
      "environment approval for this job: the weekly run is unattended " +
      "and would wait instead of producing evidence. Then rerun the workflow. " +
      "After configuration is available, the uploaded artifact contains " +
      "diff.json and diff.md with the complete field-by-field comparison, " +
      "and any divergence is reported as a parity failure.",
    "",
  ].join("\n");
}

export function writeUnavailableReport(report, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, "configuration-unavailable.json"),
    `${JSON.stringify(report, null, 2)}\n`,
  );
  fs.writeFileSync(
    path.join(outDir, "configuration-unavailable.md"),
    renderUnavailableMarkdown(report),
  );
}

const USAGE = `usage: node conformance/report-unavailable.mjs --out <dir> --environment <name> --missing <names>

Write configuration-unavailable.json and configuration-unavailable.md for a
conformance comparison that could not start.

  --out <dir>          output directory, normally conformance/results/diff
  --environment <name> GitHub environment expected to hold the configuration
  --missing <names>    comma-separated missing configuration names
`;

export function main(argv, { log = console.log } = {}) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out") args.out = argv[++i];
    else if (argv[i] === "--environment") args.environment = argv[++i];
    else if (argv[i] === "--missing") args.missing = argv[++i];
    else if (argv[i] === "-h" || argv[i] === "--help") {
      log(USAGE);
      return 0;
    } else throw new Error(`unknown flag: ${argv[i]}\n${USAGE}`);
  }
  if (!args.out || !args.environment || args.missing === undefined) {
    throw new Error(`--out, --environment and --missing are required\n${USAGE}`);
  }
  const report = configurationUnavailableReport({
    environment: args.environment,
    missing: args.missing,
  });
  writeUnavailableReport(report, args.out);
  log(`wrote ${path.join(args.out, "configuration-unavailable.json")} + configuration-unavailable.md`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
}
