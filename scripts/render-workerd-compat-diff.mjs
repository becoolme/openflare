// render-workerd-compat-diff.mjs -- the compatibility-surface change of a workerd pin bump.
//
// Re-vendoring `of-config/compat/compatibility-date.capnp` and regenerating
// `of-config/src/compat_flags.rs` changes what tenants may declare. The pin workflow snapshots
// the generated Rust file before the re-vendor and compares it with the regenerated one, so the
// pull request body can show the change instead of asking a reviewer to read the whole diff:
//
//   node scripts/render-workerd-compat-diff.mjs \
//     --before "$RUNNER_TEMP/pin/compat_flags.before.rs" \
//     --after of-config/src/compat_flags.rs \
//     --out "$RUNNER_TEMP/pin/compat-diff.json"
//
// Categories (a flag that stays in the same list is not reported):
//   newly stable:  absent before, stable now -- tenants may declare it
//   graduated:     experimental before, stable now
//   demoted:       stable before, experimental now -- tenants lose the flag
//   retired:       in a list before, in neither list now
//
// Output is JSON: {"newlyStable": [...], "graduated": [...], "demoted": [...], "retired": [...]}.

import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

function fail(message) {
  throw new Error(message);
}

function flagsOf(text, name, label) {
  const match = new RegExp(`pub const ${name}: &\\[&str\\] = &\\[([\\s\\S]*?)\\n\\];`).exec(text);
  if (!match) fail(`${label} does not declare ${name}`);
  const flags = [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  if (flags.length === 0) fail(`${label} has an empty ${name}`);
  return flags;
}

/** Parse the generated `compat_flags.rs` into its two flag lists. */
export function parseFlagLists(text, label = "compat_flags.rs") {
  return {
    stable: flagsOf(text, "STABLE_COMPAT_FLAGS", label),
    experimental: flagsOf(text, "EXPERIMENTAL_COMPAT_FLAGS", label),
  };
}

function statusMap({ stable, experimental }) {
  const status = new Map();
  for (const flag of stable) {
    if (status.has(flag)) fail(`duplicate stable flag ${flag}`);
    status.set(flag, "stable");
  }
  for (const flag of experimental) {
    if (status.has(flag)) fail(`flag ${flag} is both stable and experimental`);
    status.set(flag, "experimental");
  }
  return status;
}

/**
 * Compare two generated flag sets. Every list in the result is sorted, so the output is stable
 * across runs and the PR body does not churn.
 */
export function diffCompatSurface(before, after) {
  const previous = statusMap(before);
  const current = statusMap(after);
  const newlyStable = [];
  const graduated = [];
  const demoted = [];
  const retired = [];
  for (const [flag, now] of current) {
    const was = previous.get(flag);
    if (now === "stable" && was === undefined) newlyStable.push(flag);
    else if (now === "stable" && was === "experimental") graduated.push(flag);
    else if (now === "experimental" && was === "stable") demoted.push(flag);
  }
  for (const flag of previous.keys()) {
    if (!current.has(flag)) retired.push(flag);
  }
  return {
    newlyStable: newlyStable.sort(),
    graduated: graduated.sort(),
    demoted: demoted.sort(),
    retired: retired.sort(),
  };
}

function parseArgs(argv) {
  const args = { before: null, after: null, out: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--before") args.before = argv[++i];
    else if (arg.startsWith("--before=")) args.before = arg.slice("--before=".length);
    else if (arg === "--after") args.after = argv[++i];
    else if (arg.startsWith("--after=")) args.after = arg.slice("--after=".length);
    else if (arg === "--out") args.out = argv[++i];
    else if (arg.startsWith("--out=")) args.out = arg.slice("--out=".length);
    else fail(`unknown argument: ${arg}`);
  }
  if (!args.before || !args.after) fail("--before <path> and --after <path> are required");
  return args;
}

function main(argv) {
  const args = parseArgs(argv);
  const diff = diffCompatSurface(
    parseFlagLists(readFileSync(args.before, "utf8"), args.before),
    parseFlagLists(readFileSync(args.after, "utf8"), args.after),
  );
  const text = `${JSON.stringify(diff, null, 2)}\n`;
  if (args.out) writeFileSync(args.out, text);
  else process.stdout.write(text);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`render-workerd-compat-diff: ${error.message}`);
    process.exit(1);
  }
}
