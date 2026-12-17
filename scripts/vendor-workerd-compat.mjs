// vendor-workerd-compat.mjs -- install the workerd compatibility table for the pinned release.
//
// `of-config/compat/gen_compat_flags.py` is offline on purpose (RV-R83 provenance): it never
// downloads, so a stale snapshot fails `--check` instead of silently following upstream.
// `.github/workflows/pin-workerd.yml` fetches `src/workerd/io/compatibility-date.capnp` from
// `cloudflare/workerd` at the lock's `upstream.commit` and calls this script, which writes the
// vendored copy and pins its provenance in the generator:
//
//   curl -fsSL "https://raw.githubusercontent.com/cloudflare/workerd/<commit>/src/workerd/io/compatibility-date.capnp" -o capnp
//   node scripts/vendor-workerd-compat.mjs --lock deploy/docker/workerd.lock --capnp capnp
//   python3 of-config/compat/gen_compat_flags.py   # regenerates of-config/src/compat_flags.rs
//
// The generator then verifies the result itself: it recomputes the sha256 of the vendored file
// and asserts SOURCE_WORKERD_VERSION equals the lock's upstream version, so a half-done
// re-vendor fails `--check` rather than shipping a flag list from another release.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DEFAULT_LOCK = join(REPO_ROOT, "deploy", "docker", "workerd.lock");
const DEFAULT_CAPNP = join(REPO_ROOT, "of-config", "compat", "compatibility-date.capnp");
const DEFAULT_GENERATOR = join(REPO_ROOT, "of-config", "compat", "gen_compat_flags.py");

// Same shape the lock and the generator require: consumers parse it as a workerd version.
const WORKERD_VERSION_RE = /^1\.\d{8}\.\d+$/;
const COMMIT_RE = /^[0-9a-f]{7,40}$/;

function fail(message) {
  throw new Error(message);
}

/** The upstream release a fork pin is based on. Throws when the lock cannot name it. */
export function lockUpstream(lock) {
  const version = `${lock?.upstream?.version ?? ""}`.trim();
  const commit = `${lock?.upstream?.commit ?? ""}`.trim();
  if (!WORKERD_VERSION_RE.test(version)) {
    fail(
      `lock upstream.version is not a workerd release (1.YYYYMMDD.N): ${JSON.stringify(version)}`,
    );
  }
  if (!COMMIT_RE.test(commit)) {
    fail(`lock upstream.commit is not a commit SHA: ${JSON.stringify(commit)}`);
  }
  return { version, commit };
}

/**
 * Pin `version` and the capnp `sha256` in the generator source. Exactly one declaration of each
 * must exist: a second copy would be a half-edited file, and a missing one means the generator
 * changed shape and this script no longer knows how to re-vendor it.
 */
export function rewriteProvenance(source, { version, sha256 }) {
  if (!WORKERD_VERSION_RE.test(version)) fail(`not a workerd release version: ${version}`);
  if (!/^[0-9a-f]{64}$/.test(sha256)) fail(`not a sha256: ${sha256}`);
  const replaceOnce = (text, pattern, line, label) => {
    const matches = text.match(new RegExp(pattern, "gm")) ?? [];
    if (matches.length !== 1) {
      fail(`generator must declare ${label} exactly once, found ${matches.length}`);
    }
    return text.replace(new RegExp(pattern, "m"), line);
  };
  const withVersion = replaceOnce(
    source,
    '^SOURCE_WORKERD_VERSION = "[^"]*"$',
    `SOURCE_WORKERD_VERSION = "${version}"`,
    "SOURCE_WORKERD_VERSION",
  );
  return replaceOnce(
    withVersion,
    '^SOURCE_CAPNP_SHA256 = "[^"]*"$',
    `SOURCE_CAPNP_SHA256 = "${sha256}"`,
    "SOURCE_CAPNP_SHA256",
  );
}

/**
 * Reject a download that is not the compat table (an HTML error page, a truncated body, or the
 * wrong file). The generator has stricter parse assertions; failing here names the fetch.
 */
export function assertCompatTable(bytes, label) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail(`${label} is not UTF-8; refusing to vendor it`);
  }
  if (text.includes("\u0000")) fail(`${label} contains NUL bytes; refusing to vendor it`);
  if (!text.includes('$compatEnableFlag("')) {
    fail(`${label} does not look like workerd's compatibility-date.capnp (no $compatEnableFlag)`);
  }
  if (!/struct CompatibilityFlags\b/.test(text)) {
    fail(`${label} does not look like workerd's compatibility-date.capnp (no CompatibilityFlags)`);
  }
  return text;
}

/**
 * Vendor `capnpPath` into `capnpOut` and pin it in `generatorPath`.
 * Returns the upstream version, commit and the vendored sha256.
 */
export function vendorCompat({
  capnpPath,
  lockPath = DEFAULT_LOCK,
  capnpOut = DEFAULT_CAPNP,
  generatorPath = DEFAULT_GENERATOR,
} = {}) {
  if (!capnpPath) fail("--capnp <path> is required");
  const { version, commit } = lockUpstream(JSON.parse(readFileSync(lockPath, "utf8")));
  const bytes = readFileSync(capnpPath);
  assertCompatTable(bytes, capnpPath);
  const sha256 = createHash("sha256").update(bytes).digest("hex");

  const generator = readFileSync(generatorPath, "utf8");
  const updated = rewriteProvenance(generator, { version, sha256 });
  writeFileSync(capnpOut, bytes);
  writeFileSync(generatorPath, updated);
  return { version, commit, sha256 };
}

function parseArgs(argv) {
  const args = { lock: DEFAULT_LOCK, capnp: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--lock") args.lock = argv[++i];
    else if (arg.startsWith("--lock=")) args.lock = arg.slice("--lock=".length);
    else if (arg === "--capnp") args.capnp = argv[++i];
    else if (arg.startsWith("--capnp=")) args.capnp = arg.slice("--capnp=".length);
    else fail(`unknown argument: ${arg}`);
  }
  if (!args.capnp) fail("--capnp <path> is required");
  return args;
}

function main(argv) {
  const args = parseArgs(argv);
  const { version, commit, sha256 } = vendorCompat({ capnpPath: args.capnp, lockPath: args.lock });
  console.log(
    `vendored compatibility-date.capnp for workerd ${version} at ${commit.slice(0, 12)} ` +
      `(sha256 ${sha256}); run python3 of-config/compat/gen_compat_flags.py to regenerate`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`vendor-workerd-compat: ${error.message}`);
    process.exit(1);
  }
}
