// load-wrangler-config.mjs -- evaluate a `wrangler.config.ts`/`.js` file and
// print the resulting wrangler-shaped config object as JSON.
//
//   node --experimental-strip-types scripts/load-wrangler-config.mjs <configPath>
//
// stdout (exit 0):
//   {"raw": <config object>}
//
// stderr (single-line JSON) + non-zero exit:
//   3  loading/evaluating the config failed (bad import, unsupported syntax,
//      non-object export)
//   64 invalid command line (never seen by of itself)
//
// The caller (`of-local/src/project_cfg.rs`) runs this as a restricted child
// process: fixed cwd, cleared environment allowlist, timeout, and a stdout
// cap — same discipline as load-cloudflare-config.mjs. This script never
// logs the config's values; error messages are truncated.
//
// TypeScript configs rely on Node's erasable-syntax type stripping
// (--experimental-strip-types, on by default in recent Node 22/23+): type
// annotations and `import type` are fine, enums/namespaces/parameter
// properties are not and fail closed here. Bare imports such as
// `defineConfig` from "wrangler" resolve from the project's own
// node_modules, exactly as they would for Wrangler itself.

import { writeSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const MAX_MESSAGE_CHARS = 500;

function writeOut(text) {
  writeSync(1, text);
}

function writeErr(text) {
  writeSync(2, text);
}

function truncate(message) {
  const text = String(message ?? "");
  return text.length > MAX_MESSAGE_CHARS ? text.slice(0, MAX_MESSAGE_CHARS) : text;
}

function fail(message) {
  writeErr(`${JSON.stringify({ error: "OF_CONFIG_LOADER_FAILED", message: truncate(message) })}\n`);
  process.exit(3);
}

const configPath = process.argv[2];
if (!configPath || process.argv.length > 3) {
  writeErr(`${JSON.stringify({ error: "OF_CONFIG_LOADER_FAILED", message: "usage: load-wrangler-config.mjs <configPath>" })}\n`);
  process.exit(64);
}

let loaded;
try {
  loaded = await import(pathToFileURL(resolve(configPath)).href);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

let config = loaded?.default;
try {
  if (typeof config === "function") {
    config = await config();
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

if (config === null || typeof config !== "object" || Array.isArray(config)) {
  fail("wrangler.config must default-export a config object (or a function returning one)");
}

writeOut(`${JSON.stringify({ raw: config })}\n`);
