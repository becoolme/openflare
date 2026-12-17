import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

const execFileP = promisify(execFile);
const script = "scripts/release/check-changelog.py";

function entry(version, date = "2026-12-16", tag = `of-v${version}`) {
  return `## [${version}] - ${date}\n\n### Fixed\n\n- Example fix.\n\n[${version}]: https://github.com/becoolme/openflare/releases/tag/${tag}\n`;
}

function changelog(version = "0.1.22", options = {}) {
  const { unreleased = true, date = "2026-12-16", linkTag } = options;
  return [
    "# Changelog\n",
    unreleased ? "## [Unreleased]\n" : "",
    entry(version, date, linkTag),
  ].join("\n");
}

async function runCheck(tag, text) {
  const dir = mkdtempSync(join(tmpdir(), "of-release-changelog-"));
  try {
    const file = join(dir, "CHANGELOG.md");
    writeFileSync(file, text);
    return await execFileP("python3", [script, "--tag", tag, "--file", file]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function rejection(tag, text, pattern) {
  await assert.rejects(runCheck(tag, text), (error) => {
    assert.match(error.stderr, pattern);
    return true;
  });
}

test("accepts a current release entry behind an Unreleased heading", async () => {
  const { stdout } = await runCheck("of-v0.1.22", changelog());
  assert.match(stdout, /changelog check ok/);
});

test("the checked-in changelog passes for its newest release", async () => {
  const text = readFileSync("CHANGELOG.md", "utf8");
  const newest = text.match(/^## \[(\d+\.\d+\.\d+[^\]]*)\] - \d{4}-\d{2}-\d{2}\s*$/m)?.[1];
  assert.ok(newest, "CHANGELOG.md has no semver release heading");
  const { stdout } = await execFileP("python3", [
    script,
    "--tag",
    `of-v${newest}`,
    "--file",
    "CHANGELOG.md",
  ]);
  assert.match(stdout, /changelog check ok/);
});

test("rejects a stale newest release even when the target exists lower down", async () => {
  const text = ["# Changelog\n", entry("0.1.23"), entry("0.1.22")].join("\n");
  await rejection("of-v0.1.22", text, /newest changelog release is '0\.1\.23'/);
});

test("rejects a missing release heading", async () => {
  await rejection("of-v0.1.22", "# Changelog\n\n## [Unreleased]\n", /has no release heading/);
});

test("rejects a missing or invalid release date", async () => {
  const missingDate = "# Changelog\n\n## [0.1.22]\n\n[0.1.22]: https://github.com/becoolme/openflare/releases/tag/of-v0.1.22\n";
  await rejection("of-v0.1.22", missingDate, /has no ISO date/);
  await rejection("of-v0.1.22", changelog("0.1.22", { date: "2026-99-99" }), /invalid date/);
});

test("rejects a missing or wrong release link", async () => {
  const withoutLink = "# Changelog\n\n## [0.1.22] - 2026-12-16\n\n### Fixed\n\n- Example fix.\n";
  await rejection("of-v0.1.22", withoutLink, /has no link reference/);
  await rejection(
    "of-v0.1.22",
    changelog("0.1.22", { linkTag: "of-v0.1.21" }),
    /has no link reference/,
  );
});

test("rejects a non-UTF-8 changelog without a traceback", async () => {
  await assert.rejects(runCheck("of-v0.1.22", Buffer.from([0xff])), (error) => {
    assert.match(error.stderr, /not valid UTF-8/);
    assert.doesNotMatch(error.stderr, /Traceback/);
    return true;
  });
});

test("rejects malformed release tags", async () => {
  for (const tag of ["v0.1.22", "of-v", "../of-v0.1.22", "of-v0.1.22\nref"]) {
    await rejection(tag, changelog(), /invalid release tag/);
  }
});
