import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCRIPT = join(ROOT, "scripts/check-file-size.mjs");
const HOOK = join(ROOT, ".githooks", "pre-commit");
const THRESHOLD = 1500;

function runCheck(args, cwd = ROOT) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd,
    encoding: "utf8",
  });
}

function writeLines(path, count) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, "// line\n".repeat(count));
}

function writeBaseline(root, entries) {
  const path = join(root, "scripts", "file-size-baseline.json");
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(
    path,
    `${JSON.stringify(
      {
        schemaVersion: 1,
        purpose: "test fixture baseline; entries may only shrink",
        entries,
      },
      null,
      2,
    )}\n`,
  );
  return path;
}

function makeFixture() {
  const root = mkdtempSync(join(tmpdir(), "of-file-size-"));
  writeBaseline(root, []);
  return root;
}

function git(cwd, args) {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

function initRepo(root) {
  assert.equal(git(root, ["init", "-q"]).status, 0);
  assert.equal(git(root, ["config", "user.name", "Test User"]).status, 0);
  assert.equal(git(root, ["config", "user.email", "test@example.invalid"]).status, 0);
  assert.equal(git(root, ["config", "commit.gpgsign", "false"]).status, 0);
}

test("the repository passes the full-tree file-size budget", () => {
  const result = runCheck([]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /file-size budget ok/);
  const baseline = JSON.parse(
    readFileSync(join(ROOT, "scripts", "file-size-baseline.json"), "utf8"),
  );
  assert.equal(baseline.schemaVersion, 1);
  assert.match(baseline.purpose, /never add or grow/i);
  assert.ok(baseline.entries.length > 0);
  assert.deepEqual(
    baseline.entries.map((entry) => entry.file),
    baseline.entries.map((entry) => entry.file).sort(),
    "baseline entries must be in deterministic path order",
  );
});

test("new files may not exceed the threshold", () => {
  const root = makeFixture();
  try {
    writeLines(join(root, "src", "ok.rs"), THRESHOLD);
    let result = runCheck(["--root", root]);
    assert.equal(result.status, 0, result.stderr);

    writeLines(join(root, "src", "too_big.rs"), THRESHOLD + 1);
    result = runCheck(["--root", root]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /src\/too_big\.rs/);
    assert.match(result.stderr, /1501/);
    assert.match(result.stderr, /1500/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("baselined files may only shrink", () => {
  const root = makeFixture();
  try {
    writeBaseline(root, [{ file: "src/big.rs", lines: 1600 }]);
    writeLines(join(root, "src", "big.rs"), 1600);
    let result = runCheck(["--root", root]);
    assert.equal(result.status, 0, result.stderr);

    writeLines(join(root, "src", "big.rs"), 1601);
    result = runCheck(["--root", root]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /src\/big\.rs/);
    assert.match(result.stderr, /1601/);
    assert.match(result.stderr, /1600/);
    assert.match(result.stderr, /baseline entries may only shrink/i);

    writeLines(join(root, "src", "big.rs"), 1599);
    result = runCheck(["--root", root]);
    assert.equal(result.status, 0, result.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("--write regenerates entries and removes files below the threshold", () => {
  const root = makeFixture();
  try {
    writeLines(join(root, "src", "stays.rs"), 1601);
    writeLines(join(root, "src", "shrunk.rs"), 1499);
    writeLines(join(root, "src", "small.rs"), 10);
    writeBaseline(root, [
      { file: "src/shrunk.rs", lines: 1700 },
      { file: "src/removed.rs", lines: 2000 },
    ]);

    let result = runCheck(["--write", "--root", root]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /wrote 1 baseline entries/);
    let baseline = JSON.parse(
      readFileSync(join(root, "scripts", "file-size-baseline.json"), "utf8"),
    );
    assert.deepEqual(baseline.entries, [{ file: "src/stays.rs", lines: 1601 }]);
    assert.match(baseline.purpose, /Shrink-only/);

    result = runCheck(["--root", root]);
    assert.equal(result.status, 0, result.stderr);

    writeLines(join(root, "src", "stays.rs"), THRESHOLD);
    result = runCheck(["--write", "--root", root]);
    assert.equal(result.status, 0, result.stderr);
    baseline = JSON.parse(
      readFileSync(join(root, "scripts", "file-size-baseline.json"), "utf8"),
    );
    assert.deepEqual(baseline.entries, []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("build, generated and vendored trees are excluded explicitly", () => {
  const root = makeFixture();
  try {
    for (const rel of [
      "target/big.rs",
      "crate/target/big.rs",
      "node_modules/big.rs",
      "third_party/big.rs",
      "of-bundler/vendor/big.rs",
      "contract/generated/big.rs",
      "of-config/src/compat_flags.rs",
    ]) {
      writeLines(join(root, rel), 2000);
    }
    writeLines(join(root, "src", "owned.rs"), 10);
    const result = runCheck(["--root", root]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /checked 1 Rust file/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("--staged only checks staged Rust files from the index", () => {
  const root = makeFixture();
  try {
    initRepo(root);
    writeLines(join(root, "src", "small.rs"), 10);
    assert.equal(git(root, ["add", "."]).status, 0);
    assert.equal(git(root, ["commit", "-q", "-m", "base"]).status, 0);

    // An unrelated staged change and an unstaged oversized file do not run
    // the check against untouched or unstaged files.
    writeLines(join(root, "src", "untracked_big.rs"), THRESHOLD + 1);
    writeFileSync(join(root, "notes.txt"), "hello\n");
    assert.equal(git(root, ["add", "notes.txt"]).status, 0);
    let result = runCheck(["--staged", "--root", root]);
    assert.equal(result.status, 0, result.stderr);

    // Force-staged files under ignored build/dependency trees stay excluded.
    writeLines(join(root, "target", "ignored_big.rs"), THRESHOLD + 1);
    assert.equal(git(root, ["add", "-f", "target/ignored_big.rs"]).status, 0);
    result = runCheck(["--staged", "--root", root]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(git(root, ["reset", "-q", "HEAD", "target/ignored_big.rs"]).status, 0);
    rmSync(join(root, "target"), { recursive: true, force: true });

    // A new staged file over the threshold fails.
    writeLines(join(root, "src", "new_big.rs"), THRESHOLD + 1);
    assert.equal(git(root, ["add", "src/new_big.rs"]).status, 0);
    result = runCheck(["--staged", "--root", root]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /src\/new_big\.rs/);
    assert.equal(git(root, ["reset", "-q", "HEAD", "src/new_big.rs"]).status, 0);
    rmSync(join(root, "src", "new_big.rs"));

    // A baselined file grown in the index by one line fails, while unstaged
    // working-tree growth above the staged 1600 lines does not affect it.
    writeBaseline(root, [{ file: "src/big.rs", lines: 1600 }]);
    writeLines(join(root, "src", "big.rs"), 1600);
    assert.equal(git(root, ["add", "scripts/file-size-baseline.json", "src/big.rs"]).status, 0);
    assert.equal(git(root, ["commit", "-q", "-m", "baseline big"]).status, 0);
    writeLines(join(root, "src", "big.rs"), 1600 + 50);
    result = runCheck(["--staged", "--root", root]);
    assert.equal(result.status, 0, result.stderr);

    writeLines(join(root, "src", "big.rs"), 1601);
    assert.equal(git(root, ["add", "src/big.rs"]).status, 0);
    writeLines(join(root, "src", "big.rs"), 1700);
    result = runCheck(["--staged", "--root", root]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /src\/big\.rs/);
    assert.match(result.stderr, /1601/);
    assert.match(result.stderr, /1600/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the checked-in pre-commit hook enforces the budget on commits", () => {
  const root = makeFixture();
  try {
    initRepo(root);
    mkdirSync(join(root, "scripts"), { recursive: true });
    mkdirSync(join(root, ".githooks"), { recursive: true });
    copyFileSync(SCRIPT, join(root, "scripts", "check-file-size.mjs"));
    copyFileSync(HOOK, join(root, ".githooks", "pre-commit"));
    chmodSync(join(root, ".githooks", "pre-commit"), 0o755);
    assert.equal(git(root, ["config", "core.hooksPath", ".githooks"]).status, 0);

    writeLines(join(root, "src", "small.rs"), 10);
    assert.equal(git(root, ["add", "."]).status, 0);
    let result = git(root, ["commit", "-q", "-m", "base"]);
    assert.equal(result.status, 0, result.stderr);

    // A new 1,501-line file fails the pre-commit hook.
    writeLines(join(root, "src", "new_big.rs"), THRESHOLD + 1);
    assert.equal(git(root, ["add", "src/new_big.rs"]).status, 0);
    result = git(root, ["commit", "-q", "-m", "add big"]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /src\/new_big\.rs/);
    assert.equal(git(root, ["reset", "-q", "HEAD", "src/new_big.rs"]).status, 0);
    rmSync(join(root, "src", "new_big.rs"));

    // One line over a baselined count fails the pre-commit hook.
    writeBaseline(root, [{ file: "src/big.rs", lines: 1600 }]);
    writeLines(join(root, "src", "big.rs"), 1600);
    assert.equal(git(root, ["add", "scripts/file-size-baseline.json", "src/big.rs"]).status, 0);
    result = git(root, ["commit", "-q", "-m", "baseline big"]);
    assert.equal(result.status, 0, result.stderr);

    writeLines(join(root, "src", "big.rs"), 1601);
    assert.equal(git(root, ["add", "src/big.rs"]).status, 0);
    result = git(root, ["commit", "-q", "-m", "grow big"]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /baseline entries may only shrink/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the clippy job runs the full-tree check under its required name", () => {
  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  const start = ci.search(/^  clippy:[ \t]*$/m);
  assert.notEqual(start, -1, "missing clippy job");
  const rest = ci.slice(start + 1);
  const next = rest.search(/^  [A-Za-z0-9_-]+:[ \t]*$/m);
  const clippy = next === -1 ? ci.slice(start) : ci.slice(start, start + 1 + next);
  assert.match(clippy, /^\s+name: Unsafe blocks are documented$/m);
  assert.match(clippy, /node scripts\/check-file-size\.mjs/);
  assert.doesNotMatch(clippy, /check-file-size\.mjs\s+--write/);

  const contributing = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");
  assert.match(contributing, /git config core\.hooksPath \.githooks/);
});
