import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { promisify } from "node:util";

const execFileP = promisify(execFile);
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../release/generate-third-party-notices.py", import.meta.url));

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "of-third-party-notices-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fakeCargoAbout(t, body = "") {
  const path = join(tempDir(t), "cargo-about");
  writeFileSync(
    path,
    `#!/bin/sh
set -eu
out=""
manifest=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --manifest-path) manifest="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] || { echo "missing -o" >&2; exit 2; }
case "$manifest" in
  *of-bundler*) printf 'BUNDLER RUST NOTICES\\n' > "$out" ;;
  *) printf 'ROOT RUST NOTICES\\n' > "$out" ;;
esac
${body}
`,
  );
  chmodSync(path, 0o755);
  return path;
}

async function generate(args) {
  return execFileP("python3", [SCRIPT, ...args], { cwd: ROOT });
}

test("generator stitches cargo-about output with vendored license and notice texts", async (t) => {
  const dir = tempDir(t);
  const fake = fakeCargoAbout(t);
  const output = join(dir, "THIRD_PARTY_NOTICES");
  const { stdout } = await generate(["--cargo-about", fake, "--output", output]);
  assert.match(stdout, /wrote third-party notices/);

  const text = readFileSync(output, "utf8");
  for (const required of [
    "THIRD_PARTY_NOTICES",
    "Root Rust workspace",
    "ROOT RUST NOTICES",
    "of-bundler Rust workspace",
    "BUNDLER RUST NOTICES",
    "third_party/resvg/LICENSE",
    "third_party/jsquash/LICENSE",
    "third_party/open-compute/LICENSE",
    "third_party/kitesurf/LICENSE",
    "third_party/kitesurf/NOTICE",
    "third_party/kitesurf/licenses/MPL-2.0-PSL.txt",
    "third_party/kitesurf/licenses/OFL-1.1-Noto-SC.txt",
    "third_party/workerd/LICENSE",
    "third_party/workerd/NOTICE",
    "of-bundler/vendor/pkgs/unenv/LICENSE",
    "of-bundler/vendor/pkgs/pathe/LICENSE",
    "of-bundler/vendor/pkgs/@cloudflare/unenv-preset/LICENSE",
    "facade/kitesurf-public/fonts/OFL.txt",
    "Apache License",
    "Mozilla Public License Version 2.0",
    "SIL Open Font License",
  ]) {
    assert.ok(text.includes(required), `generated notices are missing ${required}`);
  }

  const second = join(dir, "THIRD_PARTY_NOTICES.again");
  await generate(["--cargo-about", fake, "--output", second]);
  assert.deepEqual(readFileSync(output), readFileSync(second), "generated notices must be deterministic");

  const check = await generate(["--cargo-about", fake, "--output", output, "--check"]);
  assert.match(check.stdout, /third-party notices check ok/);
  writeFileSync(output, `${text}stale\n`);
  await assert.rejects(
    generate(["--cargo-about", fake, "--output", output, "--check"]),
    /out of date/,
  );
  await assert.rejects(
    generate(["--cargo-about", fake, "--output", join(dir, "missing"), "--check"]),
    /missing third-party notices file/,
  );
});

test("generator fails closed when cargo-about fails", async (t) => {
  const dir = tempDir(t);
  const fake = fakeCargoAbout(t, "exit 7");
  await assert.rejects(
    generate(["--cargo-about", fake, "--output", join(dir, "THIRD_PARTY_NOTICES")]),
    /cargo-about failed/,
  );
});

test("repository ships the generated aggregated notice and Dockerfiles install it", () => {
  const root = readFileSync(join(ROOT, "THIRD_PARTY_NOTICES"), "utf8");
  for (const required of [
    "Root Rust workspace",
    "of-bundler Rust workspace",
    "third_party/resvg/LICENSE",
    "third_party/workerd/NOTICE",
    "third_party/kitesurf/NOTICE",
    "third_party/kitesurf/licenses/MPL-2.0-PSL.txt",
    "of-bundler/vendor/pkgs/@cloudflare/unenv-preset/LICENSE",
    "facade/kitesurf-public/fonts/OFL.txt",
  ]) {
    assert.ok(root.includes(required), `root THIRD_PARTY_NOTICES is missing ${required}`);
  }
  assert.ok(root.includes("Mozilla Public License Version 2.0"), "MPL-2.0 text missing");
  assert.ok(root.includes("Apache License"), "Apache-2.0 text missing");
  assert.ok(root.includes("SIL Open Font License"), "OFL text missing");

  for (const file of [
    "Dockerfile.cell-controller",
    "Dockerfile.cells",
    "Dockerfile.container-agent",
    "Dockerfile.container-runtime",
    "Dockerfile.of-host",
    "Dockerfile.of-local",
    "Dockerfile.of-provider",
    "Dockerfile.of-sql",
  ]) {
    const dockerfile = readFileSync(join(ROOT, "deploy/docker", file), "utf8");
    assert.match(
      dockerfile,
      /COPY THIRD_PARTY_NOTICES \/usr\/share\/doc\/openflare\/THIRD_PARTY_NOTICES/,
      `${file} must copy THIRD_PARTY_NOTICES into the image`,
    );
    assert.ok(
      dockerfile.includes("test -s /usr/share/doc/openflare/THIRD_PARTY_NOTICES"),
      `${file} must fail the build when notices are missing`,
    );
  }
});

test("vendored license metadata is complete and matches the notices", () => {
  const kitesurfNotice = readFileSync(join(ROOT, "third_party/kitesurf/NOTICE"), "utf8");
  assert.doesNotMatch(kitesurfNotice, /vendor\/wasm-memprof/);
  assert.doesNotMatch(kitesurfNotice, /generated Rust notices/);
  assert.doesNotMatch(kitesurfNotice, /packages\/engine\/public\/fonts/);
  for (const match of kitesurfNotice.matchAll(/licenses\/([A-Za-z0-9_.-]+)/g)) {
    const name = match[1].replace(/\.$/, "");
    const rel = `third_party/kitesurf/licenses/${name}`;
    assert.ok(readFileSync(join(ROOT, rel)).length > 0, `missing kitesurf license ${rel}`);
  }

  for (const file of ["third_party/resvg/index.js", "facade/dist/third_party/resvg/index.js"]) {
    const header = readFileSync(join(ROOT, file), "utf8").split("\n", 10).join("\n");
    assert.match(header, /Mozilla\s+Public/);
    assert.match(header, /SPDX-License-Identifier: MPL-2\.0/);
    assert.match(header, /mozilla\.org\/MPL\/2\.0/);
  }

  const unenvPreset = readFileSync(
    join(ROOT, "of-bundler/vendor/pkgs/@cloudflare/unenv-preset/LICENSE"),
    "utf8",
  );
  assert.match(unenvPreset, /MIT License/);
  assert.match(unenvPreset, /Apache License/);

  for (const crate of ["of-bundler", "xtask"]) {
    const manifest = readFileSync(join(ROOT, crate, "Cargo.toml"), "utf8");
    assert.match(manifest, /^license = "MIT"$/m, `${crate}/Cargo.toml must declare its license`);
  }

  const update = readFileSync(join(ROOT, "of-bundler/vendor/update.sh"), "utf8");
  assert.match(update, /for f in LICENSE LICENSE\.md LICENSE-MIT LICENSE-APACHE/);
  assert.match(update, /unenv-preset-LICENSE/);
  assert.match(update, /if \[\[ ! -f "\$out\/@cloudflare\/unenv-preset\/LICENSE"/);
});

function jobBlock(source, name) {
  const start = source.search(new RegExp(`^  ${name}:[ \\t]*$`, "m"));
  assert.notEqual(start, -1, `missing ${name} job`);
  const rest = source.slice(start + 1);
  const next = rest.search(/^  [A-Za-z0-9_-]+:[ \t]*$/m);
  return next === -1 ? source.slice(start) : source.slice(start, start + 1 + next);
}

function jobRunScript(job) {
  const marker = "\n        run: |\n";
  const start = job.indexOf(marker);
  assert.notEqual(start, -1, "job has no run block");
  const lines = [];
  for (const line of job.slice(start + marker.length).split("\n")) {
    if (!line.startsWith("          ")) break;
    lines.push(line.slice(10));
  }
  return lines.join("\n");
}

function runChangesFilter(t, { event = "pull_request", files = null }) {
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  const script = jobRunScript(jobBlock(ci, "changes"));
  const dir = tempDir(t);
  const output = join(dir, "github-output");
  const changed = join(dir, "changed-files");
  writeFileSync(output, "");
  writeFileSync(changed, files === null ? "" : `${files.join("\n")}\n`);
  const gh = join(dir, "gh");
  writeFileSync(
    gh,
    `#!/bin/sh
if [ "\${FAKE_GH_FAIL:-}" = "1" ]; then
  echo "unexpected gh invocation" >&2
  exit 99
fi
cat "$FAKE_CHANGED_FILES"
`,
  );
  chmodSync(gh, 0o755);
  execFileSync("bash", ["-c", script], {
    env: {
      ...process.env,
      PATH: `${dir}:${process.env.PATH}`,
      GITHUB_OUTPUT: output,
      FAKE_CHANGED_FILES: changed,
      FAKE_GH_FAIL: event === "pull_request" ? "0" : "1",
      GH_TOKEN: "test",
      EVENT: event,
      REPO: "example/repo",
      PR: "1380",
    },
  });
  return Object.fromEntries(
    readFileSync(output, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const index = line.indexOf("=");
        return [line.slice(0, index), line.slice(index + 1)];
      }),
  );
}

test("PR CI runs the THIRD_PARTY_NOTICES check only for dependency inputs", (t) => {
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  assert.match(ci, /^      notices: \$\{\{ steps\.filter\.outputs\.notices \}\}$/m);

  for (const file of [
    "Cargo.lock",
    "Cargo.toml",
    "of-bundler/Cargo.lock",
    "of-bundler/Cargo.toml",
    "about.toml",
    "about.hbs",
    "deny.toml",
    "scripts/release/generate-third-party-notices.py",
    "third_party/kitesurf/NOTICE",
    "of-bundler/vendor/pkgs/unenv/LICENSE",
    "facade/kitesurf-public/fonts/OFL.txt",
  ]) {
    const result = runChangesFilter(t, { files: [file] });
    assert.equal(result.notices, "true", `${file} must trigger the notices check`);
  }

  for (const files of [
    ["src/lib.rs"],
    ["README.md"],
    ["docs/guide.md"],
    ["deploy/docker/Dockerfile.of-local"],
  ]) {
    const result = runChangesFilter(t, { files });
    assert.equal(result.notices, "false", `${files.join(", ")} must skip the notices check`);
  }

  // Both sides of a rename count: renaming a dependency input away still
  // changes the generator output.
  const renamed = runChangesFilter(t, {
    files: ["docs/Cargo.lock.md", "Cargo.lock"],
  });
  assert.equal(renamed.notices, "true");

  for (const event of ["push", "merge_group", "workflow_dispatch"]) {
    const result = runChangesFilter(t, { event });
    assert.deepEqual(result, { code: "true", notices: "true" });
  }
});

test("PR CI verifies THIRD_PARTY_NOTICES in the required dependency scan job", () => {
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  const scan = jobBlock(ci, "dependency-scan");
  assert.match(scan, /^    needs: changes$/m);
  assert.match(scan, /^    name: Rust dependency scan$/m, "the required check name must stay unchanged");
  assert.match(scan, /if: needs\.changes\.outputs\.notices == 'true'/);
  assert.match(scan, /tool: cargo-about@0\.9\.3/);
  assert.match(
    scan,
    /python3 scripts\/release\/generate-third-party-notices\.py --output THIRD_PARTY_NOTICES/,
  );
  assert.match(scan, /git diff --exit-code -- THIRD_PARTY_NOTICES/);
  assert.match(
    scan,
    /THIRD_PARTY_NOTICES is out of date; regenerate it with: python3 scripts\/release\/generate-third-party-notices\.py --output THIRD_PARTY_NOTICES/,
  );
  const check = scan.slice(scan.indexOf("Check THIRD_PARTY_NOTICES is up to date"));
  assert.match(check, /if: needs\.changes\.outputs\.notices == 'true'/);

  const release = readFileSync(join(ROOT, ".github/workflows/release.yml"), "utf8");
  const notices = jobBlock(release, "notices");
  assert.match(notices, /python3 scripts\/release\/generate-third-party-notices\.py --output THIRD_PARTY_NOTICES/);
  assert.match(notices, /git diff --exit-code -- THIRD_PARTY_NOTICES/);
});

test("release pipeline regenerates, packages and publishes THIRD_PARTY_NOTICES", () => {
  const workflow = readFileSync(join(ROOT, ".github/workflows/release.yml"), "utf8");
  assert.match(workflow, /cargo-about@0\.9\.3/);
  assert.match(workflow, /python3 scripts\/release\/generate-third-party-notices\.py --output THIRD_PARTY_NOTICES/);
  assert.match(workflow, /cp notices\/THIRD_PARTY_NOTICES "\$stage\/THIRD_PARTY_NOTICES"/);
  assert.match(workflow, /dist\/THIRD_PARTY_NOTICES\* dist\/manifest\.json\*/);
  const publishedCheck = readFileSync(join(ROOT, "scripts/release/check-published-release.py"), "utf8");
  assert.match(publishedCheck, /dist\.glob\("THIRD_PARTY_NOTICES\*"\)/);
  const notes = readFileSync(join(ROOT, "scripts/release/write-release-notes.py"), "utf8");
  assert.match(notes, /THIRD_PARTY_NOTICES/);
});
