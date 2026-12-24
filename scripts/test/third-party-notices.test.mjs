import assert from "node:assert/strict";
import { execFile } from "node:child_process";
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
      /COPY --chown=0:0 THIRD_PARTY_NOTICES \/usr\/share\/doc\/openflare\/THIRD_PARTY_NOTICES/,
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
