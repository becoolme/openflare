import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const workflow = readFileSync(new URL("../../.github/workflows/release.yml", import.meta.url), "utf8");
const cosignPin = readFileSync(new URL("../release/cosign-pin.env", import.meta.url), "utf8");
const syftPin = readFileSync(new URL("../release/syft-pin.env", import.meta.url), "utf8");
const installCosign = readFileSync(new URL("../release/install-cosign.sh", import.meta.url), "utf8");
const installSyft = readFileSync(new URL("../release/install-syft.sh", import.meta.url), "utf8");
const releaseNotes = readFileSync(new URL("../release/write-release-notes.py", import.meta.url), "utf8");

function linuxRunner(target) {
  const pattern = new RegExp(`\\{ os: ([^,]+), target: ${target}, name: linux-[^ }]+ \\}`);
  const match = workflow.match(pattern);
  assert.ok(match, `release matrix is missing the ${target} linux leg`);
  return match[1];
}

function pinValue(source, key) {
  const match = source.match(new RegExp(`^${key}='([^']+)'$`, "m"));
  assert.ok(match, `${key} is missing from the supply-chain pin`);
  return match[1];
}

function jobBlock(name) {
  const marker = `  ${name}:\n`;
  const start = workflow.indexOf(`\n${marker}`);
  assert.notEqual(start, -1, `release workflow is missing the ${name} job`);
  const bodyStart = start + 1;
  const afterMarker = bodyStart + marker.length;
  const next = workflow.slice(afterMarker).search(/\n  [a-zA-Z0-9_-]+:\n/);
  return next === -1 ? workflow.slice(bodyStart) : workflow.slice(bodyStart, afterMarker + next);
}

test("linux release legs keep the glibc-compatible Ubuntu baseline", () => {
  // The release binaries dynamically link glibc. Building either GNU/Linux
  // leg on Ubuntu 24.04 makes it fail to start on Debian 12 and Ubuntu
  // 22.04; both architectures have native 22.04 GitHub-hosted runners.
  assert.equal(linuxRunner("x86_64-unknown-linux-gnu"), "ubuntu-22.04");
  assert.equal(linuxRunner("aarch64-unknown-linux-gnu"), "ubuntu-22.04-arm");
});

test("release gates on a recent green conformance run before building", () => {
  const gate = jobBlock("conformance-gate");
  const build = jobBlock("build");
  const release = jobBlock("release");

  assert.match(workflow, /workflow_dispatch:[\s\S]*conformance_override_reason:/);
  assert.match(build, /\n    needs: \[release-inputs, conformance-gate\]\n/);
  assert.match(release, /\n    needs: \[release-inputs, build, conformance-gate\]\n/);
  assert.match(gate, /\n      contents: read\n/);
  assert.match(gate, /\n      actions: read\n/);
  assert.match(gate, /node scripts\/check-conformance-gate\.mjs/);
  assert.match(gate, /--workflow conformance\.yml/);
  assert.match(gate, /CONFORMANCE_MAX_AGE_DAYS: "14"/);
  assert.match(
    gate,
    /CONFORMANCE_OVERRIDE_REASON: \$\{\{ inputs\.conformance_override_reason \}\}/,
  );
  const runScript = gate.slice(gate.indexOf("        run: |"));
  assert.ok(
    !runScript.includes("${{ inputs."),
    "workflow_dispatch inputs must reach the gate through env, never shell interpolation",
  );
  for (const output of [
    "status",
    "run_url",
    "run_id",
    "run_sha",
    "run_branch",
    "run_completed_at",
    "override_reason",
  ]) {
    assert.match(gate, new RegExp(`\\n      ${output}: \\$\\{\\{ steps\\.gate\\.outputs\\.${output} \\}\\}`));
  }
});

test("release manifest and notes cite the conformance gate result", () => {
  const release = jobBlock("release");
  assert.match(
    release,
    /CONFORMANCE_STATUS: \$\{\{ needs\.conformance-gate\.outputs\.status \}\}/,
  );
  assert.match(
    release,
    /CONFORMANCE_RUN_URL: \$\{\{ needs\.conformance-gate\.outputs\.run_url \}\}/,
  );
  assert.match(
    release,
    /CONFORMANCE_OVERRIDE_REASON: \$\{\{ needs\.conformance-gate\.outputs\.override_reason \}\}/,
  );
  assert.match(release, /conformance,/);
  assert.match(releaseNotes, /Conformance: green run/);
  assert.match(releaseNotes, /Conformance: recent green default-branch run/);
  assert.match(releaseNotes, /Conformance gate: OVERRIDDEN/);
});

test("release permissions are read-only by default and signing is scoped to the release job", () => {
  assert.match(workflow, /^permissions:\n  contents: read\n/m);
  const releaseJob = workflow.slice(workflow.indexOf("\n  release:\n"));
  for (const permission of ["contents: write", "id-token: write", "attestations: write"]) {
    assert.match(releaseJob, new RegExp(`^      ${permission.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m"));
  }
});

test("primary artifact inventory exactly matches the release matrix", () => {
  const names = [...workflow.matchAll(/name: (linux-x64|linux-arm64|macos-x64|macos-arm64) \}/g)].map(
    (match) => match[1],
  );
  assert.deepEqual(names.sort(), ["linux-arm64", "linux-x64", "macos-arm64", "macos-x64"]);
  for (const name of names) {
    assert.match(workflow, new RegExp(`^            of-${name} \\\\$`, "m"), `missing of-${name} inventory entry`);
    assert.match(
      workflow,
      new RegExp(`^            of-runtime-${name}\\.tar\\.gz \\\\$`, "m"),
      `missing of-runtime-${name}.tar.gz inventory entry`,
    );
  }
  assert.match(workflow, /printf 'manifest\.json\\n' >> \/tmp\/release-artifacts/);
  assert.match(workflow, /expected 9 primary release artifacts/);
});

test("supply-chain tools are pinned by strict version and sha256", () => {
  for (const [source, prefix] of [
    [cosignPin, "OPENFLARE_COSIGN"],
    [syftPin, "OPENFLARE_SYFT"],
  ]) {
    assert.match(pinValue(source, `${prefix}_VERSION`), /^v\d+\.\d+\.\d+$/);
    for (const arch of ["AMD64", "ARM64"]) {
      assert.match(pinValue(source, `${prefix}_LINUX_${arch}_SHA256`), /^[0-9a-f]{64}$/);
    }
  }
  for (const script of [installCosign, installSyft]) {
    assert.match(script, /sha256 mismatch/);
    assert.match(script, /exceeded the .*byte bound/);
    assert.match(script, /reports an unexpected version/);
  }
  assert.match(workflow, /bash scripts\/release\/install-cosign\.sh \/tmp\/cosign/);
  assert.match(workflow, /bash scripts\/release\/install-syft\.sh \/tmp\/syft/);
});

test("release generates an SPDX SBOM for every primary artifact", () => {
  assert.match(workflow, /\/tmp\/syft scan "file:dist\/\$artifact"/);
  assert.match(workflow, /--source-name "\$artifact"/);
  assert.match(workflow, /--source-version "\$tag"/);
  assert.match(workflow, /spdx-json=dist\/sboms\/\$artifact\.spdx\.json/);
  assert.match(workflow, /done < \/tmp\/release-artifacts/);
  assert.match(workflow, /sboms\.manifest\.txt/);
});

test("every primary artifact and SBOM is keyless-signed and verified before publication", () => {
  const signStep = workflow.indexOf("- name: Keyless-sign and verify the release artifacts");
  const attestStep = workflow.indexOf("- name: Attest release artifact provenance");
  const publishStep = workflow.indexOf("- name: Publish release");
  assert.ok(signStep !== -1 && attestStep !== -1 && publishStep !== -1);
  assert.ok(signStep < attestStep, "signatures must exist before provenance attestation");
  assert.ok(attestStep < publishStep, "all supply-chain evidence must be created before publication");

  const signing = workflow.slice(signStep, attestStep);
  assert.match(signing, /cosign sign-blob --yes/);
  assert.match(signing, /cosign verify-blob/);
  assert.match(signing, /--certificate-identity-regexp "\$certificate_identity_regexp"/);
  assert.match(signing, /--certificate-oidc-issuer https:\/\/token\.actions\.githubusercontent\.com/);
  assert.match(signing, /refs\/\(heads\/main\|tags\/of-v\[\^\/\]\+\)/);
  assert.equal((signing.match(/sign-blob --yes/g) ?? []).length, 2, "primary and SBOM signing loops must both sign");
  assert.equal((signing.match(/verify-blob/g) ?? []).length, 2, "primary and SBOM verification loops must both verify");
});

test("release publishes sigstore bundles, SBOMs and provenance evidence", () => {
  assert.match(
    workflow,
    /uses: actions\/attest-build-provenance@[0-9a-f]{40} # v\d+\.\d+\.\d+/,
  );
  assert.match(workflow, /subject-path: \|\n            dist\/of-\*\n            dist\/manifest\.json\*\n            dist\/sboms\/\*/);
  assert.match(workflow, /gh release upload "\$tag"/);
  assert.match(workflow, /dist\/of-\* dist\/manifest\.json\* dist\/sboms\/\*/);
  assert.match(workflow, /python3 scripts\/release\/write-release-notes\.py/);
  assert.match(workflow, /gh release edit "\$tag"/);
});

test("published assets, downloaded bundles and provenance are verified after upload", () => {
  const publishStep = workflow.indexOf("- name: Publish release");
  const verifyStep = workflow.indexOf("- name: Verify the published release assets");
  assert.ok(publishStep !== -1 && verifyStep !== -1 && publishStep < verifyStep);
  const verification = workflow.slice(verifyStep);
  assert.match(verification, /python3 scripts\/release\/check-published-release\.py/);
  assert.match(verification, /gh release download "\$tag"/);
  assert.match(verification, /--pattern '\*\.sigstore\.json'/);
  assert.match(verification, /verify_published_bundle "dist\/\$artifact"/);
  assert.match(verification, /verify_published_bundle "dist\/sboms\/\$sbom"/);
  assert.match(verification, /verify_published_bundle dist\/sboms\/sboms\.manifest\.txt/);
  assert.match(verification, /gh attestation verify "\$artifact"/);
  assert.match(verification, /--cert-identity-regex "\$certificate_identity_regexp"/);
  assert.match(verification, /--cert-oidc-issuer https:\/\/token\.actions\.githubusercontent\.com/);
});

test("release validates the tag and binds it to the built commit before upload", () => {
  assert.match(workflow, /invalid release tag: \$tag/);
  assert.match(workflow, /tagged_sha=\$\(gh api "repos\/\$GITHUB_REPOSITORY\/commits\/\$tag" --jq '\.sha'\)/);
  assert.match(workflow, /not this build commit \$GITHUB_SHA/);
});

test("release artifact checksums are verified before signing", () => {
  const inventoryStep = workflow.indexOf("- name: Inventory the primary release artifacts");
  const signStep = workflow.indexOf("- name: Keyless-sign and verify the release artifacts");
  assert.ok(inventoryStep !== -1 && signStep !== -1 && inventoryStep < signStep);
  const inventory = workflow.slice(inventoryStep, signStep);
  assert.match(inventory, /sha256sum -c "\$artifact\.sha256"/);
  assert.match(inventory, /missing checksum for \$artifact/);
  assert.match(inventory, /checksum mismatch for \$artifact/);
});

test("GitHub existence checks fail closed on lookup errors", () => {
  assert.equal((workflow.match(/unable to check whether tag \$tag exists/g) ?? []).length, 2);
  assert.match(workflow, /grep -q 'HTTP 404'/);
  assert.match(workflow, /unable to check whether release \$tag exists/);
  assert.match(workflow, /grep -Eq 'HTTP 404\|release not found'/);
});

test("release coordinates are validated before the build matrix starts", () => {
  const inputsJob = workflow.indexOf("\n  release-inputs:\n");
  const buildJob = workflow.indexOf("\n  build:\n");
  assert.ok(inputsJob !== -1 && buildJob !== -1 && inputsJob < buildJob);
  assert.match(workflow, /workflow_dispatch\/refs\/heads\/main/);
  assert.match(workflow, /push\/refs\/tags\/\$tag/);
  assert.match(workflow, /needs: \[release-inputs, conformance-gate\]/);
  assert.match(workflow, /needs: \[release-inputs, build, conformance-gate\]/);
  assert.match(workflow, /OF_RELEASE_TAG: \$\{\{ needs\.release-inputs\.outputs\.tag \}\}/);
});
