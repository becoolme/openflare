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

// Every `run:` script body in the workflow (block scalars and one-liners).
function runBlocks() {
  const lines = workflow.split("\n");
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^(\s*)(?:- )?run:(.*)$/);
    if (!match) continue;
    const inline = match[2].trim();
    if (inline && !/^[|>][-+]?$/.test(inline)) {
      blocks.push(inline);
      continue;
    }
    const indent = match[1].length;
    const body = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      if (line.trim() !== "" && line.match(/^\s*/)[0].length <= indent) break;
      body.push(line);
    }
    blocks.push(body.join("\n"));
  }
  return blocks;
}

function stepIndex(name) {
  const index = workflow.indexOf(`- name: ${name}\n`);
  assert.notEqual(index, -1, `release workflow is missing the "${name}" step`);
  return index;
}

test("linux release legs keep the glibc-compatible Ubuntu baseline", () => {
  // The release binaries dynamically link glibc. Building either GNU/Linux
  // leg on Ubuntu 24.04 makes it fail to start on Debian 12 and Ubuntu
  // 22.04; both architectures have native 22.04 GitHub-hosted runners.
  assert.equal(linuxRunner("x86_64-unknown-linux-gnu"), "ubuntu-22.04");
  assert.equal(linuxRunner("aarch64-unknown-linux-gnu"), "ubuntu-22.04-arm");
});

test("release smoke tests programmatic and static configs with the installed artifact", () => {
  const smoke = workflow.match(
    /- name: Smoke test installed artifact\n        run: \|(?<body>[\s\S]*?)\n      - name: Checksums/,
  )?.groups?.body;
  assert.ok(smoke, "release workflow is missing the installed-artifact smoke step");
  for (const required of [
    "scripts/install-of.sh",
    "$smoke/release",
    "wrangler.config.ts",
    "wrangler.config.js",
    "wrangler.toml",
    "cloudflare.config.ts",
    "checkout-wrangler-loader.mjs",
    "checkout-cloudflare-loader.mjs",
    "of-bundler/target.artifact-smoke",
    "test ! -e scripts/load-wrangler-config.mjs",
    "test ! -e scripts/load-cloudflare-config.mjs",
    "test ! -e of-bundler/target",
    "unset OF_WRANGLER_CONFIG_LOADER OF_CF_CONFIG_LOADER OF_NODE_BIN",
    "upgrade \"$OF_RELEASE_TAG\" --force",
    "$smoke/upgrade-prefix/of",
    "Node.js >= 22.6",
    "install Node.js 24+",
    "failing-node-bin",
    "no-node-path",
    "OF_NODE_BIN",
  ]) {
    assert.ok(smoke.includes(required), `smoke step is missing ${required}`);
  }
  assert.match(smoke, /for ofbin in "\$smoke\/prefix\/of" "\$smoke\/upgrade-prefix\/of"/);
  for (const command of ["check", "build"]) {
    assert.ok(
      smoke.includes(`"$ofbin" ${command} --config-sandbox=node . >/dev/null`),
      `smoke step must ${command} the wrangler fixtures`,
    );
    assert.ok(
      smoke.includes(
        `"$ofbin" ${command} --env staging --config-sandbox=node . >"$smoke/cf-${command}.out"`,
      ),
      `smoke step must ${command} the cloudflare.config.ts fixture`,
    );
    assert.ok(
      smoke.includes(`grep -q "release-smoke-cf" "$smoke/cf-${command}.out"`),
      `smoke step must verify the cloudflare.config.ts ${command} output`,
    );
  }
  const staticControl = /PATH="\$smoke\/failing-node-bin:\$PATH" OF_NODE_BIN="\$smoke\/missing-node" \\\n\s+"\$smoke\/prefix\/of" (check|build) \./g;
  assert.equal(
    smoke.match(staticControl)?.length,
    2,
    "static-config control must keep the bad PATH/OF_NODE_BIN assignments on the check and build commands",
  );
  const smokeStart = workflow.indexOf("      - name: Smoke test installed artifact");
  assert.notEqual(smokeStart, -1, "release workflow is missing the installed-artifact smoke step");
  const beforeSmoke = workflow.slice(0, smokeStart);
  assert.match(beforeSmoke, /actions\/setup-node@[0-9a-f]{40} # v\d+\.\d+\.\d+/);
  assert.match(beforeSmoke, /node-version: "24\.22\.1"/);
});

test("release gates on a recent green conformance run before building", () => {
  const gate = jobBlock("conformance-gate");
  const build = jobBlock("build");
  const release = jobBlock("release");

  assert.match(workflow, /workflow_dispatch:[\s\S]*conformance_override_reason:/);
  assert.match(build, /\n    needs: \[release-inputs, conformance-gate, notices\]\n/);
  assert.match(release, /\n    needs: \[release-inputs, build, conformance-gate, notices\]\n/);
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
  assert.match(workflow, /printf 'manifest\.json\\nTHIRD_PARTY_NOTICES\\n' >> \/tmp\/release-artifacts/);
  assert.match(workflow, /expected 10 primary release artifacts/);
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
  const uploadStep = stepIndex("Upload release assets to a draft release");
  assert.ok(signStep !== -1 && attestStep !== -1);
  assert.ok(signStep < attestStep, "signatures must exist before provenance attestation");
  assert.ok(attestStep < uploadStep, "all supply-chain evidence must be created before upload");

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
  assert.match(workflow, /subject-path: \|\n            dist\/of-\*\n            dist\/THIRD_PARTY_NOTICES\*\n            dist\/manifest\.json\*\n            dist\/sboms\/\*/);
  assert.match(workflow, /gh release upload "\$tag"/);
  assert.match(workflow, /dist\/of-\* dist\/THIRD_PARTY_NOTICES\* dist\/manifest\.json\* dist\/sboms\/\*/);
  assert.match(workflow, /python3 scripts\/release\/write-release-notes\.py/);
  assert.match(workflow, /gh release edit "\$tag"/);
});

test("uploaded assets, downloaded bundles and provenance are verified after upload", () => {
  const uploadStep = stepIndex("Upload release assets to a draft release");
  const verifyStep = stepIndex("Verify the uploaded release assets");
  const publishStep = stepIndex("Publish the verified release");
  assert.ok(uploadStep < verifyStep && verifyStep < publishStep);
  const verification = workflow.slice(verifyStep, publishStep);
  // The tags endpoint does not return drafts; the release is fetched by id.
  assert.match(verification, /gh api "repos\/\$GITHUB_REPOSITORY\/releases\/\$RELEASE_ID"/);
  assert.doesNotMatch(verification, /releases\/tags\//);
  assert.match(verification, /python3 scripts\/release\/check-published-release\.py/);
  assert.match(verification, /select\(\.name \| endswith\("\.sigstore\.json"\)\)/);
  assert.match(verification, /-H 'Accept: application\/octet-stream'/);
  assert.match(verification, /releases\/assets\/\$asset_id/);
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
  assert.match(workflow, /needs: \[release-inputs, conformance-gate, notices\]/);
  assert.match(workflow, /needs: \[release-inputs, build, conformance-gate, notices\]/);
  assert.match(workflow, /OF_RELEASE_TAG: \$\{\{ needs\.release-inputs\.outputs\.tag \}\}/);
});

test("release validates the changelog before the build matrix starts", () => {
  const inputs = jobBlock("release-inputs");
  const checkout = inputs.indexOf("uses: actions/checkout@");
  const validation = inputs.indexOf("python3 scripts/release/check-changelog.py --tag");
  assert.notEqual(checkout, -1, "release-inputs must check out the release commit");
  assert.notEqual(validation, -1, "release-inputs must run the changelog check");
  assert.ok(checkout < validation, "the changelog check needs the checkout first");
  assert.match(inputs, /python3 scripts\/release\/check-changelog\.py --tag "\$tag"/);
  const inputsJob = workflow.indexOf("\n  release-inputs:\n");
  const buildJob = workflow.indexOf("\n  build:\n");
  assert.ok(inputsJob < buildJob, "release-inputs must finish before the build matrix");
});

test("releases are staged as drafts and published only after verification", () => {
  const uploadStep = stepIndex("Upload release assets to a draft release");
  const verifyStep = stepIndex("Verify the uploaded release assets");
  const publishStep = stepIndex("Publish the verified release");
  const staging = workflow.slice(uploadStep, verifyStep);
  const verification = workflow.slice(verifyStep, publishStep);
  const publish = workflow.slice(publishStep);

  // A new release is created as a draft so installers and `of upgrade` never
  // see it before every asset is uploaded and verified.
  assert.match(staging, /gh release create "\$tag" \\\n\s+--draft \\/);
  assert.match(staging, /echo "release_id=\$release_id" >> "\$GITHUB_OUTPUT"/);
  assert.match(staging, /echo "draft=\$release_draft" >> "\$GITHUB_OUTPUT"/);
  assert.match(staging, /expected exactly one release for \$tag/);
  // The release list lags a just-created draft: only an empty match is
  // retried, and the loop is bounded so a missing release still fails.
  assert.match(staging, /for attempt in 1 2 3 4 5 6 7 8 9 10; do/);
  assert.match(staging, /if \[ "\$match_count" != 0 \]; then\n\s+break\n\s+fi/);
  assert.ok(
    staging.indexOf('if [ "$match_count" != 0 ]') < staging.indexOf('if [ "$match_count" != 1 ]'),
    "the exactly-one check must run after the retry loop",
  );
  assert.doesNotMatch(staging, /--draft=false/);
  assert.doesNotMatch(verification, /--draft=false/);
  // `--draft=false` appears only in the final step, after the verify step
  // has run check-published-release.py.
  assert.equal((workflow.match(/--draft=false/g) ?? []).length, 1);
  assert.ok(
    workflow.indexOf("check-published-release.py") < workflow.indexOf("--draft=false"),
    "the release must be published only after the uploaded assets are verified",
  );
  assert.match(publish, /if \[ "\$RELEASE_DRAFT" = true \]; then\n\s+gh release edit "\$tag" --draft=false/);
  assert.match(publish, /RELEASE_ID: \$\{\{ steps\.stage\.outputs\.release_id \}\}/);
  assert.match(publish, /RELEASE_DRAFT: \$\{\{ steps\.stage\.outputs\.draft \}\}/);
  // Same "latest" semantics as `gh release create <tag> <assets>` on main.
  for (const block of runBlocks()) {
    assert.doesNotMatch(block, /--latest|make_latest/);
  }
  // The publish step must be unconditional on success, never always().
  assert.doesNotMatch(publish.split("\n      - name:")[0], /\n        if:/);
});

test("untrusted expressions reach run scripts only through env", () => {
  const blocks = runBlocks();
  assert.ok(blocks.length > 10, "expected to find the workflow run scripts");
  for (const block of blocks) {
    assert.ok(!block.includes("${{ inputs."), `run script interpolates a dispatch input:\n${block}`);
    assert.ok(!block.includes("${{ github.event."), `run script interpolates event data:\n${block}`);
    assert.ok(
      !block.includes("${{ needs.release-inputs.outputs.tag }}"),
      `run script interpolates the release tag:\n${block}`,
    );
    assert.ok(!block.includes("github.ref_name"), `run script interpolates the ref name:\n${block}`);
  }
  assert.match(
    workflow,
    /\n          TAG_INPUT: \$\{\{ startsWith\(github\.ref, 'refs\/tags\/'\) && github\.ref_name \|\| inputs\.release_tag \}\}\n/,
  );
  assert.match(workflow, /\n      RELEASE_TAG: \$\{\{ needs\.release-inputs\.outputs\.tag \}\}\n/);
  // Whole-string validation: [[ =~ ]] plus an explicit newline rejection,
  // never a line-based grep that a multi-line value could slip through.
  const inputs = jobBlock("release-inputs");
  assert.match(
    inputs,
    /if \[\[ "\$tag" == \*\$'\\n'\* \|\| ! "\$tag" =~ \^of-v\[A-Za-z0-9\]\[A-Za-z0-9\._-\]\*\$ \]\]; then/,
  );
  assert.doesNotMatch(workflow, /printf '%s' "\$tag" \| grep -Eq/);
});

test("release generates, ships and verifies aggregated third-party notices", () => {
  const notices = jobBlock("notices");
  assert.match(notices, /cargo-about@0\.9\.3/);
  assert.match(notices, /dtolnay\/rust-toolchain@[0-9a-f]{40} # stable/);
  assert.match(notices, /python3 scripts\/release\/generate-third-party-notices\.py --output THIRD_PARTY_NOTICES/);
  assert.match(notices, /git diff --exit-code -- THIRD_PARTY_NOTICES/);
  assert.match(notices, /name: third-party-notices/);

  const build = jobBlock("build");
  assert.match(build, /name: third-party-notices/);
  assert.match(build, /path: notices/);
  assert.match(build, /cp notices\/THIRD_PARTY_NOTICES "\$stage\/THIRD_PARTY_NOTICES"/);
  assert.match(build, /tar -C "\$stage" -czf "dist\/of-runtime-\$\{\{ matrix\.name \}\}\.tar\.gz" bin facade THIRD_PARTY_NOTICES/);

  const release = jobBlock("release");
  assert.match(release, /name: third-party-notices/);
  assert.match(release, /sha256sum THIRD_PARTY_NOTICES > THIRD_PARTY_NOTICES\.sha256/);
  assert.match(release, /thirdPartyNotices/);
  assert.match(release, /dist\/THIRD_PARTY_NOTICES\* dist\/manifest\.json\*/);
});
