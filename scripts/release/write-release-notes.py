#!/usr/bin/env python3
"""Write the release notes for an `of-v*` CLI release to stdout.

Required environment: TAG, GITHUB_SHA, GITHUB_REPOSITORY,
CERTIFICATE_IDENTITY_REGEXP and the conformance gate output selected by
CONFORMANCE_STATUS. Keeping this as a script instead of embedding a large
here-doc in the workflow makes the release text testable.
"""

import os
import re
import sys

tag = os.environ.get("TAG", "")
sha = os.environ.get("GITHUB_SHA", "")
repo = os.environ.get("GITHUB_REPOSITORY", "")
identity_re = os.environ.get("CERTIFICATE_IDENTITY_REGEXP", "")

if not re.fullmatch(r"of-v[A-Za-z0-9][A-Za-z0-9._-]*", tag):
    sys.exit(f"invalid release tag: {tag}")
if not re.fullmatch(r"[0-9a-f]{40}", sha):
    sys.exit(f"invalid release commit: {sha}")
if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
    sys.exit(f"invalid repository: {repo}")
if not identity_re:
    sys.exit("missing CERTIFICATE_IDENTITY_REGEXP")

status = os.environ.get("CONFORMANCE_STATUS", "")
run_url = os.environ.get("CONFORMANCE_RUN_URL", "")
run_sha = os.environ.get("CONFORMANCE_RUN_SHA", "")
run_completed_at = os.environ.get("CONFORMANCE_RUN_COMPLETED_AT", "")
override_reason = os.environ.get("CONFORMANCE_OVERRIDE_REASON", "")
if status == "exact":
    if not run_url or not run_sha or not run_completed_at:
        sys.exit("exact conformance status is missing run details")
    conformance = (
        f"Conformance: green run {run_url} for this commit "
        f"({run_sha}, completed {run_completed_at})."
    )
elif status == "recent":
    if not run_url or not run_sha or not run_completed_at:
        sys.exit("recent conformance status is missing run details")
    conformance = (
        f"Conformance: recent green default-branch run {run_url} "
        f"({run_sha}, completed {run_completed_at})."
    )
elif status == "override":
    if not override_reason:
        sys.exit("override conformance status is missing its reason")
    conformance = (
        "Conformance gate: OVERRIDDEN. Reason: "
        f"{override_reason}. No recent green run was cited."
    )
else:
    sys.exit(f"unexpected conformance gate status: {status}")

print(
    f"""of CLI build from {sha}. {conformance}

Convenience install: `curl -fsSL https://raw.githubusercontent.com/becoolme/openflare/main/scripts/install-of.sh | sh` (or `of upgrade`). This path authenticates neither the installer script nor the downloaded binary with cosign; it verifies only the per-file sha256 and runs the downloaded binary. A sha256 detects corruption or an asset mismatch, but it is not a supply-chain signature. When release authenticity matters, skip the convenience installer/upgrader and use the manual cosign verification below before executing anything downloaded.

Assets:

- `of-linux-x64`, `of-linux-arm64`, `of-macos-x64`, `of-macos-arm64` - CLI binaries.
- `of-runtime-<platform>.tar.gz` - runtime packs fetched automatically by `of dev`.
- `THIRD_PARTY_NOTICES` - aggregated third-party license texts and notices for the binaries, runtime packs and images.
- `manifest.json` - tag, commit, conformance evidence and primary-artifact sha256 digests.
- `*.sha256` - per-file transport/integrity checksums.
- `*.sigstore.json` - keyless cosign bundles for the CLI binaries, runtime packs, third-party notices, manifest, SBOM inventory and SPDX SBOMs.
- `<artifact>.spdx.json` - SPDX SBOM for every primary release artifact; `sboms.manifest.txt` lists the set.
- GitHub build-provenance attestations - after downloading an asset, verify with `gh attestation verify <asset> --repo {repo} --cert-identity-regex '{identity_re}' --cert-oidc-issuer https://token.actions.githubusercontent.com`.

Verify a CLI binary before installing or executing it:

```sh
tag={tag}
asset=of-linux-x64  # use the asset for your platform
base="https://github.com/{repo}/releases/download/$tag"
curl -fsSL "$base/$asset" -o "$asset"
curl -fsSL "$base/$asset.sha256" -o "$asset.sha256"
curl -fsSL "$base/$asset.sigstore.json" -o "$asset.sigstore.json"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$asset.sha256"
else
  shasum -a 256 -c "$asset.sha256"
fi
cosign verify-blob \\
  --bundle "$asset.sigstore.json" \\
  --certificate-identity-regexp '{identity_re}' \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  "$asset"
install -m0755 "$asset" /usr/local/bin/of
```

Use the same `cosign verify-blob` shape for `of-runtime-<platform>.tar.gz`, `manifest.json`, the SBOM inventory and each SBOM. The identity regexp accepts only this repository's `release.yml` workflow on `refs/heads/main` (manual dispatch) or an `of-v*` tag ref. See `docs/release-verification.md` in the source repository for the full verification guide.
""",
    end="",
)
