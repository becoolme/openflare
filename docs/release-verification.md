# Verifying `of` release artifacts

New `of-v*` releases publish the CLI binaries, the per-platform runtime
packs, `THIRD_PARTY_NOTICES`, `manifest.json`, per-file sha256 checksums,
keyless sigstore bundles, SPDX SBOMs and GitHub build-provenance attestations.
The runtime packs and container images also carry `THIRD_PARTY_NOTICES`.

The sha256 files are transport and corruption checks. They do not authenticate
who produced an asset: anyone who can replace an asset can replace its checksum
file too. The sigstore bundles are the supply-chain evidence. They are produced
with keyless `cosign sign-blob` in `.github/workflows/release.yml`, and the
release workflow verifies every bundle before upload, then checks the published
asset digests and downloaded bundles again after upload.

## Verify a CLI binary before running it

Install `cosign` and download the asset, checksum and bundle for one explicit
release tag. Then verify both the checksum and the sigstore bundle before
installing or executing the binary:

```sh
tag=of-vX.Y.Z                    # choose the exact release tag
asset=of-linux-x64               # or of-linux-arm64, of-macos-x64, of-macos-arm64
base="https://github.com/becoolme/openflare/releases/download/$tag"

curl -fsSL "$base/$asset" -o "$asset"
curl -fsSL "$base/$asset.sha256" -o "$asset.sha256"
curl -fsSL "$base/$asset.sigstore.json" -o "$asset.sigstore.json"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$asset.sha256"
else
  shasum -a 256 -c "$asset.sha256"
fi

identity_re='^https://github\.com/becoolme/openflare/\.github/workflows/release\.yml@refs/(heads/main|tags/of-v[^/]+)$'
cosign verify-blob \
  --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp "$identity_re" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$asset"

install -m0755 "$asset" /usr/local/bin/of
```

Keep `tag`, `base` and `identity_re` set in the same shell when using the
shorter examples below.

The identity regexp is intentionally narrow: it accepts only this repository's
`release.yml` workflow when run on `refs/heads/main` (the supported manual
release dispatch) or on an `of-v*` tag ref. Do not widen it to `.*` or omit the
issuer check; doing so would accept a signature from an unrelated workflow or
OIDC issuer.

`scripts/install-of.sh` and `of upgrade` currently verify the downloaded
binary's sha256 and check that it executes. They do not run cosign for you, and
the installer script itself is only a convenience download protected by
transport security. If you require signature verification, use the manual flow
above instead of the automatic installer/upgrader.

## Verify runtime packs and the manifest

The same verification shape applies to every primary artifact. For example, on
linux-x64:

```sh
artifact=of-runtime-linux-x64.tar.gz
curl -fsSL "$base/$artifact" -o "$artifact"
curl -fsSL "$base/$artifact.sigstore.json" -o "$artifact.sigstore.json"
cosign verify-blob \
  --bundle "$artifact.sigstore.json" \
  --certificate-identity-regexp "$identity_re" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$artifact"
```

For `manifest.json`, download `manifest.json` and
`manifest.json.sigstore.json` and run the same command with
`artifact=manifest.json`. The manifest records the release tag, source commit
conformance evidence and primary-artifact sha256 digests. The same shape
verifies `THIRD_PARTY_NOTICES` and `THIRD_PARTY_NOTICES.sigstore.json`.

A verified CLI also authenticates its matching runtime pack transitively: the
pack sha256 is embedded when that CLI is built, and `of dev` checks the pack
against that digest before using it. Verify the pack explicitly when using it
outside that path.

## SBOMs and provenance

Each primary artifact has an SPDX JSON SBOM asset named
`<artifact>.spdx.json`; `sboms.manifest.txt` lists the complete set. SBOMs and
the inventory are also keyless-signed. For example:

```sh
sbom=of-linux-x64.spdx.json
curl -fsSL "$base/$sbom" -o "$sbom"
curl -fsSL "$base/$sbom.sigstore.json" -o "$sbom.sigstore.json"
cosign verify-blob \
  --bundle "$sbom.sigstore.json" \
  --certificate-identity-regexp "$identity_re" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$sbom"
```

The release workflow also creates GitHub build-provenance attestations for the
release assets. Install GitHub CLI 2.49.0 or newer, then after downloading an
asset verify that evidence with:

```sh
gh attestation verify "$asset" \
  --repo becoolme/openflare \
  --cert-identity-regex "$identity_re" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

A successful result means GitHub's attestation store has provenance for the
downloaded bytes produced by this repository's release workflow on an accepted
release ref. It complements, but does not replace, the cosign bundle
verification above.
