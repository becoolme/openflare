#!/usr/bin/env python3
"""Check that release assets and digests exactly match local output files.

Usage: check-published-release.py <dist-dir> <release-json>

The release JSON is the GitHub API response for the release. The local asset
set mirrors the release upload globs: dist/of-*, dist/THIRD_PARTY_NOTICES*,
dist/manifest.json* and the flattened files in dist/sboms/.
"""

import hashlib
import json
import sys
from pathlib import Path

if len(sys.argv) != 3:
    sys.exit("usage: check-published-release.py <dist-dir> <release-json>")

dist = Path(sys.argv[1])
release_json = Path(sys.argv[2])
if not dist.is_dir():
    sys.exit(f"missing dist directory: {dist}")

local = {}
for path in (
    sorted(dist.glob("of-*"))
    + sorted(dist.glob("THIRD_PARTY_NOTICES*"))
    + sorted(dist.glob("manifest.json*"))
):
    if path.is_file():
        if path.name in local:
            sys.exit(f"duplicate flattened release asset name: {path.name}")
        local[path.name] = path
sboms = dist / "sboms"
if sboms.is_dir():
    for path in sorted(sboms.glob("*")):
        if path.is_file():
            if path.name in local:
                sys.exit(f"duplicate flattened release asset name: {path.name}")
            local[path.name] = path
if not local:
    sys.exit("no local release assets found")

try:
    release = json.loads(release_json.read_text())
except (OSError, json.JSONDecodeError) as exc:
    sys.exit(f"unable to read release JSON: {exc}")
assets = release.get("assets")
if not isinstance(assets, list):
    sys.exit("release JSON has no assets list")

remote = {}
for asset in assets:
    if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
        sys.exit("release JSON contains a malformed asset entry")
    name = asset["name"]
    if name in remote:
        sys.exit(f"published release contains duplicate asset name: {name}")
    remote[name] = asset

missing = sorted(set(local) - set(remote))
unexpected = sorted(set(remote) - set(local))
if missing or unexpected:
    parts = []
    if missing:
        parts.append("missing published assets: " + ", ".join(missing))
    if unexpected:
        parts.append("unexpected published assets: " + ", ".join(unexpected))
    sys.exit("; ".join(parts))

errors = []
def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


for name, path in sorted(local.items()):
    digest = sha256_file(path)
    asset = remote[name]
    if asset.get("state") != "uploaded":
        errors.append(f"{name}: state is {asset.get('state')!r}, not 'uploaded'")
    if asset.get("digest") != f"sha256:{digest}":
        errors.append(f"{name}: published digest {asset.get('digest')!r} does not match sha256:{digest}")
if errors:
    sys.exit("\n".join(errors))

print(f"published release asset check ok - {len(local)} assets match local bytes")
