#!/usr/bin/env bash
# Install the pinned syft binary used by the release workflow.
#
#   bash scripts/release/install-syft.sh <target-path>
#
# The pin in syft-pin.env - not transport security alone - authenticates the
# download. A replaced or corrupted archive fails closed before it can create
# release SBOMs.
set -euo pipefail

target=${1:?usage: install-syft.sh <target-path>}
pin_file=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)/syft-pin.env

case $(uname -s 2>/dev/null || printf unknown)/$(uname -m 2>/dev/null || printf unknown) in
  Linux/x86_64|Linux/amd64) syft_arch=amd64 ;;
  Linux/aarch64|Linux/arm64) syft_arch=arm64 ;;
  *)
    echo "FATAL: syft release pins cover Linux x86_64/aarch64 only" >&2
    exit 1
    ;;
esac

version=''
expected=''
while IFS= read -r line || [[ -n $line ]]; do
  case $line in
    OPENFLARE_SYFT_VERSION=*) version=${line#*=} ;;
    OPENFLARE_SYFT_LINUX_AMD64_SHA256=*)
      if [[ $syft_arch == amd64 ]]; then expected=${line#*=}; fi
      ;;
    OPENFLARE_SYFT_LINUX_ARM64_SHA256=*)
      if [[ $syft_arch == arm64 ]]; then expected=${line#*=}; fi
      ;;
  esac
done <"$pin_file"
version=${version//\'/}
expected=${expected//\'/}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "FATAL: syft pin carries no strict version: $version" >&2
  exit 1
}
[[ $expected =~ ^[0-9a-f]{64}$ ]] || {
  echo "FATAL: syft pin carries no sha256 for linux-$syft_arch" >&2
  exit 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo 'FATAL: missing sha256sum or shasum' >&2
    exit 1
  fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/extract"
# --max-filesize does not cover responses whose length is not declared, so the
# bytes also pass through a capped sink. The sink writes at most one byte past
# the bound before closing the pipe; reaching that byte fails closed.
syft_max_bytes=134217728
download_rc=0
asset_version=${version#v}
curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 \
  --max-filesize "$syft_max_bytes" \
  "https://github.com/anchore/syft/releases/download/${version}/syft_${asset_version}_linux_${syft_arch}.tar.gz" |
  head -c "$((syft_max_bytes + 1))" >"$tmp/syft.tar.gz" || download_rc=$?
size=$(stat -c %s "$tmp/syft.tar.gz" 2>/dev/null || stat -f %z "$tmp/syft.tar.gz" 2>/dev/null || printf '0')
if ((size > syft_max_bytes)); then
  echo "FATAL: syft download exceeded the ${syft_max_bytes}-byte bound" >&2
  exit 1
fi
if ((download_rc != 0)); then
  echo 'FATAL: unable to download the pinned syft archive' >&2
  exit 1
fi
actual=$(sha256_file "$tmp/syft.tar.gz")
if [[ $actual != "$expected" ]]; then
  echo "FATAL: syft download sha256 mismatch: got $actual, pin requires $expected" >&2
  exit 1
fi
tar -xzf "$tmp/syft.tar.gz" -C "$tmp/extract" syft
chmod 0755 "$tmp/extract/syft"
mv "$tmp/extract/syft" "$target"
version_out=$("$target" version 2>&1) || {
  echo 'FATAL: pinned syft binary did not execute' >&2
  exit 1
}
if [[ $version_out != *"Version:"*"$asset_version"* ]]; then
  echo "FATAL: pinned syft reports an unexpected version for $version" >&2
  exit 1
fi
printf 'installed syft %s to %s\n' "$version" "$target"
