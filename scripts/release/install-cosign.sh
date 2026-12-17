#!/usr/bin/env bash
# Install the pinned cosign binary used by the release workflow.
#
#   bash scripts/release/install-cosign.sh <target-path>
#
# The pin in cosign-pin.env - not transport security alone - authenticates
# the download. A replaced or corrupted binary fails closed before it can sign
# release evidence.
set -euo pipefail

target=${1:?usage: install-cosign.sh <target-path>}
pin_file=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)/cosign-pin.env

case $(uname -s 2>/dev/null || printf unknown)/$(uname -m 2>/dev/null || printf unknown) in
  Linux/x86_64|Linux/amd64) cosign_arch=amd64 ;;
  Linux/aarch64|Linux/arm64) cosign_arch=arm64 ;;
  *)
    echo "FATAL: cosign release pins cover Linux x86_64/aarch64 only" >&2
    exit 1
    ;;
esac

version=''
expected=''
while IFS= read -r line || [[ -n $line ]]; do
  case $line in
    OPENFLARE_COSIGN_VERSION=*) version=${line#*=} ;;
    OPENFLARE_COSIGN_LINUX_AMD64_SHA256=*)
      if [[ $cosign_arch == amd64 ]]; then expected=${line#*=}; fi
      ;;
    OPENFLARE_COSIGN_LINUX_ARM64_SHA256=*)
      if [[ $cosign_arch == arm64 ]]; then expected=${line#*=}; fi
      ;;
  esac
done <"$pin_file"
version=${version//\'/}
expected=${expected//\'/}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "FATAL: cosign pin carries no strict version: $version" >&2
  exit 1
}
[[ $expected =~ ^[0-9a-f]{64}$ ]] || {
  echo "FATAL: cosign pin carries no sha256 for linux-$cosign_arch" >&2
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
# --max-filesize does not cover responses whose length is not declared, so the
# bytes also pass through a capped sink. The sink writes at most one byte past
# the bound before closing the pipe; reaching that byte fails closed.
cosign_max_bytes=536870912
download_rc=0
curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 \
  --max-filesize "$cosign_max_bytes" \
  "https://github.com/sigstore/cosign/releases/download/${version}/cosign-linux-${cosign_arch}" |
  head -c "$((cosign_max_bytes + 1))" >"$tmp/cosign" || download_rc=$?
size=$(stat -c %s "$tmp/cosign" 2>/dev/null || stat -f %z "$tmp/cosign" 2>/dev/null || printf '0')
if ((size > cosign_max_bytes)); then
  echo "FATAL: cosign download exceeded the ${cosign_max_bytes}-byte bound" >&2
  exit 1
fi
if ((download_rc != 0)); then
  echo 'FATAL: unable to download the pinned cosign binary' >&2
  exit 1
fi
actual=$(sha256_file "$tmp/cosign")
if [[ $actual != "$expected" ]]; then
  echo "FATAL: cosign download sha256 mismatch: got $actual, pin requires $expected" >&2
  exit 1
fi
chmod 0755 "$tmp/cosign"
mv "$tmp/cosign" "$target"
version_out=$("$target" version 2>&1) || {
  echo 'FATAL: pinned cosign binary did not execute' >&2
  exit 1
}
if [[ $version_out != *"GitVersion:"*"$version"* ]]; then
  echo "FATAL: pinned cosign reports an unexpected version for $version" >&2
  exit 1
fi
printf 'installed cosign %s to %s\n' "$version" "$target"
