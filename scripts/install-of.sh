#!/bin/sh
# Install a released `of` binary with checksum verification.
#
# The checksum is an integrity check, not a supply-chain signature, and this
# installer script is itself only a convenience download protected by transport
# security. Releases also publish keyless sigstore bundles;
# docs/release-verification.md gives the manual cosign verification flow to use
# before executing anything downloaded.
#
#   scripts/install-of.sh [of-vX.Y.Z]
#
# Env overrides: OF_VERSION, OF_PREFIX (default /usr/local/bin), OF_REPO.
# OF_PLATFORM, OF_RELEASE_BASE and OF_RELEASES_API_URL are test hooks; normal
# users should not set them.
set -eu

repo=${OF_REPO:-becoolme/openflare}
tag=${1:-${OF_VERSION:-}}
prefix=${OF_PREFIX:-/usr/local/bin}

fail() {
  echo "install-of: $*" >&2
  exit 1
}
need() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

need uname
need curl
need awk
need sed
need grep
need mktemp
need cat
need cp
need chmod
need mv
need rm

if [ -z "${OF_PLATFORM:-}" ]; then
  os=$(uname -s)
  arch=$(uname -m)
  case "$os/$arch" in
    Linux/x86_64|Linux/amd64) platform=linux-x64 ;;
    Linux/aarch64|Linux/arm64) platform=linux-arm64 ;;
    Darwin/x86_64|Darwin/amd64) platform=macos-x64 ;;
    Darwin/arm64|Darwin/aarch64) platform=macos-arm64 ;;
    *) fail "unsupported OS/architecture: $os/$arch" ;;
  esac
else
  platform=$OF_PLATFORM
fi
case "$platform" in
  linux-x64|linux-arm64|macos-x64|macos-arm64) ;;
  *) fail "unsupported platform override: $platform" ;;
esac

printf '%s' "$repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' ||
  fail "invalid repository: $repo"
if [ -n "$tag" ] && ! printf '%s' "$tag" | grep -Eq '^of-v[A-Za-z0-9][A-Za-z0-9._-]*$'; then
  fail "invalid release tag: $tag"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t of-install)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

if [ -z "$tag" ]; then
  api=${OF_RELEASES_API_URL:-https://api.github.com/repos/$repo/releases?per_page=30}
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 -H 'Accept: application/vnd.github+json' "$api" -o "$tmp/releases.json" ||
    fail "could not list releases for $repo"
  # Pick the highest stable of-vX.Y.Z release, not merely the first
  # release object. GitHub's API is one compact JSON line; split at
  # tag_name so each release prefix can be filtered without depending on
  # key order. Drafts and prereleases must not become the default install.
  tag=$(
    tr '\n' ' ' < "$tmp/releases.json" |
      sed -e 's/"tag_name"[[:space:]]*:[[:space:]]*/\n"tag_name":/g' \
          -e 's/"draft"[[:space:]]*:[[:space:]]*/"draft":/g' \
          -e 's/"prerelease"[[:space:]]*:[[:space:]]*/"prerelease":/g' |
      grep '^"tag_name":"of-v' |
      grep '"draft":false' |
      grep '"prerelease":false' |
      sed -n 's/^"tag_name":"\(of-v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' |
      awk '{ v=substr($1, 5); split(v, a, "."); printf "%010d %010d %010d %s\n", a[1], a[2], a[3], $1 }' |
      sort |
      tail -n 1 |
      awk '{ print $4 }'
  )
  [ -n "$tag" ] || fail "no stable of-vX.Y.Z release found for $repo"
fi

asset="of-$platform"
base=${OF_RELEASE_BASE:-https://github.com/$repo/releases/download/$tag}
# The binary is tens of MB: abort a stalled transfer (under 1 KB/s for 60 s)
# quickly, but let a slow link that still makes progress finish.
curl -fsSL --retry 3 --connect-timeout 10 --speed-limit 1024 --speed-time 60 --max-time 1800 "$base/$asset" -o "$tmp/$asset" || fail "download failed: $base/$asset"
curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$base/$asset.sha256" -o "$tmp/$asset.sha256" || fail "checksum download failed: $base/$asset.sha256"

expected=$(awk 'NF { print tolower($1); exit }' "$tmp/$asset.sha256")
printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$' || fail "checksum file does not contain a sha256"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$asset" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')
else
  fail "missing required command: sha256sum or shasum"
fi
[ "$actual" = "$expected" ] || fail "checksum mismatch for $asset (expected $expected, got $actual)"

chmod 0755 "$tmp/$asset"
"$tmp/$asset" --version >/dev/null 2>&1 || fail "downloaded binary did not execute on this host"

# Copy beside the destination first, then rename. `install(1)` is not
# atomic on every supported platform: a failed or interrupted copy may
# otherwise leave an existing `of` missing or truncated.
cat > "$tmp/install-atomic.sh" <<'EOF'
#!/bin/sh
set -eu
src=$1
dst=$2
tmpdst=$(mktemp "$dst.install.XXXXXX")
cleanup() {
  rm -f "$tmpdst" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cp "$src" "$tmpdst"
chmod 0755 "$tmpdst"
mv -f "$tmpdst" "$dst"
EOF

if [ ! -d "$prefix" ]; then
  mkdir -p "$prefix" 2>/dev/null || fail "cannot create install prefix: $prefix"
fi
if [ -w "$prefix" ]; then
  sh "$tmp/install-atomic.sh" "$tmp/$asset" "$prefix/of" ||
    fail "install failed: $prefix/of (target was not replaced)"
elif command -v sudo >/dev/null 2>&1; then
  sudo sh "$tmp/install-atomic.sh" "$tmp/$asset" "$prefix/of" ||
    fail "install failed: $prefix/of (target was not replaced)"
else
  fail "$prefix is not writable and sudo is unavailable"
fi

printf 'installed %s (%s) to %s\n' "$tag" "$platform" "$prefix/of"
