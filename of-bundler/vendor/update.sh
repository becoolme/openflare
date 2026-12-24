#!/usr/bin/env bash
# Refresh the vendored unenv runtime that of-bundler embeds for nodejs_compat
# polyfills (the same sources wrangler bundles via @cloudflare/unenv-preset).
#
#   of-bundler/vendor/update.sh            # fetch pinned versions with npm pack
#   of-bundler/vendor/update.sh <node_modules>  # copy from an existing install
#
# Only runtime files (.mjs/.cjs), package.json and licences are kept. Bump the
# versions together with the preset table in src/unenv.rs (diff the
# getCloudflarePreset source of the new @cloudflare/unenv-preset).
set -euo pipefail

UNENV=2.0.0-rc.24
PRESET=2.16.2
PATHE=2.0.3

here="$(cd "$(dirname "$0")" && pwd)"
# Not named node_modules (gitignored); of-bundler writes it out as
# <cache>/node_modules/<name> at runtime.
out="$here/pkgs"
src="${1:-}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { # <name> <version> -> prints package dir
  local name="$1" ver="$2"
  if [[ -n "$src" ]]; then
    local d="$src/$name"
    local got; got="$(node -p "require('$d/package.json').version")"
    [[ "$got" == "$ver" ]] || { echo "$name: want $ver, found $got in $src" >&2; exit 1; }
    echo "$d"
  else
    local dir="$tmp/$(echo "$name" | tr '/@' '__')"
    mkdir -p "$dir"
    (cd "$dir" && npm pack --silent "$name@$ver" >/dev/null && tar xzf ./*.tgz)
    echo "$dir/package"
  fi
}

copy() { # <pkgdir> <dest> <subdirs...>
  local from="$1" to="$2"; shift 2
  mkdir -p "$to"
  cp "$from/package.json" "$to/"
  for f in LICENSE LICENSE.md LICENSE-MIT LICENSE-APACHE; do
    [[ -f "$from/$f" ]] && cp "$from/$f" "$to/"
  done
  for sub in "$@"; do
    (cd "$from" && find "$sub" -type f \( -name '*.mjs' -o -name '*.cjs' -o -name package.json \) ! -name '*.d.*' -print0) \
      | (cd "$from" && xargs -0 -I{} sh -c 'mkdir -p "$1/$(dirname "{}")" && cp "{}" "$1/{}"' _ "$to")
  done
}

# @cloudflare/unenv-preset's npm tarball ships no LICENSE file even though its
# package.json declares `MIT OR Apache-2.0`; keep the checked-in copy across
# refreshes instead of deleting it with the rest of $out.
if [[ -f "$out/@cloudflare/unenv-preset/LICENSE" ]]; then
  cp "$out/@cloudflare/unenv-preset/LICENSE" "$tmp/unenv-preset-LICENSE"
fi

rm -rf "$out"
copy "$(fetch unenv $UNENV)" "$out/unenv" dist/runtime lib
copy "$(fetch @cloudflare/unenv-preset $PRESET)" "$out/@cloudflare/unenv-preset" dist/runtime
copy "$(fetch pathe $PATHE)" "$out/pathe" dist
if [[ ! -f "$out/@cloudflare/unenv-preset/LICENSE" && -f "$tmp/unenv-preset-LICENSE" ]]; then
  cp "$tmp/unenv-preset-LICENSE" "$out/@cloudflare/unenv-preset/LICENSE"
fi
echo "vendored unenv $UNENV, @cloudflare/unenv-preset $PRESET, pathe $PATHE into $out"
