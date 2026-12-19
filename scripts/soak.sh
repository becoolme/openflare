#!/usr/bin/env bash
# Long-uptime soak / scale growth harness (see docs/soak.md).
#
# Runs the #[ignore]d `growth_soak` tests in of-metrics, of-sql,
# of-provider and of-host, samples their bounded-resource observations,
# and fails on threshold or constant-growth violations. Writes
# results.json/report.md to --out (default: soak-results/).
#
#   scripts/soak.sh [--quick] [--ops N] [--out DIR]
#   cargo xtask soak [--quick] [--ops N] [--out DIR]
#
# Requirements: Cargo (stable) and Node.js 24+.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"

if ! command -v cargo >/dev/null 2>&1; then
  echo "soak: cargo is required" >&2
  exit 2
fi
if ! command -v node >/dev/null 2>&1; then
  echo "soak: node is required (Node.js 24 or newer)" >&2
  exit 2
fi

cd "$REPO_ROOT"
exec node "$REPO_ROOT/scripts/soak/run.mjs" "$@"
