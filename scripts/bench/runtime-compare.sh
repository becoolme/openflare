#!/usr/bin/env bash
# Compare standalone-container performance under two Docker runtimes.
#
# Default: runsc (candidate) against runc (baseline), with interleaved
# repetitions. The heavy lifting is scripts/bench/run.mjs; it creates every
# measured container with the standalone runner's security shape and writes
# results.json plus report.md/summary.json.
#
# Requirements: Linux, Docker with both runtimes registered, Node.js 24+, and
# gVisor installed as in docs/container-runtime-performance.md. For a quick CI
# smoke use --quick. See --help for the full list of knobs.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo "runtime-compare: node is required (Node.js 24 or newer)" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "runtime-compare: docker is required" >&2
  exit 2
fi
if [ "$(uname -s)" != "Linux" ]; then
  echo "runtime-compare: this harness needs Linux (runsc and cgroup v2 sampling)" >&2
  exit 2
fi

# Relative --out paths resolve from the repository root, like the other
# scripts under scripts/.
cd "$REPO_ROOT"
exec node "$REPO_ROOT/scripts/bench/run.mjs" "$@"
