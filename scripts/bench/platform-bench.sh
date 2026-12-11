#!/usr/bin/env bash
# Reproducible platform benchmark: raw workerd, OpenFlare ingress, Miniflare.
#
# The orchestrator is scripts/bench/platform/run.mjs. This wrapper only
# resolves the repository root and checks Node, so the same command works from
# a checkout and from CI.
#
#   scripts/bench/platform-bench.sh --quick --out bench-results/platform
#   scripts/bench/platform-bench.sh --workerd .ci/workerd/workerd \
#     --of target/release/of
#
# See docs/benchmark.md for the method, caveats and the CI workflow.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo "platform-bench: node is required (Node.js 24 or newer)" >&2
  exit 2
fi

cd "$REPO_ROOT"
exec node "$REPO_ROOT/scripts/bench/platform/run.mjs" "$@"
