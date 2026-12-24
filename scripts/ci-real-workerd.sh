#!/usr/bin/env bash
# ci-real-workerd.sh — run every test gated on OF_WORKERD_BIN (and,
# when a schema file is supplied, WORKERD_CAPNP) against a real,
# already-verified workerd binary.
#
# This is the same batch the `real-workerd` job in
# .github/workflows/ci.yml runs. The job fetches the pinned binary
# itself (see the workflow comments); this script never downloads
# workerd — you point it at a binary you already verified against
# deploy/docker/workerd.lock:
#
#   scripts/ci-real-workerd.sh /path/to/workerd [/path/to/workerd.capnp]
#
# Env knobs (all optional):
#   CARGO_TARGET_DIR   target dir for builds (default: <repo>/target)
#   OF_TEST_THREADS   test threads per binary (default: 1 — serial
#                      keeps ~60 workerd spawns off a shared runner)
#   OF_HOST_UNIX_TESTS  forwarded to m16_ratelimit (default: 1; set
#                      to 0 to leave that test self-skipped)
#
# Test inventory (grep -rln 'OF_WORKERD_BIN\|WORKERD_CAPNP' **/tests):
#
#   Tier 1 — plain `cargo test`; the tests self-skip when the env var
#   is unset, so the same binaries are harmless without a binary:
#     of-host:  cache_smoke cron_smoke d1_smoke preflight_smoke
#                r2_smoke tail_consumers wfops_smoke workerd_entry_smoke
#                workflows_admission_smoke workflows_smoke
#     of-local: preflight
#                config_sandbox (cloudflare/wrangler config worker sandbox matrix)
#     of-config: logs_emit tail_worker_workerd do_unavailable_workerd
#                workerd_schema (WORKERD_CAPNP, optional arg $2)
#
#   Tier 2 — `#[ignore = "requires OF_WORKERD_BIN..."]`; run per-target
#   with `-- --ignored`:
#     of-host:  ae_smoke bindings_workerd do_native_ws_hibernation
#                do_usage_workerd do_w1r4_workerd do_wal_poc
#                images_workerd isolation_gate_egress jsrpc_workerd
#                isolation_gate_limits kv_r2_contract
#                m13r2_swap_workerd m13r5_swap_unix_workerd
#                m14_tcp_connect_workerd m16_ratelimit
#                m17_hyperdrive_workerd m18_hyperdrive_node_pg
#                runaway_workerd s2z_hibernate_workerd
#                streaming_tail_workerd waituntil_workerd
#                workerd_entry_smoke
#     m13r5 + m16 additionally need real unix-socket binds (fine on a
#     normal CI host; restricted sandboxes may deny bind(2) — those
#     tests fail there rather than skip). m17/m18 need a PostgreSQL 16
#     bin dir via OF_TEST_PG_BIN (and m18 needs node + the repo's
#     esbuild/pg/pg-cloudflare deps); both self-skip with a printed
#     reason when the resources are absent. of-provider's
#     `pgproxy_pool` runs in tier 1.5 and uses the same PG16 bin dir.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORKERD="${1:-}"
CAPNP="${2:-}"
if [ -z "$WORKERD" ]; then
  echo "usage: $0 <path-to-workerd> [path-to-workerd.capnp]" >&2
  exit 2
fi
[ -f "$WORKERD" ] || { echo "workerd binary not found: $WORKERD" >&2; exit 2; }
[ -x "$WORKERD" ] || chmod +x "$WORKERD"
WORKERD="$(cd "$(dirname "$WORKERD")" && pwd)/$(basename "$WORKERD")"
export OF_WORKERD_BIN="$WORKERD"

if [ -n "$CAPNP" ]; then
  [ -f "$CAPNP" ] || { echo "workerd.capnp not found: $CAPNP" >&2; exit 2; }
  CAPNP="$(cd "$(dirname "$CAPNP")" && pwd)/$(basename "$CAPNP")"
  export WORKERD_CAPNP="$CAPNP"
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
THREADS="${OF_TEST_THREADS:-1}"

echo "== workerd under test =="
echo "OF_WORKERD_BIN=$OF_WORKERD_BIN"
"$OF_WORKERD_BIN" --version
[ -n "$CAPNP" ] && echo "WORKERD_CAPNP=$CAPNP"

# d1_smoke locates <target>/debug/of-sql itself; build every bin once.
echo "== cargo build --workspace --bins =="
cargo build --locked --workspace --bins

echo "== tier 1: env-gated test binaries (OF_WORKERD_BIN) =="
cargo test --locked -p of-host \
  --test cache_smoke \
  --test cron_smoke \
  --test d1_smoke \
  --test preflight_smoke \
  --test r2_smoke \
  --test tail_consumers \
  --test wfops_smoke \
  --test workerd_entry_smoke \
  --test workflows_admission_smoke \
  --test workflows_smoke \
  -- --test-threads="$THREADS" --nocapture

cargo test --locked -p of-local --test preflight \
  -- --test-threads="$THREADS" --nocapture

# Platform log collection: the shipped tail worker against the pinned
# workerd (TraceItem shapes, enrichment, redaction, correlation ids) and
# its node behavior harness.
cargo test --locked -p of-config --test logs_emit --test tail_worker_workerd \
  -- --test-threads="$THREADS" --nocapture

# Degraded launch: the unavailable-DO stand-in binding (ids work, stub
# calls reject retryable, sibling classes untouched).
cargo test --locked -p of-config --test do_unavailable_workerd \
  -- --test-threads="$THREADS" --nocapture

# `cloudflare.config.*` worker sandbox: parity, nested factories, env
# injection, hostile configs (host FS / network / oversized / while(true)),
# plus repeat/concurrency/memory robustness and the checked-in example
# parity. OF_REQUIRE_WORKERD makes a missing prerequisite fail this job
# instead of skipping the whole suite.
env OF_REQUIRE_WORKERD=1 \
  cargo test --locked -p of-local --test config_sandbox \
  -- --test-threads="$THREADS" --nocapture

if [ -n "$CAPNP" ]; then
  cargo test --locked -p of-config --test workerd_schema \
    -- --test-threads="$THREADS" --nocapture
else
  echo "skip: no workerd.capnp arg — workerd_schema tests left skipped"
fi

# MIG-15 r3: Hyperdrive session pooling against a real PostgreSQL 16 —
# backend reuse, DISCARD ALL reset, maxConnections queue timeout and
# tenant isolation. Shares the PG16 bin dir the m17/m18 tests use and
# self-skips (printed) when none is installed.
echo "== of-provider: pg-wire session pool (real PostgreSQL) =="
cargo test --locked -p of-provider --test pgproxy_pool \
  -- --test-threads="$THREADS" --nocapture

# sslmode against a real SSL-enabled PostgreSQL 16: pg_stat_ssl evidence
# that require/disable/prefer produce the transport they promise, plus
# verify-full CA pinning and SCRAM over TLS. Same skip rules as the pool.
echo "== of-provider: sslmode upstream TLS (real PostgreSQL) =="
cargo test --locked -p of-provider --test pgproxy_tls \
  -- --test-threads="$THREADS" --nocapture

echo "== tier 2: #[ignore]d test binaries (-- --ignored) =="
# Each binary is invoked on its own: `--ignored` runs only the ignored
# tests in it, and targets that need extra resources (PG16, node)
# self-skip inside their tests.
TIER2=(
  ae_smoke
  bindings_workerd
  do_native_ws_hibernation
  do_usage_workerd
  do_w1r4_workerd
  do_wal_poc
  images_workerd
  isolation_gate_egress
  jsrpc_workerd
  isolation_gate_limits
  kv_r2_contract
  m13r2_swap_workerd
  m13r5_swap_unix_workerd
  m14_tcp_connect_workerd
  m16_ratelimit
  m17_hyperdrive_workerd
  m18_hyperdrive_node_pg
  runaway_workerd
  s2z_hibernate_workerd
  streaming_tail_workerd
  waituntil_workerd
  workerd_entry_smoke
)
FAILED=()
for t in "${TIER2[@]}"; do
  echo "-- $t"
  # Bound each target: a wedged test must fail with its log, not eat the job.
  if ! env "OF_HOST_UNIX_TESTS=${OF_HOST_UNIX_TESTS:-1}" \
    timeout -k 15 "${TARGET_TIMEOUT:-900}" \
    cargo test --locked -p of-host --test "$t" \
    -- --ignored --test-threads="$THREADS" --nocapture; then
    FAILED+=("$t")
  fi
done

# of-local `of dev` with real workerd: upload → request → update → new code.
echo "-- of-local dev (real workerd)"
if ! env OF_HOST_UNIX_TESTS="${OF_HOST_UNIX_TESTS:-1}" \
  timeout -k 15 "${TARGET_TIMEOUT:-900}" \
  cargo test --locked -p of-local --test dev \
  -- --ignored --test-threads="$THREADS" --nocapture; then
  FAILED+=("of-local-dev")
fi

if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "== FAILED tier-2 targets: ${FAILED[*]} ==" >&2
  exit 1
fi

echo "== all real-workerd tests finished =="
