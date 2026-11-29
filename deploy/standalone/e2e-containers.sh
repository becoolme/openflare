#!/usr/bin/env bash
# Containers development-overlay acceptance: real workerd + per-tenant agent
# supervisor + digest-pinned nginx. This is intentionally narrower than the
# final CF compatibility gate: Dockerfile build/pinning and production runsc
# are not implemented yet.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

PROJECT="vrt-containers-e2e-$$"
# The deterministic workerd session is derived from the tenant. Give every
# e2e invocation its own tenant so concurrent/failed runs cannot adopt or
# count one another's containers.
TENANT="${VRT_TENANT:-e2e$$}"
export VRT_TENANT="$TENANT"
TENANT_SESSION="vrt-$(printf '%s' "$TENANT" | shasum -a 256 | awk '{print $1}')"
PORT="${VRT_PORT:-18089}"
BASE_URL="http://127.0.0.1:${PORT}"
INTERCEPTOR="${VRT_CONTAINER_INTERCEPTOR_IMAGE:-cloudflare/proxy-everything@sha256:2ad982cde47939c10567677746361c7d5cccd029c75a4ab109860e2323bc7608}"
APP_IMAGE="${VRT_CONTAINER_APP_IMAGE:-nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae}"

case "${WORKERD_SOURCE:-}" in
  file) : "${WORKERD_SHA256:?WORKERD_SHA256 required when WORKERD_SOURCE=file}" ;;
  image) : "${WORKERD_IMAGE:?WORKERD_IMAGE required when WORKERD_SOURCE=image}" ;;
  *) echo "set WORKERD_SOURCE=file+WORKERD_SHA256 or WORKERD_SOURCE=image+WORKERD_IMAGE" >&2; exit 2 ;;
esac

export WORKERD_SOURCE WORKERD_SHA256="${WORKERD_SHA256:-}" \
  WORKERD_IMAGE="${WORKERD_IMAGE:-}" \
  VRT_CONTAINER_INTERCEPTOR_IMAGE="$INTERCEPTOR" VRT_PORT="$PORT"

DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.containers.yml)
SESSION=""

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "=== containers e2e FAILED — service logs follow ===" >&2
    for svc in vrt-init vrt vrt-host vrt-provider vrt-sql vrt-container-agent; do
      echo "--- $svc ---" >&2
      "${DC[@]}" logs --no-color --tail=200 "$svc" >&2 || true
    done
    echo "--- docker session containers ---" >&2
    docker ps -a --filter label=dev.workerd.session >&2 || true
  fi
  "${DC[@]}" down -v >/dev/null 2>&1 || true
  local ids
  ids="$(docker ps -aq --filter "label=dev.workerd.session=$TENANT_SESSION" 2>/dev/null || true)"
  if [ -n "$ids" ]; then
    echo "$ids" | xargs docker rm -f >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $*"; }

# Remove containers abandoned by a previous crashed invocation of THIS
# tenant before starting; normal cleanup below removes them on every exit.
ids="$(docker ps -aq --filter "label=dev.workerd.session=$TENANT_SESSION" 2>/dev/null || true)"
if [ -n "$ids" ]; then
  echo "$ids" | xargs docker rm -f >/dev/null 2>&1 || true
fi

step "compose up --wait (project $PROJECT)"
if [ "${VRT_USE_EXISTING_IMAGE:-0}" = "1" ]; then
  "${DC[@]}" up -d --no-build --wait
else
  "${DC[@]}" up -d --build --wait
fi

# Iteration hook for debugging: replace only the management CLI inside the
# already-built image. Final acceptance must run without this override.
if [ -n "${VRT_OF_BINARY:-}" ]; then
  step "inject development of binary"
  docker cp "${VRT_OF_BINARY}" "$PROJECT-vrt-1:/usr/local/bin/of"
fi
if [ -n "${VRT_HOST_BINARY:-}" ]; then
  step "inject development vrt-host binary"
  docker cp "${VRT_HOST_BINARY}" "$PROJECT-vrt-host-1:/usr/local/bin/vrt-host"
  "${DC[@]}" restart vrt-host >/dev/null
  healthy=0
  for _ in $(seq 1 45); do
    if [ "$(docker inspect "$PROJECT-vrt-host-1" --format '{{.State.Health.Status}}' 2>/dev/null || true)" = "healthy" ]; then
      healthy=1
      break
    fi
    sleep 1
  done
  [ "$healthy" = 1 ] || { echo "vrt-host did not become healthy after binary injection" >&2; exit 1; }
fi

step "stage standalone-container worker"
"${DC[@]}" exec -T vrt sh -c 'rm -rf /tmp/examples && mkdir -p /tmp/examples'
"${DC[@]}" cp ../../examples/standalone-container vrt:/tmp/examples/

step "deploy digest-pinned container worker"
"${DC[@]}" exec -T vrt of deploy --root /data /tmp/examples/standalone-container

step "wait for host generation convergence"
converged=0
for _ in $(seq 1 60); do
  if "${DC[@]}" exec -T vrt-host of probe --url http://127.0.0.1:9091/readyz >/dev/null 2>&1; then
    converged=1
    break
  fi
  sleep 1
done
[ "$converged" = 1 ] || { echo "host never converged" >&2; exit 1; }

step "startAndWaitForPort fetch through container"
body=""
for _ in $(seq 1 45); do
  body="$(curl -sS --max-time 5 -H 'Host: container.vrt.local' "$BASE_URL/" 2>/dev/null || true)"
  if printf '%s' "$body" | grep -q '"status":200' && printf '%s' "$body" | grep -q '"nginx":true'; then
    break
  fi
  sleep 1
done
printf 'response: %s\n' "$body"
printf '%s' "$body" | grep -q '"status":200' || { echo "container response status missing" >&2; exit 1; }
printf '%s' "$body" | grep -q '"nginx":true' || { echo "nginx body marker missing" >&2; exit 1; }

step "assert app + sidecar pair exists under one session"
first_id="$(docker ps -q --filter label=dev.workerd.session | head -1)"
[ -n "$first_id" ] || { echo "no session-labeled container exists" >&2; exit 1; }
SESSION="$(docker inspect "$first_id" --format '{{index .Config.Labels "dev.workerd.session"}}')"
count="$(docker ps -q --filter "label=dev.workerd.session=$SESSION" | wc -l | tr -d ' ')"
[ "$count" -ge 2 ] || { echo "expected app + sidecar pair, got $count container(s)" >&2; exit 1; }
echo "session=$SESSION containers=$count appImage=$APP_IMAGE"

step "containers e2e passed"
