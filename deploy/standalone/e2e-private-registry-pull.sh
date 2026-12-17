#!/usr/bin/env bash
# Focused live acceptance for brokered private-registry image preparation.
# This exercises the real Docker API + a real basic-auth registry through the
# supervisor path. It deliberately does not use the tenant-facing proxy: image
# authority comes only from a v5 descriptor and credentialRef resolution.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# shellcheck source=deploy/standalone/docker-socket-gid.sh
. "$HERE/docker-socket-gid.sh"
resolve_docker_socket_gid

PROJECT="of-private-pull-e2e-$$"
TENANT="privatepull$$"
REGISTRY_CONTAINER="$PROJECT-registry"
REGISTRY_PORT="${OF_PRIVATE_REGISTRY_PORT:-18443}"
REGISTRY_IMAGE="${OF_PRIVATE_REGISTRY_IMAGE:-registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373}"
HTPASSWD_IMAGE="${OF_PRIVATE_HTPASSWD_IMAGE:-httpd@sha256:32bd0639bcc4917ef1fd9363a1d9dd2dd9c498565118b062a10d51e43a5c3a24}"
REGISTRY_USER="builder"
REGISTRY_USER2="builder2"
REGISTRY_PASSWORD="$(python3 - <<'PY'
import secrets
print(secrets.token_hex(24))
PY
)"
WRONG_PASSWORD="wrong-$(python3 - <<'PY'
import secrets
print(secrets.token_hex(24))
PY
)"
REGISTRY_PASSWORD2="$(python3 - <<'PY'
import secrets
print(secrets.token_hex(24))
PY
)"
SOURCE_IMAGE="${OF_CONTAINER_APP_IMAGE:-nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae}"
INTERCEPTOR="${OF_CONTAINER_INTERCEPTOR_IMAGE:-cloudflare/proxy-everything@sha256:2ad982cde47939c10567677746361c7d5cccd029c75a4ab109860e2323bc7608}"
PORT="${OF_PORT:-18189}"
CREDENTIAL_REF="platform-runtime-images"
PRIVATE_REF=""
DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.containers.yml)
HTPASSWD_DIR=""

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "=== private registry pull acceptance FAILED — agent logs follow ===" >&2
    "${DC[@]}" logs --no-color --tail=200 of-container-agent >&2 || true
    docker logs --tail=100 "$REGISTRY_CONTAINER" >&2 2>/dev/null || true
  fi
  "${DC[@]}" down -v >/dev/null 2>&1 || true
  docker logout "127.0.0.1:$REGISTRY_PORT" >/dev/null 2>&1 || true
  if [ -n "$PRIVATE_REF" ]; then docker image rm "$PRIVATE_REF" >/dev/null 2>&1 || true; fi
  docker rm -f "$REGISTRY_CONTAINER" >/dev/null 2>&1 || true
  [ -z "$HTPASSWD_DIR" ] || rm -rf "$HTPASSWD_DIR"
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $*"; }

command -v docker >/dev/null || { echo "docker CLI missing" >&2; exit 2; }
docker version >/dev/null
[ -x ./workerd ] || { echo "deploy/standalone/workerd missing" >&2; exit 2; }

export WORKERD_SOURCE=file
export WORKERD_SHA256="${WORKERD_SHA256:-$(shasum -a 256 ./workerd | awk '{print $1}')}"
export OF_CONTAINER_INTERCEPTOR_IMAGE="$INTERCEPTOR"
export OF_PORT="$PORT"
export OF_TENANT="$TENANT"
export OF_REAPER_INACTIVITY_TIMEOUT_MS="${OF_REAPER_INACTIVITY_TIMEOUT_MS:-5000}"
export OF_REAPER_SWEEP_INTERVAL_MS="${OF_REAPER_SWEEP_INTERVAL_MS:-1000}"

step "start local basic-auth registry"
docker pull "$REGISTRY_IMAGE" >/dev/null
docker pull "$HTPASSWD_IMAGE" >/dev/null
HTPASSWD_DIR="$(mktemp -d)"
printf '%s' "$REGISTRY_PASSWORD" | docker run --rm -i --entrypoint htpasswd "$HTPASSWD_IMAGE" -nBi "$REGISTRY_USER" \
  > "$HTPASSWD_DIR/htpasswd"
printf '%s' "$REGISTRY_PASSWORD2" | docker run --rm -i --entrypoint htpasswd "$HTPASSWD_IMAGE" -nBi "$REGISTRY_USER2" \
  >> "$HTPASSWD_DIR/htpasswd"
chmod 600 "$HTPASSWD_DIR/htpasswd"
docker run -d --name "$REGISTRY_CONTAINER" \
  -p "127.0.0.1:$REGISTRY_PORT:5000" \
  -v "$HTPASSWD_DIR:/auth:ro" \
  -e REGISTRY_AUTH=htpasswd \
  -e REGISTRY_AUTH_HTPASSWD_REALM=registry-realm \
  -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
  "$REGISTRY_IMAGE" >/dev/null
auth_ready=0
for _ in $(seq 1 30); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$REGISTRY_PORT/v2/" 2>/dev/null || true)"
  if [ "$code" = 401 ]; then auth_ready=1; break; fi
  sleep 1
done
[ "$auth_ready" = 1 ] || { echo "registry did not require auth" >&2; exit 1; }
printf '%s' "$REGISTRY_PASSWORD" | docker login "127.0.0.1:$REGISTRY_PORT" \
  --username "$REGISTRY_USER" --password-stdin >/dev/null

step "push image into private repository"
docker pull "$SOURCE_IMAGE" >/dev/null
PRIVATE_REPO="127.0.0.1:$REGISTRY_PORT/vibeploy/of-containers/e2e/$TENANT/app"
PRIVATE_TAG="$PRIVATE_REPO:immutable"
docker tag "$SOURCE_IMAGE" "$PRIVATE_TAG"
docker push "$PRIVATE_TAG" >/dev/null
PRIVATE_REF=""
while IFS= read -r ref; do
  case "$ref" in "$PRIVATE_REPO"@sha256:*) PRIVATE_REF="$ref"; break ;; esac
done < <(docker image inspect "$PRIVATE_TAG" --format '{{range .RepoDigests}}{{println .}}{{end}}')
[ -n "$PRIVATE_REF" ] || { echo "pushed private RepoDigest missing" >&2; exit 1; }
SOURCE_ID="$(docker image inspect "$SOURCE_IMAGE" --format '{{.Id}}')"
docker image rm "$PRIVATE_TAG" >/dev/null
if docker image inspect "$SOURCE_ID" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep -Fxq "$PRIVATE_REF"; then
  echo "private RepoDigest evidence still present before brokered pull" >&2
  exit 1
fi
echo "privateRef=$PRIVATE_REF"

step "start supervisor-only standalone wiring"
up_args=(up -d --build --wait)
if [ "${OF_PRIVATE_PULL_USE_EXISTING_IMAGE:-0}" = 1 ]; then
  up_args=(up -d --no-build --wait)
fi
"${DC[@]}" "${up_args[@]}" of-container-agent
"${DC[@]}" exec -T of-container-agent sh -c \
  'mkdir -p /data/container-agent/registry-credentials /data/container-agent/descriptors /data/container-agent/secrets && chmod 0700 /data/container-agent/registry-credentials /data/container-agent/descriptors /data/container-agent/secrets'

write_runtime_credential() {
  local username="$1"
  local password="$2"
  local json
  json="$(printf '{"schema":"of-container-registry-credential/v1","registry":"127.0.0.1:%s","username":"%s","password":"%s"}' \
    "$REGISTRY_PORT" "$username" "$password")"
  printf '%s' "$json" | "${DC[@]}" exec -T of-container-agent sh -c \
    "cat > '/data/container-agent/registry-credentials/.$CREDENTIAL_REF.tmp' && chmod 0600 '/data/container-agent/registry-credentials/.$CREDENTIAL_REF.tmp' && mv '/data/container-agent/registry-credentials/.$CREDENTIAL_REF.tmp' '/data/container-agent/registry-credentials/$CREDENTIAL_REF'"
}

step "install wrong credential and signed-scope descriptor"
write_runtime_credential "$REGISTRY_USER" "$WRONG_PASSWORD"
APP_DIGEST="${PRIVATE_REF##*@}"
DESCRIPTOR="$(printf '{"schema":"of-container-tenant/v5","tenantId":"%s","imageDigests":["%s"],"imageReferences":{"%s":"%s"},"imageCredentials":{"%s":"%s"},"imageResources":{},"containerQuotas":{},"reaper":false}' \
  "$TENANT" "$APP_DIGEST" "$APP_DIGEST" "$PRIVATE_REF" "$APP_DIGEST" "$CREDENTIAL_REF")"
printf '%s' "$DESCRIPTOR" | "${DC[@]}" exec -T of-container-agent sh -c \
  "cat > '/data/container-agent/descriptors/.$TENANT.tmp' && chmod 0600 '/data/container-agent/descriptors/.$TENANT.tmp' && mv '/data/container-agent/descriptors/.$TENANT.tmp' '/data/container-agent/descriptors/$TENANT.json'"

# Give the wrong credential several scan/pull attempts. It must actually crash
# the preparation task, neither expose the socket nor create exact private
# RepoDigest evidence in the shared store.
wrong_restart=0
for _ in $(seq 1 20); do
  wrong_logs="$("${DC[@]}" logs --no-color of-container-agent 2>/dev/null || true)"
  if printf '%s' "$wrong_logs" | grep -F 'container tenant agent exited; restarting' | grep -Fq "$TENANT"; then
    wrong_restart=1
    break
  fi
  sleep 1
done
[ "$wrong_restart" = 1 ] || { echo "wrong credential did not crash/restart tenant preparation" >&2; exit 1; }
if "${DC[@]}" exec -T of-container-agent sh -c "test -S '/data/container-agent/sockets/$TENANT.sock'" 2>/dev/null; then
  echo "tenant socket exposed despite wrong registry credential" >&2
  exit 1
fi
if docker image inspect "$SOURCE_ID" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep -Fxq "$PRIVATE_REF"; then
  echo "wrong registry credential unexpectedly pulled the private image" >&2
  exit 1
fi

echo "wrongCredential=fail-closed"

step "rotate credential without descriptor/snapshot change"
write_runtime_credential "$REGISTRY_USER" "$REGISTRY_PASSWORD"
socket_ready=0
for _ in $(seq 1 90); do
  if "${DC[@]}" exec -T of-container-agent sh -c "test -S '/data/container-agent/sockets/$TENANT.sock'" 2>/dev/null; then
    socket_ready=1
    break
  fi
  sleep 1
done
[ "$socket_ready" = 1 ] || { echo "tenant socket not exposed after credential rotation" >&2; exit 1; }

step "assert exact private RepoDigest evidence and secret redaction"
evidence=0
for _ in $(seq 1 20); do
  if docker image inspect "$SOURCE_ID" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep -Fxq "$PRIVATE_REF"; then
    evidence=1
    break
  fi
  sleep 1
done
[ "$evidence" = 1 ] || { echo "exact private RepoDigest evidence missing after pull" >&2; exit 1; }

tenant_start_count() {
  local logs count
  logs="$("${DC[@]}" logs --no-color of-container-agent 2>/dev/null || true)"
  count="$(printf '%s' "$logs" | grep -F 'container tenant agent started' | grep -Fc "$TENANT" || true)"
  printf '%s' "${count:-0}"
}

step "rotate to a second valid credential and require tenant rekey"
starts_before="$(tenant_start_count)"
docker image rm "$PRIVATE_REF" >/dev/null
if docker image inspect "$SOURCE_ID" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep -Fxq "$PRIVATE_REF"; then
  echo "private RepoDigest evidence remained after untag before rotation" >&2
  exit 1
fi
write_runtime_credential "$REGISTRY_USER2" "$REGISTRY_PASSWORD2"
rekeyed=0
target_starts=$((starts_before + 1))
for _ in $(seq 1 30); do
  starts_now="$(tenant_start_count)"
  if [ "$starts_now" -ge "$target_starts" ]; then
    rekeyed=1
    break
  fi
  sleep 1
done
[ "$rekeyed" = 1 ] || { echo "credential content rotation did not restart the tenant agent" >&2; exit 1; }
evidence=0
for _ in $(seq 1 30); do
  if docker image inspect "$SOURCE_ID" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep -Fxq "$PRIVATE_REF"; then
    evidence=1
    break
  fi
  sleep 1
done
[ "$evidence" = 1 ] || { echo "exact private RepoDigest evidence missing after rotated-credential pull" >&2; exit 1; }

agent_logs="$("${DC[@]}" logs --no-color of-container-agent 2>/dev/null || true)"
if printf '%s' "$agent_logs" | grep -Fq "$REGISTRY_PASSWORD"; then
  echo "registry password appeared in agent logs" >&2
  exit 1
fi
if printf '%s' "$agent_logs" | grep -Fq "$WRONG_PASSWORD"; then
  echo "wrong registry password appeared in agent logs" >&2
  exit 1
fi
if printf '%s' "$agent_logs" | grep -Fq "$REGISTRY_PASSWORD2"; then
  echo "rotated registry password appeared in agent logs" >&2
  exit 1
fi

echo "privatePull=authenticated rotation=rekeyed evidence=exact-repo-digest logs=redacted"
step "private registry pull acceptance passed"
