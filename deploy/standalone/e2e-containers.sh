#!/usr/bin/env bash
# Containers development-overlay acceptance: real workerd + per-tenant agent
# supervisor + digest-pinned nginx. This is intentionally narrower than the
# final CF compatibility gate: Dockerfile build/pinning and production runsc
# are not implemented yet.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# shellcheck source=deploy/standalone/docker-socket-gid.sh
. "$HERE/docker-socket-gid.sh"
resolve_docker_socket_gid

PROJECT="of-containers-e2e-$$"
# The deterministic workerd session is derived from the tenant. Give every
# e2e invocation its own tenant so concurrent/failed runs cannot adopt or
# count one another's containers.
TENANT="${OF_TENANT:-e2e$$}"
export OF_TENANT="$TENANT"
TENANT_SESSION="of-$(printf '%s' "$TENANT" | shasum -a 256 | awk '{print $1}')"
PEER_TENANT="${TENANT}peer"
PEER_SESSION="of-$(printf '%s' "$PEER_TENANT" | shasum -a 256 | awk '{print $1}')"
PORT="${OF_PORT:-18089}"
# Keep the ownership-backstop assertions bounded in development while still
# requiring multiple sweeps beyond expiry. These are compose inputs, so export
# them before docker compose renders the overlay.
export OF_REAPER_INACTIVITY_TIMEOUT_MS="${OF_REAPER_INACTIVITY_TIMEOUT_MS:-5000}"
export OF_REAPER_SWEEP_INTERVAL_MS="${OF_REAPER_SWEEP_INTERVAL_MS:-1000}"
BASE_URL="http://127.0.0.1:${PORT}"
INTERCEPTOR="${OF_CONTAINER_INTERCEPTOR_IMAGE:-cloudflare/proxy-everything@sha256:2ad982cde47939c10567677746361c7d5cccd029c75a4ab109860e2323bc7608}"
APP_IMAGE="${OF_CONTAINER_APP_IMAGE:-nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae}"
SOCAT_IMAGE="${OF_CONTAINER_SOCAT_IMAGE:-alpine/socat:1.8.0.3}"

case "${WORKERD_SOURCE:-}" in
  file) : "${WORKERD_SHA256:?WORKERD_SHA256 required when WORKERD_SOURCE=file}" ;;
  image) : "${WORKERD_IMAGE:?WORKERD_IMAGE required when WORKERD_SOURCE=image}" ;;
  *) echo "set WORKERD_SOURCE=file+WORKERD_SHA256 or WORKERD_SOURCE=image+WORKERD_IMAGE" >&2; exit 2 ;;
esac

export WORKERD_SOURCE WORKERD_SHA256="${WORKERD_SHA256:-}" \
  WORKERD_IMAGE="${WORKERD_IMAGE:-}" \
  OF_CONTAINER_INTERCEPTOR_IMAGE="$INTERCEPTOR" OF_PORT="$PORT"

DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.containers.yml)
SESSION=""

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "=== containers e2e FAILED — service logs follow ===" >&2
    for svc in of-init of of-host of-provider of-sql of-container-agent; do
      echo "--- $svc ---" >&2
      "${DC[@]}" logs --no-color --tail=200 "$svc" >&2 || true
    done
    echo "--- docker session containers ---" >&2
    docker ps -a --filter label=dev.workerd.session >&2 || true
  fi
  docker rm -f "$PROJECT-peer-probe" >/dev/null 2>&1 || true
  "${DC[@]}" down -v >/dev/null 2>&1 || true
  local ids
  remove_session_containers "$TENANT_SESSION"
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $*"; }

# Host networking turns every listen address into a real host interface. The
# overlay must keep the ingress and the unauthenticated metrics endpoints on
# loopback by default, while still honoring an explicit OF_BIND opt-in.
assert_loopback_listeners() {
  local rendered
  rendered="$("${DC[@]}" config)"
  if printf '%s\n' "$rendered" | grep -Eq '0\.0\.0\.0:(9492|9493|9494)'; then
    echo "containers overlay: metrics listeners must default to loopback" >&2
    return 1
  fi
  if ! printf '%s\n' "$rendered" | grep -Fq -- "- 127.0.0.1:${PORT}"; then
    echo "containers overlay: ingress must default to 127.0.0.1:${PORT}" >&2
    return 1
  fi
  rendered="$(OF_BIND=0.0.0.0 "${DC[@]}" config)"
  if ! printf '%s\n' "$rendered" | grep -Fq -- "- 0.0.0.0:${PORT}"; then
    echo "containers overlay: OF_BIND=0.0.0.0 must restore the all-interfaces ingress" >&2
    return 1
  fi
}

session_names() {
  docker ps --filter "label=dev.workerd.session=$SESSION" --format '{{.Names}}' 2>/dev/null || true
}

session_app_count() {
  session_names | grep -v -- '-proxy$' | grep -c . || true
}

session_proxy_count() {
  session_names | grep -- '-proxy$' | grep -c . || true
}

remove_session_containers() {
  local session="$1" pass ids id
  # Application containers join their sidecar network namespace. Depending on
  # Docker's listing order, removing the sidecar first can fail even with -f.
  # Two best-effort passes make cleanup converge without depending on ordering.
  for pass in 1 2; do
    ids="$(docker ps -aq --filter "label=dev.workerd.session=$session" 2>/dev/null || true)"
    [ -n "$ids" ] || return 0
    for id in $ids; do
      docker rm -f "$id" >/dev/null 2>&1 || true
    done
  done
}

wait_firewall_rule_absent() {
  local interface="$1"
  for _ in $(seq 1 30); do
    if ! "${DC[@]}" exec -T of-container-agent /usr/sbin/iptables -S DOCKER-USER 2>/dev/null | grep -Fq -- "$interface"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# Remove containers abandoned by a previous crashed invocation of THIS
# tenant before starting; normal cleanup below removes them on every exit.
remove_session_containers "$TENANT_SESSION"

step "assert host-network listeners default to loopback"
assert_loopback_listeners

step "pull auxiliary probe image"
# Tenant and egress-interceptor images are intentionally NOT pre-pulled here:
# the tenant agent must prepare those exact digest references from the signed
# descriptor before exposing the tenant Docker socket. socat is only an
# auxiliary probe image used directly by this harness, so the harness pulls it.
docker pull "$SOCAT_IMAGE" >/dev/null

step "compose up --wait (project $PROJECT)"
if [ "${OF_USE_EXISTING_IMAGE:-0}" = "1" ]; then
  "${DC[@]}" up -d --no-build --wait
else
  "${DC[@]}" up -d --build --wait
fi

# Iteration hook for debugging: replace only the management CLI inside the
# already-built image. Final acceptance must run without this override.
if [ -n "${OF_BINARY:-}" ]; then
  step "inject development of binary"
  docker cp "${OF_BINARY}" "$PROJECT-of-1:/usr/local/bin/of"
fi
if [ -n "${OF_HOST_BINARY:-}" ]; then
  step "inject development of-host binary"
  docker cp "${OF_HOST_BINARY}" "$PROJECT-of-host-1:/usr/local/bin/of-host"
  "${DC[@]}" restart of-host >/dev/null
  healthy=0
  for _ in $(seq 1 45); do
    if [ "$(docker inspect "$PROJECT-of-host-1" --format '{{.State.Health.Status}}' 2>/dev/null || true)" = "healthy" ]; then
      healthy=1
      break
    fi
    sleep 1
  done
  [ "$healthy" = 1 ] || { echo "of-host did not become healthy after binary injection" >&2; exit 1; }
fi
if [ -n "${OF_AGENT_SUPERVISOR_BINARY:-}" ]; then
  step "inject development container-agent supervisor binary"
  docker cp "${OF_AGENT_SUPERVISOR_BINARY}" \
    "$PROJECT-of-container-agent-1:/usr/local/bin/of-container-agent-supervisor"
  "${DC[@]}" restart of-container-agent >/dev/null
fi

step "stage standalone-container worker"
"${DC[@]}" exec -T of sh -c 'rm -rf /tmp/examples && mkdir -p /tmp/examples'
"${DC[@]}" cp ../../examples/standalone-container of:/tmp/examples/

step "deploy digest-pinned container worker"
"${DC[@]}" exec -T of of deploy --root /data /tmp/examples/standalone-container

step "wait for host generation convergence"
converged=0
for _ in $(seq 1 60); do
  if "${DC[@]}" exec -T of-host of probe --url http://127.0.0.1:9091/readyz >/dev/null 2>&1; then
    converged=1
    break
  fi
  sleep 1
done
[ "$converged" = 1 ] || { echo "host never converged" >&2; exit 1; }

step "assert tenant descriptor projects maxInstances=1"
# /readyz only proves the host process is healthy; the tenant generation and
# descriptor write converge asynchronously. Poll the descriptor itself so this
# assertion cannot race the first install.
descriptor=""
for _ in $(seq 1 30); do
  descriptor="$(${DC[@]} exec -T of sh -c 'cat /data/container-agent/descriptors/*.json' 2>/dev/null || true)"
  if printf '%s' "$descriptor" | grep -q '"maxInstances":1'; then
    break
  fi
  sleep 1
done
printf '%s' "$descriptor" | grep -q '"maxInstances":1' || {
  echo "tenant descriptor did not project maxInstances=1" >&2
  exit 1
}

step "wait for tenant agent image preparation"
# The supervisor binds the tenant Docker socket only after every descriptor-
# authorized image reference is present locally at the exact digest. /readyz
# and descriptor existence are earlier signals and are not sufficient here.
socket_ready=0
for _ in $(seq 1 90); do
  if "${DC[@]}" exec -T of sh -c 'test -S /data/container-agent/sockets/*.sock' 2>/dev/null; then
    socket_ready=1
    break
  fi
  sleep 1
done
[ "$socket_ready" = 1 ] || { echo "tenant agent socket was not exposed after image preparation" >&2; exit 1; }

step "startAndWaitForPort fetch through container"
body=""
for _ in $(seq 1 45); do
  body="$(curl -sS --max-time 5 -H 'Host: container.of.local' "$BASE_URL/" 2>/dev/null || true)"
  if printf '%s' "$body" | grep -q '"status":200' && printf '%s' "$body" | grep -q '"nginx":true'; then
    break
  fi
  sleep 1
done
printf 'response: %s\n' "$body"
printf '%s' "$body" | grep -q '"status":200' || { echo "container response status missing" >&2; exit 1; }
printf '%s' "$body" | grep -q '"nginx":true' || { echo "nginx body marker missing" >&2; exit 1; }

step "assert app + sidecar pair exists under this invocation's session"
# Do not discover the session from an arbitrary labeled container: concurrent
# or orphaned runs may belong to another tenant. The session is deterministic
# for this invocation's unique tenant and was computed before compose startup.
SESSION="$TENANT_SESSION"
count="$(docker ps -q --filter "label=dev.workerd.session=$SESSION" | wc -l | tr -d ' ')"
app_count="$(session_app_count)"
proxy_count="$(session_proxy_count)"
[ "$count" -eq 2 ] || { echo "expected exactly one app + sidecar pair, got $count container(s)" >&2; exit 1; }
[ "$app_count" -eq 1 ] || { echo "expected exactly one initial application container, got $app_count" >&2; exit 1; }
[ "$proxy_count" -eq 1 ] || { echo "expected exactly one initial sidecar container, got $proxy_count" >&2; exit 1; }
echo "session=$SESSION containers=$count appImage=$APP_IMAGE"
initial_app_id=""
for id in $(docker ps -q --filter "label=dev.workerd.session=$SESSION"); do
  name="$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null || true)"
  case "$name" in
    *-proxy) ;;
    *) initial_app_id="$id"; break ;;
  esac
done
[ -n "$initial_app_id" ] || { echo "initial application container missing" >&2; exit 1; }

step "assert maxInstances=1 rejects a second application instance"
quota_body="$(curl -sS --max-time 12 -H 'Host: container.of.local' \
  "$BASE_URL/?actor=two&action=start-and-monitor" 2>/dev/null || true)"
printf 'quota response: %s\n' "$quota_body"
printf '%s' "$quota_body" | grep -q '"rejected":true' || {
  echo "second actor start was not rejected by the maxInstances admission boundary" >&2
  exit 1
}
# The worker-visible monitor error is deliberately generic. Prove the live
# rejection was the quota admission path rather than an unrelated fail-closed
# transport/descriptor error before treating this as acceptance evidence.
quota_log=""
for _ in $(seq 1 20); do
  quota_log="$(${DC[@]} logs --no-color of-container-agent 2>/dev/null || true)"
  if printf '%s' "$quota_log" | grep -q 'container concurrency quota exceeded'; then
    break
  fi
  sleep 1
done
printf '%s' "$quota_log" | grep -q 'container concurrency quota exceeded' || {
  echo "agent did not record a quota-exceeded rejection" >&2
  exit 1
}
# workerd creates the per-actor network sidecar before the application and
# deliberately keeps that sidecar warm after a failed start. The quota boundary
# is therefore asserted on application containers, not total session objects.
app_count="$(session_app_count)"
[ "$app_count" -eq 1 ] || { echo "rejected second actor still created application container(s); appCount=$app_count" >&2; exit 1; }
# Quota denial must be non-destructive. In particular it must not use Docker
# create 409, because workerd treats that status as a same-name conflict and
# force-deletes the existing container before retrying. Counting one app is
# insufficient; prove the survivor is the original instance.
[ "$(docker inspect -f '{{.State.Running}}' "$initial_app_id" 2>/dev/null || true)" = "true" ] || {
  echo "quota rejection destroyed or replaced the original application container" >&2
  exit 1
}

step "assert destroying the first application releases the quota"
destroy_body="$(curl -sS --max-time 8 -H 'Host: container.of.local' \
  "$BASE_URL/?actor=one&action=destroy" 2>/dev/null || true)"
printf 'destroy response: %s\n' "$destroy_body"
printf '%s' "$destroy_body" | grep -q '"destroyed":true' || { echo "first actor destroy failed" >&2; exit 1; }
released=0
for _ in $(seq 1 30); do
  names="$(docker ps --filter "label=dev.workerd.session=$SESSION" --format '{{.Names}}' 2>/dev/null || true)"
  if ! printf '%s\n' "$names" | grep -v -- '-proxy$' | grep -q .; then
    released=1
    break
  fi
  sleep 1
done
[ "$released" = 1 ] || { echo "first application container did not leave an active state" >&2; exit 1; }
quota_retry=""
for _ in $(seq 1 45); do
  quota_retry="$(curl -sS --max-time 5 -H 'Host: container.of.local' "$BASE_URL/?actor=two" 2>/dev/null || true)"
  if printf '%s' "$quota_retry" | grep -q '"status":200' && printf '%s' "$quota_retry" | grep -q '"nginx":true'; then
    break
  fi
  sleep 1
done
printf 'quota retry response: %s\n' "$quota_retry"
printf '%s' "$quota_retry" | grep -q '"status":200' || { echo "second actor did not start after quota release" >&2; exit 1; }
app_count="$(session_app_count)"
[ "$app_count" -eq 1 ] || { echo "expected exactly one replacement application after quota release, got $app_count" >&2; exit 1; }
app_id=""
for id in $(docker ps -q --filter "label=dev.workerd.session=$SESSION"); do
  name="$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null || true)"
  case "$name" in
    *-proxy) ;;
    *) app_id="$id"; break ;;
  esac
done
[ -n "$app_id" ] || { echo "replacement application container missing after quota release" >&2; exit 1; }
app_network_mode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$app_id")"
case "$app_network_mode" in
  container:*) proxy_ref="${app_network_mode#container:}" ;;
  *) echo "replacement application is not joined to a sidecar netns: $app_network_mode" >&2; exit 1 ;;
esac
proxy_id="$(docker inspect -f '{{.Id}}' "$proxy_ref" 2>/dev/null || true)"
[ -n "$proxy_id" ] || { echo "active sidecar container missing for replacement application" >&2; exit 1; }
echo "maxInstances=rejected-and-released"

step "assert sidecar ingress is loopback-only"
[ "$(docker inspect -f '{{.HostConfig.PublishAllPorts}}' "$proxy_id")" = "false" ] || {
  echo "sidecar still uses PublishAllPorts" >&2
  exit 1
}
host_ip="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "39001/tcp") 0).HostIp}}' "$proxy_id")"
host_port="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "39001/tcp") 0).HostPort}}' "$proxy_id")"
[ "$host_ip" = "127.0.0.1" ] || { echo "sidecar ingress HostIp=$host_ip" >&2; exit 1; }
case "$host_port" in
  ''|*[!0-9]*) echo "sidecar ingress HostPort is not ephemeral numeric: $host_port" >&2; exit 1 ;;
esac
echo "sidecarIngress=127.0.0.1:$host_port"

step "assert sidecar uses the scoped tenant bridge"
network_mode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$proxy_id")"
[ "$network_mode" = "$SESSION" ] || {
  echo "sidecar network mode is $network_mode, expected $SESSION" >&2
  exit 1
}
network_session="$(docker network inspect "$SESSION" -f '{{index .Labels "dev.workerd.session"}}' 2>/dev/null || true)"
network_owner="$(docker network inspect "$SESSION" -f '{{index .Labels "of.container-agent.network"}}' 2>/dev/null || true)"
session_network_id="$(docker network inspect "$SESSION" -f '{{.Id}}')"
session_interface="br-${session_network_id:0:12}"
[ "$network_session" = "$SESSION" ] || { echo "tenant bridge session label mismatch" >&2; exit 1; }
[ "$network_owner" = "tenant" ] || { echo "tenant bridge ownership label mismatch" >&2; exit 1; }
echo "tenantBridge=$SESSION"

step "assert cross-tenant east-west traffic is blocked"
app_digest="${APP_IMAGE##*@}"
peer_json="$(printf '{"schema":"of-container-tenant/v5","tenantId":"%s","imageDigests":["%s"],"imageReferences":{"%s":"%s"},"imageResources":{},"containerQuotas":{},"reaper":false}' "$PEER_TENANT" "$app_digest" "$app_digest" "$APP_IMAGE")"
"${DC[@]}" exec -T of sh -c "printf '%s' '$peer_json' > '/data/container-agent/descriptors/$PEER_TENANT.json' && chmod 600 '/data/container-agent/descriptors/$PEER_TENANT.json'"
peer_network_ready=0
for _ in $(seq 1 30); do
  if docker network inspect "$PEER_SESSION" >/dev/null 2>&1; then
    peer_network_ready=1
    break
  fi
  sleep 1
done
[ "$peer_network_ready" = 1 ] || { echo "peer tenant bridge was not provisioned" >&2; exit 1; }
peer_network_id="$(docker network inspect "$PEER_SESSION" -f '{{.Id}}')"
peer_interface="br-${peer_network_id:0:12}"
peer_gateway="$(docker network inspect "$PEER_SESSION" -f '{{(index .IPAM.Config 0).Gateway}}')"
peer_host="$(docker run --rm --entrypoint sh --network "$PEER_SESSION" "$SOCAT_IMAGE"   -c "if timeout 3 socat -T1 - tcp:$peer_gateway:$PORT </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$peer_host" = "connected" ] || { echo "peer network could not reach the host gateway control" >&2; exit 1; }
proxy_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$proxy_id")"
cross="$(docker run --rm --entrypoint sh --network "$PEER_SESSION" "$SOCAT_IMAGE"   -c "if timeout 3 socat -T1 - tcp:$proxy_ip:80 </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$cross" != "connected" ] || { echo "cross-tenant network traffic reached the app netns" >&2; exit 1; }
host_control="$(docker run --rm --entrypoint sh --network host "$SOCAT_IMAGE"   -c "if timeout 3 socat -T1 - tcp:$proxy_ip:80 </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$host_control" = "connected" ] || { echo "host-originated network control failed" >&2; exit 1; }
echo "crossTenant=blocked peerHostOrigin=ok hostOrigin=ok"

step "assert default container raw TCP egress is fail closed"
# workerd's container `enableInternet` option defaults false. Until the
# platform egress supply chain is fully wired, the shared app/sidecar netns
# must not gain direct internet access merely because a container is running.
# The host-network positive control proves the public endpoint is reachable;
# the in-netns negative assertion proves the container default is fail closed.
whois_host="${OF_EGRESS_WHOIS_HOST:-whois.ripe.net}"
whois_ip="$(python3 - "$whois_host" <<'PY'
import socket, sys
print(socket.getaddrinfo(sys.argv[1], 43, type=socket.SOCK_STREAM)[0][4][0])
PY
)"
host43="$(docker run --rm --entrypoint sh --network host "$SOCAT_IMAGE"   -c "if timeout 5 socat -T2 - tcp:$whois_ip:43 </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$host43" = "connected" ] || { echo "host public TCP/43 positive control failed" >&2; exit 1; }
egress43="$(docker run --rm --entrypoint sh --network "container:$proxy_id" "$SOCAT_IMAGE"   -c "if timeout 5 socat -T2 - tcp:$whois_ip:43 </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$egress43" != "connected" ] || { echo "container raw TCP/43 unexpectedly bypassed default internet disable" >&2; exit 1; }
egress80="$(docker run --rm --entrypoint sh --network "container:$proxy_id" "$SOCAT_IMAGE"   -c "if timeout 5 socat -T2 - tcp:$whois_ip:80 </dev/null >/dev/null 2>&1; then echo connected; fi" 2>/dev/null || true)"
[ "$egress80" != "connected" ] || { echo "container raw TCP/80 unexpectedly bypassed default internet disable" >&2; exit 1; }
echo "containerEgress=default-fail-closed hostControl=ok"
# Remove the peer descriptor before the later ownership test so its scoped
# network lifecycle is also exercised while the supervisor is healthy.
"${DC[@]}" exec -T of sh -c "rm -f '/data/container-agent/descriptors/$PEER_TENANT.json'"
peer_network_deleted=0
for _ in $(seq 1 30); do
  if ! docker network inspect "$PEER_SESSION" >/dev/null 2>&1; then
    peer_network_deleted=1
    break
  fi
  sleep 1
done
[ "$peer_network_deleted" = 1 ] || { echo "peer tenant bridge was not reclaimed" >&2; exit 1; }
wait_firewall_rule_absent "$peer_interface" || { echo "peer tenant firewall rule was not reclaimed" >&2; exit 1; }

step "assert descriptor enables ownership-aware reaper"
descriptor="$(${DC[@]} exec -T of sh -c 'cat /data/container-agent/descriptors/*.json' 2>/dev/null || true)"
printf '%s' "$descriptor" | grep -q '"reaper":true' || { echo "tenant descriptor did not enable reaper" >&2; exit 1; }

step "managed container survives past backstop timeout"
timeout_ms="${OF_REAPER_INACTIVITY_TIMEOUT_MS:-300000}"
sweep_ms="${OF_REAPER_SWEEP_INTERVAL_MS:-5000}"
wait_seconds=$(( timeout_ms / 1000 + sweep_ms / 1000 + 2 ))
# The script's development default is five seconds; an operator override
# intentionally lengthens this wait so the assertion remains honest.
sleep "$wait_seconds"
app_count="$(session_app_count)"
[ "$app_count" -eq 1 ] || { echo "ownership-aware reaper changed the managed application; appCount=$app_count" >&2; exit 1; }
[ "$(docker inspect -f '{{.State.Running}}' "$app_id" 2>/dev/null || true)" = "true" ] || {
  echo "ownership-aware reaper stopped the managed application" >&2
  exit 1
}
[ "$(docker inspect -f '{{.State.Running}}' "$proxy_id" 2>/dev/null || true)" = "true" ] || {
  echo "ownership-aware reaper stopped the managed sidecar" >&2
  exit 1
}

step "abrupt workerd loss is reclaimed by ownership backstop"
# Disable restart first: otherwise Docker restarts of-host and workerd may
# adopt the pair before the short development timeout, hiding the failure mode
# this test is meant to enforce.
docker update --restart=no "$PROJECT-of-host-1" >/dev/null
docker kill --signal=KILL "$PROJECT-of-host-1" >/dev/null
reclaimed=0
for _ in $(seq 1 30); do
  count="$(docker ps -q --filter "label=dev.workerd.session=$SESSION" | wc -l | tr -d ' ')"
  if [ "$count" = 0 ]; then
    reclaimed=1
    break
  fi
  sleep 1
done
[ "$reclaimed" = 1 ] || { echo "orphaned container pair was not reclaimed after abrupt workerd loss" >&2; exit 1; }

step "tenant removal reclaims the scoped bridge"
# of-host is intentionally dead here, so removing its descriptor projects the
# tenant removal case without the control plane immediately recreating it.
"${DC[@]}" exec -T of sh -c 'rm -f /data/container-agent/descriptors/*.json'
network_deleted=0
for _ in $(seq 1 30); do
  if ! docker network inspect "$SESSION" >/dev/null 2>&1; then
    network_deleted=1
    break
  fi
  sleep 1
done
[ "$network_deleted" = 1 ] || { echo "tenant bridge network was not reclaimed after descriptor removal" >&2; exit 1; }
wait_firewall_rule_absent "$session_interface" || { echo "tenant firewall rule was not reclaimed" >&2; exit 1; }

step "containers e2e passed"
