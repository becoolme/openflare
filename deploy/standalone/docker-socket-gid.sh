# shellcheck shell=bash
# Resolve OF_DOCKER_SOCKET_GID for the containers overlay when the caller did
# not set it. The gid must match the group of /var/run/docker.sock as seen
# inside the agent container, not a fixed default.
#
# On Linux a bind mount preserves the socket's host group (usually docker), so
# read it from the host socket. Docker Desktop/Orbstack present the mounted
# socket as root:root 0660 inside containers regardless of host ownership, so
# the container-visible group there is gid 0.
#
# Usage: . "$HERE/docker-socket-gid.sh"; resolve_docker_socket_gid [socket]

resolve_docker_socket_gid() {
  if [ -n "${OF_DOCKER_SOCKET_GID:-}" ]; then
    export OF_DOCKER_SOCKET_GID
    return 0
  fi
  local socket_path="${1:-/var/run/docker.sock}" gid
  if [ ! -e "$socket_path" ]; then
    echo "OF_DOCKER_SOCKET_GID is unset and $socket_path does not exist;" \
      "set OF_DOCKER_SOCKET_GID to the gid that can access the socket inside" \
      "the agent container (Linux: stat -Lc %g $socket_path; Docker" \
      "Desktop/Orbstack: 0)" >&2
    return 1
  fi
  case "$(uname -s)" in
    Darwin)
      gid=0
      ;;
    *)
      gid="$(stat -L -c '%g' "$socket_path" 2>/dev/null)" || gid=""
      ;;
  esac
  case "$gid" in
    ''|*[!0-9]*)
      echo "could not determine the gid for $socket_path;" \
        "set OF_DOCKER_SOCKET_GID explicitly (Linux: stat -Lc %g $socket_path;" \
        "Docker Desktop/Orbstack: 0)" >&2
      return 1
      ;;
  esac
  OF_DOCKER_SOCKET_GID="$gid"
  export OF_DOCKER_SOCKET_GID
}
