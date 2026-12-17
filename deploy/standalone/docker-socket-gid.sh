# shellcheck shell=bash
# Resolve OF_DOCKER_SOCKET_GID for the containers overlay when the caller did
# not set it. The gid must match the host Docker socket's owning group, not a
# fixed default: on Linux it is usually the docker group, while Docker
# Desktop/Orbstack may expose the socket as root or a host user group.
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
      "set OF_DOCKER_SOCKET_GID to the gid owning the host Docker socket" \
      "(Linux: stat -Lc %g $socket_path; macOS: stat -Lf %g $socket_path)" >&2
    return 1
  fi
  case "$(uname -s)" in
    Darwin)
      gid="$(stat -L -f '%g' "$socket_path" 2>/dev/null)" || gid=""
      ;;
    *)
      gid="$(stat -L -c '%g' "$socket_path" 2>/dev/null)" || gid=""
      ;;
  esac
  case "$gid" in
    ''|*[!0-9]*)
      echo "could not determine the gid owning $socket_path;" \
        "set OF_DOCKER_SOCKET_GID explicitly (Linux: stat -Lc %g $socket_path;" \
        "macOS: stat -Lf %g $socket_path)" >&2
      return 1
      ;;
  esac
  OF_DOCKER_SOCKET_GID="$gid"
  export OF_DOCKER_SOCKET_GID
}
