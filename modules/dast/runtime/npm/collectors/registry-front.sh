#!/bin/bash
# Starts and stops this run's npm registry front (registry-front.py): a host
# process on the run's gateway address that hands npm's registry reads to the
# analysis plane's relay. Only started when the run was given a relay route
# (NPM_REGISTRY_RELAY_URL/TOKEN/KEY in the environment); without one the
# sandbox installs offline, as before.
# Usage:
#   registry-front.sh start <tag> <listen-ip> <container-ip> <log-file>  -> prints front pid
#   registry-front.sh stop  <tag> <pid> <container-ip> <listen-ip>
set -euo pipefail
ACTION="$1"; shift
PORT=8443
# On the front's command line so the orphan sweep can find it (sandbox/reap-orphans.sh).
MARKER=--hyena-npm-registry-front

case "$ACTION" in
  start)
    TAG="$1" LISTEN_IP="$2" CONTAINER_IP="$3" LOG="$4"
    # Our code, not the package's, but it parses requests the package can send too:
    # it does not keep root. Port 8443 needs no privilege.
    RUN_AS=()
    if [ "$(id -u)" = 0 ] && command -v setpriv >/dev/null 2>&1; then
      RUN_AS=(setpriv --reuid=65534 --regid=65534 --clear-groups)
    fi
    # The script is opened here and read from stdin, from /: the runtime lives under
    # a home directory the unprivileged user may not be able to enter.
    (cd / && exec ${RUN_AS[@]+"${RUN_AS[@]}"} python3 - "$MARKER" "$LISTEN_IP" "$PORT") \
      <"$(dirname "$0")/registry-front.py" >>"$LOG" 2>&1 &
    FRONT_PID=$!
    disown
    # The front sits on the host, so the sandbox's requests cross INPUT, which
    # drops by default on the cloud VM (dns-log.sh has the same rule for DNS).
    # Only this run's container, only this address and port; tagged so stop can
    # find it again.
    if ! sudo -n iptables -w 10 -I INPUT -s "$CONTAINER_IP" -d "$LISTEN_IP" -p tcp --dport "$PORT" \
      -m comment --comment "hyena-npm-front-$TAG" -j ACCEPT; then
      kill "$FRONT_PID" 2>/dev/null || true
      echo "registry-front.sh: could not open the scoped INPUT rule" >&2
      exit 1
    fi
    # Ready is the "listening" line; a front that could not reach the relay says
    # why and exits, and the run installs offline instead.
    for _ in $(seq 1 50); do
      if grep -q '"event": "listening"' "$LOG" 2>/dev/null; then
        echo "$FRONT_PID"
        exit 0
      fi
      if ! kill -0 "$FRONT_PID" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    "$0" stop "$TAG" "$FRONT_PID" "$CONTAINER_IP" "$LISTEN_IP"
    echo "registry-front.sh: front did not start: $(tail -n 1 "$LOG" 2>/dev/null)" >&2
    exit 1
    ;;
  stop)
    TAG="$1" PID="${2:-}" CONTAINER_IP="${3:-}" LISTEN_IP="${4:-}"
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    # Called twice per run. Deleting the exact rule avoids granting a broad
    # `iptables -S INPUT` permission to the non-root analysis user.
    if [ -n "$CONTAINER_IP" ] && [ -n "$LISTEN_IP" ]; then
      sudo -n iptables -w 10 -D INPUT -s "$CONTAINER_IP" -d "$LISTEN_IP" -p tcp --dport "$PORT" \
        -m comment --comment "hyena-npm-front-$TAG" -j ACCEPT 2>/dev/null || true
    fi
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
