#!/bin/bash
# Manages the netsim sinkhole sidecar (sandbox/netsim/) that catches every
# HTTP/HTTPS connection a malicious package tries to make, instead of letting
# it reach the real internet. See dns-log.sh -- same pattern.
# Usage:
#   netsim.sh start   <sidecar-name> <network> <ip>
#   netsim.sh wait    <sidecar-name>
#   netsim.sh collect <sidecar-name> <out-file>
#   netsim.sh stop    <sidecar-name>
set -euo pipefail
ACTION="$1"; shift

case "$ACTION" in
  start)
    NAME="$1" NETWORK="$2" IP="$3"
    # NET_BIND_SERVICE is required: netsim.py listens on 80 and 443, and
    # --cap-drop=ALL takes that capability away even from uid 0, so without it
    # the sinkhole dies on bind. A dead sinkhole is not a quiet degradation --
    # the target's connections then get no SYN-ACK and no RST at all, so each
    # one stalls through the full TCP retry backoff (minutes) and
    # the request that was supposed to be captured is never seen. Everything
    # else stays dropped; this is the one capability the process needs.
    # Same as the DNS sidecar: our code, pinned to runc rather than whatever the host
    # made default. The analysis container keeps its explicit runsc-trace.
    docker run -d --name "$NAME" --runtime "${HYENA_DAST_SIDECAR_RUNTIME:-runc}" --network "$NETWORK" --ip "$IP" \
      --cap-drop=ALL --cap-add=NET_BIND_SERVICE \
      --security-opt no-new-privileges=true --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,size=32m dast-npm/netsim >/dev/null
    ;;
  wait)
    NAME="$1"
    # Fail the run loudly instead of producing one that silently observed no
    # network activity because nothing was listening to observe it.
    for _ in $(seq 1 50); do
      if docker exec "$NAME" python3 -c '
import socket, sys
for port in (80, 443):
    probe = socket.socket()
    probe.settimeout(1)
    if probe.connect_ex(("127.0.0.1", port)) != 0:
        sys.exit(1)
    probe.close()
' >/dev/null 2>&1; then
        exit 0
      fi
      sleep 0.2
    done
    echo "netsim.sh: sinkhole $NAME is not listening on 80/443" >&2
    docker logs "$NAME" 2>&1 | tail -20 >&2 || true
    exit 1
    ;;
  collect)
    NAME="$1" OUT="$2"
    docker logs "$NAME" > "$OUT" 2>&1 || true
    ;;
  stop)
    NAME="$1"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
