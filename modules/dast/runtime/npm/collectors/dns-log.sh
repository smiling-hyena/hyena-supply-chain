#!/bin/bash
# Manages the dnsmasq sidecar that logs every DNS query the target container
# makes. Runs with --network=host (not on the per-run network like the other
# sidecars) and listens only on this run's own
# docker network gateway (LISTEN_IP), passed through to sandbox/dnsmasq's
# entrypoint.sh via env vars -- each run has a different one (see run.sh).
# Usage:
#   dns-log.sh start   <sidecar-name> <listen-ip> <netsim-ip>
#   dns-log.sh collect <sidecar-name> <out-file>
#   dns-log.sh stop    <sidecar-name>
set -euo pipefail
ACTION="$1"; shift

case "$ACTION" in
  start)
    NAME="$1" LISTEN_IP="$2" NETSIM_IP="$3"
    # Our own sidecar, not analysed code. It runs on the host's default runtime, and the
    # cloud VM makes that gVisor so a forgotten --runtime still isolates a package. Under
    # gVisor dnsmasq dies on its netlink socket ("cannot create netlink socket: Not
    # supported"): a run would lose every DNS observation, and with no name resolution
    # connections would only be recorded as attempts. Pinned to runc.
    docker run -d --name "$NAME" --runtime "${HYENA_DAST_SIDECAR_RUNTIME:-runc}" --network host \
      --cap-drop=ALL --cap-add=NET_BIND_SERVICE \
      --security-opt no-new-privileges=true \
      --read-only --tmpfs /var/run:rw,noexec,nosuid,size=8m \
      -e LISTEN_IP="$LISTEN_IP" -e NETSIM_IP="$NETSIM_IP" dast-npm/dnsmasq >/dev/null
    # The sidecar listens on the host, so the target's queries cross the host's INPUT
    # chain. That is invisible where INPUT accepts by default and fatal
    # where it drops: with dnsmasq running and reachable-looking, every lookup
    # would time out and the run would record connection attempts instead of
    # connections. Scoped to this run's subnet, this address and port 53, tagged so stop
    # can find it again.
    for protocol in udp tcp; do
      iptables -w 10 -I INPUT -s "${LISTEN_IP%.*}.0/24" -d "$LISTEN_IP" \
        -p "$protocol" --dport 53 -m comment --comment "hyena-dns-$NAME" -j ACCEPT 2>/dev/null || true
    done
    ;;
  collect)
    NAME="$1" OUT="$2"
    # -t: dnsmasq's own log lines have no year and no timezone marker, which
    # makes them useless for correlating against the other logs' ISO8601
    # timestamps (see network_signals.json) -- prepend Docker's own
    # RFC3339Nano receive time to each line instead.
    docker logs -t "$NAME" > "$OUT" 2>&1 || true
    ;;
  stop)
    NAME="$1"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # Runs must not leave holes behind. Deleted by this run's tag rather than by
    # rebuilding the rule, so stop needs nothing but the sidecar name.
    # iptables -S prints an unquoted comment when it has no spaces, so match the tag
    # itself rather than a quoted form -- the quoted grep left every rule in place.
    iptables -w 10 -S INPUT 2>/dev/null | grep -F -- "hyena-dns-$NAME" | while read -r rule; do
      # shellcheck disable=SC2086
      iptables -w 10 ${rule/#-A/-D} 2>/dev/null || true
    done
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
