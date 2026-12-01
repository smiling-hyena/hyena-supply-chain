#!/bin/bash
# Captures traffic to/from the target container's IP on its docker bridge interface
# (not the container's own veth -- that pairing isn't exposed by `docker inspect`,
# so we filter the whole bridge by container IP instead).
# Usage:
#   tcpdump.sh start <network> <container-ip> <out-pcap> [<front-ip>]   -> prints capture pid
#   tcpdump.sh stop  <pid>
set -euo pipefail
ACTION="$1"; shift

case "$ACTION" in
  start)
    NETWORK="$1" IP="$2" OUT="$3" FRONT_IP="${4:-}"
    BRIDGE_ID="$(docker network inspect "$NETWORK" -f '{{.Id}}')"
    IFACE="br-${BRIDGE_ID:0:12}"
    # --immediate-mode -U: write each packet as it arrives instead of filling a
    # buffer first. The PyPI collector already does this; npm did not, and an
    # install here has a median runtime of about a second -- short enough that
    # the last packets of a run can still sit in the buffer when the capture is
    # signalled.
    #
    # stderr is kept rather than discarded. On exit tcpdump reports how many
    # packets it received and how many the kernel dropped, and without that a
    # capture holding zero packets cannot be told apart from a run that never
    # talked at all -- many captures are empty.
    #
    # -s caps bytes kept per packet, -c stops after that many packets. Capture
    # was unbounded before: a package that pushes bulk traffic at the sinkhole
    # can write gigabytes from a single run. Nothing downstream reads packet
    # payloads -- the signals are DNS names, TLS SNI and endpoints, which live
    # in the first bytes of a packet and the first packets of a flow.
    # 512, not 256: on saved captures a TLS ClientHello's SNI ends
    # between byte 202 and byte 246, so a 256 cap cleared the worst case by
    # only 10 bytes and a slightly longer hostname fell off it. 512 leaves ~266 bytes
    # of headroom and costs under twice the capture size.
    SNAPLEN="${PCAP_SNAPLEN:-512}"
    MAXPKTS="${PCAP_MAX_PACKETS:-100000}"
    # --immediate-mode -U: write each packet through instead of filling libpcap's
    # buffer first. Without them a short run loses nearly everything it captured:
    # analysing a local .tgz produced an 82-byte pcap (one ARP frame) and zero
    # sni_records, while the same run with them wrote 41,894 bytes and two. Long
    # runs hid it, because a registry download fills the buffer often enough to
    # keep flushing it. PyPI's collector (backend/app/collectors.py) has always
    # passed both; npm's did not.
    # stderr goes to network.stats: hyena_dast.npm_adapter reads tcpdump's
    # "packets dropped by kernel" line from it to report capture loss.
    #
    # npm's downloads through the registry front (collectors/registry-front.sh) are
    # left out: the front writes its own record of every request, and a large
    # dependency tree would otherwise use up the packet cap before the package's
    # own traffic starts.
    FILTER="host $IP"
    if [ -n "$FRONT_IP" ]; then
      FILTER="host $IP and not (host $FRONT_IP and tcp port 8443)"
    fi
    sudo -n tcpdump --immediate-mode -U -i "$IFACE" -s "$SNAPLEN" -c "$MAXPKTS" -nn -w "$OUT" "$FILTER" \
      >/dev/null 2>"${OUT%.pcap}.stats" &
    disown
    echo $!
    ;;
  stop)
    PID="$1"
    # SIGINT makes tcpdump flush and print its capture statistics; the pause is
    # for it to finish writing both before the run tears the interface down.
    sudo -n kill -INT "$PID" 2>/dev/null || true
    sleep 1
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
