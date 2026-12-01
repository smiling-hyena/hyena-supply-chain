#!/bin/sh
# Host-level defense-in-depth for the dast-npm sandbox: redirect every TCP/UDP
# connection from the target container to anything outside this run's own
# subnet, to that run's netsim sinkhole -- instead
# of the real internet.
#
# This closes the gap the DNS-only sinkhole (dnsmasq wildcard --address) has:
# malware that hardcodes a destination IP instead of doing a DNS lookup never
# touches dnsmasq, so a DNS-only sinkhole can't see or redirect it. This is
# IP-level, so it catches that case too.
#
# A fresh NAT chain is installed/torn down per run (not a single fixed rule
# loaded once at boot) so concurrent runs -- each with their own docker
# network and IPs (see run.sh) -- don't collide or clobber each other's
# rules. `sudo` is a no-op when the caller already runs as root. On the Linux
# VM, setup.sh grants the narrow NOPASSWD sudoers entry this needs.
#
# Usage:
#   dast-sinkhole-nat.sh install  <run-suffix> <container-ip> <netsim-ip> <subnet-cidr>
#   dast-sinkhole-nat.sh teardown <run-suffix> <container-ip>
set -e
ACTION="$1"; shift

case "$ACTION" in
  install)
    SUFFIX="$1" CONTAINER_IP="$2" NETSIM_IP="$3" SUBNET="$4"
    CHAIN="DAST_SH_${SUFFIX}"
    EGRESS_CHAIN="DAST_EG_${SUFFIX}"
    sudo iptables -w 10 -t nat -N "$CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -t nat -F "$CHAIN"
    sudo iptables -w 10 -t nat -A "$CHAIN" -d "$SUBNET" -j RETURN
    sudo iptables -w 10 -t nat -A "$CHAIN" -p tcp -j DNAT --to-destination "$NETSIM_IP"
    # UDP gets DNATed too, even though netsim only speaks HTTP/HTTPS over TCP and
    # won't answer -- the point isn't to capture UDP content, it's to make sure a
    # sample that skips DNS and fires raw UDP (DNS tunneling, QUIC/HTTP-3, ...) at
    # a hardcoded IP still can't reach the real internet. It just times out here
    # instead, same as talking to nothing.
    sudo iptables -w 10 -t nat -A "$CHAIN" -p udp -j DNAT --to-destination "$NETSIM_IP"
    sudo iptables -w 10 -t nat -C PREROUTING -s "$CONTAINER_IP" -j "$CHAIN" 2>/dev/null || \
      sudo iptables -w 10 -t nat -I PREROUTING -s "$CONTAINER_IP" -j "$CHAIN"
    # TCP/UDP attempts are redirected for observation. Drop every remaining IP
    # protocol unless it stays inside this run's private analysis subnet.
    sudo iptables -w 10 -N "$EGRESS_CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -F "$EGRESS_CHAIN"
    sudo iptables -w 10 -A "$EGRESS_CHAIN" -d "$SUBNET" -j RETURN
    sudo iptables -w 10 -A "$EGRESS_CHAIN" -j DROP
    sudo iptables -w 10 -C FORWARD -s "$CONTAINER_IP" -j "$EGRESS_CHAIN" 2>/dev/null || \
      sudo iptables -w 10 -I FORWARD -s "$CONTAINER_IP" -j "$EGRESS_CHAIN"
    ;;
  teardown)
    SUFFIX="$1" CONTAINER_IP="$2"
    CHAIN="DAST_SH_${SUFFIX}"
    EGRESS_CHAIN="DAST_EG_${SUFFIX}"
    sudo iptables -w 10 -D FORWARD -s "$CONTAINER_IP" -j "$EGRESS_CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -F "$EGRESS_CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -X "$EGRESS_CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -t nat -D PREROUTING -s "$CONTAINER_IP" -j "$CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -t nat -F "$CHAIN" 2>/dev/null || true
    sudo iptables -w 10 -t nat -X "$CHAIN" 2>/dev/null || true
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
