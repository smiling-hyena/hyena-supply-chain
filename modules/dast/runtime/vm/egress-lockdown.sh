#!/bin/sh
set -eu

action="${1:-start}"
management_cidr="${MANAGEMENT_CIDR:-}"
output_chain="HYENA_VM_OUTPUT"
docker_chain="HYENA_DOCKER_EGRESS"

remove_rules() {
  iptables -D OUTPUT -j "$output_chain" 2>/dev/null || true
  iptables -D DOCKER-USER -j "$docker_chain" 2>/dev/null || true
  iptables -F "$output_chain" 2>/dev/null || true
  iptables -X "$output_chain" 2>/dev/null || true
  iptables -F "$docker_chain" 2>/dev/null || true
  iptables -X "$docker_chain" 2>/dev/null || true
  ip6tables -D OUTPUT -j "$output_chain" 2>/dev/null || true
  ip6tables -F "$output_chain" 2>/dev/null || true
  ip6tables -X "$output_chain" 2>/dev/null || true
}

if [ "$action" = "stop" ]; then
  remove_rules
  exit 0
fi

if [ -z "$management_cidr" ]; then
  echo "MANAGEMENT_CIDR is required" >&2
  exit 2
fi

# Host processes may only answer existing connections and reach the isolated
# VM management network. Docker bridge traffic is forwarded rather than sent
# through OUTPUT, so there is no reason to permit the whole RFC1918 172/12
# range here. This prevents an accidental host-side lookup even when an
# analyzer is incorrectly invoked without its offline flag.
iptables -N "$output_chain" 2>/dev/null || true
iptables -F "$output_chain"
iptables -A "$output_chain" -o lo -j RETURN
iptables -A "$output_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A "$output_chain" -d "$management_cidr" -j RETURN
iptables -A "$output_chain" -j DROP
iptables -C OUTPUT -j "$output_chain" 2>/dev/null || iptables -I OUTPUT 1 -j "$output_chain"

# Docker's own forwarding policy remains intact only when both ends are on a
# user-defined Docker bridge. npm and PyPI allocate a fresh bridge/subnet for
# each run, so a fixed CIDR would either break the sinkhole or require an
# unsafe broad private-network allowlist. Traffic from a Docker bridge to the
# VM's external interface never matches these rules and is dropped below.
iptables -N "$docker_chain" 2>/dev/null || true
iptables -F "$docker_chain"
iptables -A "$docker_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A "$docker_chain" -i 'br+' -o 'br+' -j RETURN
iptables -A "$docker_chain" -i docker0 -o docker0 -j RETURN
iptables -A "$docker_chain" -j DROP
iptables -C DOCKER-USER -j "$docker_chain" 2>/dev/null || iptables -I DOCKER-USER 1 -j "$docker_chain"

# Docker IPv6 is disabled in this environment; fail closed for any host IPv6
# traffic that could otherwise bypass the IPv4 policy.
ip6tables -N "$output_chain" 2>/dev/null || true
ip6tables -F "$output_chain"
ip6tables -A "$output_chain" -o lo -j RETURN
ip6tables -A "$output_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
ip6tables -A "$output_chain" -j DROP
ip6tables -C OUTPUT -j "$output_chain" 2>/dev/null || ip6tables -I OUTPUT 1 -j "$output_chain"
