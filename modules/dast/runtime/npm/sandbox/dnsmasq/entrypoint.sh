#!/bin/sh
# Substitutes the per-run bind/redirect IPs (set by dns-log.sh via `docker run -e`) into
# dnsmasq's args at container start, so the image itself stays static/cacheable across runs
# while the actual addresses become runtime-configurable (see run.sh's per-run network).
set -eu
: "${LISTEN_IP:?LISTEN_IP env var required (the dast-npm-net bridge gateway for this run)}"
: "${NETSIM_IP:?NETSIM_IP env var required}"

# --log-queries=extra adds the client's address/port to each line ("1 10.86.0.3/35168 query[A] ..."),
# which ties a query to the UDP packet and so to the process that sent it (analysis/extractor).
exec dnsmasq --no-daemon --log-queries=extra --log-facility=- --no-resolv --filter-AAAA \
  --listen-address="${LISTEN_IP}" --bind-interfaces \
  --address="/#/${NETSIM_IP}"
