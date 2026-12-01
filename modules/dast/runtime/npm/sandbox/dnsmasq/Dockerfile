FROM alpine:3.20
RUN apk add --no-cache dnsmasq
# Every query, including registry.npmjs.org, resolves to the internal netsim
# sinkhole. DAST accepts only a local artifact and must not fetch packages or
# dependencies from a registry.
#
# --address only overrides A records; AAAA queries for the same wildcard
# domain have no local answer and, with --no-resolv and no catch-all
# --server, dnsmasq returns REFUSED for them -- which musl/glibc resolvers
# treat as a hard failure for the *whole* lookup, A record included, not
# "no IPv6". There is deliberately no upstream resolver; no DNS question may
# leave the disposable VM. --listen-address+--bind-interfaces keeps it
# scoped to the dast-npm-net bridge gateway instead of every host interface.
#
# The gateway/netsim addresses used to be baked in here directly, but each
# run now gets its own docker network (see run.sh) with its own IPAM-assigned
# gateway -- entrypoint.sh reads them from env vars at container start
# instead, so this image stays static/cacheable across runs.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

# Lets hyena_dast.npm_adapter prune this runtime's dangling images, and only
# those, before retrying a run that failed on a full disk.
# Last on purpose: a label above a RUN changes that layer's cache key, and the
# offline rebuild on the DAST VM (DAST_BUILD_PULL=0) can only reuse cached layers.
LABEL dast.runtime="npm"
