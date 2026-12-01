# The only part of the sandbox image that needs the network to build. Built once
# per host by sandbox/build-base.sh (setup.sh calls it); run.sh then builds the
# per-run image FROM this one with --network=none, so a DAST run never reaches
# an apt mirror or Docker Hub while it analyses a package, and every run on a
# host starts from the same bytes.
#
# run.sh stops when this file or the CA is newer than build-base.sh's stamp, so
# a change here means re-running build-base.sh, not editing a tag.
FROM node:20-slim
# Tools a downloader payload expects to find. node:20-slim ships none of them,
# so a lifecycle script whose whole payload is `curl <url> | sh` died on
# "curl: not found" before doing anything observable. Present here, the same
# payload runs and its request lands in the netsim sinkhole. Egress stays
# blocked at the host NAT level either way (see sandbox/dast-sinkhole-nat.sh),
# so this adds observability, not reach. `sudo` is deliberately not installed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl dnsutils iproute2 net-tools wget \
    && rm -rf /var/lib/apt/lists/*

# curl/wget use the system CA store, not Node's bundled list, so the sinkhole
# CA has to be installed there too -- otherwise every HTTPS request a shell
# payload makes fails at certificate verification instead of being captured.
# Here rather than in sandbox/Dockerfile because update-ca-certificates is part
# of the provisioning build; build-base.sh generates the CA before this runs.
COPY netsim-ca.pem /usr/local/share/ca-certificates/netsim-ca.crt
RUN update-ca-certificates

# An ordinary user in place of node:20-slim's "node". A package
# reading os.userInfo() or $HOME saw "node" and /home/node -- the image's own
# default, which says "container" as plainly as a hex hostname does. Same uid
# 1000, so run.sh's tmpfs ownership (uid=1000,gid=1000) is unchanged. The home
# path is matched by the extractor (analysis/extractor/signals_filesystem.go,
# attribution.go, strace.go); change them together.
RUN userdel --remove node \
    && useradd --uid 1000 --create-home --shell /bin/bash dev

# Lets hyena_dast.npm_adapter prune this runtime's dangling images, and only
# those, before retrying a run that failed on a full disk.
# Last on purpose: a label above a RUN changes that layer's cache key, and the
# offline rebuild on the DAST VM (DAST_BUILD_PULL=0) can only reuse cached layers.
LABEL dast.runtime="npm"
