#!/bin/bash
# Picks the hostname the target container runs under. Sourced by run.sh.
#
# Without --hostname, Docker names the container after the first 12 hex digits
# of its id. Recon templates test for exactly that: one common
# template returns early when
# os.hostname() matches /^[0-9a-f]+$/, so its install hook ran and nothing
# after it did -- no DNS, no request, nothing for the sinkhole to catch.
#
# A name is drawn per run rather than fixed, because a fixed name would just be
# the next fingerprint. The pool leaves out names templates are known to test
# for (box, instance, lili-pc, sandbox, analysis, dast, malware) and CI-looking
# names, since some payloads skip CI runners on purpose too.
SANDBOX_HOSTNAMES=(dev-laptop ubuntu-desktop workstation web-prod home-pc macbook-pro dev-server-2)

# NPM_SANDBOX_HOSTNAME pins the name for a reproduction. An all-hex override is
# refused: that is the very value this exists to avoid.
pick_sandbox_hostname() {
  local name="${NPM_SANDBOX_HOSTNAME:-${SANDBOX_HOSTNAMES[RANDOM % ${#SANDBOX_HOSTNAMES[@]}]}}"
  if [[ "$name" =~ ^[0-9a-f]+$ ]]; then
    name="${SANDBOX_HOSTNAMES[0]}"
  fi
  printf '%s\n' "$name"
}
