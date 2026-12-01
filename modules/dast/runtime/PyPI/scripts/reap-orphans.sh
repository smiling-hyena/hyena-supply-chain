#!/bin/bash
# Remove containers, docker networks, sinkhole NAT chains and INPUT rules left
# behind by PyPI analyses that never cleaned up after themselves.
#
# The npm runtime has its own reaper; PyPI needs one too. Its own teardown
# lives in `backend/app/sinkhole.py::_teardown_nat()` and `stop_sandbox_container()`,
# and both only run when the analysis process reaches its own `finally`. An analysis
# killed outright -- the Pod replaced mid-run, the wall-clock `timeout` firing, the VM
# replaced -- leaves all four behind.
#
# The INPUT rules are what stops the pipeline. `_input_rules()` opens udp/53, tcp/80,
# tcp/443 and (with the relay) tcp/8443 from the sandbox subnet to the sinkhole's
# address, because the DNAT delivers the sandbox's traffic to this host and the cloud VM
# denies inbound by default. That address is the docker network's gateway
# (`10.87.<n>.1`, `sinkhole.py` sets `bind_ip` from it), not 127.0.0.1, so the rules
# are deleted as `iptables -S INPUT` lists them, whatever the destination. The
# attestation reads any extra INPUT ACCEPT as a hole and refuses the
# VM, so analysis stops until the rules are deleted. An abandoned container can hold
# exactly those four rules and stop the deployment until they are removed.
#
# Two tests decide what is swept, the same two the npm reaper uses.
#
# Ownership. Every PyPI analysis on this machine is one remote process:
# `run_offline_analysis.py`, started over SSH under a `timeout`. If none of those is
# running, no analysis is in progress and everything this runtime owns is abandoned,
# however young. That is the test that catches the case this script exists for -- the
# VM sitting idle while stale INPUT rules keep the next attestation from passing.
#
# Age. While an analysis *is* running its resources cannot be told apart from an older
# orphan's by ownership alone: the container name carries a random hex, not the analysis
# id, and the chain suffix carries the analysis id but no pid. So with a live analysis
# only what is older than the threshold is swept, and the threshold is far longer than
# any run's wall-clock cap.
#
# Order matters. Containers first, then networks (docker refuses a network still in
# use, which is the safety check we want), then the NAT chain and the INPUT rules that
# belong to the same subnet. A chain is only torn down once its network is gone, so a
# live analysis whose container has not started yet keeps its chain.
#
# Usage:
#   reap-orphans.sh            report and remove
#   reap-orphans.sh --dry-run  report only
set -uo pipefail

# Longer than any analysis by a wide margin: the executor's own cap is minutes.
AGE_MINUTES="${HYENA_DAST_PYPI_ORPHAN_AGE_MINUTES:-120}"
DRY_RUN=""
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

CUTOFF=$(( $(date +%s) - AGE_MINUTES * 60 ))
REMOVED=0

# The sandbox image every PyPI analysis runs, and the network and chain it creates.
# `docker create --name dast-<12 hex>` (backend/app/sandbox.py), `dast-sh-<8 alnum>`
# and `DAST_SH_<8 ALNUM>` (backend/app/sinkhole.py, from the analysis id).
SANDBOX_IMAGE_PATTERN='^dast-pypi-sandbox'
NETWORK_PATTERN='^dast-sh-[0-9a-z]{1,8}$'
CHAIN_PATTERN='^DAST_SH_[0-9A-Z]{1,8}$'

# The INPUT rules `_input_rules()` installs, as `iptables -S` prints them: from a subnet
# of this runtime's pool (`_SUBNET_POOL_PREFIX`) to that network's gateway -- or, in
# older versions, 127.0.0.1 -- on one of the sinkhole's four ports.
POOL_SUBNET='10\.87\.[0-9]{1,3}\.0/24'
SINKHOLE_ADDRESS='(10\.87\.[0-9]{1,3}\.1|127\.0\.0\.1)(/32)?'
SINKHOLE_PORT='-p (udp -m udp --dport 53|tcp -m tcp --dport (80|443|8443))'

# This subnet's sinkhole INPUT rules, one `-A INPUT ...` line each.
input_rules_for() {
  local subnet="${1//./\.}"
  sudo -n iptables -w 10 -S INPUT 2>/dev/null \
    | grep -E -- "^-A INPUT -s ${subnet} -d ${SINKHOLE_ADDRESS} ${SINKHOLE_PORT} -j ACCEPT\$"
}

# Is any PyPI analysis running on this machine? Overridable so the tests can answer
# without real processes.
declare -F analysis_running >/dev/null || analysis_running() {
  ps -eo args= 2>/dev/null | grep -q '[r]un_offline_analysis\.py'
}

if analysis_running; then
  IDLE=""
  echo "an analysis is running: sweeping only what is older than ${AGE_MINUTES}m"
else
  IDLE=1
fi

# A container of this runtime's sandbox image. Its name carries no analysis id, so the
# image is what identifies it.
while read -r name image created; do
  [ -z "$name" ] && continue
  [[ "$image" =~ $SANDBOX_IMAGE_PATTERN ]] || continue
  if [ -z "$IDLE" ]; then
    epoch="$(date -d "$created" +%s 2>/dev/null)" || continue
    [ -z "$epoch" ] && continue
    [ "$epoch" -ge "$CUTOFF" ] && continue
    reason="created $created"
  else
    reason="no analysis is running"
  fi
  echo "orphan container: $name ($reason)"
  [ -n "$DRY_RUN" ] || docker rm -f "$name" >/dev/null 2>&1 || true
  REMOVED=$(( REMOVED + 1 ))
done < <(docker ps -a --format '{{.Names}} {{.Image}}' 2>/dev/null | while read -r n i; do
    [ -z "$n" ] && continue
    printf '%s %s %s\n' "$n" "$i" "$(docker inspect -f '{{.Created}}' "$n" 2>/dev/null)"
  done)

# Networks after the containers that were attached to them.
while read -r name created; do
  [ -z "$name" ] && continue
  [[ "$name" =~ $NETWORK_PATTERN ]] || continue
  if [ -z "$IDLE" ]; then
    epoch="$(date -d "$created" +%s 2>/dev/null)" || continue
    [ -z "$epoch" ] && continue
    [ "$epoch" -ge "$CUTOFF" ] && continue
    reason="created $created"
  else
    reason="no analysis is running"
  fi
  echo "orphan network: $name ($reason)"
  [ -n "$DRY_RUN" ] || docker network rm "$name" >/dev/null 2>&1 || true
  REMOVED=$(( REMOVED + 1 ))
done < <(docker network ls --format '{{.Name}}' 2>/dev/null | while read -r n; do
    [ -z "$n" ] && continue
    printf '%s %s\n' "$n" "$(docker network inspect -f '{{.Created}}' "$n" 2>/dev/null)"
  done)

# The NAT chain and the INPUT rules, both keyed by the subnet in the PREROUTING jump.
# A chain whose network still exists belongs to an analysis that is either running or
# about to start, and is left alone -- `_setup_nat` installs the chain before the
# container exists, so a container test on its own would tear down a starting run.
LIVE_NETWORKS="$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E "$NETWORK_PATTERN" | sort -u)"
while read -r subnet chain; do
  [ -z "$chain" ] && continue
  [[ "$chain" =~ $CHAIN_PATTERN ]] || continue
  suffix="$(printf '%s' "${chain#DAST_SH_}" | tr '[:upper:]' '[:lower:]')"
  printf '%s\n' "$LIVE_NETWORKS" | grep -qx "dast-sh-${suffix}" && continue
  echo "orphan sinkhole chain: $chain (subnet $subnet, its network is gone)"
  if [ -z "$DRY_RUN" ]; then
    # The INPUT rules first: they are what the attestation refuses the VM for, and the
    # chain is what tells us which subnet they were opened for. They are deleted as
    # listed, so their destination (the gateway) never has to be rebuilt here.
    input_rules_for "$subnet" | while read -r rule; do
      # shellcheck disable=SC2086
      sudo -n iptables -w 10 ${rule/#-A/-D} 2>/dev/null || true
    done
    sudo -n iptables -w 10 -t nat -D PREROUTING -s "$subnet" -j "$chain" 2>/dev/null || true
    sudo -n iptables -w 10 -t nat -F "$chain" 2>/dev/null || true
    sudo -n iptables -w 10 -t nat -X "$chain" 2>/dev/null || true
  fi
  REMOVED=$(( REMOVED + 1 ))
done < <(sudo -n iptables -w 10 -t nat -S PREROUTING 2>/dev/null \
  | awk '/-j DAST_SH_/ {
      src = ""; chain = ""
      for (i = 1; i < NF; i++) {
        if ($i == "-s") src = $(i + 1)
        if ($i == "-j") chain = $(i + 1)
      }
      # A subnet, never one address: one address is the npm runtime, which sweeps its own.
      if (src != "" && chain != "" && src ~ /\// && src !~ /\/32$/) print src, chain
    }')

# An INPUT rule whose chain is already gone. A teardown by hand can remove
# the chain and the jump and left these, and nothing else would ever find them again:
# without the jump there is no record of which subnet they belong to. Swept by
# ownership only -- the subnet is this runtime's pool and no analysis is running.
if [ -n "$IDLE" ]; then
  while read -r rule; do
    [ -z "$rule" ] && continue
    echo "orphan input rule: ${rule} (no analysis is running)"
    # shellcheck disable=SC2086
    [ -n "$DRY_RUN" ] || sudo -n iptables -w 10 ${rule/#-A/-D} 2>/dev/null || true
    REMOVED=$(( REMOVED + 1 ))
  done < <(sudo -n iptables -w 10 -S INPUT 2>/dev/null \
    | grep -E -- "^-A INPUT -s ${POOL_SUBNET} -d ${SINKHOLE_ADDRESS} ${SINKHOLE_PORT} -j ACCEPT\$")
fi

if [ "$REMOVED" -eq 0 ]; then
  echo "no PyPI orphans"
elif [ -n "$DRY_RUN" ]; then
  echo "${REMOVED} orphan(s) found"
else
  echo "${REMOVED} orphan(s) removed"
fi
exit 0
