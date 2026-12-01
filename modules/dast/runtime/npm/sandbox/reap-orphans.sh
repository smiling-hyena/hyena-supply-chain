#!/bin/bash
# Remove containers, networks, sinkhole chains and pollers left behind by runs
# that never cleaned up after themselves.
#
# The npm adapter runs it before retrying a run that failed on a full disk.
# A packet capture is stopped with `sudo -n kill -INT`, the only kill
# setup.sh's sudoers entry grants (collectors/tcpdump.sh stops it the same way).
# The DNS-rule sweep is kept as is; this runtime's dns-log.sh adds no such rules
# today, so it finds nothing.
#
# run.sh tears its own run down in cleanup(), but that only happens when the
# shell actually exits. A run whose shell is killed outright -- the host
# losing its network mid-run, for instance -- leaves its
# sandbox, its two sidecars and its network running with nothing left to stop
# them. Containers and a metrics poller can then keep running indefinitely, the
# poller writing to an ever larger resource.json.
#
# So each run sweeps before it starts anything of its own. Two tests decide what
# is swept. Age: anything older than the threshold is abandoned. Ownership: every
# run's resources carry its run id, and the run id ends in the pid of the run.sh
# that made them -- if that process is gone, so is the run, however young its
# resources are. Concurrent runs are normal here, and a live run.sh keeps its own.
#
# Age is read from when a container was created, never from when it started. A
# live run creates its sandbox container and starts it a moment later, and in that
# gap `docker inspect` reports StartedAt as 0001-01-01 -- two thousand years old.
# With concurrent runs another run's sweep could land in that gap and remove a
# live sandbox container, and the package would lose its observation.
#
# The ownership test exists because age alone is not enough: if the host is
# interrupted early in an npm run, that run's trace collector, tcpdump and
# containers stay up. The collector still holds the gVisor trace-socket lock,
# so every later run waits on that lock until its wall-clock cap, and the age
# test alone would wait long before sweeping anything.
#
# Usage:
#   reap-orphans.sh            report and remove
#   reap-orphans.sh --dry-run  report only
set -uo pipefail
cd "$(dirname "$0")"

# Longer than any legitimate run by a wide margin. A real run is minutes; this
# only ever sees things that have been abandoned.
AGE_MINUTES="${HYENA_DAST_ORPHAN_AGE_MINUTES:-120}"
DRY_RUN=""
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

CUTOFF=$(( $(date +%s) - AGE_MINUTES * 60 ))
REMOVED=0

# Is the run.sh that owns this run id still running? Overridable so the tests can
# answer without real processes.
declare -F run_pid_alive >/dev/null || run_pid_alive() {
  local pid="$1"
  [ -r "/proc/$pid/cmdline" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'run\.sh'
}
# Where a process's standard output goes; the trace collector writes to its run's log dir.
declare -F process_stdout >/dev/null || process_stdout() {
  readlink "/proc/$1/fd/1" 2>/dev/null
}
# The pid at the end of a run id (<date>-<time>-<pid>), or nothing.
run_pid_of() {
  local id="$1"
  [[ "$id" =~ -([0-9]+)$ ]] && printf '%s' "${BASH_REMATCH[1]}"
}

# Only this project's own names are ever touched. Anything else on the machine,
# including the PyPI runtime's containers, is out of scope.
CONTAINER_PATTERN='^(dast-run|dast-dns|dast-netsim)-'
NETWORK_PATTERN='^dast-npm-[0-9]+$'

while read -r name started; do
  [ -z "$name" ] && continue
  [[ "$name" =~ $CONTAINER_PATTERN ]] || continue
  # `docker inspect` gives RFC3339; anything unparseable is left alone rather
  # than guessed at. Created, not StartedAt: see the header.
  pid="$(run_pid_of "$name")"
  if [ -n "$pid" ] && ! run_pid_alive "$pid"; then
    echo "orphan container: $name (its run.sh, pid $pid, is gone)"
    [ -n "$DRY_RUN" ] || docker rm -f "$name" >/dev/null 2>&1 || true
    REMOVED=$(( REMOVED + 1 ))
    continue
  fi
  epoch="$(date -d "$started" +%s 2>/dev/null)" || continue
  [ -z "$epoch" ] && continue
  [ "$epoch" -ge "$CUTOFF" ] && continue
  echo "orphan container: $name (created $started)"
  [ -n "$DRY_RUN" ] || docker rm -f "$name" >/dev/null 2>&1 || true
  REMOVED=$(( REMOVED + 1 ))
done < <(docker ps -a --format '{{.Names}}' 2>/dev/null | while read -r n; do
    [ -z "$n" ] && continue
    printf '%s %s\n' "$n" "$(docker inspect -f '{{.Created}}' "$n" 2>/dev/null)"
  done)

# Networks are removed after the containers that were attached to them, and
# only if nothing is attached any more -- `docker network rm` refuses a network
# still in use, which is the safety check we want rather than one of our own.
while read -r name created; do
  [ -z "$name" ] && continue
  [[ "$name" =~ $NETWORK_PATTERN ]] || continue
  epoch="$(date -d "$created" +%s 2>/dev/null)" || continue
  [ -z "$epoch" ] && continue
  [ "$epoch" -ge "$CUTOFF" ] && continue
  echo "orphan network: $name (created $created)"
  [ -n "$DRY_RUN" ] || docker network rm "$name" >/dev/null 2>&1 || true
  REMOVED=$(( REMOVED + 1 ))
done < <(docker network ls --format '{{.Name}}' 2>/dev/null | while read -r n; do
    [ -z "$n" ] && continue
    printf '%s %s\n' "$n" "$(docker network inspect -f '{{.Created}}' "$n" 2>/dev/null)"
  done)

# The sinkhole NAT and egress chains are per run too, and an abandoned run
# leaves both the chain and the PREROUTING jump that sends its container's
# address into it. Those chains cannot be aged by name -- the suffix is digits
# taken from the run id, not a timestamp -- so they are tied to what else the
# run made under the same suffix.
#
# A running container holding the address is not enough to call a chain live.
# run.sh installs the chains before it creates its sandbox and starts the
# container later still, so for a second or two a live run's chains point at an
# address nothing holds. A sweep from a concurrent run that looked only at running
# containers tore those chains down: the DNAT to the sinkhole and the
# per-run egress DROP were both gone for that run, its install hung on network
# calls nothing answered, and only the VPC egress firewall stood between the
# sandbox and the outside. The run's network, dast-npm-<suffix>, exists from
# before the chains until after them, so a chain is kept while its network exists.
# An abandoned run's network is aged out above, and its chains go with it.
#
# And the chain has to be this runtime's. `DAST_SH_<suffix>` is the name the PyPI
# runtime's sinkhole uses too (backend/app/sinkhole.py), and neither keep-test above
# can hold one: a PyPI chain's suffix comes from its analysis id, so no
# `dast-npm-<suffix>` network exists for it, and its PREROUTING source is the whole
# sandbox subnet rather than one container address, so it never matches a live
# container IP either. The result was that every npm run tore down whatever PyPI run
# was going on at the time -- taking its DNAT to the sinkhole with it and leaving the
# PyPI INPUT rules, which this sweep does not know about, behind. Those leftover
# INPUT ACCEPT rules are what the attestation reads as a hole. Two markers say a chain is npm's, and both are required: run.sh builds the
# suffix with `tr -cd '0-9'` so it is digits only, and it installs the jump for one
# container address, not a subnet.
NPM_CHAIN_SUFFIX='^[0-9]+$'
LIVE_IPS="$(docker ps -q 2>/dev/null \
  | xargs -r docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{"\n"}}{{end}}' 2>/dev/null \
  | grep -v '^$' | sort -u)"
RUN_NETWORKS="$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E "$NETWORK_PATTERN" | sort -u)"
while read -r source chain host_address; do
  [ -z "$chain" ] && continue
  [[ "${chain#DAST_SH_}" =~ $NPM_CHAIN_SUFFIX ]] || continue
  [ "$host_address" = "host" ] || continue
  printf '%s\n' "$RUN_NETWORKS" | grep -qx "dast-npm-${chain#DAST_SH_}" && continue
  printf '%s\n' "$LIVE_IPS" | grep -qx "$source" && continue
  echo "orphan sinkhole chain: $chain (source $source, no live container)"
  [ -n "$DRY_RUN" ] || ./dast-sinkhole-nat.sh teardown "${chain#DAST_SH_}" "$source" >/dev/null 2>&1 || true
  REMOVED=$(( REMOVED + 1 ))
done < <(sudo -n iptables -w 10 -t nat -S PREROUTING 2>/dev/null \
  | awk '/-j DAST_SH_/ {
      src = ""; chain = ""
      for (i = 1; i < NF; i++) {
        if ($i == "-s") src = $(i + 1)
        if ($i == "-j") chain = $(i + 1)
      }
      if (src == "" || chain == "") next
      # "host" only for one address. iptables prints a bare address or /32 for a
      # host and a shorter prefix for a subnet, and a subnet is the PyPI runtime.
      kind = (src ~ /\/32$/ || src !~ /\//) ? "host" : "subnet"
      sub(/\/32$/, "", src)
      print src, chain, kind
    }')

# The DNS sidecar's INPUT rules. collectors/dns-log.sh opens port 53 on the run's
# bridge address for the run's subnet and tags both rules with the sidecar's name,
# which carries the run id. A run killed with its shell never reaches `stop`, and the
# rules stay. The attestation reads any extra INPUT ACCEPT as a hole and refuses
# the VM, so analysis could not start until the rules were deleted.
# Swept by ownership only: a live run.sh keeps its rules however old they are.
while read -r rule; do
  [ -z "$rule" ] && continue
  [[ "$rule" =~ hyena-dns-dast-dns-([0-9]{8}-[0-9]{6}-[0-9]+) ]] || continue
  run="${BASH_REMATCH[1]}"
  owner="$(run_pid_of "$run")"
  [ -n "$owner" ] && run_pid_alive "$owner" && continue
  echo "orphan dns rule: run $run is gone (${rule})"
  # shellcheck disable=SC2086
  [ -n "$DRY_RUN" ] || sudo -n iptables -w 10 ${rule/#-A/-D} 2>/dev/null || true
  REMOVED=$(( REMOVED + 1 ))
done < <(sudo -n iptables -w 10 -S INPUT 2>/dev/null | grep -F -- '-A INPUT ' | grep -F -- 'hyena-dns-dast-dns-')

# The npm registry front's INPUT rule (collectors/registry-front.sh), tagged with its
# run id the same way. Left behind, it is the same hole to the attestation.
while read -r rule; do
  [ -z "$rule" ] && continue
  [[ "$rule" =~ hyena-npm-front-([0-9]{8}-[0-9]{6}-[0-9]+) ]] || continue
  run="${BASH_REMATCH[1]}"
  owner="$(run_pid_of "$run")"
  [ -n "$owner" ] && run_pid_alive "$owner" && continue
  echo "orphan registry front rule: run $run is gone (${rule})"
  # shellcheck disable=SC2086
  [ -n "$DRY_RUN" ] || sudo -n iptables -w 10 ${rule/#-A/-D} 2>/dev/null || true
  REMOVED=$(( REMOVED + 1 ))
done < <(sudo -n iptables -w 10 -S INPUT 2>/dev/null | grep -F -- '-A INPUT ' | grep -F -- 'hyena-npm-front-')

# A trace collector, registry front or packet capture whose run is gone. The collector
# holds the gVisor trace-socket lock; killing it is what lets the next run trace at all.
# The front holds the relay token.
# Both are recognised by the run id in their output path, never by name alone.
while read -r pid; do
  [ -z "$pid" ] && continue
  out="$(process_stdout "$pid")"
  [[ "$out" =~ /logs/([0-9]{8}-[0-9]{6}-[0-9]+)/ ]] || continue
  owner="$(run_pid_of "${BASH_REMATCH[1]}")"
  [ -n "$owner" ] && run_pid_alive "$owner" && continue
  echo "orphan trace collector: pid $pid (run ${BASH_REMATCH[1]} is gone)"
  [ -n "$DRY_RUN" ] || kill "$pid" 2>/dev/null || sudo -n kill "$pid" 2>/dev/null || true
  REMOVED=$(( REMOVED + 1 ))
done < <(ps -eo pid=,args= 2>/dev/null | awk '(/trace-collector --endpoint/ || /--hyena-npm-registry-front/) && !/awk/ { print $1 }')

while read -r pid run; do
  [ -z "$pid" ] && continue
  owner="$(run_pid_of "$run")"
  [ -n "$owner" ] && run_pid_alive "$owner" && continue
  echo "orphan packet capture: pid $pid (run $run is gone)"
  [ -n "$DRY_RUN" ] || sudo -n kill -INT "$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
  REMOVED=$(( REMOVED + 1 ))
done < <(ps -eo pid=,args= 2>/dev/null | awk '
    /tcpdump/ && !/awk/ && match($0, /logs\/[0-9]+-[0-9]+-[0-9]+\/network\.pcap/) {
      run = substr($0, RSTART + 5, RLENGTH - 5 - 13); print $1, run
    }')

# Metrics pollers now end themselves on a deadline, so one older than the
# threshold predates that change or is wedged. Matched on the collector's own
# path so nothing else on the machine can match.
while read -r pid elapsed; do
  [ -z "$pid" ] && continue
  echo "orphan metrics poller: pid $pid (running ${elapsed}s)"
  [ -n "$DRY_RUN" ] || kill "$pid" 2>/dev/null || true
  REMOVED=$(( REMOVED + 1 ))
done < <(ps -eo pid=,etimes=,args= 2>/dev/null \
  | awk -v cutoff="$(( AGE_MINUTES * 60 ))" \
      '/collectors\/resource-metrics\.sh/ && $2 > cutoff { print $1, $2 }')

if [ "$REMOVED" -eq 0 ]; then
  echo "no orphans older than ${AGE_MINUTES}m or left by a finished run"
elif [ -n "$DRY_RUN" ]; then
  echo "${REMOVED} orphan(s) found"
else
  echo "${REMOVED} orphan(s) removed"
fi
exit 0
