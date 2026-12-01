#!/usr/bin/env bash
# Keep the runsc --strace log directory under a size cap.
#
# Provisioning installs an hourly cron that deletes files older than two hours
# (PyPI/scripts/setup_ubuntu.sh). That bounds age, not size. A plane that runs DAST on nearly every package can write
# tens of GB of strace in a couple of hours, fill a small disk, and every pre-flight
# after it fails until the files are removed by hand.
#
# Both runtimes call this before each analysis, so the check runs as often as
# logs are written, not once an hour. Over the cap it deletes the oldest files
# first, and never one younger than the minimum age: an analysis is bounded at a
# few minutes (HYENA_DAST_TIMEOUT_SECONDS, 240 by default), so a file that young
# may still be written or read by a run in progress. If everything left is that
# young, the directory stays over the cap and the script says so.
#
# The size default is 2GB. The
# minimum age is fifteen minutes: a shorter one covers npm's 240s but not PyPI's 540s, so on
# a directory over the cap a PyPI run whose log had gone quiet for a few minutes
# could lose it before collection. Strace runs in supplemental mode, so the logs
# kept for those extra minutes are small. Both live here rather than at each
# caller, so the pre-run cap in run.sh and PyPI and the per-minute cron agree.
#
# The directory belongs to the analysis user (setup_ubuntu.sh), so no sudo is
# needed. It never fails the run that called it.
set -u

dir="${RUNSC_LOG_DIR:-/var/log/runsc}"
cap_mb="${HYENA_RUNSC_LOG_CAP_MB:-2048}"
min_age_min="${HYENA_RUNSC_LOG_MIN_AGE_MIN:-15}"

[ -d "$dir" ] || exit 0

cap_bytes=$((cap_mb * 1048576))
used=$(find "$dir" -xdev -type f -printf '%s\n' 2>/dev/null | awk '{s += $1} END {printf "%d", s}')
[ "${used:-0}" -gt "$cap_bytes" ] || exit 0

removed=0
freed=0
while IFS=' ' read -r _mtime size path; do
  [ "$used" -le "$cap_bytes" ] && break
  # A directory this user cannot write keeps its files. Trying each one anyway forked an
  # rm per file: half a minute per 20,000 files, at the start of every run.
  [ -w "${path%/*}" ] || continue
  if rm -f -- "$path" 2>/dev/null; then
    used=$((used - size))
    freed=$((freed + size))
    removed=$((removed + 1))
  fi
done < <(find "$dir" -xdev -type f -mmin +"$min_age_min" -printf '%T@ %s %p\n' 2>/dev/null | sort -n)

echo "runsc logs: removed ${removed} file(s), $((freed / 1048576)) MB; now $((used / 1048576)) MB (cap ${cap_mb} MB)"
if [ "$used" -gt "$cap_bytes" ]; then
  echo "runsc logs: still over the cap -- what is left is younger than ${min_age_min} minutes, or not removable by $(id -un)" >&2
fi
exit 0
