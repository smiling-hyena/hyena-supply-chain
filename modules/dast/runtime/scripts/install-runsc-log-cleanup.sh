#!/usr/bin/env bash
# Provision what keeps the runsc debug logs from filling the disk.
# Usage (as root): install-runsc-log-cleanup.sh <analysis-user>
#
# npm/setup.sh and PyPI/scripts/setup_ubuntu.sh both call this for the shared
# /var/log/runsc directory; running it twice leaves the same result.
#
# - The log directory belongs to the analysis user. runsc writes its files as
#   root, but removing a file needs write access to the directory, not to the
#   file: with a root-owned directory the strace collector's cleanup and
#   cap-runsc-logs.sh, both running as that user, removed nothing. npm's setup
#   used to leave it root-owned on a VM provisioned for npm alone.
# - A cron that caps the directory every minute with cap-runsc-logs.sh's own
#   limits (2GB, nothing younger than six minutes) and drops files older than two
#   hours every hour. The cron runs the script from this checkout, not a copy, so
#   a runtime sync that updates the script takes effect without re-running setup.
set -euo pipefail

user="${1:?usage: install-runsc-log-cleanup.sh <analysis-user>}"
root=/var/log/runsc
here="$(cd "$(dirname "$0")" && pwd)"

# chown as well as install -d: the directory already exists on a provisioned VM.
install -d -m 0755 "$root"
chown "$user" "$root"

if ! command -v cron >/dev/null 2>&1; then
  # Provisioning can run offline; a missing cron must not abort it, but must be visible.
  apt-get install -y -qq cron || echo "install-runsc-log-cleanup: cron is not installed; the runsc log cap cron will not run" >&2
fi
systemctl enable --now cron || true

# The names earlier provisioning used; replaced by the files below.
rm -f /etc/cron.hourly/hyena-dast-runsc-clean /etc/cron.d/hyena-dast-runsc-cap
cat > /etc/cron.d/hyena-dast-runsc-logs <<CRON
# Installed by scripts/install-runsc-log-cleanup.sh. Bounds the runsc debug logs
# under $root by size every minute and by age every hour.
* * * * * root RUNSC_LOG_DIR=$root bash $here/cap-runsc-logs.sh >/dev/null 2>&1
17 * * * * root find $root -xdev -type f -mmin +120 -delete
CRON
chmod 0644 /etc/cron.d/hyena-dast-runsc-logs
