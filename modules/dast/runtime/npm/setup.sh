#!/bin/bash
# One-shot environment setup for dast-npm. Run once per fresh, isolated
# Ubuntu 22.04+ host/VM before the first ./run.sh (see README.md "safety
# rules" -- this installs a persistent host-level firewall service and
# registers a new Docker runtime, so don't run it anywhere but the
# isolated environment you intend to use for this project). Per-run firewall
# chains replace the legacy persistent service.
#
# Every step checks before it acts, so this is safe to re-run (e.g. after
# a `git pull` that changed sandbox/session.json or sandbox/dast-sinkhole-nat.sh
# -- re-running picks up the new versions).
set -euo pipefail
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive

log() { echo "[*] $*"; }

# Source archives produced on Windows do not preserve Unix executable bits.
# Normalize only trusted orchestration scripts, never collected samples.
chmod +x run.sh analyze.sh collectors/*.sh sandbox/*.sh

# 1. Docker Engine ---------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  log "installing Docker Engine..."
  sudo apt-get update -qq
  sudo apt-get install -y -qq ca-certificates curl gnupg
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq --no-install-recommends \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin
  sudo usermod -aG docker "$USER"
  log "Docker installed -- log out and back in (or run 'newgrp docker') for group membership to take effect"
else
  log "Docker already installed, skipping"
fi

# 2. gVisor (runsc) ---------------------------------------------------------
if ! command -v runsc >/dev/null 2>&1; then
  log "installing gVisor (runsc)..."
  sudo apt-get install -y -qq apt-transport-https gnupg
  curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    | sudo tee /etc/apt/sources.list.d/gvisor.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq runsc
else
  log "gVisor already installed, skipping"
fi

# 3. Go toolchain (only needed to build the syscall observer once) --------
if [ ! -x /usr/local/go/bin/go ]; then
  log "installing Go..."
  GO_VERSION="$(curl -fsSL --retry 3 'https://go.dev/VERSION?m=text' | head -1)"
  GO_ARCHIVE="${GO_VERSION}.linux-amd64.tar.gz"
  GO_CHECKSUM="$(curl -fsSL --retry 3 "https://dl.google.com/go/${GO_ARCHIVE}.sha256")"
  if ! printf '%s\n' "$GO_CHECKSUM" | grep -Eq '^[[:xdigit:]]{64}$'; then
    echo "Invalid Go archive checksum response" >&2
    exit 1
  fi
  GO_TEMP="$(mktemp /tmp/dast-go.XXXXXX.tar.gz)"
  GO_VERIFIED=0
  for attempt in 1 2 3; do
    if curl -fL --retry 3 "https://go.dev/dl/${GO_ARCHIVE}" -o "$GO_TEMP" && \
      printf '%s  %s\n' "$GO_CHECKSUM" "$GO_TEMP" | sha256sum -c -; then
      GO_VERIFIED=1
      break
    fi
    log "Go archive verification failed (attempt ${attempt}/3)"
  done
  if [ "$GO_VERIFIED" -ne 1 ]; then
    rm -f "$GO_TEMP"
    echo "Go archive download failed checksum verification" >&2
    exit 1
  fi
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf "$GO_TEMP"
  rm -f "$GO_TEMP"
else
  log "Go already installed, skipping"
fi
grep -qxF 'export PATH=/usr/local/go/bin:$PATH:$HOME/go/bin' ~/.bashrc 2>/dev/null || \
  echo 'export PATH=/usr/local/go/bin:$PATH:$HOME/go/bin' >> ~/.bashrc
export PATH="/usr/local/go/bin:$PATH:$HOME/go/bin"
sudo ln -sf /usr/local/go/bin/go /usr/local/bin/go
sudo ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt

# 4. Shared traced runtime (runsc-trace and its slots, shared with PyPI): remote
# streaming carries the broad syscall view; the text strace covers chmod/sleep,
# which seccheck does not expose.
if ! command -v python3 >/dev/null 2>&1; then
  sudo apt-get install -y -qq python3
fi
sudo bash ../scripts/install-runsc-log-cleanup.sh "$(id -un)"
# runsc-trace carries --strace for npm as well as PyPI, limited to the syscalls the
# readers use (--mode supplemental below). A crashed run leaves its files behind, and
# on an analysis VM that can grow until it fills the disk. The same
# rotation backstop, and the same size cap and age sweep cron PyPI's setup installs (one
# installer for both), so a VM provisioned for npm alone is covered as well.
sudo tee /etc/logrotate.d/hyena-dast-runsc >/dev/null <<'ROTATE'
/var/log/runsc/* {
  size 100M
  rotate 0
  missingok
  notifempty
  nocreate
  copytruncate
}
ROTATE
sudo chmod 0644 /etc/logrotate.d/hyena-dast-runsc
# HYENA_DAST_TRACE_SLOTS traced runtimes, each with its own socket, so that many analyses
# can run side by side (scripts/configure_runsc_trace.py). One is the serial layout.
# --mode supplemental: the collectors read only nanosleep/clock_nanosleep/chmod/fchmod/
# fchmodat from the --strace log (README). Without it every syscall was written as text --
# hundreds of MB a run once dependencies installed, which filled the sandbox VM disk.
CHANGE="$(sudo python3 ../scripts/configure_runsc_trace.py --session "$(pwd)/sandbox/session.json" --slots "${HYENA_DAST_TRACE_SLOTS:-1}" --mode supplemental)"
if [ "$CHANGE" = changed ]; then
  sudo systemctl restart docker
  sleep 2
fi

# Plain runsc (no trace session) is run.sh's fallback when the shared trace
# socket is held by another analysis: a runsc-trace container would otherwise
# stream its events into that analysis's collector instead of this run's.
if ! sudo grep -qF '"runsc"' /etc/docker/daemon.json 2>/dev/null; then
  log "registering plain runsc docker runtime (untraced fallback)..."
  sudo runsc install
  sudo systemctl restart docker
  sleep 2
else
  log "plain runsc runtime already registered, skipping"
fi

# 5. syscall observer binary (Falco replacement, see sandbox/trace-collector/)
# Rebuilds whenever the binary is missing OR any source file is newer than it
# -- a plain existence check (like this used to be) would keep running a
# stale binary forever after a `git pull` that changes main.go/go.mod.
TC_BIN=sandbox/trace-collector/trace-collector
TC_STALE=0
[ -x "$TC_BIN" ] || TC_STALE=1
if [ "$TC_STALE" -eq 0 ]; then
  for f in sandbox/trace-collector/main.go sandbox/trace-collector/go.mod sandbox/trace-collector/go.sum sandbox/trace-collector/pointspb/*.go; do
    [ "$f" -nt "$TC_BIN" ] && TC_STALE=1 && break
  done
fi
if [ "$TC_STALE" -eq 1 ]; then
  log "building trace-collector (source changed or binary missing)..."
  (cd sandbox/trace-collector && go build -o trace-collector .)
else
  log "trace-collector already built and up to date, skipping"
fi

# 6. network sinkhole prerequisites -----------------------------------------
if [ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo 0)" != "1" ]; then
  log "enabling br_netfilter (needed for the sinkhole's hairpin NAT -- see dast-sinkhole-nat.sh)..."
  sudo modprobe br_netfilter
  grep -qxF 'br_netfilter' /etc/modules-load.d/br_netfilter.conf 2>/dev/null || \
    echo 'br_netfilter' | sudo tee -a /etc/modules-load.d/br_netfilter.conf >/dev/null
  echo 'net.bridge.bridge-nf-call-iptables=1' | sudo tee /etc/sysctl.d/99-dast-bridge-nf.conf >/dev/null
  sudo sysctl -p /etc/sysctl.d/99-dast-bridge-nf.conf >/dev/null
else
  log "br_netfilter already enabled, skipping"
fi

# 7. IP-hardcode-bypass defense, installed/torn down per run ----------------
# Used to be a single fixed rule loaded once at boot via a systemd service --
# now each run gets its own network/IPs (see run.sh) and installs/removes its
# own NAT chain directly via `sudo sandbox/dast-sinkhole-nat.sh`, so there's
# no longer a static rule to keep resident. The sudoers grant below (step 8)
# is what makes that non-interactive call work without root.
if systemctl is-enabled --quiet dast-sinkhole-nat.service 2>/dev/null; then
  log "removing old dast-sinkhole-nat systemd service (superseded by per-run install/teardown)..."
  sudo systemctl disable --now dast-sinkhole-nat.service
  sudo rm -f /etc/systemd/system/dast-sinkhole-nat.service
  sudo systemctl daemon-reload
fi
chmod +x sandbox/dast-sinkhole-nat.sh

# 8. passwordless sudo for packet capture -----------------------------------
# collectors/tcpdump.sh runs `sudo -n tcpdump ...` / `sudo -n kill -INT ...`
# (non-interactive -- a password prompt would just hang run.sh). Without this,
# network.pcap silently never gets created: run.sh's wait loop for the pcap
# file just times out and moves on, with no error.
#
# Scoped to tcpdump.sh's actual invocation shape (some docker bridge, a
# `host <ip>` filter, output ending in network.pcap) rather than left wide
# open, but not pinned to this project's exact bridge interface or wrapped in
# a process-checking kill script either -- this project's own precondition is
# that it only ever runs on a host dedicated to it (see README "safety rules"),
# so "another project's docker bridge is also on this box" is already outside
# that contract. Sudo here is scoped to a plausible-looking tcpdump/kill
# invocation, not hardened against a threat model this project already
# assumes away.
SUDOERS_FILE=/etc/sudoers.d/dast-npm-tcpdump
# `sudo test`, not a plain `[ -f ]` -- /etc/sudoers.d is 0750 root:root, so an
# unprivileged existence check silently reports "missing" every time (permission
# denied on the directory), defeating the skip-if-exists check below.
if ! sudo test -f "$SUDOERS_FILE"; then
  log "granting passwordless sudo for tcpdump (collectors/tcpdump.sh needs it)..."
  # type -P (not `command -v`) -- `kill` is also a shell builtin, and sudoers
  # needs the external binary's fully-qualified path either way.
  TCPDUMP_BIN="$(type -P tcpdump || echo /usr/sbin/tcpdump)"
  KILL_BIN="$(type -P kill || echo /usr/bin/kill)"
  RUN_USER="$(id -un)"
  printf '%s ALL=(root) NOPASSWD: %s -i br-* host * -w */network.pcap, %s -INT [0-9]*\n' \
    "$RUN_USER" "$TCPDUMP_BIN" "$KILL_BIN" \
    | sudo tee "$SUDOERS_FILE" >/dev/null
  sudo chmod 0440 "$SUDOERS_FILE"
  sudo visudo -cf "$SUDOERS_FILE" >/dev/null || { sudo rm -f "$SUDOERS_FILE"; log "sudoers syntax check failed for $SUDOERS_FILE -- removed, fix manually"; exit 1; }
else
  log "tcpdump sudoers entry already exists, skipping"
fi

# 9. passwordless sudo for the per-run sinkhole NAT chain --------------------
# sandbox/dast-sinkhole-nat.sh calls `sudo iptables` itself (see
# that file) so run.sh doesn't need to run as root as a whole. Scoped to the
# chain-name prefix (DAST_SH_*) and PREROUTING jump/delete shape that script
# actually uses -- same tradeoff as the tcpdump grant above: this project's
# own precondition (dedicated, isolated host) is already outside the threat
# model where "some other chain happens to match this glob" matters.
SINKHOLE_SUDOERS_FILE=/etc/sudoers.d/dast-npm-sinkhole-nat
if ! sudo test -f "$SINKHOLE_SUDOERS_FILE"; then
  log "granting passwordless sudo for the sinkhole NAT chain (sandbox/dast-sinkhole-nat.sh needs it)..."
  IPTABLES_BIN="$(type -P iptables || echo /sbin/iptables)"
  RUN_USER="$(id -un)"
  {
    printf '%s ALL=(root) NOPASSWD: %s -t nat -N DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -F DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -A DAST_SH_* *\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -C PREROUTING -s * -j DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -I PREROUTING -s * -j DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -D PREROUTING -s * -j DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -t nat -X DAST_SH_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -N DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -F DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -A DAST_EG_* *\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -C FORWARD -s * -j DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -I FORWARD -s * -j DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -D FORWARD -s * -j DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -X DAST_EG_*\n' "$RUN_USER" "$IPTABLES_BIN"
  } | sudo tee "$SINKHOLE_SUDOERS_FILE" >/dev/null
  sudo chmod 0440 "$SINKHOLE_SUDOERS_FILE"
  sudo visudo -cf "$SINKHOLE_SUDOERS_FILE" >/dev/null || { sudo rm -f "$SINKHOLE_SUDOERS_FILE"; log "sudoers syntax check failed for $SINKHOLE_SUDOERS_FILE -- removed, fix manually"; exit 1; }
else
  log "sinkhole-nat sudoers entry already exists, skipping"
fi

# The npm registry front listens on this run's bridge gateway. On hosts with
# INPUT default DROP, its single container needs a scoped allow rule. The
# analysis user has Docker access but should not require general sudo access.
FRONT_SUDOERS_FILE=/etc/sudoers.d/dast-npm-registry-front
if ! sudo test -f "$FRONT_SUDOERS_FILE"; then
  log "granting passwordless sudo for the per-run npm registry front..."
  IPTABLES_BIN="$(type -P iptables || echo /sbin/iptables)"
  RUN_USER="$(id -un)"
  {
    printf '%s ALL=(root) NOPASSWD: %s -w 10 -S INPUT\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -w 10 -I INPUT -s * -d * -p tcp --dport 8443 -m comment --comment hyena-npm-front-* -j ACCEPT\n' "$RUN_USER" "$IPTABLES_BIN"
    printf '%s ALL=(root) NOPASSWD: %s -w 10 -D INPUT -s * -d * -p tcp --dport 8443 -m comment --comment hyena-npm-front-* -j ACCEPT\n' "$RUN_USER" "$IPTABLES_BIN"
  } | sudo tee "$FRONT_SUDOERS_FILE" >/dev/null
  sudo chmod 0440 "$FRONT_SUDOERS_FILE"
  sudo visudo -cf "$FRONT_SUDOERS_FILE" >/dev/null || { sudo rm -f "$FRONT_SUDOERS_FILE"; log "sudoers syntax check failed for $FRONT_SUDOERS_FILE -- removed, fix manually"; exit 1; }
fi

# sandbox/reap-orphans.sh lists the sinkhole PREROUTING jumps to find chains an
# abandoned run left behind. Listing is read-only; removal goes through
# dast-sinkhole-nat.sh's own grant above. A file of its own so hosts set up
# before the reaper existed get it without touching the existing grants.
REAPER_SUDOERS_FILE=/etc/sudoers.d/dast-npm-reaper
if ! sudo test -f "$REAPER_SUDOERS_FILE"; then
  log "granting passwordless sudo to list sinkhole NAT jumps (sandbox/reap-orphans.sh needs it)..."
  IPTABLES_BIN="$(type -P iptables || echo /sbin/iptables)"
  printf '%s ALL=(root) NOPASSWD: %s -w 10 -t nat -S PREROUTING\n' "$(id -un)" "$IPTABLES_BIN" \
    | sudo tee "$REAPER_SUDOERS_FILE" >/dev/null
  sudo chmod 0440 "$REAPER_SUDOERS_FILE"
  sudo visudo -cf "$REAPER_SUDOERS_FILE" >/dev/null || { sudo rm -f "$REAPER_SUDOERS_FILE"; log "sudoers syntax check failed for $REAPER_SUDOERS_FILE -- removed, fix manually"; exit 1; }
else
  log "reaper sudoers entry already exists, skipping"
fi

# Provisioning images -- the sandbox base and the dnsmasq/netsim sidecars, the
# only builds that need the network. run.sh builds the per-run image on top of
# the base with --network=none and stops when any of these is missing or older
# than its source. Always run: Docker's layer cache makes an unchanged rebuild
# cheap, and it refreshes the stamps run.sh checks.
chmod +x sandbox/build-base.sh
log "building provisioning images (sandbox base, dnsmasq, netsim)..."
sandbox/build-base.sh || sudo sandbox/build-base.sh

log "done. If this is a fresh Docker install, log out/in first (group membership) -- then: ./run.sh /samples/<local-tarball>"
