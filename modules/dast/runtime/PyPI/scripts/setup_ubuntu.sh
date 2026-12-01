#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Usage: sudo ./scripts/setup_ubuntu.sh"
  exit 1
fi

# HYENA_DAST_SKIP_PACKAGES=1 leaves packages alone and does only the configuration below.
# The cloud analysis VM has no outbound network and boots from an image that already
# carries every package (infra/gcp/image/bake.sh). provision_dast_vm.py always sets it.
if [[ "${HYENA_DAST_SKIP_PACKAGES:-0}" != 1 ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  # qemu/libvirt/ovmf: the Windows KVM runtime (PyPI/windows), off unless
  # PYPI_WINDOWS_RUNTIME_ENABLED is set; installed so a baked image can switch it on.
  apt-get install -y ca-certificates curl gnupg lsb-release \
    python3 python3.12-venv python3-pip python3-dev \
    tcpdump libpcap-dev iproute2 nftables iptables clang llvm bpftrace openssl \
    qemu-kvm qemu-utils libvirt-daemon-system libvirt-clients ovmf \
    linux-headers-$(uname -r) jq git golang-go cryptsetup
  # libvirt's packaged "default" network autostarts virbr0 with its own NAT and
  # INPUT rules. The sandbox attestation refuses any INPUT rule it did not expect
  # (firewall_inbound_deny), and the Windows runtime builds its own per-analysis
  # sinkhole bridge instead, so the default network is kept down.
  if command -v virsh >/dev/null 2>&1; then
    virsh -c qemu:///system net-autostart default --disable >/dev/null 2>&1 || true
    virsh -c qemu:///system net-destroy default >/dev/null 2>&1 || true
  fi

  tool_packages=(linux-tools-common)
  if apt-cache show "linux-tools-$(uname -r)" >/dev/null 2>&1; then
    tool_packages+=("linux-tools-$(uname -r)")
  elif apt-cache show linux-tools-generic >/dev/null 2>&1; then
    tool_packages+=(linux-tools-generic)
  fi
  if ! apt-get install -y "${tool_packages[@]}"; then
    echo "WARN: kernel eBPF tools could not be installed; collector will be unavailable"
  fi

  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /etc/apt/keyrings/gvisor.gpg
  printf '%s\n' 'deb [arch=amd64 signed-by=/etc/apt/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases release main' > /etc/apt/sources.list.d/gvisor.list
  apt-get update
  apt-get install -y runsc

  # Ubuntu's docker.io conflicts with the docker-ce/containerd.io that npm/setup.sh installs, and
  # apt aborts the whole run when both are requested. Both ecosystems share one runsc-trace runtime
  # on one host now, so only fall back to docker.io when no Docker is installed at all.
  if ! command -v docker >/dev/null 2>&1; then
    apt-get install -y docker.io
  fi
fi
systemctl enable --now docker
# libvirt is the Windows KVM runtime's, installed only with the packages above. The
# provisioning run on the cloud VM skips packages (HYENA_DAST_SKIP_PACKAGES=1), and an
# unconditional enable stopped this script there before any of the configuration below
# so it is enabled only where it exists.
if systemctl cat libvirtd.service >/dev/null 2>&1; then
  systemctl enable --now libvirtd
fi

install -d -m 0755 /etc/docker
if [[ -f /etc/docker/daemon.json ]]; then
  cp /etc/docker/daemon.json "/etc/docker/daemon.json.backup.$(date +%s)"
fi
# runsc writes these as root, but the analysis user reads them (npm's supplemental strace
# reader), so the directory is theirs.
analysis_user="${SUDO_USER:-$USER}"
analysis_home="$(getent passwd "$analysis_user" | cut -d: -f6)"
# runsc-trace writes a strace per sandboxed stage here, limited to five syscalls (--mode
# supplemental below). What is left behind is a run that failed or was cut off; leftover
# strace output can grow to fill the disk. The installer hands the directory to the analysis
# user and installs the per-minute size cap and the hourly age sweep (scripts/cap-runsc-logs.sh
# keeps its own limits, shared with the pre-run cap in run.sh and PyPI).
bash "$(cd "$(dirname "$0")/../.." && pwd)/scripts/install-runsc-log-cleanup.sh" "$analysis_user"
cat > /etc/logrotate.d/hyena-dast-runsc <<'ROTATE'
/var/log/runsc/* {
  size 100M
  rotate 0
  missingok
  notifempty
  nocreate
  copytruncate
}
ROTATE
chmod 0644 /etc/logrotate.d/hyena-dast-runsc
# Register the shared runsc-trace runtime by merging into daemon.json, never
# overwriting it: other runtimes live in the same file. The npm session config is
# found in either VM layout -- beside PyPI/ on the shared layout, in the npm tree
# under the analysis user's home on the flat one (see hyena_dast.vm_layout).
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ -f "$REPO_ROOT/npm/sandbox/session.json" ]; then
  SESSION="$REPO_ROOT/npm/sandbox/session.json"
else
  SESSION="$analysis_home/dast-npm-fresh/sandbox/session.json"
fi
# The same slot count npm/setup.sh registered; whichever runs last must not undo it.
# --mode supplemental, as npm/setup.sh: whichever setup runs last must not widen the trace.
python3 "$REPO_ROOT/scripts/configure_runsc_trace.py" --session "$SESSION" --slots "${HYENA_DAST_TRACE_SLOTS:-1}" --mode supplemental
systemctl restart docker

# PyPI streams gVisor events to the same trace collector npm uses (one fixed remote-sink socket).
# npm/setup.sh installs a current Go under /usr/local/go; Ubuntu's golang-go (1.22 on 24.04) is
# older than the collector's go.mod (1.23) and cannot fetch a toolchain non-interactively. On the
# cloud VM there is no network at all, so the build uses the module cache the image carries.
GO_BIN="$(command -v go || true)"
[ -x /usr/local/go/bin/go ] && GO_BIN=/usr/local/go/bin/go
[ -n "$GO_BIN" ] || { echo "Go 1.23+ not found (run npm/setup.sh first)" >&2; exit 1; }
if [ -d /opt/hyena/gomodcache ]; then
  export GOMODCACHE=/opt/hyena/gomodcache GOPROXY=off
fi
TRACE_COLLECTOR_SRC="$REPO_ROOT/npm/sandbox/trace-collector"
[ -d "$TRACE_COLLECTOR_SRC" ] || TRACE_COLLECTOR_SRC="$analysis_home/dast-npm-fresh/sandbox/trace-collector"
(cd "$TRACE_COLLECTOR_SRC" && "$GO_BIN" build -o /usr/local/bin/dast-trace-collector .)
# Make the shared socket's lock openable by either service account; flock, not file
# contents, owns it.
install -m 0666 /dev/null /tmp/dast-gvisor-events.lock

# File capabilities for tcpdump, the sinkhole's python3 and iptables. A package upgrade that
# replaces one of those binaries drops its capability silently, so this also installs an apt
# hook that grants them again after every dpkg run (see the script). docker network create/rm
# needs no extra capability beyond the docker group membership this script already assumes.
bash "$(dirname "$0")/reapply_capabilities.sh" --install

# eBPF: let the non-root pipeline start/stop bpftrace without a password prompt
analysis_user="${SUDO_USER:-$USER}"
# libvirt and kvm exist only where the Windows runtime's packages were installed.
analysis_groups=docker
for group in libvirt kvm; do
  if getent group "$group" >/dev/null; then analysis_groups+=",$group"; fi
done
usermod -aG "$analysis_groups" "$analysis_user"
printf '%s\n' "${analysis_user} ALL=(root) NOPASSWD: $(command -v bpftrace), /usr/bin/pkill -x bpftrace" > /etc/sudoers.d/pypi-dast
chmod 0440 /etc/sudoers.d/pypi-dast

chmod +x "$REPO_ROOT/PyPI/dast" "$REPO_ROOT/PyPI/dast-win" "$REPO_ROOT/PyPI/scripts/"*.sh

runsc --version
docker info --format 'Docker {{.ServerVersion}}; runtimes={{json .Runtimes}}'
python3 --version
python3 -m pip --version
echo "Ubuntu environment setup complete. Run ./scripts/check_environment.sh"
echo "Log out and back in before using Docker/libvirt as $analysis_user."
