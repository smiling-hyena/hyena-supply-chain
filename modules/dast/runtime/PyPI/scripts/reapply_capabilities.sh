#!/usr/bin/env bash
# Grant the file capabilities the non-root PyPI pipeline needs, and keep them granted.
#
# A file capability lives on the binary. When a package upgrade replaces the binary the
# capability is gone, and nothing says so: once unattended-upgrades replaced
# python3.12 on the analysis VM, the sinkhole could no longer bind 53/80/443, and every
# PyPI run after that would have gone out with no sinkhole at all. Turning automatic
# upgrades off trades that for missing security fixes on a machine that runs hostile
# code, so instead this runs again after every dpkg invocation.
#
#   sudo ./scripts/reapply_capabilities.sh             grant once
#   sudo ./scripts/reapply_capabilities.sh --install   grant, and re-grant after every upgrade
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Usage: sudo ./scripts/reapply_capabilities.sh [--install]" >&2
  exit 1
fi

HOOK_BIN=/usr/local/sbin/hyena-dast-reapply-capabilities
HOOK_CONF=/etc/apt/apt.conf.d/99hyena-dast-capabilities

grant() {
  # pcap: let the non-root pipeline start tcpdump
  setcap cap_net_raw,cap_net_admin+ep "$(command -v tcpdump)"
  # sinkhole (network=sinkhole, the default): bind DNS/HTTP/HTTPS on 53/80/443. python3 in a
  # venv is normally a symlink to this same interpreter, so the venv inherits the capability.
  # Resolved on every call, so an upgrade that moves python3 to a new minor version is followed.
  setcap cap_net_bind_service+ep "$(readlink -f "$(command -v python3)")"
  # sinkhole's host-level NAT (catches hardcoded-IP exfil that skips DNS entirely): iptables
  # needs cap_net_admin to manage netfilter rules without full root.
  setcap cap_net_admin,cap_net_raw+ep "$(readlink -f "$(command -v iptables)")"
}

if [[ "${1:-}" == "--install" ]]; then
  # A root-owned copy, not the one in the analysis user's tree: apt runs the hook as
  # root, and a hook the analysis user can edit is a root shell for whatever runs as it.
  install -m 0755 -o root -g root "$0" "$HOOK_BIN"
  # `|| true`: a failed re-grant must never fail the upgrade that triggered it. The
  # pre-flight's sinkhole check is what notices a grant that did not take.
  printf '%s\n' \
    "DPkg::Post-Invoke { \"if [ -x ${HOOK_BIN} ]; then ${HOOK_BIN} || true; fi\"; };" \
    > "$HOOK_CONF"
  chmod 0644 "$HOOK_CONF"
fi

grant
