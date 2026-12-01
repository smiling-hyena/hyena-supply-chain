#!/usr/bin/env bash
set -u
check() { if command -v "$1" >/dev/null 2>&1; then echo "[OK] $1"; else echo "[WARN] $1 unavailable"; fi; }
check docker
check runsc
check dast-trace-collector
check flock
check python3
if python3 -m pip --version >/dev/null 2>&1; then echo "[OK] pip3"; else echo "[WARN] pip3 unavailable"; fi
check tcpdump
check openssl
check iptables
check virsh
check qemu-img
check clang
check llvm-config
check bpftool
check nft
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then echo "[OK] cgroup v2"; else echo "[WARN] cgroup v2 unavailable"; fi
if [ -e /dev/kvm ]; then echo "[OK] /dev/kvm"; else echo "[WARN] /dev/kvm unavailable (nested virtualization is required inside a VM)"; fi
if virsh -c qemu:///system list >/dev/null 2>&1; then echo "[OK] libvirt system connection"; else echo "[WARN] libvirt system connection unavailable"; fi
if docker info >/dev/null 2>&1; then echo "[OK] Docker daemon"; else echo "[WARN] Docker daemon unavailable"; fi
if docker info --format '{{json .Runtimes}}' 2>/dev/null | grep -q 'runsc'; then echo "[OK] runsc Docker runtime"; else echo "[WARN] runsc Docker runtime unavailable"; fi
if grep -q '"runsc-trace"' /etc/docker/daemon.json 2>/dev/null && grep -q 'pod-init-config=.*npm/sandbox/session.json' /etc/docker/daemon.json 2>/dev/null; then echo "[OK] PyPI gVisor remote sink runtime"; else echo "[WARN] PyPI gVisor remote sink runtime unavailable"; fi
image_repository="${PYPI_SANDBOX_IMAGE_REPOSITORY:-dast-pypi-sandbox}"
for version in 3.8 3.9 3.10 3.11 3.12 3.13; do
  image="${image_repository}:${version}"
  if docker image inspect "$image" >/dev/null 2>&1; then
    echo "[OK] $image"
  else
    echo "[WARN] $image unavailable (run: make sandbox-images)"
  fi
done
echo "[INFO] PyPI sandbox memory: ${PYPI_SANDBOX_MEMORY:-1g}"
echo "[INFO] PyPI sandbox /tmp tmpfs: ${PYPI_SANDBOX_TMPFS_SIZE:-1g}"
