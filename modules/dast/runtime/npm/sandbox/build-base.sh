#!/bin/bash
# Builds the npm runtime's provisioning images: the analysis sandbox base plus
# the two sidecars (dnsmasq, netsim).
#
# Run this once per analysis VM, before run.sh, and again when run.sh says one of
# these images is older than its source. They are kept out of run.sh on
# purpose: they are the only builds here that need network access (Debian and
# Alpine packages), while every per-run build stays `--network=none`. No package
# under analysis is present at this point -- this only provisions images.
#
# Safe to re-run: Docker reuses cached layers, and the CA is only generated once.
# Usage: sandbox/build-base.sh [base-tag]
set -euo pipefail
cd "$(dirname "$0")"
# Must match the FROM line in sandbox/Dockerfile and BASE_IMAGE in run.sh.
TAG="${1:-dast-npm/base:1}"
DNS_TAG="dast-npm/dnsmasq"
NETSIM_TAG="dast-npm/netsim"

# The CA is generated per environment on first use (see generate-ca.sh) and is
# not in git, so on a fresh VM it does not exist yet -- and the base image is
# the thing that has to trust it, for curl/wget as opposed to Node.
./generate-ca.sh

# DAST_BUILD_PULL=0 builds from what is already on the machine. The cloud analysis VM
# has no outbound network, and its image carries the base images and a warm layer cache
# (the VM image build script), so a rebuild there replaces only the per-machine CA layers.
# `--pull` would make that rebuild fail on the registry check.
PULL=(--pull)
if [ "${DAST_BUILD_PULL:-1}" = 0 ]; then PULL=(); fi

echo "[*] building $TAG (needs network access unless DAST_BUILD_PULL=0 and the layers are cached)..."
docker build "${PULL[@]}" -t "$TAG" -f base.Dockerfile .

echo "[*] building $DNS_TAG..."
docker build -t "$DNS_TAG" dnsmasq

echo "[*] building $NETSIM_TAG..."
# The netsim Dockerfile expects a context shaped like the full
# repository: dast_common/ beside npm/. That shape only exists on the shared VM layout;
# on the flat one dast_common is a copy inside this tree (see hyena_dast.vm_layout).
# So the context is assembled here from whichever is present, and holds only the six
# files the image needs -- which is also what the .dockerignore allows (netsim.py
# imports certificates and request_evidence).
if [ -d ../../dast_common ]; then COMMON_DIR=../../dast_common; else COMMON_DIR=../dast_common; fi
if [ ! -f "$COMMON_DIR/certificates.py" ]; then
  echo "[!] dast_common not found beside or inside the npm runtime -- re-run the runtime sync" >&2
  exit 1
fi
NETSIM_CONTEXT="$(mktemp -d)"
trap 'rm -rf "$NETSIM_CONTEXT"' EXIT
mkdir -p "$NETSIM_CONTEXT/dast_common" "$NETSIM_CONTEXT/npm/sandbox/netsim"
cp "$COMMON_DIR/__init__.py" "$COMMON_DIR/certificates.py" "$COMMON_DIR/request_evidence.py" "$NETSIM_CONTEXT/dast_common/"
cp netsim/netsim.py "$NETSIM_CONTEXT/npm/sandbox/netsim/"
cp netsim-ca.pem netsim-ca-key.pem "$NETSIM_CONTEXT/npm/sandbox/"
docker build -t "$NETSIM_TAG" -f netsim/Dockerfile "$NETSIM_CONTEXT"

# run.sh compares these stamps against each image's sources to notice a stale
# sidecar. It cannot rebuild one itself (its own builds are --network=none), so
# the stamps have to be written by the step that actually did the build.
STAMP_DIR="../.build-stamps"
mkdir -p "$STAMP_DIR"
touch "$STAMP_DIR/base" "$STAMP_DIR/dnsmasq" "$STAMP_DIR/netsim"

echo "[+] built $TAG, $DNS_TAG, $NETSIM_TAG"
