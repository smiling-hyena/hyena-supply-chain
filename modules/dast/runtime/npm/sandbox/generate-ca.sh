#!/bin/bash
# Generates the sandbox's MITM root CA on first use. Not committed to git
# (see .gitignore) -- a private key in a shared repo gets flagged/blocked by
# GitHub secret scanning regardless of actual risk, and there's no reason to
# share one CA across every clone anyway. Each environment generates and
# keeps its own, once.
#
# netsim.py (sandbox/netsim/) signs per-SNI-hostname leaf certs with this CA
# at request time; sandbox/Dockerfile trusts it via NODE_EXTRA_CA_CERTS so
# TLS clients don't abort the handshake on an unrecognized cert.
set -euo pipefail
cd "$(dirname "$0")"

if [ -f netsim-ca.pem ] && [ -f netsim-ca-key.pem ]; then
  exit 0
fi

openssl req -x509 -newkey rsa:2048 -keyout netsim-ca-key.pem -out netsim-ca.pem \
  -days 3650 -nodes -subj "/CN=dast-npm sandbox CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Don't rely on umask alone for a root CA private key -- a looser umask on the host
# would otherwise leave it group/world-readable to any other local user.
chmod 600 netsim-ca-key.pem

echo "[*] generated new sandbox CA: sandbox/netsim-ca.pem"
