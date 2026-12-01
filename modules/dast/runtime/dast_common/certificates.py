"""OpenSSL leaf issuance for isolated HTTPS sinkholes.

Callers own CA provisioning, certificate lifetime, and cache synchronization.
"""

import hashlib
import re
import subprocess
from pathlib import Path

_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
OPENSSL_TIMEOUT = 15


def safe_host(hostname: str | None) -> str:
    """Keep untrusted SNI out of OpenSSL subject and extension syntax."""
    if hostname and _SAFE_HOSTNAME_RE.fullmatch(hostname):
        return hostname
    return "invalid-sni.invalid"


def issue_leaf_certificate(
    hostname: str,
    workspace: Path,
    ca_pem: Path,
    ca_key: Path,
    *,
    days: int,
) -> tuple[str, str]:
    """Return certificate/key paths; raise OSError if issuance fails.

    Serialize calls sharing a CA/workspace (OpenSSL updates the CA serial file).
    Hash filenames to avoid long-name truncation collisions and path syntax.
    """
    hostname = safe_host(hostname)
    stem = hashlib.sha256(hostname.encode("ascii")).hexdigest()
    key, csr, cert, ext = (
        workspace / f"leaf-{stem}{suffix}" for suffix in (".key", ".csr", ".pem", ".ext")
    )
    # The CA serial goes in the workspace, not next to the CA. -CAcreateserial alone
    # writes it beside the CA certificate, and the netsim sidecar keeps its CA at
    # /cert.pem on a read-only root with only /tmp writable -- so issuance failed
    # there, and every HTTPS request through the sinkhole failed with it.
    serial = workspace / "ca.srl"
    ext.write_text(
        f"subjectAltName=DNS:{hostname}\nextendedKeyUsage=serverAuth\n", encoding="utf-8"
    )
    commands = [
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={hostname}"],
        ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem),
         "-CAkey", str(ca_key), "-CAserial", str(serial), "-CAcreateserial",
         "-out", str(cert),
         "-days", str(days), "-extfile", str(ext)],
    ]
    try:
        for command in commands:
            subprocess.run(command, check=True, capture_output=True, timeout=OPENSSL_TIMEOUT)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise OSError("OpenSSL leaf certificate issuance failed") from exc
    return str(cert), str(key)
