"""The shared certificate issuer, as this repository's runtimes use it.

Upstream moved leaf-certificate issuance into ``dast_common`` so the npm network
simulator and the PyPI sinkhole share one implementation. That implementation must
keep working where the simulator runs: a read-only container root with only /tmp
writable, and the CA itself on the read-only part.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from dast_common import certificates


def test_the_ca_serial_is_written_into_the_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """-CAcreateserial alone writes the serial beside the CA.

    The netsim sidecar keeps its CA at /cert.pem on a read-only root, so the serial
    has to go somewhere writable or every HTTPS request through the sinkhole fails.
    """

    calls: list[list[str]] = []

    def record(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(certificates.subprocess, "run", record)
    workspace = tmp_path / "work"
    workspace.mkdir()

    certificates.issue_leaf_certificate(
        "example.test", workspace, Path("/cert.pem"), Path("/key.pem"), days=1
    )

    signing = next(command for command in calls if "x509" in command)
    serial = signing[signing.index("-CAserial") + 1]
    assert Path(serial).parent == workspace


def test_the_leaf_is_marked_for_server_authentication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without serverAuth, curl and wget refuse the chain while Node accepts it."""

    monkeypatch.setattr(
        certificates.subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0, b"", b""),
    )
    workspace = tmp_path / "work"
    workspace.mkdir()

    certificates.issue_leaf_certificate(
        "example.test", workspace, Path("/cert.pem"), Path("/key.pem"), days=1
    )

    extensions = next(workspace.glob("leaf-*.ext")).read_text(encoding="utf-8")
    assert "extendedKeyUsage=serverAuth" in extensions
