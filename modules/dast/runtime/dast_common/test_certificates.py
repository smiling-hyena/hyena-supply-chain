import shutil
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dast_common import certificates
from npm.sandbox.netsim import netsim
from PyPI.backend.app.sinkhole import Sinkhole


@pytest.mark.parametrize("host", [None, "", "a/O=bad", "a\nbasicConstraints=CA:TRUE"])
def test_untrusted_sni(host):
    assert certificates.safe_host(host) == "invalid-sni.invalid"
    assert netsim._safe_host(host) == "invalid-sni.invalid"


@pytest.mark.parametrize("failure", [
    subprocess.CalledProcessError(1, "openssl"),
    subprocess.TimeoutExpired("openssl", 15),
])
def test_failed_issuance_stops_before_signing(tmp_path, monkeypatch, failure):
    calls = []

    def fail(command, **kwargs):
        calls.append(command)
        raise failure

    monkeypatch.setattr(certificates.subprocess, "run", fail)
    with pytest.raises(OSError, match="issuance failed"):
        certificates.issue_leaf_certificate(
            "example.com", tmp_path, tmp_path / "ca.pem", tmp_path / "ca.key", days=2
        )
    assert len(calls) == 1


@pytest.mark.skipif(shutil.which("openssl") is None, reason="requires OpenSSL")
def test_real_certificates_and_pipeline_caches(tmp_path, monkeypatch):
    sinkhole = Sinkhole(tmp_path, "certificate-test")
    assert sinkhole._generate_ca()
    with ThreadPoolExecutor(max_workers=4) as pool:
        contexts = list(pool.map(sinkhole._leaf_context, ["example.com"] * 4))
    assert all(context is contexts[0] for context in contexts)
    assert isinstance(contexts[0], ssl.SSLContext)

    real_issue = certificates.issue_leaf_certificate
    lifetimes = []

    def issue(hostname, workspace, ca_pem, ca_key, *, days):
        lifetimes.append(days)
        return real_issue(hostname, tmp_path, sinkhole.ca_pem, sinkhole.ca_key, days=days)

    monkeypatch.setattr(netsim, "issue_leaf_certificate", issue)
    monkeypatch.setattr(netsim, "_cert_cache", {})
    with ThreadPoolExecutor(max_workers=4) as pool:
        paths = list(pool.map(netsim._cert_for_host, ["npm.example.com"] * 4))
    assert all(path == paths[0] for path in paths)
    assert lifetimes == [365]
    cert, key = paths[0]
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    result = subprocess.run(
        ["openssl", "verify", "-purpose", "sslserver", "-CAfile", str(sinkhole.ca_pem), cert],
        capture_output=True, check=True,
    )
    assert b"OK" in result.stdout
    decoded = ssl._ssl._test_decode_cert(cert)
    assert ("DNS", "npm.example.com") in decoded["subjectAltName"]
    lifetime = ssl.cert_time_to_seconds(decoded["notAfter"]) - ssl.cert_time_to_seconds(
        decoded["notBefore"]
    )
    assert lifetime == 365 * 86400


def test_long_hostnames_have_distinct_bounded_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(certificates.subprocess, "run", lambda *a, **kw: None)
    paths = [
        certificates.issue_leaf_certificate(
            "a" * 100 + suffix, tmp_path, Path("ca.pem"), Path("ca.key"), days=2
        )[0]
        for suffix in (".one.example", ".two.example")
    ]
    assert paths[0] != paths[1]
    assert all(len(Path(path).name) < 100 for path in paths)


def test_ca_serial_is_written_in_the_workspace(tmp_path, monkeypatch):
    """netsim's CA sits on a read-only root; the serial must not go beside it."""
    calls = []
    monkeypatch.setattr(certificates.subprocess, "run", lambda command, **kw: calls.append(command))
    certificates.issue_leaf_certificate(
        "example.com", tmp_path, Path("/cert.pem"), Path("/key.pem"), days=2
    )
    sign = calls[1]
    assert sign[sign.index("-CAserial") + 1] == str(tmp_path / "ca.srl")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="requires OpenSSL")
def test_issuance_with_a_read_only_ca_directory(tmp_path):
    (tmp_path / "ca").mkdir()
    sinkhole = Sinkhole(tmp_path / "ca", "serial-test")
    assert sinkhole._generate_ca()
    workspace = tmp_path / "work"
    workspace.mkdir()
    ca_dir = sinkhole.ca_pem.parent
    ca_dir.chmod(0o555)
    try:
        cert, _ = certificates.issue_leaf_certificate(
            "example.com", workspace, sinkhole.ca_pem, sinkhole.ca_key, days=2
        )
    finally:
        ca_dir.chmod(0o755)
    assert Path(cert).is_file()
    assert (workspace / "ca.srl").is_file()
