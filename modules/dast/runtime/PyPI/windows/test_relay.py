from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path

import pytest
from PyPI.windows import relay


def _host(tmp_path: Path) -> relay.RemoteWindowsHost:
    identity = tmp_path / "id_ed25519"
    known_hosts = tmp_path / "known_hosts"
    identity.write_text("synthetic private key placeholder", encoding="utf-8")
    known_hosts.write_text("win.example.invalid synthetic-host-key", encoding="utf-8")
    return relay.RemoteWindowsHost(
        destination="dast-runner@10.0.0.42",
        identity_file=identity,
        known_hosts_file=known_hosts,
        runtime_root=relay.PurePosixPath("/opt/hyena/dast"),
    )


def test_config_requires_pinned_host_identity(tmp_path: Path) -> None:
    config = tmp_path / "windows-remote.json"
    config.write_text(
        json.dumps(
            {
                "destination": "dast-runner@10.0.0.42",
                "identity_file": str(tmp_path / "missing-key"),
                "known_hosts_file": str(tmp_path / "missing-hosts"),
                "runtime_root": "/opt/hyena/dast",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(relay.RelayError, match="identity is missing"):
        relay.RemoteWindowsHost.from_json(config)


def test_relay_uses_strict_ssh_pulls_report_and_cleans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "synthetic-1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"synthetic wheel placeholder")
    output = tmp_path / "out" / "report.json"
    analysis_id = uuid.uuid4()
    calls: list[list[str]] = []

    def fake_run(argv: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
        del timeout
        calls.append(argv)
        command = argv[-1]
        if argv[0] == "ssh" and "PyPI/dast-win" in command:
            return subprocess.CompletedProcess(argv, 0, f"analysis_id : {analysis_id}\n", "")
        if argv[0] == "scp" and argv[-2].endswith("/report.json"):
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text('{"schema_version":"2.0"}', encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(relay, "_run", fake_run)

    relay.relay_analysis(
        artifact,
        output,
        package="synthetic",
        version="1.0",
        analysis_id=analysis_id,
        timeout=120,
        host=_host(tmp_path),
    )

    assert json.loads(output.read_text(encoding="utf-8"))["schema_version"] == "2.0"
    assert all("StrictHostKeyChecking=yes" in call for call in calls)
    run = next(call[-1] for call in calls if "PyPI/dast-win" in call[-1])
    assert "cd /opt/hyena/dast" in run
    assert f"--analysis-id {analysis_id}" in run
    assert "--package synthetic" in run
    cleanup = calls[-1][-1]
    assert f"/opt/hyena/dast/samples/windows/{analysis_id}" in cleanup
    assert f"/opt/hyena/dast/work/windows/{analysis_id}" in cleanup
    assert f"/opt/hyena/dast/work/windows/raw/{analysis_id}" in cleanup


def test_relay_cleans_remote_files_when_guest_run_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = tmp_path / "synthetic-1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"synthetic")
    analysis_id = uuid.uuid4()
    calls: list[list[str]] = []

    def fake_run(argv: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
        del timeout
        calls.append(argv)
        if argv[0] == "ssh" and "PyPI/dast-win" in argv[-1]:
            return subprocess.CompletedProcess(argv, 1, "", "guest failed")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(relay, "_run", fake_run)

    with pytest.raises(relay.RelayError, match="did not produce"):
        relay.relay_analysis(
            artifact,
            tmp_path / "report.json",
            package="synthetic",
            version=None,
            analysis_id=analysis_id,
            timeout=120,
            host=_host(tmp_path),
        )

    assert calls[-1][0] == "ssh"
    assert calls[-1][-1].startswith("rm -rf -- ")
