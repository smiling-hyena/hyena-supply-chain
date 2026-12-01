from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactManifest,
    DastInput,
    Ecosystem,
    PackageRef,
    PreparedArtifact,
    ProducerInfo,
    SignalBundle,
    StageOutcome,
)
from hyena_dast import DastRuntimeConfig, MultipassPypiExecutor, pypi_relay
from hyena_dast import multipass_pypi_executor as mp
from hyena_pipeline import LocalArtifactStore

# The report-reconstruction path (`pypi_adapter._import_analysis_report`) imports the
# real, pure-pydantic `PyPI.backend.app.schemas` module -- tests that exercise it need a
# genuine npm/+PyPI/ sibling pair on disk, not an empty synthetic directory, so they
# point at this repo's own runtime checkout instead of a tmp_path fixture.
REAL_RUNTIME_ROOT = Path(__file__).resolve().parents[2] / "modules" / "dast" / "runtime"


class _FakeTransport:
    def __init__(self, report_json: str, analysis_id: str) -> None:
        self.report_json = report_json
        self.analysis_id = analysis_id
        self.commands: list[str] = []
        self.pushes: list[tuple[Path, str]] = []
        self.pulls: list[tuple[str, Path]] = []

    @property
    def target(self) -> str:
        return "fake-linux-dast-host"

    def exec(self, script: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        self.commands.append(script)
        stdout = ""
        if "PyPI/dast-win route" in script:
            stdout = json.dumps(
                {
                    "target": "windows",
                    "tier": "T3",
                    "reason": "synthetic Windows wheel",
                    "signal_type": "py-windows-only-execution",
                    "evidence": [],
                }
            )
            return subprocess.CompletedProcess(["ssh"], 10, stdout, "")
        if "PyPI/dast-win-relay" in script:
            match = re.search(r"--analysis-id ([0-9a-f-]{36})", script)
            assert match is not None
            self.analysis_id = match.group(1)
            self.report_json = _minimal_report_json(self.analysis_id)
            stdout = "[+] done: /remote/work/results/windows-report.json\n"
        return subprocess.CompletedProcess(["ssh"], 0, stdout, "")

    def push(self, local_path: Path, remote_path: str) -> None:
        self.pushes.append((local_path, remote_path))

    def pull_file(self, remote_path: str, local_path: Path) -> None:
        self.pulls.append((remote_path, local_path))
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_text(self.report_json, encoding="utf-8")

    def pull_dir(self, remote_path: str, local_parent: Path) -> None:
        raise AssertionError(f"unexpected directory pull: {remote_path} -> {local_parent}")


def _dast_input(
    tmp_path: Path, ecosystem: Ecosystem, *, extracted_root: Path | None = None
) -> tuple[DastInput, LocalArtifactStore]:
    store = LocalArtifactStore(tmp_path / "data" / "source-store")
    package = PackageRef(ecosystem=ecosystem, name="synthetic-probe", version="0.1.0")
    analysis_id = uuid4()
    reference = store.store_stream(
        analysis_id=analysis_id,
        package=package,
        filename="synthetic_probe-0.1.0-py3-none-any.whl",
        media_type="application/zip",
        chunks=[b"harmless synthetic wheel bytes"],
    )
    artifact = ArtifactManifest(
        artifact_id=analysis_id,
        source_event_id="fixture:1",
        package=package,
        filename="synthetic_probe-0.1.0-py3-none-any.whl",
        distribution_type="pypi-wheel",
        download_url="https://synthetic.invalid/synthetic-probe.whl",
        artifact_reference=reference,
    )
    producer = ProducerInfo(name="synthetic-sast", version="1")
    extracted_uri = (
        extracted_root.as_uri() if extracted_root is not None else "file:///synthetic/not-opened"
    )
    prepared = PreparedArtifact(
        artifact=artifact, outcome=StageOutcome.SUCCEEDED, extracted_root=extracted_uri
    )
    sast = SignalBundle(
        artifact_id=artifact.artifact_id, producer=producer, outcome=StageOutcome.SUCCEEDED
    )
    return DastInput(prepared_artifact=prepared, sast_signals=sast), store


def _extracted_sdist_tree(tmp_path: Path) -> Path:
    """Mimic an extracted PyPI dump: a real sdist source tree
    (setup.py/PKG-INFO) nested under an unpredictable discovery-date wrapper, exactly
    like the real extracted samples this executor has to handle."""
    source_root = tmp_path / "extracted" / "2023-02-27-evil-v9.41" / "evil-9.41"
    source_root.mkdir(parents=True)
    (source_root / "setup.py").write_text("from setuptools import setup\nsetup(name='evil')\n")
    (source_root / "PKG-INFO").write_text("Metadata-Version: 2.1\nName: evil\nVersion: 9.41\n")
    (source_root / "evil").mkdir()
    (source_root / "evil" / "__init__.py").write_text("")
    return source_root.parents[1]  # the "extracted" root Preparer would report


def _minimal_report_json(artifact_id: object) -> str:
    return json.dumps(
        {
            "analysis_id": str(artifact_id),
            "package": {"ecosystem": "pypi", "name": "synthetic-probe", "version": "0.1.0"},
            "analysis": {
                "started_at": "2026-08-27T00:00:00+00:00",
                "finished_at": "2026-08-27T00:00:01+00:00",
                "duration_seconds": 1,
                "status": "completed",
            },
            "sandbox": {
                "runtime": "runsc-trace",
                "network_mode": "sinkhole",
                "python_image": "python:3.12-slim",
            },
            "schema_version": "2.0",
            "summary": {},
            "stages": [
                {
                    "name": "install",
                    "status": "completed",
                    "started_at": "2026-08-27T00:00:00+00:00",
                    "finished_at": "2026-08-27T00:00:01+00:00",
                    "duration_seconds": 1,
                    "exit_code": 0,
                },
                {
                    "name": "import",
                    "status": "completed",
                    "started_at": "2026-08-27T00:00:00+00:00",
                    "finished_at": "2026-08-27T00:00:01+00:00",
                    "duration_seconds": 1,
                    "exit_code": 0,
                },
            ],
            "behavior": {},
            "filesystem_diff": {"created": [], "modified": [], "deleted": []},
            "resource_usage": {},
            "collector_status": {"pcap": "success (1 frame, 1 parsed IP packets, 1 flows)"},
            "errors": [],
        }
    )


def _linux_route():
    return mp.pypi_adapter.platform_verdict_from_payload(
        {"target": "linux", "reason": "synthetic Linux route"}, REAL_RUNTIME_ROOT
    )


def test_execute_rejects_non_pypi_ecosystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    value, store = _dast_input(tmp_path, Ecosystem.NPM)
    (tmp_path / "runtime" / "npm").mkdir(parents=True)
    (tmp_path / "runtime" / "PyPI").mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=tmp_path / "runtime",
        work_root=tmp_path / "data" / "dast-work",
        execution_enabled=True,
        artifact_store=store,
    )

    def _never(*args: object, **kwargs: object) -> None:
        raise AssertionError("subprocess.run must not be called for an unsupported ecosystem")

    monkeypatch.setattr(subprocess, "run", _never)

    bundle = MultipassPypiExecutor().execute(value, config)

    assert bundle.outcome is StageOutcome.UNSUPPORTED
    assert bundle.error and "npm" in bundle.error


def test_run_pypi_analysis_via_multipass_transfers_execs_and_parses_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_root = tmp_path / "data" / "dast-work"
    # The staged local path always carries storage.stage_artifact_reference's opaque
    # "<sha256>.artifact" name, deliberately unlike the real package filename -- this
    # test exists to prove the remote name is derived from `original_filename`, not
    # from this path's own name.
    artifact_path = work_root / "transfer-inbox" / "deadbeef.artifact"
    artifact_path.parent.mkdir(parents=True)
    artifact_path.write_bytes(b"synthetic wheel placeholder")
    runtime_root = REAL_RUNTIME_ROOT
    artifact_id = uuid4()

    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:4] == ["multipass", "exec", "test-vm", "--"] and args[4] == "mkdir":
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ["multipass", "exec"]:
            return subprocess.CompletedProcess(
                args,
                0,
                f"[+] done: /home/ubuntu/dast-pypi-fresh/work/results/{artifact_id}.json\n",
                "",
            )
        if args[1] == "transfer" and str(args[2]).startswith("test-vm:"):
            # transfer-out: multipass writing the result file relative to `cwd`.
            destination = Path(str(kwargs["cwd"])) / args[-1]
            destination.write_text(_minimal_report_json(artifact_id), encoding="utf-8")
            return subprocess.CompletedProcess(args, 2, "", "cannot set permissions")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    report = mp.run_pypi_analysis_via_multipass(
        "synthetic-probe",
        "0.1.0",
        artifact_path,
        artifact_id,
        work_root,
        120,
        original_filename="evil_package-1.0.0-py3-none-any.whl",
        vm_name="test-vm",
        vm_repo="/home/ubuntu/dast-pypi-fresh",
        vm_python="/opt/hyena-v3/.venv/bin/python3",
        runtime_root=runtime_root,
    )

    assert report.analysis["status"] == "completed"
    assert report.stages[0].name == "install"
    assert len(calls) == 5
    mkdir_call, transfer_in, exec_call, transfer_out, cleanup = calls
    # Sample, result and the analysis directory are removed from the VM once pulled.
    assert cleanup[-1] == (
        f"rm -rf -- /home/ubuntu/dast-pypi-fresh/samples/{artifact_id} "
        f"/home/ubuntu/dast-pypi-fresh/work/results/{artifact_id}.json "
        f"/home/ubuntu/dast-pypi-fresh/work/analyses/{report.analysis_id}"
    )
    # The real basename is reused as-is (see `_remote_artifact_name`'s docstring for
    # why renaming a wheel isn't safe to do), staged under an artifact-id subdirectory
    # so reusing it can't collide across runs.
    remote_sample_path = (
        f"/home/ubuntu/dast-pypi-fresh/samples/{artifact_id}/evil_package-1.0.0-py3-none-any.whl"
    )
    # The remote directory is created through the same transport as everything else,
    # so it is a shell command rather than a separate multipass verb.
    assert mkdir_call[:4] == ["multipass", "exec", "test-vm", "--"]
    assert mkdir_call[-1] == f"mkdir -p /home/ubuntu/dast-pypi-fresh/samples/{artifact_id}"
    assert transfer_in == [
        "multipass",
        "transfer",
        str(artifact_path),
        f"test-vm:{remote_sample_path}",
    ]
    assert exec_call[:3] == ["multipass", "exec", "test-vm"]
    remote_command = exec_call[-1]
    assert "cd /home/ubuntu/dast-pypi-fresh" in remote_command
    assert "HYENA_DAST_WORK_ROOT=/home/ubuntu/dast-pypi-fresh/work" in remote_command
    assert "run_offline_analysis.py" in remote_command
    assert f"samples/{artifact_id}/evil_package-1.0.0-py3-none-any.whl" in remote_command
    assert "synthetic-probe" in remote_command
    assert "0.1.0" in remote_command
    assert transfer_out[:2] == ["multipass", "transfer"]
    assert (
        transfer_out[2] == f"test-vm:/home/ubuntu/dast-pypi-fresh/work/results/{artifact_id}.json"
    )


def test_windows_run_goes_through_the_linux_dast_host_and_cleans(
    tmp_path: Path,
) -> None:
    work_root = tmp_path / "data" / "dast-work"
    artifact = work_root / "transfer-inbox" / "opaque.artifact"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"synthetic wheel placeholder")
    artifact_id = uuid4()
    remote_analysis_id = uuid4()
    transport = _FakeTransport(_minimal_report_json(remote_analysis_id), str(remote_analysis_id))

    report = mp.run_windows_analysis_via_dast_host(
        "synthetic-probe",
        "0.1.0",
        artifact,
        artifact_id,
        work_root,
        120,
        original_filename="synthetic_probe-0.1.0-cp312-cp312-win_amd64.whl",
        transport=transport,
        vm_repo="/home/hyena/dast",
        runtime_root=REAL_RUNTIME_ROOT,
    )

    assert report.analysis_id == transport.analysis_id
    assert transport.pushes == [
        (
            artifact,
            "/home/hyena/dast/samples/windows-relay/"
            f"{artifact_id}/synthetic_probe-0.1.0-cp312-cp312-win_amd64.whl",
        )
    ]
    run = next(command for command in transport.commands if "PyPI/dast-win-relay" in command)
    assert "--out /home/hyena/dast/work/results/windows-" in run
    assert "--config /etc/hyena-dast/windows-remote.json" in run
    assert f"--analysis-id {transport.analysis_id}" in run
    assert transport.pulls[0][0] == (f"/home/hyena/dast/work/results/windows-{artifact_id}.json")
    cleanup = transport.commands[-1]
    assert f"/home/hyena/dast/samples/windows-relay/{artifact_id}" in cleanup
    assert f"/home/hyena/dast/work/results/windows-{artifact_id}.json" in cleanup


def test_windows_remote_transport_requires_report_marker_and_still_cleans(
    tmp_path: Path,
) -> None:
    class _NoReportTransport(_FakeTransport):
        def exec(self, script: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            self.commands.append(script)
            if "PyPI/dast-win-relay" in script:
                return subprocess.CompletedProcess(["ssh"], 1, "", "guest failed before report")
            return subprocess.CompletedProcess(["ssh"], 0, "", "")

    artifact_id = uuid4()
    artifact = tmp_path / "data" / "sample.whl"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"synthetic")
    transport = _NoReportTransport("", str(uuid4()))

    with pytest.raises(RuntimeError, match="did not return a Windows report"):
        mp.run_windows_analysis_via_dast_host(
            "synthetic-probe",
            None,
            artifact,
            artifact_id,
            tmp_path / "data",
            original_filename="synthetic_probe-0.1.0-cp312-cp312-win_amd64.whl",
            transport=transport,
            vm_repo="/home/hyena/dast",
            runtime_root=REAL_RUNTIME_ROOT,
        )

    cleanup = transport.commands[-1]
    assert f"/home/hyena/dast/samples/windows-relay/{artifact_id}" in cleanup
    assert f"/home/hyena/dast/work/results/windows-{artifact_id}.json" in cleanup


def test_platform_routing_runs_on_the_linux_dast_host(tmp_path: Path) -> None:
    artifact_id = uuid4()
    artifact = tmp_path / "synthetic_probe-0.1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"synthetic")
    transport = _FakeTransport("", str(uuid4()))

    route = mp.run_pypi_route_via_dast_host(
        artifact,
        artifact_id,
        original_filename=artifact.name,
        transport=transport,
        vm_repo="/home/hyena/dast",
        vm_python="/opt/hyena-v3/.venv/bin/python3",
        runtime_root=REAL_RUNTIME_ROOT,
    )

    assert route.target == "windows"
    assert transport.pushes == [
        (
            artifact,
            f"/home/hyena/dast/samples/routes/{artifact_id}/{artifact.name}",
        )
    ]
    route_command = next(command for command in transport.commands if "dast-win route" in command)
    assert "cd /home/hyena/dast" in route_command
    assert transport.commands[-1].endswith(
        f"rm -rf -- /home/hyena/dast/samples/routes/{artifact_id}"
    )


def _route_seen_by_the_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route_on_host
) -> dict[str, object]:
    value, store = _dast_input(tmp_path, Ecosystem.PYPI)
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=REAL_RUNTIME_ROOT,
        work_root=work_root,
        execution_enabled=True,
        artifact_store=store,
    )
    received: dict[str, object] = {}

    def fake_bundle(**kwargs):
        received.update(kwargs)
        raise RuntimeError("stop after the call")

    monkeypatch.setattr(mp.pypi_adapter, "build_pypi_signal_bundle", fake_bundle)
    monkeypatch.setattr(mp, "run_pypi_route_via_dast_host", route_on_host)
    with pytest.raises(RuntimeError, match="stop after the call"):
        MultipassPypiExecutor(transport=_FakeTransport("", str(uuid4()))).execute(value, config)
    return received


def test_with_the_windows_runtime_off_the_pod_classifies_without_crossing_to_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Off, the host's answer changes nothing (a Windows-only package is unsupported
    # either way), so no push and exec per PyPI package.
    monkeypatch.delenv("PYPI_WINDOWS_RUNTIME_ENABLED", raising=False)

    received = _route_seen_by_the_adapter(
        tmp_path,
        monkeypatch,
        lambda *a, **kw: pytest.fail("the DAST host must not be asked while Windows is off"),
    )

    assert received["route"] is None  # the adapter's own classifier decides


def test_a_failed_host_classification_falls_back_to_the_pod_classifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # One broken classification step on the VM must not fail every PyPI analysis.
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "1")

    received = _route_seen_by_the_adapter(
        tmp_path,
        monkeypatch,
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("route unavailable")),
    )

    assert received["route"] is None


def test_with_the_windows_runtime_on_the_host_classification_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "1")
    route = _linux_route()

    received = _route_seen_by_the_adapter(tmp_path, monkeypatch, lambda *a, **kw: route)

    assert received["route"] is route


def test_remote_run_carries_the_relay_route_when_there_is_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sinkhole on the VM needs the relay's address, token and this run's key."""

    work_root = tmp_path / "data" / "dast-work"
    artifact_path = work_root / "transfer-inbox" / "deadbeef.artifact"
    artifact_path.parent.mkdir(parents=True)
    artifact_path.write_bytes(b"synthetic wheel placeholder")
    artifact_id = uuid4()
    commands: list[str] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["multipass", "exec"]:
            commands.append(args[-1])
            return subprocess.CompletedProcess(
                args, 0, f"[+] done: /r/work/results/{artifact_id}.json\n", ""
            )
        if args[1] == "transfer" and str(args[2]).startswith("test-vm:"):
            destination = Path(str(kwargs["cwd"])) / args[-1]
            destination.write_text(_minimal_report_json(artifact_id), encoding="utf-8")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    route = pypi_relay.RelayRoute(url="http://10.20.30.6:8765", token="secret-token", key="k1")
    mp.run_pypi_analysis_via_multipass(
        "synthetic-probe",
        "0.1.0",
        artifact_path,
        artifact_id,
        work_root,
        120,
        original_filename="evil_package-1.0.0-py3-none-any.whl",
        vm_name="test-vm",
        vm_repo="/r",
        runtime_root=REAL_RUNTIME_ROOT,
        relay=route,
    )
    run = next(command for command in commands if "run_offline_analysis.py" in command)
    assert "PYPI_REGISTRY_RELAY_URL=http://10.20.30.6:8765" in run
    assert "PYPI_REGISTRY_RELAY_TOKEN=secret-token" in run
    assert "PYPI_REGISTRY_RELAY_KEY=k1" in run


def test_run_pypi_analysis_names_the_wall_clock_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 124 says the cap killed the analysis, not that the analysis broke."""

    work_root = tmp_path / "data" / "dast-work"
    artifact_path = work_root / "transfer-inbox" / "deadbeef.artifact"
    artifact_path.parent.mkdir(parents=True)
    artifact_path.write_bytes(b"synthetic wheel placeholder")
    artifact_id = uuid4()

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["multipass", "exec"] and "run_offline_analysis.py" in args[-1]:
            return subprocess.CompletedProcess(args, 124, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(RuntimeError) as failure:
        mp.run_pypi_analysis_via_multipass(
            "synthetic-probe",
            "0.1.0",
            artifact_path,
            artifact_id,
            work_root,
            120,
            original_filename="evil_package-1.0.0-py3-none-any.whl",
            vm_name="test-vm",
            vm_repo="/home/ubuntu/dast-pypi-fresh",
            vm_python="/opt/hyena-v3/.venv/bin/python3",
            runtime_root=REAL_RUNTIME_ROOT,
        )

    assert "wall-clock cap" in str(failure.value)
    assert "exit=124" in str(failure.value)


def test_execute_stages_artifact_and_builds_bundle_via_injected_analyzer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    value, store = _dast_input(tmp_path, Ecosystem.PYPI)
    runtime_root = REAL_RUNTIME_ROOT
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=runtime_root, work_root=work_root, execution_enabled=True, artifact_store=store
    )

    received: dict[str, object] = {}

    def fake_run_via_multipass(
        package_name,
        package_version,
        artifact_path,
        artifact_id,
        work_root,
        timeout_seconds,
        **kwargs,
    ):
        received.update(
            package_name=package_name,
            package_version=package_version,
            vm_name=kwargs["vm_name"],
            vm_repo=kwargs["vm_repo"],
        )
        return mp.pypi_adapter._import_analysis_report(runtime_root).model_validate_json(
            _minimal_report_json(artifact_id)
        )

    monkeypatch.setattr(mp, "run_pypi_analysis_via_multipass", fake_run_via_multipass)
    monkeypatch.setattr(mp, "run_pypi_route_via_dast_host", lambda *a, **kw: _linux_route())

    executor = MultipassPypiExecutor(vm_name="dast-vm", vm_repo="/home/ubuntu/dast-pypi-fresh")
    bundle = executor.execute(value, config)

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert received["package_name"] == "synthetic-probe"
    assert received["package_version"] == "0.1.0"
    assert received["vm_name"] == "dast-vm"
    assert received["vm_repo"] == "/home/ubuntu/dast-pypi-fresh"


def test_routing_sees_the_published_filename_not_the_staged_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The OS routing reads wheel platform tags from the name; the staged copy has none."""

    value, store = _dast_input(tmp_path, Ecosystem.PYPI)
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=REAL_RUNTIME_ROOT,
        work_root=work_root,
        execution_enabled=True,
        artifact_store=store,
    )
    received: dict[str, object] = {}

    def fake_bundle(**kwargs):
        received.update(kwargs)
        raise RuntimeError("stop after the call")

    monkeypatch.setattr(mp.pypi_adapter, "build_pypi_signal_bundle", fake_bundle)
    monkeypatch.setattr(mp, "run_pypi_route_via_dast_host", lambda *a, **kw: _linux_route())
    with pytest.raises(RuntimeError, match="stop after the call"):
        MultipassPypiExecutor(vm_name="test-vm").execute(value, config)

    assert received["artifact_filename"] == "synthetic_probe-0.1.0-py3-none-any.whl"
    assert Path(str(received["artifact_path"])).name != received["artifact_filename"]


def test_remote_artifact_name_reuses_safe_basenames_verbatim() -> None:
    assert mp._remote_artifact_name("evil_package-1.0.0.tar.gz") == "evil_package-1.0.0.tar.gz"
    assert (
        mp._remote_artifact_name("evil_package-1.0.0-py3-none-any.whl")
        == "evil_package-1.0.0-py3-none-any.whl"
    )


def test_remote_artifact_name_strips_path_traversal() -> None:
    assert mp._remote_artifact_name("../../etc/passwd-1.0.0.tar.gz") == "passwd-1.0.0.tar.gz"


@pytest.mark.parametrize(
    "unsafe_name",
    [
        "not a real wheel filename.whl",  # spaces
        "evil-1.0.0.exe",  # not a package archive extension
        "$(rm -rf /)-1.0.0.tar.gz",  # shell metacharacters
        "",
    ],
)
def test_remote_artifact_name_refuses_unsafe_filenames(unsafe_name: str) -> None:
    """A filename this loose was the real failure this was built to avoid: pip derives
    a wheel's own name/version from its filename and cross-checks that against the
    ``.dist-info`` directory packed *inside* the archive, so a renamed-to-opaque wheel
    is rejected outright regardless of how the opaque name is constructed -- the only
    safe option left is to reuse the real basename and refuse anything that isn't safe
    to reuse as-is, rather than attempt yet another synthesized name."""
    with pytest.raises(mp.UnsafeArtifactFilenameError):
        mp._remote_artifact_name(unsafe_name)


def test_find_pypi_source_root_locates_nested_sdist_tree(tmp_path: Path) -> None:
    extracted_root = _extracted_sdist_tree(tmp_path)
    source_root = mp._find_pypi_source_root(extracted_root)
    assert source_root is not None
    assert (source_root / "setup.py").is_file()
    assert source_root.name == "evil-9.41"


def test_find_pypi_source_root_returns_none_for_wheel_only_content(tmp_path: Path) -> None:
    """A wheel extraction has no setup.py/pyproject.toml/PKG-INFO at all -- the
    executor must fall back to the original artifact_reference bytes for it, not try
    to repack (see `MultipassPypiExecutor.execute`'s own fallback branch)."""
    extracted_root = tmp_path / "extracted"
    dist_info = extracted_root / "evil-9.41.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text("Name: evil\nVersion: 9.41\n")
    assert mp._find_pypi_source_root(extracted_root) is None


def test_build_pypi_sdist_tarball_preserves_source_root_name_as_prefix(tmp_path: Path) -> None:
    source_root = mp._find_pypi_source_root(_extracted_sdist_tree(tmp_path))
    assert source_root is not None
    destination = tmp_path / "out" / "sample.tar.gz"

    mp._build_pypi_sdist_tarball(source_root, destination)

    import tarfile

    with tarfile.open(destination, "r:gz") as archive:
        names = sorted(archive.getnames())
    assert names == [
        "evil-9.41/PKG-INFO",
        "evil-9.41/evil/__init__.py",
        "evil-9.41/setup.py",
    ]


def test_execute_prefers_extracted_source_tree_over_raw_artifact_reference_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When Preparer has already produced a real sdist source tree (the DataDog
    dataset case: artifact_reference is a password-protected zip container, not a
    directly installable file), the executor must repack from that tree instead of
    staging the undecryptable original bytes."""
    extracted_root = _extracted_sdist_tree(tmp_path)
    value, store = _dast_input(tmp_path, Ecosystem.PYPI, extracted_root=extracted_root)
    runtime_root = REAL_RUNTIME_ROOT
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=runtime_root, work_root=work_root, execution_enabled=True, artifact_store=store
    )

    received: dict[str, object] = {}

    def fake_run_via_multipass(package_name, package_version, artifact_path, artifact_id, *a, **kw):
        received["artifact_path"] = artifact_path
        received["original_filename"] = kw["original_filename"]
        return mp.pypi_adapter._import_analysis_report(runtime_root).model_validate_json(
            _minimal_report_json(artifact_id)
        )

    monkeypatch.setattr(mp, "run_pypi_analysis_via_multipass", fake_run_via_multipass)
    monkeypatch.setattr(mp, "run_pypi_route_via_dast_host", lambda *a, **kw: _linux_route())

    bundle = MultipassPypiExecutor().execute(value, config)

    assert bundle.outcome is StageOutcome.SUCCEEDED
    # The recorder is dict[str, object], so the path has to be narrowed before its
    # own attributes are read -- otherwise the type checker only sees `object`.
    repacked = received["artifact_path"]
    assert isinstance(repacked, Path)
    assert str(repacked).endswith(".tar.gz")
    assert (work_root / "repack") in repacked.parents
    assert received["original_filename"] == repacked.name
    with __import__("tarfile").open(repacked, "r:gz") as archive:
        names = sorted(archive.getnames())
    assert names == [
        "evil-9.41/PKG-INFO",
        "evil-9.41/evil/__init__.py",
        "evil-9.41/setup.py",
    ]
