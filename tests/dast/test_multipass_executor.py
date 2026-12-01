from __future__ import annotations

import json
import subprocess
import tarfile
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
from hyena_dast import DastRuntimeConfig, MultipassNpmExecutor, npm_adapter, npm_relay, pypi_relay
from hyena_dast import multipass_executor as mp
from hyena_pipeline import LocalArtifactStore


def _dast_input(
    tmp_path: Path, ecosystem: Ecosystem, *, extracted_root: Path | None = None
) -> tuple[DastInput, LocalArtifactStore]:
    store = LocalArtifactStore(tmp_path / "data" / "source-store")
    package = PackageRef(ecosystem=ecosystem, name="safe-fixture", version="1.0.0")
    analysis_id = uuid4()
    reference = store.store_stream(
        analysis_id=analysis_id,
        package=package,
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        chunks=[b"harmless synthetic bytes"],
    )
    artifact = ArtifactManifest(
        artifact_id=analysis_id,
        source_event_id="fixture:1",
        package=package,
        filename="safe-fixture.tgz",
        distribution_type="tarball",
        download_url="https://synthetic.invalid/safe-fixture.tgz",
        artifact_reference=reference,
    )
    producer = ProducerInfo(name="synthetic-sast", version="1")
    extracted_uri = (
        extracted_root.as_uri() if extracted_root is not None else "file:///synthetic/not-opened"
    )
    prepared = PreparedArtifact(
        artifact=artifact,
        outcome=StageOutcome.SUCCEEDED,
        extracted_root=extracted_uri,
    )
    sast = SignalBundle(
        artifact_id=artifact.artifact_id, producer=producer, outcome=StageOutcome.SUCCEEDED
    )
    return DastInput(prepared_artifact=prepared, sast_signals=sast), store


def _extracted_package_tree(tmp_path: Path) -> Path:
    """Mimic an extracted dump: package.json nested under an
    unpredictable temp-dir wrapper, exactly like the real extracted samples this
    executor has to handle."""
    package_dir = tmp_path / "extracted" / "tmp" / "tmpabc123" / "some-package" / "package"
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text('{"name": "some-package", "version": "1.0.0"}')
    (package_dir / "index.js").write_text("module.exports = {};")
    return package_dir.parents[3]  # the "extracted" root Preparer would report


def test_execute_rejects_non_npm_ecosystem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    value, _ = _dast_input(tmp_path, Ecosystem.PYPI)
    (tmp_path / "runtime").mkdir()
    config = DastRuntimeConfig(
        runtime_root=tmp_path / "runtime",
        work_root=tmp_path / "data" / "dast-work",
        execution_enabled=True,
        artifact_store=LocalArtifactStore(tmp_path / "data" / "source-store"),
    )

    def _never(*args: object, **kwargs: object) -> None:
        raise AssertionError("subprocess.run must not be called for an unsupported ecosystem")

    monkeypatch.setattr(subprocess, "run", _never)

    bundle = MultipassNpmExecutor().execute(value, config)

    assert bundle.outcome is StageOutcome.UNSUPPORTED
    assert bundle.error and "pypi" in bundle.error


def test_run_npm_analysis_via_multipass_transfers_sample_and_copies_logs_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_root = tmp_path / "data" / "dast-work"
    sample = work_root / "samples" / "abc.tgz"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"synthetic tarball placeholder")

    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:2] == ["multipass", "exec"]:
            return subprocess.CompletedProcess(
                args, 0, "[+] done: /home/ubuntu/dast-npm-fresh/logs/run-abc123\n", ""
            )
        if args[2:3] == ["-r"]:
            # Simulate multipass writing the transferred tree relative to `cwd`,
            # exactly like the real sftp transfer does.
            (Path(str(kwargs["cwd"])) / args[-1] / "run-abc123").mkdir(parents=True)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(mp.subprocess, "run", fake_run)

    result = mp.run_npm_analysis_via_multipass(
        tmp_path / "unused-npm-root",
        "/samples/abc.tgz",
        work_root,
        120,
        vm_name="test-vm",
        vm_repo="/home/ubuntu/dast-npm-fresh",
    )

    assert result.returncode == 0
    assert len(calls) == 4
    transfer_in, exec_call, transfer_out, cleanup = calls
    # The staged sample never stays on the sandbox VM. This run id is not run.sh's
    # shape, so its log directory is not touched.
    assert cleanup[:3] == ["multipass", "exec", "test-vm"]
    assert cleanup[-1] == "rm -rf -- /home/ubuntu/dast-npm-fresh/samples/abc.tgz"
    assert transfer_in == [
        "multipass",
        "transfer",
        str(sample),
        "test-vm:/home/ubuntu/dast-npm-fresh/samples/abc.tgz",
    ]
    assert exec_call[:3] == ["multipass", "exec", "test-vm"]
    assert "cd /home/ubuntu/dast-npm-fresh" in exec_call[-1]
    assert "HYENA_DAST_LOG_ROOT=/home/ubuntu/dast-npm-fresh/logs" in exec_call[-1]
    assert "HYENA_DAST_SAMPLES_ROOT=/home/ubuntu/dast-npm-fresh/samples" in exec_call[-1]
    assert "./run.sh /samples/abc.tgz" in exec_call[-1]
    assert transfer_out == [
        "multipass",
        "transfer",
        "-r",
        "test-vm:/home/ubuntu/dast-npm-fresh/logs/run-abc123",
        "logs",
    ]
    assert (work_root / "logs" / "run-abc123").is_dir()
    # The marker is rewritten to a bare "logs/<run_id>" form so the shared
    # npm_adapter.extract_run_id (used later by build_npm_signal_bundle) resolves
    # against the transferred-back local copy, not the VM's absolute path.
    assert result.stdout == "[+] done: logs/run-abc123\n"


def test_execute_stages_artifact_and_builds_bundle_via_injected_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extracted_root = _extracted_package_tree(tmp_path)
    value, store = _dast_input(tmp_path, Ecosystem.NPM, extracted_root=extracted_root)
    (tmp_path / "runtime").mkdir()
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=tmp_path / "runtime",
        work_root=work_root,
        execution_enabled=True,
        artifact_store=store,
    )

    received: dict[str, object] = {}

    def fake_run_via_multipass(
        npm_root,
        sample_path,
        work_root,
        timeout_seconds,
        *,
        vm_name,
        vm_repo,
        mirror_root=None,
        transport=None,
        relay=None,
    ):
        received.update(
            relay=relay,
            vm_name=vm_name,
            vm_repo=vm_repo,
            sample_path=sample_path,
            timeout_seconds=timeout_seconds,
            mirror_root=mirror_root,
            transport=transport,
        )
        return subprocess.CompletedProcess([], 0, "[+] done: logs/run-xyz\n", "")

    successful_summary = {
        "exit_code": "0",
        "counts": {},
        "require_probe": {
            "probed": [{"name": "synthetic", "required": True}],
            "bin_probed": [],
        },
    }
    monkeypatch.setattr(mp, "run_npm_analysis_via_multipass", fake_run_via_multipass)
    monkeypatch.setattr(npm_adapter, "load_summary", lambda *a: successful_summary)
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a: [])

    executor = MultipassNpmExecutor(vm_name="dast-vm", vm_repo="/home/ubuntu/dast-npm-fresh")
    bundle = executor.execute(value, config)

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert received["vm_name"] == "dast-vm"
    assert received["vm_repo"] == "/home/ubuntu/dast-npm-fresh"
    # No relay settings in this environment: the run installs offline, as before.
    assert received["relay"] is None
    assert str(received["sample_path"]).endswith(".tgz")

    # The repacked tarball -- built from the extracted content, not the original
    # encrypted-zip artifact_reference bytes -- must be a real, installable npm
    # tarball: everything under a top-level "package/" directory.
    repacked = next((work_root / "repack").glob("*.tgz"))
    with tarfile.open(repacked, "r:gz") as archive:
        names = sorted(archive.getnames())
    assert names == ["package/index.js", "package/package.json"]


def test_a_pod_relay_gives_the_run_a_route_and_takes_it_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extracted_root = _extracted_package_tree(tmp_path)
    value, store = _dast_input(tmp_path, Ecosystem.NPM, extracted_root=extracted_root)
    (tmp_path / "runtime").mkdir()
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)
    config = DastRuntimeConfig(
        runtime_root=tmp_path / "runtime",
        work_root=work_root,
        execution_enabled=True,
        artifact_store=store,
    )
    token_file = tmp_path / "relay.token"
    token_file.write_text("secret-token\n", encoding="utf-8")
    relay_dir = tmp_path / "relay"
    monkeypatch.setenv(pypi_relay.URL_VARIABLE, "http://10.20.30.6:8765")
    monkeypatch.setenv(pypi_relay.TOKEN_FILE_VARIABLE, str(token_file))
    monkeypatch.setenv(pypi_relay.DIR_VARIABLE, str(relay_dir))
    monkeypatch.setenv(npm_relay.ENABLE_VARIABLE, "1")
    monkeypatch.setattr(
        npm_relay,
        "dependency_closure",
        lambda edges, fetch: npm_relay.Closure(names=frozenset({"left-pad"}), truncated=False),
    )
    allowlists = npm_relay.AllowlistStore(npm_relay.allowlist_root(relay_dir))
    seen: dict[str, object] = {}

    def fake_run_via_multipass(npm_root, sample_path, work_root, timeout_seconds, **kwargs):
        seen["relay"] = kwargs["relay"]
        seen["allowlist_during_run"] = allowlists.read(kwargs["relay"].key)
        return subprocess.CompletedProcess([], 0, "[+] done: logs/run-xyz\n", "")

    monkeypatch.setattr(mp, "run_npm_analysis_via_multipass", fake_run_via_multipass)
    monkeypatch.setattr(npm_adapter, "load_summary", lambda *a: {"exit_code": "0", "counts": {}})
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a: [])

    MultipassNpmExecutor(vm_name="dast-vm", vm_repo="/home/ubuntu/x").execute(value, config)

    route = seen["relay"]
    assert isinstance(route, npm_relay.RelayRoute)
    assert route.token == "secret-token" and route.url == "http://10.20.30.6:8765"
    assert seen["allowlist_during_run"] == {"left-pad"}
    assert allowlists.read(route.key) is None


def test_the_relay_route_reaches_run_sh_as_its_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_root = tmp_path / "data" / "dast-work"
    sample = work_root / "samples" / "abc.tgz"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"synthetic tarball placeholder")
    commands: list[tuple[str, str | None]] = []

    class Transport:
        target = "fake"

        def exec(
            self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
        ) -> subprocess.CompletedProcess[str]:
            commands.append((script, stdin_text))
            return subprocess.CompletedProcess([], 0, "", "")

        def push(self, local_path: Path, remote_path: str) -> None:
            pass

        def pull_file(self, remote_path: str, local_path: Path) -> None:
            pass

        def pull_dir(self, remote_path: str, local_parent: Path) -> None:
            pass

    route = npm_relay.RelayRoute(url="http://10.20.30.6:8765", token="secret token", key="k1")
    mp.run_npm_analysis_via_multipass(
        tmp_path,
        "/samples/abc.tgz",
        work_root,
        60,
        vm_repo="/vm",
        transport=Transport(),
        relay=route,
    )

    run, stdin = next(command for command in commands if "./run.sh" in command[0])
    assert "NPM_REGISTRY_RELAY_URL=http://10.20.30.6:8765 " in run
    assert "NPM_REGISTRY_RELAY_KEY=k1 " in run
    # The token is never on a command line: `ps` shows those on both machines.
    assert "secret" not in run
    assert "NPM_REGISTRY_RELAY_TOKEN_STDIN=1 " in run
    assert stdin == "secret token\n"
    cleanup = [stdin for script, stdin in commands if "./run.sh" not in script]
    assert cleanup == [None]


def test_find_package_root_locates_nested_package_json(tmp_path: Path) -> None:
    extracted_root = _extracted_package_tree(tmp_path)
    package_root = mp._find_package_root(extracted_root)
    assert (package_root / "package.json").is_file()
    assert package_root.name == "package"


def test_build_npm_tarball_wraps_content_under_package_prefix(tmp_path: Path) -> None:
    extracted_root = _extracted_package_tree(tmp_path)
    package_root = mp._find_package_root(extracted_root)
    destination = tmp_path / "out" / "sample.tgz"

    mp._build_npm_tarball(package_root, destination)

    with tarfile.open(destination, "r:gz") as archive:
        names = sorted(archive.getnames())
    assert names == ["package/index.js", "package/package.json"]


def test_analysis_vm_can_be_named_by_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """A replaced or recovered analysis VM is a deployment detail, not a code change."""

    monkeypatch.setenv("HYENA_DAST_VM_NAME", "dast-vm")
    monkeypatch.setenv("HYENA_DAST_VM_REPO", "/home/ubuntu/dast-npm-fresh-2")

    executor = MultipassNpmExecutor()

    assert executor.vm_name == "dast-vm"
    assert executor.vm_repo == "/home/ubuntu/dast-npm-fresh-2"


def test_analysis_vm_defaults_stay_when_the_environment_is_silent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HYENA_DAST_VM_NAME", raising=False)
    monkeypatch.delenv("HYENA_DAST_VM_REPO", raising=False)

    executor = MultipassNpmExecutor()

    assert executor.vm_name == mp.DEFAULT_VM_NAME
    assert executor.vm_repo == mp.DEFAULT_VM_REPO


def test_explicit_vm_name_wins_over_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HYENA_DAST_VM_NAME", "dast-vm")

    executor = MultipassNpmExecutor(vm_name="dast-vm")

    assert executor.vm_name == "dast-vm"


def test_dependency_mirror_is_off_unless_a_directory_is_given() -> None:
    """Measurements run packages with their dependencies absent.

    Turning that on by accident would silently change what the sandbox observes
    and make a new cycle incomparable with earlier ones, so the executor
    carries no mirror unless one is set explicitly.
    """

    from hyena_dast.multipass_executor import MultipassNpmExecutor

    assert MultipassNpmExecutor().mirror_root is None


def test_a_run_leaves_neither_its_sample_nor_its_logs_on_the_vm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Samples and run directories must not pile up on the VM."""

    work_root = tmp_path / "data" / "dast-work"
    sample = work_root / "samples" / "abc.tgz"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"synthetic tarball placeholder")
    run_id = "20260101-000000-1"
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:2] == ["multipass", "exec"] and "run.sh" in args[-1]:
            return subprocess.CompletedProcess(
                args, 0, f"[+] done: /home/ubuntu/dast-npm-fresh/logs/{run_id}\n", ""
            )
        if args[2:3] == ["-r"]:
            (Path(str(kwargs["cwd"])) / args[-1] / run_id).mkdir(parents=True)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(mp.subprocess, "run", fake_run)

    mp.run_npm_analysis_via_multipass(
        tmp_path / "unused",
        "/samples/abc.tgz",
        work_root,
        120,
        vm_name="test-vm",
        vm_repo="/home/ubuntu/dast-npm-fresh",
    )

    assert calls[-1][-1] == (
        "rm -rf -- /home/ubuntu/dast-npm-fresh/samples/abc.tgz "
        f"/home/ubuntu/dast-npm-fresh/logs/{run_id}"
    )


def test_a_run_records_the_executor_steps_around_run_sh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The time outside the container could not be split. run.sh's stages.jsonl
    covers the VM side; the crossing (sample over, logs back, cleanup) is timed here."""

    work_root = tmp_path / "data" / "dast-work"
    sample = work_root / "samples" / "abc.tgz"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"synthetic tarball placeholder")
    run_id = "20260101-000000-1"

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["multipass", "exec"] and "run.sh" in args[-1]:
            return subprocess.CompletedProcess(
                args, 0, f"[+] done: /home/ubuntu/dast-npm-fresh/logs/{run_id}\n", ""
            )
        if args[2:3] == ["-r"]:
            (Path(str(kwargs["cwd"])) / args[-1] / run_id).mkdir(parents=True)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(mp.subprocess, "run", fake_run)
    caplog.set_level("INFO", logger="hyena.dast.vm")

    mp.run_npm_analysis_via_multipass(
        tmp_path / "unused",
        "/samples/abc.tgz",
        work_root,
        120,
        vm_name="test-vm",
        vm_repo="/home/ubuntu/dast-npm-fresh",
    )

    lines = (work_root / "logs" / run_id / mp.EXECUTOR_STAGES).read_text().splitlines()
    stages = [json.loads(line) for line in lines]
    assert [entry["stage"] for entry in stages] == [
        "sample_push",
        "remote_run",
        "logs_pull",
        "leftovers_remove",
    ]
    assert {entry["status"] for entry in stages} == {"succeeded"}
    # The same shape run.sh writes, so one reader covers both files.
    assert all(entry["started_at"] <= entry["ended_at"] for entry in stages)
    assert all(entry["ended_at"].endswith("Z") for entry in stages)
    assert f"npm DAST executor stages for {run_id}" in caplog.text


def test_a_failed_run_still_removes_its_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_root = tmp_path / "data" / "dast-work"
    sample = work_root / "samples" / "abc.tgz"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"synthetic tarball placeholder")
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:2] == ["multipass", "exec"] and "run.sh" in args[-1]:
            raise subprocess.TimeoutExpired(args, 1)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(mp.subprocess, "run", fake_run)

    with pytest.raises(subprocess.TimeoutExpired):
        mp.run_npm_analysis_via_multipass(
            tmp_path / "unused",
            "/samples/abc.tgz",
            work_root,
            120,
            vm_name="test-vm",
            vm_repo="/home/ubuntu/dast-npm-fresh",
        )

    assert calls[-1][-1] == "rm -rf -- /home/ubuntu/dast-npm-fresh/samples/abc.tgz"


@pytest.mark.parametrize("relative", ["../etc", "/etc/passwd", "", "samples/../../x"])
def test_cleanup_never_leaves_the_runtime_tree(relative: str) -> None:
    class Crossing:
        target = "vm"

        def exec(self, *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            raise AssertionError("nothing may run for an unsafe path")

    with pytest.raises(ValueError):
        mp.remove_run_leftovers(Crossing(), "/home/ubuntu/dast-npm-fresh", [relative])  # type: ignore[arg-type]
