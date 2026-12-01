import configparser
import csv
import email
import json
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
import zipfile
from pathlib import Path
from .config import settings
from .schemas import AnalysisReport, NormalizedEvent, StageResult, now
from .collectors import EbpfCollector, FilesystemCollector, GvisorRemoteCollector, GvisorStraceCollector, HostSamplerCollector, PcapCollector, RuntimeCollector, build_stage_resolver, read_trace_slots
from .storage import save_report, write_log_bundle
from .sandbox import SANDBOX_GID, SANDBOX_HOME, SANDBOX_UID, SANDBOX_USER, SandboxUnavailable, check_runtime, docker_exec_command, ensure_python_image_available, python_image_candidates, python_version_from_image, sandbox_container_id, sandbox_hostname, select_python_image, start_sandbox_container, stop_sandbox_container, verify_resource_limits
from . import instrumentation, pcap_tls, registry, runner_source, static_scan
from .sinkhole import REGISTRY_FRONT_PORT, Sinkhole
from .signals import build_all as build_signals

# Shared with npm (scripts/cap-runsc-logs.sh): the strace directory is bounded by age only, and a
# busy hour can outgrow the disk before the hourly cleaner runs. Called before every analysis.
_RUNSC_LOG_CAP_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "cap-runsc-logs.sh"


def cap_runsc_logs(log_dir: Path) -> None:
    """Best effort: a failure here must not cost the analysis that called it."""
    if not _RUNSC_LOG_CAP_SCRIPT.is_file():
        return
    try:
        subprocess.run(
            ["bash", str(_RUNSC_LOG_CAP_SCRIPT)],
            env={**os.environ, "RUNSC_LOG_DIR": str(log_dir)},
            capture_output=True, text=True, timeout=120, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


_DOMAIN_INTEL_LIMIT = 10  # WHOIS + reputation lookups are slow network round-trips; cap per analysis
# How long to keep the sandbox alive after the last stage when a stage timed out -- see the settle
# window in analyze_package for why an immediate teardown loses sleep-gated payloads entirely.
_SETTLE_SECONDS = 30
_PYPI_INDEX_URL = "https://pypi.org/simple"
# Common PEP 517 [build-system].requires backends. These are trusted infra (not the analyzed package
# itself), so caching them once and feeding them to the sandboxed "build" stage via --find-links gives
# restricted-mode runs an offline fallback and avoids repeated registry downloads in sinkhole mode.
_BUILD_BACKEND_PACKAGES = ("setuptools", "wheel", "poetry-core", "flit_core", "hatchling", "pdm-backend", "setuptools-scm")
# Third-party modules a setup.py imports at build time without declaring them
# anywhere. A package's install hook can open with a bare `import requests` or
# `import psutil`; the offline sandbox has neither, and the run would end at
# "Getting requirements to build wheel: error" with nothing observed. The import is the payload -- these
# are packages that exfiltrate from their install hook -- so a missing module
# is not a package defect to be recorded, it is the observation being lost at
# the first line of the code we came to watch. Cached alongside the backends
# and put on the fallback's path so that code runs and the sinkhole sees what
# it does.
_COMMON_UNDECLARED_IMPORTS = ("requests", "psutil")

# Module -> distribution for imports an old setup.py makes before setup() without declaring them as build
# requirements. A retry build only ever adds these names or the sdist's own declared dependencies:
# guessing a distribution from an arbitrary module name could pull a typosquat into the observation.
# ponytail: small fixed table, grow it from the observed build_import_missing stderr.
_BUILD_IMPORT_DISTRIBUTIONS = {
    "requests": "requests", "urllib3": "urllib3", "psutil": "psutil", "six": "six", "discord": "discord.py",
    "Crypto": "pycryptodome", "yaml": "PyYAML", "PIL": "pillow", "bs4": "beautifulsoup4", "cv2": "opencv-python",
    "colorama": "colorama", "termcolor": "termcolor", "numpy": "numpy", "setuptools_scm": "setuptools-scm",
}
_MISSING_MODULE = re.compile(r"No module named '([\w.]+)'")
_LEGACY_BUILD_SYSTEM = {"requires": ["setuptools>=40.8.0", "wheel"], "build-backend": "setuptools.build_meta:__legacy__"}
_BUILD_RETRY_ROUNDS = 2
# A retry is a second build; skip it when the analysis budget could no longer also cover install/import.
_BUILD_RETRY_MIN_REMAINING_S = 60


def _importable_top_level(site_dir: Path, package: str) -> str:
    """Return the module name the import stage should actually import.

    The distribution name and the importable name are different often enough to matter:
    beautifulsoup4 imports as bs4, python-dateutil as dateutil, pyyaml as yaml. Guessing
    from the distribution name makes the import stage fail on packages that installed
    perfectly well, which then reads as an incomplete run rather than an observed one.

    Reads what pip actually installed: the dist-info's top_level.txt first, then the
    directories/modules sitting in the target dir, and only then falls back to the
    normalized distribution name (which is still right for most packages).
    """

    normalized = package.lower().replace("-", "_")
    try:
        for dist_info in sorted(site_dir.glob("*.dist-info")):
            top_level = dist_info / "top_level.txt"
            if not top_level.is_file():
                continue
            for line in top_level.read_text(encoding="utf-8", errors="replace").splitlines():
                name = line.strip()
                if name and not name.startswith("_"):
                    return name
        candidates = [
            entry.name
            for entry in sorted(site_dir.iterdir())
            if entry.is_dir() and (entry / "__init__.py").is_file() and entry.name != "bin"
        ]
        candidates += [
            entry.stem
            for entry in sorted(site_dir.glob("*.py"))
            if not entry.name.startswith("_")
        ]
        if len(candidates) == 1:
            return candidates[0]
        if normalized in candidates:
            return normalized
    except OSError:
        return normalized
    return normalized


def build_backend_cache_dir(python_version: str) -> Path:
    """Return the trusted, pre-populated backend cache for an offline run.

    Per-analysis ``DATA_DIR`` values keep candidate output isolated, while the
    build backend wheels are immutable runtime infrastructure shared by all
    analyses.  An explicit cache root prevents those two storage concerns from
    being accidentally coupled.
    """

    configured_root = os.environ.get("HYENA_DAST_BUILD_BACKEND_CACHE_ROOT")
    root = Path(configured_root) if configured_root else settings.data_dir / "_build_backends"
    return root / python_version


def ensure_build_backends_cached(cache_dir: Path, python_version: str) -> list[Path]:
    """Host-side, one-time download per python_version (subsequent analyses targeting the same version
    reuse that subfolder) of _BUILD_BACKEND_PACKAGES. Scoped by python_version — not just a single shared
    cache — because a build backend's *latest* release can drop support for an older Python entirely
    (a recent poetry-core release requires a newer Python; a package needing Python 3.8 needs an
    older poetry-core release instead). `pip download --python-version X --only-binary :all:` lets this host (running whatever
    Python it runs) fetch a wheel actually compatible with the sandbox's target version — safe here since
    every package in _BUILD_BACKEND_PACKAGES ships a universal (py3-none-any) wheel, no host/target
    platform mismatch to worry about. _COMMON_UNDECLARED_IMPORTS is fetched here too; psutil is the one
    entry that is not pure Python, so it resolves to a wheel for whatever platform this host is -- the
    analysis VM, the same Linux/glibc the sandbox image runs. A host that is not that simply gets no
    psutil wheel and the fallback proceeds without it, exactly as before. Never raises — an empty/partial cache just means the build stage
    falls back to today's behavior (needs real network to fetch whatever backend it's missing) for that
    one analysis, not a crash."""
    version_cache_dir = cache_dir / python_version
    version_cache_dir.mkdir(parents=True, exist_ok=True)
    if any(version_cache_dir.iterdir()):
        return list(version_cache_dir.iterdir())
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "--retries", "1", "--timeout", "15",
             "--python-version", python_version, "--only-binary", ":all:", "--dest", str(version_cache_dir),
             *_BUILD_BACKEND_PACKAGES, *_COMMON_UNDECLARED_IMPORTS],
            capture_output=True, text=True, timeout=120,
        )
    except (subprocess.TimeoutExpired, OSError):
        pass
    return list(version_cache_dir.iterdir())


def _safe_call(fn, *args, fallback=None, **kwargs):
    """Runs a best-effort external/host-side lookup (registry API, WHOIS, static scan, ...) without ever
    letting it take down the whole analysis; failures degrade to an honest 'unavailable' stub."""
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        return fallback if fallback is not None else {"status": "unavailable", "reason": str(exc)}


def _parse_pyproject_python_and_deps(pyproject_raw: str | None) -> tuple[str | None, list[str]]:
    """Fallback for when the bundled PKG-INFO/METADATA declares no Requires-Python/Requires-Dist at all —
    a shipped PKG-INFO can be a near-empty stub (Metadata-Version/Name/Version
    only), while the actual constraints only exist in pyproject.toml and get surfaced by pip
    calling the build backend directly (which read_package_metadata, reading the static file, never does).
    Covers PEP 621's [project] table and Poetry's pre-621 [tool.poetry.dependencies] table. Poetry's own
    caret/tilde shorthand (^1.2, ~1.2) is passed through as-is, not translated to PEP 440 — a package using
    that shorthand for python just falls back to the default sandbox image via select_python_image's
    already-existing SpecifierSet parse failure, same as any other unparseable string."""
    if not pyproject_raw:
        return None, []
    try:
        data = tomllib.loads(pyproject_raw)
    except tomllib.TOMLDecodeError:
        return None, []
    project = data.get("project") or {}
    requires_python = project.get("requires-python")
    dependencies = list(project.get("dependencies") or [])
    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    if requires_python is None:
        requires_python = poetry_deps.get("python")
    if not dependencies:
        for dep_name, spec in poetry_deps.items():
            if dep_name.lower() == "python":
                continue
            version = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
            dependencies.append(f"{dep_name}{version}" if version else dep_name)
    return requires_python, dependencies


def read_package_metadata(artifact_path: Path) -> dict:
    """Reads the artifact's own METADATA/PKG-INFO (RFC 822 headers) for declared dependencies — this works
    even if the PyPI registry lookup fails, since the file ships inside the wheel/sdist itself. Falls back
    to pyproject.toml (see _parse_pyproject_python_and_deps) for whatever PKG-INFO/METADATA didn't have."""
    raw = pyproject_raw = None
    try:
        if artifact_path.suffix in (".whl", ".zip"):
            with zipfile.ZipFile(artifact_path) as zf:
                names = zf.namelist()
                # .whl always has *.dist-info/METADATA; an sdist packaged as .zip (uncommon but valid —
                # most use .tar.gz) has PKG-INFO instead, same as the tarfile branch below.
                name = next((n for n in names if n.endswith(".dist-info/METADATA")), None) or next((n for n in names if n.endswith("PKG-INFO")), None)
                raw = zf.read(name).decode("utf-8", errors="replace") if name else None
                pyproject_name = next((n for n in names if n.endswith("pyproject.toml")), None)
                pyproject_raw = zf.read(pyproject_name).decode("utf-8", errors="replace") if pyproject_name else None
        else:
            with tarfile.open(artifact_path) as tf:
                name = next((n for n in tf.getnames() if n.endswith("PKG-INFO")), None)
                member = tf.extractfile(name) if name else None
                raw = member.read().decode("utf-8", errors="replace") if member else None
                pyproject_name = next((n for n in tf.getnames() if n.endswith("pyproject.toml")), None)
                pyproject_member = tf.extractfile(pyproject_name) if pyproject_name else None
                pyproject_raw = pyproject_member.read().decode("utf-8", errors="replace") if pyproject_member else None
    except (OSError, KeyError, tarfile.TarError, zipfile.BadZipFile, RuntimeError):
        # RuntimeError: zipfile raises this (not BadZipFile) for a password-protected/encrypted member —
        # an adversarial sample can encrypt its own PKG-INFO to
        # break naive tooling that tries to read it. Degrading to the empty stub below is the right call
        # either way; the encryption itself is exactly the kind of anomaly static-scan/reputation signals
        # should be flagging, not something metadata-reading should crash the whole analysis over.
        pass
    pyproject_python, pyproject_deps = _parse_pyproject_python_and_deps(pyproject_raw)
    if raw is None:
        declared = sorted({re.split(r"[\s\[;<>=!()]", r.strip())[0].lower() for r in pyproject_deps if r.strip()})
        return {"declared_dependencies": declared, "requires_dist_raw": pyproject_deps, "raw_available": False, "requires_python": pyproject_python}
    msg = email.message_from_string(raw)
    requires = msg.get_all("Requires-Dist") or pyproject_deps
    requires_python = msg.get("Requires-Python") or pyproject_python
    declared = sorted({re.split(r"[\s\[;<>=!()]", r.strip())[0].lower() for r in requires if r.strip()})
    return {"name": msg.get("Name"), "version": msg.get("Version"), "declared_dependencies": declared, "requires_dist_raw": requires, "raw_available": True, "requires_python": requires_python}


# pip's index when the analysis plane's relay is active: the sinkhole's registry front port.
_RELAY_INDEX_URL = f"https://pypi.org:{REGISTRY_FRONT_PORT}/simple"


def registry_route(network: str, relay_active: bool = False) -> str | None:
    """How a sandbox stage on ``network`` reaches PyPI: "relay", "direct", or None (offline).

    ``relay`` is the analysis VM's case: the sinkhole terminates pip's TLS and the analysis
    plane's relay fetches against an allowlist. ``direct`` passes the two PyPI hosts through
    unintercepted and is only for machines that may reach PyPI themselves -- ``full`` or an
    explicit ``PYPI_SANDBOX_REGISTRY_EGRESS=1``; it is off by default and on the analysis VM.
    """
    if network == "sinkhole" and relay_active:
        return "relay"
    if network == "full" or (network == "sinkhole" and settings.pypi_registry_egress):
        return "direct"
    return None


def registry_reachable(network: str, relay_active: bool = False) -> bool:
    """Whether a sandbox stage on ``network`` can reach PyPI at all (see ``registry_route``)."""
    return registry_route(network, relay_active) is not None


def sandbox_pip_sources(network: str, relay_active: bool = False) -> list[str]:
    """Select pip's source policy for a sandbox stage.

    With the registry reachable pip resolves against PyPI (through the relay's front port, or
    directly); otherwise it is offline and can only consume artifacts already in the workspace.
    ``--find-links`` is retained in every case for the analyzed artifact and cached build backends.
    """
    route = registry_route(network, relay_active)
    if route == "relay":
        return ["--index-url", _RELAY_INDEX_URL, "--find-links", "/workspace"]
    if route == "direct":
        return ["--index-url", _PYPI_INDEX_URL, "--find-links", "/workspace"]
    return ["--no-index", "--find-links", "/workspace"]


def _relay_endpoint(sinkhole: Sinkhole | None) -> tuple[str, int] | None:
    """The sinkhole's registry front: where pip's connections to the relay land.

    The sandbox connects to the sinkhole's registry front, not to the analysis-plane relay
    URL. Only an active, verified route is infrastructure. Connections to it are tagged
    ``relay`` (here and in ``signals.mark_relay_connections``) rather than relabelled, so
    they are counted apart from the package's own traffic and never read as its behaviour.
    """
    if not sinkhole or not sinkhole.active or not getattr(sinkhole, "relay_active", False):
        return None
    try:
        return str(ipaddress.ip_address(sinkhole.bind_ip)), REGISTRY_FRONT_PORT
    except ValueError:
        return None


def sandbox_install_command(
    artifact_name: str,
    network: str,
    target: str = "/workspace/site",
    *,
    no_deps: bool = False,
    relay_active: bool = False,
) -> list[str]:
    """Install the target -- and, where its dependencies can be had, their closure -- in the sandbox.

    ``no_deps`` is for an uploaded artifact whose dependencies cannot be fetched: offline, only
    the artifact itself is in /workspace, and asking pip for the closure fails the whole install
    on the first declared dependency before any of the package's own install code runs.
    """
    return [
        # --no-compile: skipping .pyc generation for every installed file saves a large share of
        # the install stage's time under gVisor, where each file write is intercepted.
        "python", "-m", "pip", "install", *(["--no-deps"] if no_deps else []), "--no-cache-dir", "--no-compile",
        *sandbox_pip_sources(network, relay_active), "--target", target, f"/workspace/{artifact_name}",
    ]


def built_wheel_install_target(workspace: Path, source: Path, build_stage: StageResult | None) -> str:
    """Return the workspace-relative artifact pip should install.

    A successful ``pip wheel`` has already executed the sdist's PEP 517 build. Installing the source
    archive again asks pip to build it a second time, wasting the exact CPU, memory and timeout budget
    the explicit build stage just consumed. Use its single wheel output when it exists; retain the
    source archive only as a best-effort fallback for failed or malformed build attempts.
    """
    if build_stage and build_stage.status == "completed" and build_stage.exit_code == 0:
        wheels = sorted((workspace / "built").glob("*.whl"))
        if len(wheels) == 1:
            return wheels[0].relative_to(workspace).as_posix()
    return source.name


def missing_build_requirements(stage_output: str) -> list[str]:
    """Distributions for the modules a failed build could not import: the fixed table's mapping when the
    module's distribution name differs (discord -> discord.py), otherwise the module name itself (the
    common case where they match). Leading-underscore names are build-internal shims (_manylinux,
    _distutils_hack), never a PyPI distribution, so they are skipped. Whatever we add is recorded in
    build_extra_requires, installed only inside the sandbox, and capped at _BUILD_RETRY_ROUNDS -- an
    attacker-chosen name that happens to exist on PyPI is pulled into the observed sandbox, tagged, not
    onto the host; one that does not exist just fails the retry install harmlessly."""
    found: list[str] = []
    for module in _MISSING_MODULE.findall(stage_output):
        top = module.split(".")[0]
        if top.startswith("_"):
            continue
        dist = _BUILD_IMPORT_DISTRIBUTIONS.get(top, top)
        if dist not in found:
            found.append(dist)
    return found


def with_extra_build_requires(pyproject_raw: str | None, extra: list[str]) -> str | None:
    """pyproject.toml text whose [build-system].requires also lists `extra`, or None when it can't be
    rewritten safely. The table is regenerated from its parsed values; the rest of the file is kept verbatim."""
    raw = pyproject_raw or ""
    try:
        current = tomllib.loads(raw).get("build-system") or {}
    except tomllib.TOMLDecodeError:
        return None
    table = {**_LEGACY_BUILD_SYSTEM, **current}
    requires = list(table["requires"]) + [name for name in extra if name not in table["requires"]]
    lines = ["[build-system]", f"requires = {json.dumps(requires)}"]
    lines += [f"{key} = {json.dumps(table[key])}" for key in ("build-backend", "backend-path") if key in table]
    block = "\n".join(lines) + "\n"
    # ponytail: the table is taken to end at the next line starting with '['; an array continuation line
    # starting with '[' would break that, and the reparse below then rejects the result.
    span = re.search(r"(?ms)^\[build-system\][^\n]*(?:\n|\Z).*?(?=^\[|\Z)", raw)
    text = raw[:span.start()] + block + raw[span.end():] if span else raw.rstrip("\n") + ("\n\n" if raw.strip() else "") + block
    try:
        rewritten = tomllib.loads(text)["build-system"]["requires"]
    except (tomllib.TOMLDecodeError, KeyError):
        return None
    return text if all(name in rewritten for name in extra) else None


def sdist_project_dir(source_root: Path | None) -> Path | None:
    """The directory pip builds from: the extraction root or the single <name>-<version>/ below it."""
    if not source_root or not source_root.is_dir():
        return None
    for candidate in (source_root, *sorted(p for p in source_root.iterdir() if p.is_dir())):
        if (candidate / "setup.py").is_file() or (candidate / "pyproject.toml").is_file():
            return candidate
    return None


def prepare_build_retry_source(project_dir: Path, retry_root: Path, extra: list[str]) -> Path | None:
    """Copy the unpacked sdist, add `extra` to the copy's [build-system].requires, and return the copy
    repacked as an sdist archive. The analyzed source is never modified. None when the copy's
    pyproject.toml can't be rewritten safely."""
    target = retry_root / project_dir.name
    shutil.rmtree(target, ignore_errors=True)
    # symlinks=True copies links as links instead of following them out of the untrusted tree.
    shutil.copytree(project_dir, target, symlinks=True)
    pyproject = target / "pyproject.toml"
    if pyproject.is_symlink():
        pyproject.unlink()  # never write through a link the package planted
        original = None
    else:
        original = pyproject.read_text(errors="replace") if pyproject.is_file() else None
    text = with_extra_build_requires(original, extra)
    if text is None:
        return None
    pyproject.write_text(text)
    # An archive, like the first build: pip unpacks it into the container's own /tmp as the sandbox uid.
    # Building this host-made copy in place fails, since setup.py writes egg-info next to sources the
    # sandbox uid does not own ("Cannot update time stamp", "Permission denied").
    archive = retry_root / f"{target.name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(target, arcname=target.name)
    return archive


def classify_stage_failure(stage: StageResult | None) -> dict | None:
    """Return a stable machine-readable reason for an unsuccessful package stage.

    The old report exposed only pip's free-form stderr, which made a deleted root package, an unavailable
    dependency, an invalid reconstructed archive, and an import-time dependency miss all look like the same
    generic "offline install failed" bucket in downstream evaluation tables.
    """
    if stage is None or stage.status == "completed":
        return None
    text = f"{stage.stdout}\n{stage.stderr}".lower()
    if stage.status == "timeout" or stage.timeout:
        code = "stage_timeout"
    elif "no matching distribution found for" in text or "could not find a version that satisfies" in text:
        code = "dependency_unavailable"
    elif "neither 'setup.py' nor 'pyproject.toml' found" in text or "is not installable" in text:
        code = "invalid_package_artifact"
    elif "requires a different python" in text or "requires-python" in text:
        code = "python_version_incompatible"
    elif "modulenotfounderror" in text or "no module named" in text:
        code = "runtime_dependency_missing" if stage.name.startswith(("import:", "call:")) else "build_import_missing"
    elif stage.name.rsplit(":", 1)[-1] in ("build", "build_retry") or "failed building wheel" in text or "build backend" in text:
        code = "build_failed"
    elif stage.name.startswith("import:"):
        code = "import_failed"
    elif stage.name == "dependency_install":
        code = "dependency_install_failed"
    elif stage.name.startswith("install") or stage.name.rsplit(":", 1)[-1] == "install":
        code = "package_install_failed"
    else:
        code = "stage_failed"
    return {
        "stage": stage.name,
        "code": code,
        "status": stage.status,
        "exit_code": stage.exit_code,
        "detail": (stage.stderr or stage.stdout)[-2000:],
    }


def select_artifact(files: list[Path], package: str, artifact: str) -> Path | None:
    """Picks the requested package's artifact out of the workspace (which also holds downloaded dependencies)."""
    norm = lambda s: s.lower().replace("-", "_").replace(".", "_")
    candidates = [p for p in files if re.match(re.escape(norm(package)) + r"_\d", norm(p.name))]
    return next((p for p in candidates if artifact == "auto" or (artifact == "wheel" and p.suffix == ".whl") or (artifact == "sdist" and p.suffix in (".gz", ".zip"))), candidates[0] if candidates else None)


def guess_package_name(filename: str) -> str:
    """Best-effort name extraction from an artifact filename ('evil_pkg-1.0.0-py3-none-any.whl' ->
    'evil_pkg') for uploaded artifacts with no usable METADATA/PKG-INFO name — mirrors the name-version
    split select_artifact() already assumes for real PyPI-style filenames."""
    stem = filename
    for suffix in (".tar.gz", ".tgz", ".whl", ".zip"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    return re.split(r"-\d", stem, maxsplit=1)[0] or stem


_IMPORT_NOISE_ENTRIES = {"bin", "__pycache__", "tests", "test"}
_dist_info_norm = lambda s: s.lower().replace("-", "_").replace(".", "_")


def _dist_info_dir(site_dir: Path, package: str) -> Path | None:
    if not site_dir.is_dir():
        return None
    return next((p for p in site_dir.glob("*.dist-info") if _dist_info_norm(p.name).startswith(_dist_info_norm(package) + "_")), None)


def resolve_import_candidates(site_dir: Path, package: str) -> list[str]:
    """Ordered, deduplicated import candidates for a just-installed package, most
    authoritative first -- never a guess beyond what's actually reachable from
    site_dir. Replaces the old "just normalize the distribution name" strategy,
    which silently can't import a real (and common) slice of packages whose
    distribution name and import name simply differ (beautifulsoup4 -> bs4,
    scikit-learn -> sklearn, python-dateutil -> dateutil, pyyaml -> yaml,
    opencv-python -> cv2, ...).

    RECORD and top_level.txt are complementary rather than fallback alternatives:

      1. RECORD lists the files this distribution actually installed. It is the
         ownership source and is read first even when top_level.txt exists.
      2. top_level.txt is an optional setuptools hint containing import roots.
         It can recover roots represented indirectly by legacy/import-hook based
         installs, so its valid identifiers are added after the RECORD roots.
      3. only when neither metadata file produced a root do we scan site_dir.
         Scanning a populated target directory while authoritative ownership
         metadata exists would add co-installed dependencies as target modules.
      4. the normalized distribution name remains a final best-effort guess.

    The result is deliberately not capped: an attacker-controlled or simply
    multi-root distribution can put the real root after four decoys. The caller's
    wall-clock budget and resolve_sweep_modules' module cap bound execution cost.
    """
    candidates: list[str] = []
    seen: set[str] = set()

    def add(name: str | None) -> None:
        if name and name.isidentifier() and name not in seen:
            seen.add(name)
            candidates.append(name)

    dist_info = _dist_info_dir(site_dir, package)
    metadata_roots: list[str] = []
    if dist_info:
        record_file = dist_info / "RECORD"
        if record_file.exists():
            own_names: list[str] = []
            try:
                with record_file.open(newline="", encoding="utf-8", errors="replace") as handle:
                    rows = csv.reader(handle)
                    for row in rows:
                        if not row:
                            continue
                        path = row[0].replace("\\", "/")
                        top_segment = path.split("/", 1)[0]
                        if (not top_segment or top_segment in {".", ".."}
                                or top_segment.endswith((".dist-info", ".data"))
                                or top_segment in _IMPORT_NOISE_ENTRIES):
                            continue
                        name = top_segment[:-3] if top_segment.endswith(".py") else top_segment.split(".", 1)[0]
                        if name and name.isidentifier() and name not in own_names:
                            own_names.append(name)
            except OSError:
                own_names = []
            for name in sorted(own_names, key=lambda n: n.startswith("_")):
                add(name)
                metadata_roots.append(name)

        top_level_file = dist_info / "top_level.txt"
        if top_level_file.exists():
            try:
                top_level_names = top_level_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                top_level_names = []
            for line in top_level_names:
                name = line.strip()
                before = len(candidates)
                add(name)
                if len(candidates) > before:
                    metadata_roots.append(name)

    if not metadata_roots and site_dir.is_dir():
        for entry in sorted(site_dir.iterdir()):
            if entry.name.endswith((".dist-info", ".egg-info", ".egg-link")) or entry.name in _IMPORT_NOISE_ENTRIES:
                continue
            if entry.is_dir() and (entry / "__init__.py").exists():
                add(entry.name)
            elif entry.is_file() and entry.suffix == ".py":
                add(entry.stem)
            elif entry.is_file() and entry.suffix in (".so", ".pyd"):
                # native extension module built directly under site_dir, e.g.
                # `cv2.cpython-312-x86_64-linux-gnu.so` -> import name "cv2".
                add(entry.name.split(".", 1)[0])

    add(re.sub(r"[^0-9a-zA-Z_]", "_", package.lower().replace("-", "_")))
    return candidates


_MAX_SWEEP_MODULES = 300
_MAX_FILE_SWEEP_TARGETS = 300
# Directories that hold code the distribution ships but a consumer never
# imports. Superset of _IMPORT_NOISE_ENTRIES, which answers a narrower question
# ("which top-level name is this package's import name") and must stay narrow:
# a distribution whose real import name is "docs" is absurd but a distribution
# with a docs/ subpackage is not.
_SWEEP_NOISE_DIRS = {
    "__pycache__", "test", "tests", "testing", "_test", "_tests",
    "example", "examples", "doc", "docs", "benchmark", "benchmarks",
}


def resolve_sweep_modules(site_dir: Path, roots: list[str]) -> list[str]:
    """Every importable module physically installed under the package's own
    top-level names, dotted and ordered shallowest-first.

    Enumeration happens here, on the host, rather than with pkgutil.walk_packages
    inside the container -- for the same reason the npm side enumerates files
    instead of following requires. walk_packages has to *import* a package to
    read its __path__ and descend, so enumerating and executing become the same
    act: one module that hangs on import takes the rest of the list with it, and
    nothing is left to say what was never reached. Reading the installed tree
    (which is bind-mounted at the workspace, so it is right here) imports
    nothing, produces the full list up front, and is a pure function that tests
    can exercise without docker.

    `roots` is resolve_import_candidates' answer -- the package's own top-level
    names. Scoping to them is what keeps this from importing every co-installed
    dependency in site_dir, which is neither the target of the analysis nor
    something we want executing.
    """
    found: list[tuple[int, str]] = []
    seen: set[str] = set()

    def add(depth: int, name: str) -> None:
        if name not in seen:
            seen.add(name)
            found.append((depth, name))

    for root in roots:
        pkg_dir = site_dir / root
        if not pkg_dir.is_dir():
            continue  # a single-module or extension-module root: the import stage already covers it
        add(0, root)
        for entry in pkg_dir.rglob("*"):
            if not entry.is_file() or entry.is_symlink():
                continue
            rel = entry.relative_to(pkg_dir)
            if any(part in _SWEEP_NOISE_DIRS or part.startswith(".") for part in rel.parts[:-1]):
                continue
            if entry.suffix == ".py":
                parts = list(rel.parts[:-1]) if entry.name == "__init__.py" else [*rel.parts[:-1], entry.stem]
            elif entry.suffix in (".so", ".pyd"):
                # cython/C extension submodule, e.g. pkg/_speedups.cpython-312-x86_64-linux-gnu.so
                parts = [*rel.parts[:-1], entry.name.split(".", 1)[0]]
            else:
                continue
            if not all(part.isidentifier() for part in parts):
                continue  # e.g. a vendored "2to3" dir -- not reachable by import at all
            add(len(parts), ".".join([root, *parts]))

    # Shallow first so a budget that runs out costs the deepest, least
    # consequential modules rather than a top-level one.
    found.sort(key=lambda item: (item[0], item[1]))
    return [name for _, name in found[:_MAX_SWEEP_MODULES]]


def _module_name_for_file(path: Path, root: Path, fallback: str) -> str:
    """Return a usable dotted name without importing a parent package."""
    try:
        rel = path.relative_to(root)
    except ValueError:
        return fallback
    parts = list(rel.parts)
    if not parts or path.suffix != ".py":
        return fallback
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = path.stem
    return ".".join(parts) if parts and all(part.isidentifier() for part in parts) else fallback


def _file_target(path: Path, root: Path, label: str, *, mode: str = "module") -> dict:
    fallback = f"__dast_probe_{abs(hash(label))}"
    return {
        "path": str(path),
        "root": str(root),
        "relative_path": label,
        "module": _module_name_for_file(path, root, fallback),
        "mode": mode,
    }


_PYTHON_COMPATIBILITY_MARKERS = (
    "requires a different python", "requires-python", "unsupported python version",
    "no module named 'distutils'", 'no module named "distutils"',
    "cannot import name 'mapping' from 'collections'",
    "cannot import name 'mutablemapping' from 'collections'",
    "module 'inspect' has no attribute 'getargspec'",
    "module 'pkgutil' has no attribute 'impimporter'",
    "use_2to3 is invalid",
)


def is_python_compatibility_failure(*stage_results: StageResult | None) -> bool:
    """Conservative retry gate: never turn network/dependency/code failures into version churn."""
    for stage in stage_results:
        if stage is None or stage.status == "completed":
            continue
        text = f"{stage.stdout}\n{stage.stderr}".lower()
        if any(marker in text for marker in _PYTHON_COMPATIBILITY_MARKERS):
            return True
    return False


def resolve_installed_file_targets(site_dir: Path, package: str, roots: list[str]) -> list[dict]:
    """Package-owned Python files to execute when every normal import failed.

    RECORD is the ownership boundary.  Only if it is absent/unreadable do we
    enumerate the already-resolved import roots; dependencies elsewhere in the
    target directory are never swept.
    """
    owned: list[Path] = []
    dist_info = _dist_info_dir(site_dir, package)
    record = dist_info / "RECORD" if dist_info else None
    if record and record.is_file():
        try:
            site_root = site_dir.resolve()
            with record.open(newline="", encoding="utf-8", errors="replace") as handle:
                for row in csv.reader(handle):
                    if not row or not row[0].replace("\\", "/").endswith(".py"):
                        continue
                    candidate = (site_dir / row[0]).resolve()
                    try:
                        candidate.relative_to(site_root)
                    except ValueError:
                        continue
                    if candidate.is_file() and not candidate.is_symlink():
                        owned.append(candidate)
        except OSError:
            owned = []
    if not owned:
        for root_name in roots:
            root_path = site_dir / root_name
            if root_path.is_file() and root_path.suffix == ".py":
                owned.append(root_path)
            elif root_path.is_dir():
                owned.extend(path for path in root_path.rglob("*.py") if path.is_file() and not path.is_symlink())

    def priority(path: Path) -> tuple[int, int, str]:
        rel = path.relative_to(site_dir)
        noise = any(part.lower() in _SWEEP_NOISE_DIRS for part in rel.parts[:-1])
        important = path.name in {"__init__.py", "__main__.py"} or any(
            token in path.stem.lower() for token in ("install", "setup", "main", "runtime", "loader", "payload")
        )
        return (2 if noise else 0 if important else 1, len(rel.parts), rel.as_posix())

    unique = sorted(set(owned), key=priority)[:_MAX_FILE_SWEEP_TARGETS]
    return [_file_target(path, site_dir, path.relative_to(site_dir).as_posix()) for path in unique]


_SOURCE_SWEEP_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env",
    "__pycache__", "build", "dist", ".eggs", ".mypy_cache", ".pytest_cache",
}


def resolve_source_file_targets(source_root: Path | None) -> list[dict]:
    """Python files from an extracted sdist/wheel for install-failure fallback."""
    if not source_root or not source_root.is_dir():
        return []
    project = sdist_project_dir(source_root)
    if project is None:
        # Wheels have no setup.py/pyproject at their extraction root, but their
        # .py members remain directly executable when installation is rejected.
        project = source_root
    candidates = [
        path for path in project.rglob("*.py")
        if path.is_file() and not path.is_symlink()
        and not any(part.lower() in _SOURCE_SWEEP_EXCLUDED_DIRS for part in path.relative_to(project).parts[:-1])
    ]

    def priority(path: Path) -> tuple[int, int, str]:
        rel = path.relative_to(project)
        parts_lower = {part.lower() for part in rel.parts[:-1]}
        if rel.as_posix() == "setup.py":
            rank = 0
        elif path.name in {"__init__.py", "__main__.py"} or any(
            token in path.stem.lower() for token in ("install", "main", "runtime", "loader", "payload")
        ):
            rank = 1
        elif parts_lower & _SWEEP_NOISE_DIRS:
            rank = 3
        else:
            rank = 2
        return rank, len(rel.parts), rel.as_posix()

    targets: list[dict] = []
    for path in sorted(candidates, key=priority)[:_MAX_FILE_SWEEP_TARGETS]:
        rel = path.relative_to(project)
        root = project / "src" if len(rel.parts) > 1 and rel.parts[0] == "src" else project
        targets.append(_file_target(
            path, root, rel.as_posix(), mode="setup" if rel.as_posix() == "setup.py" else "module",
        ))
    return targets


def _containerize_file_targets(targets: list[dict], workspace: Path) -> list[dict]:
    converted = []
    workspace_root = workspace.resolve()
    for target in targets:
        row = dict(target)
        for key in ("path", "root"):
            host_path = Path(row[key]).resolve()
            try:
                relative = host_path.relative_to(workspace_root)
            except ValueError:
                continue
            row[key] = "/workspace/" + relative.as_posix()
        else:
            converted.append(row)
    return converted


def run_setup_install_fallback(source_root: Path | None, workspace: Path, container_name: str,
                               stage_env, track) -> StageResult | None:
    """Exercise legacy setup.py before any compatibility retry changes sandboxes."""
    setup_py = None
    if source_root:
        candidates = [source_root / "setup.py", *source_root.glob("*/setup.py")]
        setup_py = next((path for path in candidates if path.is_file()), None)
    if setup_py is None:
        return None
    container_setup = "/workspace/" + setup_py.relative_to(workspace).as_posix()
    for requirements in (("setuptools",), _COMMON_UNDECLARED_IMPORTS):
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "--no-index", "--find-links", str(workspace),
                 "--target", str(workspace / "_bootstrap"), *requirements],
                capture_output=True, timeout=120,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    fallback_runner = (
        "import os, sys, site, runpy, shutil, tempfile; "
        "site.addsitedir('/workspace/_bootstrap'); sys.path.insert(0, '/workspace/_bootstrap'); "
        "src = os.path.dirname(sys.argv[1]); dst = os.path.join(tempfile.mkdtemp(), os.path.basename(src)); "
        "shutil.copytree(src, dst, symlinks=True); os.chdir(dst); "
        "path = os.path.join(dst, os.path.basename(sys.argv[1])); "
        "sys.argv = [path, 'install', '--root', '/workspace/fallback-root']; "
        "runpy.run_path(path, run_name='__main__')"
    )
    result = run_stage(
        "install_fallback", ["python", "-c", fallback_runner, container_setup], workspace,
        60, True, env=stage_env("install_fallback"), container=container_name,
    )
    track(result)
    return result


def _jsonl_text(rows: list[dict]) -> str:
    return "".join(json.dumps(row, default=str) + "\n" for row in rows)


def summarize_import_sweep(rows: list[dict]) -> dict:
    """Collapses the sweep's JSONL into the counts the report carries.

    `hung` includes explicit per-module timeouts plus children that emitted a
    start row but died before any result (os._exit, signal, native crash). Keeping
    those separate from ordinary import exceptions shows whether the isolated
    child protected the remainder of the sweep.
    """
    started, settled, timed_out = set(), set(), set()
    loaded, failed, skipped = 0, 0, 0
    for row in rows:
        name = row.get("module")
        if row.get("event") == "started":
            started.add(name)
            continue
        settled.add(name)
        if row.get("skipped"):
            skipped += 1
        elif row.get("timed_out"):
            timed_out.add(name)
        elif row.get("ok"):
            loaded += 1
        else:
            failed += 1
    return {
        "attempted": len(started),
        "loaded": loaded,
        "failed": failed,
        "skipped_budget": skipped,
        "timed_out": len(timed_out),
        "hung": sorted((started - settled) | timed_out),
    }


def summarize_file_sweep(rows: list[dict]) -> dict:
    started, settled, timed_out = set(), set(), set()
    executed, failed, skipped = 0, 0, 0
    for row in rows:
        path = row.get("path")
        if row.get("event") == "started":
            started.add(path)
            continue
        settled.add(path)
        if row.get("skipped"):
            skipped += 1
        elif row.get("timed_out"):
            timed_out.add(path)
        elif row.get("ok"):
            executed += 1
        else:
            failed += 1
    return {
        "attempted": len(started),
        "executed": executed,
        "failed": failed,
        "skipped_budget": skipped,
        "timed_out": len(timed_out),
        "hung": sorted((started - settled) | timed_out),
    }


def summarize_called_functions(rows: list[dict]) -> dict:
    """Counts per outcome and per argument strategy.

    The split between "returned" and "exception" is the whole point. A call that
    returned but produced no behavior was blocked by a condition inside the
    function, which no amount of type information fixes. A call that raised
    TypeError never got in at all, which is precisely what argument synthesis
    fixes. Reported together they are indistinguishable, and the decision about
    whether to invest in static signature extraction rests on telling them apart.
    """
    outcomes: dict[str, int] = {}
    strategies: dict[str, int] = {}
    kinds: dict[str, int] = {}
    error_types: dict[str, int] = {}
    for row in rows:
        outcomes[row.get("outcome", "unknown")] = outcomes.get(row.get("outcome", "unknown"), 0) + 1
        strategies[row.get("arg_strategy", "none")] = strategies.get(row.get("arg_strategy", "none"), 0) + 1
        kinds[row.get("kind", "unknown")] = kinds.get(row.get("kind", "unknown"), 0) + 1
        if row.get("error_type"):
            error_types[row["error_type"]] = error_types.get(row["error_type"], 0) + 1
    return {"total": len(rows), "outcomes": outcomes, "arg_strategies": strategies,
            "kinds": kinds, "error_types": error_types}


_AWS_CANARY_ID = "AKIADASTCANARY0000AB"
_AWS_CANARY_SECRET = "dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e"


def plant_credential_canary(workspace: Path) -> None:
    """Fake-but-real-shaped AWS credentials, planted at {workspace}/home so a
    package that reads ~/.aws/credentials (".aws" is already a sensitive-path
    read -- see collectors.py's _SENSITIVE) and tries to exfiltrate it
    produces a much stronger signal than "read a sensitive path" alone: the
    key never reaches real AWS (sinkhole.py catches every outbound request),
    and sinkhole.scan_credential_patterns's existing AKIA[0-9A-Z]{16} pattern
    already matches this exact value -- no new detection code needed.

    Lives under the workspace rather than the versioned analysis image so a
    fresh canary is scoped to one run and can never leak state between
    analyses. sandbox.py bind-mounts this directory at SANDBOX_HOME (/home/dev)
    and analyze_package sets HOME there (see stage_env) so the analyzed
    package's own os.path.expanduser("~") finds it, and chmods it
    world-readable (see analyze_package's os.chmod(workspace, 0o777)) since
    SANDBOX_UID (sandbox.py) is a fixed uid unrelated to whatever uid created
    the workspace.
    """
    aws_dir = workspace / "home" / ".aws"
    aws_dir.mkdir(parents=True, exist_ok=True)
    (aws_dir / "credentials").write_text(
        "[default]\n"
        f"aws_access_key_id = {_AWS_CANARY_ID}\n"
        f"aws_secret_access_key = {_AWS_CANARY_SECRET}\n"
        "region = us-east-1\n"
    )
    os.chmod(workspace / "home", 0o755)
    os.chmod(aws_dir, 0o755)
    os.chmod(aws_dir / "credentials", 0o644)


def own_console_scripts(site_dir: Path, package: str) -> list[str]:
    """Reads this package's own [console_scripts] entry points (not its dependencies') so import-only analysis can be extended a step further."""
    dist_info = _dist_info_dir(site_dir, package)
    entry_points_file = dist_info / "entry_points.txt" if dist_info else None
    if not entry_points_file or not entry_points_file.exists():
        return []
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(entry_points_file)
    except configparser.Error:
        return []
    return list(parser["console_scripts"]) if parser.has_section("console_scripts") else []


def _output_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def _extract_harness_process(stderr) -> tuple[str, dict | None]:
    """Removes and returns the launcher's first trusted PID marker.

    The launcher writes it before exec'ing any untrusted code. A package may
    print the same prefix later, but the first valid marker has already been
    captured from the same pipe by then.
    """
    record = None
    kept: list[str] = []
    for line in _output_text(stderr).splitlines(keepends=True):
        candidate = line.rstrip("\r\n")
        if record is None and candidate.startswith(instrumentation.HARNESS_PROCESS_MARKER):
            try:
                parsed = json.loads(candidate.removeprefix(instrumentation.HARNESS_PROCESS_MARKER))
            except (json.JSONDecodeError, TypeError):
                parsed = None
            if (
                isinstance(parsed, dict)
                and isinstance(parsed.get("pid"), int)
                and isinstance(parsed.get("stage"), str)
                and isinstance(parsed.get("command"), list)
            ):
                record = parsed
                continue
        kept.append(line)
    return "".join(kept), record


def run_stage(name, command, cwd, timeout, sandboxed=False, env=None, container=None):
    """Runs one stage's command, either on the host (sandboxed=False) or inside `container` --
    the one long-lived container start_sandbox_container() already created for this whole
    analysis (see analyze_package), via docker_exec_command() rather than a fresh `docker run`
    per stage.

    On timeout this deliberately does *not* kill anything (contrast the old per-stage
    `docker rm -f`): killing this exec's own client process never reaches whatever it started
    inside the container (see docker_exec_command's docstring), so a stage that gives up waiting
    on a slow/sleeping payload simply stops waiting -- the container, and whatever is still
    running in it, stays alive for later stages to keep observing, exactly like npm's soft-cap
    (collectors/package-log.sh) instead of PyPI's old kill-on-timeout. The container is only
    ever actually torn down once, in analyze_package's `finally`, via stop_sandbox_container.
    """
    started = time.monotonic(); started_at = now()
    if sandboxed and not container:
        raise RuntimeError("sandbox unavailable: no sandbox container has been started for this analysis")
    if sandboxed:
        # The launcher records the PID of DAST's own root command and then
        # execs the requested argv without a shell.  gVisor normalization uses
        # that record to keep this one harness process out of judgment while
        # retaining every child process the analyzed package starts.
        stage_command = [
            "python",
            "-S",
            f"/workspace/{instrumentation.STAGE_LAUNCHER_NAME}",
            name,
            *[str(part) for part in command],
        ]
        run_command = docker_exec_command(container, stage_command, env=env)
    else:
        run_command = command
    try:
        result = subprocess.run(run_command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        status = "completed" if result.returncode == 0 else "failed"
        timed_out = False
        stderr, harness_process = (
            _extract_harness_process(result.stderr)
            if sandboxed
            else (_output_text(result.stderr), None)
        )
        stdout = _output_text(result.stdout)
        stdout, stderr, code = stdout[-settings.max_output_bytes:], stderr[-settings.max_output_bytes:], result.returncode
    except subprocess.TimeoutExpired as exc:
        stderr, harness_process = (
            _extract_harness_process(exc.stderr)
            if sandboxed
            else (_output_text(exc.stderr), None)
        )
        status, timed_out, stdout, stderr, code = "timeout", True, _output_text(exc.stdout)[-settings.max_output_bytes:], stderr[-settings.max_output_bytes:], None
    return StageResult(name=name, status=status, started_at=started_at, finished_at=now(), duration_seconds=round(time.monotonic() - started, 3), exit_code=code, stdout=stdout, stderr=stderr, timeout=timed_out, harness_process=harness_process)


def _fix_workspace_permissions(workspace: Path) -> None:
    """Recursively chmods the workspace back to host-writable after sandboxed stages ran as
    SANDBOX_UID (see sandbox.py) -- otherwise tempfile.TemporaryDirectory's own cleanup (running as
    whatever host user this process is) can't remove files/dirs the sandbox created (e.g.
    __pycache__), since unlink needs write permission on the *containing* directory, not ownership of
    the file -- and a directory the sandbox created (default umask, not the 0o777 this function only
    ever applied to the workspace root itself) doesn't grant that. Runs as SANDBOX_UID via a throwaway
    container so it can chmod files it doesn't otherwise own; best-effort since a failure here should
    not fail the analysis itself, just leave that one workspace for manual cleanup."""
    try:
        subprocess.run(
            ["docker", "run", "--rm", "--user", f"{SANDBOX_UID}:{SANDBOX_GID}",
             "-v", f"{workspace}:/workspace", select_python_image(None), "chmod", "-R", "777", "/workspace"],
            capture_output=True, timeout=30,
        )
    except (subprocess.TimeoutExpired, OSError):
        pass


def analyze_package(package: str | None = None, version: str | None = None, artifact="auto", network="sinkhole", timeout=540, analysis_id: str | None = None, on_stage=None, local_artifact: Path | None = None, offline: bool = False) -> AnalysisReport:
    analysis_id = analysis_id or str(uuid.uuid4()); started = now(); events = []; stages = []; errors = []
    # Each sandboxed stage already has its own per-stage timeout (60s install, 90s build, ...), but
    # nothing previously bounded the *sum* of them -- a pathological package (sdist build + install +
    # several import candidates + console-script probes) could still run well past what a caller's
    # own `timeout` was meant to cap. `deadline` is that overall wall-clock budget; stages skipped
    # because of it are still recorded (status="timeout") so hyena_dast.pypi_adapter's per-stage
    # reason-code classification sees exactly why, instead of the stage simply never appearing.
    deadline = time.monotonic() + timeout
    cap_runsc_logs(settings.runsc_log_dir)
    def track(stage_result):
        stages.append(stage_result)
        if on_stage: on_stage(stage_result.name, stage_result.status)
    def skipped_stage(name: str) -> StageResult:
        result = StageResult(name=name, status="timeout", started_at=now(), finished_at=now(), duration_seconds=0, exit_code=None, stdout="", stderr=f"skipped: overall analysis timeout ({timeout}s) exceeded before this stage started", timeout=True)
        track(result)
        return result
    # An offline analysis keeps its workspace under the run's own work root
    # instead of the system temp directory: the artifacts and every trace of the
    # run stay inside data/, which is where this pipeline requires them to be.
    work_root = Path(os.environ["HYENA_DAST_WORK_ROOT"]) if offline else None
    if offline and local_artifact is None:
        raise ValueError("offline DAST requires a local artifact")
    if work_root is not None:
        work_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pypi-dast-", dir=work_root) as temp:
        workspace = Path(temp)
        # SANDBOX_UID (sandbox.py) is a fixed non-root uid unrelated to
        # whatever uid created this directory (root, if the backend process
        # itself runs as root -- see sandbox.py's own comment on why that's
        # no longer passed through as --user). tempfile.TemporaryDirectory's
        # default 0700 would otherwise make every sandboxed stage's own
        # reads/writes into /workspace fail with permission denied.
        os.chmod(workspace, 0o777)
        plant_credential_canary(workspace)
        fs = FilesystemCollector(); runtime = RuntimeCollector(); before = fs.snapshot([workspace])
        sandbox_ready, sandbox_reason, sandbox_runtime = check_runtime()
        # check_runtime() answered for sandbox_runtime (the -trace variant when configured). The
        # observability fallback below may run under a different runtime, and then this is what the
        # report must reflect -- not the answer for a runtime this analysis never used.
        resource_limits_ok = sandbox_ready
        gvisor = GvisorRemoteCollector(
            # Streamed straight into this analysis's log bundle (write_log_bundle leaves it in
            # place) instead of raw/ plus a second copy in logs/ -- one on-disk copy of the trace.
            settings.data_dir / analysis_id / "logs" / "gvisor-trace.json",
            settings.trace_collector_bin,
            settings.gvisor_trace_socket,
            settings.gvisor_trace_lock,
            slots=None if settings.trace_socket_pinned else read_trace_slots(settings.trace_slot_table),
        )
        # chmod/fchmod/fchmodat have no seccheck trace point, so the remote stream above cannot carry
        # them at all; this reads them out of the --strace log the same runtime already writes.
        strace = GvisorStraceCollector(
            settings.data_dir / analysis_id / "logs",
            settings.strace_collector_script,
            settings.runsc_log_dir,
        )
        remote_trace_configured = sandbox_ready and sandbox_runtime == settings.trace_runtime
        remote_trace_active = False
        execution_runtime = sandbox_runtime
        # One name for the whole analysis: a compatibility retry recreates the container, and the
        # package must not see its host change between two containers of the same run.
        container_hostname = sandbox_hostname()
        pcap = None  # may never be constructed if failure happens before the install stage
        raw_files: dict[str, str | Path] = {"gvisor-trace.json": gvisor.raw_path}
        report_signals: dict = {}
        try:
            if local_artifact:
                # No PyPI round-trip at all — the artifact came from an upload (e.g. a real malicious
                # sample that was never going to be on PyPI in the first place). resolve/download stay in
                # the stage list as instant no-ops so report consumers do not need to
                # special-case this path.
                track(StageResult(name="resolve", status="completed", started_at=now(), finished_at=now(), duration_seconds=0, exit_code=0, stdout=f"using uploaded artifact: {local_artifact.name}", stderr="", timeout=False))
                selected = workspace / local_artifact.name
                shutil.copy(local_artifact, selected)
                track(StageResult(name="download", status="completed", started_at=now(), finished_at=now(), duration_seconds=0, exit_code=0, stdout="(skipped — using uploaded artifact, not fetched from PyPI)", stderr="", timeout=False))
            else:
                requested = package if version is None else f"{package}=={version}"
                track(run_stage("resolve", [sys.executable, "-c", f"print('resolved by pip download: {requested}')"], workspace, 5))
                # Acquire only the target artifact for static inspection. Runtime/build dependencies
                # are deliberately left to pip inside the gVisor container, where their own hooks and
                # subprocesses are observable just like npm's dependency installation.
                host_dependency_flag = [] if network in {"disabled", "restricted"} else ["--no-deps"]
                download = run_stage("download", [sys.executable, "-m", "pip", "download", *host_dependency_flag, "--disable-pip-version-check", "--retries", "1", "--timeout", "15", "--dest", str(workspace), requested], workspace, 120); track(download)
                selected = select_artifact(list(workspace.iterdir()), package, artifact)
                if selected is None: raise RuntimeError(download.stderr or "No artifact downloaded")
            distribution_type = "wheel" if selected.suffix == ".whl" else "sdist"
            # A wheel is already built, so the build stage never runs for one. Recorded explicitly:
            # an absent stage otherwise reads the same as a stage that failed or was skipped by the
            # overall timeout. And `--artifact sdist` is a preference over what pip actually
            # downloaded, not a guarantee -- pip fetches the wheel when one exists, and the run then
            # silently analyzed a wheel while the caller believed it was exercising the build path.
            build_skipped_reason = None if distribution_type == "sdist" else "artifact is a wheel; there is nothing to build"
            if artifact == "sdist" and distribution_type == "wheel":
                errors.append("requested --artifact sdist but only a wheel was available for this package: analyzed the wheel, so the build stage did not run")
            lister = "zipfile" if selected.suffix in (".whl", ".zip") else "tarfile"
            track(run_stage("inspect", [sys.executable, "-m", lister, "-l", str(selected)], workspace, 20))

            # Host-side signal extraction: independent of sandbox network mode, runs whether or not the
            # sandboxed stages below succeed, so it happens right after the artifact is on disk.
            metadata = read_package_metadata(selected)
            package = package or metadata.get("name") or guess_package_name(selected.name)
            version = version or metadata.get("version")
            # Some packages (for example ones built from a stale template) only
            # support an old Python — a single fixed sandbox image can't run those at all, so pick a
            # supported image version that actually satisfies the package's own Requires-Python.
            candidate_python_images = python_image_candidates(metadata.get("requires_python"))
            python_image = candidate_python_images[0]
            python_version = python_version_from_image(python_image)
            image_prepare_started = time.monotonic()
            # Offline runs find the versioned image baked into the VM (the VM image build script);
            # a missing one fails here as SandboxUnavailable rather than halfway through a stage.
            ensure_python_image_available(python_image)
            # Building a trusted, reusable infrastructure image is preparation rather than target
            # execution. A first use of Python 3.8 must not consume that package's dynamic-analysis
            # budget merely because its versioned image was not cached yet.
            deadline += time.monotonic() - image_prepare_started
            if offline:
                registry_meta = {"status": "unavailable", "reason": "offline mode"}
                download_stats = {"status": "unavailable", "reason": "offline mode"}
                typosquat = {"status": "unavailable", "reason": "offline mode"}
            else:
                registry_meta = _safe_call(registry.fetch_registry_meta, package, version)
                download_stats = _safe_call(registry.fetch_download_stats, package)
                typosquat = _safe_call(registry.typosquat_check, package, settings.data_dir / "_cache", settings.top_packages_cache_ttl_hours)
            try:
                source_root = static_scan.extract_source_tree(selected, workspace / "_src")
                static_scan_result = static_scan.scan_source_tree(source_root)
            except Exception as exc:
                source_root, static_scan_result = None, {"status": "unavailable", "reason": str(exc)}
            diff_previous = (
                _safe_call(static_scan.diff_against_previous_release, package, metadata.get("version") or version, registry_meta.get("release_history", []), source_root, workspace)
                if source_root and not offline else {"status": "unavailable", "reason": "offline mode or source extraction failed"}
            )
            raw_files["package-metadata.json"] = json.dumps(metadata, indent=2, default=str)
            raw_files["registry-meta.json"] = json.dumps(registry_meta, indent=2, default=str)
            raw_files["static-scan.json"] = json.dumps({**static_scan_result, "diff_against_previous_release": diff_previous}, indent=2, default=str)

            instrumentation.write_bootstrap(workspace)
            instrumentation.write_stage_launcher(workspace)
            runner_source.write_import_sweep(workspace)
            runner_source.write_file_sweep(workspace)
            runner_source.write_call_sweep(workspace)
            # sinkhole starts (and its per-analysis docker network + NAT rule go up) before the other
            # collectors, since a failed sinkhole must fail the *whole run* closed to "restricted"
            # (--network none) rather than silently falling through to a real bridge network — pcap and
            # every sandboxed stage below need to know that outcome before they start.
            relay = (
                {"url": settings.registry_relay_url, "token": settings.registry_relay_token,
                 "key": settings.registry_relay_key}
                if settings.registry_relay_url else None
            )
            sinkhole = (
                Sinkhole(workspace, analysis_id, allow_registry=settings.pypi_registry_egress, relay=relay)
                if network == "sinkhole" else None
            )
            if sinkhole:
                sinkhole.start()
            effective_network = network if (sinkhole is None or sinkhole.active) else "restricted"
            relay_active = bool(sinkhole and sinkhole.active and sinkhole.relay_active)
            host_sampler = HostSamplerCollector(); pcap = PcapCollector(effective_network, workspace / "network.pcap", interface=("any" if sinkhole and sinkhole.active else "docker0"), capture_filter=(f"net {sinkhole.subnet}" if sinkhole and sinkhole.active and sinkhole.subnet else None), infra_ips={sinkhole.bind_ip} if sinkhole and sinkhole.active and sinkhole.bind_ip else None); ebpf = EbpfCollector()
            for collector in (host_sampler, pcap, ebpf):
                collector.start()
            dns_ip = sinkhole.bind_ip if sinkhole and sinkhole.active else None
            docker_net = sinkhole.docker_network if sinkhole and sinkhole.active else None
            ca_path = "/workspace/mitm-ca.pem" if sinkhole and sinkhole.active else None
            def stage_env(stage: str) -> dict[str, str]:
                # HOME -> the canary credentials directory (plant_credential_canary,
                # above): a bare python:X.Y-slim image has no passwd entry for
                # SANDBOX_UID, so os.path.expanduser("~") would otherwise resolve to
                # "/" or fail outright instead of finding ~/.aws/credentials.
                env = {**instrumentation.stage_env(stage=stage, ca_path=ca_path), "HOME": SANDBOX_HOME}
                if stage.rsplit(":", 1)[-1] in {"build", "build_retry", "install"} and ca_path:
                    # Through the relay, pip's registry connection ends at the sinkhole's registry
                    # front, whose certificate the sinkhole CA signs. Directly, pip must validate the
                    # real PyPI certificate. Either way package code spawned by pip still sees
                    # REQUESTS_CA_BUNDLE/SSL_CERT_FILE and trusts the sinkhole CA for what we intercept.
                    env["PIP_CERT"] = ca_path if relay_active else "/etc/ssl/certs/ca-certificates.crt"
                return env
            # One container for every sandboxed stage below (build/install/import/call/probe),
            # docker-exec'd into rather than docker-run per stage -- see start_sandbox_container's own
            # docstring for why: it's what lets a stage that times out waiting on a slow/sleeping
            # payload leave it running for a later stage to keep observing, instead of the old
            # per-stage `docker rm -f` killing it outright. Raises "sandbox unavailable: ..." on
            # failure, same wording run_stage's old check_runtime() call used, so the existing
            # except-Exception handling below and pypi_adapter's substring match both still work.
            # Widened to start right here (was: right before the try below) -- a container-creation
            # failure (start_sandbox_container raising, or the sandbox_ready gate below) used to
            # happen *before* the try/finally that stops host_sampler/pcap/ebpf/sinkhole, leaking
            # their per-analysis resources (tcpdump process, sinkhole's docker network) on every
            # such failure.
            container_name = None
            trace_container_id = None
            trace_container_ids: list[str] = []
            container_ready_at = None
            sandbox_command_outputs: dict[str, str] = {}
            try:
                # sandbox_ready is also the resource-limit answer: check_runtime() only
                # returns ready after verify_resource_limits()'s live --pids-limit probe
                # passes, so it doubles as the report's resource_limits_verified (see
                # hyena_dast.contracts.ExecutionReport) instead of that field silently
                # defaulting to True on a run that never confirmed anything.
                if not sandbox_ready:
                    raise RuntimeError(f"sandbox unavailable: {sandbox_reason}")
                # This is an observability soft gate. If the remote sink cannot start, the package
                # still runs under the verified resource limits and the remaining collectors keep
                # their partial evidence. Concurrent PyPI analyses serialize ownership of PyPI's
                # fixed socket; npm has a different runtime, socket, and lock.
                if remote_trace_configured:
                    # Inventory PyPI's runsc log directory before this analysis's container exists, so its own
                    # strace logs are distinguishable from other PyPI analyses already in that
                    # directory. Independent of the remote sink: one failing leaves the other.
                    strace.start()
                    lock_started = time.monotonic()
                    remote_trace_active = gvisor.start(lock_timeout=max(60.0, float(timeout)))
                    # Socket waiting is queueing, not target execution; keep the requested stage
                    # budget intact once this analysis owns the collector.
                    deadline += time.monotonic() - lock_started
                    if remote_trace_active and gvisor.runtime and gvisor.runtime != sandbox_runtime:
                        # A trace slot other than the base runtime: the container starts on the
                        # runtime whose socket this collector owns, and that runtime proves the
                        # resource limits hold under itself before any package code runs.
                        slot_limits_ok, slot_limits_reason = verify_resource_limits(gvisor.runtime)
                        if not slot_limits_ok:
                            gvisor.stop()
                            raise RuntimeError(f"sandbox unavailable: {slot_limits_reason}")
                        execution_runtime = gvisor.runtime
                    if not remote_trace_active:
                        # A traced container must not connect to the fixed socket while another
                        # analysis owns it. Fall back to isolation-only runsc when observation is
                        # degraded, but only after verifying the limits on the runtime we will
                        # actually use; that safety property remains a hard gate.
                        execution_runtime = settings.sandbox_runtime
                        if execution_runtime != sandbox_runtime:
                            fallback_limits_ok, fallback_limits_reason = verify_resource_limits(execution_runtime)
                            resource_limits_ok = fallback_limits_ok
                            if not fallback_limits_ok:
                                raise RuntimeError(f"sandbox unavailable: {fallback_limits_reason}")
                container_name = start_sandbox_container(
                    workspace, effective_network, execution_runtime, dns_ip, docker_net, python_image,
                    registry_host_ip=sinkhole.bind_ip if relay_active and sinkhole is not None else None,
                    hostname=container_hostname,
                )
                for label, command in (
                    ("id_output", ["id"]),
                    ("uname_output", ["uname", "-a"]),
                    ("hosts_file", ["cat", "/etc/hosts"]),
                ):
                    try:
                        output = subprocess.run(
                            ["docker", "exec", container_name, *command],
                            capture_output=True, text=True, timeout=5, check=False,
                        )
                        if output.returncode == 0:
                            sandbox_command_outputs[label] = output.stdout.strip()
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                # Everything gVisor reported before this is the container coming up (its keep-alive
                # main process, start_sandbox_container's exec-readiness probes), not the package.
                container_ready_at = now()
                trace_container_id = sandbox_container_id(container_name)
                if trace_container_id:
                    trace_container_ids.append(trace_container_id)
                # build/install run untrusted setup.py / PEP517 build-backend code, so the remote
                # syscall stream observes them too;
                # the analyzer exempts our own "pip install" invocation there instead of skipping collection entirely.
                build = None
                build_extra_requires: list[str] = []
                if distribution_type == "sdist":
                    if time.monotonic() > deadline:
                        skipped_stage("build")
                    else:
                        # A pyproject.toml's [build-system].requires (poetry-core, hatchling, ...) is fetched
                        # by pip's own build-isolation subprocess, which inherits --no-index/--find-links from
                        # this outer call — copying the cached backend wheels into workspace first is what
                        # actually makes them reachable at /workspace inside the container.
                        # An offline run reads the cache that was populated before it started; it never
                        # reaches a registry to fill one mid-analysis.
                        backend_cache = build_backend_cache_dir(python_version)
                        backend_wheels = (
                            list(backend_cache.iterdir())
                            if offline and backend_cache.is_dir()
                            else ensure_build_backends_cached(settings.data_dir / "_build_backends", python_version)
                        )
                        for wheel in backend_wheels:
                            try:
                                shutil.copy(wheel, workspace / wheel.name)
                            except OSError:
                                pass
                        build = run_stage("build", ["python", "-m", "pip", "wheel", "--no-deps", "--no-cache-dir", *sandbox_pip_sources(effective_network, relay_active), f"/workspace/{selected.name}", "-w", "/workspace/built"], workspace, 90, True, env=stage_env("build"), container=container_name); track(build)
                        # A setup.py that imports an undeclared module (requests, urllib3, ...) before setup()
                        # dies in pip's isolated build env before any payload after that import runs. Rebuild a
                        # copy whose [build-system].requires names the module, so pip fetches it inside this same
                        # sandboxed build with isolation intact: the retry is still a build of the package.
                        project_dir = sdist_project_dir(source_root)
                        for _ in range(_BUILD_RETRY_ROUNDS):
                            failure = classify_stage_failure(build)
                            if (not failure or failure["code"] != "build_import_missing" or project_dir is None
                                    or not registry_reachable(effective_network, relay_active)
                                    or deadline - time.monotonic() < _BUILD_RETRY_MIN_REMAINING_S):
                                break
                            extra = [name for name in missing_build_requirements(f"{build.stdout}\n{build.stderr}") if name not in build_extra_requires]
                            retry_sdist = prepare_build_retry_source(project_dir, workspace / "_build_retry", build_extra_requires + extra) if extra else None
                            if retry_sdist is None:
                                break
                            build_extra_requires += extra
                            build = run_stage("build_retry", ["python", "-m", "pip", "wheel", "--no-deps", "--no-cache-dir", *sandbox_pip_sources(effective_network, relay_active), f"/workspace/{retry_sdist.relative_to(workspace).as_posix()}", "-w", "/workspace/built"], workspace, 90, True, env=stage_env("build_retry"), container=container_name); track(build)
                install_artifact = built_wheel_install_target(workspace, selected, build)
                site_dir = workspace / "site"
                python_attempts = [{"version": python_version, "image": python_image, "primary": True}]
                file_sweep_rows: list[dict] = []
                file_sweep_targets: list[dict] = []
                if time.monotonic() > deadline:
                    install = skipped_stage("install")
                    import_candidates = []
                else:
                    # Exactly like npm install: pip resolves and installs the target's complete runtime
                    # dependency closure in the already-observed container. We do not classify direct vs
                    # transitive dependencies here, and no dependency hook executes on the host.
                    # Offline (the analysis VM), an uploaded artifact brings no dependencies with it,
                    # so only the artifact itself is installed -- see sandbox_install_command.
                    no_deps = bool(local_artifact) and not registry_reachable(effective_network, relay_active)
                    install = run_stage(
                        "install", sandbox_install_command(install_artifact, effective_network, no_deps=no_deps, relay_active=relay_active), workspace,
                        90, True, env=stage_env("install"), container=container_name,
                    ); track(install)
                    # Preserve the pre-existing fallback before a retry changes
                    # Python/container state, so version adaptation cannot cost
                    # an install-time behavior that was already observable.
                    install_fallback = None
                    if install.status != "completed":
                        install_fallback = run_setup_install_fallback(
                            source_root, workspace, container_name, stage_env, track,
                        )
                    # Retry only an explicit Python-3 compatibility failure.
                    # Network, dependency, arbitrary build, timeout and package
                    # exceptions stay on the first image so retries cannot hide
                    # a real failure or multiply noisy execution.  Each retry
                    # gets a new sandbox and a clean target directory.
                    if install.status != "completed" and is_python_compatibility_failure(build, install):
                        for retry_image in candidate_python_images[1:]:
                            retry_floor = 210 if distribution_type == "sdist" else 120
                            if deadline - time.monotonic() < retry_floor:
                                break
                            retry_version = python_version_from_image(retry_image)
                            prepare_started = time.monotonic()
                            try:
                                ensure_python_image_available(retry_image)
                            except SandboxUnavailable as exc:
                                # Offline (the analysis VM) only the images baked into it exist; a
                                # retry image that is not there ends the retries, not the analysis.
                                python_attempts.append({
                                    "version": retry_version, "image": retry_image, "primary": False,
                                    "build_status": "not_run", "install_status": "not_run",
                                    "error": str(exc)[:500],
                                })
                                break
                            deadline += time.monotonic() - prepare_started
                            if container_name:
                                stop_sandbox_container(container_name)
                                container_name = None
                            if site_dir.exists():
                                failed_site = workspace / f"_failed_site_py{python_version.replace('.', '')}"
                                try:
                                    site_dir.rename(failed_site)
                                except OSError:
                                    shutil.rmtree(site_dir, ignore_errors=True)
                            container_name = start_sandbox_container(
                                workspace, effective_network, execution_runtime, dns_ip, docker_net, retry_image,
                                registry_host_ip=sinkhole.bind_ip if relay_active and sinkhole is not None else None,
                                hostname=container_hostname,
                            )
                            trace_container_id = sandbox_container_id(container_name)
                            if trace_container_id:
                                trace_container_ids.append(trace_container_id)
                            python_image = retry_image
                            python_version = retry_version
                            prefix = f"py{retry_version.replace('.', '')}"
                            retry_build = None
                            retry_install_artifact = selected.name
                            if distribution_type == "sdist":
                                retry_build_dir = workspace / f"built_{prefix}"
                                retry_build = run_stage(
                                    f"{prefix}:build",
                                    ["python", "-m", "pip", "wheel", "--no-deps", "--no-cache-dir",
                                     *sandbox_pip_sources(effective_network, relay_active), f"/workspace/{selected.name}",
                                     "-w", f"/workspace/{retry_build_dir.name}"],
                                    workspace, 90, True, env=stage_env(f"{prefix}:build"), container=container_name,
                                )
                                track(retry_build)
                                retry_wheels = sorted(retry_build_dir.glob("*.whl"))
                                if retry_build.status == "completed" and len(retry_wheels) == 1:
                                    retry_install_artifact = retry_wheels[0].relative_to(workspace).as_posix()
                            install = run_stage(
                                f"{prefix}:install", sandbox_install_command(
                                    retry_install_artifact, effective_network, no_deps=no_deps, relay_active=relay_active,
                                ),
                                workspace, 90, True, env=stage_env(f"{prefix}:install"), container=container_name,
                            )
                            track(install)
                            install_artifact = retry_install_artifact
                            python_attempts.append({
                                "version": retry_version, "image": retry_image, "primary": False,
                                "build_status": retry_build.status if retry_build else "skipped_wheel",
                                "install_status": install.status,
                            })
                            build = retry_build if retry_build is not None else build
                            if install.status == "completed":
                                break
                            if not is_python_compatibility_failure(retry_build, install):
                                break
                    # Tries each import candidate (see resolve_import_candidates -- top_level.txt,
                    # then what's actually on disk under site/, then the normalized distribution
                    # name last) as its own tracked stage, most-authoritative-first, stopping at
                    # the first one that actually imports. A distribution/import name mismatch
                    # (beautifulsoup4 -> bs4, scikit-learn -> sklearn, ...) no longer means "silently
                    # never even tried the right name" -- and every attempt (successful or not)
                    # stays in `stages` for hyena_dast.pypi_adapter to build ExecutionReport from.
                    import_candidates = resolve_import_candidates(site_dir, package)
                import_module = None
                import_stage = None
                for candidate in import_candidates:
                    if time.monotonic() > deadline:
                        import_stage = import_stage or skipped_stage(f"import:{candidate}")
                        break
                    attempt = run_stage(f"import:{candidate}", ["python", "-c", f"import sys; sys.path.insert(0, '/workspace/site'); import {candidate}"], workspace, 30, True, env=stage_env(f"import:{candidate}"), container=container_name)
                    track(attempt)
                    import_stage = import_stage or attempt  # first attempt is the one reported if every candidate fails
                    if attempt.status == "completed":
                        import_module, import_stage = candidate, attempt
                        events.append(runtime.event(
                            f"import:{candidate}", "code.import",
                            {"module": candidate, "outcome": "loaded"}, "code",
                        ))
                        break
                # Preserve the normal install/import path above.  This fallback
                # only fills the two coverage holes where it produced no usable
                # module: execute package-owned installed files after import
                # failure, or extracted source files after install failure.
                # Merely reaching this path is not suspicious and carries no
                # score; the ordinary syscall/network/file rules still require
                # actual risky behavior.
                install_succeeded = install.status == "completed" and install.exit_code == 0
                if not import_module:
                    if install_succeeded:
                        host_file_targets = resolve_installed_file_targets(site_dir, package, import_candidates)
                        file_sweep_stage_name = "installed_file_sweep"
                    else:
                        host_file_targets = resolve_source_file_targets(source_root)
                        file_sweep_stage_name = "source_file_sweep"
                    file_sweep_targets = _containerize_file_targets(host_file_targets, workspace)
                    remaining = deadline - time.monotonic()
                    if file_sweep_targets and remaining > 5:
                        (workspace / runner_source.FILE_SWEEP_TARGETS_NAME).write_text(
                            json.dumps(file_sweep_targets), encoding="utf-8"
                        )
                        file_budget = max(1, min(120, int(remaining) - 10))
                        file_stage = run_stage(
                            file_sweep_stage_name,
                            ["python", f"/workspace/{runner_source.FILE_SWEEP_SCRIPT_NAME}",
                             f"/workspace/{runner_source.FILE_SWEEP_LOG_NAME}",
                             f"/workspace/{runner_source.FILE_SWEEP_TARGETS_NAME}",
                             str(file_budget),
                             str(runner_source._FILE_PER_TARGET_TIMEOUT_S),
                             str(runner_source._FILE_SETTLE_TIMEOUT_S)],
                            workspace, file_budget + 5, True,
                            env=stage_env(file_sweep_stage_name), container=container_name,
                        )
                        track(file_stage)
                        file_sweep_rows = instrumentation.read_jsonl(
                            workspace / runner_source.FILE_SWEEP_LOG_NAME
                        )
                        for row in file_sweep_rows:
                            if row.get("ok"):
                                events.append(runtime.event(
                                    file_sweep_stage_name, "code.forced_execute",
                                    {"path": row.get("path"), "module": row.get("module"),
                                     "mode": row.get("mode")}, "code",
                                ))
                # Every module the package installed, in one stage. The loop
                # above stops at the first candidate that imports, which was only ever
                # about identifying the package's import name -- it leaves every
                # submodule unexecuted, and an import-time payload in one of them
                # (pkg/_vendor/telemetry.py, say) never ran at all.
                #
                # Deliberately a separate stage rather than more `import:<name>` stages:
                # hyena_dast.pypi_adapter classifies failures by that prefix (a failed
                # `import:` means the package could not be imported at all), and a
                # submodule that legitimately fails to import must not be read as that.
                # One `docker exec` regardless of module count, since the per-module
                # loop runs inside the container.
                sweep_modules: list[str] = []
                import_sweep_rows: list[dict] = []
                if import_module:
                    # Include the successful root again. Its quick identification
                    # import above exits immediately; running it in the isolated
                    # sweep is what gives a single-module distribution the same
                    # background-thread settle window as every submodule.
                    sweep_modules = list(dict.fromkeys([
                        import_module, *resolve_sweep_modules(site_dir, import_candidates),
                    ]))
                if sweep_modules and time.monotonic() <= deadline:
                    (workspace / runner_source.IMPORT_SWEEP_TARGETS_NAME).write_text(
                        json.dumps(sweep_modules), encoding="utf-8"
                    )
                    # The runner's own budget is set below the stage timeout so it gets
                    # to write its own "skipped: budget" rows and exit cleanly, rather
                    # than being cut off with the reason unrecorded.
                    sweep_budget = max(10, min(120, int(deadline - time.monotonic()) - 20))
                    sweep_stage = run_stage(
                        "import_sweep",
                        ["python", f"/workspace/{runner_source.IMPORT_SWEEP_SCRIPT_NAME}",
                         f"/workspace/{runner_source.IMPORT_SWEEP_LOG_NAME}",
                         f"/workspace/{runner_source.IMPORT_SWEEP_TARGETS_NAME}",
                         str(sweep_budget),
                         str(runner_source._IMPORT_PER_MODULE_TIMEOUT_S),
                         str(runner_source._IMPORT_SETTLE_TIMEOUT_S)],
                        workspace, sweep_budget + 15, True,
                        env=stage_env("import_sweep"), container=container_name,
                    )
                    track(sweep_stage)
                    # Read from the file, not stdout: it is written line-by-line and
                    # flushed, so a stage that timed out still yields everything up to
                    # the module that hung.
                    import_sweep_rows = instrumentation.read_jsonl(
                        workspace / runner_source.IMPORT_SWEEP_LOG_NAME
                    )
                    for row in import_sweep_rows:
                        if row.get("ok"):
                            # Recorded as a code-level event, not a process.exec. An import is
                            # not a process execution, and dressing it as one feeds it to rules
                            # that match on argv text -- python.runtime_install fires on "pip"
                            # appearing anywhere in the arguments, so a module whose name merely
                            # contains it became a HIGH finding.
                            events.append(runtime.event("import_sweep", "code.import", {"module": row["module"]}, "code"))
                # Importing runs a module's top-level code and nothing else. Plenty of
                # real payloads sit behind a function that has to actually be called.
                # The old stage called at most five of them -- plain functions only, and
                # only ones with no required parameter -- which excluded every class,
                # coroutine, generator, and any function taking an argument.
                #
                # This walks the exports of every module that imported and calls what it
                # finds. Traversal and calling are separate phases inside the runner,
                # with the candidate list written to disk in between, so a call that
                # kills the interpreter still leaves a record of what it never reached.
                called_functions: list[dict] = []
                call_progress: list[dict] = []
                callable_modules = list(dict.fromkeys(
                    ([import_module] if import_module else [])
                    + [row["module"] for row in import_sweep_rows if row.get("ok")]
                ))
                if callable_modules and time.monotonic() <= deadline:
                    (workspace / runner_source.CALL_SWEEP_TARGETS_NAME).write_text(
                        json.dumps({"modules": callable_modules, "roots": import_candidates}),
                        encoding="utf-8",
                    )
                    call_budget = max(10, min(180, int(deadline - time.monotonic()) - 20))
                    call_stage = run_stage(
                        "call_sweep",
                        ["python", f"/workspace/{runner_source.CALL_SWEEP_SCRIPT_NAME}",
                         f"/workspace/{runner_source.CALL_SWEEP_CANDIDATES_NAME}",
                         f"/workspace/{runner_source.CALL_SWEEP_PROGRESS_NAME}",
                         f"/workspace/{runner_source.CALL_SWEEP_RESULTS_NAME}",
                         f"/workspace/{runner_source.CALL_SWEEP_TARGETS_NAME}",
                         str(call_budget)],
                        workspace, call_budget + 15, True,
                        env=stage_env("call_sweep"), container=container_name,
                    )
                    track(call_stage)
                    # Read from the files, not stdout: they are flushed per line, so a
                    # stage killed mid-sweep still yields every call that completed plus
                    # the identity of the one that hung.
                    called_functions = instrumentation.read_jsonl(workspace / runner_source.CALL_SWEEP_RESULTS_NAME)
                    call_progress = instrumentation.read_jsonl(workspace / runner_source.CALL_SWEEP_PROGRESS_NAME)
                    for called in called_functions:
                        if called.get("outcome") == "returned":
                            # See the import_sweep note above. Calling a function
                            # is not a process execution, and the synthetic argv
                            # tripped python.runtime_install on every export whose
                            # name merely contains "pip" -- pipe(), Pipeline,
                            # service_pipeline. Pure noise on benign
                            # packages.
                            events.append(runtime.event("call_sweep", "code.call", {"path": called["path"], "kind": called.get("kind"), "outcome": called.get("outcome")}, "code"))
                # Post-import probe: exercise the package's own CLI entry points (if any) past their argument parser,
                # a step further than a bare import without calling arbitrary internal functions. Capped at 3 scripts.
                # The script path is passed via sys.argv (not interpolated into the -c source) since it comes from
                # the analyzed package's own (untrusted) entry_points.txt.
                probe_runner = "import sys, runpy; sys.path.insert(0, '/workspace/site'); path = sys.argv[1]; sys.argv = [path, '--help']; runpy.run_path(path, run_name='__main__')"
                for script in own_console_scripts(workspace / "site", package)[:3]:
                    if time.monotonic() > deadline:
                        break
                    if not (workspace / "site" / "bin" / script).exists(): continue
                    probe = run_stage(f"probe:{script}", ["python", "-c", probe_runner, f"/workspace/site/bin/{script}"], workspace, 15, True, env=stage_env(f"probe:{script}"), container=container_name); track(probe)
                # A stage that timed out did not stop the payload -- run_stage only stops *waiting*
                # on it (see docker_exec_command). That only helps if another stage follows: when
                # the timeout lands on the last one, teardown would follow right away and
                # anything the payload does afterwards would go unobserved. Hold the sandbox open a little longer
                # so that window is actually watched; events there land under "post_stages".
                # Bounded by the caller's own overall timeout, and only when something did time out,
                # so an ordinary analysis is not slowed down at all.
                if any(getattr(s, "status", None) == "timeout" for s in stages):
                    settle = min(_SETTLE_SECONDS, max(0.0, deadline - time.monotonic()))
                    if settle > 0:
                        time.sleep(settle)
            finally:
                try:
                    for collector in (host_sampler, pcap, ebpf):
                        if collector: collector.stop()
                    # The only point this analysis's container is actually torn down -- see
                    # start_sandbox_container/run_stage: an individual stage's own timeout no longer
                    # kills it, so this is where a stage that gave up waiting on a lingering process
                    # finally reaps it. Must run before sinkhole.stop() below: the container is still
                    # attached to sinkhole's per-analysis docker network until removed, and `docker
                    # network rm` on a network with an attached container fails silently (return code
                    # was never checked), which was leaking one dast-sh-* network + NAT chain per
                    # analysis.
                    if container_name:
                        stop_sandbox_container(container_name)
                    if sinkhole:
                        sinkhole.stop()
                finally:
                    # Collection was live over gVisor's remote sink. Stop it only after sandbox
                    # teardown so the final packets are flushed -- but stop it even if teardown
                    # raised: otherwise the collector process and PyPI socket lock outlive
                    # this analysis inside a long-running process, and every later PyPI run
                    # waits out the lock timeout and then runs unobserved.
                    gvisor.stop()
                harness_processes = [
                    stage.harness_process
                    for stage in stages
                    if stage.harness_process is not None
                ]
                # Normalize the JSONL once and assign stage labels from event timestamps.
                events.extend(gvisor.collect_all(
                    stages,
                    settings.max_trace_events,
                    container_id=trace_container_ids or trace_container_id,
                    not_before=container_ready_at,
                    harness_processes=harness_processes,
                ))
                # Archived after the container is gone: runsc flushes its debug log as the sandbox
                # exits, so collecting earlier would read a truncated log.
                events.extend(strace.collect_all(stages, settings.max_trace_events, container_id=trace_container_ids or trace_container_id, not_before=container_ready_at))
                remote_trace_active = remote_trace_active and gvisor.raw_event_count > 0
                # gvisor events used to arrive interleaved, one batch per stage; collected in one
                # pass they would otherwise all land after the inline runtime.event() entries.
                # Every producer writes UTC isoformat, which sorts correctly as text.
                events.sort(key=lambda e: str(e.timestamp))

            env_log = instrumentation.read_jsonl(workspace / instrumentation.ENV_LOG_NAME)
            code_log = instrumentation.read_jsonl(workspace / instrumentation.CODE_LOG_NAME)
            raw_files["env-access.log"] = "\n".join(json.dumps(row, default=str) for row in env_log)
            raw_files["code-exec.log"] = "\n".join(json.dumps(row, default=str) for row in code_log)
            raw_files["harness-processes.jsonl"] = _jsonl_text(harness_processes)
            sni_records = _safe_call(pcap_tls.extract_sni_records, pcap.pcap_path, fallback=[]) if pcap.pcap_path.exists() else []
            dns_answers = _safe_call(pcap_tls.extract_dns_answers, pcap.pcap_path, fallback={}) if pcap.pcap_path.exists() else {}
            sni_mismatch_records = pcap_tls.sni_mismatches(sni_records, dns_answers)
            domain_intel = {}
            for domain in pcap.domains()[:_DOMAIN_INTEL_LIMIT]:
                domain_intel[domain] = {
                    "entropy_bits_per_char": round(static_scan.shannon_entropy(domain.split(".")[0]), 2),
                    "whois": ({"status": "unavailable", "reason": "offline mode"} if offline else _safe_call(registry.whois_lookup, domain, settings.whois_timeout)),
                }
            raw_files["domain-intel.json"] = json.dumps(domain_intel, indent=2, default=str)
            # The call sweep's own streams, preserved next to the hook logs and
            # named to match npm's (call-candidates.jsonl / call-progress.jsonl).
            # The progress stream carries call_start/call_settled timestamps,
            # which is what makes a hook-log line attributable to one specific
            # call rather than to the analysis as a whole.
            raw_files["call-candidates.jsonl"] = _jsonl_text(
                instrumentation.read_jsonl(workspace / runner_source.CALL_SWEEP_CANDIDATES_NAME)
            )
            raw_files["call-progress.jsonl"] = _jsonl_text(call_progress)
            raw_files["import-sweep.jsonl"] = _jsonl_text(import_sweep_rows)
            raw_files["file-sweep.jsonl"] = _jsonl_text(file_sweep_rows)
            sinkhole_records = sinkhole.records() if sinkhole and sinkhole.active else []
            sinkhole_dns_records = sinkhole.dns_records() if sinkhole and sinkhole.active else []
            if sinkhole:
                raw_files["netsim.json"] = sinkhole.to_netsim_jsonl()

            after = fs.snapshot([workspace]); diff = fs.diff(before, after)
            relay_endpoint = _relay_endpoint(sinkhole)
            if relay_endpoint is not None:
                for event in events:
                    if (event.type == "network.connect" and
                        (event.data.get("dst_ip"), event.data.get("dst_port")) == relay_endpoint):
                        event.data["relay"] = True
            dns_events = [e.model_dump() for e in events if e.category == "dns"] + [dict(source="pcap", **f) for f in pcap.summary() if f["dst_port"] == 53]
            behavior = {
                "processes": [
                    e.model_dump()
                    for e in events
                    if e.category == "process" and not e.data.get("harness")
                ],
                "files": [e.model_dump() for e in events if e.category == "file"],
                "dns": dns_events,
                "dns_domains": pcap.domains(),
                "connections": [e.model_dump() for e in events if e.category == "network"],
                "privilege": [e.model_dump() for e in events if e.category == "privilege"],
                "flows": pcap.summary(),
                "host_boundary": ebpf.observations,
                "syscall_totals": {**gvisor.totals(), **strace.totals()},
            }
            stage_resolver = build_stage_resolver(stages)
            finished = now()
            try:
                report_signals = build_signals({
                    "events": events, "fs_diff": diff, "resource_usage": host_sampler.usage(), "pcap_flows": pcap.summary(),
                    "dns_domains": pcap.domains(), "env_log": env_log, "code_log": code_log, "sni_records": sni_records,
                    "sni_mismatch_records": sni_mismatch_records, "declared_deps": metadata.get("declared_dependencies", []),
                    "workspace_root": str(workspace), "package_name": package, "relay_endpoint": _relay_endpoint(sinkhole),
                    "sandbox_values": {
                        "hostname": container_hostname,
                        "username": SANDBOX_USER,
                        "home_dir": SANDBOX_HOME,
                        "work_dir": "/workspace",
                        "env:USER": SANDBOX_USER,
                        "env:LOGNAME": SANDBOX_USER,
                        "env:HOME": SANDBOX_HOME,
                        "env:PYTHONPATH": "/workspace",
                        "env:DAST_WORKSPACE": "/workspace",
                        "canary:AWS_ACCESS_KEY_ID": _AWS_CANARY_ID,
                        "canary:AWS_SECRET_ACCESS_KEY": _AWS_CANARY_SECRET,
                        **sandbox_command_outputs,
                    },
                    "stages": stages, "finished_at": finished,
                    "registry_meta": registry_meta, "download_stats": download_stats, "typosquat": typosquat,
                    "static_scan": static_scan_result, "diff_previous": diff_previous, "domain_intel": domain_intel,
                    "sinkhole_records": sinkhole_records, "dns_answers": dns_answers,
                    "sinkhole_dns_records": sinkhole_dns_records, "stage_resolver": stage_resolver,
                    "infra_ips": {sinkhole.bind_ip} if sinkhole and sinkhole.active else set(),
                    "network_mode": effective_network, "sinkhole_status": sinkhole.status if sinkhole else None,
                })
            except Exception as exc:
                report_signals = {}
                errors.append(f"signal extraction failed: {exc}")
            gvisor_status = (
                gvisor.status()
                if remote_trace_configured
                else (sandbox_reason if not sandbox_ready else f"isolation only: {settings.trace_runtime} runtime missing (run scripts/setup_ubuntu.sh)")
            )
            collector_status = {
                "gvisor": gvisor_status,
                # Reported separately from "gvisor" because it answers a different question: the
                # remote stream can be perfectly healthy and chmod still unobserved.
                "gvisor_strace": strace.status() if remote_trace_configured else gvisor_status,
                "filesystem": "success",
                "runtime": "success",
                "dns": "via gvisor remote stream + pcap" if remote_trace_active else "via pcap only (gvisor remote collector unavailable)",
                "pcap": pcap.status,
                "proc": (f"success ({host_sampler.proc_samples} samples)" if host_sampler.proc_samples else "no runsc processes sampled" if host_sampler.proc_available() else "unavailable (/proc missing)"),
                "cgroup": (f"success ({host_sampler.cgroup_samples} samples)" if host_sampler.cgroup_samples else "no docker cgroups sampled" if host_sampler.cgroup_available() else "unavailable (cgroup v2 missing)"),
                "ebpf": ebpf.status,
                "sinkhole": sinkhole.status if sinkhole else "not used (network != sinkhole)",
                "registry_relay": sinkhole.relay_status if sinkhole else "not used (network != sinkhole)",
            }
            failure_reasons = [reason for stage in stages if (reason := classify_stage_failure(stage)) is not None]
            report = AnalysisReport(
                analysis_id=analysis_id,
                package={
                    "ecosystem": "pypi",
                    "name": package,
                    "version": version,
                    "distribution": {"type": distribution_type, "filename": selected.name},
                },
                analysis={
                    "started_at": started,
                    "finished_at": finished,
                    "duration_seconds": 0,
                    "status": "completed",
                    "artifact_source": "uploaded" if local_artifact else "pypi",
                    "distribution_type": distribution_type,
                    "artifact_requested": artifact,
                    "build_skipped_reason": build_skipped_reason,
                    "install_artifact": install_artifact,
                    "build_extra_requires": build_extra_requires,
                    "python_attempts": python_attempts,
                    "dependency_strategy": {
                        "relay": "sandbox_pip_full_resolution_via_relay",
                        "direct": "sandbox_pip_full_resolution",
                    }.get(
                        registry_route(effective_network, relay_active) or "",
                        "offline_target_only" if local_artifact else "offline_workspace",
                    ),
                    "registry_fetches": (sinkhole.registry_fetches()[:500] if sinkhole else []),
                    "failure_reasons": failure_reasons,
                    "import_candidates": import_candidates,
                    "import_module": import_module,
                    "install_succeeded": install.status == "completed",
                    "dist_info_present": _dist_info_dir(site_dir, package) is not None,
                    "called_functions": called_functions,
                    "file_sweep_targets": [row.get("relative_path") for row in file_sweep_targets],
                    "file_sweep": summarize_file_sweep(file_sweep_rows),
                    "import_sweep_modules": sweep_modules,
                    "import_sweep": summarize_import_sweep(import_sweep_rows),
                    "call_coverage": summarize_called_functions(called_functions),
                },
                sandbox={
                    "runtime": execution_runtime,
                    "network_mode": effective_network,
                    "python_image": python_image,
                    "hostname": container_hostname,
                    "memory_limit": settings.sandbox_memory,
                    "tmpfs_size": settings.sandbox_tmpfs_size,
                    "resource_limits_verified": resource_limits_ok,
                },
                summary={
                    "process_events": len(behavior["processes"]),
                    "file_events": len(behavior["files"]),
                    "network_events": len(behavior["connections"]),
                    "dns_queries": len(dns_events),
                },
                stages=stages,
                behavior=behavior,
                filesystem_diff=diff,
                resource_usage=host_sampler.usage(),
                collector_status=collector_status,
                errors=errors,
                signals=report_signals,
            )
        except Exception as exc:
            errors.append(str(exc))
            failure_reasons = [reason for stage in stages if (reason := classify_stage_failure(stage)) is not None]
            report = AnalysisReport(analysis_id=analysis_id, package={"ecosystem":"pypi","name":package,"version":version}, analysis={"started_at":started,"finished_at":now(),"duration_seconds":0,"status":"failed","artifact_source":"uploaded" if local_artifact else "pypi","dependency_strategy":"sandbox_pip_full_resolution","failure_reasons":failure_reasons}, sandbox={"runtime":execution_runtime,"network_mode":network,"hostname":container_hostname,"memory_limit":settings.sandbox_memory,"tmpfs_size":settings.sandbox_tmpfs_size,"resource_limits_verified":resource_limits_ok}, summary={"process_events":0,"file_events":0,"network_events":0,"dns_queries":0}, stages=stages, behavior={}, filesystem_diff={"created":[],"modified":[],"deleted":[]}, resource_usage={}, collector_status={"filesystem":"success"}, errors=errors)
        # Written while the workspace (and its raw network.pcap) still exist, in both the success and failure case.
        if pcap:
            report.summary["packet_observation"] = pcap.observation()
        write_log_bundle(settings.data_dir, report, pcap.pcap_path if pcap else None, raw_files)
        # Must run before this `with` block exits and TemporaryDirectory's own cleanup fires -- see
        # _fix_workspace_permissions' own docstring for why that cleanup fails without it.
        _fix_workspace_permissions(workspace)
    report.analysis["duration_seconds"] = round(time.time() - __import__("datetime").datetime.fromisoformat(started).timestamp(), 3)
    save_report(settings.data_dir, report)
    return report
