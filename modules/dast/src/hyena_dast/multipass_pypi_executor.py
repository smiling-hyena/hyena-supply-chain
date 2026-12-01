"""PyPI DAST executor that runs the offline analyzer inside a Multipass Linux VM.

Mirrors ``multipass_executor.MultipassNpmExecutor``'s split: SAST, LLM, and Reporter
stay on the analysis plane, and this executor crosses into the Linux DAST VM only for
the step that actually needs an isolated runtime: running
``PyPI/scripts/run_offline_analysis.py`` (a
standalone wrapper around ``analyze_package(local_artifact=..., offline=True)``)
against a staged artifact, then copying its ``AnalysisReport`` JSON back.

That JSON is handed to the exact same ``pypi_adapter.map_finding_to_envelope`` /
``map_summary_to_envelope`` functions the Linux-native ``LocalIsolatedExecutor`` path
already uses, by injecting a remote ``analyzer`` callable into
``pypi_adapter.build_pypi_signal_bundle`` instead of duplicating its report-to-
SignalBundle mapping.

The VM itself is out of scope here: it must already be an attested, hardened DAST
runtime carrying a deployment of this repo's own ``modules/dast/runtime/PyPI`` at
``DEFAULT_VM_REPO``, with ``runsc``/``runsc-trace`` registered as Docker runtimes and
the ``python:*-slim`` sandbox images already present -- this executor does not provision
any of that, only uses it. ``DEFAULT_VM_PYTHON`` points at an already-provisioned venv
on that VM (``PyPI/requirements.txt`` installed);
reused here rather than building a fresh one, since the VM has no real internet access
to `pip install` against and every package that venv needs is already present.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from hyena_contracts import DastInput, Ecosystem, ProducerInfo, SignalBundle, StageOutcome

from . import pypi_adapter, pypi_relay, storage
from .analyzer import DastRuntimeConfig
from .multipass_executor import (
    _file_uri_to_path,
    remove_run_leftovers,
    resolve_vm_name,
    resolve_vm_repo,
)
from .npm_adapter import WALL_CLOCK_EXIT_CODE
from .vm_layout import pypi_root
from .vm_transport import MultipassVmTransport, VmTransport, transport_from_env

MULTIPASS_PYPI_EXECUTOR_VERSION = "0.1.0"
DEFAULT_VM_NAME = "dast-vm"
DEFAULT_VM_REPO = pypi_root()
DEFAULT_VM_PYTHON = "/opt/hyena-v3/.venv/bin/python3"
# Reuses a prior deployment's already-populated per-Python-version build-backend cache
# (setuptools/wheel/etc. wheels) rather than provisioning a fresh one under
# DEFAULT_VM_REPO -- needed for the sdist "build" stage to work fully offline (this VM
# has no real internet access to `pip download` a missing backend against). Read-only
# reuse; nothing here writes back into it.
DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT = "/opt/hyena-v3/data/dast/analyses/_build_backends"
DEFAULT_WINDOWS_RELAY_CONFIG = "/etc/hyena-dast/windows-remote.json"
_PRODUCER = ProducerInfo(name="hyena-dast-multipass-pypi", version=MULTIPASS_PYPI_EXECUTOR_VERSION)
_SDIST_SOURCE_MARKERS = ("setup.py", "pyproject.toml", "PKG-INFO")

# Deliberately narrow: letters, digits, and the handful of separators PyPI's own
# filename normalization ever produces (see PEP 427/625). Anything outside this is
# refused rather than sanitized, so no path-traversal or shell-metacharacter sequence
# ever reaches a remote filename.
_SAFE_ARTIFACT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.(whl|tar\.gz|zip)$")


def _bundle(artifact_id: UUID, outcome: StageOutcome, error: str) -> SignalBundle:
    return SignalBundle(artifact_id=artifact_id, producer=_PRODUCER, outcome=outcome, error=error)


class UnsafeArtifactFilenameError(ValueError):
    pass


def _remote_artifact_name(original_name: str) -> str:
    """Validate and return the basename to stage the artifact under remotely.

    Unlike npm's ``stage_sample`` (opaque ``<artifact_id>.tgz``, safe because the
    tarball is rebuilt from scratch anyway), a wheel can't be renamed to an opaque
    name: pip cross-checks the ``.whl`` filename's own name/version fields against the
    ``*.dist-info`` directory name *inside* the archive and refuses to install on any
    mismatch (``"... has an invalid wheel, .dist-info directory ... does not start
    with ..."``) -- found by actually running this against the sandbox, not by
    inspection. Renaming would mean unpacking and rewriting that internal directory
    too, which isn't worth the added complexity for what's fundamentally a filename
    safety concern, not a functional one.

    So the real (already PyPI- or Preparer-validated) basename is reused directly,
    stripped of any directory component (``Path(...).name``, blocking path traversal)
    and checked against a strict allowlist charset before ever reaching a remote
    filename or shell-quoted argument. A name that fails this check is refused outright
    -- see ``UnsafeArtifactFilenameError`` -- rather than silently coerced into
    something that might collide, get misparsed, or fail this same way regardless.
    """
    basename = Path(original_name).name
    if not _SAFE_ARTIFACT_FILENAME_RE.match(basename):
        raise UnsafeArtifactFilenameError(
            f"refusing to stage artifact with unsafe filename: {original_name!r}"
        )
    return basename


def _find_pypi_source_root(extracted_root: Path) -> Path | None:
    """Locate a real Python source-tree root inside an extracted dump, wrapped in
    whatever discovery-date/temp-directory structure the collection tooling used
    (same shape as DataDog's malicious-software-packages-dataset: a
    ``<date>-<pkg>-v<version>/<pkg>-<version>/`` wrapper around an ordinary sdist
    layout). Looked up by ``setup.py``/``pyproject.toml``/``PKG-INFO`` presence,
    shallowest match wins -- mirrors ``multipass_executor._find_package_root``'s same
    "shallowest match resolves ambiguity" rule for npm.

    Returns ``None`` when no such marker exists anywhere under ``extracted_root``
    (a wheel-only extraction, or a placeholder/test fixture) so the caller can fall
    back to the original ``artifact_reference`` bytes -- which is the right choice
    whenever those bytes are already a valid, unencrypted, directly-installable
    wheel/sdist (e.g. a package downloaded straight from PyPI, never wrapped in a
    password-protected research-dataset container in the first place).
    """
    candidates = sorted(
        (path.parent for path in extracted_root.rglob("*") if path.name in _SDIST_SOURCE_MARKERS),
        key=lambda path: len(path.parts),
    )
    return candidates[0] if candidates else None


def _build_pypi_sdist_tarball(source_root: Path, destination: Path) -> None:
    """Repack an already-extracted, already-decrypted source tree as a real sdist
    tarball -- because the *original* DataDog artifact is a password-protected zip
    container, installing that raw would just fail as an encrypted/invalid archive,
    not exercise anything about the package's actual behavior.

    Preserves ``source_root``'s own directory name as the tarball's top-level prefix
    (DataDog's own layout already names it ``<pkg>-<version>``, the conventional sdist
    root) rather than inventing a new one -- unlike a wheel, an sdist has no internal
    metadata that has to match an externally-chosen name, so there's no equivalent of
    ``_remote_artifact_name``'s wheel-renaming restriction here.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    prefix = source_root.name
    with tarfile.open(destination, "w:gz") as archive:
        for path in sorted(source_root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            arcname = f"{prefix}/" + path.relative_to(source_root).as_posix()
            archive.add(path, arcname=arcname)


def run_pypi_analysis_via_multipass(
    package_name: str,
    package_version: str | None,
    artifact_path: Path,
    artifact_id: UUID,
    work_root: Path,
    timeout_seconds: int = 240,
    *,
    original_filename: str,
    network: str = "sinkhole",
    vm_name: str = DEFAULT_VM_NAME,
    transport: VmTransport | None = None,
    vm_repo: str = DEFAULT_VM_REPO,
    vm_python: str = DEFAULT_VM_PYTHON,
    build_backend_cache_root: str = DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT,
    runtime_root: Path,
    relay: pypi_relay.RelayRoute | None = None,
):
    """Run one PyPI DAST pass inside the VM and return the parsed ``AnalysisReport``.

    Transfers the artifact in, execs ``run_offline_analysis.py`` remotely (its own
    ``[+] done: <path>`` marker on stdout is the completion signal, mirroring
    ``npm_adapter``/``run.sh``), copies its JSON result back, and reconstructs it into
    the real pydantic ``AnalysisReport`` model (via `pypi_adapter._import_analysis_report`,
    which only needs `schemas.py` -- no fastapi/docker -- so it imports fine on Windows)
    so `pypi_adapter`'s existing mapping functions can consume it unmodified.

    ``original_filename`` (the manifest's own filename, e.g. ``foo-1.0.0-py3-none-any.whl``)
    -- not ``artifact_path.name`` -- drives the remote sample's name: `storage.
    stage_artifact_reference` always stages under an opaque ``<sha256>.artifact`` name, and
    `analyze_package`/pip both infer package identity from the *staged* filename, so
    reusing that opaque name verbatim either makes pip reject the install outright (a
    non-wheel-shaped name) or, for a renamed-but-still-.whl name, fails pip's check that
    a wheel's internal ``.dist-info`` directory matches its own filename -- found by
    actually running this against the VM, not by inspection alone (see
    `_remote_artifact_name`). Staged under an artifact-id-named subdirectory so reusing
    the real filename can never collide with a concurrent or repeated run that happens
    to produce the same basename.
    """
    crossing = transport or MultipassVmTransport(vm_name=vm_name)
    remote_name = _remote_artifact_name(original_filename)
    leftovers = [f"samples/{artifact_id}", f"work/results/{artifact_id}.json"]
    try:
        remote_sample_dir = f"{vm_repo}/samples/{artifact_id}"
        remote_sample_path = f"{remote_sample_dir}/{remote_name}"
        # Neither transfer creates missing parent directories on the remote side.
        made = crossing.exec(f"mkdir -p {shlex.quote(remote_sample_dir)}")
        if made.returncode != 0:
            raise RuntimeError(
                f"could not create {remote_sample_dir} on {crossing.target}: {made.stderr[-500:]}"
            )
        crossing.push(artifact_path, remote_sample_path)

        remote_out = f"{vm_repo}/work/results/{artifact_id}.json"
        version_args = ["--version", package_version] if package_version else []
        remote_argv = [
            vm_python,
            "PyPI/scripts/run_offline_analysis.py",
            f"samples/{artifact_id}/{remote_name}",
            package_name,
            *version_args,
            "--network",
            network,
            "--timeout",
            str(timeout_seconds),
            "--out",
            f"work/results/{artifact_id}.json",
        ]
        remote_command = (
            f"cd {shlex.quote(vm_repo)} && "
            + "".join(
                f"{name}={shlex.quote(value)} "
                for name, value in (relay.remote_env() if relay else {}).items()
            )
            + f"HYENA_DAST_WORK_ROOT={shlex.quote(vm_repo)}/work "
            f"DATA_DIR={shlex.quote(vm_repo)}/work/analyses "
            f"HYENA_DAST_BUILD_BACKEND_CACHE_ROOT={shlex.quote(build_backend_cache_root)} "
            f"timeout {timeout_seconds + 30} " + " ".join(shlex.quote(part) for part in remote_argv)
        )
        result = crossing.exec(remote_command, timeout=timeout_seconds + 60)
        if result.returncode != 0 or "[+] done:" not in result.stdout:
            # Exit 124 is the `timeout` above killing the analysis, which is a
            # different
            # fact from the analysis failing: the cap ran out. Said plainly here
            # because
            # the message is what the report carries, and a cap kill must not read as
            # a runtime failure.
            reason = (
                "pypi offline analysis was killed by the wall-clock cap"
                if result.returncode == WALL_CLOCK_EXIT_CODE
                else "pypi offline analysis did not report completion"
            )
            detail = result.stderr[-2000:] or result.stdout[-2000:]
            raise RuntimeError(f"{reason} (exit={result.returncode}): {detail}")

        local_out = work_root / "results" / f"{artifact_id}.json"
        crossing.pull_file(remote_out, local_out)
        analysis_report = pypi_adapter._import_analysis_report(runtime_root)
        analysis_json = local_out.read_text(encoding="utf-8")
        report = analysis_report.model_validate_json(analysis_json)
        analysis_id = str(getattr(report, "analysis_id", "") or "")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", analysis_id):
            leftovers.append(f"work/analyses/{analysis_id}")
        return report
    finally:
        remove_run_leftovers(crossing, vm_repo, leftovers)


def run_pypi_route_via_dast_host(
    artifact_path: Path,
    artifact_id: UUID,
    *,
    original_filename: str,
    transport: VmTransport,
    vm_repo: str,
    vm_python: str,
    runtime_root: Path,
):
    """Classify the artifact on the established Linux DAST host."""

    remote_name = _remote_artifact_name(original_filename)
    remote_dir = f"{vm_repo.rstrip('/')}/samples/routes/{artifact_id}"
    remote_path = f"{remote_dir}/{remote_name}"
    try:
        made = transport.exec(f"mkdir -p {shlex.quote(remote_dir)}")
        if made.returncode != 0:
            raise RuntimeError(
                f"could not prepare PyPI route directory on {transport.target}: "
                f"{made.stderr[-500:]}"
            )
        transport.push(artifact_path, remote_path)
        command = f"cd {shlex.quote(vm_repo)} && timeout 90 " + " ".join(
            shlex.quote(part) for part in (vm_python, "PyPI/dast-win", "route", remote_path)
        )
        result = transport.exec(command, timeout=120)
        if result.returncode not in {0, 10}:
            detail = result.stderr[-2000:] or result.stdout[-2000:]
            raise RuntimeError(
                f"PyPI platform classification failed on {transport.target} "
                f"(exit={result.returncode}): {detail}"
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError(
                f"PyPI platform classification returned invalid JSON: {error}"
            ) from error
        return pypi_adapter.platform_verdict_from_payload(payload, runtime_root)
    finally:
        remove_run_leftovers(transport, vm_repo, [f"samples/routes/{artifact_id}"])


def run_windows_analysis_via_dast_host(
    package_name: str,
    package_version: str | None,
    artifact_path: Path,
    artifact_id: UUID,
    work_root: Path,
    timeout_seconds: int = 540,
    *,
    original_filename: str,
    transport: VmTransport,
    vm_repo: str,
    runtime_root: Path,
    vm_python: str = DEFAULT_VM_PYTHON,
    relay_config: str = DEFAULT_WINDOWS_RELAY_CONFIG,
):
    """Ask the Linux DAST host to relay one run to the Windows KVM host.

    The analysis plane keeps its one established connection to the Linux DAST host.
    ``PyPI/dast-win-relay`` on that host owns the second hop and leaves the common
    ``AnalysisReport`` JSON where this adapter can pull it through the original route.
    """

    remote_name = _remote_artifact_name(original_filename)
    remote_sample_dir = f"{vm_repo.rstrip('/')}/samples/windows-relay/{artifact_id}"
    remote_sample_path = f"{remote_sample_dir}/{remote_name}"
    remote_report = f"{vm_repo.rstrip('/')}/work/results/windows-{artifact_id}.json"
    local_out = work_root / "results" / f"windows-{artifact_id}.json"
    analysis_id = str(uuid4())
    leftovers = [
        f"samples/windows-relay/{artifact_id}",
        f"work/results/windows-{artifact_id}.json",
    ]
    try:
        made = transport.exec(f"mkdir -p -- {shlex.quote(remote_sample_dir)}")
        if made.returncode != 0:
            raise RuntimeError(
                f"could not prepare Windows relay directory on {transport.target}: "
                f"{made.stderr[-500:]}"
            )
        transport.push(artifact_path, remote_sample_path)

        remote_argv = [
            vm_python,
            "PyPI/dast-win-relay",
            remote_sample_path,
            "--out",
            remote_report,
            "--package",
            package_name,
            "--analysis-id",
            analysis_id,
            "--timeout",
            str(timeout_seconds),
            "--config",
            relay_config,
        ]
        if package_version:
            remote_argv += ["--version", package_version]
        remote_command = (
            f"cd {shlex.quote(vm_repo)} && timeout {timeout_seconds + 120} "
            + " ".join(shlex.quote(part) for part in remote_argv)
        )
        result = transport.exec(remote_command, timeout=timeout_seconds + 150)
        if result.returncode != 0 or "[+] done:" not in result.stdout:
            reason = (
                "Windows analysis was killed by the wall-clock cap"
                if result.returncode == WALL_CLOCK_EXIT_CODE
                else "Linux DAST host did not return a Windows report"
            )
            detail = result.stderr[-2000:] or result.stdout[-2000:]
            raise RuntimeError(f"{reason} (exit={result.returncode}): {detail}")

        transport.pull_file(remote_report, local_out)
        analysis_report = pypi_adapter._import_analysis_report(runtime_root)
        report = analysis_report.model_validate_json(local_out.read_text(encoding="utf-8"))
        if str(report.analysis_id) != analysis_id:
            raise RuntimeError(
                "Windows relay returned a different report identifier "
                f"({report.analysis_id} != {analysis_id})"
            )
        return report
    finally:
        remove_run_leftovers(transport, vm_repo, leftovers)


@dataclass(frozen=True, slots=True)
class MultipassPypiExecutor:
    """Adapter for an attested Multipass VM DAST runtime, PyPI ecosystem only."""

    name: str = "multipass-pypi"
    vm_name: str = field(default_factory=resolve_vm_name)
    transport: VmTransport | None = None
    vm_repo: str = field(
        default_factory=lambda: resolve_vm_repo(DEFAULT_VM_REPO, variable="HYENA_DAST_PYPI_VM_REPO")
    )
    vm_python: str = DEFAULT_VM_PYTHON
    windows_relay_config: str = DEFAULT_WINDOWS_RELAY_CONFIG

    def execute(self, value: DastInput, config: DastRuntimeConfig) -> SignalBundle:
        manifest = value.prepared_artifact.artifact
        artifact_id = manifest.artifact_id
        if manifest.package.ecosystem is not Ecosystem.PYPI:
            return _bundle(
                artifact_id,
                StageOutcome.UNSUPPORTED,
                "multipass-pypi executor only supports pypi, "
                f"got {manifest.package.ecosystem.value}",
            )
        if manifest.artifact_reference is None:
            raise storage.ArtifactNotFoundError("DAST requires an artifact_reference")
        if config.artifact_store is None or config.work_root is None:
            raise storage.ArtifactNotFoundError(
                "DAST requires an injected private artifact store and work root"
            )
        work_root = config.work_root
        timeout_seconds = config.timeout_seconds

        # Prefer the already-extracted, already-decrypted source tree over the raw
        # artifact_reference bytes whenever one exists and looks like a real sdist
        # layout: some sources (e.g. DataDog's malicious-software-packages-dataset)
        # store artifact_reference as a password-protected zip *container*, not a
        # directly installable file, so using it as-is would just fail as an
        # encrypted/invalid archive rather than exercise anything real.
        # Falls back to the original bytes for the common case where they're already
        # a valid, unencrypted wheel/sdist (e.g. downloaded straight from PyPI).
        source_root = None
        if (
            value.prepared_artifact.outcome is StageOutcome.SUCCEEDED
            and value.prepared_artifact.extracted_root is not None
        ):
            try:
                extracted_root = _file_uri_to_path(value.prepared_artifact.extracted_root)
            except (OSError, ValueError):
                # Not a real, resolvable directory (e.g. a placeholder/test fixture
                # URI) -- fall through to the raw artifact_reference bytes below.
                extracted_root = None
            if extracted_root is not None:
                source_root = _find_pypi_source_root(extracted_root)

        if source_root is not None:
            artifact_path = work_root / "repack" / f"{artifact_id}.tar.gz"
            _build_pypi_sdist_tarball(source_root, artifact_path)
            original_filename = artifact_path.name
        else:
            artifact_path = storage.stage_artifact_reference(
                manifest.artifact_reference,
                store=config.artifact_store,
                work_root=config.work_root,
            )
            original_filename = manifest.filename

        crossing = self.transport or transport_from_env(self.vm_name)
        # The DAST host classifies the platform only when a Windows run could follow it.
        # With the Windows runtime off the answer changes nothing -- a Windows-only
        # package is recorded as unsupported either way -- so the Pod's own classifier
        # (route=None below) is used and no extra push and exec cross to the VM for every
        # PyPI package. When the host cannot answer, the Pod's classifier is the fallback
        # rather than failing the run: one broken classification step on the VM must not
        # turn every PyPI analysis into a DAST failure.
        route: Any = None
        if pypi_adapter.windows_runtime_enabled():
            try:
                route = run_pypi_route_via_dast_host(
                    artifact_path,
                    artifact_id,
                    original_filename=original_filename,
                    transport=crossing,
                    vm_repo=self.vm_repo,
                    vm_python=self.vm_python,
                    runtime_root=config.runtime_root,
                )
            except Exception:
                route = None

        # The analysis plane's PyPI relay, when the Pod runs one: this analysis's allowlist
        # is written before the run and removed after it (see hyena_dast.pypi_relay).
        relay = pypi_relay.prepare_route(artifact_path, str(artifact_id), os.environ)

        def analyzer(
            *,
            package: str,
            version: str | None,
            local_artifact: Path,
            network: str,
            timeout: int,
            offline: bool,
        ):
            del offline  # always True for this path; the remote wrapper hardcodes it
            return run_pypi_analysis_via_multipass(
                package,
                version,
                local_artifact,
                artifact_id,
                work_root,
                timeout,
                original_filename=original_filename,
                network=network,
                vm_name=self.vm_name,
                transport=crossing,
                vm_repo=self.vm_repo,
                vm_python=self.vm_python,
                runtime_root=config.runtime_root,
                relay=relay,
            )

        def windows_analyzer(
            *,
            artifact_path: Path,
            artifact_id: UUID,
            package_name: str,
            package_version: str | None,
            network: str,
            timeout: int,
            runtime_root: Path | None,
        ):
            if network != "sinkhole":
                raise RuntimeError("the Windows runtime currently requires network='sinkhole'")
            if runtime_root is None:
                raise RuntimeError("the Windows runtime requires a runtime root")
            return run_windows_analysis_via_dast_host(
                package_name,
                package_version,
                artifact_path,
                artifact_id,
                work_root,
                timeout,
                original_filename=original_filename,
                transport=crossing,
                vm_repo=self.vm_repo,
                runtime_root=runtime_root,
                vm_python=self.vm_python,
                relay_config=self.windows_relay_config,
            )

        try:
            return pypi_adapter.build_pypi_signal_bundle(
                artifact_path=artifact_path,
                artifact_id=artifact_id,
                package_name=manifest.package.name,
                package_version=manifest.package.version,
                # Routing reads wheel platform tags from the published name; the
                # staged copy is named by artifact id and carries none.
                artifact_filename=manifest.filename,
                network=config.network,
                timeout=timeout_seconds,
                runtime_root=config.runtime_root,
                work_root=work_root,
                analyzer=analyzer,
                windows_analyzer=windows_analyzer,
                route=route,
            )
        finally:
            if relay is not None:
                pypi_relay.release_route(relay, os.environ)
