"""npm DAST executor that runs run.sh inside a Multipass Linux VM.

``npm_adapter.run_npm_analysis`` shells out to ``bash run.sh`` on the same machine the
Python process is already running on. On Windows there is no bash/Docker/gVisor, so
that path only works if the whole orchestrator process itself runs on Linux.

This executor keeps the orchestrator where SAST, Reporter, and the local LLM already
run -- the LLM needs the host GPU and ``LocalLlmConfig`` rejects any non-loopback
``base_url``, so moving the whole process into the VM would break it -- and crosses
into the VM only for the one step that genuinely needs Linux+gVisor: running run.sh
there, then copying its raw logs back to parse with the exact same functions the
local executor uses (``npm_adapter.load_events``/``load_summary`` operate on whatever
local ``log_root`` they're given, so a transferred-back copy works unchanged).

The VM itself is out of scope here: it must already be an attested, hardened DAST
runtime (see ``modules/dast/runtime/npm/README.md``'s isolation layers and
``hyena_dast.preflight``/``safety`` for the attestation this executor's name has to be
declared under in ``DastRuntimeConfig.approved_executors``).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shlex
import subprocess
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse
from urllib.request import url2pathname
from uuid import UUID

from hyena_contracts import (
    DastInput,
    Ecosystem,
    FailureReasonCode,
    ProducerInfo,
    SignalBundle,
    StageOutcome,
)

from . import npm_adapter, npm_relay, storage
from .analyzer import DastRuntimeConfig
from .vm_layout import npm_root
from .vm_transport import MultipassVmTransport, VmTransport, transport_from_env

LOGGER = logging.getLogger("hyena.dast.vm")

# The executor's own steps around run.sh, in the shape run.sh writes stages.jsonl, so the
# two files together cover a run end to end. run.sh times what happens on the VM
# (containers, collectors, the extractor); this covers the crossing: the sample and the
# mirror going over, run.sh as seen from here, the logs coming back, the cleanup.
EXECUTOR_STAGES = "executor-stages.jsonl"


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@contextlib.contextmanager
def _timed(stages: list[dict[str, str]], name: str) -> Iterator[None]:
    started = _utc_now()
    status = "failed"
    try:
        yield
        status = "succeeded"
    finally:
        stages.append(
            {"stage": name, "status": status, "started_at": started, "ended_at": _utc_now()}
        )


def _record_executor_stages(run_dir: Path, stages: list[dict[str, str]]) -> None:
    """Beside the pulled stages.jsonl, and one log line for the Pod's own log."""

    LOGGER.info(
        "npm DAST executor stages for %s: %s",
        run_dir.name,
        json.dumps({entry["stage"]: _seconds(entry) for entry in stages}),
    )
    if not run_dir.is_dir():
        return
    try:
        (run_dir / EXECUTOR_STAGES).write_text(
            "".join(json.dumps(entry) + "\n" for entry in stages), encoding="utf-8"
        )
    except OSError as error:
        LOGGER.warning("could not write %s in %s: %s", EXECUTOR_STAGES, run_dir, error)


def _seconds(entry: dict[str, str]) -> float:
    started = datetime.strptime(entry["started_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
    ended = datetime.strptime(entry["ended_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
    return round((ended - started).total_seconds(), 3)


def remove_run_leftovers(crossing: VmTransport, base: str, relative_paths: list[str]) -> None:
    """Delete what one run left on the sandbox VM: the staged sample and its work files.

    The logs and results are already on the analysis side when this runs, so nothing on
    the VM is needed afterwards. Without this, every sample copied in stays on the VM's
    boot disk, collected malware in plain files on a disk that outlives the run.

    Paths are relative to ``base`` and refused if they could leave it. A failed deletion
    is logged, not raised: the run's evidence is already safe, and the orphan sweep and
    the next provisioning are the backstop.
    """

    targets: list[str] = []
    for relative in relative_paths:
        path = PurePosixPath(relative)
        if not relative.strip() or path.is_absolute() or ".." in path.parts:
            raise ValueError(f"refusing to delete {relative!r} outside {base}")
        targets.append(f"{base.rstrip('/')}/{path.as_posix()}")
    if not targets:
        return
    command = "rm -rf -- " + " ".join(shlex.quote(target) for target in targets)
    try:
        result = crossing.exec(command, timeout=120)
    except Exception as error:
        LOGGER.warning("could not remove run leftovers on %s: %s", crossing.target, error)
        return
    if result.returncode != 0:
        LOGGER.warning(
            "could not remove run leftovers on %s: %s", crossing.target, result.stderr[-300:]
        )


MULTIPASS_NPM_EXECUTOR_VERSION = "0.1.0"
DEFAULT_VM_NAME = "dast-vm"
# Derived rather than written out: the VM home is one value now (``vm_layout``),
# because a runtime synced to one home and probed under another fails silently.
DEFAULT_VM_REPO = npm_root()


def resolve_vm_name(default: str = DEFAULT_VM_NAME) -> str:
    """Return the analysis VM to drive, letting the environment name a different one.

    An analysis VM is disposable by design and gets replaced (a rebuild, a
    recovery, a second one for parallel runs). Editing a constant to point at the
    current one made that a code change; ``HYENA_DAST_VM_NAME`` makes it a
    deployment detail. The value still has to name an attested VM -- this only
    chooses which one, it grants nothing.
    """

    return os.getenv("HYENA_DAST_VM_NAME", default)


def resolve_vm_repo(default: str = DEFAULT_VM_REPO, *, variable: str = "HYENA_DAST_VM_REPO") -> str:
    """Return the runtime checkout path inside that VM.

    Each ecosystem has its own checkout in the VM (``dast-npm-fresh`` next to
    ``dast-pypi-fresh``), so they read separate variables -- one shared override
    would silently point the PyPI executor at the npm tree.
    """

    return os.getenv(variable, default)


_PRODUCER = ProducerInfo(name="hyena-dast-multipass-npm", version=MULTIPASS_NPM_EXECUTOR_VERSION)


def _bundle(
    artifact_id: UUID,
    outcome: StageOutcome,
    error: str,
    reason_code: FailureReasonCode | None = None,
    reason_details: list[str] | None = None,
) -> SignalBundle:
    return SignalBundle(
        artifact_id=artifact_id,
        producer=_PRODUCER,
        outcome=outcome,
        error=error,
        reason_code=reason_code,
        reason_details=reason_details or [],
    )


def _multipass_transfer_in(vm_name: str, local_path: Path, remote_path: str) -> None:
    """Kept for callers that name a VM rather than carry a transport."""

    MultipassVmTransport(vm_name=vm_name).push(local_path, remote_path)


def _multipass_transfer_out(vm_name: str, remote_path: str, local_parent: Path) -> None:
    MultipassVmTransport(vm_name=vm_name).pull_dir(remote_path, local_parent)


def run_npm_analysis_via_multipass(
    npm_root: Path,
    sample_container_path: str,
    work_root: Path,
    timeout_seconds: int = 240,
    *,
    vm_name: str = DEFAULT_VM_NAME,
    vm_repo: str = DEFAULT_VM_REPO,
    mirror_root: Path | None = None,
    transport: VmTransport | None = None,
    relay: npm_relay.RelayRoute | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one npm DAST pass inside the VM and copy its raw logs back locally.

    ``npm_root`` is accepted only to match ``npm_adapter.build_npm_signal_bundle``'s
    pluggable ``runner`` shape; the code that actually runs is the copy already
    living in the VM at ``vm_repo``, not this local checkout.

    ``HYENA_DAST_LOG_ROOT``/``HYENA_DAST_SAMPLES_ROOT`` must be absolute on the VM --
    run.sh bind-mounts ``$LOGDIR/resolv.conf`` into the target container with
    ``docker create -v``, and Docker rejects a relative host path there ("invalid
    characters for a local volume name"). That means run.sh's own
    "[+] done: <absolute-VM-path>" marker won't have the "logs/" prefix that
    ``npm_adapter.extract_run_id`` strips, so the captured "run_id" would be the whole
    VM-side path -- joining that against the *local* transferred-back log root would
    then point nowhere on Windows. So the marker line is rewritten here, after
    pulling the bare run id back out of the VM path, before handing stdout to
    ``build_npm_signal_bundle`` (which calls the same shared ``extract_run_id``).
    """
    del npm_root
    crossing = transport or MultipassVmTransport(vm_name=vm_name)
    sample_name = Path(sample_container_path).name
    local_sample = work_root / "samples" / sample_name
    remote_mirror: str | None = None
    run_id: str | None = None
    stages: list[dict[str, str]] = []
    try:
        with _timed(stages, "sample_push"):
            crossing.push(local_sample, f"{vm_repo}/samples/{sample_name}")

        # A dependency mirror is opt-in and per-run. The tarballs go to their own
        # directory named after the sample, so two runs cannot see each other's
        # dependencies, and the runtime mounts it read-only.
        mirror_env = ""
        if mirror_root is not None:
            tarballs = sorted(p for p in mirror_root.glob("*.tgz") if p.is_file())
            if tarballs:
                # Beside the runtime tree, not inside it: run output under vm_repo shows
                # up as drift the next time the runtime is compared with the
                # repository, which is the check that catches a stale VM.
                remote_mirror = f"{vm_repo}-mirror/{Path(sample_name).stem}"
                with _timed(stages, "mirror_push"):
                    prepared = crossing.exec(
                        f"rm -rf {remote_mirror} && mkdir -p {remote_mirror}", timeout=120
                    )
                    if prepared.returncode != 0:
                        raise RuntimeError(
                            f"could not prepare {remote_mirror} on {crossing.target}: "
                            f"{prepared.stderr[-500:]}"
                        )
                    for tarball in tarballs:
                        crossing.push(tarball, f"{remote_mirror}/{tarball.name}")
                mirror_env = f"HYENA_DAST_MIRROR_ROOT={remote_mirror} "

        # The analysis plane's registry relay, when the Pod runs one (hyena_dast.npm_relay):
        # run.sh starts this run's registry front with it. Same crossing as PyPI's route.
        relay_env = "".join(
            f"{name}={shlex.quote(value)} "
            for name, value in (relay.remote_env() if relay else {}).items()
        )
        remote_command = (
            f"cd {vm_repo} && "
            f"HYENA_DAST_LOG_ROOT={vm_repo}/logs HYENA_DAST_SAMPLES_ROOT={vm_repo}/samples "
            f"{mirror_env}{relay_env}"
            f"timeout {timeout_seconds + 30} ./run.sh /samples/{sample_name}"
        )
        # run.sh as seen from here: its own stages plus the crossing's start and its wait.
        with _timed(stages, "remote_run"):
            result = crossing.exec(
                remote_command,
                timeout=timeout_seconds + 60,
                stdin_text=relay.stdin_text() if relay else None,
            )

        match = re.search(r"\[\+\] done: (\S+)", result.stdout)
        if match:
            run_id = PurePosixPath(match.group(1)).name
            with _timed(stages, "logs_pull"):
                crossing.pull_dir(f"{vm_repo}/logs/{run_id}", work_root / "logs")
            rewritten_stdout = result.stdout.replace(match.group(0), f"[+] done: logs/{run_id}")
            result = subprocess.CompletedProcess(
                result.args, result.returncode, rewritten_stdout, result.stderr
            )
    finally:
        leftovers = [f"samples/{sample_name}"] if sample_name else []
        # Only a run id of run.sh's own shape: anything else could name the whole logs tree.
        if run_id is not None and re.fullmatch(r"\d{8}-\d{6}-\d+", run_id):
            leftovers.append(f"logs/{run_id}")
        with _timed(stages, "leftovers_remove"):
            remove_run_leftovers(crossing, vm_repo, leftovers)
            if remote_mirror is not None:
                remove_run_leftovers(crossing, f"{vm_repo}-mirror", [Path(sample_name).stem])
        if run_id is not None:
            _record_executor_stages(work_root / "logs" / run_id, stages)

    return result


def _file_uri_to_path(uri: str) -> Path:
    parsed = urlparse(uri)
    if parsed.scheme != "file":
        raise ValueError(f"only file URIs are accepted: {uri}")
    return Path(url2pathname(parsed.path)).resolve(strict=True)


def _find_package_root(extracted_root: Path) -> Path:
    """Locate the actual npm package root inside a DataDog-style extracted dump.

    DataDog's malicious archives preserve their *original* npm tarball layout --
    files under a literal ``package/`` directory (see ``npm pack``'s own convention)
    -- but wrapped in whatever temp-directory structure their own collection
    tooling used on top of that (almost always exactly one ``package.json``, inside
    such a ``package/`` dir; "shallowest match" resolves the rare case of several the
    same way a human picking the real package root would).
    """
    candidates = sorted(extracted_root.rglob("package.json"), key=lambda path: len(path.parts))
    if not candidates:
        raise ValueError(f"no package.json found under {extracted_root}")
    return candidates[0].parent


def _build_npm_tarball(package_root: Path, destination: Path) -> None:
    """Repack an already-extracted, already-decrypted package directory as a real
    npm tarball (``package/`` prefix), because the *original* DataDog artifact is a
    password-protected zip -- installing that raw would just fail as an invalid
    tarball, not exercise anything about the package's actual behavior.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination, "w:gz") as archive:
        for path in sorted(package_root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            arcname = "package/" + path.relative_to(package_root).as_posix()
            archive.add(path, arcname=arcname)


@dataclass(frozen=True, slots=True)
class MultipassNpmExecutor:
    """Adapter for an attested VM DAST runtime, npm ecosystem only.

    The name says multipass because that is what it was written against and what
    ``approved_executors`` attests. The crossing itself is now a ``VmTransport``, so
    the same attested runtime can be reached over ssh on a cloud VM. Which one is a
    deployment detail (``HYENA_DAST_TRANSPORT``); it grants nothing on its own, the
    same way naming a VM never did.
    """

    name: str = "multipass-npm"
    vm_name: str = field(default_factory=resolve_vm_name)
    vm_repo: str = field(default_factory=resolve_vm_repo)
    transport: VmTransport | None = None
    # Directory of dependency tarballs to install alongside the sample. None
    # keeps the offline behaviour measurements have used: declared
    # dependencies stay absent. Set only for runs that are explicitly about
    # observing delivery through a dependency.
    mirror_root: Path | None = None

    def execute(self, value: DastInput, config: DastRuntimeConfig) -> SignalBundle:
        manifest = value.prepared_artifact.artifact
        artifact_id = manifest.artifact_id
        if manifest.package.ecosystem is not Ecosystem.NPM:
            return _bundle(
                artifact_id,
                StageOutcome.UNSUPPORTED,
                f"multipass-npm executor only supports npm, got {manifest.package.ecosystem.value}",
            )
        if manifest.artifact_reference is None:
            raise storage.ArtifactNotFoundError("DAST requires an artifact_reference")
        if config.artifact_store is None or config.work_root is None:
            raise storage.ArtifactNotFoundError(
                "DAST requires an injected private artifact store and work root"
            )
        if (
            value.prepared_artifact.outcome is not StageOutcome.SUCCEEDED
            or value.prepared_artifact.extracted_root is None
        ):
            return _bundle(
                artifact_id,
                StageOutcome.FAILED,
                "prepared artifact has no extracted content",
                FailureReasonCode.NOT_ELIGIBLE,
                ["prepared_artifact_not_successful"],
            )
        # The original artifact_reference bytes are the DataDog password-protected zip, not an
        # installable npm tarball -- run.sh needs the latter, rebuilt from the already-extracted,
        # already-decrypted package content Preparer already produced (never the encrypted zip).
        extracted_root = _file_uri_to_path(value.prepared_artifact.extracted_root)
        package_root = _find_package_root(extracted_root)
        work_root = config.work_root
        timeout_seconds = config.timeout_seconds
        artifact_path = work_root / "repack" / f"{artifact_id}.tgz"
        _build_npm_tarball(package_root, artifact_path)
        # A mirror is its own offline dependency path; the relay is for runs without one.
        relay = (
            None
            if self.mirror_root is not None
            else npm_relay.prepare_route(artifact_path, str(artifact_id), os.environ)
        )
        if relay is not None and relay.truncated:
            LOGGER.warning(
                "npm relay allowlist for %s stopped at %d names; the rest will be refused",
                artifact_id,
                relay.names,
            )

        def runner(
            npm_root: Path, sample_path: str, run_work_root: Path, run_timeout: int
        ) -> subprocess.CompletedProcess[str]:
            return run_npm_analysis_via_multipass(
                npm_root,
                sample_path,
                run_work_root,
                run_timeout,
                mirror_root=self.mirror_root,
                vm_name=self.vm_name,
                vm_repo=self.vm_repo,
                transport=self.transport or transport_from_env(self.vm_name),
                relay=relay,
            )

        try:
            return npm_adapter.build_npm_signal_bundle(
                artifact_path=artifact_path,
                artifact_id=artifact_id,
                npm_root=config.runtime_root / "npm",
                work_root=work_root,
                timeout_seconds=timeout_seconds,
                runner=runner,
            )
        finally:
            if relay is not None:
                npm_relay.release_route(relay, os.environ)
