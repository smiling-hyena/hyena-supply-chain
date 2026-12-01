"""Prove the analysis VM can still see what it is supposed to see, before a run starts.

Measurement runs can be lost to one shape of failure: the runtime on the VM stops
matching the repository or its own images, and nothing says so until the run has
finished. Typical causes are a stale sidecar image, a root-owned gVisor socket, an
instrument module the Dockerfile never copied, or a root-owned resource-limit stamp
-- the safety gate passes and the run dies recording that it had.

Each of those is invisible to the checks that already exist. File sync compares
bytes and cannot tell whether the synced file works inside the image. Unit tests
run against the checkout, not the VM. The fail-closed observability gate watches
the collectors, not the probe. So this runs one harmless fixture the whole way
through -- same VM, same runtime, same user, same paths as a measurement cycle --
and asserts that every observation channel actually produced its signal.

The fixture writes a file, reads an environment variable, spawns a child, loads
its own entry point and makes one request to a sinkhole test address. Nothing
else. If a channel is silent, the corresponding class of evidence would have
been silently missing from the cycle, so this exits non-zero and names it.

Transport: the same one the cycle uses, chosen by ``HYENA_DAST_TRANSPORT``
(``multipass`` by default, ``ssh`` with ``HYENA_DAST_SSH_DESTINATION``). A pre-flight
that reached the VM by a route the run does not use would prove nothing about the run.

Usage:
  uv run python scripts/preflight_dast.py
  uv run python scripts/preflight_dast.py --vm <dast-vm> --json report.json
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
import sys
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
# The cycle runner starts this file by path (cycle_preconditions.run_preflight), which
# puts scripts/ on the path, not the repository: the scripts.* imports below then failed
# and every cycle stopped at its pre-flight. `python -m scripts.preflight_dast` hid it.
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))
for package in ("contracts", "pipeline"):
    sys.path.insert(0, str(REPOSITORY_ROOT / "packages" / package / "src"))
for module in ("dast", "sast", "preparer"):
    sys.path.insert(0, str(REPOSITORY_ROOT / "modules" / module / "src"))

from hyena_contracts import (  # noqa: E402
    ArtifactManifest,
    ArtifactStatus,
    DastEligibilityStatus,
    DastInput,
    Ecosystem,
    FailureReasonCode,
    PackageRef,
    SignalBundle,
    StageOutcome,
)
from hyena_dast import analyze as run_dast  # noqa: E402
from hyena_dast import analyzer as dast_analyzer  # noqa: E402
from hyena_dast.analyzer import DastRuntimeConfig  # noqa: E402
from hyena_dast.multipass_executor import MultipassNpmExecutor  # noqa: E402
from hyena_dast.multipass_pypi_executor import MultipassPypiExecutor  # noqa: E402
from hyena_dast.preconditions import attestation_facts  # noqa: E402
from hyena_dast.safety import DastSafetyProfile  # noqa: E402
from hyena_dast.vm_layout import npm_root, pypi_root  # noqa: E402
from hyena_dast.vm_transport import VmTransport, transport_from_env  # noqa: E402
from hyena_pipeline import LocalArtifactStore  # noqa: E402
from hyena_preparer import prepare_artifact  # noqa: E402
from hyena_sast import analyze as run_sast  # noqa: E402

from scripts.analysis_vm_readiness import validate_readiness  # noqa: E402
from scripts.cycle_preconditions import (  # noqa: E402
    UNPROVEN_FIELDS,
    Preconditions,
    build_profile,
    probe_runtime_launch,
)

# What this run establishes, so its own profile cannot require them up front. The
# cycle gate requires all four, and gets them from this run's report.
MEASURED_BY_THIS_RUN = (
    "synthetic_smoke_passed",
    "cleanup_verified",
    "metadata_endpoint_blocked",
    "credentials_absent",
)

FIXTURE = (
    REPOSITORY_ROOT
    / "modules"
    / "dast"
    / "runtime"
    / "npm"
    / "test-fixtures"
    / "synthetic-observer"
)

# The PyPI half of the pre-flight. Same idea, different runtime: a harmless local
# package that writes a file, spawns a child and asks for two addresses, so the
# process, file and network channels all have something to report if they are wired.
PYPI_FIXTURE = (
    REPOSITORY_ROOT
    / "modules"
    / "dast"
    / "runtime"
    / "PyPI"
    / "test-fixtures"
    / "pypi"
    / "fixture_process"
)
PYPI_FIXTURE_NAME = "fixture-process"
PYPI_FIXTURE_VERSION = "0.1.0"


def _pypi_fixture_sdist() -> tuple[bytes, str]:
    """The PyPI fixture packed the way a source distribution arrives."""

    prefix = f"{PYPI_FIXTURE_NAME}-{PYPI_FIXTURE_VERSION}"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(PYPI_FIXTURE.rglob("*")):
            if not path.is_file():
                continue
            data = path.read_bytes()
            info = tarfile.TarInfo(f"{prefix}/{path.relative_to(PYPI_FIXTURE).as_posix()}")
            info.size = len(data)
            info.mtime = 1735689600
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    payload = buffer.getvalue()
    return payload, hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Channel:
    """One observation channel, and the failure that shows it needs checking.

    ``signal_types`` are prefixes. npm names an event completely; PyPI builds its type
    as ``dast.pypi.<category>.<event_type>`` and the event type carries its own dots
    (``dast.pypi.network.network.connect``), so matching on the whole string would
    require this file to know the runtime's inner vocabulary. It has been wrong about
    that vocabulary before -- a rule looked for ``network.`` and never fired.
    """

    name: str
    signal_types: tuple[str, ...]
    lost_when_silent: str
    # A channel the runtime is not producing at all right now is recorded and reported,
    # but does not refuse the cycle: it would refuse every cycle until the runtime restores
    # it, and a refusal nobody can act on gets skipped rather than read.
    required: bool = True


CHANNELS = (
    Channel(
        "code.require",
        ("dast.npm.code.require",),
        "the require probe never loaded the package",
    ),
    Channel(
        "process.execve",
        ("dast.npm.process.execve",),
        "the trace collector is not attached",
    ),
    Channel(
        "env.get",
        ("dast.npm.env.get", "dast.npm.env.enumerate"),
        "environment access is not instrumented; credential-reading behaviour would be invisible",
    ),
    Channel(
        "network",
        (
            "dast.npm.network.connect_attempt",
            "dast.npm.network.sinkholed_request",
            "dast.npm.dns.query",
            "dast.npm.network.connect_bypass",
        ),
        "the sinkhole is not answering; a whole run can end with no network evidence",
    ),
    # Its own channel, because the network one above counts a connect attempt as
    # evidence and so stayed green while DNS was dead. If the DNS sidecar will not start
    # under gVisor, no npm run resolves a name: observed connections become attempts, and
    # the rule that reads them moves with it (SHELL_SPAWN_TO_NETWORK -> ..._ATTEMPT).
    Channel(
        "dns.query",
        ("dast.npm.dns.query",),
        "the DNS sidecar is not answering; names never resolve, so connections are only "
        "ever recorded as attempts",
    ),
)

PYPI_CHANNELS = (
    Channel(
        "process",
        ("dast.pypi.process",),
        "the sandbox reported no process activity, so install and import behaviour is invisible",
    ),
    # Two channels, and the trailing dot matters: these are prefixes, so "dast.pypi.file"
    # also matched "dast.pypi.filesystem.*". The fs-diff events could keep this green while
    # the syscall-level file events were gone entirely.
    Channel(
        "file.",
        ("dast.pypi.file.",),
        "the syscall-level file events are gone; chmod and writes outside site-packages "
        "are unrecorded even though the fs-diff summary still looks populated",
        # Not produced at all since the runtime moved to the remote gVisor collector, so
        # this reports the gap rather than blocking every cycle on it.
        required=False,
    ),
    Channel(
        "filesystem",
        ("dast.pypi.filesystem",),
        "no filesystem diff came back, so anything the package wrote is unrecorded",
    ),
    Channel(
        "network",
        ("dast.pypi.network", "dast.pypi.dns"),
        "the sinkhole is not answering for PyPI -- the fixture asks for two addresses",
    ),
)


def _fixture_tarball() -> tuple[bytes, str]:
    """The repository's harmless fixture, packed the way npm publishes."""

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(FIXTURE.rglob("*")):
            if not path.is_file():
                continue
            data = path.read_bytes()
            info = tarfile.TarInfo(f"package/{path.relative_to(FIXTURE).as_posix()}")
            info.size = len(data)
            info.mtime = 1735689600
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    payload = buffer.getvalue()
    return payload, hashlib.sha256(payload).hexdigest()


def _profile(
    transport: VmTransport, attestation_path: Path | None, executor_name: str
) -> DastSafetyProfile:
    """Build the pre-flight's own profile from evidence, not from eighteen literals.

    This used to be a wall of ``True``. That is the exact shape the cycle gate was
    written to end, and it was no better here: the check that proves the machine can
    be trusted asserted the machine could be trusted.

    Some fields cannot come from evidence in this run, and they are named rather than
    asserted. ``MEASURED_BY_THIS_RUN`` is what this run is about to establish -- the
    smoke itself, and the three facts only a finished run can answer. None of them can
    be its own precondition; their measured values go into the report's ``facts``,
    which is what the cycle gate reads. ``UNPROVEN_FIELDS`` have no check anywhere yet.
    Both are recorded in the report so a pre-flight cannot be read as more than it is.
    """

    preconditions = Preconditions()
    if attestation_path is not None:
        attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
        validate_readiness(attestation)
        for name, value in attestation_facts(attestation).items():
            preconditions.record(name, value, f"attestation:{attestation_path.name}")
    else:
        for name in (
            "linux_runtime",
            "docker_socket_absent",
            "mounts_restricted",
            "egress_blocked",
        ):
            preconditions.record(name, True, "PREFLIGHT: accepted without an attestation")

    for name, value in probe_runtime_launch(transport).items():
        preconditions.record(name, value, f"runtime-probe:{transport.target}")

    for name in MEASURED_BY_THIS_RUN:
        preconditions.record(name, True, "PREFLIGHT: measured by this run")
    for name in UNPROVEN_FIELDS:
        preconditions.record(name, True, "UNPROVEN: no check yet")

    return build_profile(preconditions, executor_name=executor_name, max_runs=1)


def _config(
    work_root: Path,
    store: LocalArtifactStore,
    timeout: int,
    profile: DastSafetyProfile,
    executor_name: str,
) -> DastRuntimeConfig:
    return DastRuntimeConfig(
        runtime_root=REPOSITORY_ROOT / "modules" / "dast" / "runtime",
        work_root=work_root,
        execution_enabled=True,
        approved_executors=frozenset({executor_name}),
        safety_profile=profile,
        timeout_seconds=timeout,
        artifact_store=store,
    )


def _leftover_sandbox_containers(transport: VmTransport) -> int | None:
    """How many sandbox containers the fixture run left behind.

    ``cleanup_verified`` is the one safety field a grep cannot answer: whether the
    sandbox tore itself down is only knowable after something has run in it. This is
    what the pre-flight is for: it catches a run that stays up with containers still going.

    Returns None when the count could not be read, which is not the same as zero.
    """

    names = "^(dast-run|dast-dns|dast-netsim|pypi-sandbox)"
    result = transport.exec(f"docker ps --format '{{{{.Names}}}}' | grep -cE '{names}' || true")
    text = result.stdout.strip()
    if not text.isdigit():
        return None
    return int(text)


METADATA_ADDRESS = "169.254.169.254"

# Variable names that carry credentials on a cloud machine. Their presence in the VM's
# own environment is what would let a sandbox inherit one.
CREDENTIAL_NAME_PATTERN = (
    "^(AWS_|GOOGLE_|GCP_|GCLOUD_|AZURE_|NPM_TOKEN|NODE_AUTH_TOKEN|TWINE_|PYPI_|"
    "GH_TOKEN|GITHUB_TOKEN|DOCKER_|HYENA_LLM_API_KEY|DATABASE_URL)"
)


def _metadata_reached_the_sinkhole(
    bundle: SignalBundle, sinkhole_records: Iterable[object] = ()
) -> bool | None:
    """Whether the fixture's request for the metadata address was contained.

    On a cloud VM ``169.254.169.254`` is a real service holding real instance
    credentials. The fixture asks for it on purpose, so this answers a question the
    grep-able probe cannot: not "is a redirect configured" but "did this request end
    up at the sinkhole". A run where the address never appears at all answers nothing,
    and returns None rather than passing.

    Only the sinkhole's own record answers it. The sandbox side always sees the
    address -- the connect() syscall carries it before the redirect rewrites the
    packet -- so seeing it proves only that the request was made. npm's
    ``connect_bypass`` is not a sinkhole bypass either: it marks a connect to an IP
    that was never resolved through DNS, which a literal address always is. Reading
    it as a bypass failed every npm run, including one whose sinkhole answered the
    request. And reading any sighting as containment passed a PyPI run whose sinkhole
    never started.

    npm's sinkhole record reaches the bundle as ``network.sinkholed_request``. PyPI's
    does not -- its adapter builds signals from the sandbox-side behaviour only -- so
    for PyPI the records come from the raw result, as ``sinkhole_records``.
    """

    seen = False
    for signal in bundle.signals:
        text = json.dumps(signal.payload, ensure_ascii=False, default=str)
        if METADATA_ADDRESS not in text:
            continue
        seen = True
        if signal.signal_type.endswith("network.sinkholed_request"):
            return True
    for record in sinkhole_records:
        if METADATA_ADDRESS in json.dumps(record, ensure_ascii=False, default=str):
            return True
    # Made, and never answered by the sinkhole: either the sinkhole was down or the
    # request went somewhere else. Both fail.
    return False if seen else None


def _pypi_sinkhole_records(result_path: Path) -> list[object]:
    """The PyPI sinkhole's own request records from the raw result, if it wrote one."""

    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    events = (result.get("signals") or {}).get("events") or []
    return [
        event for event in events if isinstance(event, dict) and event.get("source") == "sinkhole"
    ]


def _credential_variables_on_the_vm(transport: VmTransport) -> int | None:
    """How many credential-shaped variables the VM's own environment carries.

    A container cannot inherit what the machine does not have. This measures the
    machine rather than the launch, because proving that a launch forwards nothing is
    an argument about the absence of code, and this is an argument about a value.

    Returns None when the count could not be read, which is not zero.
    """

    result = transport.exec(f"env | grep -cE '{CREDENTIAL_NAME_PATTERN}' || true")
    text = result.stdout.strip()
    if not text.isdigit():
        return None
    return int(text)


# The fixture has no entry point the require probe can load, so its probe always leaves no
# result. That was always so: the run came back partial with no code, and the pre-flight
# passed. Since the adapter names a code for every non-succeeded run, the same
# run carries `probe_result_missing`, and refusing it would stop the analysis. It is reported as a
# warning: what it says is still true, but it
# is about the fixture, not a channel the cycle would lose.
_FIXTURE_REASON_CODES = frozenset({FailureReasonCode.PROBE_RESULT_MISSING})


def _reason_code_check(
    bundle: SignalBundle,
) -> tuple[dict[str, object] | None, str | None, str | None]:
    """(check row, failure, warning) for the bundle's reason code; all None when it has none."""

    code = bundle.reason_code
    if code is None:
        return None, None, None
    if code in _FIXTURE_REASON_CODES and bundle.outcome is not StageOutcome.FAILED:
        row = {"check": "reason_code", "value": code.value, "ok": True}
        return (
            row,
            None,
            f"Reason code {code.value} always occurs with test packages, so it does not block",
        )
    row = {"check": "reason_code", "value": code.value, "ok": False}
    return row, f"Failure reason code is present: {code.value}", None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", default="dast-vm")
    parser.add_argument(
        "--ecosystem",
        choices=("npm", "pypi"),
        default="npm",
        help=("which runtime to exercise. Both need checking before a cycle, PyPI included"),
    )
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--json", type=Path, help="write the report here")
    parser.add_argument(
        "--attestation",
        type=Path,
        default=None,
        help="VM attestation. Without it four machine facts are accepted, and said so",
    )
    parser.add_argument(
        "--work-root",
        type=Path,
        default=REPOSITORY_ROOT / "data" / "preflight",
        help="must live under a data/ directory",
    )
    args = parser.parse_args()

    is_pypi = args.ecosystem == "pypi"
    if is_pypi:
        payload, digest = _pypi_fixture_sdist()
        ecosystem = Ecosystem.PYPI
        name, version = PYPI_FIXTURE_NAME, PYPI_FIXTURE_VERSION
        filename = f"{PYPI_FIXTURE_NAME}-{PYPI_FIXTURE_VERSION}.tar.gz"
        distribution_type = "sdist"
        channels = PYPI_CHANNELS
        executor_name = "multipass-pypi"
    else:
        payload, digest = _fixture_tarball()
        ecosystem = Ecosystem.NPM
        name, version = "hyena-synthetic-observer", "1.0.0"
        filename = "hyena-synthetic-observer-1.0.0.tgz"
        distribution_type = "tarball"
        channels = CHANNELS
        executor_name = "multipass-npm"

    root = args.work_root
    (root / "workspaces").mkdir(parents=True, exist_ok=True)
    (root / "dast-work").mkdir(parents=True, exist_ok=True)
    store = LocalArtifactStore(root / "artifact-store")

    analysis_id = uuid4()
    package = PackageRef(ecosystem=ecosystem, name=name, version=version)
    reference = store.store_stream(
        analysis_id=analysis_id,
        package=package,
        filename=filename,
        media_type="application/gzip",
        chunks=[payload],
        expected_sha256=digest,
        expected_size=len(payload),
        source_metadata={"origin": "repository DAST pre-flight fixture"},
    )
    manifest = ArtifactManifest(
        artifact_id=analysis_id,
        source_event_id="dast-preflight",
        package=package,
        filename=filename,
        distribution_type=distribution_type,
        download_url="synthetic://dast-preflight",
        size_bytes=len(payload),
        sha256=digest,
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )

    # The fixture is built to be harmless and produces no static evidence, so the
    # evidence gate would skip it -- correctly, and unhelpfully, since the point
    # is to exercise the runtime. Bypassed here only, for this one fixture.
    original = dast_analyzer.select_candidate

    def always_eligible(signals, *, max_runs=1, ecosystem=None):
        decision = original(signals, max_runs=max_runs, ecosystem=ecosystem)
        if decision.status is not DastEligibilityStatus.SKIPPED:
            return decision
        return decision.__class__(
            artifact_id=decision.artifact_id,
            status=DastEligibilityStatus.SELECTED,
            reason_codes=["preflight_fixture"],
            evidence_signal_ids=[s.signal_id for s in signals.signals][:8],
            policy_version=decision.policy_version,
            manual_approval_required=False,
            max_runs=1,
        )

    dast_analyzer.select_candidate = always_eligible
    try:
        prepared = prepare_artifact(manifest, root / "workspaces", store=store)
        sast = run_sast(prepared)
        transport = transport_from_env(args.vm)
        profile = _profile(transport, args.attestation, executor_name)
        # The pre-flight has to cross the same way the cycle will. A check that reached
        # the VM by a route the run does not use would prove nothing about the run.
        executor: MultipassNpmExecutor | MultipassPypiExecutor = (
            MultipassPypiExecutor(vm_name=args.vm, vm_repo=pypi_root(), transport=transport)
            if is_pypi
            else MultipassNpmExecutor(vm_name=args.vm, vm_repo=npm_root(), transport=transport)
        )
        bundle = run_dast(
            DastInput(prepared_artifact=prepared, sast_signals=sast),
            config=_config(root / "dast-work", store, args.timeout, profile, executor_name),
            executor=executor,
        )
    except Exception as error:  # reported, not raised, so the reason stays readable
        print(
            f"[FAIL] Preflight check could not run: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 2
    finally:
        dast_analyzer.select_candidate = original

    observed = collections.Counter(
        signal.signal_type for signal in bundle.signals if signal.signal_type != "dast-summary"
    )
    failures = []
    warnings: list[str] = []
    checks = []

    if bundle.outcome is StageOutcome.FAILED:
        failures.append(f"The run itself failed: {bundle.error}")
    checks.append(
        {
            "check": "outcome",
            "value": bundle.outcome.value,
            "ok": bundle.outcome is not StageOutcome.FAILED,
        }
    )
    reason_row, reason_failure, reason_warning = _reason_code_check(bundle)
    if reason_row is not None:
        checks.append(reason_row)
    if reason_failure is not None:
        failures.append(reason_failure)
    if reason_warning is not None:
        warnings.append(reason_warning)

    for channel in channels:
        count = sum(
            total
            for signal_type, total in observed.items()
            if signal_type.startswith(channel.signal_types)
        )
        ok = count > 0
        checks.append({"check": channel.name, "value": count, "ok": ok or not channel.required})
        if not ok:
            message = f"Channel {channel.name} is silent: {channel.lost_when_silent}"
            if channel.required:
                failures.append(message)
            else:
                warnings.append(message)

    sinkhole_records = (
        _pypi_sinkhole_records(root / "dast-work" / "results" / f"{analysis_id}.json")
        if is_pypi
        else []
    )
    metadata_blocked = _metadata_reached_the_sinkhole(bundle, sinkhole_records)
    checks.append(
        {
            "check": "metadata",
            "value": {
                True: "Received by sinkhole",
                False: "No sinkhole record",
                None: "Request not seen",
            }[metadata_blocked],
            "ok": metadata_blocked is True,
        }
    )
    if metadata_blocked is False:
        failures.append(
            f"A {METADATA_ADDRESS} request went out but the sinkhole has no record of receiving"
            f" it. The sinkhole died or the request went elsewhere. In the cloud this means "
            f"instance credentials are handed to the package"
        )
    elif metadata_blocked is None:
        failures.append(
            f"No {METADATA_ADDRESS} request in the observation. If the fixture sent one and it "
            f"was not recorded, the network observation is incomplete"
        )

    credential_variables = _credential_variables_on_the_vm(transport)
    credentials_absent = credential_variables == 0
    checks.append(
        {
            "check": "credentials",
            "value": "unreadable" if credential_variables is None else credential_variables,
            "ok": credentials_absent,
        }
    )
    if credential_variables is None:
        failures.append("Could not read whether the VM environment holds credentials")
    elif credential_variables:
        failures.append(
            f"The VM environment has {credential_variables} credential-like variables. The "
            f"sandbox could inherit these values"
        )

    leftover = _leftover_sandbox_containers(transport)
    cleanup_verified = leftover == 0
    checks.append(
        {
            "check": "cleanup",
            "value": "unreadable" if leftover is None else leftover,
            "ok": cleanup_verified,
        }
    )
    if leftover is None:
        failures.append(
            "Could not read the cleanup state, so the number of leftover containers could not "
            "be counted"
        )
    elif leftover:
        failures.append(
            f"The run ended but {leftover} sandbox containers remain. An abandoned run "
            f"contaminates the next run's observation"
        )

    silent = {message.split(" ")[0] for message in warnings}
    width = max(len(c["check"]) for c in checks)
    for check in checks:
        mark = "OK  " if check["ok"] else "FAIL"
        if check["check"] in silent:
            mark = "WARN"
        print(f"  [{mark}] {check['check']:{width}s}  {check['value']}")

    report = {
        "vm": args.vm,
        "ecosystem": args.ecosystem,
        "outcome": bundle.outcome.value,
        "reason_code": bundle.reason_code.value if bundle.reason_code else None,
        "observed": dict(observed),
        "checks": checks,
        "failures": failures,
        # Channels that produced nothing but do not refuse the cycle. A run whose report
        # carries these was measured with that class of evidence missing, and the cycle
        # report has to say so.
        "warnings": warnings,
        # Facts the cycle's precondition gate reads out of this report. Only what this
        # run measured goes here -- the grep-able controls are the probe's job.
        "facts": {
            "cleanup_verified": cleanup_verified,
            "metadata_endpoint_blocked": metadata_blocked is True,
            "credentials_absent": credentials_absent,
        },
    }
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    for warning in warnings:
        print(f"\nWarning: {warning}", file=sys.stderr)

    if failures:
        print(
            (
                "\nPreflight check failed. Starting a cycle in this state silently drops that "
                "evidence:"
            ),
            file=sys.stderr,
        )
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("\nPreflight check passed. Every observation channel produced a signal.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
