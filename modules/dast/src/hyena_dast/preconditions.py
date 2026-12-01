"""What has to be true before a measurement cycle -- or a 24-hour worker -- may start.

A separate pre-flight tool (``preflight_dast.py``) is a step a person has to remember,
and a cycle can start without it. The analysis code is exercised on every
commit; the VM, the runtime images, the file permissions and the transport are touched
only when a cycle begins, so the first run after an improvement meets accumulated drift
at the most expensive moment there is.

This module turns those checks into a precondition. Every fact the runner needs is
established here from evidence, and anything that cannot be established stops the run
instead of being assumed.

Three sources of evidence, kept apart because they answer different questions:

* the **VM attestation** says what the machine is (Linux, no docker socket, no host
  mounts, egress denied);
* the **runtime probe** reads the sandbox launch configuration as installed on that VM
  and says how containers are actually started (gVisor, dropped capabilities,
  read-only root, pid limits, per-run network and workspace);
* the **pre-flight run** puts one harmless fixture through the whole path and says
  which observation channels actually produced a signal.

``DastSafetyProfile`` must not be a literal of assertions about the VM written as
``True`` and never measured. Building it from the three
sources is what makes "do not record skipped checks as passed" true of the code and not
just of the report.

It lives in the module, not in ``scripts/``, because the analysis daemon has to clear
the same preconditions as the cycle runner and a daemon cannot import a script. Driving
the pre-flight fixture stays on the script side -- it is a subprocess of a CLI -- and
both callers hand the resulting report here.
"""

from __future__ import annotations

import json
import os
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from hyena_dast.safety import DastSafetyProfile
from hyena_dast.vm_layout import npm_root, runtime_search_roots
from hyena_dast.vm_readiness import SANDBOX_ENVIRONMENT, validate_readiness
from hyena_dast.vm_transport import VmTransport, transport_from_env


class PreconditionError(RuntimeError):
    """A cycle precondition could not be established. The run must not start."""


# Environment the runner cannot work without. Each one is named with what breaks when
# it is missing, because the failure a missing variable produces is usually silent:
# the run does something slightly different and reports it as a result.
REQUIRED_ENVIRONMENT = {
    "HYENA_LLM_BASE_URL": (
        "the model server endpoint. Without it hyena_llm falls back to a deterministic "
        "`inconclusive` stub and the cycle records verdicts no model produced."
    ),
    "HYENA_LLM_API_KEY": "the model server API key. Without it every request is rejected.",
    "HYENA_DAST_VM_NAME": "the analysis VM the DAST executors drive.",
}

# Optional, but if the transport is ssh these become required. Checked in
# `require_environment` so a half-configured transport stops here rather than at the
# first package.
SSH_ENVIRONMENT = ("HYENA_DAST_SSH_DESTINATION",)


@dataclass(frozen=True, slots=True)
class Established:
    """One fact, and the evidence that established it."""

    value: bool
    source: str


@dataclass
class Preconditions:
    """Everything a cycle needs to have been shown before it starts."""

    facts: dict[str, Established] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def record(self, name: str, value: bool, source: str) -> None:
        self.facts[name] = Established(value=value, source=source)

    def unestablished(self, required: tuple[str, ...]) -> list[str]:
        return [name for name in required if name not in self.facts]

    def false_facts(self) -> list[str]:
        return [f"{name} ({fact.source})" for name, fact in self.facts.items() if not fact.value]

    def as_report(self) -> dict[str, object]:
        return {
            "facts": {
                name: {"value": fact.value, "source": fact.source}
                for name, fact in sorted(self.facts.items())
            },
            "notes": list(self.notes),
        }


def require_environment(*, extra: tuple[str, ...] = ()) -> None:
    """Refuse to start when the environment does not name what the run needs.

    A missing variable here is not a crash; it is a different run. The LLM stub and a
    silently skipped database test are the same failure mode, and that mode is what
    has repeatedly produced results nobody could interpret afterwards.
    """

    missing = [name for name in (*REQUIRED_ENVIRONMENT, *extra) if not os.getenv(name)]
    if os.getenv("HYENA_DAST_TRANSPORT", "multipass").casefold() == "ssh":
        missing += [name for name in SSH_ENVIRONMENT if not os.getenv(name)]
    if not missing:
        return
    lines = [
        f"  {name}: {REQUIRED_ENVIRONMENT.get(name, 'required for this run')}" for name in missing
    ]
    raise PreconditionError(
        "Required environment variables are missing. Starting as is would be a different run:\n"
        + "\n".join(lines)
    )


def require_collected_artifact_attestation(attestation_path: Path) -> None:
    """Refuse a cycle on a machine not attested for collected packages.

    A cycle executes collected packages. The validator accepts two profiles, and only
    ``dedicated-linux-sandbox-vm`` authorizes that; the other describes a machine that
    may only see synthetic fixtures. Accepting either would run cycles
    on an attestation that describes a machine without Docker. A
    local VM is for development and pre-flights only, and cycles run where the
    sandbox profile can be attested truthfully.
    """

    attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
    validate_readiness(attestation)
    environment = attestation.get("environment")
    if environment != SANDBOX_ENVIRONMENT:
        raise PreconditionError(
            f"Attestation {attestation_path.name} describes a {environment!r} machine. Cycles "
            f"that execute collected packages accept only {SANDBOX_ENVIRONMENT!r} attestations"
        )


# What the sandbox launch must show, and which profile field each one establishes.
# The probe greps the runtime as installed on the VM, so it answers "how does this
# machine start a sandbox", not "what does the repository say".
_LAUNCH_FLAGS: tuple[tuple[str, str, str], ...] = (
    # npm launches with --runtime="$SANDBOX_RUNTIME" and sets that to runsc-trace, or to
    # plain runsc when its trace collector cannot bind -- gVisor either way.
    (
        "isolation_runtime",
        r"--runtime[= ]runsc|SANDBOX_RUNTIME=runsc",
        "gVisor is the container runtime",
    ),
    ("capabilities_dropped", r"--cap-drop", "capabilities are dropped"),
    ("no_new_privileges", r"no-new-privileges", "no-new-privileges is set"),
    ("read_only_root", r"--read-only", "the container root is read-only"),
    ("resource_limits", r"--pids-limit", "a pid limit is enforced"),
    ("non_root", r"--user", "the sandbox runs as a non-root user"),
    ("per_run_network", r"--network", "the run gets its own network"),
)


def search_roots() -> tuple[str, ...]:
    """Where on the VM the probe looks for the runtime, read when asked.

    A module-level constant would freeze ``HYENA_DAST_VM_HOME`` at import time, so a
    process that sets the layout after importing this module -- the pod entrypoint, and
    every test that changes the home -- would probe the previous home and report the
    flags of a directory nobody is running from.
    """

    return runtime_search_roots()


# Flags above are established by a match anywhere under the runtime roots. These are
# established only when **every** runtime shows them, because the two ecosystems
# implement them differently and a match in one says nothing about the other. npm
# names every per-run artefact after RUN_ID; PyPI builds each analysis inside its own
# temporary directory. Both are per-run, and both have to be seen.
_PER_RUNTIME_FLAGS: tuple[tuple[str, tuple[str, str], str], ...] = (
    (
        "per_run_workspace",
        (r'LOGDIR="\$\{LOG_ROOT\}/\$\{RUN_ID\}"', r"TemporaryDirectory"),
        "each run gets its own workspace",
    ),
    (
        # Both runtimes install an unconditional DNAT: everything the sandbox sends,
        # to any destination, lands on the sinkhole instead. npm adds an egress chain
        # that drops whatever is not headed for the run's own subnet. The two write
        # the rule differently -- a shell script and a Python argument list -- so the
        # pattern differs even though the control is the same.
        "sinkhole_only",
        (r"-j DNAT --to-destination", r'"DNAT", "--to-destination"'),
        "all sandbox traffic is redirected to the sinkhole",
    ),
)

# Facts that hold for one ecosystem's runtime and not the other, recorded under
# ``field@ecosystem`` and read by ``build_profile`` for the matching executor only.
#
# npm mounts the sample tree read-only, so for an npm run the artifact genuinely is
# read-only. PyPI copies the distribution into the per-run workspace, which is mounted
# ``rw`` (``package.py`` -> ``shutil.copy(local_artifact, selected)``), so the same
# claim would be false there. One profile field, two different machines: scoping it is
# what keeps npm's evidence from speaking for PyPI.
_EXECUTOR_FLAGS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "artifact_read_only",
        "npm",
        npm_root(),
        # The run's own tarball (`:/samples/<name>.tgz:ro`), or the whole tree on a
        # runtime from before only the sample was mounted.
        r":/samples(/[^\"[:space:]]*)?:ro",
        "the sample is mounted read-only",
    ),
)


def probe_runtime_launch(transport: VmTransport) -> dict[str, bool]:
    """Read the sandbox launch configuration on the VM itself.

    Greps the installed runtime rather than the repository copy: the question is what
    this machine will do with the next package, and the two can drift apart --
    a stale sidecar image, or an instrument module the Dockerfile never copied.
    """

    search = search_roots()
    roots = " ".join(shlex.quote(root) for root in search)
    results: dict[str, bool] = {}
    for field_name, pattern, _ in _LAUNCH_FLAGS:
        # `-e` is not optional here: every pattern below starts with `--`, and grep
        # reads a leading `--` as its own option. Without it the probe reported six
        # flags as absent on a VM that sets all of them.
        script = (
            f"grep -rlE -e {shlex.quote(pattern)} {roots} "
            "--include='*.sh' --include='*.py' --include='Dockerfile*' 2>/dev/null | head -1"
        )
        result = transport.exec(script)
        results[field_name] = bool(result.stdout.strip())

    for field_name, patterns, _ in _PER_RUNTIME_FLAGS:
        seen = []
        for root, pattern in zip(search, patterns, strict=True):
            script = (
                f"grep -rlE -e {shlex.quote(pattern)} {shlex.quote(root)} "
                "--include='*.sh' --include='*.py' --include='Dockerfile*' 2>/dev/null | head -1"
            )
            seen.append(bool(transport.exec(script).stdout.strip()))
        results[field_name] = all(seen)

    for field_name, ecosystem, root, pattern, _ in _EXECUTOR_FLAGS:
        script = (
            f"grep -rlE -e {shlex.quote(pattern)} {shlex.quote(root)} "
            "--include='*.sh' --include='*.py' --include='Dockerfile*' 2>/dev/null | head -1"
        )
        results[f"{field_name}@{ecosystem}"] = bool(transport.exec(script).stdout.strip())
    return results


def _ecosystem_of(executor_name: str) -> str:
    """``multipass-npm`` and ``ssh-npm`` both analyse npm packages."""

    return executor_name.rsplit("-", 1)[-1].casefold()


def attestation_facts(attestation: dict[str, object]) -> dict[str, bool]:
    """Profile fields the VM attestation actually covers.

    Only these four. The attestation describes the machine; it says nothing about how
    a container is launched on it, so nothing else is read out of it.

    ``docker_socket_absent`` is read from a different field per profile because the two
    machines answer the question differently. The safety profile asks whether the code
    under analysis can reach the Docker daemon. On the synthetic analysis VM that holds
    because the daemon is not there at all; on the sandbox VM the daemon must be there
    to launch the sandbox, and what holds is that the socket is not passed into the
    container. Reading the sandbox VM through the analysis field is what produced an
    attestation asserting the daemon was absent on a machine running it.
    """

    if attestation.get("environment") == SANDBOX_ENVIRONMENT:
        docker_socket_absent = bool(attestation.get("container_docker_socket_absent"))
    else:
        docker_socket_absent = bool(attestation.get("docker_socket_absent"))

    return {
        "linux_runtime": bool(attestation.get("linux_vm")),
        "docker_socket_absent": docker_socket_absent,
        "mounts_restricted": bool(attestation.get("host_mounts_absent")),
        "egress_blocked": bool(attestation.get("firewall_outbound_deny")),
    }


# Fields the profile needs that nothing here can establish yet. Named rather than
# defaulted to True: each is a check that does not exist, and the run is refused until
# the operator supplies evidence or the check is written.
# What no check establishes yet. Two of the original six moved to the runtime probe and
# three to the pre-flight, which measures rather than reads: whether the sandbox tore
# itself down, whether the fixture's request for the cloud metadata address ended up at
# the sinkhole, and whether the VM's own environment carries credential-shaped
# variables a container could inherit.
UNPROVEN_FIELDS = (
    # npm mounts the sample tree read-only (`:/samples:ro`); PyPI copies the
    # distribution into the per-run workspace, which is mounted `rw`. The field is
    # profile-wide, so npm's evidence cannot establish it -- claiming it from a
    # one-sided match is how an attestation ends up describing a machine it does not
    # describe. It stays unproven until the PyPI path is read-only or the field is
    # split per executor.
    "artifact_read_only",
)


def gather(
    *,
    attestation_path: Path,
    preflight_report_path: Path,
    transport: VmTransport | None = None,
    accept_unproven: bool = False,
) -> Preconditions:
    """Establish every fact the safety profile asserts, or fail saying which is missing."""

    preconditions = Preconditions()

    attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
    validate_readiness(attestation)
    for name, value in attestation_facts(attestation).items():
        preconditions.record(name, value, f"attestation:{attestation_path.name}")

    crossing = transport or transport_from_env(os.environ.get("HYENA_DAST_VM_NAME", ""))
    for name, value in probe_runtime_launch(crossing).items():
        preconditions.record(name, value, f"runtime-probe:{crossing.target}")

    report = json.loads(preflight_report_path.read_text(encoding="utf-8"))
    passed = not report.get("failures")
    preconditions.record(
        "synthetic_smoke_passed", passed, f"preflight:{preflight_report_path.name}"
    )
    # Facts the pre-flight measured rather than read. ``cleanup_verified`` is the one
    # that cannot come from a grep: whether the sandbox tore itself down is only
    # answerable after something has run in it.
    measured = report.get("facts")
    if isinstance(measured, dict):
        for name, value in measured.items():
            preconditions.record(str(name), bool(value), f"preflight:{preflight_report_path.name}")
    for check in report.get("checks", []):
        preconditions.notes.append(f"preflight {check['check']}={check['value']} ok={check['ok']}")

    if accept_unproven:
        # Only for a run that is explicitly not a measurement. It is recorded in the
        # report so a result produced this way cannot be mistaken for a verified one.
        for name in UNPROVEN_FIELDS:
            preconditions.record(name, True, "UNPROVEN: accepted without evidence")
        preconditions.notes.append(
            "This run includes items accepted without evidence. They are not used as a "
            "measured value."
        )
    return preconditions


def build_profile(
    preconditions: Preconditions, *, executor_name: str, max_runs: int
) -> DastSafetyProfile:
    """Turn established facts into the profile, refusing anything unestablished."""

    required = (
        "linux_runtime",
        "docker_socket_absent",
        "mounts_restricted",
        "egress_blocked",
        "isolation_runtime",
        "capabilities_dropped",
        "no_new_privileges",
        "read_only_root",
        "resource_limits",
        "non_root",
        "per_run_network",
        "per_run_workspace",
        "sinkhole_only",
        "cleanup_verified",
        "metadata_endpoint_blocked",
        "credentials_absent",
        "synthetic_smoke_passed",
        *UNPROVEN_FIELDS,
    )
    # A fact recorded for this executor's ecosystem wins over the shared one. Where
    # such a fact exists it is evidence about the machine that will run this package;
    # the shared entry, if any, is the UNPROVEN placeholder.
    ecosystem = _ecosystem_of(executor_name)
    scoped = {
        name: preconditions.facts[f"{name}@{ecosystem}"]
        for name, *_ in ((entry[0],) for entry in _EXECUTOR_FLAGS)
        if f"{name}@{ecosystem}" in preconditions.facts
    }

    missing = [name for name in preconditions.unestablished(required) if name not in scoped]
    if missing:
        raise PreconditionError(
            (
                "The following safety profile items could not be verified. Unverified items are "
                "not treated as true:\n"
            )
            + "\n".join(f"  {name}" for name in missing)
        )

    def fact(name: str) -> bool:
        if name in scoped:
            return scoped[name].value
        return preconditions.facts[name].value

    false = [
        f"{name} ({scoped[name].source if name in scoped else preconditions.facts[name].source})"
        for name in required
        if not fact(name)
    ]
    if false:
        raise PreconditionError(
            "The following safety profile items were verified as false:\n"
            + "\n".join(f"  {name}" for name in false)
        )

    return DastSafetyProfile(
        executor_name=executor_name,
        linux_runtime=fact("linux_runtime"),
        # The probe answers whether runsc is what launches a sandbox; the profile
        # wants the runtime's name.
        isolation_runtime="gvisor" if fact("isolation_runtime") else "",
        docker_socket_absent=fact("docker_socket_absent"),
        mounts_restricted=fact("mounts_restricted"),
        artifact_read_only=fact("artifact_read_only"),
        non_root=fact("non_root"),
        capabilities_dropped=fact("capabilities_dropped"),
        no_new_privileges=fact("no_new_privileges"),
        read_only_root=fact("read_only_root"),
        resource_limits=fact("resource_limits"),
        metadata_endpoint_blocked=fact("metadata_endpoint_blocked"),
        credentials_absent=fact("credentials_absent"),
        egress_blocked=fact("egress_blocked"),
        sinkhole_only=fact("sinkhole_only"),
        per_run_network=fact("per_run_network"),
        per_run_workspace=fact("per_run_workspace"),
        cleanup_verified=fact("cleanup_verified"),
        synthetic_smoke_passed=fact("synthetic_smoke_passed"),
        approved_run_count=0,
        max_runs=max_runs,
    )
