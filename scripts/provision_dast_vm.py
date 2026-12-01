"""Provision an analysis VM from the repository, and say what is still only on it.

The runtime source is synced by ``sync_runtime_to_vm.py``. What that never covered is
the state the VM builds for itself: container images, the compiled Go extractor and
trace collector, the sinkhole CA, and the stamps that record a verified resource
limit. Such files exist only on the VM and in no repository, which is the same as
having no recovery procedure: a purged VM takes them, and its raw logs, with it.

Everything here runs scripts that already live in the runtime tree. This adds the
single entry point and, more importantly, the check: ``--check`` names every artifact
the VM is supposed to have built and exits non-zero for the ones it has not, so a
half-provisioned VM is a refusal rather than a cycle that fails at package four
hundred.

It downloads nothing. The cloud analysis VM has no outbound network, so packages, the
Go module cache, the base images and the PyPI interpreter come from its boot image
(the VM image build script); on the local VM they come from its one-time setup. Every
step here only configures and builds from what is already on the machine.

Two things it deliberately cannot reproduce:

* The sinkhole CA key is generated on the VM and is a per-VM secret. Re-provisioning
  makes a new one; it is never copied into the repository.
* The attestation (``data/attestations/``) describes a machine, not a build. A newly
  provisioned VM needs a fresh one before it may be used for a measurement.

Usage:
  uv run python scripts/provision_dast_vm.py --check
  uv run python scripts/provision_dast_vm.py --apply
  uv run python scripts/provision_dast_vm.py --check --ssh ubuntu@10.0.0.5 \\
      --identity-file ~/.ssh/hyena-dast
"""

from __future__ import annotations

import argparse
import secrets
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_dast.multipass_pypi_executor import (  # noqa: E402
    DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT,
    DEFAULT_VM_PYTHON,
)
from hyena_dast.vm_layout import npm_root, pypi_root, vm_setup_root  # noqa: E402
from hyena_dast.vm_transport import (  # noqa: E402
    MultipassVmTransport,
    SshVmTransport,
    VmTransport,
)

NPM_ROOT = npm_root()
PYPI_RUNTIME = f"{pypi_root()}/PyPI"

# The encrypted volume the sandbox attestation describes (runtime/vm/quarantine-volume.sh).
QUARANTINE_SCRIPT = f"{vm_setup_root()}/quarantine-volume.sh"
QUARANTINE_MAPPER = "/dev/mapper/hyena-quarantine"

# Written by reapply_capabilities.sh --install; see that script for why it exists.
CAPABILITY_HOOK = "/etc/apt/apt.conf.d/99hyena-dast-capabilities"
CAPABILITY_HOOK_BIN = "/usr/local/sbin/hyena-dast-reapply-capabilities"

# PyPI/scripts/setup_ubuntu.sh builds the shared gVisor collector here.
PYPI_TRACE_COLLECTOR = "/usr/local/bin/dast-trace-collector"

BUILD_TIMEOUT_SECONDS = 1800


@dataclass(frozen=True, slots=True)
class Artifact:
    """One thing the VM builds for itself, and what its absence costs."""

    path: str
    lost_when_absent: str


# What a provisioned VM has that no repository does. Each was found by comparing a
# working VM against the synced runtime, which is the only way this list could have
# been written honestly.
EXPECTED = (
    Artifact(
        f"{NPM_ROOT}/samples", "the npm executor has nowhere to copy a sample, so no npm run starts"
    ),
    Artifact(f"{NPM_ROOT}/.build-stamps/sandbox", "the analysis sandbox image was never built"),
    Artifact(f"{NPM_ROOT}/.build-stamps/dnsmasq", "the DNS sidecar image is missing"),
    Artifact(f"{NPM_ROOT}/.build-stamps/netsim", "the network simulator image is missing"),
    Artifact(
        # Per runtime since the untraced runsc fallback: it must prove the limits itself.
        f"{NPM_ROOT}/.build-stamps/resource-limits-verified-runsc-trace",
        "nothing has confirmed this host enforces the pid limit, so the safety profile "
        "cannot claim resource_limits",
    ),
    Artifact(
        f"{NPM_ROOT}/analysis/extractor/extractor",
        "the Go extractor is not compiled, so no run produces correlated events",
    ),
    Artifact(
        f"{NPM_ROOT}/sandbox/trace-collector/trace-collector",
        "the trace collector is not compiled, so process and code channels stay silent",
    ),
    Artifact(f"{NPM_ROOT}/sandbox/netsim-ca.pem", "the sinkhole has no CA, so TLS bodies are lost"),
    Artifact(f"{NPM_ROOT}/sandbox/netsim-ca-key.pem", "the sinkhole CA key is missing"),
    Artifact(
        DEFAULT_VM_PYTHON, "the PyPI executor's interpreter is missing, so no PyPI run starts"
    ),
    Artifact(
        f"{DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT}/3.12",
        "the offline build backends are missing, so every sdist build needs a network it has not",
    ),
    Artifact(
        CAPABILITY_HOOK,
        "nothing re-grants the sinkhole's capabilities, so the next package upgrade silently "
        "takes the PyPI sinkhole down",
    ),
    Artifact(CAPABILITY_HOOK_BIN, "the capability hook points at a script that is not there"),
    Artifact(
        # Built by the PyPI setup. In the flat layout it is the only copy the PyPI
        # runtime can find; without it PyPI runs lose every gVisor process and file event.
        PYPI_TRACE_COLLECTOR,
        "the PyPI remote trace collector is not built, so PyPI runs see no process or file events",
    ),
    Artifact(
        QUARANTINE_MAPPER,
        "the encrypted quarantine volume is not open, so the attestation cannot truthfully "
        "claim it and the cycle runner refuses to start",
    ),
)

# setup.sh installs Go into /usr/local/go and adds it to PATH through ~/.bashrc, which a
# non-interactive ssh or multipass exec never reads. So a fresh VM has no `go` for the
# build steps at all, and a VM that also carries the distribution's golang package
# builds with that one instead -- Ubuntu 24.04's 1.22 cannot build the trace collector
# (`go 1.23`), and GOTOOLCHAIN then fails trying to download a "go1.23" that does not
# exist. Both have been seen. Putting /usr/local/go first in every step,
# setup included since it rebuilds the trace collector itself, settles which Go builds.
GO_FIRST_ON_PATH = "export PATH=/usr/local/go/bin:$PATH:$HOME/go/bin"

# The baked image carries the modules the Go builds need; the cloud VM cannot fetch them.
# GOPROXY=off makes a missing one an immediate error instead of a network timeout.
GO_MODULE_CACHE = "/opt/hyena/gomodcache"
GO_ENVIRONMENT = (
    f"{GO_FIRST_ON_PATH} && if [ -d {GO_MODULE_CACHE} ]; then "
    f"export GOMODCACHE={GO_MODULE_CACHE} GOPROXY=off; fi"
)


# In order. Each is already in the runtime tree; this only names the sequence and the
# fact that it has one.
def steps(trace_slots: int = 1) -> tuple[tuple[str, str], ...]:
    """The provisioning sequence for a machine with ``trace_slots`` traced runtimes.

    Both setup scripts register the traced runtimes, so both are given the same count:
    whichever ran last would otherwise decide it.
    """

    if not 1 <= trace_slots <= 8:
        raise ValueError("trace slots must be between 1 and 8")
    slots = f"HYENA_DAST_TRACE_SLOTS={trace_slots}"
    return tuple(
        (
            name,
            script.replace("./setup.sh", f"{slots} ./setup.sh").replace(
                "sudo HYENA_DAST_SKIP_PACKAGES=1", f"sudo HYENA_DAST_SKIP_PACKAGES=1 {slots}"
            ),
        )
        for name, script in _STEPS
    )


_STEPS: tuple[tuple[str, str], ...] = (
    # The analysis user drives Docker directly, as the local VM's user always has.
    # setup.sh grants the group only when it installs Docker itself; on the baked cloud
    # image Docker is already there and the login user is created at boot from the
    # ssh-keys metadata, after the image was built, so nothing had granted it and the
    # first docker step failed. Every step is its own ssh login, so the
    # ones after this see the group.
    ("docker access", 'sudo usermod -aG docker "$(id -un)"'),
    # The npm executor copies each sample into samples/ and never creates it; the local
    # VM had the directory from its first hand-made runs, a fresh machine does not
    # (the upload fails with "scp: dest open .../npm/samples/..."). Made once here rather
    # than per sample, which would add an ssh round trip to every run.
    ("runtime directories", f"mkdir -p {shlex.quote(NPM_ROOT)}/samples"),
    # setup.sh ends by building the provisioning images. The cloud VM has no
    # outbound network, so that build has to reuse the cached layers rather than pull --
    # without this it fails the whole step.
    ("setup", f"{GO_ENVIRONMENT} && cd {shlex.quote(NPM_ROOT)} && DAST_BUILD_PULL=0 ./setup.sh"),
    # The PyPI runtime's own configuration: runsc log ownership and rotation, the shared
    # runsc-trace registration, the capabilities and their upgrade hook, the bpftrace
    # grant. It was never part of provisioning, so a new machine's PyPI sinkhole could
    # not bind its ports. Packages are skipped: see setup_ubuntu.sh.
    (
        "pypi setup",
        f"cd {shlex.quote(PYPI_RUNTIME)}"
        " && sudo HYENA_DAST_SKIP_PACKAGES=1 bash scripts/setup_ubuntu.sh",
    ),
    ("sandbox images", f"cd {shlex.quote(NPM_ROOT)} && DAST_BUILD_PULL=0 sandbox/build-base.sh"),
    (
        "go extractor",
        f"{GO_ENVIRONMENT} && cd {shlex.quote(NPM_ROOT)}/analysis/extractor"
        " && go build -o extractor .",
    ),
    (
        "trace collector",
        f"{GO_ENVIRONMENT} && cd {shlex.quote(NPM_ROOT)}/sandbox/trace-collector"
        " && go build -o trace-collector .",
    ),
)


STEPS = steps(1)


def build_transport(args: argparse.Namespace) -> VmTransport:
    if args.ssh:
        return SshVmTransport(
            destination=args.ssh, identity_file=args.identity_file, port=args.port
        )
    return MultipassVmTransport(vm_name=args.vm)


def check(transport: VmTransport) -> list[Artifact]:
    """Return the artifacts this VM has not built."""

    missing: list[Artifact] = []
    for artifact in EXPECTED:
        result = transport.exec(f"test -e {shlex.quote(artifact.path)} && echo present")
        if "present" not in result.stdout:
            missing.append(artifact)
    return missing


def create_quarantine(transport: VmTransport) -> subprocess.CompletedProcess[str]:
    """Make the encrypted quarantine volume with a key that exists only for this call.

    The key is generated here and reaches the VM on the ssh session's standard input,
    so it is never on a command line and never in a file on either machine. Nothing
    keeps it: after a reboot the volume cannot be reopened and ``create`` makes a new
    one, which on a disposable machine is the point.
    """

    key = secrets.token_urlsafe(48)
    try:
        return transport.exec(
            f"sudo bash {shlex.quote(QUARANTINE_SCRIPT)} create",
            timeout=BUILD_TIMEOUT_SECONDS,
            stdin_text=key + "\n",
        )
    finally:
        del key


def quarantine_status(transport: VmTransport) -> str:
    """The volume's attestation facts as the VM reports them, for the person writing it."""

    result = transport.exec(f"sudo bash {shlex.quote(QUARANTINE_SCRIPT)} status")
    return (result.stdout or result.stderr).strip()


def apply(transport: VmTransport, trace_slots: int = 1) -> int:
    print("[*] quarantine volume")
    result = create_quarantine(transport)
    if result.returncode != 0:
        print(f"    Failed (exit={result.returncode}): {result.stderr[-1500:]}", file=sys.stderr)
        return 1
    for name, script in steps(trace_slots):
        print(f"[*] {name}")
        result = transport.exec(script, timeout=BUILD_TIMEOUT_SECONDS)
        if result.returncode != 0:
            detail = result.stderr[-1500:] or result.stdout[-1500:]
            print(f"    Failed (exit={result.returncode}): {detail}", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--vm", default="dast-vm", help="multipass VM name")
    where.add_argument("--ssh", default=None, metavar="[USER@]HOST")
    parser.add_argument("--identity-file", type=Path, default=None)
    parser.add_argument("--port", type=int, default=None)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report what is missing, build nothing")
    mode.add_argument("--apply", action="store_true", help="run the provisioning steps")
    parser.add_argument(
        "--trace-slots",
        type=int,
        default=1,
        help=(
            "traced gVisor runtimes to register, each with its own event socket. One per "
            "analysis that may run at the same time; 1 is the serial layout"
        ),
    )
    args = parser.parse_args(argv)
    if not 1 <= args.trace_slots <= 8:
        parser.error("--trace-slots must be between 1 and 8")

    transport = build_transport(args)
    if args.apply and apply(transport, args.trace_slots) != 0:
        return 1

    missing = check(transport)
    print(f"  quarantine: {quarantine_status(transport)}")
    for artifact in EXPECTED:
        mark = "MISSING" if artifact in missing else "ok     "
        print(f"  [{mark}] {artifact.path}")
    if not missing:
        print(f"\n{transport.target}: provisioning is complete.")
        return 0
    print(
        f"\n{transport.target}: {len(missing)} missing. Starting a cycle in this state means:",
        file=sys.stderr,
    )
    for artifact in missing:
        print(f"  - {artifact.lost_when_absent}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
