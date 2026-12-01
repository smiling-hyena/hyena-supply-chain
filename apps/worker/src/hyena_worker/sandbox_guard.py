"""Notice when the sandbox VM under a running Pod has been replaced.

The DAST VM is a preemptible instance in a size-one managed group. When it is preempted, the
group recreates it from the `hyena-dast` image family, and that image carries whatever
runtime it was baked with. Anything installed on the VM after the bake -- a later fix to
the reapers or the extractor -- is gone, and nothing says so: the Pod goes on analysing
on the older runtime.

The Pod now pushes its own runtime onto the VM every time it starts, before it attests
(`pod._sync_sandbox_runtime`). A preemption usually reaches that start by itself: a
worker that loses its sandbox halts and the Pod restarts. What this closes is the other
case -- the replacement comes up before any worker next reaches for it, and the workers
simply carry on against a fresh VM they never noticed changing.

One pass reads the VM's boot id over ssh and compares it with the one the Pod recorded
when it last synchronised and attested. A different id means a different machine (or the
same one rebooted), and the pass exits with the same code a halted worker uses, so the
Pod restarts through the path that synchronises, attests and runs the pre-flights again.
An unreachable VM is left to the workers: they already halt when their sandbox is gone.
"""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

LOGGER = logging.getLogger("hyena.sandbox_guard")

# The same code an analysis worker exits with when its sandbox plane is gone
# (cli.HALTED_EXIT_CODE); the Pod treats both as "restart and attest again".
HALTED_EXIT_CODE = 75
BOOT_ID_COMMAND = "cat /proc/sys/kernel/random/boot_id"
DEFAULT_DESTINATION = "hyena@hyena-dast"

Run = Callable[..., subprocess.CompletedProcess[str]]


def read_boot_id(destination: str, run: Run = subprocess.run) -> str | None:
    """The VM's boot id, or None when the VM does not answer."""

    try:
        result = run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=15",
                destination,
                BOOT_ID_COMMAND,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        LOGGER.info("sandbox VM did not answer: %s", error)
        return None
    if result.returncode != 0:
        LOGGER.info("sandbox VM did not answer (ssh exit %d)", result.returncode)
        return None
    value = result.stdout.strip()
    return value or None


def check(identity_file: Path, destination: str, run: Run = subprocess.run) -> int:
    """One pass: 0 when the VM is the one the Pod set up, HALTED_EXIT_CODE when not."""

    current = read_boot_id(destination, run)
    if current is None:
        return 0
    try:
        recorded = identity_file.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        recorded = ""
    if not recorded:
        # The start could not record it. The start did synchronise this VM, so its
        # current id is the one to hold the next pass to.
        identity_file.write_text(current + "\n", encoding="utf-8")
        LOGGER.info("recorded sandbox VM boot id %s", current)
        return 0
    if current == recorded:
        return 0
    LOGGER.warning(
        "sandbox VM replaced (boot id %s, was %s): restarting the Pod to push its runtime "
        "and attest the new machine",
        current,
        recorded,
    )
    return HALTED_EXIT_CODE


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity-file", type=Path, required=True)
    parser.add_argument(
        "--destination",
        default=os.environ.get("HYENA_DAST_SSH_DESTINATION", DEFAULT_DESTINATION),
    )
    args = parser.parse_args(argv)
    return check(args.identity_file, args.destination)


if __name__ == "__main__":
    raise SystemExit(main())
