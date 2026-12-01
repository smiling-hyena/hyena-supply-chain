"""A file that stops a worker from taking new jobs.

Stopping the execution plane without stopping the workers is worse than stopping
nothing. The DAST VM going away -- a budget alert stopping it, a preemption, an
operator halting it -- does not stop the analysis worker, and the orchestrator records
a failed DAST stage and carries on to the model. The queue then drains at full speed
into verdicts that no sandbox ever informed, marked done, with nothing in the run
saying the evidence was missing for a machine reason rather than a package one.

The gate is a file rather than a flag in the database because whatever stops the VM is
usually not the thing that can reach the database: a budget-triggered function in the
cloud project stops an instance and writes this file through the same automation that
deploys the workers. Its contents, if any, are the reason, and they are logged.

Removing the file is deliberate and manual. A worker that resumed on its own would
resume into whatever condition stopped it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class PauseFile:
    """Paused while the file exists."""

    path: Path | None = None

    def __call__(self) -> str | None:
        """Return the pause reason, or None when the worker may claim work."""

        if self.path is None:
            return None
        try:
            if not self.path.exists():
                return None
            reason = self.path.read_text(encoding="utf-8").strip()
        except OSError as error:
            # An unreadable pause file is still a pause. Failing open here would
            # defeat the point of the gate at exactly the moment it is needed.
            return f"pause file {self.path} could not be read: {error}"
        return reason or f"pause file {self.path} exists"
