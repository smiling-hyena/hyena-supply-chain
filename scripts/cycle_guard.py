"""Stop a measurement cycle when a machine it depends on goes away, instead of recording it.

A cycle takes hours. The analysis VM can be replaced, its tunnel can drop, and the
model server can fail. Without this guard the runner would carry on through any of these:
every remaining sample got a DAST failure or a model error, a line in
``run-index.jsonl``, and often a report. A resumed run then skipped all of them as done,
so an outage turned silently into a cycle with a hole in its tail, repairable only by
hand.

A failure alone cannot tell an outage from a sample that fails on its own: the analyzer
turns an unreachable VM into the same ``FAILED`` outcome a broken package gets, and a
model can fail to produce a verdict for one input. Both happen in a row now and then. So
a run of failures is only a question, and the guard asks the machine. If it answers,
the failures were the samples' own and are recorded as usual. If not, the cycle stops,
and nothing from the first failure of the run onwards is recorded, so resuming retries
it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from hyena_contracts import StageOutcome

# Five in a row: long enough that a few genuinely failing samples in sequence rarely
# trigger a check, short enough that an outage costs a few samples, not hours.
FAILURE_STREAK_LIMIT = 5

# Docker answering, and the encrypted quarantine volume open. The second is what the
# attestation claims and what a recreated or rebooted machine has lost: its key is never
# stored, so only provisioning reopens it.
VM_PROBE_SCRIPT = "docker info >/dev/null 2>&1 && test -e /dev/mapper/hyena-quarantine"

# What the model client raises (LocalLlmError and its subclasses), as the runner records
# it: "<type name>: <message>".
MODEL_ERROR_PREFIX = "LocalLlm"

# DAST outcomes that say the VM ran the package. Skipped or blocked samples never reached
# it and say nothing about whether it is still there.
_REACHED_VM = frozenset({StageOutcome.SUCCEEDED, StageOutcome.PARTIAL})

Indexed = tuple[int, dict[str, Any]]


class Outage(RuntimeError):
    """A machine the cycle depends on stopped answering partway through."""


class DastOutage(Outage):
    """The analysis VM is gone, or is no longer the machine that was attested."""


class ModelOutage(Outage):
    """The model server stopped answering."""


def dast_failed(outcome: StageOutcome) -> bool | None:
    """True for a failure, False when the VM ran the package, None when it says nothing."""

    if outcome is StageOutcome.FAILED:
        return True
    return False if outcome in _REACHED_VM else None


def model_failed(error: str | None) -> bool | None:
    """True when the model could not give a verdict, False when it gave one, None when the
    sample failed before it was asked (preparation, SAST) or after (reporting)."""

    if not error:
        return False
    return True if error.startswith(MODEL_ERROR_PREFIX) else None


@dataclass
class OutageGuard:
    """Holds index entries back while one dependency is failing, and decides what they were.

    Samples are identified by their position in the input, because the runner finishes
    them in that order but writes each one a sample later than its DAST ran: an entry
    from before the failures must not be held with them.

    ``probe`` returns ``None`` when the machine is fine, or a sentence saying what is
    wrong. After it trips the guard only holds: what is still in flight is not recorded.
    """

    what: str
    probe: Callable[[], str | None]
    outage: type[Outage]
    limit: int = FAILURE_STREAK_LIMIT
    streak: list[str] = field(default_factory=list)
    streak_start: int | None = None
    held: list[Indexed] = field(default_factory=list)
    tripped: bool = False

    def observe(self, position: int, sample_key: str, failed: bool | None) -> list[Indexed]:
        """Record whether one sample's dependency failed, in input order.

        Returns held entries that are now safe to write. Raises the guard's ``outage``
        when the machine does not pass the check after ``limit`` failures in a row.
        """

        if self.tripped:
            return []
        if failed is True:
            if self.streak_start is None:
                self.streak_start = position
            self.streak.append(sample_key)
            if len(self.streak) < self.limit:
                return []
            return self._ask()
        if failed is False:
            return self._release()
        return []

    def admit(self, position: int, entry: dict[str, Any]) -> list[Indexed]:
        """An entry finished. Written now, or held if it is part of an open run of
        failures or came after its start."""

        if self.streak_start is not None and position >= self.streak_start:
            self.held.append((position, entry))
            return []
        return [(position, entry)]

    def finish(self) -> list[Indexed]:
        """The input ran out. Failures still open are settled the same way."""

        if self.tripped:
            return []
        return self._ask() if self.streak else self._release()

    def withheld(self) -> list[Indexed]:
        """What was held when the cycle stopped -- to be retried, not recorded."""

        return list(self.held)

    def _ask(self) -> list[Indexed]:
        problem = self.probe()
        if problem is not None:
            self.tripped = True
            raise self.outage(
                f"{self.what} failed {len(self.streak)} times in a row "
                f"({self.streak[0]} .. {self.streak[-1]}) and the check failed: {problem}"
            )
        # The machine is there; these samples failed on their own.
        return self._release()

    def _release(self) -> list[Indexed]:
        self.streak.clear()
        self.streak_start = None
        released, self.held = self.held, []
        return released
