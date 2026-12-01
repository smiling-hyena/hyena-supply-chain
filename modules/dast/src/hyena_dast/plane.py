"""One DAST plane, shared by the cycle runner and the analysis daemon.

The runner knows each sample's ecosystem before it starts a stage, so it could pick an
executor and a safety profile inline. A daemon cannot: it takes whatever the queue hands
it, and npm and PyPI need different executors, different approved-executor sets and
differently scoped evidence (npm mounts the sample tree read-only, PyPI copies it into a
writable per-run workspace). Putting the choice here is what lets the two callers share
it -- the alternative was the daemon growing its own copy, which is how the worker ended
up with no DAST at all while the runner had a working one.

The run budget lives here too. ``DastSafetyProfile`` refuses a run once
``approved_run_count`` reaches ``max_runs``, so something has to count the runs that
actually happened. In a cycle that number is the case's sample count. A 24-hour worker
has no such number, so the operator states one and the plane stops handing out
configurations when it is used up: an exhausted budget is a person's decision to renew,
not a limit to raise silently.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from hyena_contracts import Ecosystem, StageOutcome
from hyena_pipeline import ArtifactStore

from hyena_dast.analyzer import DastExecutor, DastRuntimeConfig
from hyena_dast.multipass_executor import MultipassNpmExecutor
from hyena_dast.multipass_pypi_executor import MultipassPypiExecutor
from hyena_dast.safety import DastSafetyProfile

# The executor names the safety profile is built for. They still carry "multipass"
# because the profile evidence is recorded under those names and renaming them would
# orphan every attestation and pre-flight report written so far; the transport itself is
# chosen by HYENA_DAST_TRANSPORT and may well be ssh.
NPM_EXECUTOR_NAME = "multipass-npm"
PYPI_EXECUTOR_NAME = "multipass-pypi"

DEFAULT_TIMEOUT_SECONDS = 180

# Producer names a real execution carries, whichever executor drove it. The
# ``multipass-*`` names only appear on early UNSUPPORTED returns that never touched the
# VM, so counting those against the budget would spend it on runs that did not happen.
_REAL_PRODUCERS = frozenset({"hyena-dast-npm", "hyena-dast-pypi"})
_SPENDING_OUTCOMES = frozenset({StageOutcome.SUCCEEDED, StageOutcome.PARTIAL, StageOutcome.FAILED})


class RunBudgetExhausted(RuntimeError):
    """The approved number of sandbox runs is used up. A person renews it."""


@dataclass(slots=True)
class _Runs:
    """Mutable count kept outside the frozen plane."""

    count: int = 0


@dataclass(frozen=True, slots=True)
class DastPlane:
    """Everything needed to run one package under analysis, per ecosystem."""

    runtime_root: Path
    work_root: Path
    profiles: Mapping[str, DastSafetyProfile]
    max_runs: int
    artifact_store: ArtifactStore | None = None
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    npm_executor: DastExecutor = field(default_factory=MultipassNpmExecutor)
    pypi_executor: DastExecutor = field(default_factory=MultipassPypiExecutor)
    _runs: _Runs = field(default_factory=_Runs)

    @property
    def runs_spent(self) -> int:
        return self._runs.count

    @property
    def runs_left(self) -> int:
        return max(0, self.max_runs - self._runs.count)

    def for_ecosystem(self, ecosystem: Ecosystem) -> tuple[DastRuntimeConfig, DastExecutor]:
        """The configuration and executor for this package, with the budget applied.

        Raises rather than returning a configuration the safety check would reject, so
        an exhausted budget reads as "stop" at the call site instead of arriving as a
        stage failure that looks like the package's fault.
        """

        if self.runs_left <= 0:
            raise RunBudgetExhausted(
                f"All {self.max_runs} approved DAST runs have been used. Remaining jobs are "
                f"not executed"
            )
        if ecosystem is Ecosystem.NPM:
            executor_name, executor = NPM_EXECUTOR_NAME, self.npm_executor
        else:
            executor_name, executor = PYPI_EXECUTOR_NAME, self.pypi_executor
        profile = self.profiles.get(executor_name)
        if profile is None:
            raise RunBudgetExhausted(
                f"No safety profile for {executor_name}. This ecosystem is not executed"
            )
        config = DastRuntimeConfig(
            runtime_root=self.runtime_root,
            work_root=self.work_root,
            execution_enabled=True,
            approved_executors=frozenset({executor_name}),
            safety_profile=dataclasses.replace(
                profile, approved_run_count=self._runs.count, max_runs=self.max_runs
            ),
            artifact_store=self.artifact_store,
            timeout_seconds=self.timeout_seconds,
        )
        return config, executor

    def note_outcome(self, producer_name: str, outcome: StageOutcome) -> None:
        """Spend one run of the budget when the sandbox actually ran something."""

        if producer_name in _REAL_PRODUCERS and outcome in _SPENDING_OUTCOMES:
            self._runs.count += 1
