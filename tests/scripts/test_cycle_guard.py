"""The cycle runner must stop on an outage instead of recording it.

Everything here is synthetic: no VM, no package, no model. The runner's own loop is
driven with its stages replaced, so what is tested is the bookkeeping -- which samples
reach ``run-index.jsonl`` and which result files survive -- not any analysis.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from hyena_contracts import StageOutcome
from hyena_llm.local import LocalLlmError

from scripts import cycle_guard
from scripts import run_cycle as runner
from scripts.cycle_guard import DastOutage, ModelOutage, OutageGuard, dast_failed, model_failed


def entry(position: int) -> dict[str, Any]:
    return {"sample_key": f"s{position}"}


def guard(probe, limit: int = 3) -> OutageGuard:
    return OutageGuard("DAST", probe, DastOutage, limit=limit)


def test_failures_the_machine_survives_are_recorded_in_order() -> None:
    probes: list[str] = []
    g = guard(lambda: probes.append("asked") or None)
    written: list[int] = []
    for position in (1, 2, 3):
        written += [p for p, _ in g.observe(position, f"s{position}", True)]
        written += [p for p, _ in g.admit(position, entry(position))]
    assert probes == ["asked"]
    assert written == [1, 2, 3]
    assert g.streak_start is None


def test_an_outage_raises_and_holds_the_whole_failing_run() -> None:
    g = guard(lambda: "ssh: connection refused")
    g.observe(1, "s1", False)
    g.observe(2, "s2", True)
    # Sample 1 finishes downstream after sample 2's DAST: it is not part of the run.
    assert g.admit(1, entry(1)) == [(1, entry(1))]
    g.observe(3, "s3", None)  # skipped samples neither break nor extend the run
    assert g.admit(2, entry(2)) == []
    g.observe(4, "s4", True)
    assert g.admit(3, entry(3)) == []
    with pytest.raises(DastOutage, match="connection refused"):
        g.observe(5, "s5", True)
    assert [p for p, _ in g.withheld()] == [2, 3]
    # Tripped: what is still in flight is held, and nothing asks the machine again.
    assert g.observe(6, "s6", False) == []
    assert g.admit(4, entry(4)) == []
    assert g.finish() == []


def test_a_success_ends_the_run_without_asking() -> None:
    g = guard(lambda: pytest.fail("no probe expected"))
    g.observe(1, "s1", True)
    assert g.admit(1, entry(1)) == []
    assert g.observe(2, "s2", False) == [(1, entry(1))]
    assert g.admit(2, entry(2)) == [(2, entry(2))]


def test_failures_open_at_the_end_are_settled_by_asking() -> None:
    g = guard(lambda: "gone", limit=5)
    g.observe(1, "s1", True)
    g.admit(1, entry(1))
    with pytest.raises(DastOutage):
        g.finish()
    assert g.withheld() == [(1, entry(1))]
    assert guard(lambda: None).finish() == []


def test_what_counts_as_a_failure() -> None:
    assert dast_failed(StageOutcome.FAILED) is True
    assert dast_failed(StageOutcome.PARTIAL) is False
    assert dast_failed(StageOutcome.SKIPPED) is None
    assert model_failed(None) is False
    assert model_failed("LocalLlmError: cannot get a valid response from local LLM") is True
    assert model_failed("LocalLlmTruncatedError: cut off") is True
    # Failed before the model was asked: says nothing about the model server.
    assert model_failed("FileNotFoundError: archive") is None


def test_the_vm_check_is_docker_and_the_attested_quarantine_volume() -> None:
    from scripts import provision_dast_vm

    assert "docker info" in cycle_guard.VM_PROBE_SCRIPT
    # The same volume provisioning opens and its check looks for.
    assert provision_dast_vm.QUARANTINE_MAPPER in cycle_guard.VM_PROBE_SCRIPT


def test_the_model_error_prefix_is_the_client_error_type() -> None:
    assert LocalLlmError.__name__.startswith(cycle_guard.MODEL_ERROR_PREFIX)


# --- the runner loop, with every stage replaced ---------------------------------------


@dataclasses.dataclass(frozen=True)
class _Profile:
    approved_run_count: int = 0
    max_runs: int = 0


def _drive(
    monkeypatch,
    tmp_path: Path,
    *,
    dast: dict[int, StageOutcome] | None = None,
    model_down: set[int] | None = None,
    vm_probe=lambda: pytest.fail("no VM check expected"),
    model_probe=lambda: pytest.fail("no model check expected"),
) -> Path:
    case = runner.CaseSpec(
        cycle_id="guard-test",
        case_dir="guard-case",
        source_dir="guard-source",
        origin="synthetic",
        distribution_prefix="",
    )
    source = tmp_path / "guard-source"
    source.mkdir(exist_ok=True)
    records = []
    for position in range(1, 13):
        archive = source / f"s{position}.tgz"
        archive.write_bytes(b"synthetic")
        records.append(
            {
                "sample_key": f"s{position}",
                "ecosystem": "npm",
                "category": "synthetic",
                "package": f"pkg{position}",
                "version": "1.0.0",
                "local_path": archive.name,
                "extracted_root": str(source),
                "inventory": [],
            }
        )
    (source / "extraction-manifest.json").write_text(json.dumps(records), encoding="utf-8")

    def position_of(value: dict[str, Any]) -> int:
        return int(value["sample"].removeprefix("s"))

    def fake_dast(value, config, executor):
        return SimpleNamespace(
            producer=SimpleNamespace(name="hyena-dast-npm"),
            outcome=(dast or {}).get(position_of(value), StageOutcome.SUCCEEDED),
        )

    verdict = SimpleNamespace(label=SimpleNamespace(value="malicious"), probability_score=None)

    def fake_decide(llm_input):
        if position_of(llm_input["dast_signals"]) in (model_down or set()):
            raise LocalLlmError("cannot get a valid response from local LLM: refused")
        return verdict

    class _Report:
        def model_copy(self, update):
            return self

    class _Plane:
        """Hands back a throwaway config; the fake DAST stage ignores it anyway."""

        runs_spent = 0

        def for_ecosystem(self, ecosystem):
            return {"ecosystem": ecosystem}, None

        def note_outcome(self, producer_name, outcome):
            return None

    monkeypatch.setattr(runner, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(runner, "_probe_vm", vm_probe)
    monkeypatch.setattr(runner, "_probe_model", model_probe)
    monkeypatch.setattr(runner, "_PROFILE", {"multipass-npm": _Profile()})
    monkeypatch.setattr(
        runner, "LocalArtifactStore", lambda root: SimpleNamespace(store_stream=lambda **kw: None)
    )
    monkeypatch.setattr(runner, "MultipassNpmExecutor", lambda: None)
    monkeypatch.setattr(runner, "MultipassPypiExecutor", lambda: None)
    monkeypatch.setattr(runner, "run_sast", lambda prepared: None)
    # The plane is what the runner now asks for a config and an executor. Standing in
    # for it keeps this test about the outage guard: a real one would validate the
    # runtime root and the work root, neither of which exists under tmp_path.
    monkeypatch.setattr(runner, "DastPlane", lambda **kw: _Plane())
    monkeypatch.setattr(
        runner,
        "DastInput",
        lambda prepared_artifact, sast_signals: {
            "sample": prepared_artifact["filename"].removesuffix(".tgz")
        },
    )
    monkeypatch.setattr(runner, "run_dast", fake_dast)
    # The DAST input stands in for the bundle, so the model double knows which sample.
    monkeypatch.setattr(
        runner, "LlmInput", lambda artifact, sast_signals, dast_signals: {"dast_signals": artifact}
    )
    monkeypatch.setattr(
        runner, "ArtifactManifest", lambda **kw: {"sample": kw["filename"].removesuffix(".tgz")}
    )
    monkeypatch.setattr(
        runner,
        "adopt_extracted_artifact",
        lambda artifact, *a, **kw: {"filename": artifact["sample"] + ".tgz"},
    )
    monkeypatch.setattr(runner, "decide_raw", fake_decide)
    monkeypatch.setattr(
        runner, "apply_verified_adjudication_with_records", lambda llm_input, raw: (raw, [])
    )
    monkeypatch.setattr(runner, "build_report", lambda *a, **kw: _Report())
    monkeypatch.setattr(runner, "dump_model", lambda path, report: path.write_text("{}"))

    runner.main(case)
    return tmp_path / "guard-case"


def _indexed(case_root: Path) -> list[str]:
    lines = (case_root / "logs" / "run-index.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line)["sample_key"] for line in lines if line.strip()]


def _results(case_root: Path) -> list[str]:
    return sorted(
        (p.stem for p in (case_root / "results").glob("*.json")), key=lambda k: int(k[1:])
    )


ALL = [f"s{n}" for n in range(1, 13)]


def test_a_vm_outage_stops_the_cycle_and_a_resume_redoes_the_failing_run(
    monkeypatch, tmp_path: Path
) -> None:
    failing = {position: StageOutcome.FAILED for position in range(4, 13)}
    with pytest.raises(DastOutage):
        _drive(monkeypatch, tmp_path, dast=failing, vm_probe=lambda: "ssh: connection refused")
    case_root = tmp_path / "guard-case"
    # Recorded: only what ran before the VM went away; the failing run left no reports.
    assert _indexed(case_root) == ["s1", "s2", "s3"]
    assert _results(case_root) == ["s1", "s2", "s3"]

    # The VM is back: the resume redoes s4 onwards instead of skipping them as done.
    _drive(monkeypatch, tmp_path)
    assert _indexed(case_root) == ALL


def test_a_model_outage_stops_the_cycle_the_same_way(monkeypatch, tmp_path: Path) -> None:
    with pytest.raises(ModelOutage):
        _drive(
            monkeypatch,
            tmp_path,
            model_down=set(range(6, 13)),
            model_probe=lambda: "URLError: connection refused",
        )
    case_root = tmp_path / "guard-case"
    assert _indexed(case_root) == ["s1", "s2", "s3", "s4", "s5"]

    _drive(monkeypatch, tmp_path)
    assert _indexed(case_root) == ALL
    assert _results(case_root) == ALL


def test_failures_the_machines_survive_are_recorded_like_any_other(
    monkeypatch, tmp_path: Path
) -> None:
    failing = {position: StageOutcome.FAILED for position in range(4, 11)}
    case_root = _drive(
        monkeypatch,
        tmp_path,
        dast=failing,
        model_down={2, 3, 4, 5, 6, 7},
        vm_probe=lambda: None,
        model_probe=lambda: None,
    )
    entries = [
        json.loads(line)
        for line in (case_root / "logs" / "run-index.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert sorted(e["sample_key"] for e in entries) == sorted(ALL)
    assert sum(1 for e in entries if e["error"]) == 6
