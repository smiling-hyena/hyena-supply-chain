#!/usr/bin/env python3
"""Measurement cycle: re-run the real Preparer->SAST->DAST->LLM->Reporter
pipeline (Collector excluded) over the same fixed inputs used by earlier cycles,
so that later changes can be measured instead of estimated.

Two cases share this script and differ only in which fixed input set they read:

* ``malicious`` -- public malicious-package samples extracted once
  into a fixed set. Measures detection behavior, not false-positive rate.
* ``benign`` -- the public-registry control set collected as benign-control-v1.
  Measures false-positive rate on real, non-malicious packages.

Both reuse their earlier extraction and archives verbatim; identical input is what makes
the cycles comparable at all.

Features of this cycle's design:

* npm lifecycle soft cap -- a package whose install lifecycle never returns is
  collected as PARTIAL instead of being hard-killed with its evidence discarded.
* ``connect_bypass``/``connect_attempt`` events -- connect() destinations reach
  events.jsonl, so a hardcoded-IP phone-home is visible to the adjudicator.
* ``hyena-verdict-consistency-v6`` -- the observed-behavior rules plus the
  recalibrated low-probability benign threshold.
* ``typosquat-name`` SAST signal on both ecosystems.
* LLM/DAST overlap -- see below.

Overlap: running every stage strictly one after another leaves DAST (VM-bound) and
LLM (host/network-bound) idle in turn. Here the LLM half of sample N
runs on one worker thread while sample N+1's DAST occupies the analysis VM. The local
llama.cpp server runs with ``--parallel 1``, so exactly one worker is used: the saving
comes from overlapping the LLM with DAST, not from concurrent model calls, and request
order stays FIFO so the server's prompt cache behaves as it does without overlap. Per-stage
timings therefore still record each stage's own duration; only the run's wall clock
shrinks. ``elapsed_seconds`` stays each sample's own work time (upstream + downstream).

DAST policy: no artificial cap below what SAST actually
flags -- max_runs is set to the total sample count, an upper bound the eligible subset
can never exceed, rather than pre-counting eligibility in a separate pass.

Resumable: reruns skip sample keys already recorded in run-index.jsonl. Because of that,
nothing may be recorded that an outage produced: after five DAST failures or five model
errors in a row the runner checks the VM or the model server, and if it is gone it stops
without recording the failing run (``scripts/cycle_guard.py``), exit code 3.

Usage: run_cycle.py [--case malicious|benign]
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_contracts import (  # noqa: E402
    ArtifactManifest,
    ArtifactStatus,
    DastInput,
    Ecosystem,
    LlmInput,
    PackageRef,
)
from hyena_contracts.io import dump_model  # noqa: E402
from hyena_dast import (  # noqa: E402
    DastSafetyProfile,
    MultipassNpmExecutor,
    MultipassPypiExecutor,
)
from hyena_dast import analyze as run_dast  # noqa: E402
from hyena_dast.plane import (  # noqa: E402
    NPM_EXECUTOR_NAME,
    PYPI_EXECUTOR_NAME,
    DastPlane,
)
from hyena_dast.vm_transport import transport_from_env  # noqa: E402
from hyena_llm import (  # noqa: E402
    LocalLlmConfig,
    apply_verified_adjudication_with_records,
    decide_raw,
)
from hyena_pipeline import LocalArtifactStore  # noqa: E402
from hyena_preparer import adopt_extracted_artifact  # noqa: E402
from hyena_reporter import build_report  # noqa: E402
from hyena_sast import analyze as run_sast  # noqa: E402

from scripts.cycle_guard import (  # noqa: E402
    VM_PROBE_SCRIPT,
    DastOutage,
    Indexed,
    ModelOutage,
    Outage,
    OutageGuard,
    dast_failed,
    model_failed,
)
from scripts.cycle_preconditions import (  # noqa: E402
    PreconditionError,
    build_profile,
    gather,
    require_collected_artifact_attestation,
    require_environment,
    run_preflight,
)

DATA_ROOT = REPOSITORY_ROOT / "data"


@dataclasses.dataclass(frozen=True)
class CaseSpec:
    cycle_id: str
    case_dir: str
    source_dir: str
    origin: str
    distribution_prefix: str


CASES = {
    "malicious": CaseSpec(
        cycle_id="run-set-1",
        case_dir="run-set-1",
        source_dir="run-set-1-source",
        origin="datadog-malicious-software-packages-dataset",
        distribution_prefix="datadog-",
    ),
    # The larger set: same malicious dataset, its own extraction manifest
    # (a superset of the smaller set). Reads and writes its own case directory by default;
    # --case-dir/--cycle-id can still redirect it.
    "malicious-1000": CaseSpec(
        cycle_id="run-set-2",
        case_dir="run-set-2",
        source_dir="run-set-2",
        origin="datadog-malicious-software-packages-dataset",
        distribution_prefix="datadog-",
    ),
    "benign": CaseSpec(
        cycle_id="benign-control-v3",
        case_dir="benign-control-v3",
        source_dir="benign-control-v1",
        origin="public-registry-benign-control",
        distribution_prefix="",
    ),
    # The expansion set: packages the original control set declares as
    # dependencies, one layer below the head of the popularity curve it was drawn
    # from. Collected and extracted by scripts/benign_control_set.py into its own
    # case directory, so it runs on its own manifest rather than the original's.
    # Second dependency layer: what the first expansion itself depends on. Used to
    # check a new rule against packages it was not designed on.
    "benign-expansion-2": CaseSpec(
        cycle_id="benign-control-v5",
        case_dir="benign-control-v5",
        source_dir="benign-control-v5",
        origin="public-registry-benign-control",
        distribution_prefix="",
    ),
    "benign-expansion": CaseSpec(
        cycle_id="benign-control-v4",
        case_dir="benign-control-v4",
        source_dir="benign-control-v4",
        origin="public-registry-benign-control",
        distribution_prefix="",
    ),
}

# The safety profile the DAST executors are handed. Built once, from evidence, by
# `_establish_preconditions` before any sample runs -- not written here as a literal.
#
# It used to be a literal: eighteen assertions about the VM set to True and never
# measured, `synthetic_smoke_passed` among them on a runner that ran no smoke. A
# profile like that records a check that did not happen as a check that passed, which
# is the one thing the report rules forbid.
_PROFILE: dict[str, DastSafetyProfile] = {}


def _establish_preconditions(case: CaseSpec, parsed: argparse.Namespace) -> None:
    """Refuse to start until the run's own claims are backed by evidence."""

    require_environment()
    require_collected_artifact_attestation(parsed.attestation)
    vm = os.environ["HYENA_DAST_VM_NAME"]
    preflight_root = DATA_ROOT / case.case_dir / "preflight"

    if parsed.skip_preconditions:
        print(
            "[preflight] --skip-preconditions: starting without evidence. Do not use the "
            "results as measurements."
        )
    else:
        # Both runtimes, because the cycle drives both and a silent channel in
        # either one is a set of results with evidence missing for a machine reason.
        for ecosystem in ("npm", "pypi"):
            run_preflight(
                work_root=preflight_root / ecosystem,
                report_path=preflight_root / f"preflight-{ecosystem}.json",
                vm=vm,
                attestation_path=parsed.attestation,
                ecosystem=ecosystem,
            )

    preconditions = gather(
        attestation_path=parsed.attestation,
        preflight_report_path=preflight_root / "preflight-npm.json",
        accept_unproven=True,
    )
    total = len(
        json.loads(
            (DATA_ROOT / case.source_dir / "extraction-manifest.json").read_text(encoding="utf-8")
        )
    )
    for executor_name in (NPM_EXECUTOR_NAME, PYPI_EXECUTOR_NAME):
        _PROFILE[executor_name] = build_profile(
            preconditions, executor_name=executor_name, max_runs=total
        )

    evidence_path = DATA_ROOT / case.case_dir / "logs" / "preconditions.json"
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(
        json.dumps(preconditions.as_report(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        f"[preflight] Preconditions verified: {len(preconditions.facts)}, evidence at "
        f"{evidence_path}"
    )


def _media_type(filename: str) -> str:
    lowered = filename.lower()
    if lowered.endswith(".zip"):
        return "application/zip"
    if lowered.endswith((".tgz", ".tar.gz")):
        return "application/gzip"
    return "application/octet-stream"


def _result_name(sample_key: str) -> str:
    # A scoped npm name (@scope/pkg) carries a slash, and the benign collector keeps it
    # verbatim in the sample key. Used directly as a filename it silently writes into a
    # subdirectory, which would hide the report from every ``results/*.json`` sweep.
    return sample_key.replace("/", "_").replace(chr(92), "_") + ".json"


def _probe_vm() -> str | None:
    """Is the analysis VM still there, and still the machine that was attested?"""

    try:
        transport = transport_from_env(os.environ.get("HYENA_DAST_VM_NAME", ""))
        result = transport.exec(VM_PROBE_SCRIPT, timeout=60)
    except Exception as exc:  # a dead tunnel can surface as anything from ssh
        return f"{type(exc).__name__}: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-300:]
        # 255 is ssh itself (tunnel, host, key); anything else is docker or the volume.
        cause = "ssh" if result.returncode == 255 else "docker or the quarantine volume"
        return f"exit {result.returncode} ({cause}): {detail}"
    return None


def _probe_model() -> str | None:
    """Does the model server still answer? Asks for its model list, which costs nothing."""

    config = LocalLlmConfig.from_env()
    if config is None:
        return "HYENA_LLM_BASE_URL is not set"
    headers = {"Authorization": f"Bearer {config.api_key}"} if config.api_key else {}
    request = urllib.request.Request(config.normalized_base_url + "/v1/models", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read(1)
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code} from {config.normalized_base_url}/v1/models"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def main(case: CaseSpec) -> int:
    case_root = DATA_ROOT / case.case_dir
    source_case_root = DATA_ROOT / case.source_dir
    results_root = case_root / "results"
    dast_work_root = case_root / "dast-work"
    artifact_store_root = case_root / "artifact-store"
    index_path = case_root / "logs" / "run-index.jsonl"
    heartbeat_path = case_root / "logs" / "heartbeat.json"
    termination_path = case_root / "logs" / "termination.json"

    results_root.mkdir(parents=True, exist_ok=True)
    dast_work_root.mkdir(parents=True, exist_ok=True)
    index_path.parent.mkdir(parents=True, exist_ok=True)

    records = json.loads(
        (source_case_root / "extraction-manifest.json").read_text(encoding="utf-8")
    )
    total = len(records)
    max_dast_runs = total  # never caps below whatever SAST flags -- see module docstring

    limit = os.getenv("HYENA_CYCLE_LIMIT")
    if limit:
        records = records[: int(limit)]
        total = len(records)

    store = LocalArtifactStore(artifact_store_root)
    # The same plane the analysis daemon builds. It owns the per-ecosystem executor and
    # profile choice and the approved-run budget, so the two callers cannot drift into
    # running packages under different controls.
    plane = DastPlane(
        runtime_root=REPOSITORY_ROOT / "modules" / "dast" / "runtime",
        work_root=dast_work_root,
        profiles=_PROFILE,
        max_runs=max_dast_runs,
        artifact_store=store,
        timeout_seconds=180,
        npm_executor=MultipassNpmExecutor(),
        pypi_executor=MultipassPypiExecutor(),
    )

    resume_done: set[str] = set()
    if index_path.exists():
        for line in index_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                resume_done.add(json.loads(line)["sample_key"])

    # A stale reason from an earlier run is worse than none: clear it before starting.
    termination_path.unlink(missing_ok=True)
    wall_start = time.perf_counter()

    def downstream(
        record: dict[str, Any],
        llm_input: LlmInput,
        timings: dict[str, float],
        upstream_elapsed: float,
        dast_outcome: str,
    ) -> dict[str, Any]:
        """Model call, adjudication and report for one sample, on a worker thread.

        Shares nothing with the next sample's upstream, which is what makes running it
        alongside the next DAST run safe.
        """

        started = time.perf_counter()
        error: str | None = None
        try:
            t0 = time.perf_counter()
            raw = decide_raw(llm_input)
            timings["llm"] = time.perf_counter() - t0

            t0 = time.perf_counter()
            final, adjudication_records = apply_verified_adjudication_with_records(llm_input, raw)
            timings["adjudication"] = time.perf_counter() - t0

            t0 = time.perf_counter()
            report = build_report(
                llm_input,
                raw,
                final,
                stage_timings_seconds=timings,
                adjudication_records=adjudication_records,
            )
            timings["reporter"] = time.perf_counter() - t0

            report = report.model_copy(
                update={
                    "stage_timings_seconds": timings.copy(),
                    "total_processing_seconds": sum(timings.values()),
                }
            )
            dump_model(results_root / _result_name(record["sample_key"]), report)
            raw_label = raw.label.value
            final_label = final.label.value
            probability_score = raw.probability_score
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            raw_label = "ERROR"
            final_label = "ERROR"
            probability_score = None
        downstream_elapsed = time.perf_counter() - started
        return {
            "sample_key": record["sample_key"],
            "ecosystem": record["ecosystem"],
            "category": record["category"],
            "package": record["package"],
            "elapsed_seconds": upstream_elapsed + downstream_elapsed,
            "upstream_seconds": upstream_elapsed,
            "downstream_seconds": downstream_elapsed,
            "raw_label": raw_label,
            "final_label": final_label,
            "dast_outcome": dast_outcome,
            "probability_score": probability_score,
            "error": error,
        }

    with (
        index_path.open("a", encoding="utf-8") as index_handle,
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="hyena-llm") as pool,
    ):
        pending: deque[tuple[int, Future[dict[str, Any]]]] = deque()

        dast_guard = OutageGuard("DAST", _probe_vm, DastOutage)
        model_guard = OutageGuard("the model", _probe_model, ModelOutage)
        outage: Outage | None = None

        def offer(items: list[Indexed]) -> None:
            # Cleared by the DAST guard; the model guard may still hold them.
            for position, entry in items:
                for item in model_guard.admit(position, entry):
                    write_entry(*item)

        def drain_one() -> None:
            nonlocal outage
            position, future = pending.popleft()
            entry = future.result()
            try:
                failed = model_failed(entry["error"])
                for item in model_guard.observe(position, entry["sample_key"], failed):
                    write_entry(*item)
            except ModelOutage as exc:
                outage = outage or exc
            offer(dast_guard.admit(position, entry))
            if any(held is entry for _, held in (*dast_guard.held, *model_guard.held)):
                print(
                    f"{position}/{total} {entry['sample_key']} HELD(failure run open)",
                    flush=True,
                )

        def write_entry(position: int, entry: dict[str, Any]) -> None:
            index_handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            index_handle.flush()
            heartbeat_path.write_text(
                json.dumps(
                    {
                        "position": position,
                        "total": total,
                        "sample_key": entry["sample_key"],
                        "dast_runs_used": plane.runs_spent,
                        "wall_clock_seconds": time.perf_counter() - wall_start,
                    }
                ),
                encoding="utf-8",
            )
            status = entry["error"] or (
                f"raw={entry['raw_label']} final={entry['final_label']} "
                f"dast={entry['dast_outcome']} p={entry['probability_score']}"
            )
            print(
                f"{position}/{total} {entry['sample_key']} {status} "
                f"(dast_runs_used={plane.runs_spent}/{max_dast_runs}) "
                f"({entry['elapsed_seconds']:.2f}s)",
                flush=True,
            )

        for position, record in enumerate(records, start=1):
            sample_key = record["sample_key"]
            if sample_key in resume_done:
                print(f"{position}/{total} {sample_key} SKIP(already-done)", flush=True)
                continue

            started = time.perf_counter()
            released: list[Indexed] = []
            try:
                ecosystem = Ecosystem(record["ecosystem"])
                artifact_id = uuid5(NAMESPACE_URL, f"hyena:{case.cycle_id}:artifact:{sample_key}")
                source_event_id = str(
                    uuid5(NAMESPACE_URL, f"hyena:{case.cycle_id}:source-event:{sample_key}")
                )
                archive_path = source_case_root / record["local_path"]
                extracted_root = Path(record["extracted_root"])
                package = PackageRef(
                    ecosystem=ecosystem, name=record["package"], version=record["version"]
                )

                archive_bytes = archive_path.read_bytes()
                reference = store.store_stream(
                    analysis_id=artifact_id,
                    package=package,
                    filename=archive_path.name,
                    media_type=_media_type(archive_path.name),
                    chunks=[archive_bytes],
                    source_metadata={"origin": case.origin, "category": record["category"]},
                )
                artifact = ArtifactManifest(
                    artifact_id=artifact_id,
                    source_event_id=source_event_id,
                    package=package,
                    filename=archive_path.name,
                    distribution_type=f"{case.distribution_prefix}{record['category']}",
                    download_url=f"urn:hyena:offline-artifact:{artifact_id}",
                    size_bytes=len(archive_bytes),
                    sha256=hashlib.sha256(archive_bytes).hexdigest(),
                    artifact_reference=reference,
                    status=ArtifactStatus.AVAILABLE,
                    metadata={"preparation_mode": "adopted_verified_extraction"},
                )

                timings: dict[str, float] = {}

                t0 = time.perf_counter()
                prepared = adopt_extracted_artifact(
                    artifact,
                    extracted_root,
                    store=store,
                    data_root=DATA_ROOT,
                    expected_files=record["inventory"],
                )
                timings["prepare"] = time.perf_counter() - t0

                t0 = time.perf_counter()
                sast = run_sast(prepared)
                timings["sast"] = time.perf_counter() - t0

                dast_config, executor = plane.for_ecosystem(ecosystem)
                t0 = time.perf_counter()
                dast = run_dast(
                    DastInput(prepared_artifact=prepared, sast_signals=sast),
                    dast_config,
                    executor=executor,
                )
                timings["dast"] = time.perf_counter() - t0
                # Real npm_adapter/pypi_adapter executions carry the shared producer names
                # ("hyena-dast-npm"/"hyena-dast-pypi") regardless of which executor ran them;
                # the multipass-* producer names only appear on early UNSUPPORTED returns
                # that never actually touched the VM.
                plane.note_outcome(dast.producer.name, dast.outcome)
                # Raises before this sample goes downstream if the VM is gone.
                released = dast_guard.observe(position, sample_key, dast_failed(dast.outcome))

                llm_input = LlmInput(artifact=artifact, sast_signals=sast, dast_signals=dast)
                upstream_elapsed = time.perf_counter() - started
                future = pool.submit(
                    downstream, record, llm_input, timings, upstream_elapsed, dast.outcome.value
                )
            except DastOutage as exc:
                outage = exc
                break
            except Exception as exc:
                failed = Future()
                failed.set_result(
                    {
                        "sample_key": sample_key,
                        "ecosystem": record["ecosystem"],
                        "category": record["category"],
                        "package": record["package"],
                        "elapsed_seconds": time.perf_counter() - started,
                        "upstream_seconds": time.perf_counter() - started,
                        "downstream_seconds": 0.0,
                        "raw_label": "ERROR",
                        "final_label": "ERROR",
                        "dast_outcome": "ERROR",
                        "probability_score": None,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                future = failed

            offer(released)
            pending.append((position, future))
            # One in flight while the next sample's DAST runs; results stay in input order.
            while len(pending) >= 2:
                drain_one()
            if outage is not None:
                break

        while pending:
            drain_one()
        if outage is None:
            try:
                offer(dast_guard.finish())
                for item in model_guard.finish():
                    write_entry(*item)
            except Outage as exc:
                outage = exc
        if outage is not None:
            # Anything from the first failure of the run on is held and dropped here,
            # results file included, so a resume redoes it instead of skipping it as done.
            withheld = dast_guard.withheld() + model_guard.withheld()
            for _, entry in withheld:
                (results_root / _result_name(entry["sample_key"])).unlink(missing_ok=True)
            remedy = (
                "re-provision the VM and write a new attestation"
                if isinstance(outage, DastOutage)
                else "bring the model server back (and re-check L2 on a new GPU Pod)"
            )
            print(
                f"STOPPED: {outage}. {len(withheld)} held samples are not recorded; "
                f"{remedy}, then run the same command again to resume.",
                flush=True,
            )
            raise outage

    wall_elapsed = time.perf_counter() - wall_start
    print(
        f"COMPLETE wall_clock_seconds={wall_elapsed:.2f} dast_runs_used={plane.runs_spent}",
        flush=True,
    )
    return 0


def _record_termination(case: CaseSpec, reason: str, detail: str = "") -> None:
    """Leave a reason behind. A run that stops partway with nothing saying why cannot be told from a
    finished one."""

    path = DATA_ROOT / case.case_dir / "logs" / "termination.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"reason": reason, "detail": detail[:2000]}), encoding="utf-8")


def _smoke(case: CaseSpec, count: int) -> None:
    """Put a handful of samples through every stage before the long run starts.

    Seventy seconds of this is what stands between an improvement and losing four
    hours to a failure that shows up at package four hundred. It writes into its own
    directory so the cycle's own results and resume index stay untouched.
    """

    smoke_case = dataclasses.replace(
        case,
        case_dir=f"{case.case_dir}-smoke",
        cycle_id=f"{case.cycle_id}-smoke",
    )
    smoke_root = DATA_ROOT / smoke_case.case_dir
    if smoke_root.exists():
        shutil.rmtree(smoke_root)
    (smoke_root / "logs").mkdir(parents=True, exist_ok=True)
    previous = os.environ.get("HYENA_CYCLE_LIMIT")
    os.environ["HYENA_CYCLE_LIMIT"] = str(count)
    try:
        code = main(smoke_case)
    finally:
        if previous is None:
            os.environ.pop("HYENA_CYCLE_LIMIT", None)
        else:
            os.environ["HYENA_CYCLE_LIMIT"] = previous
    if code != 0:
        raise PreconditionError(
            f"Smoke tests failed: {count} (exit={code}). The main run is not started."
        )

    index = smoke_root / "logs" / "run-index.jsonl"
    entries = [
        json.loads(line) for line in index.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    failed = [entry for entry in entries if entry.get("error")]
    if failed or len(entries) < count:
        raise PreconditionError(
            f"Smoke tests recorded only {len(entries)}/{count} with {len(failed)} errors. The "
            f"main run is not started."
        )
    print(f"[preflight] Smoke tests passed: {len(entries)}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run one measurement case.")
    parser.add_argument("--case", choices=sorted(CASES), default="malicious")
    # A later cycle re-runs the same inputs and must not write into the previous
    # cycle's directory: the runner resumes from run-index.jsonl, so it would skip
    # every sample instead of measuring anything. Overriding the output directory
    # keeps the input side (source_dir) fixed, which is what makes cycles comparable.
    parser.add_argument("--case-dir", default=None, help="output directory under data/")
    parser.add_argument("--cycle-id", default=None, help="namespace for derived ids")
    parser.add_argument(
        "--source-dir",
        default=None,
        help="input directory under data/ holding extraction-manifest.json",
    )
    # No default. The old default named the local VM's attestation, which described a
    # machine that was not the one running the cycle; a new machine needs its own.
    parser.add_argument(
        "--attestation",
        type=Path,
        required=True,
        help="the sandbox VM attestation (dedicated-linux-sandbox-vm) the profile is built from",
    )
    parser.add_argument(
        "--smoke",
        type=int,
        default=3,
        help="samples to put through every stage before the run (0 disables)",
    )
    parser.add_argument(
        "--skip-preconditions",
        action="store_true",
        help=(
            "start without establishing the safety profile from evidence. The run is "
            "marked unproven and must not be reported as a measurement."
        ),
    )
    parsed = parser.parse_args()
    selected = CASES[parsed.case]
    if parsed.case_dir or parsed.cycle_id or parsed.source_dir:
        selected = dataclasses.replace(
            selected,
            case_dir=parsed.case_dir or selected.case_dir,
            cycle_id=parsed.cycle_id or selected.cycle_id,
            source_dir=parsed.source_dir or selected.source_dir,
        )

    try:
        _establish_preconditions(selected, parsed)
        if parsed.smoke:
            _smoke(selected, parsed.smoke)
        code = main(selected)
    except PreconditionError as exc:
        print(f"\nPrecondition failed:\n{exc}", file=sys.stderr)
        _record_termination(selected, "precondition_failed", str(exc))
        raise SystemExit(2) from exc
    except Outage as exc:
        reason = "dast_outage" if isinstance(exc, DastOutage) else "model_outage"
        print(f"\nAborted ({reason}): {exc}", file=sys.stderr)
        _record_termination(selected, reason, str(exc))
        raise SystemExit(3) from exc
    except KeyboardInterrupt:
        _record_termination(selected, "interrupted")
        raise
    except BaseException as exc:
        _record_termination(selected, type(exc).__name__, str(exc))
        raise
    else:
        _record_termination(selected, "completed" if code == 0 else f"exit_{code}")
    raise SystemExit(code)
