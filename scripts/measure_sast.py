"""Time SAST alone against a previous cycle, so the two runs compare directly.

The measurement reuses the baseline cycle's artifact store and its recorded manifests
and runs the analyzer over the already-extracted trees. Nothing is installed,
imported, built or executed: ``adopt_extracted_artifact`` only re-verifies what is on
disk, which is the same entry point the cycle runner uses.

This lives in ``scripts/`` rather than beside its output on purpose: a tool kept outside
the repository is rewritten every time, and a rewrite repeats the same mistakes.

The timings this produces are the dedicated-measurement axis: SAST alone, with nothing
else on the machine. They are not comparable with the per-stage timings inside a cycle,
where SAST shares the host with DAST and the model server.

Usage:
  uv run python scripts/measure_sast.py
      --baseline <baseline-case>
      --source <source-case>
      --out data/sast-timing
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_contracts import ArtifactManifest  # noqa: E402
from hyena_pipeline import LocalArtifactStore  # noqa: E402
from hyena_preparer import adopt_extracted_artifact  # noqa: E402
from hyena_sast import analyze as run_sast  # noqa: E402

DATA_ROOT = REPOSITORY_ROOT / "data"


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))
    return ordered[index]


def _summary(label: str, values: list[float]) -> str:
    return (
        f"{label}: total {sum(values):.1f}s  mean {statistics.fmean(values):.3f}s  "
        f"median {statistics.median(values):.3f}s  p90 {_percentile(values, 0.90):.3f}s  "
        f"p99 {_percentile(values, 0.99):.3f}s  max {max(values):.3f}s"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline", required=True, help="case directory under data/ to compare against"
    )
    parser.add_argument(
        "--source", required=True, help="case directory holding the extraction manifest"
    )
    parser.add_argument("--out", required=True, type=Path, help="output directory under data/")
    args = parser.parse_args(argv)
    SOURCE = DATA_ROOT / args.source
    BASELINE_ROOT = DATA_ROOT / args.baseline
    OUT_ROOT = args.out
    records = json.loads((SOURCE / "extraction-manifest.json").read_text(encoding="utf-8"))
    store = LocalArtifactStore(BASELINE_ROOT / "artifact-store")
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    total_sast = 0.0
    started = time.perf_counter()

    with (OUT_ROOT / "run.log").open("w", encoding="utf-8") as log:
        for index, record in enumerate(records, start=1):
            key = record["sample_key"]
            report_path = BASELINE_ROOT / "results" / f"{key}.json"
            if not report_path.exists():
                log.write(f"{key}: no cycle-12 report\n")
                continue
            report = json.loads(report_path.read_text(encoding="utf-8"))
            artifact = ArtifactManifest.model_validate(report["artifact"])

            try:
                prepared = adopt_extracted_artifact(
                    artifact,
                    Path(record["extracted_root"]),
                    store=store,
                    data_root=DATA_ROOT,
                    expected_files=record["inventory"],
                )
                begin = time.perf_counter()
                bundle = run_sast(prepared)
                elapsed = time.perf_counter() - begin
                outcome = bundle.outcome.value
                signal_count = len(bundle.signals)
                total_sast += elapsed
            except Exception as exc:  # the failure is a result, not a crash
                elapsed = 0.0
                outcome = f"error:{type(exc).__name__}"
                signal_count = 0
                log.write(f"{key}: {type(exc).__name__}: {exc}\n")

            old_bundle = report.get("sast_signals") or {}
            old_signals = old_bundle.get("signals") if isinstance(old_bundle, dict) else None
            rows.append(
                {
                    "case": key,
                    "old_sast_seconds": report.get("stage_timings_seconds", {}).get("sast"),
                    "old_signal_count": len(old_signals) if isinstance(old_signals, list) else None,
                    "ecosystem": record["ecosystem"],
                    "size_bytes": sum(record.get("inventory", {}).values()),
                    "new_sast_seconds": elapsed,
                    "new_signal_count": signal_count,
                    "outcome": outcome,
                }
            )
            if index % 50 == 0:
                log.write(
                    f"{index}/{len(records)}  new_sast_total={total_sast:.1f}s  "
                    f"wall={time.perf_counter() - started:.0f}s\n"
                )
                log.flush()

        (OUT_ROOT / "records.json").write_text(
            json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        log.write(
            f"wrote records.json ({len(rows)} records) in {time.perf_counter() - started:.0f}s\n"
        )

    ok = [row for row in rows if not row["outcome"].startswith("error")]
    print(f"cases {len(rows)}  measured {len(ok)}  errors {len(rows) - len(ok)}")
    print(_summary("new", [row["new_sast_seconds"] for row in ok]))
    old = [row["old_sast_seconds"] for row in ok if row["old_sast_seconds"] is not None]
    if old:
        print(_summary("baseline", old))
    print(
        f"signals: new {sum(row['new_signal_count'] for row in ok)}  "
        f"baseline {sum(row['old_signal_count'] or 0 for row in ok)}"
    )
    print(f"zero-signal cases: {sum(1 for row in ok if row['new_signal_count'] == 0)}")
    for eco in ("npm", "pypi"):
        subset = [row for row in ok if row["ecosystem"] == eco]
        if not subset:
            continue
        new_total = sum(row["new_sast_seconds"] for row in subset)
        old_total = sum(row["old_sast_seconds"] or 0.0 for row in subset)
        ratio = f"{new_total / old_total:.2f}x" if old_total else "n/a"
        print(
            f"{eco}: {len(subset)} cases  new {new_total:.1f}s  baseline {old_total:.1f}s  {ratio}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
