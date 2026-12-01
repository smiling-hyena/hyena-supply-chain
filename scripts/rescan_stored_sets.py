"""Re-run SAST over the stored evaluation sets and re-adjudicate with the stored model verdict.

A SAST change moves labels through the signals the adjudication policy reads, and the
stored sets carry the signals of the analyzer that produced them -- so the usual policy
diff (``diff_policy.py``) cannot see it. This re-scans each stored package from the
same extracted tree the cycle used, swaps the new bundle into the report, and runs the
current policy on both the old and the new bundle with the *stored* raw model verdict.

That is a partial measurement and says so: the model saw the old signals. It shows what
the deterministic rules do with the new signals, not what the model would now answer.

Nothing is installed, imported, built or executed: ``adopt_extracted_artifact`` only
re-verifies what is on disk, the same entry point the cycle runner uses.

Usage:
  uv run python scripts/rescan_stored_sets.py --out <out-dir>
  (add --set stored-results-dir=extraction-dir, repeatable, to name other sets)
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import time
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

import importlib.util  # noqa: E402

from hyena_contracts import ArtifactManifest, LlmInput, SignalBundle, Verdict  # noqa: E402
from hyena_llm import semantic as _installed_semantic  # noqa: E402
from hyena_pipeline import LocalArtifactStore  # noqa: E402
from hyena_preparer import adopt_extracted_artifact  # noqa: E402
from hyena_sast import analyze as run_sast  # noqa: E402

# (stored results, extraction manifest the cycle used); --set TARGET=SOURCE replaces them
SETS = (
    ("run-set-2-a", "run-set-2"),
    ("run-set-2-b", "run-set-2"),
    ("benign-control-base", "benign-control-v1"),
    ("benign-control-expansion", "benign-control-v4"),
    ("benign-control-expansion-2", "benign-control-v5"),
)


def _load(path: str | None):
    if not path:
        return _installed_semantic
    spec = importlib.util.spec_from_file_location("semantic_candidate", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["semantic_candidate"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


POLICY = _installed_semantic


def _adjudicate(report: dict, sast: dict) -> tuple[str, list[str]]:
    value = LlmInput(
        artifact=ArtifactManifest.model_validate(report["artifact"]),
        sast_signals=SignalBundle.model_validate(sast),
        dast_signals=SignalBundle.model_validate(report["dast_signals"]),
    )
    verdict = Verdict.model_validate(report["raw_llm_verdict"])
    final, records = POLICY.apply_verified_adjudication_with_records(value, verdict)
    return final.label.value, [record.rule_id for record in records]


def parse_sets(items: list[str]) -> tuple[tuple[str, str], ...]:
    """``--set TARGET=SOURCE`` pairs, or the default sets when none were given."""

    pairs: list[tuple[str, str]] = []
    for item in items:
        target, sep, source = item.partition("=")
        if not sep or not target or not source:
            raise ValueError(f"--set wants TARGET=SOURCE, got {item!r}")
        pairs.append((target, source))
    return tuple(pairs) or SETS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache", type=Path, help="directory of cached re-scanned bundles")
    parser.add_argument("--semantic", help="candidate semantic.py; default is the installed one")
    parser.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="TARGET=SOURCE",
        help="stored results directory and the extraction directory it used; repeatable",
    )
    args = parser.parse_args(argv)
    try:
        sets = parse_sets(args.set)
    except ValueError as exc:
        parser.error(str(exc))
    global POLICY
    POLICY = _load(args.semantic)
    args.out.mkdir(parents=True, exist_ok=True)
    summary: list[str] = []
    for results_name, source_name in sets:
        root = args.data_root / results_name
        records = {
            record["sample_key"]: record
            for record in json.loads(
                (args.data_root / source_name / "extraction-manifest.json").read_text(
                    encoding="utf-8"
                )
            )
        }
        store = LocalArtifactStore(root / "artifact-store")
        before: collections.Counter[str] = collections.Counter()
        after: collections.Counter[str] = collections.Counter()
        changes: list[str] = []
        errors = 0
        sizes_old = sizes_new = 0
        new_types: collections.Counter[str] = collections.Counter()
        old_types: collections.Counter[str] = collections.Counter()
        started = time.perf_counter()
        for path in sorted((root / "results").glob("*.json")):
            report = json.loads(path.read_text(encoding="utf-8"))
            record = records.get(path.stem)
            if record is None:
                errors += 1
                continue
            try:
                cached = (args.cache / results_name / path.name) if args.cache else None
                if cached is not None and cached.exists():
                    new_sast = json.loads(cached.read_text(encoding="utf-8"))
                else:
                    prepared = adopt_extracted_artifact(
                        ArtifactManifest.model_validate(report["artifact"]),
                        Path(record["extracted_root"]),
                        store=store,
                        data_root=args.data_root,
                        expected_files=record["inventory"],
                    )
                    bundle = run_sast(prepared)  # snapshot is a data-less reference by default
                    new_sast = json.loads(bundle.model_dump_json())
                    if cached is not None:
                        cached.parent.mkdir(parents=True, exist_ok=True)
                        cached.write_text(json.dumps(new_sast), encoding="utf-8")
                label_a, rules_a = _adjudicate(report, report["sast_signals"])
                label_b, rules_b = _adjudicate(report, new_sast)
            except Exception as error:  # a failure is a result, not a crash
                errors += 1
                print(f"{results_name} {path.stem}: {type(error).__name__}: {error}", flush=True)
                continue
            before[label_a] += 1
            after[label_b] += 1
            sizes_old += len(json.dumps(report["sast_signals"]))
            sizes_new += len(json.dumps(new_sast))
            old_types.update(s["signal_type"] for s in report["sast_signals"]["signals"])
            new_types.update(s["signal_type"] for s in new_sast["signals"])
            if label_a != label_b:
                pkg = report["artifact"]["package"]
                changes.append(
                    f"  {pkg['name']}@{pkg['version']}: {label_a} [{','.join(rules_a)}]"
                    f" -> {label_b} [{','.join(rules_b)}]"
                )
        count = sum(before.values()) or 1
        block = [
            f"# {results_name}  ({time.perf_counter() - started:.0f}s, errors {errors})",
            f"  old sast {dict(before)}",
            f"  new sast {dict(after)}",
            f"  sast bundle bytes per report: old {sizes_old // count}  new {sizes_new // count}",
            f"  signal types gone: {sorted(set(old_types) - set(new_types))}",
            f"  signal types new:  {sorted(set(new_types) - set(old_types))}",
            *changes,
        ]
        print("\n".join(block), flush=True)
        summary.extend(block)
    (args.out / "rescan.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
