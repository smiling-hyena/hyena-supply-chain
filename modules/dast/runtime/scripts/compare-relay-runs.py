#!/usr/bin/env python3
"""Compare the same npm package versions before and after enabling the relay.

Each input directory contains extractor summary.json files. Duplicate package
specs within a cohort are rejected so retries cannot silently change the rate.
This reads saved reports only; it does not claim that a local offline run tested
the registry relay.
"""

import argparse
import json
from pathlib import Path


def load_cohort(root: Path) -> dict[str, dict]:
    reports = {}
    for path in sorted(root.rglob("summary.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        package = report.get("package")
        if not isinstance(package, str):
            continue
        name, separator, version = package.rpartition("@")
        if not separator or not name or not version:
            continue
        if package in reports:
            raise ValueError(f"duplicate package {package}: {reports[package][0]} and {path}")
        reports[package] = (path, report)
    return {package: report for package, (_, report) in reports.items()}


def installation_failed(report: dict) -> bool:
    return report.get("install_succeeded") is not True


def probe_gap(report: dict) -> bool:
    return bool(report.get("require_probe_gaps"))


def compare(before: dict[str, dict], after: dict[str, dict]) -> dict:
    packages = sorted(before.keys() & after.keys())
    if not packages:
        raise ValueError("no identical package/version specs in both cohorts")
    keys = sorted({key for package in packages for cohort in (before, after)
                   for key in (cohort[package].get("counts") or {})})
    def measures(cohort: dict[str, dict]) -> dict:
        counts = {key: sum(int((cohort[package].get("counts") or {}).get(key) or 0)
                           for package in packages) for key in keys}
        occurrences = {key: sum(int((cohort[package].get("counts") or {}).get(key) or 0) > 0
                                for package in packages) for key in keys}
        trigger_counts: dict[str, dict[str, int]] = {}
        for package in packages:
            for behavior, triggers in (cohort[package].get("behavior_triggers") or {}).items():
                for trigger, count in triggers.items():
                    behavior_counts = trigger_counts.setdefault(behavior, {})
                    behavior_counts[trigger] = behavior_counts.get(trigger, 0) + int(count)
        return {
            "install_failed": sum(installation_failed(cohort[package]) for package in packages),
            "probe_gap": sum(probe_gap(cohort[package]) for package in packages),
            "behavior_counts": counts,
            "signal_occurrence_rates": {key: round(occurrences[key] / len(packages), 4) for key in keys},
            "behavior_trigger_counts": trigger_counts,
            "executed_stages": {package: [stage.get("stage", stage.get("name")) for stage in cohort[package].get("stages") or []
                                         if isinstance(stage, dict)] for package in packages},
            "severity_policy_by_package": {package: cohort[package]["severity_policy"] for package in packages
                                           if "severity_policy" in cohort[package]},
        }
    return {"matched_packages": len(packages), "packages": packages,
            "before": measures(before), "after": measures(after)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(compare(load_cohort(args.before), load_cohort(args.after)), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
