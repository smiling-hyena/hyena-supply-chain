"""Classify why npm DAST runs did not complete, from the raw logs they left behind.

The npm adapter records *that* a run was incomplete (``npm_install_failed_or_unverified``
and friends). That marker is enough to keep the pipeline honest, but not enough to fix
anything: a lifecycle script that crashed on a missing dependency, one that was killed by
the stage timeout, and one that never got to run at all all look the same from outside.

This reads ``<work-root>/logs/<run-id>/`` directly and reports the decisive line for each
run, grouped by cause. It only reads logs -- it never installs, imports, or executes a
collected package.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Ordered: the first pattern that matches a log wins, so the more specific causes
# come before the generic ones.
_CAUSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("missing_runtime_dependency", re.compile(r"Cannot find module '([^']+)'")),
    ("registry_access_attempted", re.compile(r"npm ERR!.*(E404|ENOTFOUND|registry)", re.I)),
    ("network_blocked", re.compile(r"\b(ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|getaddrinfo)\b")),
    ("payload_syntax_error", re.compile(r"\b(SyntaxError|Unexpected token)\b")),
    # Busybox/dash phrase it as "sh: 1: curl: not found", bash as "command not found".
    (
        "missing_shell_tool",
        re.compile(r"(?:sh: \d+: )?([\w./-]+): (?:command )?not found"),
    ),
    ("permission_denied", re.compile(r"\b(EACCES|Permission denied|EPERM)\b")),
    ("out_of_memory", re.compile(r"(JavaScript heap out of memory|Killed)")),
    ("unhandled_exception", re.compile(r"^\s*(Error|TypeError|ReferenceError):", re.M)),
)


@dataclass
class RunDiagnosis:
    run_id: str
    exit_code: str
    cause: str
    detail: str
    probe_error: str | None = None


@dataclass
class Diagnosis:
    runs: list[RunDiagnosis] = field(default_factory=list)

    def cause_counts(self) -> Counter[str]:
        return Counter(run.cause for run in self.runs)

    def detail_counts(self, cause: str) -> Counter[str]:
        return Counter(run.detail for run in self.runs if run.cause == cause)


def _read_text(path: Path, limit: int = 200_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _classify(package_log: str) -> tuple[str, str]:
    if not package_log.strip():
        return "no_output", ""
    for cause, pattern in _CAUSE_PATTERNS:
        match = pattern.search(package_log)
        if match:
            detail = match.group(1) if match.groups() else match.group(0)
            return cause, detail.strip()
    first_line = next((line for line in package_log.splitlines() if line.strip()), "")
    return "unclassified", first_line.strip()[:160]


def diagnose_run(run_dir: Path) -> RunDiagnosis | None:
    """Return one run's diagnosis, or None when the run finished cleanly."""

    exit_code = _read_text(run_dir / "exit-code.txt").strip() or "unknown"
    probe_raw = _read_text(run_dir / "require-probe.json")
    probe_error: str | None = None
    if probe_raw.strip():
        try:
            probe = json.loads(probe_raw)
        except json.JSONDecodeError:
            probe_error = "require_probe_invalid_json"
        else:
            if isinstance(probe, dict) and probe.get("error"):
                probe_error = str(probe["error"])
    else:
        probe_error = "require_probe_missing"

    if exit_code == "0" and probe_error is None:
        return None

    cause, detail = _classify(_read_text(run_dir / "package.log"))
    if exit_code == "0" and cause == "no_output":
        cause = "probe_only_failure"
        detail = probe_error or ""
    return RunDiagnosis(
        run_id=run_dir.name,
        exit_code=exit_code,
        cause=cause,
        detail=detail,
        probe_error=probe_error,
    )


def diagnose(log_root: Path) -> Diagnosis:
    result = Diagnosis()
    for run_dir in sorted(path for path in log_root.iterdir() if path.is_dir()):
        diagnosis = diagnose_run(run_dir)
        if diagnosis is not None:
            result.runs.append(diagnosis)
    return result


def _render(diagnosis: Diagnosis, total_runs: int) -> str:
    lines = [
        f"runs inspected: {total_runs}",
        f"runs with an incomplete step: {len(diagnosis.runs)}",
        "",
        "cause counts:",
    ]
    for cause, count in diagnosis.cause_counts().most_common():
        lines.append(f"  {count:5d}  {cause}")
    for cause, title in (
        ("missing_runtime_dependency", "missing runtime dependencies"),
        ("missing_shell_tool", "missing shell tools"),
    ):
        details = diagnosis.detail_counts(cause)
        if details:
            lines.extend(["", f"{title}:"])
            for name, count in details.most_common(20):
                lines.append(f"  {count:5d}  {name}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "log_root",
        type=Path,
        help="npm DAST work log root (the directory holding one subdirectory per run)",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        default=None,
        help="write the per-run diagnoses to this file as JSON",
    )
    args = parser.parse_args(argv)

    if not args.log_root.is_dir():
        parser.error(f"not a directory: {args.log_root}")
    total_runs = sum(1 for path in args.log_root.iterdir() if path.is_dir())
    diagnosis = diagnose(args.log_root)
    if args.json_output is not None:
        args.json_output.write_text(
            json.dumps(
                {
                    "runs_inspected": total_runs,
                    "cause_counts": dict(diagnosis.cause_counts()),
                    "missing_dependencies": dict(
                        diagnosis.detail_counts("missing_runtime_dependency")
                    ),
                    "missing_shell_tools": dict(diagnosis.detail_counts("missing_shell_tool")),
                    "runs": [vars(run) for run in diagnosis.runs],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    print(_render(diagnosis, total_runs))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
