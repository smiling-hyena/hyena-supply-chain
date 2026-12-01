import json
import re
import shutil
from pathlib import Path
from typing import Any

# analysis_id is always a str(uuid.uuid4()) minted by analyze_package -- rejecting
# anything else stops a value like ".." from being joined into a filesystem path below and escaping
# the intended root when a report identifier comes from an external caller.
_ANALYSIS_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def is_valid_analysis_id(analysis_id: str) -> bool:
    return bool(_ANALYSIS_ID_RE.fullmatch(analysis_id))


def save_report(root: Path, report: Any) -> Path:
    target = root / report.analysis_id
    (target / "raw").mkdir(parents=True, exist_ok=True)
    (target / "logs").mkdir(exist_ok=True)
    path = target / "report.json"
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_report(root: Path, analysis_id: str) -> dict[str, Any] | None:
    if not is_valid_analysis_id(analysis_id):
        return None
    path = root / analysis_id / "report.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def write_log_bundle(root: Path, report: Any, pcap_src: Path | None, raw_files: dict[str, str | Path] | None = None) -> Path:
    """Writes the logs/<run-id>/ file bundle — package.log, fs-diff.log, exit-code.txt, dns.log,
    netsim.json, network.pcap, remote-sink gvisor-trace.json, resource.json, plus the signal-extraction pipeline's
    raw inputs (env-access.log, code-exec.log, package-metadata.json, registry-meta.json, static-scan.json,
    domain-intel.json — passed in as raw_files) and normalized outputs (*_signals.json, events.jsonl,
    summary.json, from report.signals) — as a per-file artifact export alongside report.json, matching the
    sibling npm module's output convention."""
    target = root / report.analysis_id / "logs"
    target.mkdir(parents=True, exist_ok=True)

    raw_files = dict(raw_files or {})
    # npm's netsim.json is JSON Lines with one captured request per line; a run without an active sinkhole
    # has none. Why nothing was intercepted is in report.collector_status["sinkhole"].
    raw_files.setdefault("netsim.json", "")
    for name, content in raw_files.items():
        destination = target / name
        if isinstance(content, Path):
            if content.is_file():
                # package.py streams gvisor-trace.json straight into this directory already;
                # copying a file onto itself raises SameFileError.
                if content.resolve() != destination.resolve():
                    shutil.copyfile(content, destination)
            else:
                destination.write_text("", encoding="utf-8")
        else:
            destination.write_text(content, encoding="utf-8")

    signals = getattr(report, "signals", None) or {}
    for key, value in signals.items():
        if key == "events":
            (target / "events.jsonl").write_text("\n".join(json.dumps(row, default=str) for row in value), encoding="utf-8")
        else:
            (target / f"{key}.json").write_text(json.dumps(value, indent=2, default=str), encoding="utf-8")

    package_log = "\n\n".join(f"=== {s.name} (exit {s.exit_code}) ===\n--- stdout ---\n{s.stdout}\n--- stderr ---\n{s.stderr}" for s in report.stages)
    (target / "package.log").write_text(package_log, encoding="utf-8")

    fs = report.filesystem_diff or {}
    fs_lines = [f"CREATED  {e['path']}" for e in fs.get("created", [])] + [f"MODIFIED {e['path']}" for e in fs.get("modified", [])] + [f"DELETED  {e['path']}" for e in fs.get("deleted", [])]
    (target / "fs-diff.log").write_text("\n".join(fs_lines), encoding="utf-8")

    install_stage = next((s for s in report.stages if s.name == "install"), None)
    (target / "exit-code.txt").write_text("" if install_stage is None or install_stage.exit_code is None else str(install_stage.exit_code), encoding="utf-8")

    behavior = report.behavior or {}
    (target / "dns.log").write_text("\n".join(behavior.get("dns_domains", [])), encoding="utf-8")

    if pcap_src and pcap_src.exists() and pcap_src.stat().st_size > 0:
        (target / "network.pcap").write_bytes(pcap_src.read_bytes())

    # package.py now supplies the actual seccheck remote-sink JSONL under this conventional
    # filename. Preserve compatibility for older callers that only have normalized behavior.
    if "gvisor-trace.json" not in raw_files:
        (target / "gvisor-trace.json").write_text(json.dumps(behavior, indent=2, default=str), encoding="utf-8")
    (target / "resource.json").write_text(json.dumps(report.resource_usage or {}, indent=2, default=str), encoding="utf-8")
    return target
