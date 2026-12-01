"""Archive supplemental strace records from this container after it stops.

The shared directory remains serial-only. Use both a pre-create
inventory and runsc's Args header to reject stale/foreign files.

With --remove-sources (npm/run.sh), the files this container owned are deleted
once their records are archived, and never otherwise. Nothing reads them again
after collection, and npm used to leave every one of them behind;
PyPI already drops its own (GvisorStraceCollector._drop_collected_logs). Files
of other containers, and every file of a failed collection, stay for
scripts/cap-runsc-logs.sh to bound by size and age.

Every run leaves gvisor-strace-status.json behind, written by both actions, so a
failed collection can never be read as a clean run that observed nothing: the
archive is only renamed into place once the collection actually succeeded.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re

STAMP = re.compile(r"^[IWEF](\d{4}) (\d{2}:\d{2}:\d{2}\.\d+)")
SYSCALL = re.compile(r"\]\s+\[\s*\d+:\s*\d+\]\s+.+?\s+[EX]\s+(?:nanosleep|clock_nanosleep|chmod|fchmod|fchmodat)\(")


def timestamp(line, reference):
    match = STAMP.match(line)
    if not match:
        return ""
    candidates = []
    for year in (reference.year - 1, reference.year, reference.year + 1):
        try:
            local = datetime.strptime(f"{year}{match[1]} {match[2]}", "%Y%m%d %H:%M:%S.%f").astimezone()
            candidates.append(local)
        except ValueError:
            pass
    if not candidates:
        return ""
    return min(candidates, key=lambda d: abs((d - reference).total_seconds())).astimezone(timezone.utc).isoformat()


def write_status(path, action, ok, records=0, matched_files=0, source_files=(), error="", removed_files=()):
    path.write_text(json.dumps({
        "action": action,
        "ok": ok,
        "records": records,
        "matched_files": matched_files,
        "source_files": list(source_files),
        "removed_files": list(removed_files),
        "error": error,
        "written_at": datetime.now(timezone.utc).isoformat(),
    }))


def mark(source, output):
    # iterdir raises on missing/unreadable directories instead of reporting no events.
    inventory = {p.name: [p.stat().st_dev, p.stat().st_ino] for p in source.iterdir() if p.is_file()}
    output.write_text(json.dumps({"started_at": datetime.now(timezone.utc).isoformat(), "files": inventory}))


def collect(source, inventory_path, container_ids, output, allow_empty=False):
    if isinstance(container_ids, str):
        container_ids = [container_ids]
    if not container_ids or any(not re.fullmatch(r"[a-f0-9]{64}", value) for value in container_ids):
        raise ValueError("expected one or more full Docker container IDs")
    inventory = json.loads(inventory_path.read_text())
    reference = datetime.fromisoformat(inventory["started_at"])
    alternatives = "|".join(re.escape(value) for value in container_ids)
    owner = re.compile(r"\bArgs:.*(?:\s|=)(?:" + alternatives + r")(?:\s|\])")
    matched = 0
    matched_names = []
    records = 0
    # Build beside the final name and rename only on success. A partially
    # written archive left in place would be read as "collected, nothing found".
    staging = output.with_name(output.name + ".partial")
    try:
        with staging.open("w", encoding="utf-8") as target:
            for path in sorted(source.iterdir()):
                if not path.is_file():
                    continue
                stat = path.stat()
                if inventory["files"].get(path.name) == [stat.st_dev, stat.st_ino]:
                    continue
                with path.open(encoding="utf-8", errors="replace") as stream:
                    header = stream.read(128 * 1024)
                    if not any(owner.search(line) for line in header.splitlines()):
                        continue
                    matched += 1
                    matched_names.append(path.name)
                    stream.seek(0)
                    for line in stream:
                        if "strace.go:" in line and SYSCALL.search(line):
                            records += 1
                            target.write(json.dumps({"time": timestamp(line, reference), "line": line.rstrip("\n"), "source_file": path.name}) + "\n")
        if not matched:
            raise RuntimeError("no runsc log with this container's Args header")
        if not records and not allow_empty:
            raise RuntimeError("no supplemental strace records; check runtime flags")
    except BaseException:
        staging.unlink(missing_ok=True)
        output.unlink(missing_ok=True)
        raise
    staging.replace(output)
    return records, matched, matched_names


def remove_sources(source, names):
    """Delete the named files from source, once collect() has archived them.

    Only names collect() matched to this run's containers reach here. A file that
    cannot be removed stays for the size cap; that is not a collection failure.
    """
    removed = []
    for name in names:
        try:
            (source / name).unlink()
        except OSError:
            continue
        removed.append(name)
    return removed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("mark", "collect"))
    parser.add_argument("logdir", type=Path)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--container-id", action="append", default=[])
    parser.add_argument(
        "--remove-sources", action="store_true",
        help="after a successful collection, delete the runsc logs this run's containers wrote",
    )
    parser.add_argument(
        "--allow-empty", action="store_true",
        help="accept an owned runsc log with zero selected records (used by PyPI, where chmod may legitimately be absent)",
    )
    args = parser.parse_args()
    inventory = args.logdir / "gvisor-strace-mark.json"
    status = args.logdir / "gvisor-strace-status.json"
    try:
        if args.action == "mark":
            mark(args.source, inventory)
            write_status(status, "mark", False, error="collection not run")
        else:
            records, matched, sources = collect(
                args.source, inventory, args.container_id, args.logdir / "gvisor-strace.jsonl",
                allow_empty=args.allow_empty,
            )
            removed = remove_sources(args.source, sources) if args.remove_sources else []
            write_status(
                status, "collect", True, records=records, matched_files=matched,
                source_files=sources, removed_files=removed,
            )
    except (OSError, ValueError, RuntimeError) as error:
        write_status(status, args.action, False, error=f"{type(error).__name__}: {error}")
        with (args.logdir / "observability-failed.flag").open("a") as output:
            output.write(f"gvisor_strace_{args.action}\n")
        raise SystemExit(f"gvisor strace {args.action}: {error}")


if __name__ == "__main__":
    main()
