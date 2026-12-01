"""Discover what to collect from the registries themselves, instead of a hand-written list.

Every other entry point in this repository starts from package names someone
chose. This one starts from what the registries are publishing right now, so the
sample is whatever the change feeds hand back rather than anything selected with
prior knowledge of the package.

Sources, one per ecosystem:

* npm -- the CouchDB change stream at ``replicate.npmjs.com/_changes``. It carries
  a monotonic ``seq``, which is the checkpoint the live collector is meant to
  resume from; ``hyena_collector.checkpoint_position`` reads it.
* PyPI -- two public RSS feeds: ``pypi.org/rss/updates.xml`` for new releases of
  existing packages and ``pypi.org/rss/packages.xml`` for first registrations.
  Reading only the second would miss the shape most supply-chain compromises take,
  where an established package publishes a malicious version. PyPI's serial-based
  changelog is not open to anonymous clients, so neither feed carries a resumable
  position, and the ledger records that rather than inventing one.

Safety:

* Metadata only. This process reads change feeds and writes a JSON target list.
  It never requests an artifact, and it never extracts, installs, imports, builds
  or executes anything. Fetching bytes stays behind the two-key activation in
  ``collect_and_analyze.py``.
* Discovery hosts are their own allowlist and do not widen the artifact-fetch
  allowlist, which stays ``registry.npmjs.org``, ``pypi.org``,
  ``files.pythonhosted.org``.
* HTTPS only, with a response size cap so a feed cannot stream indefinitely.
* Discovered names are validated against the ecosystem's own naming rules before
  they are written, so nothing that later becomes a URL path segment can carry a
  traversal segment or a control character.

Usage:
  discover_targets.py --out data/run/targets.json --npm 10 --pypi 10
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_collector import (  # noqa: E402
    Discovered,
    checkpoint_position,
    parse_registry_event,
    registry,
)
from hyena_collector.registry import (  # noqa: E402
    PYPI_NEWEST,
    PYPI_UPDATES,
)
from hyena_contracts import RegistryEventType  # noqa: E402


def _read(url: str) -> bytes:
    """Read one public change feed. Kept here as the seam a test replaces."""

    return registry.read_feed(url)


def discover_npm(
    limit: int, *, since: int | None = None
) -> tuple[list[Discovered], dict[str, Any]]:
    return registry.discover_npm(limit, read=_read, since=since)


def discover_pypi(
    limit: int, *, feeds: tuple[str, ...] = (PYPI_UPDATES, PYPI_NEWEST)
) -> tuple[list[Discovered], dict[str, Any]]:
    return registry.discover_pypi(limit, read=_read, feeds=feeds)


def _event(entry: Discovered, raw: dict[str, Any]) -> dict[str, Any]:
    """Route each discovery through the public RegistryEvent contract before it is written."""

    event = parse_registry_event(
        {
            "source_event_id": entry.source_event_id,
            "event_type": RegistryEventType.PACKAGE_CHANGED.value,
            "package": {"ecosystem": entry.ecosystem.value, "name": entry.name},
            "source_position": entry.source_position,
            "raw_payload": raw,
        }
    )
    return json.loads(event.model_dump_json())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="target list to write, under data/")
    parser.add_argument("--npm", type=int, default=10, help="how many npm packages to take")
    parser.add_argument("--pypi", type=int, default=10, help="how many PyPI packages to take")
    parser.add_argument(
        "--ledger",
        type=Path,
        default=None,
        help="discovery ledger path (default: <out directory>/discovery-ledger.json)",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help=(
            "npm position file, under data/. Read to continue where the last run "
            "stopped and rewritten with the position this run reached"
        ),
    )
    args = parser.parse_args(argv)

    if args.npm < 0 or args.pypi < 0:
        parser.error("counts must not be negative")
    if args.npm + args.pypi == 0:
        parser.error("nothing to discover: both counts are zero")

    out = args.out.resolve()
    if "data" not in {part.casefold() for part in out.parts}:
        parser.error("the target list must be written under a data/ directory")
    out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    checkpoint_path = args.checkpoint.resolve() if args.checkpoint else None
    if checkpoint_path and "data" not in {part.casefold() for part in checkpoint_path.parts}:
        parser.error("the checkpoint must be written under a data/ directory")
    since: int | None = None
    if checkpoint_path and checkpoint_path.is_file():
        # checkpoint_position tolerates whatever shape the position was stored in;
        # it is the same reader the standalone collector's state store uses.
        stored = checkpoint_position(json.loads(checkpoint_path.read_text(encoding="utf-8")))
        since = stored or None

    discovered: list[Discovered] = []
    sources: dict[str, Any] = {}
    if args.npm:
        npm_found, sources["npm"] = discover_npm(args.npm, since=since)
        discovered.extend(npm_found)
    if args.pypi:
        pypi_found, sources["pypi"] = discover_pypi(args.pypi)
        discovered.extend(pypi_found)

    targets = [{"ecosystem": entry.ecosystem.value, "name": entry.name} for entry in discovered]
    out.write_text(json.dumps(targets, indent=2) + "\n", encoding="utf-8")

    ledger_path = args.ledger or out.parent / "discovery-ledger.json"
    ledger_path.write_text(
        json.dumps(
            {
                "sources": sources,
                "requested": {"npm": args.npm, "pypi": args.pypi},
                "discovered": len(targets),
                "events": [
                    _event(entry, {"source": sources[entry.ecosystem.value]["source"]})
                    for entry in discovered
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    npm_checkpoint = (sources.get("npm") or {}).get("checkpoint")
    if checkpoint_path and npm_checkpoint:
        checkpoint_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        checkpoint_path.write_text(json.dumps(npm_checkpoint, indent=2) + "\n", encoding="utf-8")
        print(f"npm checkpoint {npm_checkpoint['seq']} written to {checkpoint_path}")

    for ecosystem in ("npm", "pypi"):
        detail = sources.get(ecosystem)
        if detail:
            taken = sum(1 for entry in discovered if entry.ecosystem.value == ecosystem)
            resumable = "resumable" if detail["resumable"] else "not resumable"
            print(f"{ecosystem}: {taken} of {detail['rows_read']} rows, {resumable}")
    print(f"wrote {len(targets)} targets to {out}")
    print(f"wrote discovery ledger to {ledger_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
