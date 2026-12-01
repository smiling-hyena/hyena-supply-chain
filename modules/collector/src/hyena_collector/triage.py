"""Which of the npm packages a pass read get analysed, when there are more than fit.

The npm change stream carries far more packages an hour than analysis can keep up with.
Taking the first rows of each read in feed order
and silently dropping the rest would make what
reaches analysis an accident of where each read happened to start.

This module decides on purpose, from npm's abbreviated document (one small request per
name, no publish times, no README):

1. Shapes malware takes far more often than legitimate releases: an unscoped name on a
   major version of 99 to 999 (dependency confusion), a first release, a package with
   at most ``FEW_VERSIONS`` versions. These are a small share of the stream.
2. Everything else ("established"), at most ``PER_SCOPE_ESTABLISHED`` per scope in one
   pass -- a monorepo releasing forty packages at once is one release, not forty
   chances. A taken-over maintainer account publishes here, so ``ESTABLISHED_RESERVE``
   places of every pass are kept for these even when the first tier could fill them,
   and an established package whose latest version newly declares an install script
   goes first among them, then one whose latest declares one at all.

What does not fit is passed over with its reason, never dropped unrecorded. Order, not
judgement: nothing here is evidence for a verdict.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from hyena_contracts import Ecosystem

from hyena_collector.fetch import CollectorSafetyError
from hyena_collector.registry import Discovered, PassedOver

FEW_VERSIONS = 3
PER_SCOPE_ESTABLISHED = 1
# Places of every pass kept for established packages (of the limit one poll takes).
ESTABLISHED_RESERVE = 5
# Abbreviated documents read at once. Reading them one at a time is slow enough for a
# large pass to outrun the poll cadence.
BRIEF_WORKERS = 8
CONFUSION_MAJORS = range(99, 1000)

TRIAGE_VERSION = "hyena-npm-triage-v2"

_MAJOR = re.compile(r"^(\d+)\.")
# The per-platform builds of one native package: core-darwin-arm64, core-linux-x64-gnu,
# core-win32-x64-msvc. One such family can fill a large part of a pass. One build per family per
# pass stands for the rest.
_PLATFORM_SUFFIX = re.compile(
    r"-(?:darwin|linux|win32|windows|android|freebsd|openbsd|netbsd|sunos|aix)(?:-[a-z0-9_]+)*$"
)

# Reads one npm name's abbreviated document. Injected so a test needs no network.
BriefReader = Callable[[str], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class Brief:
    """What the abbreviated document says, reduced to what triage needs."""

    versions: int
    latest_major: int | None
    # Whether the latest version declares an install script, and whether the version
    # published before it did. The abbreviated document carries ``hasInstallScript``
    # per version; it carries no publish times, so "before" is document order.
    install_script: bool = False
    previous_install_script: bool | None = None


def _has_install_script(release: object) -> bool:
    return isinstance(release, dict) and release.get("hasInstallScript") is True


def brief_from_document(document: dict[str, Any]) -> Brief:
    versions = document.get("versions")
    latest = str((document.get("dist-tags") or {}).get("latest") or "")
    major = _MAJOR.match(latest)
    releases = versions if isinstance(versions, dict) else {}
    order = [name for name in releases if name != latest]
    return Brief(
        versions=len(releases),
        latest_major=int(major.group(1)) if major else None,
        install_script=_has_install_script(releases.get(latest)),
        previous_install_script=_has_install_script(releases[order[-1]]) if order else None,
    )


def _established_rank(brief: Brief | None) -> tuple[int, str]:
    if brief is not None and brief.install_script and brief.previous_install_script is False:
        return 0, "established_install_script_added"
    if brief is not None and brief.install_script:
        return 1, "established_install_script"
    return 2, "established"


def _scope(name: str) -> str | None:
    return name.split("/", 1)[0] if name.startswith("@") else None


def _family(name: str) -> str | None:
    """The native package a per-platform build belongs to, or None for any other name."""

    stripped = _PLATFORM_SUFFIX.sub("", name)
    return stripped if stripped != name else None


def _rank(row: Discovered, brief: Brief | None) -> tuple[int, str] | None:
    """(rank, reason) for the first tier, lower first; None for an established package."""

    if brief is None:
        # The brief could not be read for a reason other than the package being gone.
        # Unknown is not established: it goes with the shapes worth a look.
        return 3, "brief_unavailable"
    if (
        _scope(row.name) is None
        and brief.latest_major is not None
        and brief.latest_major in CONFUSION_MAJORS
    ):
        return 0, "dependency_confusion_shape"
    if brief.versions <= 1:
        return 1, "first_release"
    if brief.versions <= FEW_VERSIONS:
        return 2, "few_versions"
    return None


def _read_brief(brief: BriefReader, name: str) -> Brief | str | None:
    """The brief, "gone" for a name the registry no longer serves, None when unreadable."""

    try:
        return brief_from_document(brief(name))
    except CollectorSafetyError:
        return "gone"
    except Exception:
        return None


@dataclass(frozen=True, slots=True)
class Triage:
    selected: list[Discovered]
    # Why each selected name was picked, by name.
    reasons: dict[str, str]
    passed_over: list[PassedOver]
    counts: dict[str, int]


def triage_npm(
    rows: Sequence[Discovered],
    *,
    budget: int,
    brief: BriefReader,
    per_scope: int = PER_SCOPE_ESTABLISHED,
    reserve: int = ESTABLISHED_RESERVE,
    workers: int = BRIEF_WORKERS,
) -> Triage:
    """Pick at most ``budget`` of ``rows`` to analyse; account for every other one."""

    first: list[tuple[int, int, Discovered, str]] = []
    established: list[tuple[int, int, Discovered, str]] = []
    passed: list[PassedOver] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        briefs = list(pool.map(lambda row: _read_brief(brief, row.name), rows))
    families: set[str] = set()
    for index, (row, found) in enumerate(zip(rows, briefs, strict=True)):
        if found == "gone":
            # 404/410 or a malformed document: the name is not fetchable now.
            passed.append(PassedOver(Ecosystem.NPM, row.name, row.source_position, "gone"))
            continue
        family = _family(row.name)
        if family is not None:
            if family in families:
                passed.append(
                    PassedOver(Ecosystem.NPM, row.name, row.source_position, "platform_sibling")
                )
                continue
            families.add(family)
        known = found if isinstance(found, Brief) else None
        ranked = _rank(row, known)
        if ranked is None:
            rank, reason = _established_rank(known)
            established.append((rank, index, row, reason))
        else:
            first.append((ranked[0], index, row, ranked[1]))

    # Established packages after the per-scope cap, best first.
    established.sort(key=lambda item: (item[0], item[1]))
    candidates: list[tuple[Discovered, str]] = []
    per_scope_taken: dict[str, int] = {}
    for _, _, row, reason in established:
        scope = _scope(row.name)
        if scope is not None and per_scope_taken.get(scope, 0) >= per_scope:
            passed.append(PassedOver(Ecosystem.NPM, row.name, row.source_position, "scope_burst"))
            continue
        if scope is not None:
            per_scope_taken[scope] = per_scope_taken.get(scope, 0) + 1
        candidates.append((row, reason))

    first.sort(key=lambda item: (item[0], item[1]))
    kept = min(max(0, reserve), budget, len(candidates))
    shape_places = budget - kept
    selected: list[Discovered] = []
    reasons: dict[str, str] = {}
    for _, _, row, reason in first:
        if len(selected) < shape_places:
            selected.append(row)
            reasons[row.name] = reason
        else:
            # The shape is kept with the reason: an OSV hit among these says the budget,
            # not the ranking, is what missed it.
            passed.append(
                PassedOver(Ecosystem.NPM, row.name, row.source_position, f"over_budget:{reason}")
            )
    # The reserve, and whatever the first tier left unused.
    for row, reason in candidates:
        if len(selected) < budget:
            selected.append(row)
            reasons[row.name] = reason
        else:
            passed.append(
                PassedOver(Ecosystem.NPM, row.name, row.source_position, f"over_budget:{reason}")
            )

    counts: dict[str, int] = {}
    for reason in reasons.values():
        counts[f"selected:{reason}"] = counts.get(f"selected:{reason}", 0) + 1
    for entry in passed:
        counts[f"passed:{entry.reason}"] = counts.get(f"passed:{entry.reason}", 0) + 1
    return Triage(selected=selected, reasons=reasons, passed_over=passed, counts=counts)
