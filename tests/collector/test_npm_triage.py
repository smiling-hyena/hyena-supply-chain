"""Which npm packages a pass analyses when the stream carries more than fit.

No network: the change stream and the abbreviated documents are synthetic.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from hyena_collector import (
    CollectorSafetyError,
    Discovered,
    discover_npm,
    npm_recent_versions,
    read_npm_changes,
    triage_npm,
)
from hyena_contracts import Ecosystem


def _row(name: str, seq: int) -> Discovered:
    return Discovered(Ecosystem.NPM, name, f"npm-seq-{seq}", str(seq))


def _brief(versions: int, latest: str = "1.0.0") -> dict[str, Any]:
    return {
        "dist-tags": {"latest": latest},
        "versions": {f"0.0.{index}": {} for index in range(versions)},
    }


def _stream(rows: list[dict[str, object]]) -> bytes:
    return json.dumps({"results": rows, "last_seq": 999}).encode("utf-8")


def test_shapes_malware_takes_go_first_whatever_their_feed_order() -> None:
    briefs = {
        "big-library": _brief(400),
        "fresh-name": _brief(1),
        "internal-tool": _brief(2, latest="99.0.1"),
        "young-lib": _brief(3),
    }
    rows = [_row(name, seq) for seq, name in enumerate(briefs, start=10)]

    triage = triage_npm(rows, budget=2, brief=lambda name: briefs[name], reserve=0)

    assert [row.name for row in triage.selected] == ["internal-tool", "fresh-name"]
    assert triage.reasons == {
        "internal-tool": "dependency_confusion_shape",
        "fresh-name": "first_release",
    }
    assert {(entry.name, entry.reason) for entry in triage.passed_over} == {
        ("young-lib", "over_budget:few_versions"),
        ("big-library", "over_budget:established"),
    }


def test_a_scoped_high_major_is_not_a_dependency_confusion_shape() -> None:
    """@pnpm publishes 1100.x; a scope is not what an internal-name squat looks like."""

    rows = [_row("@pnpm/exe", 1)]

    triage = triage_npm(rows, budget=5, brief=lambda _name: _brief(80, latest="999.0.0"))

    assert triage.reasons == {"@pnpm/exe": "established"}


def test_a_monorepo_release_counts_once_per_scope() -> None:
    rows = [_row(f"@scope-n/part-{index}", index) for index in range(5)]
    rows.append(_row("@other/tool", 9))

    triage = triage_npm(rows, budget=10, brief=lambda _name: _brief(200))

    assert [row.name for row in triage.selected] == ["@scope-n/part-0", "@other/tool"]
    assert triage.counts["passed:scope_burst"] == 4


def test_a_new_package_in_a_busy_scope_is_not_held_back_by_the_scope_cap() -> None:
    """The scope cap is for established packages; campaigns publish siblings in a scope."""

    briefs = {"@scope-o/a": _brief(1), "@scope-o/b": _brief(1), "@scope-o/c": _brief(1)}
    rows = [_row(name, seq) for seq, name in enumerate(briefs)]

    triage = triage_npm(rows, budget=10, brief=lambda name: briefs[name])

    assert len(triage.selected) == 3


def test_every_row_is_either_picked_or_passed_over_with_a_reason() -> None:
    def brief(name: str) -> dict[str, Any]:
        if name == "gone-one":
            raise CollectorSafetyError("registry metadata returned status 404")
        if name == "flaky-one":
            raise TimeoutError("registry slow")
        return _brief(50)

    rows = [_row(name, seq) for seq, name in enumerate(["gone-one", "flaky-one", "a", "b", "c"])]

    triage = triage_npm(rows, budget=2, brief=brief, reserve=0)

    picked = {row.name for row in triage.selected}
    passed = {entry.name for entry in triage.passed_over}
    assert picked | passed == {row.name for row in rows}
    assert not picked & passed
    # An unreadable brief is unknown, not established: it goes ahead of the big ones.
    assert triage.reasons["flaky-one"] == "brief_unavailable"
    assert ("gone-one", "gone") in {(entry.name, entry.reason) for entry in triage.passed_over}


def test_reading_the_stream_accounts_for_deleted_rows_and_reaches_the_window_end() -> None:
    rows: list[dict[str, object]] = [
        {"seq": 101, "id": "kept"},
        {"seq": 102, "id": "taken-down", "deleted": True},
        {"seq": 103, "id": "_design/app"},
        {"seq": 104, "id": "kept"},
    ]

    found, passed, ledger = read_npm_changes(read=lambda _url: _stream(rows), since=100, window=10)

    assert [row.name for row in found] == ["kept"]
    assert [(entry.name, entry.reason) for entry in passed] == [("taken-down", "deleted")]
    assert ledger["checkpoint"] == {"seq": 104}


def test_a_limited_pass_resumes_after_the_last_row_it_took(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The checkpoint used to jump to the end of the window read.

    Every row past the limit was then behind the checkpoint and never read again.
    """

    rows: list[dict[str, object]] = [
        {"seq": 200 + index, "id": f"pkg-{index}"} for index in range(9)
    ]

    found, ledger = discover_npm(3, read=lambda _url: _stream(rows), since=199)

    assert [row.name for row in found] == ["pkg-0", "pkg-1", "pkg-2"]
    assert ledger["checkpoint"] == {"seq": 202}


def test_other_recent_versions_are_listed_newest_first() -> None:
    document = {
        "time": {
            "created": "2026-10-01T00:00:00.000Z",
            "modified": "2026-10-11T12:00:00.000Z",
            "0.0.4": "2026-10-01T00:00:00.000Z",
            "0.0.5": "2026-10-11T08:00:00.000Z",
            "0.0.6": "2026-10-11T10:00:00.000Z",
            "0.0.7": "2026-10-11T11:00:00.000Z",
            "0.0.8-unpublished": "2026-10-11T11:30:00.000Z",
            "0.0.0-stage": "2026-10-11T09:00:00.000Z",
        },
        "versions": {name: {} for name in ("0.0.4", "0.0.5", "0.0.6", "0.0.7", "0.0.0-stage")},
    }

    recent = npm_recent_versions(
        document, after=datetime(2026, 10, 11, tzinfo=UTC), exclude="0.0.7", limit=5
    )

    assert recent == ["0.0.6", "0.0.5"]


def test_one_build_per_native_package_family_per_pass() -> None:
    names = [
        "@scope-p/core-darwin-arm64",
        "@scope-p/core-linux-x64-gnu",
        "@scope-p/core-win32-x64-msvc",
        "@scope-p/core",
        "tool-linux-x64",
    ]
    rows = [_row(name, seq) for seq, name in enumerate(names)]

    triage = triage_npm(rows, budget=10, brief=lambda _name: _brief(1))

    assert [row.name for row in triage.selected] == [
        "@scope-p/core-darwin-arm64",
        "@scope-p/core",
        "tool-linux-x64",
    ]
    assert triage.counts["passed:platform_sibling"] == 2


def test_established_packages_keep_their_reserved_places() -> None:
    """A taken-over maintainer account publishes on an established package.

    Without the reserve, a pass full of first releases would never look at one.
    """

    names = [f"fresh-{index}" for index in range(10)] + ["old-lib", "older-lib"]
    briefs = {name: _brief(1) for name in names[:10]}
    briefs |= {"old-lib": _brief(80), "older-lib": _brief(90)}
    rows = [_row(name, seq) for seq, name in enumerate(names)]

    triage = triage_npm(rows, budget=5, brief=lambda name: briefs[name], reserve=2)

    assert [row.name for row in triage.selected] == [
        "fresh-0",
        "fresh-1",
        "fresh-2",
        "old-lib",
        "older-lib",
    ]
    assert triage.counts["passed:over_budget:first_release"] == 7


def test_unused_reserve_goes_to_the_shape_tier_and_unused_shape_places_to_the_reserve() -> None:
    briefs = {"fresh": _brief(1), "a": _brief(50), "b": _brief(50), "c": _brief(50)}
    rows = [_row(name, seq) for seq, name in enumerate(briefs)]

    triage = triage_npm(rows, budget=3, brief=lambda name: briefs[name], reserve=1)

    assert [row.name for row in triage.selected] == ["fresh", "a", "b"]


def _with_scripts(*flags: bool) -> dict[str, Any]:
    versions = {
        f"1.{index}.0": ({"hasInstallScript": True} if flag else {})
        for index, flag in enumerate(flags)
    }
    return {"dist-tags": {"latest": f"1.{len(flags) - 1}.0"}, "versions": versions}


def test_an_install_script_that_just_appeared_goes_first_among_established() -> None:
    briefs = {
        "plain": _with_scripts(False, False, False, False),
        "always-had-one": _with_scripts(True, True, True, True),
        "just-added-one": _with_scripts(False, False, False, True),
    }
    rows = [_row(name, seq) for seq, name in enumerate(briefs)]

    triage = triage_npm(rows, budget=2, brief=lambda name: briefs[name], reserve=2)

    assert triage.reasons == {
        "just-added-one": "established_install_script_added",
        "always-had-one": "established_install_script",
    }
