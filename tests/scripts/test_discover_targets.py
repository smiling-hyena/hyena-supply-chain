"""The discovery runner's own guards.

No network: the feed reader is monkeypatched, so these cover what discovery does
with what the registries hand back rather than the reading itself.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hyena_collector import CollectorSafetyError

from scripts import discover_targets as discovery


def _npm_stream(rows: list[dict[str, object]], last_seq: object = 42) -> bytes:
    return json.dumps({"results": rows, "last_seq": last_seq}).encode("utf-8")


def _pypi_feed(links: list[str]) -> bytes:
    items = "".join(f"<item><title>x</title><link>{link}</link></item>" for link in links)
    return f"<rss><channel>{items}</channel></rss>".encode()


def test_a_feed_must_be_https_and_on_the_discovery_allowlist() -> None:
    with pytest.raises(CollectorSafetyError, match="HTTPS"):
        discovery._read("http://replicate.npmjs.com/_changes")

    # files.pythonhosted.org carries artifacts, not feeds: it is on the fetch
    # allowlist and deliberately not on this one.
    with pytest.raises(CollectorSafetyError, match="discovery allowlist"):
        discovery._read("https://files.pythonhosted.org/anything")

    with pytest.raises(CollectorSafetyError, match="discovery allowlist"):
        discovery._read("https://example.invalid/_changes")


def test_npm_discovery_drops_rows_that_are_not_fetchable_packages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deletions, design documents and unusable names never reach the target list."""

    rows: list[dict[str, object]] = [
        {"seq": 9, "id": "_design/app"},
        {"seq": 8, "id": "removed-package", "deleted": True},
        {"seq": 7, "id": "../../etc/passwd"},
        {"seq": 6, "id": "good-one"},
        {"seq": 5, "id": "@scope/good-two"},
        {"seq": 4, "id": "good-one"},
    ]
    monkeypatch.setattr(discovery, "_read", lambda _url: _npm_stream(rows))

    found, ledger = discovery.discover_npm(10)

    assert [entry.name for entry in found] == ["good-one", "@scope/good-two"]
    assert ledger["skipped"] == {
        "deleted": 1,
        "design_document": 1,
        "invalid_name": 1,
        "duplicate": 1,
    }
    assert ledger["resumable"] is True
    # The furthest row this read reached, so a resume covers what came after it
    # rather than jumping to the stream head and leaving a hole.
    assert ledger["checkpoint"] == {"seq": 9}
    assert ledger["read_from"] is None


def test_npm_discovery_stops_at_the_requested_count(monkeypatch: pytest.MonkeyPatch) -> None:
    rows: list[dict[str, object]] = [{"seq": index, "id": f"pkg-{index}"} for index in range(30)]
    monkeypatch.setattr(discovery, "_read", lambda _url: _npm_stream(rows))

    found, _ = discovery.discover_npm(3)

    assert len(found) == 3
    assert found[0].source_position == "0"


def test_pypi_discovery_reads_the_name_from_the_project_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The title is prose; the link is the only field that names the project."""

    monkeypatch.setattr(
        discovery,
        "_read",
        lambda _url: _pypi_feed(
            [
                "https://pypi.org/project/first-package/",
                "https://example.invalid/project/spoofed/",
                "https://pypi.org/help/",
                "https://pypi.org/project/first-package/",
                "https://pypi.org/project/second-package/",
            ]
        ),
    )

    found, ledger = discovery.discover_pypi(10, feeds=(discovery.PYPI_UPDATES,))

    assert [entry.name for entry in found] == ["first-package", "second-package"]
    assert ledger["skipped"]["no_project_link"] == 2
    assert ledger["skipped"]["duplicate"] == 1
    # The feed has no serial, so nothing may claim the run can resume from it.
    assert ledger["resumable"] is False
    assert ledger["checkpoint"] is None
    assert all(entry.source_position is None for entry in found)


def test_the_target_list_must_be_written_under_data(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        discovery.main(["--out", str(tmp_path / "elsewhere" / "targets.json")])


def test_discovery_writes_a_target_list_the_runner_accepts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end with synthetic feeds: the file discovery writes is the file the
    collector runner loads, and every discovery is recorded as a RegistryEvent."""

    def fake_read(url: str) -> bytes:
        if "npmjs" in url:
            return _npm_stream([{"seq": 5, "id": "discovered-npm"}])
        return _pypi_feed(["https://pypi.org/project/discovered-pypi/"])

    monkeypatch.setattr(discovery, "_read", fake_read)
    out = tmp_path / "data" / "live" / "targets.json"

    assert discovery.main(["--out", str(out), "--npm", "1", "--pypi", "1"]) == 0

    from scripts import collect_and_analyze as runner

    targets = runner.load_targets(out)
    assert [target.name for target in targets] == ["discovered-npm", "discovered-pypi"]
    # Discovery never resolves a version; the runner takes the registry's latest.
    assert all(target.version is None for target in targets)

    ledger = json.loads((out.parent / "discovery-ledger.json").read_text(encoding="utf-8"))
    assert ledger["discovered"] == 2
    assert {event["package"]["name"] for event in ledger["events"]} == {
        "discovered-npm",
        "discovered-pypi",
    }
    assert {event["event_type"] for event in ledger["events"]} == {"package_changed"}


def test_a_checkpoint_resumes_the_npm_stream_instead_of_rereading_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two runs an hour apart must cover the hour between them.

    Reading the newest window both times would skip everything published in between.
    """

    urls: list[str] = []

    def fake_read(url: str) -> bytes:
        urls.append(url)
        if "npmjs" in url:
            return _npm_stream([{"seq": 120, "id": "after-the-checkpoint"}])
        return _pypi_feed(["https://pypi.org/project/anything/"])

    monkeypatch.setattr(discovery, "_read", fake_read)
    out = tmp_path / "data" / "live" / "targets.json"
    checkpoint = tmp_path / "data" / "live" / "npm-checkpoint.json"

    # First run: no stored position, so it starts at the head and records where it got to.
    discovery.main(
        ["--out", str(out), "--npm", "1", "--pypi", "0", "--checkpoint", str(checkpoint)]
    )
    assert "descending=true" in urls[0]
    assert json.loads(checkpoint.read_text(encoding="utf-8")) == {"seq": 120}

    # Second run: continues from that position rather than from the head.
    urls.clear()
    discovery.main(
        ["--out", str(out), "--npm", "1", "--pypi", "0", "--checkpoint", str(checkpoint)]
    )
    assert "since=120" in urls[0]
    assert "descending" not in urls[0]


def test_the_checkpoint_must_be_written_under_data(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        discovery.main(
            [
                "--out",
                str(tmp_path / "data" / "targets.json"),
                "--checkpoint",
                str(tmp_path / "elsewhere" / "checkpoint.json"),
            ]
        )


def test_pypi_reads_new_releases_of_existing_packages_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A taken-over maintainer account publishes a new version of an established
    package, which the newest-packages feed never carries."""

    def fake_read(url: str) -> bytes:
        if url == discovery.PYPI_UPDATES:
            return _pypi_feed(["https://pypi.org/project/established-package/"])
        return _pypi_feed(["https://pypi.org/project/brand-new-package/"])

    monkeypatch.setattr(discovery, "_read", fake_read)

    found, ledger = discovery.discover_pypi(10)

    assert [entry.name for entry in found] == ["established-package", "brand-new-package"]
    # Which feed a name came from is recorded: the two are not the same thing to look at.
    assert found[0].source_event_id.startswith("pypi-rss-update-")
    assert found[1].source_event_id.startswith("pypi-rss-new-")
    assert ledger["rows_per_feed"] == {discovery.PYPI_UPDATES: 1, discovery.PYPI_NEWEST: 1}


def test_a_busy_updates_feed_does_not_crowd_out_new_projects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Filled in feed order, the updates feed took every PyPI slot at the start of a day
    and no newly registered project was ever collected."""

    def fake_read(url: str) -> bytes:
        if url == discovery.PYPI_UPDATES:
            return _pypi_feed([f"https://pypi.org/project/updated-{i}/" for i in range(40)])
        return _pypi_feed([f"https://pypi.org/project/new-{i}/" for i in range(40)])

    monkeypatch.setattr(discovery, "_read", fake_read)

    found, ledger = discovery.discover_pypi(8)

    kinds = [entry.source_event_id.split("-")[2] for entry in found]
    assert kinds.count("update") == 4 and kinds.count("new") == 4
    assert ledger["taken_per_feed"] == {discovery.PYPI_UPDATES: 4, discovery.PYPI_NEWEST: 4}


def test_a_share_one_feed_cannot_fill_passes_to_the_other(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_read(url: str) -> bytes:
        if url == discovery.PYPI_UPDATES:
            return _pypi_feed([f"https://pypi.org/project/updated-{i}/" for i in range(40)])
        # A name on both feeds is taken once, from the feed read first.
        return _pypi_feed(
            ["https://pypi.org/project/updated-0/", "https://pypi.org/project/new-0/"]
        )

    monkeypatch.setattr(discovery, "_read", fake_read)

    found, ledger = discovery.discover_pypi(9)

    assert len(found) == 9
    assert ledger["taken_per_feed"] == {discovery.PYPI_UPDATES: 8, discovery.PYPI_NEWEST: 1}
    assert ledger["skipped"]["duplicate"] == 1
    assert len({entry.name for entry in found}) == 9
