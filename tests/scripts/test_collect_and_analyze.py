"""The live collector runner's own guards.

These cover the checks that decide whether real registry bytes move at all, so
they use no network: the metadata reader is monkeypatched and the collection
path is exercised only through its refusals.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from hyena_collector import CollectorSafetyError, FetchResponse
from hyena_contracts import Ecosystem, PackageRef

from scripts import collect_and_analyze as runner


def _targets(tmp_path: Path, entries: list[dict[str, str]]) -> Path:
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


def test_collection_is_refused_without_both_activation_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Mode alone is not enough, and a truthy-looking confirmation is not the token."""

    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "left-pad"}])
    for mode, confirm in (
        (None, None),
        ("artifact-fetch", None),
        ("artifact-fetch", "yes"),
        ("artifact-fetch", "true"),
        ("metadata-only", "FETCH_APPROVED"),
    ):
        monkeypatch.delenv("HYENA_COLLECTOR_MODE", raising=False)
        monkeypatch.delenv("HYENA_COLLECTOR_FETCH_CONFIRM", raising=False)
        if mode:
            monkeypatch.setenv("HYENA_COLLECTOR_MODE", mode)
        if confirm:
            monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", confirm)

        code = runner.main(
            [
                "--targets",
                str(targets),
                "--root",
                str(tmp_path / "data" / "run"),
                "--collect-only",
            ]
        )

        assert code == 2, (mode, confirm)
        assert "collector is not activated" in capsys.readouterr().err


def test_output_root_must_live_under_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Collected bytes are real registry artifacts; they belong in the Git-excluded
    # data/ tree, never anywhere a commit could pick them up.
    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")
    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "left-pad"}])

    with pytest.raises(SystemExit):
        runner.main(["--targets", str(targets), "--root", str(tmp_path / "elsewhere")])


def test_registry_metadata_must_be_https() -> None:
    with pytest.raises(CollectorSafetyError, match="HTTPS"):
        runner._metadata("http://registry.npmjs.org/left-pad")


def test_an_oversize_release_is_skipped_before_any_bytes_move(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The registry declares each artifact's size, so the cap is applied to the
    metadata -- the fetch never starts and the ledger records why."""

    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename="huge.tgz",
            media_type="application/octet-stream",
            download_url="https://registry.npmjs.org/huge/-/huge-1.0.0.tgz",
            sha256=None,
            size_bytes=50_000_000,
            distribution_type="npm-tarball",
        )

    def fail_fetch(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("fetch must not be attempted for an oversize release")

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(runner, "fetch_artifact", fail_fetch)
    root = tmp_path / "data" / "run"
    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "huge"}])

    code = runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--max-artifact-bytes",
            "1000000",
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    assert code == 0
    assert "collected 0 artifacts" in capsys.readouterr().out
    ledger = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))
    assert ledger["entries"][0]["status"] == "skipped:artifact-too-large"


def test_the_total_byte_budget_stops_the_run_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename=f"{target.name}.tgz",
            media_type="application/octet-stream",
            download_url=f"https://registry.npmjs.org/{target.name}/-/x-1.0.0.tgz",
            sha256=None,
            size_bytes=900_000,
            distribution_type="npm-tarball",
        )

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(
        runner,
        "fetch_artifact",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no fetch expected")),
    )
    root = tmp_path / "data" / "run"
    targets = _targets(
        tmp_path,
        [{"ecosystem": "npm", "name": "a"}, {"ecosystem": "npm", "name": "b"}],
    )

    runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--max-total-bytes",
            "500000",
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    ledger = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))
    assert ledger["stop_reason"].startswith("max-total-bytes reached")


def test_targets_file_shape_is_validated(tmp_path: Path) -> None:
    bad = tmp_path / "targets.json"
    bad.write_text(json.dumps({"ecosystem": "npm"}), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON list"):
        runner.load_targets(bad)

    bad.write_text(json.dumps([{"ecosystem": "npm", "name": "  "}]), encoding="utf-8")
    with pytest.raises(ValueError, match="name must not be empty"):
        runner.load_targets(bad)


def test_dast_stays_off_unless_a_runtime_root_is_given(tmp_path: Path) -> None:
    # A live run with no --dast-runtime-root must not build a config that would let
    # the orchestrator execute anything.
    assert runner._dast_config(None, tmp_path, 5, ecosystem=Ecosystem.NPM) is None


def test_the_dast_profile_matches_the_ecosystem_executor(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    work = tmp_path / "data" / "dast-work"
    work.mkdir(parents=True)

    npm = runner._dast_config(runtime, work, 3, ecosystem=Ecosystem.NPM)
    pypi = runner._dast_config(runtime, work, 3, ecosystem=Ecosystem.PYPI)

    assert npm is not None and pypi is not None
    assert npm.safety_profile is not None and pypi.safety_profile is not None
    assert npm.safety_profile.executor_name == "multipass-npm"
    assert pypi.safety_profile.executor_name == "multipass-pypi"
    assert npm.approved_executors == frozenset({"multipass-npm"})
    assert pypi.approved_executors == frozenset({"multipass-pypi"})
    assert npm.network == "sinkhole"


def test_a_collected_artifact_becomes_a_manifest_the_pipeline_can_analyze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collector-to-pipeline handoff, with a synthetic transport instead of a
    registry: fetched bytes land in the store and the manifest that comes out
    carries the store's own digest, not anything the metadata claimed.
    """

    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")
    payload = b"synthetic-collected-bytes"

    class _Resolver:
        def resolve(self, hostname: str) -> list[str]:
            assert hostname == "registry.npmjs.org"
            # A public-range address: the policy rejects loopback, private and
            # documentation ranges outright. Nothing connects to it -- the transport
            # below is synthetic -- but it has to pass that check to exercise the path.
            return ["104.16.0.1"]

    class _Transport:
        def open(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                status=200,
                headers={
                    "content-type": "application/octet-stream",
                    "content-length": str(len(payload)),
                },
                chunks=iter([payload]),
            )

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename="fixture-1.0.0.tgz",
            media_type="application/octet-stream",
            download_url="https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz",
            sha256=None,
            size_bytes=len(payload),
            distribution_type="npm-tarball",
        )

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(runner, "SystemAddressResolver", _Resolver)
    monkeypatch.setattr(runner, "PinnedHttpsTransport", _Transport)
    root = tmp_path / "data" / "run"
    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "fixture"}])

    code = runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    assert code == 0
    ledger = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))
    entry = ledger["entries"][0]
    assert entry["status"] == "collected", entry.get("error")
    assert entry["size_bytes"] == len(payload)
    assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
    assert ledger["total_bytes"] == len(payload)


def test_npm_never_declares_an_expected_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """``dist.unpackedSize`` is what the tarball expands to, not what is transferred.

    Declaring it made every npm package fail the Content-Length check. It is kept as
    ledger metadata and must not reach the fetch as an expected size.
    """

    document = {
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "dist": {
                    "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                    "shasum": "0" * 40,
                    "unpackedSize": 4_000_000,
                }
            }
        },
    }
    monkeypatch.setattr(runner, "_metadata", lambda _url: document)

    resolved = runner.resolve_npm(runner.Target(Ecosystem.NPM, "pkg", None))

    assert resolved.size_bytes is None
    assert resolved.unpacked_size_bytes == 4_000_000
    # The SHA-1 shasum must not become an expected SHA-256 either.
    assert resolved.sha256 is None


def test_an_npm_package_is_not_skipped_on_its_unpacked_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 40MB expansion can still be a 2MB tarball, so the unpacked figure must not
    decide the transfer size cap. That cap is applied to the response instead.

    The unpacked figure does decide a separate limit -- what the preparer and the
    sandbox will have to work on -- but that is a much larger number, and 40MB is
    comfortably under it.
    """

    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")
    attempted: list[str] = []

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename="pkg-1.0.0.tgz",
            media_type="application/octet-stream",
            download_url="https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            sha256=None,
            size_bytes=None,
            distribution_type="npm-tarball",
            unpacked_size_bytes=40_000_000,
        )

    def record_fetch(request: object, **_kwargs: object) -> None:
        attempted.append(getattr(request, "filename", ""))
        raise CollectorSafetyError("stopped before any bytes moved")

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(runner, "fetch_artifact", record_fetch)
    root = tmp_path / "data" / "run"
    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "pkg"}])

    runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--max-artifact-bytes",
            "25000000",
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    assert attempted == ["pkg-1.0.0.tgz"]
    entry = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))[
        "entries"
    ][0]
    assert entry["status"] == "failed"
    assert entry["unpacked_size_bytes"] == 40_000_000
    assert entry["distribution_type"] == "npm-tarball"


def test_a_package_that_unpacks_past_the_limit_is_skipped_before_any_bytes_move(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The compressed cap does not bound what the pipeline then has to read.

    Compression ratios vary widely, so a tarball inside the compressed cap can expand to
    many times that size -- which the preparer extracts, SAST walks and the sandbox carries.
    npm declares the figure, so this costs one metadata read and no transfer.
    """

    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename="pkg-1.0.0.tgz",
            media_type="application/octet-stream",
            download_url="https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            sha256=None,
            size_bytes=None,
            distribution_type="npm-tarball",
            unpacked_size_bytes=250_000_000,
        )

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(
        runner,
        "fetch_artifact",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no fetch expected")),
    )
    root = tmp_path / "data" / "run"
    targets = _targets(tmp_path, [{"ecosystem": "npm", "name": "pkg"}])

    runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--max-unpacked-bytes",
            "100000000",
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    entry = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))[
        "entries"
    ][0]
    assert entry["status"] == "skipped:unpacks-too-large"
    assert entry["unpacked_size_bytes"] == 250_000_000


def test_one_large_artifact_cannot_spend_the_budget_the_rest_of_the_list_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A few of the largest packages can carry most of all bytes.

    A per-artifact cap does not answer that, because each of those can be under the cap.
    An artifact larger than a multiple of its even share of what is left is skipped --
    skipped, not ended on, so every remaining target still gets its turn.
    """

    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")
    fetched: list[str] = []

    sizes = {"big": 60_000_000, "small-a": 100_000, "small-b": 100_000}

    def fake_resolve(target: runner.Target) -> runner.ResolvedArtifact:
        return runner.ResolvedArtifact(
            package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version="1.0.0"),
            filename=f"{target.name}.tgz",
            media_type="application/octet-stream",
            download_url=f"https://registry.npmjs.org/{target.name}/-/x-1.0.0.tgz",
            sha256=None,
            size_bytes=sizes[target.name],
            distribution_type="npm-tarball",
        )

    def record_fetch(request: object, **_kwargs: object) -> None:
        fetched.append(getattr(request, "filename", ""))
        raise CollectorSafetyError("stopped before any bytes moved")

    monkeypatch.setattr(runner, "resolve_npm", fake_resolve)
    monkeypatch.setattr(runner, "fetch_artifact", record_fetch)
    root = tmp_path / "data" / "run"
    targets = _targets(
        tmp_path,
        [
            {"ecosystem": "npm", "name": "big"},
            {"ecosystem": "npm", "name": "small-a"},
            {"ecosystem": "npm", "name": "small-b"},
        ],
    )

    # 90MB across 3 targets is a 30MB even share; at a factor of 1 the 60MB package is
    # over its share while both small ones are far under it.
    runner.main(
        [
            "--targets",
            str(targets),
            "--root",
            str(root),
            "--max-total-bytes",
            "90000000",
            "--max-artifact-bytes",
            "80000000",
            "--artifact-share-factor",
            "1",
            "--artifact-share-floor-bytes",
            "1000000",
            "--delay-seconds",
            "0",
            "--collect-only",
        ]
    )

    ledger = json.loads((root / "logs" / "collection-ledger.json").read_text(encoding="utf-8"))
    statuses = {entry["name"]: entry["status"] for entry in ledger["entries"]}
    assert statuses["big"] == "skipped:over-share"
    # The run went on rather than ending on the oversized one.
    assert fetched == ["small-a.tgz", "small-b.tgz"]
    assert ledger["stop_reason"] == "target list exhausted"


def test_the_share_cap_never_falls_onto_ordinary_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tight budget must not quietly bias the sample towards small packages.

    Without a floor, 1000 targets against a small budget would give every artifact a
    share of a few kilobytes and collect nothing but the tiniest packages.
    """

    from argparse import Namespace

    args = Namespace(artifact_share_factor=8.0, artifact_share_floor_bytes=8 * 1024 * 1024)

    # An even share of ~7KB each, which times 8 is still far below the floor.
    assert runner._share_cap(7_000_000, 1000, args) == 8 * 1024 * 1024
    # With room to spare the factor decides instead.
    assert runner._share_cap(8_000_000_000, 1000, args) == 64_000_000
    # A factor of 0 turns the mechanism off entirely.
    args.artifact_share_factor = 0
    assert runner._share_cap(7_000_000, 1000, args) == 7_000_000
