from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import pytest
from hyena_collector.criticality import CriticalitySnapshot, normalize_repository
from hyena_collector.policy import DEFAULT_DEMOTION, DEMOTION_REASON, decide, demote
from hyena_collector.registry import Target, resolve_npm
from hyena_collector.trusted_priority import TrustedPublishingPriority
from hyena_contracts import Ecosystem


def _snapshot(tmp_path: Path, score: float = 0.55) -> CriticalitySnapshot:
    path = tmp_path / "criticality.csv"
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["repo.url", "default_score", "collection_date"])
        writer.writerow(["https://github.com/example/demo", score, "2025-07-25"])
    return CriticalitySnapshot.load(path, "test-v1")


def _evidence() -> dict[str, Any]:
    return {
        "verification_status": "verified",
        "registry_binding_verified": True,
        "repository_match": True,
        "repository": "github.com/example/demo",
        "workflow": "release.yml",
    }


@pytest.mark.parametrize(
    "value",
    [
        "https://github.com.evil/x/y",
        "https://github.com/x/y/tree/main",
        "https://github.com/x/y?ref=main",
        "https://user@github.com/x/y",
        "https://github.com/x/..",
    ],
)
def test_repository_spoofing_is_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_repository(value)


def test_duplicate_criticality_rows_keep_the_lower_score(tmp_path: Path) -> None:
    path = tmp_path / "criticality.csv"
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["repo.url", "default_score", "collection_date"])
        writer.writerow(["https://github.com/example/demo", 0.9, "2025-07-25"])
        writer.writerow(["example/demo", 0.49, "2025-07-24"])

    record = CriticalitySnapshot.load(path, "test-v1").lookup("example/demo")

    assert record is not None
    assert record.score == 0.49


@pytest.mark.parametrize("score, demoted", [(0.54999, False), (0.55, True), (1.0, True)])
def test_threshold_is_inclusive(tmp_path: Path, score: float, demoted: bool) -> None:
    evidence = _evidence()
    record = _snapshot(tmp_path, score).lookup("example/demo")

    decision = decide(evidence, record, threshold=0.55)

    assert (decision["priority_demotion"] == DEFAULT_DEMOTION) is demoted
    assert decision["collection_decision"] == "collect"
    assert decision["analysis_decision"] == "analyze"


@pytest.mark.parametrize(
    "config_id",
    [
        "oidc:example/demo",
        # The registry also writes a bare UUID.
        "a2e674b1-239b-4e35-a07f-7b43debc0a8c",
    ],
)
def test_verified_npm_oidc_and_high_criticality_demote_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config_id: str
) -> None:
    expected_url = "https://registry.npmjs.org/-/npm/v1/attestations/demo@1.0.0"
    calls: list[tuple[str, str]] = []

    def read(url: str, accept: str) -> dict[str, Any]:
        calls.append((url, accept))
        return {
            "attestations": [
                {"predicateType": "https://slsa.dev/provenance/v1", "bundle": {"proof": 1}}
            ]
        }

    monkeypatch.setattr(
        "hyena_collector.trust.verify_npm",
        lambda *args: _evidence(),
    )
    policy = TrustedPublishingPriority(snapshot=_snapshot(tmp_path), read=read)
    release = {
        "_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": config_id}},
        "dist": {
            "attestations": {"url": expected_url},
            "integrity": "sha512-fixture",
        },
    }

    score, reasons = policy.npm(release, "demo", "1.0.0", 80, ("first_release:+15",))

    assert score == 80 - DEFAULT_DEMOTION
    assert reasons == ("first_release:+15", DEMOTION_REASON)
    assert calls == [(expected_url, "application/json")]


def test_registry_resolution_applies_the_trusted_priority_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected_url = "https://registry.npmjs.org/-/npm/v1/attestations/demo@1.0.0"
    release = {
        "version": "1.0.0",
        "_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": "oidc:example/demo"}},
        "dist": {
            "tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
            "attestations": {"url": expected_url},
            "integrity": "sha512-fixture",
        },
        "repository": {"url": "https://github.com/example/demo"},
        "license": "MIT",
        "description": "fixture",
        "readme": "fixture",
    }
    document = {
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": release},
        "time": {"1.0.0": "2026-01-01T00:00:00Z"},
    }
    monkeypatch.setattr("hyena_collector.trust.verify_npm", lambda *args: _evidence())
    policy = TrustedPublishingPriority(
        snapshot=_snapshot(tmp_path),
        read=lambda url, accept: {
            "attestations": [
                {"predicateType": "https://slsa.dev/provenance/v1", "bundle": {"proof": 1}}
            ]
        },
    )

    resolved = resolve_npm(
        Target(Ecosystem.NPM, "demo", "1.0.0"),
        metadata=lambda url: document,
        trusted_priority=policy,
    )

    assert resolved.metadata_risk_score == 0
    assert resolved.priority_reasons == ("first_release:+15", DEMOTION_REASON)


@pytest.mark.parametrize(
    "release",
    [
        {},
        {"_npmUser": {"trustedPublisher": {"id": "github"}}},
        # Empty ids stay invalid with or without the prefix.
        {"_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": ""}}},
        {"_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": "oidc:"}}},
        {"_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": "oidc:  "}}},
        {
            "_npmUser": {"trustedPublisher": {"id": "github", "oidcConfigId": "oidc:demo"}},
            "dist": {"attestations": {"url": "https://evil.example/proof"}},
        },
    ],
)
def test_missing_or_untrusted_npm_proof_keeps_priority(
    tmp_path: Path, release: dict[str, Any]
) -> None:
    def unexpected_read(url: str, accept: str) -> dict[str, Any]:
        raise AssertionError(f"unsafe proof URL was requested: {url} ({accept})")

    policy = TrustedPublishingPriority(snapshot=_snapshot(tmp_path), read=unexpected_read)

    assert policy.npm(release, "demo", "1.0.0", 80, ()) == (80, ())


def test_pypi_priority_uses_matching_simple_index_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    filename = "demo-1.0.0.tar.gz"
    digest = "ab" * 32
    provenance_url = f"https://pypi.org/integrity/demo/1.0.0/{filename}/provenance"
    calls: list[str] = []

    def read(url: str, accept: str) -> dict[str, Any]:
        calls.append(url)
        assert accept == "application/vnd.pypi.simple.v1+json"
        return {
            "files": [
                {
                    "filename": filename,
                    "hashes": {"sha256": digest},
                    "provenance": provenance_url,
                }
            ]
        }

    monkeypatch.setattr(
        "hyena_collector.trusted_priority.pypi_trust",
        lambda *args: _evidence(),
    )
    policy = TrustedPublishingPriority(snapshot=_snapshot(tmp_path), read=read)
    item = {"filename": filename, "digests": {"sha256": digest}}

    score, reasons = policy.pypi(item, "demo", "1.0.0", 70, ())

    assert score == 70 - DEFAULT_DEMOTION
    assert reasons == (DEMOTION_REASON,)
    assert calls == ["https://pypi.org/simple/demo/"]


@pytest.mark.parametrize(
    "takeover",
    [
        "publisher_changed:+20",
        "maintainer_changed:+10",
        "install_hook_added:postinstall:+25",
        "install_command_changed:postinstall:+15",
        "external_dependency_added:+10",
    ],
)
def test_a_takeover_shaped_release_is_not_demoted(takeover: str) -> None:
    """A hijacked CI publishes with valid OIDC proof; its metadata change still counts."""

    decision = {"priority_demotion": DEFAULT_DEMOTION}

    assert demote(60, ("first_release:+15", takeover), decision) == (
        60,
        ("first_release:+15", takeover),
    )
    assert demote(60, ("version_jump:+10",), decision) == (
        60 - DEFAULT_DEMOTION,
        ("version_jump:+10", DEMOTION_REASON),
    )


@pytest.mark.parametrize(
    "environment",
    [
        {"HYENA_CRITICALITY_SNAPSHOT": "missing.csv"},
        {"HYENA_CRITICALITY_SNAPSHOT": "valid", "HYENA_CRITICALITY_THRESHOLD": "high"},
        {"HYENA_CRITICALITY_SNAPSHOT": "valid", "HYENA_TRUSTED_PUBLISHING_DEMOTION": "500"},
        {"HYENA_CRITICALITY_SNAPSHOT": "empty"},
    ],
)
def test_unusable_configuration_turns_the_demotion_off_instead_of_failing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: dict[str, str]
) -> None:
    from hyena_collector.trusted_priority import trusted_priority_from_env

    _snapshot(tmp_path)  # writes tmp_path/criticality.csv
    empty = tmp_path / "empty.csv"
    empty.write_text("repo.url,default_score,collection_date\n", encoding="utf-8")
    paths = {"valid": str(tmp_path / "criticality.csv"), "empty": str(empty)}
    for key, value in environment.items():
        if key.endswith("SNAPSHOT"):
            value = paths.get(value, str(tmp_path / value))
        monkeypatch.setenv(key, value)

    assert trusted_priority_from_env() is None


def test_the_collector_does_not_load_sigstore_when_the_demotion_is_off() -> None:
    import subprocess
    import sys

    code = (
        "import sys, os; os.environ.pop('HYENA_CRITICALITY_SNAPSHOT', None);"
        "import hyena_collector;"
        "from hyena_collector.trusted_priority import trusted_priority_from_env;"
        "assert trusted_priority_from_env() is None;"
        "heavy = [m for m in ('sigstore', 'pypi_attestations', 'hyena_collector.provenance')"
        " if m in sys.modules];"
        "assert not heavy, heavy"
    )
    subprocess.run([sys.executable, "-c", code], check=True, timeout=120)
