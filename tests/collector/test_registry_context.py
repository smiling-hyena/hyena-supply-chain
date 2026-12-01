"""What the collector keeps from the registry documents it already reads.

No network: the documents are synthetic, shaped like an npm packument and a PyPI
project document.
"""

from __future__ import annotations

from typing import Any

import pytest
from hyena_collector import (
    CollectorSafetyError,
    Target,
    npm_registry_context,
    pypi_registry_context,
    resolve_npm,
    resolve_pypi,
)
from hyena_contracts import Ecosystem


def _npm_release(
    version: str,
    *,
    publisher: str = "alice",
    attested: bool = False,
    scripts: dict[str, str] | None = None,
) -> dict[str, Any]:
    dist: dict[str, Any] = {"tarball": f"https://registry.npmjs.org/pkg/-/pkg-{version}.tgz"}
    if attested:
        dist["attestations"] = {"url": "https://registry.npmjs.org/-/npm/v1/attestations/x"}
    release: dict[str, Any] = {"version": version, "dist": dist, "_npmUser": {"name": publisher}}
    if scripts:
        release["scripts"] = scripts
    return release


def _packument(releases: dict[str, tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    return {
        "dist-tags": {"latest": list(releases)[-1]},
        "time": {
            "created": "2020-01-01T00:00:00.000Z",
            "modified": "2026-09-14T00:00:00.000Z",
            **{version: moment for version, (moment, _) in releases.items()},
        },
        "versions": {version: release for version, (_, release) in releases.items()},
        "maintainers": [{"name": "alice"}, {"name": "bob"}],
    }


def test_npm_history_is_measured_back_from_the_version_itself() -> None:
    document = _packument(
        {
            "1.0.0": ("2025-01-01T00:00:00.000Z", _npm_release("1.0.0")),
            "1.1.0": ("2025-03-01T00:00:00.000Z", _npm_release("1.1.0", publisher="bob")),
            "1.2.0": ("2025-07-01T00:00:00.000Z", _npm_release("1.2.0")),
            # Published after the version under analysis: not history.
            "2.0.0": ("2026-01-01T00:00:00.000Z", _npm_release("2.0.0")),
        }
    )

    context = npm_registry_context(document, "1.2.0")

    assert context is not None
    assert context["prior_version_count"] == 2
    assert context["first_published_at"] == "2025-01-01T00:00:00+00:00"
    assert context["days_since_first_publish"] == 181.0
    assert context["publisher_seen_before"] is True
    assert context["install_script_added"] is False
    assert context["provenance_attested"] is False
    assert context["maintainer_count"] == 2
    # The account name is compared, never carried.
    assert "alice" not in str(context)


def test_npm_takeover_shapes_are_recorded() -> None:
    document = _packument(
        {
            "1.0.0": ("2025-01-01T00:00:00.000Z", _npm_release("1.0.0", attested=True)),
            "1.0.1": (
                "2025-09-01T00:00:00.000Z",
                _npm_release("1.0.1", publisher="mallory", scripts={"postinstall": "node x.js"}),
            ),
        }
    )

    context = npm_registry_context(document, "1.0.1")

    assert context is not None
    assert context["publisher_seen_before"] is False
    assert context["previous_provenance_attested"] is True
    assert context["provenance_attested"] is False
    assert context["install_script_added"] is True


def test_a_first_npm_release_has_no_history_to_compare() -> None:
    document = _packument({"1.0.0": ("2026-09-14T00:00:00.000Z", _npm_release("1.0.0"))})

    context = npm_registry_context(document, "1.0.0")

    assert context is not None
    assert context["prior_version_count"] == 0
    assert context["publisher_seen_before"] is None
    assert context["install_script_added"] is None


def test_an_undated_npm_version_has_no_context() -> None:
    document = _packument({"1.0.0": ("2026-09-14T00:00:00.000Z", _npm_release("1.0.0"))})
    document["time"].pop("1.0.0")

    assert npm_registry_context(document, "1.0.0") is None


def test_resolving_npm_carries_the_context() -> None:
    document = _packument(
        {
            "1.0.0": ("2025-01-01T00:00:00.000Z", _npm_release("1.0.0")),
            "1.1.0": ("2025-06-01T00:00:00.000Z", _npm_release("1.1.0")),
        }
    )

    resolved = resolve_npm(Target(Ecosystem.NPM, "pkg", "1.1.0"), metadata=lambda url: document)

    assert resolved.registry_context is not None
    assert resolved.registry_context["prior_version_count"] == 1


def _pypi_file(version: str, uploaded: str) -> dict[str, Any]:
    return {
        "packagetype": "sdist",
        "filename": f"pkg-{version}.tar.gz",
        "url": f"https://files.pythonhosted.org/packages/pkg-{version}.tar.gz",
        "digests": {"sha256": "0" * 64},
        "size": 1024,
        "upload_time_iso_8601": uploaded,
    }


def _pypi_project(latest: str, releases: dict[str, str]) -> dict[str, Any]:
    files = {version: [_pypi_file(version, moment)] for version, moment in releases.items()}
    return {
        "info": {"version": latest, "project_urls": {"Source": "https://example.invalid/pkg"}},
        "urls": files[latest],
        "releases": files,
    }


def test_pypi_history_comes_from_the_project_document() -> None:
    document = _pypi_project(
        "2.0.0",
        {
            "0.9.0": "2024-01-01T00:00:00.000000Z",
            "1.0.0": "2024-06-01T00:00:00.000000Z",
            "2.0.0": "2026-01-01T00:00:00.000000Z",
        },
    )
    document["releases"]["0.0.1"] = []  # a release with no files left: no date, no history

    context = pypi_registry_context(document, "1.0.0")

    assert context is not None
    assert context["prior_version_count"] == 1
    assert context["days_since_first_publish"] == 152.0
    # The JSON API names no uploader and carries no attestation.
    assert context["publisher_seen_before"] is None
    assert context["provenance_attested"] is None
    assert context["repository_declared"] is True


def test_a_pinned_pypi_version_is_read_from_the_project_document() -> None:
    asked: list[str] = []
    document = _pypi_project(
        "2.0.0",
        {"1.0.0": "2024-06-01T00:00:00.000000Z", "2.0.0": "2026-01-01T00:00:00.000000Z"},
    )

    def metadata(url: str) -> dict[str, Any]:
        asked.append(url)
        return document

    resolved = resolve_pypi(Target(Ecosystem.PYPI, "pkg", "1.0.0"), metadata=metadata)

    assert asked == ["https://pypi.org/pypi/pkg/json"]
    assert resolved.filename == "pkg-1.0.0.tar.gz"
    assert resolved.registry_context is not None
    assert resolved.registry_context["prior_version_count"] == 0


def test_a_pinned_pypi_version_missing_from_the_project_is_refused() -> None:
    document = _pypi_project("2.0.0", {"2.0.0": "2026-01-01T00:00:00.000000Z"})

    with pytest.raises(CollectorSafetyError, match="not present"):
        resolve_pypi(Target(Ecosystem.PYPI, "pkg", "1.0.0"), metadata=lambda url: document)
