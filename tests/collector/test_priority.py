from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from hyena_collector.priority import (
    NPM_PROTECTED_NAMES,
    PYPI_PROTECTED_NAMES,
    assess_npm,
    assess_pypi,
)

_NOW = datetime(2026, 9, 1, tzinfo=UTC)


def _npm_version(
    publisher: str = "alice",
    *,
    scripts: dict[str, str] | None = None,
    dependencies: dict[str, str] | None = None,
    complete: bool = True,
) -> dict[str, Any]:
    document: dict[str, Any] = {
        "_npmUser": {"name": publisher},
        "scripts": scripts or {},
        "dependencies": dependencies or {},
    }
    if complete:
        document |= {
            "repository": {"url": "https://example.invalid/repo"},
            "license": "MIT",
            "description": "fixture",
            "readme": "fixture",
        }
    return document


def _packument(versions: dict[str, dict[str, Any]], times: dict[str, str]) -> dict[str, Any]:
    return {"versions": versions, "time": times}


def _two_versions(
    current: dict[str, Any], previous: dict[str, Any] | None = None
) -> dict[str, Any]:
    return _packument(
        {"1.0.0": previous or _npm_version(), "1.1.0": current},
        {"1.0.0": "2026-01-01T00:00:00Z", "1.1.0": "2026-02-01T00:00:00Z"},
    )


def test_npm_install_hook_added_between_versions() -> None:
    document = _two_versions(_npm_version(scripts={"postinstall": "node x.js"}))

    result = assess_npm(document, "1.1.0", package_name="fixture-pkg", now=_NOW)

    assert result.score == 25
    assert result.reasons == ("install_hook_added:postinstall:+25",)


def test_npm_preinstall_hook_scores_lower_than_postinstall() -> None:
    document = _two_versions(_npm_version(scripts={"preinstall": "node x.js"}))

    result = assess_npm(document, "1.1.0", package_name="fixture-pkg", now=_NOW)

    assert result.reasons == ("install_hook_added:preinstall:+20",)


def test_npm_first_release() -> None:
    document = _packument({"1.0.0": _npm_version()}, {"1.0.0": "2026-01-01T00:00:00Z"})

    result = assess_npm(document, "1.0.0", package_name="fixture-pkg", now=_NOW)

    assert result.score == 15
    assert result.reasons == ("first_release:+15",)


def test_npm_typosquat_of_protected_name_scores_35() -> None:
    document = _two_versions(_npm_version())

    result = assess_npm(document, "1.1.0", package_name="lodahs", now=_NOW)

    assert result.score == 35
    assert result.reasons == ("name_similar_to:lodash:+35",)


def test_npm_scoped_and_separator_variants_are_normalised() -> None:
    document = _two_versions(_npm_version())

    result = assess_npm(document, "1.1.0", package_name="@evil/re-act", now=_NOW)

    assert result.reasons == ()
    assert result.score == 0


def test_npm_protected_name_itself_is_not_flagged() -> None:
    document = _two_versions(_npm_version())

    for name in NPM_PROTECTED_NAMES:
        result = assess_npm(document, "1.1.0", package_name=name, now=_NOW)
        assert not any(reason.startswith("name_similar_to") for reason in result.reasons)


def test_npm_publisher_and_maintainer_change_are_reported() -> None:
    previous = _npm_version("alice") | {"maintainers": [{"name": "alice"}]}
    current = _npm_version("mallory") | {"maintainers": [{"name": "mallory"}]}

    result = assess_npm(_two_versions(current, previous), "1.1.0", package_name="fixture-pkg")

    assert result.reasons == ("publisher_changed:+20", "maintainer_changed:+10")


def test_npm_update_category_cap_and_score_clamp() -> None:
    previous = _npm_version()
    current = _npm_version(
        "mallory",
        scripts={"postinstall": "a", "test": "b"},
        dependencies={f"dep{index}": "git+https://example.invalid/x" for index in range(4)},
        complete=False,
    )
    document = _two_versions(current, previous)

    result = assess_npm(document, "1.1.0", package_name="lodahs", now=_NOW)

    assert "update_category_cap:-8" in result.reasons
    assert "score_cap:-" in "".join(result.reasons)
    assert result.score == 100


def test_npm_update_category_cap_alone() -> None:
    previous = _npm_version()
    current = _npm_version(
        scripts={"postinstall": "a"},
        dependencies={f"dep{index}": "git+https://example.invalid/x" for index in range(4)},
    )

    result = assess_npm(_two_versions(current, previous), "1.1.0", package_name="fixture-pkg")

    # 25 hook + 8 added + 15 external = 48, capped at 40.
    assert result.score == 40
    assert "update_category_cap:-8" in result.reasons


def test_npm_release_burst_uses_six_hour_gap() -> None:
    versions = {f"1.0.{index}": _npm_version() for index in range(4)}
    times = {f"1.0.{index}": f"2026-01-01T0{index}:00:00Z" for index in range(4)}

    result = assess_npm(_packument(versions, times), "1.0.3", package_name="fixture-pkg")

    assert result.reasons == ("release_burst:4:+8",)


def test_npm_malformed_document_does_not_raise() -> None:
    result = assess_npm({"versions": "bad"}, "1.0.0", package_name="fixture-pkg")
    missing = assess_npm({"versions": {}}, "1.0.0", package_name="fixture-pkg")

    assert result.score is None
    assert result.reasons == ("scoring_failed:TypeError",)
    assert missing.score is None
    assert missing.reasons == ("scoring_failed:KeyError",)


def test_npm_metadata_missing_combo() -> None:
    document = _two_versions(_npm_version(complete=False))

    result = assess_npm(document, "1.1.0", package_name="fixture-pkg")

    assert result.score == 6 + 4 + 3 + 2 + 5
    assert "meta_combo_missing:4:+5" in result.reasons


def _pypi_info(**overrides: Any) -> dict[str, Any]:
    info: dict[str, Any] = {
        "name": "fixture",
        "version": "1.0.0",
        "project_urls": {"Source": "https://example.invalid/source"},
        "license": "MIT",
        "summary": "fixture",
        "requires_python": ">=3.12",
        "author_email": "test@example.com",
        "classifiers": ["Programming Language :: Python :: 3"],
    }
    return info | overrides


def _file(uploaded: str, *, yanked: bool = False) -> dict[str, Any]:
    return {
        "filename": "fixture-1.0.0.tar.gz",
        "upload_time_iso_8601": uploaded,
        "yanked": yanked,
    }


def test_pypi_first_release_from_releases_map() -> None:
    document = {
        "info": _pypi_info(),
        "urls": [],
        "releases": {"1.0.0": [_file("2026-01-01T00:00:00.000000Z")]},
    }

    result = assess_pypi(document, "1.0.0", package_name="fixture")

    assert result.reasons == ("first_release:+15",)


def test_pypi_later_version_is_not_first_release_even_without_upload_times() -> None:
    document = {
        "info": _pypi_info(version="1.0.0"),
        "urls": [],
        "releases": {
            "0.9.0": [{"filename": "fixture-0.9.0.tar.gz"}],
            "1.0.0": [_file("2026-01-01T00:00:00Z")],
        },
    }

    result = assess_pypi(document, "1.0.0", package_name="fixture")

    assert result.reasons == ()


def test_pypi_release_burst_derived_from_releases() -> None:
    releases = {f"1.0.{index}": [_file(f"2026-01-01T0{index}:00:00Z")] for index in range(4)}
    document = {"info": _pypi_info(version="1.0.3"), "urls": [], "releases": releases}

    result = assess_pypi(document, "1.0.3", package_name="fixture")

    assert result.score == 8
    assert result.reasons == ("release_burst:4:+8",)


def test_pypi_burst_ignores_versions_far_apart() -> None:
    document = {
        "info": _pypi_info(version="2.0.0"),
        "urls": [],
        "releases": {
            "1.0.0": [_file("2020-01-01T00:00:00Z")],
            "2.0.0": [_file("2026-01-01T00:00:00Z")],
        },
    }

    assert assess_pypi(document, "2.0.0", package_name="fixture").reasons == ()


def test_pypi_version_jump_of_ten_majors() -> None:
    document = {
        "info": _pypi_info(version="11.0.0"),
        "urls": [],
        "releases": {
            "1.0.0": [_file("2020-01-01T00:00:00Z")],
            "11.0.0": [_file("2026-01-01T00:00:00Z")],
        },
    }

    assert assess_pypi(document, "11.0.0", package_name="fixture").reasons == ("version_jump:+10",)


def test_pypi_yanked_release() -> None:
    document = {
        "info": _pypi_info(version="2.0.0"),
        "urls": [],
        "releases": {
            "1.0.0": [_file("2020-01-01T00:00:00Z")],
            "2.0.0": [_file("2026-01-01T00:00:00Z", yanked=True)],
        },
    }

    assert assess_pypi(document, "2.0.0", package_name="fixture").reasons == ("release_yanked:+5",)
    assert assess_pypi(document, "1.0.0", package_name="fixture").reasons == ()


def test_pypi_yanked_falls_back_to_urls_for_latest() -> None:
    document = {
        "info": _pypi_info(),
        "urls": [{"yanked": True}],
        "releases": {},
    }

    assert assess_pypi(document, "1.0.0", package_name="fixture").reasons == ("release_yanked:+5",)


def test_pypi_metadata_missing_combo_and_typosquat() -> None:
    document = {
        "info": {
            "name": "requsets",
            "version": "1.0.0",
            "project_urls": {},
            "license": "",
            "summary": "",
            "requires_python": None,
        },
        "urls": [{"yanked": False}],
        "releases": {"1.0.0": [_file("2020-01-01T00:00:00Z"), _file("2020-01-02T00:00:00Z")]},
    }

    result = assess_pypi(document, "1.0.0", package_name="requsets")

    assert "first_release:+15" in result.reasons
    assert "meta_combo_missing:6:+5" in result.reasons
    assert "name_similar_to:requests:+35" in result.reasons
    assert result.score == 15 + 6 + 4 + 3 + 2 + 4 + 3 + 5 + 35


def test_pypi_license_via_classifier_and_home_page() -> None:
    info = _pypi_info(
        project_urls={},
        home_page="https://example.invalid/project",
        license="",
        classifiers=["License :: OSI Approved :: MIT License"],
    )
    document = {
        "info": info,
        "urls": [],
        "releases": {
            "0.9.0": [_file("2019-01-01T00:00:00Z")],
            "1.0.0": [_file("2020-01-01T00:00:00Z")],
        },
    }

    assert assess_pypi(document, "1.0.0", package_name="fixture").score == 0


def test_pypi_license_expression_counts() -> None:
    info = _pypi_info(license="", license_expression="MIT")
    document = {
        "info": info,
        "urls": [],
        "releases": {
            "0.9.0": [_file("2019-01-01T00:00:00Z")],
            "1.0.0": [_file("2020-01-01T00:00:00Z")],
        },
    }

    assert assess_pypi(document, "1.0.0", package_name="fixture").score == 0


def test_pypi_protected_name_itself_is_not_flagged() -> None:
    document = {"info": _pypi_info(), "urls": [], "releases": {}}

    for name in PYPI_PROTECTED_NAMES:
        result = assess_pypi(document, "1.0.0", package_name=name)
        assert not any(reason.startswith("name_similar_to") for reason in result.reasons)


def test_pypi_malformed_document_does_not_raise() -> None:
    result = assess_pypi({"info": "bad", "urls": []}, "1.0.0", package_name="fixture")

    assert result.score is None
    assert result.reasons == ("scoring_failed:TypeError",)


def test_assessment_is_deterministic() -> None:
    npm_document = _two_versions(_npm_version("mallory", scripts={"postinstall": "x"}))
    pypi_document = {
        "info": _pypi_info(),
        "urls": [],
        "releases": {"1.0.0": [_file("2026-01-01T00:00:00Z")]},
    }

    assert assess_npm(npm_document, "1.1.0", package_name="lodahs", now=_NOW) == assess_npm(
        npm_document, "1.1.0", package_name="lodahs", now=_NOW
    )
    assert assess_pypi(pypi_document, "1.0.0", package_name="fixture") == assess_pypi(
        pypi_document, "1.0.0", package_name="fixture"
    )
