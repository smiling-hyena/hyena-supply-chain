"""Manifest metadata must not interrupt a package scan."""

import json
from pathlib import Path

import pytest
from hyena_sast import analyze_package_dir
from hyena_sast.npm_manifest import version_is_outlier


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        (None, False),
        ("", False),
        ("1.2.3", False),
        ("49.999.999", False),
        ("50.0.0", True),
        ("1989.0.0", True),
        ("1990.1.1", False),
        ("2026.9.10", False),
        ("2100.12.31", False),
        ("2101.0.0", True),
        ("50.0.0-beta+build", True),
        ("1.x.3", False),
        ("v50.0.0", False),
        # Arabic-Indic digits on purpose: Unicode decimals the version parser must accept.
        pytest.param("٥٠.0.0", True, id="unicode-decimal-major"),  # noqa: RUF001
        pytest.param("٠" * 5000 + "2026.1.1", False, id="unicode-padded-calver"),  # noqa: RUF001
        pytest.param("².0.0", False, id="non-decimal-digit"),
        pytest.param("1.².0", False, id="invalid-minor"),
        pytest.param("9" * 5000 + ".0.0", True, id="huge-major"),
        pytest.param("1." + "9" * 5000 + ".0", False, id="huge-minor"),
        pytest.param("0" * 5000 + "2026.1.1", False, id="padded-calver"),
        pytest.param("0" * 5000 + "1.0.0", False, id="padded-small-major"),
    ],
)
def test_version_outlier_only_needs_bounded_major(version: str | None, expected: bool) -> None:
    assert version_is_outlier(version) is expected


@pytest.mark.parametrize(
    "version",
    [
        pytest.param("².0.0", id="non-decimal-digit"),
        pytest.param("1." + "9" * 5000 + ".0", id="huge-minor"),
    ],
)
def test_unusual_version_does_not_abort_npm_scan(tmp_path: Path, version: str) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "fixture-pkg", "version": version}), encoding="utf-8"
    )
    report = analyze_package_dir(tmp_path)
    assert report.name == "fixture-pkg"
    assert report.version == version
    assert not report.version_outlier
