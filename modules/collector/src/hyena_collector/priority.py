"""Pure, metadata-only risk scoring that orders the download queue.

The score only decides which package is fetched first. It is never evidence for
a verdict and must not reach the model input or the verdict rules.

Ported from an earlier standalone collector's ``scoring.py`` and
``features.py``. Point values, reason strings, the update-category cap, the
Damerau-Levenshtein impersonation check and the 0..100 clamp are unchanged.
Trust, OIDC, criticality and demotion code is intentionally not ported.

PyPI timeline adaptation: the original code builds its release timeline from the
Simple Index API (``parse_pypi_index_timeline``). This module must not make an
extra request, so the same facts are derived from the ``releases`` map of the
project JSON (``GET /pypi/<name>/json``). The earliest ``upload_time_iso_8601``
of each version's files is that version's release time, and versions that have
at least one file play the role of the index ``versions`` list.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from packaging.version import InvalidVersion, Version

_logger = logging.getLogger(__name__)

NPM_PROTECTED_NAMES = (
    "react",
    "express",
    "lodash",
    "axios",
    "typescript",
    "next",
    "webpack",
    "eslint",
)
PYPI_PROTECTED_NAMES = (
    "requests",
    "numpy",
    "pandas",
    "django",
    "flask",
    "tensorflow",
    "torch",
    "boto3",
)

_INSTALL_HOOKS = frozenset({"preinstall", "install", "postinstall"})
_BURST_GAP = timedelta(hours=6)
_BURST_WINDOW = timedelta(hours=24)
_NPM_EXTERNAL_PREFIXES = ("http:", "https:", "git:", "git+", "github:", "file:", "ssh:")
_LICENSE_CLASSIFIER_PREFIX = "License ::"

_VersionTimes = list[tuple[str, datetime]]


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int | None
    reasons: tuple[str, ...]
    details: dict[str, Any] | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class _NpmFeatures:
    scripts_added: frozenset[str]
    scripts_command_changed: frozenset[str]
    dependencies_added: frozenset[str]
    dependencies_spec_changed: frozenset[str]
    dependencies_external_source_added: frozenset[str]
    maintainer_changed: bool
    publisher_changed: bool
    has_repository: bool
    has_license: bool
    readme_length: int
    description_length: int
    observed_release_burst: int
    is_first_release: bool
    version_jump: bool
    previous_version: str | None = None
    baseline_version: str | None = None


@dataclass(frozen=True, slots=True)
class _PypiFeatures:
    has_project_urls: bool
    has_license: bool
    description_length: int
    requires_python_specified: bool
    yanked: bool
    observed_release_burst: int
    is_first_release: bool
    version_jump: bool
    has_author_email: bool
    has_classifiers: bool


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _as_dict(value: object) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return {str(key): item for key, item in value.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    return None


def _as_list(value: object) -> list[Any] | None:
    if isinstance(value, list):
        return list(value)  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
    return None


def _canonical_scripts(value: object) -> dict[str, str]:
    table = _as_dict(value) or {}
    return {key: " ".join(str(command).split()) for key, command in table.items()}


def _canonical_dependencies(value: object) -> dict[str, str]:
    table = _as_dict(value) or {}
    return {key: str(spec) for key, spec in table.items()}


def _canonical_maintainers(value: object) -> frozenset[str]:
    entries = _as_list(value) or []
    names: set[str] = set()
    for entry in entries:
        table = _as_dict(entry)
        if table is not None:
            handle = table.get("name") or table.get("email")
        else:
            handle = entry if isinstance(entry, str) else None
        if handle:
            names.add(str(handle).casefold())
    return frozenset(names)


def _publisher(version_metadata: dict[str, Any]) -> str | None:
    table = _as_dict(version_metadata.get("_npmUser"))
    if table is None:
        return None
    handle = table.get("name") or table.get("email")
    return str(handle).casefold() if handle else None


def _external_source(specification: str) -> bool:
    normalized = specification.casefold().lstrip()
    return any(normalized.startswith(prefix) for prefix in _NPM_EXTERNAL_PREFIXES)


def _script_diff(
    current: dict[str, str], previous: dict[str, str]
) -> tuple[frozenset[str], frozenset[str]]:
    added = frozenset(current) - frozenset(previous)
    changed = frozenset(
        name for name, command in current.items() if name in previous and previous[name] != command
    )
    return added, changed


def _dependency_diff(
    current: dict[str, str], previous: dict[str, str]
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    added = frozenset(current) - frozenset(previous)
    changed = frozenset(
        name for name, spec in current.items() if name in previous and previous[name] != spec
    )
    external = frozenset(
        name
        for name, spec in current.items()
        if _external_source(spec)
        and (name in added or not _external_source(previous.get(name, "")))
    )
    return added, changed, external


def _stakeholder_changed(
    current: dict[str, Any], previous: dict[str, Any] | None
) -> tuple[bool, bool]:
    if previous is None:
        return False, False
    current_maintainers = current.get("maintainers")
    previous_maintainers = previous.get("maintainers")
    maintainers_changed = bool(
        isinstance(current_maintainers, list)
        and isinstance(previous_maintainers, list)
        and _canonical_maintainers(current_maintainers)
        != _canonical_maintainers(previous_maintainers)
    )
    current_publisher = _publisher(current)
    previous_publisher = _publisher(previous)
    publisher_changed = bool(
        current_publisher and previous_publisher and current_publisher != previous_publisher
    )
    return maintainers_changed, publisher_changed


def _burst_and_baseline(
    version_times: _VersionTimes, current_version: str
) -> tuple[list[str], str | None]:
    current_index = next(
        (index for index, (version, _) in enumerate(version_times) if version == current_version),
        None,
    )
    if current_index is None:
        return [current_version], None
    current_time = version_times[current_index][1]
    earliest = current_time - _BURST_WINDOW
    burst = [current_version]
    previous_time = current_time
    baseline_index = current_index - 1
    while baseline_index >= 0:
        version, published_at = version_times[baseline_index]
        if previous_time - published_at > _BURST_GAP or published_at < earliest:
            break
        burst.append(version)
        previous_time = published_at
        baseline_index -= 1
    burst.reverse()
    baseline = version_times[baseline_index][0] if baseline_index >= 0 else None
    return burst, baseline


def _detect_version_jump(current_version: str | None, previous_version: str | None) -> bool:
    """A major-version jump of 10 or more hints at dependency confusion."""
    if not current_version or not previous_version:
        return False
    try:
        current = Version(current_version)
        previous = Version(previous_version)
    except InvalidVersion:
        return False
    return current.major - previous.major >= 10


def _extract_npm_features(
    packument: dict[str, Any], current_version: str, now: datetime | None
) -> _NpmFeatures:
    now = now or datetime.now(UTC)
    versions_raw = packument.get("versions") or {}
    versions = _as_dict(versions_raw)
    if versions is None:
        raise TypeError("npm versions must be an object")
    current = _as_dict(versions.get(current_version))
    if current is None:
        raise KeyError(f"npm version metadata is missing: {current_version}")
    times = _as_dict(packument.get("time") or {})
    if times is None:
        raise TypeError("npm time must be an object")

    version_times: _VersionTimes = []
    for version in versions:
        published_at = _parse_time(times.get(version))
        if published_at is not None:
            version_times.append((version, published_at))
    version_times.sort(key=lambda item: item[1])

    previous_version: str | None = None
    for version, _ in version_times:
        if version == current_version:
            break
        previous_version = version
    previous = _as_dict(versions.get(previous_version)) if previous_version else None
    burst_versions, baseline_version = _burst_and_baseline(version_times, current_version)
    baseline = _as_dict(versions.get(baseline_version)) if baseline_version else None

    current_scripts = _canonical_scripts(current.get("scripts"))
    current_dependencies = _canonical_dependencies(current.get("dependencies"))

    script_added: frozenset[str] = frozenset()
    script_changed: frozenset[str] = frozenset()
    dependency_added: frozenset[str] = frozenset()
    dependency_changed: frozenset[str] = frozenset()
    dependency_external: frozenset[str] = frozenset()
    maintainer_changed = False
    publisher_changed = False
    for comparison in (previous, baseline):
        other_scripts = _canonical_scripts(comparison.get("scripts")) if comparison else {}
        added, changed = _script_diff(current_scripts, other_scripts)
        script_added |= added
        script_changed |= changed
        other_dependencies = (
            _canonical_dependencies(comparison.get("dependencies")) if comparison else {}
        )
        added_deps, changed_deps, external_deps = _dependency_diff(
            current_dependencies, other_dependencies
        )
        dependency_added |= added_deps
        dependency_changed |= changed_deps
        dependency_external |= external_deps
        maintainers, publisher = _stakeholder_changed(current, comparison)
        maintainer_changed = maintainer_changed or maintainers
        publisher_changed = publisher_changed or publisher

    current_time = _parse_time(times.get(current_version)) or now
    first_time = version_times[0][1] if version_times else current_time
    return _NpmFeatures(
        previous_version=previous_version,
        baseline_version=baseline_version,
        scripts_added=script_added,
        scripts_command_changed=script_changed,
        dependencies_added=dependency_added,
        dependencies_spec_changed=dependency_changed,
        dependencies_external_source_added=dependency_external,
        maintainer_changed=maintainer_changed,
        publisher_changed=publisher_changed,
        has_repository=bool(current.get("repository")),
        has_license=bool(current.get("license")),
        readme_length=len(str(current.get("readme") or packument.get("readme") or "")),
        description_length=len(str(current.get("description") or "")),
        observed_release_burst=len(burst_versions),
        is_first_release=(
            len(version_times) <= 1 or abs((current_time - first_time).total_seconds()) < 1
        ),
        version_jump=_detect_version_jump(current_version, previous_version),
    )


def _pypi_has_license(info: dict[str, Any]) -> bool:
    # PEP 639 fields and Trove classifiers count as an explicit license too.
    if info.get("license") or info.get("license_expression") or info.get("license_files"):
        return True
    classifiers = _as_list(info.get("classifiers"))
    if classifiers is not None:
        return any(str(item).startswith(_LICENSE_CLASSIFIER_PREFIX) for item in classifiers)
    return False


def _pypi_has_project_urls(info: dict[str, Any]) -> bool:
    # Legacy ``home_page`` alone still counts as a project URL.
    return bool(info.get("project_urls")) or bool(info.get("home_page"))


def _release_files(releases: dict[str, Any], version: str) -> list[dict[str, Any]]:
    files = _as_list(releases.get(version)) or []
    result: list[dict[str, Any]] = []
    for item in files:
        table = _as_dict(item)
        if table is not None:
            result.append(table)
    return result


def _pypi_timeline(releases: dict[str, Any]) -> tuple[frozenset[str], _VersionTimes]:
    """Derive (known versions, version times) from the project JSON ``releases``.

    ``known_versions`` are versions with at least one file, mirroring the index
    ``versions`` list. Times use the earliest upload time of a version's files;
    versions whose files all lack a time are absent from the times, exactly as
    in the index-based timeline.
    """
    known: set[str] = set()
    earliest: dict[str, datetime] = {}
    for version in releases:
        files = _release_files(releases, version)
        if not files:
            continue
        known.add(version)
        for entry in files:
            uploaded = _parse_time(entry.get("upload_time_iso_8601"))
            if uploaded is not None and (version not in earliest or uploaded < earliest[version]):
                earliest[version] = uploaded
    return frozenset(known), sorted(earliest.items(), key=lambda item: item[1])


def _extract_pypi_features(document: dict[str, Any], current_version: str) -> _PypiFeatures:
    # ``info`` describes the latest release; the integrated resolver resolves the
    # latest version, so the metadata-missing checks read it. If ``version`` is
    # not ``info.version`` the timeline facts still follow ``version`` while the
    # info-based checks describe the latest release.
    info = _as_dict(document.get("info") or {})
    urls = _as_list(document.get("urls") or [])
    releases = _as_dict(document.get("releases") or {})
    if info is None or urls is None or releases is None:
        raise TypeError("PyPI project metadata is malformed")

    known_versions, version_times = _pypi_timeline(releases)
    burst_versions, _baseline = _burst_and_baseline(version_times, current_version)
    is_first_release = current_version in known_versions and len(known_versions) == 1
    previous_version: str | None = None
    for version, _ in version_times:
        if version == current_version:
            break
        previous_version = version

    files = _release_files(releases, current_version)
    if not files and current_version == info.get("version"):
        files = [table for table in map(_as_dict, urls) if table is not None]

    author_email = str(info.get("author_email") or "").strip()
    classifiers = _as_list(info.get("classifiers"))
    return _PypiFeatures(
        has_project_urls=_pypi_has_project_urls(info),
        has_license=_pypi_has_license(info),
        description_length=len(str(info.get("summary") or "")),
        requires_python_specified=bool(info.get("requires_python")),
        yanked=any(bool(item.get("yanked")) for item in files),
        observed_release_burst=max(1, len(burst_versions)),
        is_first_release=is_first_release,
        version_jump=_detect_version_jump(current_version, previous_version),
        has_author_email=bool(author_email and "@" in author_email),
        has_classifiers=bool(classifiers),
    )


def _add(reasons: list[str], points: int, reason: str) -> int:
    if points:
        reasons.append(f"{reason}:+{points}")
    return points


def _normalized_name(value: str) -> str:
    leaf = value.rsplit("/", 1)[-1]
    return re.sub(r"[-_.]+", "", leaf).casefold()


def _damerau_levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous_previous: list[int] | None = None
    previous = list(range(len(right) + 1))
    for left_index, left_character in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_character in enumerate(right, start=1):
            value = min(
                current[right_index - 1] + 1,
                previous[right_index] + 1,
                previous[right_index - 1] + (left_character != right_character),
            )
            if (
                previous_previous is not None
                and left_index > 1
                and right_index > 1
                and left_character == right[right_index - 2]
                and left[left_index - 2] == right_character
            ):
                value = min(value, previous_previous[right_index - 2] + 1)
            current.append(value)
        previous_previous, previous = previous, current
    return previous[-1]


def _name_impersonation(
    package_name: str, protected_names: tuple[str, ...]
) -> tuple[int, str | None]:
    candidate = _normalized_name(package_name)
    if not 4 <= len(candidate) <= 100:
        return 0, None
    best: tuple[int, str] | None = None
    for protected_name in protected_names[:1000]:
        protected = _normalized_name(protected_name)
        if candidate == protected or len(protected) < 4:
            continue
        distance = _damerau_levenshtein(candidate, protected)
        if distance == 1:
            points = 35
        elif distance == 2 and min(len(candidate), len(protected)) >= 7:
            points = 25
        elif (
            len(candidate) > len(protected)
            and len(protected) >= 4
            and (candidate.startswith(protected) or candidate.endswith(protected))
        ):
            points = 15
        else:
            continue
        if best is None or points > best[0]:
            best = points, protected_name
    return (best[0], f"name_similar_to:{best[1]}") if best else (0, None)


def _burst_points(reasons: list[str], burst: int) -> int:
    if burst >= 10:
        return _add(reasons, 18, f"release_burst:{burst}")
    if burst >= 5:
        return _add(reasons, 12, f"release_burst:{burst}")
    if burst >= 3:
        return _add(reasons, 8, f"release_burst:{burst}")
    return 0


def _npm_score(features: _NpmFeatures, reasons: list[str]) -> int:
    score = 0
    if features.publisher_changed:
        score += _add(reasons, 20, "publisher_changed")
    if features.maintainer_changed:
        score += _add(reasons, 10, "maintainer_changed")

    update = 0
    install_added = features.scripts_added & _INSTALL_HOOKS
    if install_added:
        points = 25 if "postinstall" in install_added else 20
        update += _add(reasons, points, f"install_hook_added:{','.join(sorted(install_added))}")
    install_changed = features.scripts_command_changed & _INSTALL_HOOKS
    if install_changed:
        update += _add(reasons, 15, f"install_command_changed:{','.join(sorted(install_changed))}")
    other_changed = features.scripts_command_changed - _INSTALL_HOOKS
    if other_changed:
        update += _add(
            reasons,
            min(6, len(other_changed) * 3),
            f"script_command_changed:{','.join(sorted(other_changed))}",
        )
    if features.dependencies_added:
        update += _add(
            reasons,
            min(8, len(features.dependencies_added) * 2),
            f"dependencies_added:{len(features.dependencies_added)}",
        )
    if features.dependencies_spec_changed:
        update += _add(
            reasons,
            min(8, len(features.dependencies_spec_changed) * 2),
            f"dependency_specs_changed:{len(features.dependencies_spec_changed)}",
        )
    if features.dependencies_external_source_added:
        update += _add(
            reasons,
            min(15, len(features.dependencies_external_source_added) * 10),
            "external_dependency_added",
        )
    if update > 40:
        reasons.append(f"update_category_cap:-{update - 40}")
    score += min(update, 40)
    score += _burst_points(reasons, features.observed_release_burst)
    if features.is_first_release:
        score += _add(reasons, 15, "first_release")
    if features.version_jump:
        score += _add(reasons, 10, "version_jump")
    meta_missing = 0
    if not features.has_repository:
        score += _add(reasons, 6, "repository_missing")
        meta_missing += 1
    if features.readme_length == 0:
        score += _add(reasons, 4, "readme_missing")
        meta_missing += 1
    if not features.has_license:
        score += _add(reasons, 3, "license_missing")
        meta_missing += 1
    if features.description_length == 0:
        score += _add(reasons, 2, "description_missing")
        meta_missing += 1
    if meta_missing >= 3:
        score += _add(reasons, 5, f"meta_combo_missing:{meta_missing}")
    return score


def _pypi_score(features: _PypiFeatures, reasons: list[str]) -> int:
    score = _burst_points(reasons, features.observed_release_burst)
    if features.is_first_release:
        score += _add(reasons, 15, "first_release")
    if features.yanked:
        score += _add(reasons, 5, "release_yanked")
    if features.version_jump:
        score += _add(reasons, 10, "version_jump")
    meta_missing = 0
    if not features.has_project_urls:
        score += _add(reasons, 6, "project_urls_missing")
        meta_missing += 1
    if not features.has_license:
        score += _add(reasons, 4, "license_missing")
        meta_missing += 1
    if features.description_length == 0:
        score += _add(reasons, 3, "description_missing")
        meta_missing += 1
    if not features.requires_python_specified:
        score += _add(reasons, 2, "requires_python_missing")
        meta_missing += 1
    if not features.has_author_email:
        score += _add(reasons, 4, "author_email_missing")
        meta_missing += 1
    if not features.has_classifiers:
        score += _add(reasons, 3, "classifiers_missing")
        meta_missing += 1
    if meta_missing >= 3:
        score += _add(reasons, 5, f"meta_combo_missing:{meta_missing}")
    return score


def _finish(
    score: int, reasons: list[str], package_name: str, protected_names: tuple[str, ...]
) -> RiskAssessment:
    name_points, name_reason = _name_impersonation(package_name, protected_names)
    if name_reason:
        score += _add(reasons, name_points, name_reason)
    if score > 100:
        reasons.append(f"score_cap:-{score - 100}")
    return RiskAssessment(min(100, max(0, score)), tuple(reasons))


def _npm_priority_details(
    document: dict[str, Any],
    version: str,
    package_name: str,
    features: _NpmFeatures,
    now: datetime | None,
) -> dict[str, Any]:
    """Bounded display-only diff, using the exact comparisons that produced the score."""
    versions = _as_dict(document.get("versions")) or {}
    current = _as_dict(versions.get(version)) or {}
    scripts = _canonical_scripts(current.get("scripts"))
    raw_scripts = _as_dict(current.get("scripts")) or {}
    dependencies = _canonical_dependencies(current.get("dependencies"))
    items: list[dict[str, Any]] = []
    omitted = 0
    seen: set[str | None] = set()
    for comparison, previous_version in (
        ("previous", features.previous_version),
        ("burst_baseline", features.baseline_version),
    ):
        if previous_version in seen:
            continue
        seen.add(previous_version)
        previous = _as_dict(versions.get(previous_version)) if previous_version else None

        def add(
            rule: str,
            name: str,
            before: str | None,
            after: str | None,
            *,
            comparison: str = comparison,
            previous_version: str | None = previous_version,
            previous_available: bool = previous is not None,
        ) -> None:
            nonlocal omitted
            if len(items) >= 60:
                omitted += 1
                return
            truncated = len(name) > 200 or any(
                value is not None and len(value) > 1024 for value in (before, after)
            )
            items.append(
                {
                    "rule": rule,
                    "name": name[:200],
                    "before": before[:1024] if before is not None else None,
                    "after": after[:1024] if after is not None else None,
                    "comparison": comparison,
                    "previous_version": previous_version,
                    "previous_available": previous_available,
                    "truncated": truncated,
                }
            )

        maintainers_changed, publisher_changed = _stakeholder_changed(current, previous)
        if previous is not None and publisher_changed:
            add("publisher_changed", "publisher", _publisher(previous), _publisher(current))
        if previous is not None and maintainers_changed:
            add(
                "maintainer_changed",
                "maintainers",
                "\n".join(sorted(_canonical_maintainers(previous.get("maintainers")))),
                "\n".join(sorted(_canonical_maintainers(current.get("maintainers")))),
            )
        old_scripts = _canonical_scripts(previous.get("scripts")) if previous else {}
        raw_old_scripts = (_as_dict(previous.get("scripts")) or {}) if previous else {}
        added, changed = _script_diff(scripts, old_scripts)
        for name in sorted(added & _INSTALL_HOOKS):
            add("install_hook_added", name, None, str(raw_scripts[name]))
        for name in sorted(changed):
            rule = "install_command_changed" if name in _INSTALL_HOOKS else "script_command_changed"
            add(rule, name, str(raw_old_scripts[name]), str(raw_scripts[name]))
        old_deps = _canonical_dependencies(previous.get("dependencies")) if previous else {}
        added_deps, changed_deps, external_deps = _dependency_diff(dependencies, old_deps)
        for name in sorted(added_deps):
            add("dependencies_added", name, None, dependencies[name])
        for name in sorted(changed_deps):
            add("dependency_specs_changed", name, old_deps[name], dependencies[name])
        for name in sorted(external_deps):
            add("external_dependency_added", name, old_deps.get(name), dependencies[name])
    return {
        "schema_version": 1,
        "package_name": package_name,
        "package_version": version,
        "captured_at": (now or datetime.now(UTC)).isoformat(),
        "items": items,
        "omitted": omitted,
    }


def _priority_facts(
    details: dict[str, Any],
    document: dict[str, Any],
    version: str,
    package_name: str,
    reasons: tuple[str, ...],
    ecosystem: str,
) -> None:
    """Attach only scored facts from the already-fetched registry response."""
    keys = {reason.split(":", 1)[0] for reason in reasons}

    def add(
        rule: str, name: str, before: str | None, after: str | None, comparison: str = "fact"
    ) -> None:
        if len(details["items"]) >= 60:
            details["omitted"] += 1
            return
        details["items"].append(
            {
                "rule": rule,
                "name": name[:200],
                "before": before[:1024] if before is not None else None,
                "after": after[:1024] if after is not None else None,
                "comparison": comparison,
                "previous_version": None,
                "previous_available": before is not None,
                "truncated": len(name) > 200
                or any(value is not None and len(value) > 1024 for value in (before, after)),
            }
        )

    for reason in reasons:
        if reason.startswith("name_similar_to:"):
            protected = reason.rsplit(":", 1)[0].split(":", 1)[1]
            add("name_similar_to", "Package name comparison", package_name, protected, "name")
    if keys & {"release_burst", "version_jump"}:
        if ecosystem == "npm":
            times = _as_dict(document.get("time")) or {}
            timeline = [
                (name, stamp)
                for name in (_as_dict(document.get("versions")) or {})
                if (stamp := _parse_time(times.get(name))) is not None
            ]
            timeline.sort(key=lambda item: item[1])
        else:
            _, timeline = _pypi_timeline(_as_dict(document.get("releases")) or {})
        if "release_burst" in keys:
            burst, _ = _burst_and_baseline(timeline, version)
            stamps = dict(timeline)
            for name in burst:
                add("release_burst", name, None, stamps[name].isoformat())
        if "version_jump" in keys:
            previous = None
            for name, _ in timeline:
                if name == version:
                    break
                previous = name
            add("version_jump", "Version", previous, version, "version")
    if "release_yanked" in keys:
        files = _release_files(_as_dict(document.get("releases")) or {}, version)
        if not files and version == (_as_dict(document.get("info")) or {}).get("version"):
            files = [
                item for item in (_as_list(document.get("urls")) or []) if isinstance(item, dict)
            ]
        for item in files:
            if item.get("yanked"):
                add(
                    "release_yanked",
                    str(item.get("filename") or "File name not recorded"),
                    None,
                    str(item.get("yanked_reason") or "Withdrawal reason not recorded"),
                )


def assess_npm(
    document: dict[str, Any],
    version: str,
    *,
    package_name: str,
    protected_names: tuple[str, ...] = NPM_PROTECTED_NAMES,
    now: datetime | None = None,
) -> RiskAssessment:
    """Score an npm release from the full packument (``GET /<name>``)."""
    try:
        reasons: list[str] = []
        features = _extract_npm_features(document, version, now)
        result = _finish(_npm_score(features, reasons), reasons, package_name, protected_names)
    except Exception as exc:
        _logger.warning(
            "npm metadata scoring failed: package=%s version=%s error=%s",
            package_name,
            version,
            type(exc).__name__,
        )
        return RiskAssessment(None, (f"scoring_failed:{type(exc).__name__}",))
    # A display attachment must never change a score if it cannot be assembled.
    try:
        details = _npm_priority_details(document, version, package_name, features, now)
        _priority_facts(details, document, version, package_name, result.reasons, "npm")
    except Exception as exc:
        _logger.warning("npm priority details unavailable: %s", type(exc).__name__)
        details = None
    return RiskAssessment(result.score, result.reasons, details)


def assess_pypi(
    document: dict[str, Any],
    version: str,
    *,
    package_name: str,
    protected_names: tuple[str, ...] = PYPI_PROTECTED_NAMES,
) -> RiskAssessment:
    """Score a PyPI release from the project JSON (``GET /pypi/<name>/json``)."""
    try:
        reasons: list[str] = []
        features = _extract_pypi_features(document, version)
        result = _finish(_pypi_score(features, reasons), reasons, package_name, protected_names)
    except Exception as exc:
        _logger.warning(
            "pypi metadata scoring failed: package=%s error=%s",
            package_name,
            type(exc).__name__,
        )
        return RiskAssessment(None, (f"scoring_failed:{type(exc).__name__}",))

    try:
        details = {
            "schema_version": 1,
            "package_name": package_name,
            "package_version": version,
            "captured_at": datetime.now(UTC).isoformat(),
            "items": [],
            "omitted": 0,
        }
        _priority_facts(details, document, version, package_name, result.reasons, "pypi")
    except Exception as exc:
        _logger.warning("pypi priority details unavailable: %s", type(exc).__name__)
        details = None
    return RiskAssessment(result.score, result.reasons, details)
