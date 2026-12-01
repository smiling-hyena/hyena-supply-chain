"""Domains the package **states in its distribution** as its own, and opt-out telemetry.

The verdict rule promotes if the destination is "outside its own registry". But first-party telemetry is by definition
outside the registry, and is not derived from the package name either -- if the telemetry destination does not overlap the manifest's
`repository` in name,
`_talks_only_to_its_own_domain` cannot catch it and a false positive results.

Here we gather the **places the package itself declares as its own** (homepage, repository, bugs, author email domain;
for PyPI Home-page, Project-URL, Author-email) and emit them as facts. Nothing is derived from the name.
And we record separately whether the code sending to that destination **provides a way to turn it off** (DO_NOT_TRACK, --no-telemetry, a consent
file). Both are facts; whether to use them as an exemption is decided by the verdict policy.

The limit is explicit: attackers write manifests too. Confirming benign on this signal alone would let a hijacked package that
lists its own domain slip through. The condition that it matters only when there is a telemetry opt-out and **the observed destinations are all** that
domain lives on the verdict side (`semantic.py`).
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

# A URL that can be attached to any code file. Only the host is used.
_URL_HOST = re.compile(r"https?://([A-Za-z0-9._-]+\.[A-Za-z]{2,})", re.IGNORECASE)
_EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
# git+ssh://git@github.com/owner/repo, git@github.com:owner/repo.git
_GIT_HOST = re.compile(r"(?:git\+[a-z]+://|[a-z+]+://)?(?:[\w.-]+@)?([\w.-]+\.[A-Za-z]{2,})[:/]")
# Code hosting sites and issue trackers are not "first-party domains". They are shared
# places anyone can use, so traffic to such a domain is not first-party traffic just
# because the domain is listed here.
PUBLIC_FORGE_HOSTS = frozenset(
    {
        "github.com",
        "www.github.com",
        "gitlab.com",
        "bitbucket.org",
        "gitee.com",
        "codeberg.org",
        "sourceforge.net",
        "npmjs.com",
        "www.npmjs.com",
        "pypi.org",
        "readthedocs.io",
        "readthedocs.org",
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "users.noreply.github.com",
    }
)


def _clean_host(host: str) -> str:
    return host.strip().strip("/").lower().removeprefix("www.")


def _add(found: dict[str, list[str]], host: str | None, basis: str) -> None:
    if not host:
        return
    host = _clean_host(host)
    if not host or host in PUBLIC_FORGE_HOSTS or _clean_host(host) in PUBLIC_FORGE_HOSTS:
        return
    bases = found.setdefault(host, [])
    if basis not in bases:
        bases.append(basis)


def _host_of(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    match = _URL_HOST.search(value) or _GIT_HOST.search(value)
    return match.group(1) if match else None


def npm_declared_domains(package_json: dict[str, Any]) -> dict[str, list[str]]:
    """Domain declared by package.json -> which field it came from."""

    found: dict[str, list[str]] = {}
    _add(found, _host_of(package_json.get("homepage")), "homepage")
    repository = package_json.get("repository")
    if isinstance(repository, dict):
        _add(found, _host_of(repository.get("url")), "repository")
    else:
        _add(found, _host_of(repository), "repository")
    bugs = package_json.get("bugs")
    if isinstance(bugs, dict):
        _add(found, _host_of(bugs.get("url")), "bugs")
    else:
        _add(found, _host_of(bugs), "bugs")
    for key in ("author", "publisher"):
        person = package_json.get(key)
        email = person.get("email") if isinstance(person, dict) else person
        if isinstance(email, str):
            match = _EMAIL_DOMAIN.search(email)
            _add(found, match.group(1) if match else None, f"{key}_email")
    return found


_METADATA_FIELDS = {
    "home-page": "home_page",
    "project-url": "project_url",
    "author-email": "author_email",
    "maintainer-email": "maintainer_email",
}


def pypi_declared_domains(metadata_text: str) -> dict[str, list[str]]:
    """Domain declared by PyPI METADATA/PKG-INFO -> which header it came from.

    Reads only the header part (up to the first blank line). The body is the README, so links
    in it are not the package declaring its own place.
    """

    found: dict[str, list[str]] = {}
    for line in metadata_text.splitlines():
        if not line.strip():
            break
        name, separator, value = line.partition(":")
        if not separator:
            continue
        basis = _METADATA_FIELDS.get(name.strip().lower())
        if basis is None:
            continue
        if basis.endswith("_email"):
            match = _EMAIL_DOMAIN.search(value)
            _add(found, match.group(1) if match else None, basis)
        else:
            _add(found, _host_of(value), basis)
    return found


def read_pypi_metadata(root: Path, file_paths: list[str]) -> str:
    """Body of the distribution METADATA or PKG-INFO. Empty string if absent."""

    for relative in sorted(file_paths):
        name = PurePosixPath(relative).name
        if name not in ("METADATA", "PKG-INFO"):
            continue
        path = root / relative
        try:
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
                continue
            return resolved.read_text(encoding="utf-8", errors="replace")[:100_000]
        except OSError:
            continue
    return ""


# Ways to turn it off. If any one is present, the transmission is one "the user can block".
# This list is what separates real opt-out from something that is merely named telemetry.
_OPT_OUT_MARKERS = (
    "DO_NOT_TRACK",
    "DISABLE_TELEMETRY",
    "TELEMETRY_DISABLED",
    "NO_TELEMETRY",
    "--no-telemetry",
    "disableTelemetry",
    "telemetryDisabled",
    "optOut",
    "opt_out",
    "hasConsent",
    "telemetryConsent",
)
_TELEMETRY_NAME = re.compile(r"telemetry|analytics|metrics|usage[-_]?stats", re.IGNORECASE)


def telemetry_evidence(rel_path: str, text: str) -> dict[str, object] | None:
    """Whether this file sends opt-out-capable telemetry. `None` if not.

    A name containing telemetry means nothing by itself. The **way to turn it off** and the
    **destination** must both be present to make it a fact. Without a destination there is
    nothing for the verdict to exempt, and without a way to turn it off it is just sending.
    """

    head = text[:200_000]
    if not (_TELEMETRY_NAME.search(rel_path) or _TELEMETRY_NAME.search(head)):
        return None
    opt_outs = [marker for marker in _OPT_OUT_MARKERS if marker in head]
    if not opt_outs:
        return None
    hosts = sorted({_clean_host(host) for host in _URL_HOST.findall(head)})
    hosts = [host for host in hosts if host not in PUBLIC_FORGE_HOSTS]
    if not hosts:
        return None
    return {"location": rel_path, "hosts": hosts, "opt_out": opt_outs}
