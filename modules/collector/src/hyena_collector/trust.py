"""Fetch registry-owned provenance and verify its package and digest binding."""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import Version

# The predicate is a plain string; keeping it here lets the collector import this module
# without loading sigstore, cryptography and pypi-attestations. Those load on the first
# verification, so a deployment without HYENA_CRITICALITY_SNAPSHOT never imports them.
PYPI_PUBLISH_PREDICATE = "https://docs.pypi.org/attestations/publish/v1"


def verify_npm(proof: dict, name: str, version: str, integrity: str) -> dict:
    from hyena_collector.provenance import verify_npm as verify

    return verify(proof, name, version, integrity)


def verify_pypi(proof: dict, filename: str, digest: str, publisher: dict) -> dict:
    from hyena_collector.provenance import verify_pypi as verify

    return verify(proof, filename, digest, publisher)


TRUST_TIMEOUT_SECONDS = 20.0
MAX_TRUST_BYTES = 8 * 1024 * 1024
TrustReader = Callable[[str, str], dict[str, Any]]


def read_trust_json(url: str, accept: str) -> dict[str, Any]:
    """Read only npm/PyPI registry proof endpoints, with a response-size cap."""

    parsed = urlsplit(url)
    host = (parsed.hostname or "").casefold().rstrip(".")
    if parsed.scheme != "https" or host not in {"registry.npmjs.org", "pypi.org"}:
        raise ValueError("provenance URL is outside the registry allowlist")
    request = urllib.request.Request(
        url,
        headers={"Accept": accept, "User-Agent": "hyena-collector/0.1"},
    )
    with urllib.request.urlopen(request, timeout=TRUST_TIMEOUT_SECONDS) as response:
        if response.status != 200:
            raise RuntimeError(f"registry proof returned status {response.status}")
        body = response.read(MAX_TRUST_BYTES + 1)
    if len(body) > MAX_TRUST_BYTES:
        raise ValueError("registry provenance exceeded the response size cap")
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError("registry provenance is not a JSON object")
    return payload


def collect(status: str = "absent", **details: Any) -> dict[str, Any]:
    return {
        "verification_status": (
            "absent"
            if status.startswith("absent")
            else ("invalid" if status in {"invalid", "mismatch"} else "unknown")
        ),
        "registry_binding_verified": False,
        "publisher_auth": "unknown",
        "publisher_verification": "not_verified",
        "provenance_status": status,
        **details,
    }


def npm_trust(
    metadata: dict[str, Any],
    read: TrustReader,
    package_name: str,
    version: str,
) -> dict[str, Any]:
    user = metadata.get("_npmUser")
    publisher = user.get("trustedPublisher") if isinstance(user, dict) else None
    if publisher is None:
        return collect("absent")
    # The registry writes oidcConfigId both with and without an `oidc:` prefix. It is an
    # opaque label, not proof: the publisher identity is established by the Sigstore
    # verification below.
    config_id = publisher.get("oidcConfigId") if isinstance(publisher, dict) else None
    if (
        not isinstance(publisher, dict)
        or publisher.get("id") != "github"
        or not isinstance(config_id, str)
        or not config_id.removeprefix("oidc:").strip()
    ):
        return collect("invalid")
    distribution = metadata.get("dist")
    if not isinstance(distribution, dict):
        return collect("invalid")
    attestations = distribution.get("attestations")
    expected = "https://registry.npmjs.org/-/npm/v1/attestations/" + quote(
        package_name + "@" + version,
        safe="@",
    )
    if not isinstance(attestations, dict) or not attestations.get("url"):
        return collect("absent", publisher_verification="registry_confirmed")
    try:
        actual = urlsplit(attestations["url"])
        valid_url = (
            actual.scheme == "https"
            and actual.netloc == "registry.npmjs.org"
            and not actual.query
            and not actual.fragment
            and unquote(actual.path) == unquote(urlsplit(expected).path)
        )
    except (TypeError, ValueError):
        valid_url = False
    if not valid_url:
        return collect("invalid", trust_check_error="unexpected_provenance_url")
    try:
        payload = read(expected, "application/json")
        failure = collect("absent", trust_check_error="no_slsa_attestation")
        entries = payload.get("attestations")
        if not isinstance(entries, list):
            return collect("invalid")
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("predicateType") not in {
                "https://slsa.dev/provenance/v1",
                "https://slsa.dev/provenance/v0.2",
            }:
                continue
            try:
                verified = verify_npm(
                    entry["bundle"], package_name, version, str(distribution.get("integrity") or "")
                )
                return {
                    **collect("present"),
                    **verified,
                    "provenance_url": expected,
                    "publisher_config_id": publisher["oidcConfigId"],
                }
            except Exception as error:
                failure = collect("invalid", trust_check_error=type(error).__name__)
        return failure
    except urllib.error.HTTPError as error:
        return collect(
            "absent" if error.code == 404 else "error",
            trust_check_error=None if error.code == 404 else f"http_{error.code}",
        )
    except Exception as error:
        return collect("error", trust_check_error=type(error).__name__)


def _decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("missing base64 field")
    return base64.b64decode(value, validate=True)


def _publish_identity(payload: Any, filename: str, digest: str) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or type(payload.get("version")) is not int:
        return None
    if payload["version"] != 1 or not isinstance(payload.get("attestation_bundles"), list):
        return None
    failure = None
    for bundle in payload["attestation_bundles"]:
        try:
            publisher = bundle["publisher"]
            attestations = bundle["attestations"]
            if (
                not isinstance(publisher, dict)
                or not isinstance(publisher.get("kind"), str)
                or not publisher["kind"].strip()
                or "claims" not in publisher
                or not (publisher["claims"] is None or isinstance(publisher["claims"], dict))
                or not isinstance(attestations, list)
            ):
                continue
        except (KeyError, TypeError):
            continue
        for attestation in attestations:
            try:
                if type(attestation.get("version")) is not int or attestation["version"] != 1:
                    continue
                envelope = attestation["envelope"]
                material = attestation["verification_material"]
                if not _decode(envelope["signature"]) or not _decode(material["certificate"]):
                    continue
                entries = material["transparency_entries"]
                if (
                    not isinstance(entries, list)
                    or not entries
                    or not all(isinstance(entry, dict) and entry for entry in entries)
                ):
                    continue
                statement = json.loads(_decode(envelope["statement"]))
                if (
                    statement.get("_type") != "https://in-toto.io/Statement/v1"
                    or statement.get("predicateType") != PYPI_PUBLISH_PREDICATE
                    or "predicate" not in statement
                    or statement["predicate"] is not None
                ):
                    continue
                subjects = statement["subject"]
                if (
                    isinstance(subjects, list)
                    and len(subjects) == 1
                    and subjects[0]["name"] == filename
                    and subjects[0]["digest"]["sha256"].casefold() == digest
                ):
                    return verify_pypi(attestation, filename, digest, publisher)
            except Exception as error:
                failure = collect("invalid", trust_check_error=type(error).__name__)
    return failure


def pypi_trust(
    read: TrustReader,
    package_name: str,
    version: str,
    item: dict[str, Any],
    index_file: dict[str, Any] | None,
) -> dict[str, Any]:
    if not index_file:
        return collect("absent_or_not_indexed")
    filename = item["filename"]
    try:
        parsed = (
            parse_wheel_filename(filename)
            if filename.endswith(".whl")
            else parse_sdist_filename(filename)
        )
        if parsed[0] != canonicalize_name(package_name) or parsed[1] != Version(version):
            return collect("mismatch", trust_check_error="filename_package_version_mismatch")
    except ValueError:
        return collect("invalid", trust_check_error="unsupported_distribution_filename")
    digest = (item.get("digests") or {}).get("sha256")
    provenance_url = index_file.get("provenance")
    expected_url = (
        "https://pypi.org/integrity/"
        + "/".join(quote(part, safe="") for part in (package_name, version, filename))
        + "/provenance"
    )
    if not isinstance(provenance_url, str) or provenance_url != expected_url:
        return collect("invalid", trust_check_error="unexpected_provenance_url")
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)
        or str(index_file.get("sha256", "")).casefold() != digest.casefold()
    ):
        return collect("mismatch", trust_check_error="registry_sha256_mismatch")
    try:
        payload = read(provenance_url, "application/vnd.pypi.integrity.v1+json")
        publisher = _publish_identity(payload, filename, digest.casefold())
    except urllib.error.HTTPError as error:
        return collect(
            "absent" if error.code == 404 else "error",
            trust_check_error=None if error.code == 404 else f"http_{error.code}",
            provenance_url=provenance_url,
        )
    except Exception as error:
        return collect(
            "error", trust_check_error=type(error).__name__, provenance_url=provenance_url
        )
    if publisher is None:
        return collect("invalid", provenance_url=provenance_url)
    return {
        **collect("present"),
        **publisher,
        "provenance_url": provenance_url,
        "attestation_predicate": PYPI_PUBLISH_PREDICATE,
        "registry_subject_sha256": digest.casefold(),
    }
