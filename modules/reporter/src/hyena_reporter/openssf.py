"""Build reviewable OpenSSF malicious-package drafts from analysis reports.

This module deliberately stops before submission.  It turns a completed
``AnalysisReport`` into deterministic, locally reviewable files and never
opens a pull request or contacts a registry.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import uuid4

from hyena_contracts import (
    AnalysisReport,
    ArtifactIntegrityStatus,
    ArtifactStatus,
    Ecosystem,
    HumanReviewOutcome,
    HumanReviewStatus,
    SignalEnvelope,
    StageOutcome,
    VerdictLabel,
)

OPENSSF_SCHEMA_VERSION = "1.7.4"
OPENSSF_DETAILS_MARKER = "_-= Per source details. Do not edit below this line.=-_"
_ALLOWED_REFERENCE_TYPES = {
    "ADVISORY",
    "ARTICLE",
    "DETECTION",
    "DISCUSSION",
    "EVIDENCE",
    "PACKAGE",
    "REPORT",
    "WEB",
}
_RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_PYPI_NORMALIZE = re.compile(r"[-_.]+")
_PYPI_CANONICAL_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_NPM_COMPONENT = re.compile(r"^[A-Za-z0-9._~-]+$")
_PUBLIC_VERSION = re.compile(r"^[A-Za-z0-9._+!~-]+$")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SECRET_PATTERNS = (
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|secret)"
        r"\s*[:=]\s*['\"]?[^\s'\"&]+"
    ),
)
_LOCAL_PATH_PATTERNS = (
    re.compile(r"(?i)\b[A-Z]:\\[^\s'\"<>|]+"),
    re.compile(r"\\\\[^\\\s]+\\[^\s'\"<>|]+"),
    re.compile(
        r"(?<![A-Za-z0-9])/(?:home|Users|tmp|var/tmp|opt|workspace|root|srv|mnt|data)/"
        r"[^\s'\"<>|]+"
    ),
    re.compile(r"(?i)\b(?:artifact|file)://[^\s'\"<>]+"),
    re.compile(
        r"(?i)\bhttps?://(?:localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|"
        r"192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
        r"[^/\s]+\.local)(?::\d+)?[^\s'\"<>]*"
    ),
)


_IOC_SOURCES = {"PACKAGE_ARCHIVE", "DROPPED", "IN_MEMORY"}
_IOC_HEX_DIGESTS = {"md5": 32, "sha1": 40, "sha256": 64}
_IOC_FUZZY_DIGESTS = {"tlsh", "ssdeep"}
_IOC_NOTE_LIMIT = 512
_IOC_PATH_LIMIT = 1_024
_IOC_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
# A name under one of these never belongs to a package's operator; it is the sandbox,
# the analyst's own machine, or a documentation placeholder.
_PRIVATE_TLDS = {"local", "localhost", "internal", "home", "lan", "invalid", "test", "example"}


class OpenSsfDraftError(ValueError):
    """The report cannot safely be converted to an OpenSSF draft."""


@dataclass(frozen=True)
class ReviewConfirmation:
    """A person's recorded decision, for a report the pipeline itself left short.

    The pipeline's own label is what a draft normally rests on.  A reviewer who reads
    the archive can be right where the pipeline stopped at ``suspicious``, but that
    reversal is a different claim, so it is carried explicitly instead of being read
    out of the report: the reviewer and the review date are written into the public
    text and into the manifest, and a draft never silently inherits a human decision.
    """

    reviewer: str
    reviewed_on: str

    def __post_init__(self) -> None:
        name = _sanitize_text(self.reviewer, limit=200)
        if (
            not name
            or name != self.reviewer.strip()
            or "\n" in self.reviewer
            or "\r" in self.reviewer
            or _contains_private_material(name)
        ):
            raise OpenSsfDraftError("reviewer name is empty or contains private material")
        try:
            parsed = date.fromisoformat(self.reviewed_on)
        except (TypeError, ValueError) as exc:
            raise OpenSsfDraftError("review date must be an ISO date (YYYY-MM-DD)") from exc
        if parsed.isoformat() != self.reviewed_on:
            raise OpenSsfDraftError("review date must be an ISO date (YYYY-MM-DD)")


def review_basis_line(label: VerdictLabel, confirmation: ReviewConfirmation) -> str:
    """State, in the public text, that a person and not the pipeline made this call."""

    return (
        f"Basis: automated analysis scored this package `{label.value}` and did not confirm "
        f"it; {_public_inline(confirmation.reviewer, limit=200)} reviewed the archive and the "
        f"observations below, and confirmed the package malicious on {confirmation.reviewed_on}."
    )


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        rendered = json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise OpenSsfDraftError(f"draft is not strict JSON: {exc}") from exc
    return (rendered + "\n").encode("utf-8")


def _utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise OpenSsfDraftError("report timestamp must be timezone-aware")
    normalized = value.astimezone(UTC).replace(microsecond=0)
    return normalized.strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_url(value: str) -> str:
    try:
        parts = urlsplit(value)
    except ValueError:
        return "[redacted-invalid-url]"
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return "[redacted-invalid-url]"
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        return "[redacted-invalid-url]"
    if port:
        host = f"{host}:{port}"
    query_items: list[str] = []
    for item in parts.query.split("&") if parts.query else []:
        key, separator, raw_value = item.partition("=")
        if re.search(r"(?i)(token|key|secret|password|signature|credential)", key):
            query_items.append(f"{key}=[redacted]")
        else:
            query_items.append(key + (separator + raw_value if separator else ""))
    fragment = parts.fragment
    if re.search(r"(?i)(token|key|secret|password|signature|credential)", fragment):
        fragment = "[redacted]"
    return urlunsplit((parts.scheme, host, parts.path, "&".join(query_items), fragment))


def _sanitize_text(value: object, *, limit: int = 2_000) -> str:
    text = str(value)
    if OPENSSF_DETAILS_MARKER in text:
        raise OpenSsfDraftError("input contains OpenSSF's reserved merge marker")
    text = _CONTROL_CHARS.sub(" ", text)
    text = re.sub(
        r"(?i)\bhttps?://[^\s/@:]+:[^\s/@]+@[^\s]+",
        "[redacted-credentialed-url]",
        text,
    )
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[redacted-secret]", text)
    for pattern in _LOCAL_PATH_PATTERNS:
        text = pattern.sub("[redacted-local-path]", text)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def _contains_private_material(value: str) -> bool:
    if OPENSSF_DETAILS_MARKER in value or _CONTROL_CHARS.search(value):
        return True
    if re.search(r"(?i)\bhttps?://[^\s/@:]+:[^\s/@]+@", value):
        return True
    return any(pattern.search(value) for pattern in (*_SECRET_PATTERNS, *_LOCAL_PATH_PATTERNS))


def _safe_location(value: str) -> str:
    sanitized = _sanitize_text(value, limit=300).replace("\r", " ").replace("\n", " ")
    if sanitized.startswith("[redacted-"):
        return sanitized
    if "://" in sanitized or "\\" in sanitized:
        return "[redacted-local-path]"
    path = PurePosixPath(sanitized)
    if path.is_absolute() or ".." in path.parts:
        return "[redacted-local-path]"
    return sanitized


def _neutralize_markdown(value: str) -> str:
    return value.translate(
        str.maketrans(
            {
                "`": "'",
                "[": r"\[",
                "]": r"\]",
                "(": r"\(",
                ")": r"\)",
                "!": r"\!",
            }
        )
    )


def _public_inline(value: object, *, limit: int = 2_000) -> str:
    text = _neutralize_markdown(_sanitize_text(value, limit=limit))
    text = re.sub(r"(?i)\bhttps://", "hxxps://", text)
    text = re.sub(r"(?i)\bhttp://", "hxxp://", text)
    return re.sub(r"\s+", " ", text).strip()


def _normalized_path_parts(ecosystem: Ecosystem, raw_name: str) -> tuple[str, ...]:
    name = raw_name.strip()
    if (
        not name
        or len(name) > 300
        or name != raw_name
        or any(character.isspace() for character in name)
        or _CONTROL_CHARS.search(name)
        or "\\" in name
        or ":" in name
    ):
        raise OpenSsfDraftError("package name is unsafe for an OpenSSF path")
    if ecosystem is Ecosystem.PYPI:
        if "/" in name:
            raise OpenSsfDraftError("PyPI package names cannot contain path separators")
        normalized = _PYPI_NORMALIZE.sub("-", name).casefold()
        if not _PYPI_CANONICAL_NAME.fullmatch(normalized):
            raise OpenSsfDraftError("PyPI package name normalizes to an unsafe path")
        return (normalized,)
    if ecosystem is Ecosystem.NPM:
        parts = name.split("/")
        if name.startswith("@"):
            if len(parts) != 2 or not parts[0][1:] or not parts[1]:
                raise OpenSsfDraftError("scoped npm names must have the form @scope/name")
            npm_components = (parts[0][1:], parts[1])
        elif len(parts) != 1:
            raise OpenSsfDraftError("unscoped npm names cannot contain path separators")
        else:
            npm_components = (parts[0],)
        unsafe_component = any(
            part in {"", ".", ".."} or part.endswith((".", " ")) for part in parts
        ) or any(not _NPM_COMPONENT.fullmatch(part) for part in npm_components)
        if unsafe_component:
            raise OpenSsfDraftError("npm package name contains an unsafe path component")
        return tuple(part.casefold() for part in parts)
    raise OpenSsfDraftError(f"unsupported ecosystem: {ecosystem}")


def _package_parts(report: AnalysisReport) -> tuple[str, tuple[str, ...]]:
    package = report.artifact.package
    ecosystem = "PyPI" if package.ecosystem is Ecosystem.PYPI else "npm"
    return ecosystem, _normalized_path_parts(package.ecosystem, package.name)


def _validate_version(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise OpenSsfDraftError("package version must be non-empty text")
    if (
        len(value) > 300
        or value != value.strip()
        or any(character.isspace() for character in value)
        or _CONTROL_CHARS.search(value)
        or _contains_private_material(value)
        or not _PUBLIC_VERSION.fullmatch(value)
    ):
        raise OpenSsfDraftError("package version is unsafe for a public draft")
    return value


def _registry_reference(report: AnalysisReport) -> str:
    package = report.artifact.package
    version = package.version or ""
    if package.ecosystem is Ecosystem.NPM:
        name = quote(package.name, safe="@/")
        return f"https://www.npmjs.com/package/{name}/v/{quote(version, safe='')}"
    normalized = _PYPI_NORMALIZE.sub("-", package.name).casefold()
    return f"https://pypi.org/project/{quote(normalized, safe='')}/{quote(version, safe='')}/"


def _all_signals(report: AnalysisReport) -> dict[str, tuple[str, SignalEnvelope]]:
    result: dict[str, tuple[str, SignalEnvelope]] = {}
    for stage, bundle in (("SAST", report.sast_signals), ("DAST", report.dast_signals)):
        for signal in bundle.signals:
            result[str(signal.signal_id)] = (stage, signal)
    return result


def _cited_signals(report: AnalysisReport) -> list[tuple[str, SignalEnvelope]]:
    available = _all_signals(report)
    cited: list[tuple[str, SignalEnvelope]] = []
    for signal_id in report.final_verdict.evidence_signal_ids:
        item = available.get(str(signal_id))
        if item is None:
            raise OpenSsfDraftError(f"final verdict cites unknown signal {signal_id}")
        cited.append(item)
    return cited


# A person has looked at the report and did not confirm it. A public draft would put
# a claim the reviewer already rejected, or could not support, one step from submission.
_REVIEW_OUTCOMES_THAT_BLOCK_A_DRAFT = {
    HumanReviewOutcome.FALSE_POSITIVE: "a reviewer judged this report a false positive",
    HumanReviewOutcome.INCONCLUSIVE: "a reviewer could not confirm this report",
}


def _reviewer_confirmed(report: AnalysisReport) -> bool:
    return (
        report.human_review_status is HumanReviewStatus.COMPLETED
        and report.human_review_outcome is HumanReviewOutcome.CONFIRMED_MALICIOUS
    )


def _require_named_basis(report: AnalysisReport, confirmation: ReviewConfirmation | None) -> None:
    """A draft the pipeline did not confirm must say, publicly, who confirmed it."""

    if report.final_verdict.label is VerdictLabel.MALICIOUS or confirmation is not None:
        return
    raise OpenSsfDraftError(
        "this report rests on a human review, not on the pipeline's own verdict; publishing "
        "it needs that review named (reviewer and review date)"
    )


def _require_reportable_candidate(report: AnalysisReport) -> list[tuple[str, SignalEnvelope]]:
    artifact = report.artifact
    outcome = report.human_review_outcome
    if outcome is not None and outcome in _REVIEW_OUTCOMES_THAT_BLOCK_A_DRAFT:
        raise OpenSsfDraftError(
            f"no submission draft: {_REVIEW_OUTCOMES_THAT_BLOCK_A_DRAFT[outcome]}"
        )
    # The pipeline's own verdict is one way in. A reviewer who read the archive and
    # recorded `confirmed_malicious` is the other: the pipeline stopping at `suspicious`
    # is a limit of the rules, not a finding that the package is clean.
    if report.final_verdict.label is not VerdictLabel.MALICIOUS and not _reviewer_confirmed(report):
        raise OpenSsfDraftError(
            "a submission draft needs a final malicious verdict or a completed review that "
            "confirmed the package malicious"
        )
    if artifact.status is not ArtifactStatus.AVAILABLE:
        raise OpenSsfDraftError("submission draft requires an available artifact")
    _validate_version(artifact.package.version)
    if not artifact.sha256 or artifact.artifact_reference is None:
        raise OpenSsfDraftError("submission draft requires a verified artifact SHA-256")
    if artifact.artifact_reference.integrity_status is not ArtifactIntegrityStatus.VERIFIED:
        raise OpenSsfDraftError("artifact reference did not pass integrity verification")
    cited = _cited_signals(report)
    if not cited:
        raise OpenSsfDraftError("final malicious verdict must cite at least one signal")
    if not any(signal.evidence for _, signal in cited):
        raise OpenSsfDraftError("at least one cited signal must contain inspectable evidence")
    _package_parts(report)
    _sanitize_text(report.final_verdict.rationale)
    return cited


def _evidence_location(signal: SignalEnvelope) -> str:
    if not signal.evidence:
        return "signal payload only (no file location)"
    evidence = signal.evidence[0]
    location = _safe_location(evidence.location)
    if evidence.line_start is not None:
        location += f":{evidence.line_start}"
        if evidence.line_end is not None and evidence.line_end != evidence.line_start:
            location += f"-{evidence.line_end}"
    return location


def _dast_coverage(report: AnalysisReport) -> str:
    bundle = report.dast_signals
    if bundle.outcome is StageOutcome.SUCCEEDED:
        return "DAST completed successfully; its cited observations are listed above."
    if bundle.outcome is StageOutcome.PARTIAL:
        return "DAST completed only partially; absence of an observation is not negative evidence."
    if bundle.outcome is StageOutcome.SKIPPED:
        return "DAST was skipped; this draft relies on static and other available evidence."
    return (
        f"DAST outcome was {bundle.outcome.value}; dynamic coverage is incomplete and must not "
        "be interpreted as benign behavior."
    )


def _details(
    report: AnalysisReport,
    cited: Sequence[tuple[str, SignalEnvelope]],
    *,
    confirmation: ReviewConfirmation | None = None,
) -> str:
    package = report.artifact.package
    lines = [
        (
            f"Hyena identified evidence consistent with malicious behavior in "
            f"`{package.name}` version `{package.version}`."
        ),
        f"Analyzed archive SHA-256: {report.artifact.sha256}.",
    ]
    if confirmation is not None:
        lines.extend(["", review_basis_line(report.final_verdict.label, confirmation)])
    lines.extend(
        [
            "",
            # The model's rationale stays out of the public text. Redaction removes secrets
            # from it, not overstatement, and a published claim should rest on what was
            # observed. The review sheet carries the rationale, marked as model-written.
            "Cited observations:",
        ]
    )
    for stage, signal in cited:
        signal_type = _public_inline(signal.signal_type, limit=160)
        location = _public_inline(_evidence_location(signal), limit=300)
        lines.append(
            f"- {stage} {signal_type} (severity {signal.severity.value}, "
            f"confidence {signal.confidence:.2f}) at {location}."
        )
    lines.extend(
        [
            "",
            f"Dynamic-analysis coverage: {_dast_coverage(report)}",
        ]
    )
    return "\n".join(lines)


def _normalize_references(
    references: Iterable[tuple[str, str]],
) -> list[dict[str, str]]:
    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_type, raw_url in references:
        reference_type = raw_type.strip().upper()
        if reference_type not in _ALLOWED_REFERENCE_TYPES:
            raise OpenSsfDraftError(f"unsupported OSV reference type: {raw_type}")
        url = _redact_url(raw_url.strip())
        if url.startswith("[redacted-") or url != raw_url.strip():
            raise OpenSsfDraftError("reference URL is invalid or contains private credentials")
        key = (reference_type, url)
        if key not in seen:
            seen.add(key)
            normalized.append({"type": reference_type, "url": url})
    return normalized


def _ioc_domain(value: object) -> str:
    domain = str(value).strip().casefold().rstrip(".")
    if not _IOC_DOMAIN.fullmatch(domain) or _contains_private_material(domain):
        raise OpenSsfDraftError(f"IOC domain is not a public domain name: {value!r}")
    if domain.rsplit(".", 1)[-1] in _PRIVATE_TLDS:
        raise OpenSsfDraftError(f"IOC domain is not routable on the public internet: {domain}")
    return domain


def _ioc_ip(value: object) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise OpenSsfDraftError(f"IOC IP is not an IP address: {value!r}") from exc
    if not address.is_global:
        # The sandbox's own loopback and private addresses say nothing about the package.
        raise OpenSsfDraftError(f"IOC IP is not a public address: {address}")
    return str(address)


def _ioc_url(value: object) -> str:
    url = str(value).strip()
    if not _valid_http_url(url):
        raise OpenSsfDraftError(f"IOC URL is not a public HTTP(S) URL: {value!r}")
    return url


def _ioc_digests(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise OpenSsfDraftError("IOC file digests must be an object")
    digests: dict[str, str] = {}
    for raw_name, raw_digest in value.items():
        name = str(raw_name).strip().casefold()
        digest = str(raw_digest).strip()
        if name in _IOC_HEX_DIGESTS:
            expected = _IOC_HEX_DIGESTS[name]
            if not re.fullmatch(rf"[0-9a-f]{{{expected}}}", digest.casefold()):
                raise OpenSsfDraftError(f"IOC {name} digest must be {expected} hex characters")
            digests[name] = digest.casefold()
        elif name in _IOC_FUZZY_DIGESTS:
            if not re.fullmatch(r"[0-9A-Za-z:+/=]{1,256}", digest):
                raise OpenSsfDraftError(f"IOC {name} digest contains unexpected characters")
            digests[name] = digest
        else:
            raise OpenSsfDraftError(f"unsupported IOC digest algorithm: {raw_name!r}")
    return digests


def _ioc_file(entry: object) -> dict[str, Any]:
    if not isinstance(entry, Mapping) or set(entry) - {"paths", "note", "source", "digests"}:
        raise OpenSsfDraftError("IOC file entry supports only paths, note, source and digests")
    paths: list[str] = []
    raw_paths = entry.get("paths") or []
    if isinstance(raw_paths, str) or not isinstance(raw_paths, Sequence):
        raise OpenSsfDraftError("IOC file paths must be a list of strings")
    for raw_path in raw_paths:
        candidate = str(raw_path).strip()
        if not candidate or len(candidate) > _IOC_PATH_LIMIT:
            raise OpenSsfDraftError("IOC file path is empty or too long")
        if _safe_location(candidate) != candidate:
            # A path only says something public when it is inside the package archive.
            raise OpenSsfDraftError(f"IOC file path must be package-relative: {candidate}")
        if candidate not in paths:
            paths.append(candidate)
    digests = _ioc_digests(entry.get("digests") or {})
    if not paths and not digests:
        raise OpenSsfDraftError("IOC file entry needs at least one path or digest")
    result: dict[str, Any] = {}
    if paths:
        result["paths"] = sorted(paths)
    if digests:
        result["digests"] = digests
    source = entry.get("source")
    if source is not None:
        if str(source) not in _IOC_SOURCES:
            raise OpenSsfDraftError("IOC file source must be PACKAGE_ARCHIVE, DROPPED or IN_MEMORY")
        result["source"] = str(source)
    note = entry.get("note")
    if note is not None:
        text = _public_inline(note, limit=_IOC_NOTE_LIMIT)
        if not text:
            raise OpenSsfDraftError("IOC file note is empty after redaction")
        result["note"] = text
    return result


def _normalize_iocs(value: object) -> dict[str, Any]:
    """Check operator-supplied indicators against the upstream ``iocs`` shape."""

    if not isinstance(value, Mapping) or set(value) - {"domains", "ips", "urls", "files"}:
        raise OpenSsfDraftError("iocs supports only domains, ips, urls and files")
    normalized: dict[str, Any] = {}
    for key, check in (("domains", _ioc_domain), ("ips", _ioc_ip), ("urls", _ioc_url)):
        raw_items = value.get(key) or []
        if isinstance(raw_items, str) or not isinstance(raw_items, Sequence):
            raise OpenSsfDraftError(f"iocs.{key} must be a list")
        items = sorted({check(item) for item in raw_items})
        if items:
            normalized[key] = items
    raw_files = value.get("files") or []
    if isinstance(raw_files, str) or not isinstance(raw_files, Sequence):
        raise OpenSsfDraftError("iocs.files must be a list")
    files = [_ioc_file(entry) for entry in raw_files]
    unique: list[dict[str, Any]] = []
    for entry in sorted(files, key=lambda item: json.dumps(item, sort_keys=True)):
        if entry not in unique:
            unique.append(entry)
    if unique:
        normalized["files"] = unique
    if not normalized:
        raise OpenSsfDraftError("iocs was supplied but contains no indicator")
    return normalized


def build_openssf_document(
    report: AnalysisReport,
    *,
    credit_name: str,
    credit_contacts: Iterable[str] = (),
    references: Iterable[tuple[str, str]] = (),
    confirmed_by_review: ReviewConfirmation | None = None,
    iocs: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert one report into the supported individual-PR subset of OSV.

    The returned document intentionally omits ``id`` and ``summary`` because
    OpenSSF assigns/normalizes those fields when the contribution is merged.
    """

    cited = _require_reportable_candidate(report)
    _require_named_basis(report, confirmed_by_review)
    ecosystem, _ = _package_parts(report)
    raw_name = report.artifact.package.name.strip()
    name = _PYPI_NORMALIZE.sub("-", raw_name).casefold() if ecosystem == "PyPI" else raw_name
    version = _validate_version(report.artifact.package.version)
    safe_credit_name = _sanitize_text(credit_name, limit=200)
    if (
        not safe_credit_name
        or safe_credit_name != credit_name.strip()
        or "\n" in safe_credit_name
        or "\r" in safe_credit_name
    ):
        raise OpenSsfDraftError("credit name is empty or contains private material")
    contacts: list[str] = []
    for raw_contact in credit_contacts:
        contact = raw_contact.strip()
        if _contains_private_material(contact):
            raise OpenSsfDraftError("credit contact contains private material")
        if not _valid_contact(contact):
            raise OpenSsfDraftError(f"invalid public credit contact: {contact}")
        if contact not in contacts:
            contacts.append(contact)
    # No registry URL is added here. OpenSSF asked for it to be left out on the first
    # submission: the package page stops existing once the registry takes the package
    # down, which is what a malicious-package report is for. A caller that has a
    # reference worth keeping passes it explicitly.
    normalized_references = _normalize_references(references)
    timestamp = _utc_timestamp(report.created_at)
    credit: dict[str, Any] = {"name": safe_credit_name, "type": "FINDER"}
    if contacts:
        credit["contact"] = contacts
    document: dict[str, Any] = {
        "schema_version": OPENSSF_SCHEMA_VERSION,
        "published": timestamp,
        "modified": timestamp,
        "details": _details(report, cited, confirmation=confirmed_by_review),
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "versions": [version],
            }
        ],
        "credits": [credit],
    }
    if normalized_references:
        document["references"] = normalized_references
    if iocs is not None:
        document["database_specific"] = {"iocs": _normalize_iocs(iocs)}
    validate_openssf_document(document)
    return document


def openssf_relative_path(report: AnalysisReport) -> Path:
    """Return the repo-relative path used by an OpenSSF individual PR."""

    _, components = _package_parts(report)
    sha = report.artifact.sha256 or "missing"
    slug_source = "-".join(part.removeprefix("@") for part in components)
    slug = re.sub(r"[^a-z0-9._-]+", "-", slug_source).strip(".-") or "package"
    filename = f"MAL-0000-{slug[:60]}-{sha[:12].casefold()}.json"
    return Path("osv", "malicious", report.artifact.package.ecosystem.value, *components, filename)


def _valid_http_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return (
        parts.scheme in {"http", "https"}
        and bool(parts.netloc)
        and parts.username is None
        and parts.password is None
        and not _contains_private_material(value)
        and _redact_url(value) == value
    )


def _valid_contact(value: str) -> bool:
    if _valid_http_url(value):
        return True
    if value.startswith("mailto:"):
        value = value.removeprefix("mailto:")
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))


def _parse_timestamp(value: object, field: str) -> None:
    if not isinstance(value, str) or not _RFC3339_UTC.fullmatch(value):
        raise OpenSsfDraftError(f"{field} must be an RFC3339 UTC timestamp with Z")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise OpenSsfDraftError(f"{field} is not a real timestamp") from exc


def validate_openssf_document(document: Mapping[str, Any]) -> None:
    """Validate the strict, deliberately small OSV subset emitted here."""

    required = {
        "schema_version",
        "published",
        "modified",
        "details",
        "affected",
        "credits",
    }
    # ``database_specific`` is the one upstream-accepted optional field a submitter fills
    # in: it carries the indicators.  Everything else under it (``origins``) is written by
    # OpenSSF's own importers, so a draft that sets it is rejected like ``id`` or
    # ``summary``.
    # ``references`` is optional upstream and a draft usually has none: see
    # build_openssf_document.
    optional = {"database_specific", "references"}
    keys = set(document)
    if not required <= keys or keys - required - optional:
        extra = sorted(keys - required - optional)
        missing = sorted(required - keys)
        raise OpenSsfDraftError(f"unexpected document fields; missing={missing}, extra={extra}")
    if "database_specific" in document:
        database_specific = document["database_specific"]
        if not isinstance(database_specific, Mapping) or set(database_specific) != {"iocs"}:
            raise OpenSsfDraftError("database_specific supports only iocs in a draft")
        _normalize_iocs(database_specific["iocs"])
    if document["schema_version"] != OPENSSF_SCHEMA_VERSION:
        raise OpenSsfDraftError(f"schema_version must be {OPENSSF_SCHEMA_VERSION}")
    _parse_timestamp(document["published"], "published")
    _parse_timestamp(document["modified"], "modified")
    details = document["details"]
    if not isinstance(details, str) or not details.strip():
        raise OpenSsfDraftError("details must be non-empty text")
    if _contains_private_material(details):
        raise OpenSsfDraftError("details contain private material or a reserved marker")
    affected = document["affected"]
    if not isinstance(affected, list) or len(affected) != 1:
        raise OpenSsfDraftError("affected must contain exactly one package")
    entry = affected[0]
    if not isinstance(entry, dict) or set(entry) != {"package", "versions"}:
        raise OpenSsfDraftError("affected entry must contain only package and versions")
    package = entry["package"]
    if not isinstance(package, dict) or set(package) != {"ecosystem", "name"}:
        raise OpenSsfDraftError("affected package must contain ecosystem and name")
    if package["ecosystem"] not in {"npm", "PyPI"}:
        raise OpenSsfDraftError("only npm and PyPI reports are supported")
    if not isinstance(package["name"], str) or not package["name"].strip():
        raise OpenSsfDraftError("affected package name must be non-empty")
    ecosystem = Ecosystem.PYPI if package["ecosystem"] == "PyPI" else Ecosystem.NPM
    normalized_parts = _normalized_path_parts(ecosystem, package["name"])
    if ecosystem is Ecosystem.PYPI and package["name"] != normalized_parts[0]:
        raise OpenSsfDraftError("PyPI package name must use PEP 503 normalization")
    versions = entry["versions"]
    if (
        not isinstance(versions, list)
        or len(versions) != 1
        or not isinstance(versions[0], str)
        or not versions[0]
    ):
        raise OpenSsfDraftError("individual draft must contain one exact version")
    _validate_version(versions[0])
    if "references" in document:
        _validate_references(document["references"])
    _validate_credits(document["credits"])
    _json_bytes(document)


def _validate_references(value: object) -> None:
    if not isinstance(value, list):
        raise OpenSsfDraftError("references must be a list")
    for reference in value:
        if not isinstance(reference, dict) or set(reference) != {"type", "url"}:
            raise OpenSsfDraftError("each reference must contain only type and url")
        if reference["type"] not in _ALLOWED_REFERENCE_TYPES:
            raise OpenSsfDraftError(f"unsupported reference type: {reference['type']}")
        if not isinstance(reference["url"], str) or not _valid_http_url(reference["url"]):
            raise OpenSsfDraftError("reference URLs must be public HTTP(S) URLs")


def _validate_credits(value: object) -> None:
    if not isinstance(value, list) or not value:
        raise OpenSsfDraftError("at least one credit is required")
    for credit in value:
        if not isinstance(credit, dict) or not {"name", "type"} <= set(credit):
            raise OpenSsfDraftError("each credit requires name and type")
        if set(credit) - {"name", "type", "contact"}:
            raise OpenSsfDraftError("credit contains unsupported fields")
        if not isinstance(credit["name"], str) or not credit["name"].strip():
            raise OpenSsfDraftError("credit name must be non-empty")
        if _contains_private_material(credit["name"]) or credit["type"] != "FINDER":
            raise OpenSsfDraftError("credit must be a safe FINDER credit")
        contacts = credit.get("contact", [])
        if not isinstance(contacts, list) or any(
            not isinstance(contact, str) or not _valid_contact(contact) for contact in contacts
        ):
            raise OpenSsfDraftError("credit contacts must be public URLs or email addresses")


def render_review_markdown(
    report: AnalysisReport,
    document: Mapping[str, Any],
    *,
    duplicate_check_status: str = "not_run",
    duplicate_matches: Sequence[str] = (),
    confirmed_by_review: ReviewConfirmation | None = None,
) -> str:
    """Render the private human-review sheet bundled beside the public JSON."""

    cited = _require_reportable_candidate(report)
    _require_named_basis(report, confirmed_by_review)
    package = report.artifact.package
    if duplicate_check_status not in {"not_run", "passed"}:
        raise OpenSsfDraftError("duplicate check status must be not_run or passed")
    if duplicate_matches:
        duplicate_result = "BLOCKED — an existing OpenSSF report matched this package"
    elif duplicate_check_status == "passed":
        duplicate_result = "passed"
    else:
        duplicate_result = "**NOT_RUN** — no OpenSSF checkout was supplied"
    lines = [
        "# OpenSSF malicious-package draft review",
        "",
        "> Status: **HUMAN_REVIEW_PENDING**. No network submission or pull request was made.",
        "",
        "## Identity lock",
        "",
        f"- Ecosystem: `{package.ecosystem.value}`",
        f"- Package: `{_sanitize_markdown(package.name)}`",
        f"- Exact version: `{_sanitize_markdown(package.version or '')}`",
        f"- Artifact SHA-256: `{report.artifact.sha256}`",
        f"- Analysis report ID: `{report.report_id}`",
        f"- Analysis timestamp: `{_utc_timestamp(report.created_at)}`",
        "",
        "## Decision",
        "",
        f"- Final label: `{report.final_verdict.label.value}`",
        f"- Risk score: `{report.final_verdict.risk_score:.3f}`",
        f"- Confidence: `{report.final_verdict.confidence:.3f}`",
        f"- Human review: `{report.human_review_status.value}`"
        + (
            f" / `{report.human_review_outcome.value}`"
            if report.human_review_outcome is not None
            else ""
        ),
        (
            "- Draft basis: **human review** — "
            f"`{_sanitize_markdown(confirmed_by_review.reviewer, limit=200)}` on "
            f"`{confirmed_by_review.reviewed_on}`, over a pipeline label of "
            f"`{report.final_verdict.label.value}`"
            if confirmed_by_review is not None
            else "- Draft basis: the pipeline's own final verdict"
        ),
        "",
        "> **Model-written rationale.** The paragraph below was produced by the language",
        "> model, not by a person. Check each claim against the cited evidence before reusing",
        "> any of it; it is deliberately not part of the public JSON.",
        "",
        f"{_sanitize_markdown(report.final_verdict.rationale)}",
        "",
        "## Cited evidence",
        "",
    ]
    for stage, signal in cited:
        lines.extend(
            [
                f"### {stage}: `{_sanitize_markdown(signal.signal_type)}`",
                "",
                f"- Signal ID: `{signal.signal_id}`",
                f"- Severity / confidence: `{signal.severity.value}` / `{signal.confidence:.3f}`",
                f"- Location: `{_sanitize_markdown(_evidence_location(signal))}`",
            ]
        )
        excerpts = [evidence.excerpt for evidence in signal.evidence if evidence.excerpt]
        if excerpts:
            lines.append(f"- Redacted excerpt: `{_sanitize_markdown(excerpts[0], limit=500)}`")
        if "ioc" in signal.payload:
            lines.append(
                "- IOC note: analyzer supplied an unverified IOC candidate; it was **not "
                "exported** to the OpenSSF JSON."
            )
        lines.append("")
    indicators = document.get("database_specific") or {}
    published = indicators.get("iocs") or {} if isinstance(indicators, Mapping) else {}
    if published:
        lines.extend(["## Published indicators", ""])
        for key in ("domains", "ips", "urls"):
            for item in published.get(key) or []:
                lines.append(f"- {key.removesuffix('s')}: `{_sanitize_markdown(item)}`")
        for entry in published.get("files") or []:
            parts = [
                ", ".join(f"`{_sanitize_markdown(path)}`" for path in entry.get("paths") or []),
                ", ".join(
                    f"{name}=`{value}`"
                    for name, value in sorted((entry.get("digests") or {}).items())
                ),
                str(entry.get("source") or ""),
            ]
            described = " — ".join(part for part in parts if part)
            note = entry.get("note")
            lines.append(
                f"- file: {described}" + (f" — {_sanitize_markdown(note)}" if note else "")
            )
        lines.append("")
    lines.extend(
        [
            "## Coverage and limitations",
            "",
            f"- {_sanitize_markdown(_dast_coverage(report))}",
        ]
    )
    for limitation in report.limitations:
        lines.append(f"- {_sanitize_markdown(limitation)}")
    for stage, error in sorted(report.errors.items()):
        lines.append(f"- `{_sanitize_markdown(stage)}` error: {_sanitize_markdown(error)}")
    lines.extend(
        [
            "",
            "## Preflight",
            "",
            f"- Local supported-subset validation: passed (`{document['schema_version']}`)",
            f"- Existing-package duplicate check: {duplicate_result}",
            "- Secret/local-path scan: passed",
            "- OpenSSF upstream Go validator: **NOT_RUN**",
            "- External submission: **NOT_PERFORMED**",
            "",
            "## Human checklist",
            "",
            "- [ ] Confirm the package name, ecosystem, exact version, and archive SHA-256.",
            "- [ ] Reproduce or independently inspect every cited behavior.",
            "- [ ] Confirm the behavior is malicious, not legitimate package functionality.",
            "- [ ] Check OpenSSF for an existing report; update it instead of adding a duplicate.",
            "- [ ] Confirm every published indicator is the package's own, not the sandbox's.",
            "- [ ] Review public JSON for secrets, private paths, personal data, and "
            "unsupported claims.",
            "- [ ] Run OpenSSF's upstream validator in a current malicious-packages checkout.",
            "- [ ] Only then create the individual pull request manually.",
            "",
        ]
    )
    if duplicate_matches:
        lines.append("Duplicate matches: " + ", ".join(f"`{item}`" for item in duplicate_matches))
        lines.append("")
    rendered = "\n".join(lines)
    if _contains_private_material(rendered):
        raise OpenSsfDraftError("review markdown still contains private material")
    return rendered


def _sanitize_markdown(value: object, *, limit: int = 2_000) -> str:
    return (
        _neutralize_markdown(_sanitize_text(value, limit=limit))
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _existing_malicious_root(root: Path) -> Path:
    root = root.resolve()
    nested = root / "osv" / "malicious"
    if nested.is_dir():
        return nested
    if root.name.casefold() == "malicious" and root.is_dir():
        return root
    raise OpenSsfDraftError(
        "existing OSV root must be an OpenSSF checkout or its osv/malicious directory"
    )


def _is_link_or_junction(path: Path) -> bool:
    try:
        return path.is_symlink() or path.is_junction()
    except OSError as exc:
        raise OpenSsfDraftError(f"cannot inspect path {path}: {exc}") from exc


def find_existing_package_reports(
    root: Path,
    *,
    ecosystem: Ecosystem,
    package_name: str,
) -> list[str]:
    """Find existing OpenSSF reports for a package, failing closed on bad inventory."""

    malicious_root = _existing_malicious_root(root)
    dummy = _package_path_parts(ecosystem, package_name)
    package_directory = malicious_root / ecosystem.value / Path(*dummy)
    if _is_link_or_junction(package_directory):
        raise OpenSsfDraftError("existing package inventory path is a symlink or junction")
    if not package_directory.exists():
        return []
    if not package_directory.is_dir():
        raise OpenSsfDraftError("existing package inventory path is not a safe directory")
    matches: list[str] = []
    reports = sorted(package_directory.glob("*.json"))
    for path in reports:
        if _is_link_or_junction(path) or not path.is_file():
            raise OpenSsfDraftError(f"unsafe existing report entry: {path}")
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise OpenSsfDraftError(f"cannot safely inspect existing report {path}: {exc}") from exc
        if not isinstance(value, dict):
            raise OpenSsfDraftError(f"existing report is not a JSON object: {path}")
        affected = value.get("affected")
        if not isinstance(affected, list) or len(affected) != 1:
            raise OpenSsfDraftError(f"existing report must have one affected package: {path}")
        entry = affected[0]
        candidate = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(candidate, dict):
            raise OpenSsfDraftError(f"existing report has no inspectable package identity: {path}")
        if _same_package(
            ecosystem,
            package_name,
            candidate.get("ecosystem"),
            candidate.get("name"),
        ):
            relative = path.relative_to(malicious_root)
            matches.append((Path("osv", "malicious") / relative).as_posix())
    if reports and not matches:
        raise OpenSsfDraftError(
            "existing OpenSSF package directory contains reports with a mismatched identity"
        )
    return matches


def _package_path_parts(ecosystem: Ecosystem, name: str) -> tuple[str, ...]:
    return _normalized_path_parts(ecosystem, name)


def _same_package(
    expected_ecosystem: Ecosystem,
    expected_name: str,
    actual_ecosystem: object,
    actual_name: object,
) -> bool:
    if not isinstance(actual_ecosystem, str) or not isinstance(actual_name, str):
        return False
    ecosystem_name = "PyPI" if expected_ecosystem is Ecosystem.PYPI else "npm"
    if actual_ecosystem != ecosystem_name:
        return False
    if expected_ecosystem is Ecosystem.PYPI:
        return (
            _PYPI_NORMALIZE.sub("-", expected_name).casefold()
            == _PYPI_NORMALIZE.sub("-", actual_name).casefold()
        )
    return expected_name.casefold() == actual_name.casefold()


def load_and_validate_openssf_document(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OpenSsfDraftError(f"cannot read OpenSSF draft: {exc}") from exc
    if not isinstance(value, dict):
        raise OpenSsfDraftError("OpenSSF draft must be a JSON object")
    validate_openssf_document(value)
    _validate_openssf_path(path, value)
    return value


def _validate_openssf_path(path: Path, document: Mapping[str, Any]) -> None:
    if not re.fullmatch(r"MAL-0000-[A-Za-z0-9._-]+\.json", path.name):
        raise OpenSsfDraftError("individual draft filename must match MAL-0000-*.json")
    affected = document["affected"]
    package = affected[0]["package"]
    ecosystem = Ecosystem.PYPI if package["ecosystem"] == "PyPI" else Ecosystem.NPM
    package_parts = _normalized_path_parts(ecosystem, package["name"])
    expected_suffix = ("osv", "malicious", ecosystem.value, *package_parts)
    actual_parts = path.absolute().parent.parts
    if (
        len(actual_parts) < len(expected_suffix)
        or actual_parts[-len(expected_suffix) :] != expected_suffix
    ):
        expected = "/".join(expected_suffix)
        raise OpenSsfDraftError(f"draft must be stored under its canonical {expected} path")


def create_openssf_draft_bundle(
    report: AnalysisReport,
    output_directory: Path,
    *,
    credit_name: str,
    credit_contacts: Iterable[str] = (),
    references: Iterable[tuple[str, str]] = (),
    existing_osv_root: Path | None = None,
    confirmed_by_review: ReviewConfirmation | None = None,
    iocs: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create deterministic review files without contacting any external service."""

    document = build_openssf_document(
        report,
        credit_name=credit_name,
        credit_contacts=credit_contacts,
        references=references,
        confirmed_by_review=confirmed_by_review,
        iocs=iocs,
    )
    package = report.artifact.package
    matches = (
        find_existing_package_reports(
            existing_osv_root,
            ecosystem=package.ecosystem,
            package_name=package.name,
        )
        if existing_osv_root is not None
        else []
    )
    if matches:
        joined = ", ".join(matches)
        raise OpenSsfDraftError(
            f"an OpenSSF report already exists for this package; update it instead: {joined}"
        )
    public_relative = openssf_relative_path(report)
    public_bytes = _json_bytes(document)
    duplicate_check_status = "passed" if existing_osv_root is not None else "not_run"
    review_bytes = render_review_markdown(
        report,
        document,
        duplicate_check_status=duplicate_check_status,
        confirmed_by_review=confirmed_by_review,
    ).encode("utf-8")
    bundle_hash = hashlib.sha256()
    for relative, content in sorted(
        ((public_relative.as_posix(), public_bytes), ("review.md", review_bytes))
    ):
        bundle_hash.update(relative.encode("utf-8"))
        bundle_hash.update(b"\0")
        bundle_hash.update(content)
    timestamp = _utc_timestamp(report.created_at)
    manifest: dict[str, Any] = {
        "format_version": "1.0",
        "analysis_report_id": str(report.report_id),
        "artifact_sha256": report.artifact.sha256,
        "generated_at": timestamp,
        "files": {
            "openssf_json": {
                "path": public_relative.as_posix(),
                "sha256": _sha256(public_bytes),
            },
            "review_markdown": {"path": "review.md", "sha256": _sha256(review_bytes)},
        },
        "bundle_sha256": bundle_hash.hexdigest(),
        "duplicate_check": duplicate_check_status,
        "upstream_validation": "not_run",
        "external_submission": "not_performed",
        "verdict_basis": "human_review" if confirmed_by_review is not None else "final_verdict",
        "indicators_published": sum(
            len(items)
            for items in (document.get("database_specific") or {}).get("iocs", {}).values()
        ),
    }
    if confirmed_by_review is not None:
        manifest["review_confirmation"] = {
            "reviewer": confirmed_by_review.reviewer,
            "reviewed_on": confirmed_by_review.reviewed_on,
            "pipeline_label": report.final_verdict.label.value,
        }
    manifest_bytes = _json_bytes(manifest)
    output_directory = output_directory.absolute()
    _assert_no_link_components(output_directory)
    planned = {
        output_directory / public_relative: public_bytes,
        output_directory / "review.md": review_bytes,
        output_directory / "draft-manifest.json": manifest_bytes,
    }
    _write_bundle_without_overwrite(planned)
    return manifest


def _assert_no_link_components(path: Path) -> None:
    for candidate in reversed((path, *path.parents)):
        if _is_link_or_junction(candidate):
            raise OpenSsfDraftError(f"output path contains a symlink or junction: {candidate}")


def _write_bundle_without_overwrite(planned: Mapping[Path, bytes]) -> None:
    for path, content in planned.items():
        _assert_no_link_components(path)
        if path.exists():
            if not path.is_file():
                raise OpenSsfDraftError(f"bundle target is not a file: {path}")
            try:
                existing = path.read_bytes()
            except OSError as exc:
                raise OpenSsfDraftError(
                    f"cannot inspect existing bundle file {path}: {exc}"
                ) from exc
            if existing != content:
                raise OpenSsfDraftError(f"refusing to overwrite changed bundle file: {path}")
    for path, content in planned.items():
        if path.exists():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_link_components(path.parent)
        temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
        try:
            with temporary.open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError as exc:
                if path.read_bytes() != content:
                    raise OpenSsfDraftError(
                        f"bundle file appeared with different content: {path}"
                    ) from exc
        except OSError as exc:
            raise OpenSsfDraftError(f"cannot write bundle file {path}: {exc}") from exc
        finally:
            temporary.unlink(missing_ok=True)
