"""Build editable malware-report drafts for a report a person confirmed.

A reviewer who confirms a report as malicious then pastes a text draft into a
registry's malware-report form (npm, PyPI) or opens an OpenSSF malicious-packages
pull request. The draft is a fixed template filled from the stored
``AnalysisReport`` plus a short summary the reviewer writes. No language model
writes any of it, and the model's rationale never enters it: redaction removes
secrets from that text, not overstatement, and a public claim should rest on what
was observed.

The reviewer may edit the draft before it leaves, so the identity lines (package,
version, archive hash, who reported it) are locked and every edit is checked again
for private material. Checks only report problems; they never rewrite what the
reviewer wrote, because a silently altered public statement is worse than a
rejected one.

Nothing here contacts a registry or submits anything. The reporting page URLs
from ``submission_page_url`` were written from the sites' public URL layout and
were not verified against the live sites.
"""

from __future__ import annotations

import re
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from difflib import SequenceMatcher
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from urllib.parse import quote

from hyena_contracts import (
    AnalysisReport,
    Ecosystem,
    HumanReviewOutcome,
    HumanReviewStatus,
    SignalEnvelope,
    VerdictLabel,
)

from hyena_reporter.openssf import (
    _PYPI_NORMALIZE,
    OpenSsfDraftError,
    ReviewConfirmation,
    _cited_signals,
    _contains_private_material,
    _dast_coverage,
    _evidence_location,
    _package_parts,
    _public_inline,
    _registry_reference,
    _require_reportable_candidate,
    _valid_contact,
    build_openssf_document,
    review_basis_line,
    validate_openssf_document,
)


class SubmissionTarget(StrEnum):
    NPM = "npm"
    PYPI = "pypi"
    OPENSSF = "openssf"


TARGETS_BY_ECOSYSTEM: Mapping[Ecosystem, tuple[SubmissionTarget, ...]] = MappingProxyType(
    {
        Ecosystem.NPM: (SubmissionTarget.NPM, SubmissionTarget.OPENSSF),
        Ecosystem.PYPI: (SubmissionTarget.PYPI, SubmissionTarget.OPENSSF),
    }
)
PUBLIC_SUMMARY_MAX_CHARS = 400
DRAFT_BODY_MAX_CHARS = 8000
SUMMARY_HEADER = "Summary (written by the reviewer)"
OBSERVATIONS_HEADER = "Cited observations:"

_SUMMARY_WRAP_WIDTH = 88
_COVERAGE_PREFIX = "Dynamic-analysis coverage: "
_OBSERVATION_PREFIX = "- "
_HEADERS = frozenset({SUMMARY_HEADER, OBSERVATIONS_HEADER})
# ASCII and C1 controls, plus invisible formatting characters that can make an edited
# line read differently from what it contains (bidirectional overrides, zero-width).
_INVISIBLE_RANGES = ((0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069))
_INVISIBLE_FORMATTING = "".join(f"{chr(low)}-{chr(high)}" for low, high in _INVISIBLE_RANGES)
_INVISIBLE_FORMATTING += chr(0xFEFF)
# The summary is free prose, so a tab there is as unexpected as any other control;
# the edited body keeps tabs because pasted registry text sometimes carries them.
_SUMMARY_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f" + _INVISIBLE_FORMATTING + "]")
_BODY_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f" + _INVISIBLE_FORMATTING + "]")


class SubmissionDraftError(ValueError):
    """The report, target, or reviewer text cannot produce a submission draft."""


@dataclass(frozen=True, slots=True)
class TextProblem:
    """One reason a summary or edited draft cannot be used as it is."""

    line: int | None
    reason: str
    expected: str | None = None


@dataclass(frozen=True, slots=True)
class Reporter:
    """Who the draft names as its reporter."""

    name: str
    contact: str | None = None


@dataclass(frozen=True, slots=True)
class LineMark:
    """How one line of an edited draft relates to the generated template."""

    line: int | None
    text: str
    mark: str


def _normalize_newlines(text: str) -> str:
    # Browsers submit textarea content with CRLF; that is transport, not an edit.
    return text.replace("\r\n", "\n")


def confirmed_for_submission(report: AnalysisReport) -> AnalysisReport:
    """Return a copy of ``report`` carrying the reviewer's confirmation.

    The human decision is stored outside the report file, so the draft builders
    receive the report as the reviewer left it: reviewed and confirmed malicious.
    A report that already carries a different outcome is overridden only in this
    copy; the reviewer's newer decision is the one being submitted.
    """

    return report.model_copy(
        update={
            "human_review_status": HumanReviewStatus.COMPLETED,
            "human_review_outcome": HumanReviewOutcome.CONFIRMED_MALICIOUS,
        }
    )


def check_public_summary(summary: str) -> list[TextProblem]:
    """List the problems in a reviewer summary without changing it."""

    text = _normalize_newlines(summary)
    if not text.strip():
        return [TextProblem(line=None, reason="empty summary")]
    problems: list[TextProblem] = []
    if len(text.strip()) > PUBLIC_SUMMARY_MAX_CHARS:
        problems.append(TextProblem(line=None, reason="too long"))
    problems.extend(_line_problems(text, _SUMMARY_CONTROL))
    for number, line in enumerate(text.split("\n"), start=1):
        if line.strip() in _HEADERS:
            # A heading inside the summary would move where the draft checks think the
            # summary ends and the observations begin.
            problems.append(TextProblem(line=number, reason="reserved heading"))
    return problems


def _line_problems(text: str, control: re.Pattern[str]) -> list[TextProblem]:
    problems: list[TextProblem] = []
    line_found_private = False
    for number, line in enumerate(text.split("\n"), start=1):
        if control.search(line):
            problems.append(TextProblem(line=number, reason="control character"))
        # Control characters are already reported; do not count them twice as private.
        if _contains_private_material(control.sub(" ", line)):
            problems.append(TextProblem(line=number, reason="private material"))
            line_found_private = True
    # OpenSSF's validator reads the text as a whole, so a secret split across two
    # lines (for example ``password`` and ``= value``) must still be caught here.
    if not line_found_private and _contains_private_material(control.sub(" ", text)):
        problems.append(TextProblem(line=None, reason="private material"))
    return problems


def _describe(problems: Sequence[TextProblem]) -> str:
    parts: list[str] = []
    for problem in problems:
        where = f"line {problem.line}: " if problem.line is not None else ""
        parts.append(f"{where}{problem.reason}")
    return "; ".join(parts)


def targets_for(report: AnalysisReport) -> tuple[SubmissionTarget, ...]:
    """Return where a report for this package's ecosystem can be submitted."""

    return TARGETS_BY_ECOSYSTEM[report.artifact.package.ecosystem]


def _require_target(report: AnalysisReport, target: SubmissionTarget) -> None:
    if target not in targets_for(report):
        ecosystem = report.artifact.package.ecosystem.value
        raise SubmissionDraftError(f"target {target.value} is not valid for {ecosystem} packages")


def _require_reporter(reporter: Reporter) -> None:
    name = reporter.name
    if (
        not name.strip()
        or name != name.strip()
        or "\n" in name
        or "\r" in name
        or _BODY_CONTROL.search(name)
        or _contains_private_material(name)
    ):
        raise SubmissionDraftError("reporter name is empty or contains private material")
    contact = reporter.contact
    if contact is not None and (
        contact != contact.strip()
        or _BODY_CONTROL.search(contact)
        or _contains_private_material(contact)
        or not _valid_contact(contact)
    ):
        raise SubmissionDraftError("reporter contact must be a public email address or URL")


def _reportable(report: AnalysisReport) -> list[tuple[str, SignalEnvelope]]:
    try:
        return _require_reportable_candidate(confirmed_for_submission(report))
    except OpenSsfDraftError as exc:
        raise SubmissionDraftError(str(exc)) from exc


def _confirmation(
    report: AnalysisReport, confirmed_on: date | None, reporter: Reporter
) -> ReviewConfirmation | None:
    """Name the review, for a report the pipeline itself stopped short of confirming."""

    if report.final_verdict.label is VerdictLabel.MALICIOUS or confirmed_on is None:
        return None
    try:
        return ReviewConfirmation(reviewer=reporter.name, reviewed_on=confirmed_on.isoformat())
    except OpenSsfDraftError as exc:
        raise SubmissionDraftError(str(exc)) from exc


def _head_lines(
    report: AnalysisReport,
    target: SubmissionTarget,
    confirmation: ReviewConfirmation | None = None,
) -> list[str]:
    package = report.artifact.package
    sha256 = report.artifact.sha256
    if target is SubmissionTarget.OPENSSF:
        # Kept identical to the OpenSSF module's details so both drafts say the same.
        lines = [
            (
                f"Hyena identified evidence consistent with malicious behavior in "
                f"`{package.name}` version `{package.version}`."
            ),
            f"Analyzed archive SHA-256: {sha256}.",
        ]
        if confirmation is not None:
            lines.append(review_basis_line(report.final_verdict.label, confirmation))
        return lines
    return [
        f"Package: {package.name}",
        f"Version: {package.version}",
        f"Registry: {_registry_reference(report)}",
        f"Analyzed archive SHA-256: {sha256}",
    ]


def _tail_lines(
    report: AnalysisReport, target: SubmissionTarget, confirmed_on: date, reporter: Reporter
) -> list[str]:
    if target is SubmissionTarget.OPENSSF:
        # The OSV credits field carries who found it; details stay about the package.
        return []
    reporter_line = f"Reporter: {reporter.name}"
    if reporter.contact:
        reporter_line += f" ({reporter.contact})"
    if _confirmation(report, confirmed_on, reporter) is None:
        detection = (
            "Detection: automated static and dynamic analysis, confirmed by a human reviewer "
            f"on {confirmed_on.isoformat()}."
        )
    else:
        # The registry form is read as a claim about the package, so it says which part
        # of this was automated and which part a person decided.
        detection = (
            "Detection: automated static and dynamic analysis scored this package "
            f"`{report.final_verdict.label.value}` and did not confirm it; a human reviewer "
            f"confirmed it malicious on {confirmed_on.isoformat()}."
        )
    return [detection, reporter_line]


def _observation_block(
    report: AnalysisReport, cited: Sequence[tuple[str, SignalEnvelope]]
) -> list[str]:
    lines = [OBSERVATIONS_HEADER]
    for stage, signal in cited:
        # Same content as the OpenSSF details: locations only, never code excerpts.
        signal_type = _public_inline(signal.signal_type, limit=160)
        location = _public_inline(_evidence_location(signal), limit=300)
        lines.append(
            f"{_OBSERVATION_PREFIX}{stage} {signal_type} (severity {signal.severity.value}, "
            f"confidence {signal.confidence:.2f}) at {location}."
        )
    lines.extend(["", f"{_COVERAGE_PREFIX}{_dast_coverage(report)}"])
    return lines


def _wrapped_summary(summary: str) -> list[str]:
    lines: list[str] = []
    for raw_line in _normalize_newlines(summary).strip().split("\n"):
        if not raw_line.strip():
            if lines and lines[-1]:
                lines.append("")
            continue
        lines.extend(
            textwrap.wrap(
                raw_line.strip(),
                width=_SUMMARY_WRAP_WIDTH,
                break_long_words=False,
                break_on_hyphens=False,
            )
        )
    return lines


def build_submission_body(
    report: AnalysisReport,
    target: SubmissionTarget,
    *,
    public_summary: str,
    confirmed_on: date,
    reporter: Reporter,
) -> str:
    """Fill the fixed draft template for one target from a confirmed report."""

    _require_target(report, target)
    summary_problems = check_public_summary(public_summary)
    if summary_problems:
        raise SubmissionDraftError(f"public summary: {_describe(summary_problems)}")
    cited = _reportable(report)
    _require_reporter(reporter)
    tail = _tail_lines(report, target, confirmed_on, reporter)
    lines = [
        *_head_lines(report, target, _confirmation(report, confirmed_on, reporter)),
        "",
        SUMMARY_HEADER,
        *_wrapped_summary(public_summary),
        "",
        *_observation_block(report, cited),
    ]
    if tail:
        lines.extend(["", *tail])
    body = "\n".join(lines)
    # The untouched template must pass the same check an edited draft does; otherwise
    # the reviewer would be handed a draft that cannot be used without edits.
    problems = _check_body(body, _locked(report, target, confirmed_on, reporter), len(tail))
    if problems:
        raise SubmissionDraftError(f"generated draft is not usable: {_describe(problems)}")
    return body


def _locked(
    report: AnalysisReport, target: SubmissionTarget, confirmed_on: date, reporter: Reporter
) -> tuple[str, ...]:
    head = _head_lines(report, target, _confirmation(report, confirmed_on, reporter))
    return (*head, *_tail_lines(report, target, confirmed_on, reporter))


def locked_lines(
    report: AnalysisReport,
    target: SubmissionTarget,
    *,
    confirmed_on: date,
    reporter: Reporter,
) -> tuple[str, ...]:
    """Return the lines a reviewer may not change in the draft for ``target``."""

    _require_target(report, target)
    return _locked(report, target, confirmed_on, reporter)


def _label(line: str) -> str:
    if ": " in line:
        return line.split(": ", 1)[0] + ": "
    return " ".join(line.split()[:3])


def _check_body(body: str, locked: Sequence[str], tail_count: int) -> list[TextProblem]:
    text = _normalize_newlines(body)
    lines = text.split("\n")
    problems: list[TextProblem] = []
    if len(text) > DRAFT_BODY_MAX_CHARS:
        problems.append(TextProblem(line=None, reason="too long"))
    head_count = len(locked) - tail_count
    for index, expected in enumerate(locked):
        positions = [number for number, line in enumerate(lines, start=1) if line == expected]
        if len(positions) == 1:
            continue
        if positions:
            where: int = positions[1]
        else:
            label = _label(expected)
            near = [number for number, line in enumerate(lines, start=1) if line.startswith(label)]
            if near:
                where = near[0]
            elif index < head_count:
                where = index + 1
            else:
                where = max(1, len(lines) - (len(locked) - index) + 1)
        problems.append(TextProblem(line=where, reason="locked line changed", expected=expected))
    problems.extend(_line_problems(text, _BODY_CONTROL))
    locked_set = set(locked)
    problems.extend(_section_problems(lines, locked_set))
    return problems


def _is_section_end(line: str, locked: set[str]) -> bool:
    return line in _HEADERS or line in locked or line.startswith(_COVERAGE_PREFIX)


def _section_problems(lines: Sequence[str], locked: set[str]) -> list[TextProblem]:
    problems: list[TextProblem] = []
    try:
        summary_index = lines.index(SUMMARY_HEADER)
    except ValueError:
        problems.append(TextProblem(line=None, reason="empty summary"))
    else:
        has_text = False
        for line in lines[summary_index + 1 :]:
            if not line.strip():
                continue
            has_text = not _is_section_end(line, locked)
            break
        if not has_text:
            problems.append(TextProblem(line=summary_index + 2, reason="empty summary"))
    try:
        observations_index = lines.index(OBSERVATIONS_HEADER)
    except ValueError:
        problems.append(TextProblem(line=None, reason="no cited observation left"))
        return problems
    has_observation = False
    for line in lines[observations_index + 1 :]:
        if _is_section_end(line, locked):
            break
        if line.startswith(_OBSERVATION_PREFIX) and line[len(_OBSERVATION_PREFIX) :].strip():
            has_observation = True
            break
    if not has_observation:
        problems.append(
            TextProblem(line=observations_index + 2, reason="no cited observation left")
        )
    return problems


def check_draft_body(
    report: AnalysisReport,
    target: SubmissionTarget,
    body: str,
    *,
    confirmed_on: date,
    reporter: Reporter,
) -> list[TextProblem]:
    """List the problems in a reviewer-edited draft; an empty list means usable."""

    _require_target(report, target)
    locked = _locked(report, target, confirmed_on, reporter)
    return _check_body(body, locked, len(_tail_lines(report, target, confirmed_on, reporter)))


def _summary_line_numbers(lines: Sequence[str], locked: set[str]) -> set[int]:
    numbers: set[int] = set()
    inside = False
    for index, line in enumerate(lines):
        if line == SUMMARY_HEADER:
            inside = True
            continue
        if inside and _is_section_end(line, locked):
            inside = False
        if inside and line.strip():
            numbers.add(index)
    return numbers


def line_marks(template: str, body: str, *, locked: Sequence[str]) -> list[LineMark]:
    """Mark each line of an edited draft against the generated template.

    Lines follow the edited body's order; a removed template line is placed where
    it stood, with no line number because it no longer exists in the body.
    """

    template_lines = _normalize_newlines(template).split("\n")
    body_lines = _normalize_newlines(body).split("\n")
    locked_set = set(locked)
    summary = _summary_line_numbers(body_lines, locked_set)
    marks: list[LineMark] = []
    matcher = SequenceMatcher(None, template_lines, body_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for j in range(j1, j2):
                text = body_lines[j]
                if text in locked_set:
                    mark = "locked"
                elif j in summary:
                    mark = "summary"
                else:
                    mark = "same"
                marks.append(LineMark(line=j + 1, text=text, mark=mark))
        elif tag == "replace":
            paired = min(i2 - i1, j2 - j1)
            for offset in range(paired):
                j = j1 + offset
                marks.append(LineMark(line=j + 1, text=body_lines[j], mark="changed"))
            for i in range(i1 + paired, i2):
                marks.append(LineMark(line=None, text=template_lines[i], mark="removed"))
            for j in range(j1 + paired, j2):
                marks.append(LineMark(line=j + 1, text=body_lines[j], mark="added"))
        elif tag == "insert":
            for j in range(j1, j2):
                marks.append(LineMark(line=j + 1, text=body_lines[j], mark="added"))
        else:
            for i in range(i1, i2):
                marks.append(LineMark(line=None, text=template_lines[i], mark="removed"))
    return marks


def observation_lines(report: AnalysisReport) -> tuple[str, ...]:
    """Return short public one-liners for the cited observations.

    A public web page needs what was seen and where, not the analyzer's severity
    and confidence numbers, and never a code excerpt.
    """

    try:
        cited = _cited_signals(report)
    except OpenSsfDraftError as exc:
        raise SubmissionDraftError(str(exc)) from exc
    return tuple(
        f"{stage} {_public_inline(signal.signal_type, limit=160)} — "
        f"{_public_inline(_evidence_location(signal), limit=300)}"
        for stage, signal in cited
    )


# Friendlier words for the signal families a reader of a registry form will recognise.
# Anything not listed is named by its signal type.
_SIGNAL_PHRASES = (
    ("exfil", "sends data to a remote host"),
    ("credential", "reads credentials"),
    ("env", "reads environment variables"),
    ("install", "runs code at install time"),
    ("lifecycle", "runs code at install time"),
    ("encoded", "decodes and executes a hidden payload"),
    ("obfusc", "hides its code"),
    ("eval", "executes dynamically built code"),
    ("shell", "starts a shell"),
    ("spawn", "starts other processes"),
    ("process", "starts other processes"),
    ("download", "downloads code"),
    ("dns", "makes DNS queries"),
    ("network", "makes network requests"),
    ("http", "makes network requests"),
    ("publish", "publishes packages"),
)


def automatic_summary(report: AnalysisReport) -> str:
    """A first summary built from the cited observations, for the reviewer to edit.

    Not a language model: fixed phrases picked by the cited signals' types, so it says
    only what the observations list below it says, in words a registry reviewer reads.
    It passes ``check_public_summary`` or raises ``SubmissionDraftError``.
    """

    cited = _reportable(report)
    phrases: list[str] = []
    unnamed: list[str] = []
    for _, signal in cited:
        kind = signal.signal_type.lower()
        phrase = next((text for key, text in _SIGNAL_PHRASES if key in kind), None)
        if phrase is None:
            name = _public_inline(signal.signal_type, limit=60)
            if name not in unnamed:
                unnamed.append(name)
        elif phrase not in phrases:
            phrases.append(phrase)
    described = phrases[:4]
    if unnamed and len(described) < 4:
        described.append("shows " + ", ".join(unnamed[: 4 - len(described)]))
    if len(described) > 1:
        behaviour = ", ".join(described[:-1]) + " and " + described[-1]
    else:
        behaviour = described[0] if described else "shows malicious behavior"
    package = report.artifact.package
    stages = {stage for stage, _ in cited}
    how = (
        "static analysis and an isolated sandbox run"
        if stages == {"SAST", "DAST"}
        else "an isolated sandbox run"
        if stages == {"DAST"}
        else "static analysis"
    )
    summary = (
        f"Version {_public_inline(package.version, limit=80)} of this package {behaviour}. "
        f"This was found by {how} and confirmed by a human reviewer; "
        "the cited observations are listed below."
    )
    if len(summary) > PUBLIC_SUMMARY_MAX_CHARS:
        summary = summary[: PUBLIC_SUMMARY_MAX_CHARS - 1].rstrip() + "…"
    if problems := check_public_summary(summary):
        raise SubmissionDraftError(f"automatic summary rejected: {_describe(problems)}")
    return summary


def submission_page_url(report: AnalysisReport, target: SubmissionTarget) -> str:
    """Return the public page a reviewer opens to submit the draft (not fetched)."""

    _require_target(report, target)
    if target is SubmissionTarget.OPENSSF:
        return "https://github.com/ossf/malicious-packages"
    try:
        _package_parts(report)
    except OpenSsfDraftError as exc:
        raise SubmissionDraftError(str(exc)) from exc
    name = report.artifact.package.name
    if target is SubmissionTarget.NPM:
        return f"https://www.npmjs.com/package/{quote(name, safe='@/')}"
    normalized = _PYPI_NORMALIZE.sub("-", name).casefold()
    return f"https://pypi.org/project/{quote(normalized, safe='')}/"


def openssf_document_from_body(
    report: AnalysisReport,
    body: str,
    *,
    reporter: Reporter,
    confirmed_on: date | None = None,
) -> dict[str, Any]:
    """Build the OSV document whose ``details`` is the reviewer-approved body.

    The body is checked again here, so a caller that skipped ``check_draft_body``
    still cannot publish a draft with changed identity lines or private material.
    """

    confirmed = confirmed_for_submission(report)
    confirmation = _confirmation(confirmed, confirmed_on, reporter)
    text = _normalize_newlines(body)
    problems = _check_body(text, _head_lines(confirmed, SubmissionTarget.OPENSSF, confirmation), 0)
    if problems:
        raise SubmissionDraftError(f"draft body: {_describe(problems)}")
    try:
        document = build_openssf_document(
            confirmed,
            credit_name=reporter.name,
            credit_contacts=[reporter.contact] if reporter.contact else [],
            confirmed_by_review=confirmation,
        )
        document["details"] = text
        validate_openssf_document(document)
    except OpenSsfDraftError as exc:
        raise SubmissionDraftError(str(exc)) from exc
    return document
