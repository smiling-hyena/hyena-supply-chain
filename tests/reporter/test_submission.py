from __future__ import annotations

from datetime import UTC, date, datetime
from uuid import uuid4

import pytest
from hyena_contracts import (
    AnalysisReport,
    Ecosystem,
    Evidence,
    HumanReviewOutcome,
    HumanReviewStatus,
    PackageRef,
    ProducerInfo,
    SignalSeverity,
    Verdict,
    VerdictLabel,
)
from hyena_reporter import (
    DRAFT_BODY_MAX_CHARS,
    OBSERVATIONS_HEADER,
    PUBLIC_SUMMARY_MAX_CHARS,
    SUMMARY_HEADER,
    Reporter,
    SubmissionDraftError,
    SubmissionTarget,
    TextProblem,
    automatic_summary,
    build_openssf_document,
    build_report,
    build_submission_body,
    check_draft_body,
    check_public_summary,
    confirmed_for_submission,
    line_marks,
    locked_lines,
    observation_lines,
    openssf_document_from_body,
    submission_page_url,
    targets_for,
)

from tests.llm.test_local import make_input

RATIONALE = "MODEL-ONLY-RATIONALE: the install hook is certainly credential theft."
EXCERPT = "EXCERPT-ONLY-TEXT"
SUMMARY = "The postinstall script sends environment variables to a remote host on install."
CONFIRMED_ON = date(2026, 9, 14)
REPORTER = Reporter(name="Smiling Hyena", contact="security@example.org")
GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"


def _report(
    *,
    ecosystem: Ecosystem = Ecosystem.NPM,
    name: str = "safe",
    version: str = "1.0.0",
) -> AnalysisReport:
    value, signal = make_input()
    package = PackageRef(ecosystem=ecosystem, name=name, version=version)
    value.artifact.package = package
    assert value.artifact.artifact_reference is not None
    value.artifact.artifact_reference.package = package
    signal.evidence = [
        Evidence(kind="source", location="package.json", line_start=4, line_end=6, excerpt=EXCERPT)
    ]
    second = signal.model_copy(
        update={
            "signal_id": uuid4(),
            "signal_type": "network-exfiltration",
            "severity": SignalSeverity.CRITICAL,
            "confidence": 0.8,
            "evidence": [
                Evidence(kind="source", location="lib/index.js", line_start=12, excerpt=EXCERPT)
            ],
        }
    )
    value.sast_signals.signals.append(second)
    verdict = Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.MALICIOUS,
        risk_score=0.96,
        confidence=0.91,
        rationale=RATIONALE,
        evidence_signal_ids=[signal.signal_id, second.signal_id],
        producer=ProducerInfo(name="fixture-policy", version="1.0.0"),
        model_name="fixture-model",
        prompt_version="fixture-v1",
    )
    report = build_report(value, verdict, verdict)
    report.created_at = datetime(2026, 9, 8, 1, 2, 3, tzinfo=UTC)
    return report


def _body(report: AnalysisReport, target: SubmissionTarget, summary: str = SUMMARY) -> str:
    return build_submission_body(
        report, target, public_summary=summary, confirmed_on=CONFIRMED_ON, reporter=REPORTER
    )


def _check(report: AnalysisReport, target: SubmissionTarget, body: str) -> list[TextProblem]:
    return check_draft_body(report, target, body, confirmed_on=CONFIRMED_ON, reporter=REPORTER)


def _assert_no_model_text(body: str) -> None:
    assert "MODEL-ONLY-RATIONALE" not in body
    assert EXCERPT not in body


def test_npm_body_follows_the_fixed_template() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.NPM)

    assert body.split("\n") == [
        "Package: safe",
        "Version: 1.0.0",
        "Registry: https://www.npmjs.com/package/safe/v/1.0.0",
        f"Analyzed archive SHA-256: {'0' * 64}",
        "",
        SUMMARY_HEADER,
        SUMMARY,
        "",
        OBSERVATIONS_HEADER,
        "- SAST install-script (severity high, confidence 0.90) at package.json:4-6.",
        "- SAST network-exfiltration (severity critical, confidence 0.80) at lib/index.js:12.",
        "",
        "Dynamic-analysis coverage: DAST completed successfully; its cited observations are "
        "listed above.",
        "",
        "Detection: automated static and dynamic analysis, confirmed by a human reviewer on "
        "2026-09-14.",
        "Reporter: Smiling Hyena (security@example.org)",
    ]
    _assert_no_model_text(body)
    for line in locked_lines(
        report, SubmissionTarget.NPM, confirmed_on=CONFIRMED_ON, reporter=REPORTER
    ):
        assert body.split("\n").count(line) == 1


def test_pypi_body_uses_the_pypi_registry_and_omits_an_absent_contact() -> None:
    report = _report(ecosystem=Ecosystem.PYPI, name="Foo_Bar", version="2.0")
    body = build_submission_body(
        report,
        SubmissionTarget.PYPI,
        public_summary=SUMMARY,
        confirmed_on=CONFIRMED_ON,
        reporter=Reporter(name="Smiling Hyena"),
    )
    lines = body.split("\n")

    assert lines[:4] == [
        "Package: Foo_Bar",
        "Version: 2.0",
        "Registry: https://pypi.org/project/foo-bar/2.0/",
        f"Analyzed archive SHA-256: {'0' * 64}",
    ]
    assert lines[-1] == "Reporter: Smiling Hyena"
    assert body == body.rstrip()
    _assert_no_model_text(body)


def test_openssf_body_matches_the_osv_details_opening_and_has_no_reporter_lines() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.OPENSSF)
    details = build_openssf_document(confirmed_for_submission(report), credit_name="Hyena")[
        "details"
    ]
    lines = body.split("\n")

    assert lines[:2] == details.split("\n")[:2]
    assert lines[2:5] == ["", SUMMARY_HEADER, SUMMARY]
    # From the observations on, the body is exactly the OpenSSF details text.
    assert "\n".join(lines[6:]) == details[details.index(OBSERVATIONS_HEADER) :]
    assert not any(line.startswith(("Detection:", "Reporter:")) for line in lines)
    assert locked_lines(
        report, SubmissionTarget.OPENSSF, confirmed_on=CONFIRMED_ON, reporter=REPORTER
    ) == tuple(lines[:2])
    _assert_no_model_text(body)


def test_long_summary_is_wrapped_on_word_boundaries() -> None:
    summary = " ".join(["install-hook"] * 30)
    body = _body(_report(), SubmissionTarget.NPM, summary)
    lines = body.split("\n")
    summary_lines = lines[lines.index(SUMMARY_HEADER) + 1 : lines.index(OBSERVATIONS_HEADER) - 1]

    assert len(summary_lines) > 1
    assert all(len(line) <= 88 for line in summary_lines)
    assert " ".join(summary_lines) == summary


def test_targets_follow_the_package_ecosystem() -> None:
    npm = _report()
    pypi = _report(ecosystem=Ecosystem.PYPI)

    assert targets_for(npm) == (SubmissionTarget.NPM, SubmissionTarget.OPENSSF)
    assert targets_for(pypi) == (SubmissionTarget.PYPI, SubmissionTarget.OPENSSF)
    with pytest.raises(SubmissionDraftError, match="not valid"):
        _body(npm, SubmissionTarget.PYPI)
    with pytest.raises(SubmissionDraftError, match="not valid"):
        _body(pypi, SubmissionTarget.NPM)


def test_a_report_the_pipeline_left_short_says_so_in_the_draft() -> None:
    # A draft here always rests on a reviewer's confirmation, which the review store
    # holds. When the pipeline itself stopped at `suspicious`, the draft still gets
    # made -- but it has to say which part was automated and which part a person decided.
    report = _report()
    report.final_verdict.label = VerdictLabel.SUSPICIOUS

    registry = _body(report, SubmissionTarget.NPM)
    openssf = _body(report, SubmissionTarget.OPENSSF)

    assert (
        "Detection: automated static and dynamic analysis scored this package `suspicious` "
        "and did not confirm it; a human reviewer confirmed it malicious on 2026-09-14."
    ) in registry
    assert "Basis: automated analysis scored this package `suspicious`" in openssf
    assert "confirmed the package malicious on 2026-09-14." in openssf
    assert not _check(report, SubmissionTarget.NPM, registry)
    assert not _check(report, SubmissionTarget.OPENSSF, openssf)


def test_a_report_with_no_cited_evidence_produces_no_draft() -> None:
    report = _report()
    report.final_verdict.evidence_signal_ids = []

    with pytest.raises(SubmissionDraftError, match="cite"):
        _body(report, SubmissionTarget.NPM)


def test_confirmation_is_applied_to_a_copy() -> None:
    report = _report()
    confirmed = confirmed_for_submission(report)

    assert confirmed.human_review_status is HumanReviewStatus.COMPLETED
    assert confirmed.human_review_outcome is HumanReviewOutcome.CONFIRMED_MALICIOUS
    assert report.human_review_status is HumanReviewStatus.PENDING
    assert report.human_review_outcome is None


@pytest.mark.parametrize(
    ("summary", "reason", "line"),
    [
        ("", "empty summary", None),
        ("   \n  ", "empty summary", None),
        ("x" * (PUBLIC_SUMMARY_MAX_CHARS + 1), "too long", None),
        (f"Found a token.\nIt was {GITHUB_TOKEN} here.", "private material", 2),
        ("It reads /home/user/secret on install.", "private material", 1),
        ("It hides\x07 a bell.", "control character", 1),
        (f"First line.\n{OBSERVATIONS_HEADER}", "reserved heading", 2),
    ],
)
def test_summary_problems_are_reported(summary: str, reason: str, line: int | None) -> None:
    problems = check_public_summary(summary)

    assert TextProblem(line=line, reason=reason) in problems
    with pytest.raises(SubmissionDraftError, match=reason):
        _body(_report(), SubmissionTarget.NPM, summary)


def test_a_clean_summary_has_no_problems_and_is_not_rewritten() -> None:
    assert check_public_summary(SUMMARY) == []
    assert check_public_summary("line one\r\nline two") == []
    assert SUMMARY in _body(_report(), SubmissionTarget.NPM)


@pytest.mark.parametrize("target", [SubmissionTarget.NPM, SubmissionTarget.OPENSSF])
def test_an_untouched_draft_passes(target: SubmissionTarget) -> None:
    report = _report()
    body = _body(report, target)

    assert _check(report, target, body) == []
    assert _check(report, target, body.replace("\n", "\r\n")) == []


def test_a_changed_locked_line_is_reported_with_the_expected_text() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.NPM).replace("Version: 1.0.0", "Version: 1.0.1")

    assert _check(report, SubmissionTarget.NPM, body) == [
        TextProblem(line=2, reason="locked line changed", expected="Version: 1.0.0")
    ]


def test_a_removed_reporter_line_is_reported_near_the_end() -> None:
    report = _report()
    lines = _body(report, SubmissionTarget.NPM).split("\n")
    del lines[-1]

    assert _check(report, SubmissionTarget.NPM, "\n".join(lines)) == [
        TextProblem(
            line=len(lines),
            reason="locked line changed",
            expected="Reporter: Smiling Hyena (security@example.org)",
        )
    ]


def test_removing_every_observation_is_reported() -> None:
    report = _report()
    body = "\n".join(
        line
        for line in _body(report, SubmissionTarget.NPM).split("\n")
        if not line.startswith("- ")
    )

    problems = _check(report, SubmissionTarget.NPM, body)

    assert [problem.reason for problem in problems] == ["no cited observation left"]


def test_removing_the_summary_text_is_reported() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.NPM).replace(SUMMARY + "\n", "")

    assert [problem.reason for problem in _check(report, SubmissionTarget.NPM, body)] == [
        "empty summary"
    ]


def test_private_material_added_in_an_edit_is_reported_on_its_line() -> None:
    report = _report()
    lines = _body(report, SubmissionTarget.NPM).split("\n")
    summary_line = lines.index(SUMMARY)
    lines.insert(summary_line + 1, f"The stolen token looked like {GITHUB_TOKEN}.")

    problems = _check(report, SubmissionTarget.NPM, "\n".join(lines))

    assert problems == [TextProblem(line=summary_line + 2, reason="private material")]


def test_control_characters_and_oversize_bodies_are_reported() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.NPM).replace(SUMMARY, SUMMARY + chr(0x202E))
    assert TextProblem(line=7, reason="control character") in _check(
        report, SubmissionTarget.NPM, body
    )

    padded = _body(report, SubmissionTarget.NPM).replace(
        SUMMARY, SUMMARY + "\n" + "word " * (DRAFT_BODY_MAX_CHARS // 5)
    )
    assert TextProblem(line=None, reason="too long") in _check(report, SubmissionTarget.NPM, padded)


def test_line_marks_follow_the_edited_body() -> None:
    report = _report()
    template = _body(report, SubmissionTarget.NPM)
    locked = locked_lines(
        report, SubmissionTarget.NPM, confirmed_on=CONFIRMED_ON, reporter=REPORTER
    )
    lines = template.split("\n")
    removed = lines[10]
    lines[1] = "Version: 9.9.9"
    lines.insert(7, "A second sentence from the reviewer.")
    del lines[11]
    body = "\r\n".join(lines)

    marks = line_marks(template, body, locked=locked)

    def marked(kind: str) -> list[tuple[int | None, str]]:
        return [(mark.line, mark.text) for mark in marks if mark.mark == kind]

    assert marked("changed") == [(2, "Version: 9.9.9")]
    assert marked("added") == [(8, "A second sentence from the reviewer.")]
    assert marked("removed") == [(None, removed)]
    assert marked("summary") == [(7, SUMMARY)]
    assert {text for _, text in marked("locked")} == set(locked) - {"Version: 1.0.0"}
    assert {mark.mark for mark in marks} == {
        "same",
        "locked",
        "summary",
        "changed",
        "added",
        "removed",
    }
    # Body order, with the removed line where it stood.
    texts = [mark.text for mark in marks]
    assert texts.index(removed) == texts.index(lines[10]) + 1
    assert [mark.line for mark in marks if mark.line is not None] == list(range(1, len(lines) + 1))


def test_observation_lines_carry_no_scores_or_excerpts() -> None:
    lines = observation_lines(_report())

    assert lines == (
        "SAST install-script — package.json:4-6",
        "SAST network-exfiltration — lib/index.js:12",
    )
    assert not any("severity" in line or "confidence" in line for line in lines)
    assert not any(EXCERPT in line for line in lines)


def test_the_automatic_summary_names_the_behaviour_and_nothing_private() -> None:
    report = _report()
    summary = automatic_summary(report)

    assert summary.startswith("Version 1.0.0 of this package ")
    assert "runs code at install time" in summary and "sends data to a remote host" in summary
    assert "confirmed by a human reviewer" in summary
    assert RATIONALE not in summary and EXCERPT not in summary
    assert check_public_summary(summary) == []
    # It is a usable draft summary as it stands.
    body = _body(report, SubmissionTarget.NPM, summary)
    assert _check(report, SubmissionTarget.NPM, body) == []


def test_submission_page_urls_are_built_without_fetching() -> None:
    assert (
        submission_page_url(_report(name="@scope/pkg"), SubmissionTarget.NPM)
        == "https://www.npmjs.com/package/@scope/pkg"
    )
    assert (
        submission_page_url(
            _report(ecosystem=Ecosystem.PYPI, name="Foo.Bar"), SubmissionTarget.PYPI
        )
        == "https://pypi.org/project/foo-bar/"
    )
    assert (
        submission_page_url(_report(), SubmissionTarget.OPENSSF)
        == "https://github.com/ossf/malicious-packages"
    )
    with pytest.raises(SubmissionDraftError, match="not valid"):
        submission_page_url(_report(), SubmissionTarget.PYPI)


def test_openssf_document_uses_the_approved_body_as_details() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.OPENSSF)

    document = openssf_document_from_body(report, body.replace("\n", "\r\n"), reporter=REPORTER)

    assert document["details"] == body
    assert document["credits"] == [
        {"name": "Smiling Hyena", "type": "FINDER", "contact": ["security@example.org"]}
    ]
    _assert_no_model_text(str(document))


def test_openssf_document_rejects_private_material_and_changed_identity() -> None:
    report = _report()
    body = _body(report, SubmissionTarget.OPENSSF)

    with pytest.raises(SubmissionDraftError, match="private material"):
        openssf_document_from_body(
            report, body.replace(SUMMARY, f"{SUMMARY} {GITHUB_TOKEN}"), reporter=REPORTER
        )
    with pytest.raises(SubmissionDraftError, match="locked line changed"):
        openssf_document_from_body(
            report, body.replace("version `1.0.0`", "version `2.0.0`"), reporter=REPORTER
        )
