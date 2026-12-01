from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hyena_contracts import (
    ArtifactIntegrityStatus,
    Ecosystem,
    HumanReviewOutcome,
    HumanReviewStatus,
    PackageRef,
    ProducerInfo,
    Verdict,
    VerdictLabel,
)
from hyena_contracts.io import dump_model
from hyena_reporter import (
    OpenSsfDraftError,
    ReviewConfirmation,
    build_openssf_document,
    build_report,
    create_openssf_draft_bundle,
    find_existing_package_reports,
    load_and_validate_openssf_document,
    openssf_relative_path,
    render_review_markdown,
    validate_openssf_document,
)
from hyena_reporter.cli import main

from tests.llm.test_local import make_input


def _malicious_report(
    *,
    ecosystem: Ecosystem = Ecosystem.NPM,
    name: str = "safe",
    version: str = "1.0.0",
    rationale: str = "An install hook contacts a credential collection endpoint.",
):
    value, signal = make_input()
    package = PackageRef(ecosystem=ecosystem, name=name, version=version)
    value.artifact.package = package
    assert value.artifact.artifact_reference is not None
    value.artifact.artifact_reference.package = package
    verdict = Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.MALICIOUS,
        risk_score=0.96,
        confidence=0.91,
        rationale=rationale,
        evidence_signal_ids=[signal.signal_id],
        producer=ProducerInfo(name="fixture-policy", version="1.0.0"),
        model_name="fixture-model",
        prompt_version="fixture-v1",
    )
    report = build_report(value, verdict, verdict)
    report.created_at = datetime(2026, 9, 8, 1, 2, 3, 456789, tzinfo=UTC)
    return report


def test_builds_strict_individual_openssf_document() -> None:
    report = _malicious_report()

    document = build_openssf_document(
        report,
        credit_name="Hyena Research Team",
        credit_contacts=["https://github.com/smiling-hyena"],
        references=[("REPORT", "https://example.invalid/public-analysis")],
    )

    assert set(document) == {
        "schema_version",
        "published",
        "modified",
        "details",
        "affected",
        "references",
        "credits",
    }
    assert "id" not in document and "summary" not in document
    assert document["schema_version"] == "1.7.4"
    assert document["published"] == "2026-09-08T01:02:03Z"
    assert document["modified"] == document["published"]
    assert document["affected"] == [
        {"package": {"ecosystem": "npm", "name": "safe"}, "versions": ["1.0.0"]}
    ]
    assert report.artifact.sha256 in document["details"]
    assert "Dynamic-analysis coverage" in document["details"]
    assert "human must" not in document["details"].casefold()
    assert document["credits"][0]["type"] == "FINDER"
    validate_openssf_document(document)


def test_normalizes_pypi_and_preserves_scoped_npm_paths() -> None:
    pypi = _malicious_report(ecosystem=Ecosystem.PYPI, name="Foo_Bar.BAZ")
    pypi_document = build_openssf_document(pypi, credit_name="Hyena")
    assert pypi_document["affected"][0]["package"] == {
        "ecosystem": "PyPI",
        "name": "foo-bar-baz",
    }
    assert openssf_relative_path(pypi).parts[:4] == (
        "osv",
        "malicious",
        "pypi",
        "foo-bar-baz",
    )

    scoped = _malicious_report(name="@Example/Install-Helper")
    scoped_document = build_openssf_document(scoped, credit_name="Hyena")
    assert openssf_relative_path(scoped).parts[:5] == (
        "osv",
        "malicious",
        "npm",
        "@example",
        "install-helper",
    )
    # OpenSSF asked for the registry URL to be left out: the page stops existing once
    # the package is taken down. Nothing adds a reference on its own any more.
    assert "references" not in scoped_document


def test_requires_malicious_available_exact_and_cited_evidence() -> None:
    report = _malicious_report()
    report.final_verdict.label = VerdictLabel.SUSPICIOUS
    with pytest.raises(OpenSsfDraftError, match="malicious"):
        build_openssf_document(report, credit_name="Hyena")

    report = _malicious_report()
    report.final_verdict.evidence_signal_ids = []
    with pytest.raises(OpenSsfDraftError, match="cite"):
        build_openssf_document(report, credit_name="Hyena")

    report = _malicious_report(name="../escape")
    with pytest.raises(OpenSsfDraftError, match="npm names"):
        build_openssf_document(report, credit_name="Hyena")

    report = _malicious_report()
    assert report.artifact.artifact_reference is not None
    report.artifact.artifact_reference.integrity_status = ArtifactIntegrityStatus.FAILED
    with pytest.raises(OpenSsfDraftError, match="integrity"):
        build_openssf_document(report, credit_name="Hyena")


def test_redacts_secrets_paths_and_does_not_export_unverified_iocs() -> None:
    token = "npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    github_token = "github_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    pypi_token = "pypi-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    local_path = r"C:\Users\user\private\payload.js"
    linux_path = "/opt/hyena/private/payload.js"
    report = _malicious_report(
        rationale=f"Observed {token}, {github_token}, and {pypi_token} in {local_path} {linux_path}"
    )
    signal = report.sast_signals.signals[0]
    signal.evidence[0].location = local_path
    signal.evidence[0].excerpt = f"token={token}"
    signal.payload["ioc"] = {"type": "ip", "value": "require('https')"}

    document = build_openssf_document(report, credit_name="Hyena")
    rendered = json.dumps(document)
    assert token not in rendered
    assert github_token not in rendered
    assert pypi_token not in rendered
    assert local_path not in rendered
    assert linux_path not in rendered
    assert "database_specific" not in document


def test_rejects_reserved_marker_and_private_credit() -> None:
    report = _malicious_report(
        rationale="malicious " + "_-= Per source details. Do not edit below this line.=-_"
    )
    with pytest.raises(OpenSsfDraftError, match="reserved"):
        build_openssf_document(report, credit_name="Hyena")
    with pytest.raises(OpenSsfDraftError, match="credit"):
        build_openssf_document(
            _malicious_report(),
            credit_name="token=npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
        )


def test_rejects_naive_timestamp_and_neutralizes_markdown_injection() -> None:
    report = _malicious_report(rationale="Observed ![tracking](https://example.invalid/pixel)")
    document = build_openssf_document(report, credit_name="Hyena")
    assert "![" not in document["details"]

    report.created_at = datetime(2026, 9, 8, 1, 2, 3)
    with pytest.raises(OpenSsfDraftError, match="timezone-aware"):
        build_openssf_document(report, credit_name="Hyena")


def test_bundle_is_deterministic_hashed_and_never_overwrites(tmp_path: Path) -> None:
    report = _malicious_report(name="bundle-test")
    output = tmp_path / "bundle"

    first = create_openssf_draft_bundle(report, output, credit_name="Hyena")
    second = create_openssf_draft_bundle(report, output, credit_name="Hyena")

    assert second == first
    assert first["external_submission"] == "not_performed"
    assert first["duplicate_check"] == "not_run"
    for entry in first["files"].values():
        content = (output / entry["path"]).read_bytes()
        assert hashlib.sha256(content).hexdigest() == entry["sha256"]
    review = output / "review.md"
    review_text = review.read_text(encoding="utf-8")
    assert "HUMAN_REVIEW_PENDING" in review_text
    assert "**NOT_RUN** — no OpenSSF checkout was supplied" in review_text
    review.write_text("changed", encoding="utf-8")
    with pytest.raises(OpenSsfDraftError, match="overwrite"):
        create_openssf_draft_bundle(report, output, credit_name="Hyena")


def test_bundle_rejects_a_linked_output_component(tmp_path: Path) -> None:
    real_directory = tmp_path / "real"
    real_directory.mkdir()
    linked_directory = tmp_path / "linked"
    try:
        linked_directory.symlink_to(real_directory, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation is unavailable on this host")

    with pytest.raises(OpenSsfDraftError, match="symlink or junction"):
        create_openssf_draft_bundle(
            _malicious_report(name="link-test"),
            linked_directory / "draft",
            credit_name="Hyena",
        )


def test_duplicate_inventory_blocks_new_report(tmp_path: Path) -> None:
    root = tmp_path / "malicious-packages"
    package_dir = root / "osv" / "malicious" / "npm" / "safe"
    package_dir.mkdir(parents=True)
    existing = package_dir / "MAL-2026-1.json"
    existing.write_text(
        json.dumps(
            {"affected": [{"package": {"ecosystem": "npm", "name": "safe"}, "versions": ["0.9"]}]}
        ),
        encoding="utf-8",
    )
    matches = find_existing_package_reports(root, ecosystem=Ecosystem.NPM, package_name="safe")
    assert matches == ["osv/malicious/npm/safe/MAL-2026-1.json"]
    with pytest.raises(OpenSsfDraftError, match="already exists"):
        create_openssf_draft_bundle(
            _malicious_report(),
            tmp_path / "draft",
            credit_name="Hyena",
            existing_osv_root=root,
        )


def test_clean_duplicate_inventory_is_recorded_as_passed(tmp_path: Path) -> None:
    root = tmp_path / "malicious-packages"
    (root / "osv" / "malicious").mkdir(parents=True)
    output = tmp_path / "draft"

    manifest = create_openssf_draft_bundle(
        _malicious_report(name="new-package"),
        output,
        credit_name="Hyena",
        existing_osv_root=root,
    )

    assert manifest["duplicate_check"] == "passed"
    review = (output / "review.md").read_text(encoding="utf-8")
    assert "Existing-package duplicate check: passed" in review


def test_duplicate_inventory_fails_closed_on_missing_identity(tmp_path: Path) -> None:
    root = tmp_path / "malicious-packages"
    package_dir = root / "osv" / "malicious" / "npm" / "safe"
    package_dir.mkdir(parents=True)
    (package_dir / "MAL-2026-1.json").write_text(
        json.dumps({"affected": [{"versions": ["1.0.0"]}]}),
        encoding="utf-8",
    )

    with pytest.raises(OpenSsfDraftError, match="identity"):
        find_existing_package_reports(root, ecosystem=Ecosystem.NPM, package_name="safe")


def test_validator_rejects_fields_owned_by_openssf() -> None:
    document = build_openssf_document(_malicious_report(), credit_name="Hyena")
    document["id"] = "MAL-0000"
    with pytest.raises(OpenSsfDraftError, match="unexpected document fields"):
        validate_openssf_document(document)


def test_validator_rechecks_edited_identity_and_reference_secrets() -> None:
    document = build_openssf_document(_malicious_report(), credit_name="Hyena")
    document["affected"][0]["package"]["name"] = r"C:\private\package"
    with pytest.raises(OpenSsfDraftError, match="unsafe"):
        validate_openssf_document(document)

    document = build_openssf_document(_malicious_report(), credit_name="Hyena")
    document["affected"][0]["versions"] = ["pypi-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"]
    with pytest.raises(OpenSsfDraftError, match="version"):
        validate_openssf_document(document)

    document = build_openssf_document(
        _malicious_report(),
        credit_name="Hyena",
        references=[("REPORT", "https://example.invalid/analysis")],
    )
    document["references"][0]["url"] += "?access_token=not-public"
    with pytest.raises(OpenSsfDraftError, match="public HTTP"):
        validate_openssf_document(document)


def test_file_validator_requires_openssf_filename_and_canonical_path(tmp_path: Path) -> None:
    report = _malicious_report(name="path-test")
    output = tmp_path / "bundle"
    manifest = create_openssf_draft_bundle(report, output, credit_name="Hyena")
    valid_path = output / manifest["files"]["openssf_json"]["path"]
    assert load_and_validate_openssf_document(valid_path)["affected"]

    wrong_name = valid_path.with_name("draft.json")
    wrong_name.write_bytes(valid_path.read_bytes())
    with pytest.raises(OpenSsfDraftError, match="filename"):
        load_and_validate_openssf_document(wrong_name)

    wrong_directory = output / "osv" / "malicious" / "npm" / "other" / valid_path.name
    wrong_directory.parent.mkdir(parents=True)
    wrong_directory.write_bytes(valid_path.read_bytes())
    with pytest.raises(OpenSsfDraftError, match="canonical"):
        load_and_validate_openssf_document(wrong_directory)


def test_cli_creates_only_a_local_data_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = tmp_path / "report.json"
    dump_model(report_path, _malicious_report(name="cli-test"))
    output = tmp_path / "data" / "disclosure" / "cli-test"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hyena-reporter",
            "openssf-draft",
            "--report",
            str(report_path),
            "--output-directory",
            str(output),
            "--credit-name",
            "Hyena",
        ],
    )

    main()

    manifest = json.loads(capsys.readouterr().out)
    assert manifest["external_submission"] == "not_performed"
    assert (output / "draft-manifest.json").is_file()
    assert len(list((output / "osv" / "malicious").rglob("MAL-0000-*.json"))) == 1


@pytest.mark.parametrize(
    "outcome",
    [HumanReviewOutcome.FALSE_POSITIVE, HumanReviewOutcome.INCONCLUSIVE],
)
def test_a_report_a_reviewer_did_not_confirm_produces_no_draft(outcome: HumanReviewOutcome) -> None:
    # The status alone could not say this: a report a reviewer had already judged a
    # false positive still looked like any other final malicious verdict.
    report = _malicious_report()
    report.human_review_status = HumanReviewStatus.COMPLETED
    report.human_review_outcome = outcome

    with pytest.raises(OpenSsfDraftError, match="no submission draft"):
        build_openssf_document(report, credit_name="Hyena Research Team")


def test_an_unreviewed_or_confirmed_report_still_produces_a_draft() -> None:
    unreviewed = _malicious_report()
    confirmed = _malicious_report()
    confirmed.human_review_status = HumanReviewStatus.COMPLETED
    confirmed.human_review_outcome = HumanReviewOutcome.CONFIRMED_MALICIOUS

    for report in (unreviewed, confirmed):
        validate_openssf_document(build_openssf_document(report, credit_name="Hyena Research Team"))


def test_the_model_rationale_stays_out_of_the_public_json() -> None:
    rationale = "The package is certainly part of a coordinated state-sponsored campaign."
    report = _malicious_report(rationale=rationale)

    document = build_openssf_document(report, credit_name="Hyena Research Team")
    review = render_review_markdown(report, document)

    assert rationale not in document["details"]
    assert "Automated assessment" not in document["details"]
    # The reviewer still sees it, labelled as the model's.
    assert "Model-written rationale" in review
    assert rationale in review


def test_a_review_outcome_needs_a_completed_review() -> None:
    report = _malicious_report()
    data = report.model_dump(mode="json")
    data["human_review_outcome"] = "false_positive"

    with pytest.raises(ValueError, match="completed review"):
        type(report).model_validate(data)


def _review_confirmed_report(label: VerdictLabel = VerdictLabel.SUSPICIOUS):
    """A report the pipeline left short and a reviewer then confirmed malicious."""

    report = _malicious_report(name="review-confirmed")
    report.final_verdict.label = label
    report.human_review_status = HumanReviewStatus.COMPLETED
    report.human_review_outcome = HumanReviewOutcome.CONFIRMED_MALICIOUS
    return report


def test_a_suspicious_report_needs_the_review_that_confirmed_it_named() -> None:
    # A package where the pipeline stopped at `suspicious` because the require probe
    # never ran, and a reviewer read the archive and confirmed it. Publishing it is
    # allowed, but only while the public text says whose call it was.
    report = _review_confirmed_report()

    with pytest.raises(OpenSsfDraftError, match="reviewer and review date"):
        build_openssf_document(report, credit_name="Hyena")

    document = build_openssf_document(
        report,
        credit_name="Hyena",
        confirmed_by_review=ReviewConfirmation(reviewer="smiling-hyena", reviewed_on="2026-01-01"),
    )
    validate_openssf_document(document)
    assert "Basis: automated analysis scored this package `suspicious`" in document["details"]
    assert "smiling-hyena" in document["details"]
    assert "2026-01-01" in document["details"]


def test_an_unconfirmed_suspicious_report_still_produces_no_draft() -> None:
    report = _malicious_report()
    report.final_verdict.label = VerdictLabel.SUSPICIOUS

    with pytest.raises(OpenSsfDraftError, match="completed review"):
        build_openssf_document(
            report,
            credit_name="Hyena",
            confirmed_by_review=ReviewConfirmation(reviewer="a", reviewed_on="2026-01-01"),
        )


@pytest.mark.parametrize("reviewed_on", ["20260920", "2026-09-31", "yesterday", ""])
def test_a_review_date_that_is_not_an_iso_date_is_refused(reviewed_on: str) -> None:
    with pytest.raises(OpenSsfDraftError, match="ISO date"):
        ReviewConfirmation(reviewer="smiling-hyena", reviewed_on=reviewed_on)


def test_a_reviewer_name_carrying_private_material_is_refused() -> None:
    with pytest.raises(OpenSsfDraftError, match="reviewer name"):
        ReviewConfirmation(
            reviewer="token=npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", reviewed_on="2026-01-01"
        )


def test_the_review_bundle_records_who_confirmed_it(tmp_path: Path) -> None:
    report = _review_confirmed_report()
    confirmation = ReviewConfirmation(reviewer="smiling-hyena", reviewed_on="2026-01-01")

    manifest = create_openssf_draft_bundle(
        report,
        tmp_path / "bundle",
        credit_name="Hyena",
        confirmed_by_review=confirmation,
    )

    assert manifest["verdict_basis"] == "human_review"
    assert manifest["review_confirmation"] == {
        "reviewer": "smiling-hyena",
        "reviewed_on": "2026-01-01",
        "pipeline_label": "suspicious",
    }
    review = (tmp_path / "bundle" / "review.md").read_text(encoding="utf-8")
    assert "Draft basis: **human review**" in review


def test_operator_supplied_indicators_reach_the_public_json() -> None:
    # The shape is upstream's: database_specific.iocs is an object, not a list. A string
    # array here is what made the first real submission fail OpenSSF's own validator.
    report = _malicious_report(name="ioc-test")

    document = build_openssf_document(
        report,
        credit_name="Hyena",
        iocs={
            "domains": ["Callback.Example.ORG", "callback.example.org"],
            "ips": ["185.199.108.153"],
            "urls": ["https://callback.example.org/collect"],
            "files": [
                {
                    "paths": ["package/payload.js"],
                    "digests": {"sha256": "A" * 64},
                    "source": "PACKAGE_ARCHIVE",
                    "note": "Reads document.cookie and beacons it to the callback domain.",
                }
            ],
        },
    )

    indicators = document["database_specific"]["iocs"]
    assert indicators["domains"] == ["callback.example.org"]
    assert indicators["ips"] == ["185.199.108.153"]
    assert indicators["urls"] == ["https://callback.example.org/collect"]
    assert [entry["digests"] for entry in indicators["files"]] == [{"sha256": "a" * 64}]
    # The archive is the package, not something the package carries: OpenSSF rejected it
    # as an indicator, so nothing puts it here.
    assert str(report.artifact.sha256) not in json.dumps(indicators)
    validate_openssf_document(document)


@pytest.mark.parametrize(
    ("iocs", "message"),
    [
        ({"domains": ["dast-vm.local"]}, "public internet"),
        ({"domains": ["not a domain"]}, "public domain name"),
        ({"ips": ["127.0.0.1"]}, "public address"),
        ({"ips": ["10.0.0.4"]}, "public address"),
        ({"urls": ["file:///home/user/payload.js"]}, "public HTTP"),
        ({"files": [{"paths": ["/home/user/payload.js"]}]}, "package-relative"),
        ({"files": [{"note": "no indicator here"}]}, "at least one path or digest"),
        ({"files": [{"digests": {"sha256": "abc"}}]}, "64 hex"),
        ({"files": [{"paths": ["p"], "source": "GUESSED"}]}, "PACKAGE_ARCHIVE"),
        ({"files": [{"paths": ["p"], "reason": "x"}]}, "paths, note, source and digests"),
        ({"observed": ["x"]}, "domains, ips, urls and files"),
        ({}, "no indicator"),
    ],
)
def test_indicators_that_are_the_sandbox_or_malformed_are_refused(
    iocs: dict[str, object], message: str
) -> None:
    with pytest.raises(OpenSsfDraftError, match=message):
        build_openssf_document(_malicious_report(), credit_name="Hyena", iocs=iocs)


def test_the_validator_accepts_upstream_iocs_and_rejects_the_old_string_list() -> None:
    document = build_openssf_document(
        _malicious_report(),
        credit_name="Hyena",
        iocs={"domains": ["callback.example.org"]},
    )
    validate_openssf_document(document)

    document["database_specific"]["iocs"] = ["callback.example.org"]
    with pytest.raises(OpenSsfDraftError, match="domains, ips, urls and files"):
        validate_openssf_document(document)

    document["database_specific"] = {"origins": [{"sha256": "x"}]}
    with pytest.raises(OpenSsfDraftError, match="only iocs"):
        validate_openssf_document(document)


def test_indicators_are_absent_unless_the_operator_asked_for_them() -> None:
    document = build_openssf_document(_malicious_report(), credit_name="Hyena")

    assert "database_specific" not in document


def test_cli_publishes_a_review_confirmed_report_with_indicators(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = tmp_path / "report.json"
    dump_model(report_path, _review_confirmed_report())
    output = tmp_path / "data" / "disclosure" / "cli-review"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hyena-reporter",
            "openssf-draft",
            "--report",
            str(report_path),
            "--output-directory",
            str(output),
            "--credit-name",
            "smiling-hyena",
            "--confirmed-by-review",
            "smiling-hyena",
            "--review-date",
            "2026-01-01",
            "--ioc-domain",
            "callback.example.org",
            "--ioc-file",
            json.dumps({"paths": ["package/payload.js"], "digests": {"sha256": "b" * 64}}),
        ],
    )

    main()

    manifest = json.loads(capsys.readouterr().out)
    assert manifest["verdict_basis"] == "human_review"
    assert manifest["indicators_published"] == 2
    draft = next((output / "osv" / "malicious").rglob("MAL-0000-*.json"))
    document = json.loads(draft.read_text(encoding="utf-8"))
    assert document["database_specific"]["iocs"]["domains"] == ["callback.example.org"]
    assert "confirmed the package malicious on 2026-01-01" in document["details"]


def test_cli_refuses_half_a_confirmation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report_path = tmp_path / "report.json"
    dump_model(report_path, _review_confirmed_report())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hyena-reporter",
            "openssf-draft",
            "--report",
            str(report_path),
            "--output-directory",
            str(tmp_path / "data" / "half"),
            "--credit-name",
            "smiling-hyena",
            "--confirmed-by-review",
            "smiling-hyena",
        ],
    )

    with pytest.raises(SystemExit):
        main()


def test_a_draft_carries_no_registry_url_and_no_archive_indicator(tmp_path: Path) -> None:
    # The registry page stops existing once the package is taken down, and the iocs
    # file list is for what the package carries or drops, not for the package itself.
    report = _malicious_report(name="review-feedback")

    document = build_openssf_document(report, credit_name="smiling-hyena")
    assert "references" not in document
    assert "database_specific" not in document
    validate_openssf_document(document)
    # The archive digest is still stated, in the sentence a reader checks it against.
    assert str(report.artifact.sha256) in document["details"]

    manifest = create_openssf_draft_bundle(
        report,
        tmp_path / "bundle",
        credit_name="smiling-hyena",
        references=[("REPORT", "https://example.invalid/write-up")],
    )
    published = json.loads(
        (tmp_path / "bundle" / openssf_relative_path(report)).read_text(encoding="utf-8")
    )
    assert published["references"] == [
        {"type": "REPORT", "url": "https://example.invalid/write-up"}
    ]
    assert manifest["indicators_published"] == 0
