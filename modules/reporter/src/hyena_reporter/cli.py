from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from hyena_contracts import AnalysisReport, LlmInput, Verdict
from hyena_contracts.io import dump_model, load_model

from hyena_reporter import build_report
from hyena_reporter.openssf import (
    OpenSsfDraftError,
    ReviewConfirmation,
    create_openssf_draft_bundle,
    load_and_validate_openssf_document,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build Hyena reports and OpenSSF drafts")
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser("build", help="Build an AnalysisReport")
    build.add_argument("--input", required=True, type=Path)
    build.add_argument("--raw-verdict", required=True, type=Path)
    build.add_argument("--final-verdict", required=True, type=Path)
    build.add_argument("--timings", type=Path)
    build.add_argument("--output", required=True, type=Path)

    draft = subparsers.add_parser(
        "openssf-draft", help="Create local OpenSSF JSON and human-review files"
    )
    draft.add_argument("--report", required=True, type=Path)
    draft.add_argument("--output-directory", required=True, type=Path)
    draft.add_argument("--credit-name", required=True)
    draft.add_argument("--credit-contact", action="append", default=[])
    draft.add_argument(
        "--reference",
        action="append",
        default=[],
        metavar="TYPE=URL",
        help="Add a public OSV reference (repeatable)",
    )
    draft.add_argument(
        "--existing-osv-root",
        type=Path,
        help="Optional malicious-packages checkout used for a fail-closed duplicate check",
    )
    draft.add_argument(
        "--confirmed-by-review",
        metavar="REVIEWER",
        help="Publish a report the pipeline left short, on a recorded human confirmation",
    )
    draft.add_argument(
        "--review-date",
        metavar="YYYY-MM-DD",
        help="Date of that human confirmation (required with --confirmed-by-review)",
    )
    draft.add_argument("--ioc-domain", action="append", default=[], metavar="DOMAIN")
    draft.add_argument("--ioc-ip", action="append", default=[], metavar="ADDRESS")
    draft.add_argument("--ioc-url", action="append", default=[], metavar="URL")
    draft.add_argument(
        "--ioc-file",
        action="append",
        default=[],
        metavar="JSON",
        help="A file the package carries or drops -- never the archive itself. e.g. "
        '\'{"paths":["package/payload.js"],"digests":{"sha256":"…"},'
        '"source":"PACKAGE_ARCHIVE","note":"…"}\' (repeatable)',
    )

    validate = subparsers.add_parser(
        "openssf-validate", help="Validate the locally supported OpenSSF JSON subset"
    )
    validate.add_argument("--input", required=True, type=Path)
    return parser


def _parse_reference(value: str) -> tuple[str, str]:
    reference_type, separator, url = value.partition("=")
    if not separator or not reference_type.strip() or not url.strip():
        raise OpenSsfDraftError("--reference must have the form TYPE=URL")
    return reference_type.strip(), url.strip()


def _require_data_output(path: Path) -> Path:
    data_root = (Path.cwd() / "data").resolve()
    resolved = path.resolve()
    try:
        inside = os.path.commonpath((str(data_root), str(resolved))) == str(data_root)
    except ValueError:
        inside = False
    if not inside:
        raise OpenSsfDraftError("draft output must stay under the repository's data/ directory")
    return path.absolute()


def _run_build(args: argparse.Namespace) -> None:
    timings = json.loads(args.timings.read_text(encoding="utf-8")) if args.timings else None
    dump_model(
        args.output,
        build_report(
            load_model(args.input, LlmInput),
            load_model(args.raw_verdict, Verdict),
            load_model(args.final_verdict, Verdict),
            stage_timings_seconds=timings,
        ),
    )


def _parse_confirmation(args: argparse.Namespace) -> ReviewConfirmation | None:
    if bool(args.confirmed_by_review) != bool(args.review_date):
        raise OpenSsfDraftError("--confirmed-by-review and --review-date go together")
    if not args.confirmed_by_review:
        return None
    return ReviewConfirmation(reviewer=args.confirmed_by_review, reviewed_on=args.review_date)


def _parse_iocs(args: argparse.Namespace) -> dict[str, Any] | None:
    files: list[Any] = []
    for value in args.ioc_file:
        try:
            entry = json.loads(value)
        except json.JSONDecodeError as exc:
            raise OpenSsfDraftError(f"--ioc-file must be a JSON object: {exc}") from exc
        if not isinstance(entry, dict):
            raise OpenSsfDraftError("--ioc-file must be a JSON object")
        files.append(entry)
    iocs = {
        "domains": args.ioc_domain,
        "ips": args.ioc_ip,
        "urls": args.ioc_url,
        "files": files,
    }
    supplied = {key: value for key, value in iocs.items() if value}
    return supplied or None


def _run_openssf_draft(args: argparse.Namespace) -> None:
    references = [_parse_reference(value) for value in args.reference]
    manifest = create_openssf_draft_bundle(
        load_model(args.report, AnalysisReport),
        _require_data_output(args.output_directory),
        credit_name=args.credit_name,
        credit_contacts=args.credit_contact,
        references=references,
        existing_osv_root=args.existing_osv_root,
        confirmed_by_review=_parse_confirmation(args),
        iocs=_parse_iocs(args),
    )
    print(json.dumps(manifest, ensure_ascii=False, sort_keys=True))


def _run_openssf_validate(args: argparse.Namespace) -> None:
    document = load_and_validate_openssf_document(args.input)
    package: dict[str, Any] = document["affected"][0]["package"]
    print(f"valid OpenSSF draft: {package['ecosystem']}/{package['name']}")


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    try:
        if args.command == "build":
            _run_build(args)
        elif args.command == "openssf-draft":
            _run_openssf_draft(args)
        else:
            _run_openssf_validate(args)
    except (OpenSsfDraftError, OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
