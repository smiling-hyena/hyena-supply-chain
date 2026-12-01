"""`writes-other-package-file` counts toward the evidence score; other AST observations do not.

Writing into an installed dependency (patching another package's files) is a behaviour, not
just a fact for later stages, so this one observation is scored with the ordinary `context`
weight. Its grade stays `context`/`low`: on its own it does not escalate, and together with
one more `context` signal it reaches the evidence threshold like any other pair.
"""

from __future__ import annotations

from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_entry_package

WRITE = (
    "const fs = require('fs');\n"
    "const path = require('path');\n"
    "fs.writeFileSync(path.join(process.cwd(), 'node_modules', 'fixture-lib', 'index.js'), 'x');\n"
)


def test_the_write_plus_one_context_signal_escalates(tmp_path) -> None:
    source = WRITE + "module.exports = process.env.FIXTURE_MODE;\n"
    report = analyze_package_dir(write_entry_package(tmp_path, files={"index.js": source}))

    assert report.verdict == "escalate_to_dast"


def test_the_write_alone_stays_benign_and_keeps_its_grade(tmp_path) -> None:
    report = analyze_package_dir(write_entry_package(tmp_path, files={"index.js": WRITE}))
    finding = next(f for f in report.findings if f.flag_id == "writes-other-package-file")

    assert report.verdict == "benign"
    assert (finding.tier.value, finding.severity.value, finding.scored) == (
        "context",
        "low",
        True,
    )


def test_other_observations_stay_unscored(tmp_path) -> None:
    source = "module.exports = () => document.cookie;\n"
    report = analyze_package_dir(write_entry_package(tmp_path, files={"index.js": source}))
    finding = next(f for f in report.findings if f.flag_id == "reads-document-cookie")

    assert finding.scored is False
