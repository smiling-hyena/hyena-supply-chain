from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from hyena_sast.analyzer import PATTERN_PAYLOAD_SCHEMA, _envelope, analyze_package_dir


def package(root, files: dict[str, str], scripts: dict[str, str] | None = None):
    manifest: dict[str, Any] = {"name": "fixture-pkg", "version": "1.0.0", "main": "index.js"}
    if scripts:
        manifest["scripts"] = scripts
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def finding_of(report, flag_id: str):
    return next(finding for finding in report.findings if finding.flag_id == flag_id)


def test_file_path_match_is_classified_as_file(tmp_path):
    source = (
        "const fs = require('fs');\nconst os = require('os');\n"
        "module.exports = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8');\n"
    )
    found = finding_of(analyze_package_dir(package(tmp_path, {"index.js": source})), "reads-npmrc")

    assert (found.provider, found.artifact_kind, found.artifact) == ("npm", "file", ".npmrc")


def test_environment_name_match_is_classified_as_env(tmp_path):
    source = "module.exports = () => process.env.AWS_SECRET_ACCESS_KEY;\n"
    report = analyze_package_dir(package(tmp_path, {"index.js": source}))
    found = finding_of(report, "reads-aws-creds")

    assert (found.provider, found.artifact_kind) == ("aws", "env")
    assert found.artifact == "AWS_SECRET_ACCESS_KEY"


def test_value_written_in_code_is_recorded_by_its_prefix_only(tmp_path):
    files = {
        "index.js": "module.exports = 1;\n",
        "scripts/deploy.sh": "#!/bin/sh\nTOKEN=ghp_0123456789abcdefABCD\n",
    }
    found = finding_of(analyze_package_dir(package(tmp_path, files)), "reads-github-tokens")

    assert (found.provider, found.artifact_kind, found.artifact) == ("github", "embedded", "ghp_*")


def test_destination_word_carries_its_service(tmp_path):
    source = "module.exports = (t, m) => 'https://api.telegram.org/bot' + t + '/' + m;\n"
    found = finding_of(
        analyze_package_dir(package(tmp_path, {"index.js": source})), "telegram-exfil"
    )

    assert (found.provider, found.artifact_kind) == ("telegram", "url")


def test_rules_outside_the_vocabulary_are_not_classified(tmp_path):
    source = (
        "const { spawnSync } = require('child_process');\nmodule.exports = () => spawnSync('ls');\n"
    )
    report = analyze_package_dir(package(tmp_path, {"index.js": source}))
    found = finding_of(report, "child-process-spawn")

    assert (found.provider, found.artifact_kind, found.artifact) == (None, None, None)


def test_classification_is_not_sent_downstream_yet(tmp_path):
    source = "module.exports = () => process.env.AWS_SECRET_ACCESS_KEY;\n"
    report = analyze_package_dir(package(tmp_path, {"index.js": source}))
    payload = _envelope(
        finding_of(report, "reads-aws-creds"),
        artifact_id=uuid4(),
        run_id=uuid4(),
        payload_schema=PATTERN_PAYLOAD_SCHEMA,
    ).payload

    assert not {"provider", "artifact_kind", "artifact"} & set(payload)
