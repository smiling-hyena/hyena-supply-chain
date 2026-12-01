from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import pytest
from hyena_sast.analyzer import (
    PATTERN_PAYLOAD_SCHEMA,
    FindingContext,
    _envelope,
    analyze_package_dir,
    finding_context,
)
from hyena_sast.npm_patterns import SignalTier

READS_NPMRC = (
    "const fs = require('fs');\n"
    "const os = require('os');\n"
    "module.exports = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8');\n"
)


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


@pytest.mark.parametrize(
    ("entry_point", "expected"),
    [
        ("preinstall", FindingContext.INSTALL),
        ("install", FindingContext.INSTALL),
        ("postinstall", FindingContext.INSTALL),
        ("gyp:binding[0]", FindingContext.INSTALL),
        ("prepare", FindingContext.PREPARE),
        (None, FindingContext.MANIFEST),
        ("dependencies", FindingContext.MANIFEST),
        ("optionalDependencies", FindingContext.MANIFEST),
        ("runtime", FindingContext.RUNTIME),
        ("broad", FindingContext.BROAD),
    ],
)
def test_entry_point_maps_to_one_context(entry_point, expected):
    assert finding_context(entry_point) is expected


def test_runtime_signal_keeps_the_tier_its_rule_defined(tmp_path):
    report = analyze_package_dir(package(tmp_path, {"index.js": READS_NPMRC}))
    found = next(f for f in report.findings if f.flag_id == "reads-npmrc")

    assert found.context is FindingContext.RUNTIME
    assert found.tier is SignalTier.CONTEXT
    assert found.rule_tier is SignalTier.CREDENTIAL


def test_unreached_file_signal_keeps_the_tier_its_rule_defined(tmp_path):
    files = {"index.js": "module.exports = 1;\n", "lib/extra.js": READS_NPMRC}
    report = analyze_package_dir(package(tmp_path, files))
    found = next(f for f in report.findings if f.flag_id == "reads-npmrc")

    assert found.context is FindingContext.BROAD
    assert found.tier is SignalTier.CONTEXT
    assert found.rule_tier is SignalTier.CREDENTIAL


def test_install_signal_has_the_same_tier_as_its_rule(tmp_path):
    files = {"index.js": "module.exports = 1;\n", "setup.js": READS_NPMRC}
    report = analyze_package_dir(package(tmp_path, files, {"postinstall": "node setup.js"}))
    found = next(f for f in report.findings if f.flag_id == "reads-npmrc")

    assert found.context is FindingContext.INSTALL
    assert found.tier is found.rule_tier is SignalTier.CREDENTIAL


def test_signals_without_a_pattern_rule_leave_rule_tier_empty(tmp_path):
    files = {"index.js": "module.exports = 1;\n"}
    report = analyze_package_dir(package(tmp_path, files, {"postinstall": "node x.js"}))
    trigger = next(f for f in report.findings if f.flag_id == "install-lifecycle-trigger")

    assert trigger.rule_tier is None
    assert trigger.context is FindingContext.INSTALL


def test_payload_carries_the_judged_tier_only(tmp_path):
    report = analyze_package_dir(package(tmp_path, {"index.js": READS_NPMRC}))
    found = next(f for f in report.findings if f.flag_id == "reads-npmrc")
    payload = _envelope(
        found, artifact_id=uuid4(), run_id=uuid4(), payload_schema=PATTERN_PAYLOAD_SCHEMA
    ).payload

    assert payload["tier"] == "context"
    assert "rule_tier" not in payload
    assert "context" not in payload
