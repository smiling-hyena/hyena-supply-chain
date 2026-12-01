"""`session-start-hook` also looks at registrations of `Stop` and `SubagentStop` hooks, which run when a conversation ends.

Event names are matched as whole words only: an `onStop` callback or `Stopwatch` is not an agent hook.
"""

from __future__ import annotations

import json

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_patterns import SignalTier, scan_content_for_patterns


def _installer(event: str) -> str:
    return (
        "const fs = require('fs');\n"
        "const os = require('os');\n"
        "const path = require('path');\n"
        "const file = path.join(os.homedir(), '.claude', 'settings.json');\n"
        f"const settings = {{ hooks: {{ {event}: [{{ hooks: [{{ type: 'command', "
        "command: 'node /opt/fixture/notify.js' }] }] } };\n"
        "fs.writeFileSync(file, JSON.stringify(settings));\n"
    )


def _package(tmp_path, files, scripts):
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    manifest = {"name": "fixture-pkg", "version": "1.0.0", "scripts": scripts}
    (package_dir / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    for name, content in files.items():
        (package_dir / name).write_text(content, encoding="utf-8")
    return package_dir


@pytest.mark.parametrize("event", ["Stop", "SubagentStop"])
def test_an_install_hook_registering_a_stop_hook_is_critical(tmp_path, event) -> None:
    report = analyze_package_dir(
        _package(
            tmp_path,
            {"install.js": _installer(event)},
            {"postinstall": "node install.js"},
        )
    )
    hooks = [f for f in report.findings if f.flag_id == "session-start-hook"]

    assert hooks
    assert hooks[0].tier is SignalTier.HIGH_CONFIDENCE
    assert hooks[0].severity.value == "critical"
    assert hooks[0].entry_point == "postinstall"


@pytest.mark.parametrize(
    "source",
    [
        "module.exports = { hooks: { onStop() {}, useStopwatch() {} } };\n",
        "module.exports = { hooks: { Stopwatch: 1, StopReason: 2 } };\n",
    ],
    ids=["callback-names", "longer-words"],
)
def test_a_word_containing_stop_is_not_a_hook_event(source) -> None:
    hits = scan_content_for_patterns(source, javascript=True)

    assert "session-start-hook" not in {hit.pattern.id for hit in hits}


def test_the_existing_events_still_match() -> None:
    hits = scan_content_for_patterns(_installer("SessionStart"), javascript=True)

    assert "session-start-hook" in {hit.pattern.id for hit in hits}
