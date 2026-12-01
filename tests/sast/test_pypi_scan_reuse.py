"""Scan reuse and budgets, using inert source files and a controlled clock."""

import ast
import tokenize
from collections import Counter
from uuid import uuid4

import pytest
from hyena_contracts import (
    Evidence,
    ProducerInfo,
    SignalBundle,
    SignalSeverity,
    StageOutcome,
)
from hyena_sast import pypi
from hyena_sast.analyzer import _signal
from hyena_sast.pypi_rules import Finding
from hyena_sast.pypi_syntax import parent_map, parsing_session


def test_scan_reads_and_parses_each_python_source_once(tmp_path, monkeypatch):
    sources = {
        "setup.py": 'from setuptools import setup\nsetup(name="fixture", packages=["demo"])\n',
        "demo/__init__.py": "from .helpers import describe\n",
        "demo/helpers.py": 'import json\ndef describe(value):\n    return json.dumps({"value": value})\n',
    }
    for path, source in sources.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
    reads, parses = Counter(), Counter()
    original_open, original_parse = tokenize.open, ast.parse

    def opened(path):
        reads[path.relative_to(tmp_path).as_posix()] += 1
        return original_open(path)

    def parsed(source, filename="<unknown>", **kwargs):
        parses[filename] += 1
        return original_parse(source, filename=filename, **kwargs)

    monkeypatch.setattr(tokenize, "open", opened)
    monkeypatch.setattr(ast, "parse", parsed)
    assert pypi.scan_pypi(tmp_path, list(sources)) == ([], [])
    assert reads == parses == Counter({path: 1 for path in sources})


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("def broken(:\n    pass\n", "SyntaxError"),
        ("def broken():\npass\n", "IndentationError"),
    ],
)
def test_invalid_source_parse_is_reused_within_one_scan(tmp_path, monkeypatch, source, reason):
    (tmp_path / "broken.py").write_text(source)
    calls = 0
    original = ast.parse

    def parsed(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", parsed)
    _, skipped = pypi.scan_pypi(tmp_path, ["broken.py"])
    assert calls == 1
    assert [item["reason"] for item in skipped] == [f"Python AST parse failed: {reason}"]


def test_many_small_sources_do_not_thrash_parse_cache(tmp_path, monkeypatch):
    paths = [f"module_{number}.py" for number in range(256)]
    for path in paths:
        (tmp_path / path).write_text("VALUE = 1\n")
    count = 0
    original = ast.parse

    def parsed(*args, **kwargs):
        nonlocal count
        count += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", parsed)
    assert pypi.scan_pypi(tmp_path, paths) == ([], [])
    assert count == len(paths)


def test_cached_facts_are_isolated_between_callers_and_scans(monkeypatch):
    tree = ast.parse("import json as codec\n")
    walk_count = 0
    original = ast.walk

    def walked(node):
        nonlocal walk_count
        walk_count += 1
        return original(node)

    monkeypatch.setattr(ast, "walk", walked)

    @parsing_session
    def scan():
        aliases = pypi._import_aliases(tree)
        aliases.clear()
        assert pypi._import_aliases(tree) == {"codec": "json"}
        parents = parent_map(tree)
        parents.clear()
        assert parent_map(tree)[id(tree.body[0])] is tree
        paths = frozenset({"demo/__init__.py"})
        modules = pypi._local_module_index(paths)
        modules.clear()
        assert pypi._local_module_index(paths) == {"demo": paths}

    scan()
    assert walk_count == 1  # Alias passes and the parent map share one traversal.
    scan()
    assert walk_count == 2


def test_required_files_share_one_grace_period(tmp_path, monkeypatch):
    paths = ["a/setup.py", "b/setup.py"]
    for path in paths:
        target = tmp_path / path
        target.parent.mkdir()
        target.write_text("VALUE = 1\n")
    clock, analysed, unscanned = [0.0], [], []
    monkeypatch.setattr(pypi.time, "monotonic", lambda: clock[0])

    def delayed(path, *args, **kwargs):
        analysed.append(path)
        clock[0] += pypi.REQUIRED_FILE_GRACE_SECONDS + 1
        return []

    monkeypatch.setattr(pypi, "_ast_findings", delayed)
    pypi.scan_pypi(tmp_path, paths, deadline=0.0, unscanned=unscanned)
    assert analysed == [paths[0]]
    assert unscanned == [paths[1]]


def test_preparation_timeout_is_reported_without_leaking_to_next_scan(tmp_path, monkeypatch):
    (tmp_path / "module.py").write_text("VALUE = 1\n")
    clock = [0.0]
    monkeypatch.setattr(pypi.time, "monotonic", lambda: clock[0])
    original = pypi._build_targets

    def delayed(*args, **kwargs):
        result = original(*args, **kwargs)
        clock[0] += pypi.REQUIRED_FILE_GRACE_SECONDS + 1
        return result

    monkeypatch.setattr(pypi, "_build_targets", delayed)
    unscanned = []
    findings, skipped = pypi.scan_pypi(
        tmp_path,
        ["module.py"],
        deadline=0.0,
        unscanned=unscanned,
    )
    assert findings == []
    assert unscanned == ["module.py"]
    assert skipped == [{"path": ".", "reason": "package preparation time budget exceeded"}]
    assert pypi.scan_pypi(tmp_path, ["module.py"]) == ([], [])


def test_details_cannot_override_signal_identity_or_tier():
    finding = Finding(
        rule_id="py-reads-secret-env",
        tier="context",
        severity=SignalSeverity.LOW,
        confidence=0.7,
        entry_point="runtime",
        evidence=Evidence(kind="source", location="fixture.py"),
        details={
            "ecosystem": "npm",
            "tier": "high_confidence",
            "entry_point": "build",
            "rule_version": 999,
        },
    )
    bundle = SignalBundle(
        artifact_id=uuid4(),
        producer=ProducerInfo(name="fixture", version="0"),
        outcome=StageOutcome.SUCCEEDED,
    )
    signal = _signal(bundle, finding)
    assert signal.payload == {
        "ecosystem": "pypi",
        "tier": "context",
        "entry_point": "runtime",
        "rule_version": finding.rule.version,
        # Built by the test, outside the analyzer package, so no analyzer call site exists.
        "rule_origin": [],
    }
