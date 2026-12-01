"""Runtime mode predicates are not environment collection; branches still scan."""

import json

import pytest
from hyena_sast import analyze_package_dir
from hyena_sast import npm_jsast as jsast
from hyena_sast.npm_patterns import scan_content_for_candidates


def env_candidates(source):
    return [
        c
        for c in scan_content_for_candidates(source, javascript=True, filter_mode_guards=True)
        if c.pattern.id == "reads-env-vars"
    ]


@pytest.mark.parametrize(
    "condition",
    [
        "process.env.NODE_ENV === 'production'",
        "'development' !== process.env.NODE_ENV",
        'process.env.NODE_ENV == "test"',
        "(process.env.NODE_ENV != 'staging')",
    ],
)
def test_direct_branch_predicates_are_classified(condition):
    assert not env_candidates(f"if ({condition}) {{ const label = 'text'; }}")


@pytest.mark.parametrize(
    "source",
    [
        "fetch(url, {body: process.env.NODE_ENV});",
        "const mode = process.env.NODE_ENV;",
        "const isProduction = process.env.NODE_ENV === 'production';",
        "if (process.env.SECRET_TOKEN === 'production') work();",
        "if (process.env.NODE_ENV === suppliedMode) work();",
        "if (process.env.NODE_ENV === 'custom-secret') work();",
        "if (process.env['NODE_ENV'] === 'production') work();",
        "if (JSON.stringify(process.env)) work();",
        "fetch(url, {body: process.env.NODE_ENV === 'production'});",
    ],
)
def test_values_and_unproven_guards_retain_evidence(source):
    assert env_candidates(source)


def test_later_environment_read_survives_many_mode_guards():
    source = "if (process.env.NODE_ENV === 'production') work();\n" * 80
    source += "const data = process.env.SECRET_TOKEN;"
    [candidate] = env_candidates(source)
    assert candidate.match.start() == source.rindex("process.env")


def test_unavailable_parser_keeps_evidence(monkeypatch):
    monkeypatch.setattr(jsast, "_tree", lambda source: None)
    assert env_candidates("if (process.env.NODE_ENV === 'production') work();")


def test_default_pattern_api_does_not_remove_install_context_evidence():
    source = "if (process.env.NODE_ENV === 'production') work();"
    assert any(
        c.pattern.id == "reads-env-vars"
        for c in scan_content_for_candidates(source, javascript=True)
    )


def test_install_guard_kept_runtime_guard_filtered_and_branch_contents_scanned(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "fixture", "version": "1.0.0", "main": "index.js"})
    )
    (tmp_path / "index.js").write_text(
        "if (process.env.NODE_ENV === 'production') { atob('Zml4dHVyZQ=='); }"
    )
    report = analyze_package_dir(tmp_path)
    assert not any(f.flag_id == "reads-env-vars" for f in report.findings)
    assert any(f.flag_id == "base64-decode" for f in report.findings)
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "fixture",
                "version": "1.0.0",
                "scripts": {"postinstall": "node index.js"},
            }
        )
    )
    report = analyze_package_dir(tmp_path)
    assert any(
        f.flag_id == "reads-env-vars" and f.entry_point == "postinstall" for f in report.findings
    )
