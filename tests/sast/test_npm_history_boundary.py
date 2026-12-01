"""Shell-history paths versus JS member syntax; all fixtures remain inert."""

import pytest
from hyena_sast import npm_jsast as jsast
from hyena_sast.npm_patterns import scan_content_for_patterns


def history_hits(source, *, javascript=True):
    return [
        hit
        for hit in scan_content_for_patterns(source, javascript=javascript)
        if hit.pattern.id == "reads-shell-history"
    ]


@pytest.mark.parametrize(
    "expression",
    [
        "window.history",
        "state.history.length",
        "state?.history",
        "getState().history",
        "state .history",
        "state /* note */ .history",
        "registry['key'].history",
    ],
)
def test_member_access_is_not_a_shell_history_read(expression):
    assert not history_hits(f"const name = 'history'; const result = {expression};")


@pytest.mark.parametrize(
    "path", [".history", "/home/test/.history", ".bash_history", ".zsh_history"]
)
def test_history_file_reads_are_retained(path):
    assert history_hits(f"const fs = require('fs'); fs.readFileSync('{path}');")


def test_history_path_alias_is_retained():
    assert history_hits("const p = home + '/.history'; fs.readFileSync(p);")


def test_many_properties_do_not_hide_later_real_history_read():
    source = "window.history;\n" * 80 + "fs.readFileSync('/home/test/.history');"
    hits = history_hits(source)
    assert len(hits) == 1
    assert hits[0].match.start() == source.rindex(".history")


def test_property_after_an_executed_string_does_not_remove_string_evidence():
    source = "require('child_process').execSync('cat ~/.history'); window.history;"
    assert history_hits(source)


def test_shell_commands_keep_relative_history_paths():
    assert history_hits("cat .history", javascript=False)


def test_unavailable_parser_retains_evidence(monkeypatch):
    monkeypatch.setattr(jsast, "_tree", lambda source: None)
    assert history_hits("window.history")


def test_exhausted_proof_budget_retains_unverified_candidates(monkeypatch):
    from hyena_sast import npm_patterns as patterns

    monkeypatch.setattr(patterns, "_MAX_WINDOW_PROBES", 1)
    assert history_hits("window.history; state.history;")
