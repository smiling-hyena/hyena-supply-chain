"""Policy v33: a data or document file does not run a publish.

An example index JSON file can store a release checklist as a markdown string --
``Release auf npm veröffentlicht (`pnpm publish`)``. "veröffentlicht (" reads as a call and
the backtick as the start of a command, so every excerpt check passed. Nothing loads a JSON
or markdown file as code.
"""

from __future__ import annotations

import pytest

from tests.llm.test_comment_bounds_v28 import RULE, _run

CHECKLIST = (
    "- [ ] PR erstellt & Review durchführt\\n- [ ] Release auf npm veröffentlicht "
    "(`pnpm publish`)\\n\\n---\\n\\n## 🎉 Success Metrics"
)


def test_a_checklist_in_a_json_index_is_not_self_propagation() -> None:
    """The case as the scanner quoted it."""

    assert RULE not in _run("shared/sample-index.json", CHECKLIST)


@pytest.mark.parametrize(
    "location",
    ["README.md", "docs.mdx", ".github/workflows/release.yml", "notes.txt", "dist/index.js.map"],
)
def test_other_data_and_document_files_are_not_self_propagation(location: str) -> None:
    assert RULE not in _run(location, "execSync('npm publish --access public')")


def test_the_same_command_in_code_is_still_self_propagation() -> None:
    assert _run("dist/index.js", "execSync('npm publish --access public')") == [RULE]
