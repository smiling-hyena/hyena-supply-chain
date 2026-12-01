"""Policy v30: an error message about publishing is not publishing.

A package generator that, only when asked with `--publish`, runs `npm publish` in the
directory it generated must not be read as self-propagating on the error it throws when
that fails -- ``throw new Error(`npm publish failed in ${outDir}: ...`)`` -- although the
backtick opens the string right before the words and the command-first check (v25) passes.
"""

from __future__ import annotations

from tests.llm.test_comment_bounds_v28 import RULE, _run


def test_an_error_message_is_not_self_propagation() -> None:
    """The case exactly as the scanner quoted it."""

    rules = _run(
        "dist/client-package.js",
        "throw new Error(`npm publish failed in ${outDir}: ${commandErrorMessage(error)}`);",
    )

    assert RULE not in rules


def test_a_log_line_is_not_self_propagation() -> None:
    assert RULE not in _run("dist/release.js", "console.log('npm publish --access public')")


def test_a_logger_call_is_not_self_propagation() -> None:
    assert RULE not in _run("dist/release.js", 'logger.info("npm publish finished")')


def test_the_command_run_after_a_log_line_is_still_self_propagation() -> None:
    """A message before the call does not hide the call."""

    rules = _run(
        "dist/index.js",
        "execSync('npm publish --access public'); console.log('done')",
    )

    assert rules == [RULE]


def test_the_command_itself_is_still_self_propagation() -> None:
    assert _run("dist/index.js", "execSync('npm publish --access public')") == [RULE]
