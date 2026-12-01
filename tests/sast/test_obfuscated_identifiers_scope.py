"""`obfuscated-identifiers` only reads code, not string literals.

The rule's regex is `_0x[0-9a-f]{4,}` over the raw file, so the same
shape inside a **string** would count -- a bundler chunk quoting a module id, a blockchain
address in a fixture. The signal is `SignalTier.EVASION` at `HIGH` and escalates on its
own, and it is one of the two halves of
`DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE`, so a match
in a quoted string could turn into a malicious verdict.

An identifier a minifier or obfuscator emitted is by definition in code. Unlike the
credential-path rules -- whose true detections *are* strings, so `ignore_strings`
must stay off there -- nothing real is lost by dropping matches inside literals.
"""

from __future__ import annotations

from hyena_sast.npm_patterns import scan_content_for_patterns

RULE = "obfuscated-identifiers"


def _ids(source: str) -> set[str]:
    return {hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)}


def test_an_obfuscator_identifier_in_code_is_still_found() -> None:
    source = "const _0x4f2a = ['log'];\nfunction _0x1b3c(a){return _0x4f2a[a];}\n"

    assert RULE in _ids(source)


def test_the_same_shape_inside_a_string_is_not_an_identifier() -> None:
    """A chunk map quoting a name is data about code, not obfuscated code."""

    source = 'export const chunks = {"_0x4f2a1b": "static/chunks/_0x4f2a1b.js"};\n'

    assert RULE not in _ids(source)


def test_a_hex_literal_in_a_string_is_not_an_identifier() -> None:
    source = 'const wallet = "0x_0xdeadbeefcafe0123456789abcdef0123456789ab";\n'

    assert RULE not in _ids(source)


def test_a_comment_was_already_ignored_and_stays_ignored() -> None:
    source = "// renamed from _0x4f2a during the refactor\nconst total = 1;\n"

    assert RULE not in _ids(source)


def test_a_string_and_a_real_identifier_together_still_report() -> None:
    """Masking must not hide a genuine identifier that shares the file with a literal."""

    source = 'const label = "_0xaaaa1111";\nfunction _0xbbbb2222(x){return x;}\n'

    assert RULE in _ids(source)
