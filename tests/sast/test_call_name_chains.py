"""Call-name normalization on long method chains: same names, linear time.

A generated stemmer's method chains can make
`_normalized_call_name` compute each inner call twice per link -- 2**depth -- so one file
never finishes.
"""

from __future__ import annotations

import ast
import time

from hyena_sast import pypi


def _reference(node: ast.Call, aliases: dict[str, str]) -> str:
    """The normalization as it was (recursing twice), for equality on shallow chains."""

    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
        importer = node.func.value
        if _reference(importer, aliases) == "__import__" and importer.args:
            module = pypi._static_string(importer.args[0])
            if module and pypi.re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
                return node.func.attr if module == "builtins" else f"{module}.{node.func.attr}"
        constructor = _reference(importer, aliases)
        if constructor in pypi.NETWORK_CLIENT_CONSTRUCTORS:
            return f"{constructor}.{node.func.attr}"
    name = pypi._call_name(node)
    first, separator, rest = name.partition(".")
    replacement = aliases.get(first)
    if not replacement:
        return name
    return replacement + (separator + rest if separator else "")


SOURCE = """
import os as system
import requests
__import__("os").getenv("NPM_TOKEN")
__import__("builtins").open("x")
requests.Session().get("https://example.invalid")
system.environ.get("HOME")
s = "a".lower().upper().strip().replace("a", "b").encode().decode()
"""


def test_names_are_unchanged() -> None:
    tree = ast.parse(SOURCE)
    aliases = pypi._import_aliases(tree)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]

    assert [pypi._normalized_call_name(c, aliases) for c in calls] == [
        _reference(c, aliases) for c in calls
    ]


def test_a_long_method_chain_is_linear() -> None:
    chain = "x" + ".f()" * 60
    tree = ast.parse(chain)
    aliases = pypi._import_aliases(tree)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]

    started = time.perf_counter()
    for call in calls:
        pypi._normalized_call_name(call, aliases)

    # 2**60 before; a few milliseconds now.
    assert time.perf_counter() - started < 1.0
