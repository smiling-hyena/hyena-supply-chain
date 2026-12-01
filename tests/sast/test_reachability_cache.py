"""The cached reachability check answers exactly what the uncached walk answered.

The walk re-reads every ancestor and every earlier sibling for each node and can take
very long on one very large file. The cache must only change the time.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from pathlib import Path

import pytest
from hyena_sast import pypi

CASES = """
import typing
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    import os
if typing.TYPE_CHECKING:
    import sys
if False:
    dead()
if 0:
    dead()
else:
    live()
if True:
    live()
else:
    dead()
while False:
    dead()
def f(x):
    if x:
        return 1
    else:
        raise ValueError
    unreachable_after_if_else()
def g():
    return
    dead_after_return()
    also_dead()
def h(v):
    match v:
        case 1:
            return 1
        case _:
            return 2
    dead_after_match()
for i in range(3):
    if i:
        continue
    reached()
    break
    dead_after_break()
try:
    raise RuntimeError
    dead_in_try()
except Exception:
    handled()
finally:
    cleanup()
class C:
    def m(self):
        if False:
            def inner():
                call_in_dead_def()
        return inner
"""


def _reference(node: ast.AST, parents: Mapping[int, ast.AST]) -> bool:
    """The walk as it was before the cache (hyena_sast.pypi)."""

    current = node
    while (parent := parents.get(id(current))) is not None:
        if isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant):
            truthy = bool(parent.test.value)
            if not truthy and current in parent.body:
                return True
            if truthy and current in parent.orelse:
                return True
        if (
            isinstance(parent, ast.If)
            and (
                (isinstance(parent.test, ast.Name) and parent.test.id == "TYPE_CHECKING")
                or (
                    isinstance(parent.test, ast.Attribute)
                    and parent.test.attr == "TYPE_CHECKING"
                    and isinstance(parent.test.value, ast.Name)
                    and parent.test.value.id == "typing"
                )
            )
            and current in parent.body
        ):
            return True
        if (
            isinstance(parent, ast.While)
            and isinstance(parent.test, ast.Constant)
            and not bool(parent.test.value)
            and current in parent.body
        ):
            return True
        if isinstance(current, ast.stmt):
            for _field, value in ast.iter_fields(parent):
                if (
                    isinstance(value, list)
                    and current in value
                    and all(isinstance(item, ast.stmt) for item in value)
                ):
                    statements = [item for item in value if isinstance(item, ast.stmt)]
                    if any(
                        pypi._block_terminates([preceding])
                        for preceding in statements[: statements.index(current)]
                    ):
                        return True
        current = parent
    return False


def _parents(tree: ast.AST) -> dict[int, ast.AST]:
    return {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }


@pytest.mark.parametrize(
    "source",
    [
        CASES,
        Path(pypi.__file__).with_name("pypi_install_hooks.py").read_text(encoding="utf-8"),
    ],
    ids=["constructs", "real-module"],
)
def test_every_node_gets_the_same_answer(source: str) -> None:
    tree = ast.parse(source)
    parents = _parents(tree)
    nodes = list(ast.walk(tree))
    # Deepest first and then shallowest, so answers are read back from the cache both ways.
    for node in [*reversed(nodes), *nodes]:
        assert pypi._statically_unreachable(node, parents) == _reference(node, parents)


def test_the_constructs_cover_both_answers() -> None:
    tree = ast.parse(CASES)
    parents = _parents(tree)
    answers = {_reference(node, parents) for node in ast.walk(tree)}

    assert answers == {True, False}


def test_a_new_parent_map_is_not_answered_from_an_old_one() -> None:
    dead = ast.parse("def f():\n    return\n    call()\n")
    live = ast.parse("def f():\n    call()\n    return\n")
    dead_parents, live_parents = _parents(dead), _parents(live)
    dead_call = next(n for n in ast.walk(dead) if isinstance(n, ast.Call))
    live_call = next(n for n in ast.walk(live) if isinstance(n, ast.Call))

    assert pypi._statically_unreachable(dead_call, dead_parents)
    assert not pypi._statically_unreachable(live_call, live_parents)
    for index in range(pypi._REACHABILITY_CACHE_SIZE + 2):
        pypi._statically_unreachable(live_call, {**live_parents, -index - 1: live})
    assert pypi._statically_unreachable(dead_call, dead_parents)
