"""`_control_flow_signature` must give the same answer from its cache as from the walk.

The walk re-reads every ancestor and rescans every earlier sibling statement for each
node, and can take very long on one large file. The cache must only
change the time.
"""

from __future__ import annotations

import ast
import time
from collections.abc import Mapping
from pathlib import Path

import pytest
from hyena_sast import pypi

CASES = """
import os
def guards(x, y):
    if not x:
        return None
    if y:
        pass
    else:
        raise ValueError
    if x and y:
        return 1
    elif x:
        return 2
    else:
        return 3
    after_all()
def nested(v):
    for item in v:
        if item is None:
            continue
        if item:
            use(item)
        else:
            skip(item)
            break
        tail(item)
    else:
        no_break()
    while v:
        if v.done:
            break
        v.step()
def matching(v):
    match v:
        case 1:
            return one()
        case [a, *rest] if a:
            if rest:
                return many(rest)
            single(a)
        case _:
            return other()
    unreachable_after_exhaustive_match()
def trying():
    try:
        if os.name == "nt":
            return windows()
        posix()
    except OSError as error:
        if error.errno:
            raise
        log(error)
    except Exception:
        return None
    else:
        if ok():
            return done()
        more()
    finally:
        if closing():
            return
        cleanup()
    after_try()
class Holder:
    if os.name == "nt":
        value = 1
    else:
        value = 2
    def method(self):
        with open("x") as handle:
            if not handle:
                return
            handle.read()
value = [x for x in range(3) if x]
lam = lambda z: z if z else None
"""


def _reference(node: ast.AST, parents: Mapping[int, ast.AST]) -> frozenset:
    """The walk as it was before the cache (hyena_sast.pypi)."""

    result: set = set()
    current = node
    while (parent := parents.get(id(current))) is not None:
        if isinstance(parent, ast.If):
            if current in parent.body:
                result.add((("if", id(parent)), True))
            elif current in parent.orelse:
                result.add((("if", id(parent)), False))
        elif isinstance(parent, ast.Match) and isinstance(current, ast.match_case):
            result.add((("match", id(parent)), parent.cases.index(current)))
        elif isinstance(parent, (ast.Try, ast.TryStar)):
            if current in parent.body or current in parent.orelse:
                result.add((("try", id(parent)), "normal"))
            elif isinstance(current, ast.ExceptHandler) and current in parent.handlers:
                result.add((("try", id(parent)), parent.handlers.index(current)))

        statement_lists = [
            value
            for field, value in ast.iter_fields(parent)
            if field != "finalbody"
            and isinstance(value, list)
            and value
            and all(isinstance(item, ast.stmt) for item in value)
        ]
        for statements in statement_lists:
            if current not in statements:
                continue
            for preceding in statements[: statements.index(current)]:
                if not isinstance(preceding, ast.If):
                    continue
                body_terminates = pypi._block_terminates(preceding.body)
                else_terminates = bool(preceding.orelse) and pypi._block_terminates(
                    preceding.orelse
                )
                if body_terminates != else_terminates:
                    result.add((("if", id(preceding)), not body_terminates))
        current = parent
    return frozenset(result)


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
def test_every_node_gets_the_same_signature(source: str) -> None:
    tree = ast.parse(source)
    parents = _parents(tree)
    nodes = list(ast.walk(tree))
    # Deepest first and then shallowest, so answers are read back from the cache both ways.
    for node in [*reversed(nodes), *nodes]:
        assert pypi._control_flow_signature(node, parents) == _reference(node, parents)


def test_the_constructs_exercise_every_kind_of_choice() -> None:
    tree = ast.parse(CASES)
    parents = _parents(tree)
    kinds = {
        (branch[0], choice if isinstance(choice, bool) else type(choice).__name__)
        for node in ast.walk(tree)
        for branch, choice in _reference(node, parents)
    }

    assert kinds >= {
        ("if", True),
        ("if", False),
        ("match", "int"),
        ("try", "str"),
        ("try", "int"),
    }


def test_signatures_past_the_kept_limit_are_still_right() -> None:
    body = "".join(
        f"    if x{i}:\n        return\n" if i % 3 == 0 else f"    y{i} = f(x{i})\n"
        for i in range(pypi._CONTROL_FLOW_SIGNATURES_KEPT * 2)
    )
    tree = ast.parse(f"def main():\n{body}")
    parents = _parents(tree)
    nodes = list(ast.walk(tree))
    for node in [*nodes, *reversed(nodes)]:
        assert pypi._control_flow_signature(node, parents) == _reference(node, parents)


def test_a_new_parent_map_is_not_answered_from_an_old_one() -> None:
    guarded = ast.parse("def f(x):\n    if x:\n        return\n    call()\n")
    plain = ast.parse("def f(x):\n    if x:\n        pass\n    call()\n")
    guarded_parents, plain_parents = _parents(guarded), _parents(plain)
    guarded_call = next(n for n in ast.walk(guarded) if isinstance(n, ast.Call))
    plain_call = next(n for n in ast.walk(plain) if isinstance(n, ast.Call))

    assert pypi._control_flow_signature(guarded_call, guarded_parents)
    assert not pypi._control_flow_signature(plain_call, plain_parents)
    for index in range(pypi._CONTROL_FLOW_CACHE_SIZE + 2):
        pypi._control_flow_signature(plain_call, {**plain_parents, -index - 1: plain})
    assert pypi._control_flow_signature(guarded_call, guarded_parents)


def test_a_long_guarded_block_does_not_grow_with_its_square() -> None:
    body = "".join(
        f"    if x{i}:\n        return\n" if i % 5 == 0 else f"    y{i} = g(x{i})\n"
        for i in range(4_000)
    )
    tree = ast.parse(f"def main():\n{body}")
    parents = _parents(tree)
    nodes = list(ast.walk(tree))

    started = time.perf_counter()
    for node in nodes:
        pypi._control_flow_signature(node, parents)

    # The uncached walk is far slower than this bound for these nodes.
    assert time.perf_counter() - started < 10.0
