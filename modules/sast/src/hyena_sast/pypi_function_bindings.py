"""Bounded call-site binding discovery for functions under module control flow.

This pass never evaluates Python expressions. Unsupported control flow and
ambiguous definitions produce unknown bindings, not speculative callees.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

MAX_VISITS = 30_000
MAX_INVOCATIONS = 128
MAX_DEPTH = 24
_TYPING_MODULE = -1
_TYPE_CHECKING = -2


def constant_truth(node: ast.AST, depth: int = 0) -> bool | None:
    if depth > MAX_DEPTH:
        return None
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        value = constant_truth(node.operand, depth + 1)
        return None if value is None else not value
    if isinstance(node, ast.BoolOp):
        values = [constant_truth(value, depth + 1) for value in node.values]
        if isinstance(node.op, ast.And):
            return False if False in values else True if all(v is True for v in values) else None
        return True if True in values else False if all(v is False for v in values) else None
    return None


def _trivial_block(body: list[ast.stmt]) -> bool:
    """Statements with no modeled exception-producing operation."""
    for node in body:
        if isinstance(node, ast.Pass):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            parameters += [p for p in (args.vararg, args.kwarg) if p is not None]
            if not (
                node.decorator_list
                or args.defaults
                or any(args.kw_defaults)
                or node.returns
                or any(p.annotation for p in parameters)
            ):
                continue
        return False
    return True


def scope_nodes(node: ast.AST):
    """Walk a lexical scope, including control blocks but excluding inner bodies."""
    pending = list(ast.iter_child_nodes(node))
    while pending:
        current = pending.pop()
        yield current
        if not isinstance(
            current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            pending.extend(ast.iter_child_nodes(current))


def bound_names(node: ast.AST) -> set[str]:
    names = {
        item.id
        for item in scope_nodes(node)
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del))
    }
    for item in scope_nodes(node):
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(item.name)
        elif isinstance(item, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.split(".")[0] for alias in item.names)
        elif isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and item.name:
            names.add(item.name)
        elif isinstance(item, ast.MatchMapping) and item.rest:
            names.add(item.rest)
    return names


@dataclass
class FunctionBindings:
    names: frozenset[str]
    definitions: dict[int, ast.FunctionDef]
    calls: dict[int, int | None]
    active: frozenset[int]
    complete: bool
    shadowed_dynamic_calls: frozenset[int] = frozenset()


class _BudgetExceeded(Exception):
    pass


def guarded_function_bindings(tree: ast.Module, *, force: bool = False) -> FunctionBindings | None:
    definitions = []
    for count, node in enumerate(scope_nodes(tree), 1):
        if count > MAX_VISITS:
            return FunctionBindings(frozenset(), {}, {}, frozenset(), False)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            definitions.append(node)
    direct = {id(node) for node in tree.body}
    names = frozenset(node.name for node in definitions if id(node) not in direct)
    if not names and not force:
        return None
    functions = {
        id(node): node
        for node in definitions
        if isinstance(node, ast.FunctionDef)
        and not node.decorator_list
        and not any(isinstance(item, (ast.Yield, ast.YieldFrom)) for item in scope_nodes(node))
    }
    targets: dict[int, set[int | None]] = {}
    for count, node in enumerate(ast.walk(tree), 1):
        if count > MAX_VISITS:
            return FunctionBindings(names, {}, {}, frozenset(), False)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names:
            targets[id(node)] = set()
    active: set[int] = set()
    shadowed_dynamic_calls: set[int] = set()
    visits = 0
    invocations = 0
    stack: set[int] = set()

    def truth(node: ast.AST, state: dict[str, int | None], depth: int = 0) -> bool | None:
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Name) and state.get(node.id) == _TYPE_CHECKING:
            return False
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "TYPE_CHECKING"
            and isinstance(node.value, ast.Name)
            and state.get(node.value.id) == _TYPING_MODULE
        ):
            return False
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = truth(node.operand, state, depth + 1)
            return None if value is None else not value
        if isinstance(node, ast.BoolOp):
            values = [truth(value, state, depth + 1) for value in node.values]
            if isinstance(node.op, ast.And):
                return (
                    False if False in values else True if all(v is True for v in values) else None
                )
            return True if True in values else False if all(v is False for v in values) else None
        return constant_truth(node)

    def touch(node: ast.AST, depth: int) -> None:
        nonlocal visits
        visits += 1
        if visits > MAX_VISITS or depth > MAX_DEPTH:
            raise _BudgetExceeded
        active.add(id(node))

    def expression(node: ast.AST, state: dict[str, int | None], depth: int) -> None:
        nonlocal invocations
        touch(node, depth)
        if isinstance(node, ast.Lambda):
            return
        if isinstance(node, ast.BoolOp):
            for value in node.values:
                expression(value, state, depth + 1)
                value_truth = truth(value, state)
                if isinstance(node.op, ast.And) and value_truth is False:
                    break
                if isinstance(node.op, ast.Or) and value_truth is True:
                    break
            return
        if isinstance(node, ast.IfExp):
            expression(node.test, state, depth + 1)
            test_truth = truth(node.test, state)
            if test_truth is not None:
                expression(
                    node.body if test_truth else node.orelse,
                    state,
                    depth + 1,
                )
            else:
                left, right = dict(state), dict(state)
                expression(node.body, left, depth + 1)
                expression(node.orelse, right, depth + 1)
                merged = merge([left, right])
                state.clear()
                # Both branches are live here, so merge will never return None.
                if merged is not None:
                    state.update(merged)
            return
        callee = (
            state.get(node.func.id)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            else None
        )
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"exec", "eval", "compile"}
            and node.func.id in state
        ):
            shadowed_dynamic_calls.add(id(node))
        for child in ast.iter_child_nodes(node):
            expression(child, state, depth + 1)
        if isinstance(node, ast.NamedExpr):
            for item in ast.walk(node.target):
                if isinstance(item, ast.Name):
                    state[item.id] = None
        if not isinstance(node, ast.Call):
            return
        if id(node) in targets:
            targets[id(node)].add(callee)
        if isinstance(node.func, ast.Name) and node.func.id in {
            "exec",
            "eval",
            "globals",
            "locals",
        }:
            for name in names:
                state[name] = None
        if callee not in functions or callee in stack:
            return
        invocations += 1
        if invocations > MAX_INVOCATIONS:
            raise _BudgetExceeded
        function = functions[callee]
        # Global/nonlocal mutation needs a different effect model. Do not guess.
        if any(isinstance(item, (ast.Global, ast.Nonlocal)) for item in scope_nodes(function)):
            for name in names:
                state[name] = None
            return
        local = dict(state)
        for name in bound_names(function):
            local[name] = None
        arguments = function.args
        for parameter in [
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
        ]:
            local[parameter.arg] = None
        for parameter in (arguments.vararg, arguments.kwarg):
            if parameter is not None:
                local[parameter.arg] = None
        stack.add(callee)
        block(function.body, local, depth + 1)
        stack.remove(callee)

    def merge(
        states: list[dict[str, int | None] | None],
    ) -> dict[str, int | None] | None:
        reachable = [state for state in states if state is not None]
        if not reachable:
            return None
        result: dict[str, int | None] = {}
        for name in set().union(*(set(state) for state in reachable)):
            values = {state.get(name) for state in reachable}
            result[name] = next(iter(values)) if len(values) == 1 else None
        return result

    def block(
        body: list[ast.stmt], state: dict[str, int | None] | None, depth: int
    ) -> dict[str, int | None] | None:
        # None means the path is already dead. Declaring it here lets the reassignments
        # below keep their meaning without widening every use inside the loop.
        if state is None:
            return None
        for node in body:
            touch(node, depth)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                state[node.name] = id(node) if id(node) in functions else None
            elif isinstance(node, ast.If):
                expression(node.test, state, depth + 1)
                test_truth = truth(node.test, state)
                if test_truth is not None:
                    state = block(
                        node.body if test_truth else node.orelse,
                        state,
                        depth + 1,
                    )
                else:
                    state = merge(
                        [
                            block(node.body, dict(state), depth + 1),
                            block(node.orelse, dict(state), depth + 1),
                        ]
                    )
            elif isinstance(node, (ast.Try, ast.TryStar)):
                normal = block(node.body, dict(state), depth + 1)
                if normal is not None:
                    normal = block(node.orelse, normal, depth + 1)
                paths = [normal]
                for handler in node.handlers if not _trivial_block(node.body) else []:
                    exceptional = dict(state)
                    for name in bound_names(ast.Module(body=node.body, type_ignores=[])):
                        exceptional[name] = None
                    if handler.name:
                        exceptional[handler.name] = None
                    # Exception matching/effects are not modeled yet. Preserve
                    # possible rebinding but do not promote handler-only calls.
                    for name in bound_names(handler):
                        exceptional[name] = None
                    paths.append(exceptional)
                merged = merge(paths)
                final = block(
                    node.finalbody,
                    merged if merged is not None else dict(state),
                    depth + 1,
                )
                state = final if merged is not None else None
            elif isinstance(node, ast.With):
                for item in node.items:
                    expression(item.context_expr, state, depth + 1)
                    if item.optional_vars:
                        for target in ast.walk(item.optional_vars):
                            if isinstance(target, ast.Name):
                                state[target.id] = None
                state = block(node.body, state, depth + 1)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if node.value is not None:
                    expression(node.value, state, depth + 1)
                for name in bound_names(node):
                    state[name] = None
                targets_to_write = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets_to_write:
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                        state[target.value.id] = None
            elif isinstance(node, (ast.Import, ast.ImportFrom, ast.Delete)):
                for name in bound_names(ast.Module(body=[node], type_ignores=[])):
                    state[name] = None
                if isinstance(node, ast.ImportFrom) and any(
                    alias.name == "*" for alias in node.names
                ):
                    for name in names:
                        state[name] = None
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "typing":
                            state[alias.asname or alias.name] = _TYPING_MODULE
                if isinstance(node, ast.ImportFrom) and node.module == "typing":
                    for alias in node.names:
                        if alias.name == "TYPE_CHECKING":
                            state[alias.asname or alias.name] = _TYPE_CHECKING
            elif isinstance(node, ast.Expr):
                expression(node.value, state, depth + 1)
            elif isinstance(node, ast.Assert):
                expression(node.test, state, depth + 1)
                if constant_truth(node.test) is False:
                    return None
            elif isinstance(node, (ast.Return, ast.Raise)):
                for child in ast.iter_child_nodes(node):
                    expression(child, state, depth + 1)
                return None
            else:
                # Loops, match, async contexts and other unsupported effects
                # cannot provide a new trusted function binding.
                for name in bound_names(node):
                    state[name] = None
            if state is None:
                return None
        return state

    complete = True
    try:
        block(tree.body, {}, 0)
    except _BudgetExceeded:
        complete = False
        active.clear()
        targets = {key: set() for key in targets}
    calls = {
        key: next(iter(values)) if len(values) == 1 else None for key, values in targets.items()
    }
    return FunctionBindings(
        names,
        {key: fn for key, fn in functions.items() if fn.name in names},
        calls,
        frozenset(active),
        complete,
        frozenset(shadowed_dynamic_calls) if complete else frozenset(),
    )
