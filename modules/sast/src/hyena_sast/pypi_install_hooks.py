"""Installation-chain rules over already-read Python sources.

This module does no file I/O and has no generic scanner. Source classification,
HTTP argument roles and reachability come from the same semantics as the main
PyPI rules. Only registered installation commands seed the bounded call walk.
"""

from __future__ import annotations

import ast
import builtins
import copy
import hashlib
import inspect
import time
from collections.abc import Iterator, Mapping, Sequence, Sized
from dataclasses import dataclass, field, replace
from itertools import tee
from pathlib import PurePosixPath
from typing import Any

from hyena_contracts import Evidence, SignalSeverity

from .pypi import (
    BROWSER_COOKIE_CALLS,
    HOST_RECON_CALLS,
    NETWORK_GET_CALLS,
    NETWORK_POST_CALLS,
    PAYLOAD_TRANSFORM_CALLS,
    URLLIB_CALLS,
    AnalysisBudgetExceeded,
    _expression_taints,
    _http_destination_parts,
    _loopback_host,
    _network_destination_arguments,
    _network_payload_arguments,
    _normalized_call_name,
    _statically_unreachable,
)
from .pypi_function_bindings import bound_names, constant_truth, scope_nodes
from .pypi_rules import Finding
from .pypi_syntax import parent_map, parse_python

# Keep the installation-chain rule's source scope stable. Snapshots and cookies
# remain covered by their existing dedicated rules, not a new malicious override.
SENSITIVE_KINDS = frozenset({"secret_env", "sensitive_file"})
MAX_STEPS = 20_000
MAX_CALL_DEPTH = 8
MAX_STATES = 16
MAX_ITERATIONS = 32
_UNKNOWN_VALUE = object()
_LOOP_END = object()
_UNKNOWN = "<unknown>"
_INSTALL_BASES = frozenset(
    {
        "setuptools.command.install.install",
        "distutils.command.install.install",
    }
)
_SETUP_CALLS = frozenset({"setuptools.setup", "distutils.core.setup"})
type Identity = tuple[Any, ...]


@dataclass
class State:
    aliases: dict[str, str] = field(default_factory=dict)
    values: dict[str, frozenset[str]] = field(default_factory=dict)
    strings: dict[str, str] = field(default_factory=dict)
    registrations: dict[str, ast.ClassDef] = field(default_factory=dict)
    definitions: dict[str, ast.AST] = field(default_factory=dict)
    install_classes: set[ast.ClassDef] = field(default_factory=set)
    constants: dict[str, object] = field(default_factory=dict)
    unbound: set[str] = field(default_factory=set)
    guards: dict[Identity, bool] = field(default_factory=dict)
    identities: dict[str, Identity] = field(default_factory=dict)
    handled_exception: str | None = None
    closed: set[Identity] = field(default_factory=set)

    def clone(self) -> State:
        return State(
            dict(self.aliases),
            dict(self.values),
            dict(self.strings),
            dict(self.registrations),
            dict(self.definitions),
            set(self.install_classes),
            dict(self.constants),
            set(self.unbound),
            dict(self.guards),
            dict(self.identities),
            self.handled_exception,
            set(self.closed),
        )

    def forget(self, names: set[str]) -> None:
        for name in names:
            self.aliases[name] = _UNKNOWN
            self.values.pop(name, None)
            self.strings.pop(name, None)
            self.registrations.pop(name, None)
            self.definitions.pop(name, None)
            self.constants.pop(name, None)
            self.unbound.discard(name)
            self.identities.pop(name, None)


@dataclass(frozen=True)
class Value:
    origins: frozenset[str] = frozenset()
    literal: object = _UNKNOWN_VALUE
    identity: Identity | None = None


@dataclass
class Outcome:
    state: State
    kind: str = "normal"
    value: Value = Value()
    exception: str | None = None


@dataclass
class Module:
    path: str
    name: str
    tree: ast.Module
    lines: list[str]
    parents: dict[int, ast.AST]
    state: State = field(default_factory=State)

    def evidence(self, node: ast.AST, kind: str) -> Evidence:
        line = getattr(node, "lineno", 1)
        return Evidence(
            kind=kind,
            location=self.path,
            line_start=line,
            line_end=line,
            excerpt=" ".join(self.lines[line - 1].strip().split())[:160],
        )


@dataclass
class HookAnalysis:
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[dict[str, str]] = field(default_factory=list)


class _Limit(Exception):
    pass


@dataclass(frozen=True)
class Transfer:
    source: Evidence
    sink: Evidence
    call_path: tuple[str, ...]
    sink_call: str
    sink_column: int


def _qualified(node: ast.AST, aliases: Mapping[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, _UNKNOWN)
    if isinstance(node, ast.Attribute):
        return f"{_qualified(node.value, aliases)}.{node.attr}"
    return _UNKNOWN


def _module_name(path: str, root: PurePosixPath) -> str | None:
    try:
        parts = list(PurePosixPath(path).relative_to(root).parts)
    except ValueError:
        return None
    if parts and parts[0] in {"src", "lib"}:
        parts.pop(0)
    if not parts or not parts[-1].endswith(".py"):
        return None
    last = parts.pop()[:-3]
    if last != "__init__":
        parts.append(last)
    return ".".join(parts)


class _Chains:
    def __init__(
        self,
        modules: Mapping[str, Module],
        result: HookAnalysis,
        deadline: float | None,
    ):
        self.modules, self.result = modules, result
        self.deadline, self.steps = deadline, 0
        self.sources: dict[str, Evidence] = {}
        self.registrations: list[tuple[Module, ast.ClassDef, ast.Call, State]] = []
        self.active_hook: tuple[Module, ast.ClassDef, ast.Call, ast.FunctionDef] | None = None
        self.reported: set[tuple[str, int, str]] = set()
        self.handles: set[Identity] = set()
        self.owners: dict[int, Module] = {}
        self.globals: dict[str, State] = {}

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or (
            self.deadline is not None and time.monotonic() > self.deadline
        ):
            raise _Limit

    def import_binding(
        self, module: Module, node: ast.Import | ast.ImportFrom, state: State
    ) -> None:
        if isinstance(node, ast.Import):
            for item in node.names:
                state.aliases[item.asname or item.name.split(".")[0]] = (
                    item.name if item.asname else item.name.split(".")[0]
                )
        else:
            parts = module.name.split(".")
            if PurePosixPath(module.path).name != "__init__.py":
                parts.pop()
            prefix = ".".join(parts[: len(parts) - node.level + 1]) if node.level else ""
            imported = ".".join(x for x in (prefix, node.module) if x)
            for item in node.names:
                if item.name == "*":
                    state.forget(set(state.aliases))
                else:
                    state.aliases[item.asname or item.name] = f"{imported}.{item.name}"

    def command_class(self, value: ast.AST, state: State) -> ast.ClassDef | None:
        if isinstance(value, ast.Name):
            return state.registrations.get(value.id)
        if isinstance(value, ast.Dict):
            for key, item in zip(value.keys, value.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == "install":
                    binding = state.definitions.get(item.id) if isinstance(item, ast.Name) else None
                    return binding if isinstance(binding, ast.ClassDef) else None
        return None

    def namespace(self, module: Module, body: Sequence[ast.stmt], state: State) -> None:
        for node in body:
            self.tick()
            if _statically_unreachable(node, module.parents):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.import_binding(module, node, state)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if (
                    isinstance(node, ast.ClassDef)
                    and not node.decorator_list
                    and not node.keywords
                    and any(
                        _qualified(base, state.aliases) in _INSTALL_BASES for base in node.bases
                    )
                ):
                    state.install_classes.add(node)
                state.forget({node.name})
                state.aliases[node.name] = f"{module.name}.{node.name}"
                state.definitions[node.name] = node
                self.owners[id(node)] = module
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = bound_names(ast.Module(body=[node], type_ignores=[]))
                alias = _qualified(node.value, state.aliases)
                binding = (
                    state.definitions.get(node.value.id)
                    if isinstance(node.value, ast.Name)
                    else None
                )
                command = self.command_class(node.value, state)
                known = self.literal(node.value, state, {})
                text = known if isinstance(known, str) else None
                state.forget(names)
                for name in names:
                    state.aliases[name] = alias
                    if binding is not None:
                        state.definitions[name] = binding
                    if text is not None:
                        state.strings[name] = text
                    if known is not _UNKNOWN_VALUE:
                        state.constants[name] = known
                    if command is not None:
                        state.registrations[name] = command
            elif isinstance(node, ast.If):
                known = self.literal(node.test, state, {})
                truth = bool(known) if known is not _UNKNOWN_VALUE else constant_truth(node.test)
                # setup.py is a script when an installer invokes it.
                if (
                    isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name)
                    and node.test.left.id == "__name__"
                    and len(node.test.ops) == 1
                    and isinstance(node.test.ops[0], ast.Eq)
                    and len(node.test.comparators) == 1
                    and isinstance(node.test.comparators[0], ast.Constant)
                    and node.test.comparators[0].value == "__main__"
                ):
                    truth = module.path == self.setup_path
                if truth is None:
                    state.forget(bound_names(node))
                else:
                    self.namespace(module, node.body if truth else node.orelse, state)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                call = node.value
                if _qualified(call.func, state.aliases) not in _SETUP_CALLS:
                    continue
                value = next((k.value for k in call.keywords if k.arg == "cmdclass"), None)
                selected = self.command_class(value, state) if value is not None else None
                if selected is not None and selected in state.install_classes:
                    self.registrations.append((module, selected, call, state.clone()))
            elif not isinstance(node, (ast.Pass, ast.Expr)):
                state.forget(bound_names(node))

    def resolve_binding(self, name: str) -> tuple[Module, ast.AST] | None:
        candidates = []
        for module in self.modules.values():
            if name.startswith(module.name + "."):
                local = name[len(module.name) + 1 :]
                binding = self.globals.get(module.name, module.state).definitions.get(local)
                if binding is not None:
                    candidates.append((module, binding))
        return candidates[0] if len(candidates) == 1 else None

    def target(
        self, value: Value
    ) -> tuple[Module, ast.FunctionDef | ast.AsyncFunctionDef, str] | None:
        identity = value.identity
        if identity is None or identity[0] not in {"function", "method"}:
            return None
        _, module_name, fn, *_ = identity
        if (
            not isinstance(module_name, str)
            or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            or fn.decorator_list
        ):
            return None
        module = self.modules[module_name]
        names = [fn.name]
        parent = module.parents.get(id(fn))
        while parent is not None:
            if isinstance(parent, (ast.ClassDef, ast.FunctionDef)):
                names.insert(0, parent.name)
            parent = module.parents.get(id(parent))
        return module, fn, ".".join([module_name, *names])

    def diagnostic(self, module: Module, node: ast.AST, reason: str) -> None:
        key = (module.path, getattr(node, "lineno", 0), reason)
        if key not in self.reported:
            self.reported.add(key)
            self.result.diagnostics.append(
                {
                    "path": module.path,
                    "reason": f"install hook analysis incomplete at line {key[1]}: {reason}",
                }
            )

    def unknown(self, module: Module, node: ast.AST, state: State, reason: str) -> Outcome:
        self.diagnostic(module, node, reason)
        return Outcome(state, "unknown")

    def origin(
        self, module: Module, node: ast.AST, state: State, computed: Mapping[int, Value]
    ) -> Value:
        if id(node) in computed:
            return computed[id(node)]
        variables = dict(state.values)

        # A known callee's returned value replaces its arguments as the origin.
        # Work on copies: parsed ASTs are shared with the other detectors.
        def mask(item):
            if isinstance(item, ast.Call) and id(item) in computed:
                name = f"<return:{id(item)}>"
                variables[name] = computed[id(item)].origins
                return ast.copy_location(ast.Name(id=name, ctx=ast.Load()), item)
            if isinstance(item, ast.AST):
                clone = copy.copy(item)
                for key, value in ast.iter_fields(item):
                    setattr(clone, key, mask(value))
                return clone
            if isinstance(item, list):
                return [mask(value) for value in item]
            return item

        expression = mask(node) if computed else node
        assert isinstance(expression, ast.AST)
        taints = _expression_taints(
            expression, state.aliases, variables, frozenset(), frozenset(), {}
        )
        if taints & SENSITIVE_KINDS and not any(t in self.sources for t in taints):
            key = f"source:{module.path}:{getattr(node, 'lineno', 0)}:{getattr(node, 'col_offset', 0)}"
            self.sources[key] = module.evidence(node, "sensitive_source")
            taints |= {key}
        literal = self.literal(node, state, computed)
        if isinstance(node, ast.Name):
            if node.id in state.identities:
                return Value(taints, literal, state.identities[node.id])
            binding = state.definitions.get(node.id)
            if binding is not None:
                owner = self.owners.get(id(binding), module)
                kind = "class" if isinstance(binding, ast.ClassDef) else "function"
                return Value(taints, literal, (kind, owner.name, binding))
            symbol = state.aliases.get(node.id, _UNKNOWN)
            resolved = self.resolve_binding(symbol)
            if resolved is not None:
                owner, binding = resolved
                kind = "class" if isinstance(binding, ast.ClassDef) else "function"
                return Value(taints, literal, (kind, owner.name, binding))
            identity = state.identities.get(
                node.id,
                (
                    "global",
                    symbol if symbol != _UNKNOWN else f"{module.name}.{node.id}",
                ),
            )
        elif isinstance(node, ast.Attribute):
            receiver = self.origin(module, node.value, state, computed)
            if receiver.identity and receiver.identity[0] in {"class", "instance"}:
                cls = (
                    receiver.identity[2]
                    if receiver.identity[0] == "class"
                    else receiver.identity[3]
                )
                fn = next(
                    (
                        n
                        for n in reversed(cls.body)
                        if isinstance(n, ast.FunctionDef) and n.name == node.attr
                    ),
                    None,
                )
                if fn is not None:
                    owner = self.owners.get(id(cls), module)
                    identity = (
                        ("method", owner.name, fn, receiver.identity)
                        if receiver.identity[0] == "instance"
                        else ("function", owner.name, fn)
                    )
                    return Value(taints, literal, identity)
            resolved = self.resolve_binding(_qualified(node, state.aliases))
            if resolved is not None:
                owner, binding = resolved
                return Value(taints, literal, ("function", owner.name, binding))
            identity = ("attribute", receiver.identity, node.attr)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            operand = self.origin(module, node.operand, state, computed)
            identity = ("not", operand.identity) if operand.identity is not None else None
            taints = frozenset()
        elif isinstance(node, ast.Compare):
            values = [
                self.origin(module, item, state, computed)
                for item in [node.left, *node.comparators]
            ]
            keys = [
                v.identity
                if v.literal is _UNKNOWN_VALUE
                else ("literal", type(v.literal).__name__, repr(v.literal))
                for v in values
            ]
            identity = ("compare", tuple(type(op).__name__ for op in node.ops), *keys)
            if len(node.ops) == 1 and isinstance(node.ops[0], (ast.NotEq, ast.IsNot)):
                positive = "Eq" if isinstance(node.ops[0], ast.NotEq) else "Is"
                identity = ("not", ("compare", (positive,), *keys))
        else:
            kind = "object" if isinstance(node, (ast.List, ast.Dict, ast.Set)) else "expression"
            identity = (kind, module.path, id(node), self.steps)
        return Value(taints, literal, identity)

    def literal(self, node: ast.AST, state: State, computed: Mapping[int, Value]):
        if id(node) in computed:
            return computed[id(node)].literal
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return state.constants.get(node.id, state.strings.get(node.id, _UNKNOWN_VALUE))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items = [self.literal(item, state, computed) for item in node.elts]
            if all(item is not _UNKNOWN_VALUE for item in items):
                return tuple(items)
        if isinstance(node, ast.UnaryOp):
            value = self.literal(node.operand, state, computed)
            if value is not _UNKNOWN_VALUE:
                if isinstance(node.op, ast.Not):
                    return not value
                if isinstance(value, (int, float)):
                    if isinstance(node.op, ast.USub):
                        return -value
                    if isinstance(node.op, ast.UAdd):
                        return value
        if isinstance(node, ast.BinOp):
            left, right = (
                self.literal(node.left, state, computed),
                self.literal(node.right, state, computed),
            )
            if type(left) is type(right) and isinstance(left, (str, int, float)):
                if isinstance(node.op, ast.Add):
                    if not isinstance(left, str) or len(left) + len(right) <= 4096:
                        return left + right
                if isinstance(node.op, ast.Sub) and not isinstance(left, str):
                    return left - right
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.literal(node.left, state, computed)
            right = self.literal(node.comparators[0], state, computed)
            if left is not _UNKNOWN_VALUE and right is not _UNKNOWN_VALUE:
                if isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                    first = computed.get(id(node.left), Value()).identity
                    second = computed.get(id(node.comparators[0]), Value()).identity
                    if (left is None or type(left) is bool) and (
                        right is None or type(right) is bool
                    ):
                        equal = left is right
                    elif first is not None and first == second:
                        equal = True
                    elif first and second and first[0] == second[0] == "object":
                        equal = False
                    else:
                        return _UNKNOWN_VALUE
                    return equal if isinstance(node.ops[0], ast.Is) else not equal
                if isinstance(node.ops[0], ast.Eq):
                    return left == right
                if isinstance(node.ops[0], ast.NotEq):
                    return left != right
                if type(left) is type(right) and isinstance(left, (int, float, str)):
                    if isinstance(node.ops[0], ast.Lt):
                        return left < right
                    if isinstance(node.ops[0], ast.LtE):
                        return left <= right
                    if isinstance(node.ops[0], ast.Gt):
                        return left > right
                    if isinstance(node.ops[0], ast.GtE):
                        return left >= right
        return _UNKNOWN_VALUE

    @staticmethod
    def predicate(value: Value) -> tuple[Identity | None, bool]:
        identity, inverted = value.identity, False
        while identity is not None and identity[0] == "not":
            identity, inverted = identity[1], not inverted
        return identity, inverted

    def truth(self, node: ast.AST, state: State, value: Value) -> bool | None:
        if value.literal is not _UNKNOWN_VALUE:
            return bool(value.literal)
        identity, inverted = self.predicate(value)
        known = state.guards.get(identity) if identity is not None else None
        if known is not None:
            return not known if inverted else known
        return constant_truth(node)

    def branch(self, state: State, value: Value, selected: bool) -> State:
        result = state.clone()
        identity, inverted = self.predicate(value)
        if identity is not None:
            result.guards[identity] = not selected if inverted else selected
        return result

    def arguments(
        self,
        call: ast.Call,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        computed: Mapping[int, Value],
        bound_receiver: Value | None = None,
    ) -> dict[str, Value] | None:
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
            k.arg is None for k in call.keywords
        ):
            return None
        positional = [*fn.args.posonlyargs, *fn.args.args]
        first_default = len(positional) - len(fn.args.defaults)
        parameters = [
            inspect.Parameter(
                arg.arg,
                inspect.Parameter.POSITIONAL_ONLY
                if i < len(fn.args.posonlyargs)
                else inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=fn.args.defaults[i - first_default]
                if i >= first_default
                else inspect.Parameter.empty,
            )
            for i, arg in enumerate(positional)
        ]
        if fn.args.vararg:
            parameters.append(
                inspect.Parameter(fn.args.vararg.arg, inspect.Parameter.VAR_POSITIONAL)
            )
        parameters.extend(
            inspect.Parameter(
                arg.arg,
                inspect.Parameter.KEYWORD_ONLY,
                default=default if default is not None else inspect.Parameter.empty,
            )
            for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults)
        )
        if fn.args.kwarg:
            parameters.append(inspect.Parameter(fn.args.kwarg.arg, inspect.Parameter.VAR_KEYWORD))
        keywords = {k.arg: k.value for k in call.keywords if k.arg is not None}
        if len(keywords) != len(call.keywords):
            return None
        actual_args = list(call.args)
        computed = dict(computed)
        if bound_receiver is not None:
            receiver_node = ast.Name(id="<bound receiver>")
            actual_args.insert(0, receiver_node)
            computed[id(receiver_node)] = bound_receiver
        try:
            bound = inspect.Signature(parameters).bind(*actual_args, **keywords)
            bound.apply_defaults()
        except (ValueError, TypeError):
            return None
        incoming = {}
        for name, value in bound.arguments.items():
            items = (
                list(value.values())
                if isinstance(value, dict)
                else list(value)
                if isinstance(value, tuple)
                else [value]
            )
            values = [
                computed.get(
                    id(item),
                    Value(literal=item.value) if isinstance(item, ast.Constant) else Value(),
                )
                for item in items
            ]
            if len(values) == 1 and not isinstance(value, (dict, tuple)):
                incoming[name] = values[0]
            else:
                incoming[name] = Value(
                    frozenset().union(*(v.origins for v in values)),
                    tuple(v.literal for v in values)
                    if isinstance(value, tuple)
                    else _UNKNOWN_VALUE,
                )
        return incoming

    def sequence(
        self,
        module: Module,
        nodes: Sequence[ast.expr],
        state: State,
        path: tuple[str, ...],
    ):
        pending = [(Outcome(state), {})]
        for node in nodes:
            updated = []
            for outcome, computed in pending:
                if outcome.kind != "normal":
                    updated.append((outcome, computed))
                    continue
                for value in self.expression(module, node, outcome.state, path):
                    updated.append((value, {**computed, id(node): value.value}))
            pending = updated
            if len(pending) > MAX_STATES:
                raise _Limit
        return pending

    def expression(
        self, module: Module, node: ast.AST, state: State, path: tuple[str, ...]
    ) -> list[Outcome]:
        self.tick()
        if isinstance(node, ast.Name) and node.id in state.unbound:
            return [Outcome(state, "raise", exception="UnboundLocalError")]
        if isinstance(node, ast.Lambda):
            return [Outcome(state)]
        if isinstance(
            node,
            (
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
                ast.Await,
                ast.Yield,
                ast.YieldFrom,
                ast.NamedExpr,
            ),
        ):
            return [
                self.unknown(module, node, state, f"unsupported expression {type(node).__name__}")
            ]
        if isinstance(node, ast.IfExp):
            results = []
            for tested in self.expression(module, node.test, state, path):
                if tested.kind != "normal":
                    results.append(tested)
                    continue
                truth = self.truth(node.test, tested.state, tested.value)
                for selected, arm in ((True, node.body), (False, node.orelse)):
                    if truth is None or selected == truth:
                        results.extend(
                            self.expression(
                                module,
                                arm,
                                self.branch(tested.state, tested.value, selected),
                                path,
                            )
                        )
            return results
        if isinstance(node, ast.BoolOp):
            pending, finished = [Outcome(state)], []
            for index, operand in enumerate(node.values):
                updated = []
                for previous in pending:
                    for result in self.expression(module, operand, previous.state, path):
                        if result.kind != "normal" or index == len(node.values) - 1:
                            finished.append(result)
                            continue
                        truth = self.truth(operand, result.state, result.value)
                        stop = isinstance(node.op, ast.Or)
                        if truth is None or truth == stop:
                            finished.append(
                                replace(
                                    result,
                                    state=self.branch(result.state, result.value, stop),
                                )
                            )
                        if truth is None or truth != stop:
                            updated.append(
                                replace(
                                    result,
                                    state=self.branch(result.state, result.value, not stop),
                                )
                            )
                pending = updated
            return finished
        if isinstance(node, ast.Call):
            if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
                k.arg is None for k in node.keywords
            ):
                return [self.unknown(module, node, state, "unresolved unpacked call arguments")]
            parts = [node.func, *node.args, *(k.value for k in node.keywords)]
        else:
            parts = [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        results = []
        for evaluated, computed in self.sequence(module, parts, state, path):
            if evaluated.kind != "normal":
                results.append(evaluated)
            elif isinstance(node, ast.Call):
                results.extend(self.call(module, node, evaluated.state, computed, path))
            else:
                results.append(
                    Outcome(
                        evaluated.state,
                        value=self.origin(module, node, evaluated.state, computed),
                    )
                )
        return results

    def call(
        self,
        module: Module,
        node: ast.Call,
        state: State,
        computed: Mapping[int, Value],
        path: tuple[str, ...],
    ) -> list[Outcome]:
        callee_value = computed.get(id(node.func), Value())
        target = self.target(callee_value)
        if target is not None:
            target_module, fn, display = target
            identity = callee_value.identity
            assert identity is not None
            if len(path) >= MAX_CALL_DEPTH:
                raise _Limit
            bound_receiver = Value(identity=identity[3]) if identity[0] == "method" else None
            incoming = self.arguments(node, fn, computed, bound_receiver)
            if incoming is None:
                return [Outcome(state, "raise", exception="TypeError")]
            results = []
            for returned in self.function(
                target_module, fn, incoming, (*path, display), guards=state.guards
            ):
                caller = state.clone()
                caller.guards.update(returned.state.guards)
                caller.closed.update(returned.state.closed)
                # Function-local bindings never overwrite the caller's locals.
                if returned.kind == "return":
                    results.append(Outcome(caller, value=returned.value))
                elif returned.kind == "normal":
                    results.append(Outcome(caller, value=Value(literal=None)))
                else:
                    results.append(Outcome(caller, returned.kind, exception=returned.exception))
            return results
        name = _normalized_call_name(node, state.aliases)
        callee = computed.get(id(node.func), Value()).identity
        receiver = callee[1] if callee and callee[0] == "attribute" else None
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if receiver in self.handles:
            if method == "close":
                state.closed.add(receiver)
                return [Outcome(state, value=Value(literal=None))]
            if receiver in state.closed:
                return [Outcome(state, "raise", exception="ValueError")]
            if method in {"read", "readline", "readlines"}:
                if node.args and computed[id(node.args[0])].literal == 0:
                    return [Outcome(state, value=Value(literal=""))]
                return [Outcome(state, value=self.origin(module, node, state, computed))]
        if name in NETWORK_POST_CALLS | NETWORK_GET_CALLS | URLLIB_CALLS:
            destinations = _network_destination_arguments(node, name)
            payloads = _network_payload_arguments(node, name)
            if any(
                self.origin(module, arg, state, computed).identity in state.closed
                for arg in payloads
            ):
                return [Outcome(state, "raise", exception="ValueError")]
            endpoints = [self.origin(module, arg, state, computed).literal for arg in destinations]
            if any(
                isinstance(endpoint, str)
                and endpoint.startswith(("http://", "https://"))
                and not (
                    (parts := _http_destination_parts(ast.Constant(value=endpoint))) is not None
                    and _loopback_host(parts[0])
                )
                for endpoint in endpoints
            ):
                sent = frozenset().union(
                    *(
                        self.origin(module, arg, state, computed).origins
                        for arg in [*destinations, *payloads]
                    )
                )
                for marker in sorted(sent & self.sources.keys()):
                    self.emit(
                        Transfer(
                            self.sources[marker],
                            module.evidence(node, "network_sink"),
                            path,
                            name,
                            node.col_offset,
                        )
                    )
            # A response is not the credential that was sent in the request.
            return [Outcome(state, value=Value(frozenset({"network"})))]
        if name == "range" and all(
            computed[id(arg)].literal is not _UNKNOWN_VALUE for arg in node.args
        ):
            values = [computed[id(arg)].literal for arg in node.args]
            integers = [value for value in values if isinstance(value, int)]
            if len(integers) == len(values):
                try:
                    return [Outcome(state, value=Value(literal=range(*integers)))]
                except (TypeError, ValueError) as error:
                    return [Outcome(state, "raise", exception=type(error).__name__)]
        if name in {"bool", "len"}:
            if node.keywords or len(node.args) > 1 or (name == "len" and not node.args):
                return [Outcome(state, "raise", exception="TypeError")]
            if name == "bool" and not node.args:
                return [Outcome(state, value=Value(literal=False))]
            value = computed[id(node.args[0])] if len(node.args) == 1 else Value()
            if value.literal is not _UNKNOWN_VALUE:
                try:
                    if name == "bool":
                        literal = bool(value.literal)
                    elif isinstance(value.literal, Sized):
                        literal = len(value.literal)
                    else:
                        raise TypeError("value has no length")
                    return [Outcome(state, value=Value(literal=literal))]
                except TypeError:
                    return [Outcome(state, "raise", exception="TypeError")]
            return [Outcome(state)]
        value = self.origin(module, node, state, computed)
        if name in {"open", "io.open"}:
            mode_node = (
                node.args[1]
                if len(node.args) > 1
                else next((k.value for k in node.keywords if k.arg == "mode"), None)
            )
            mode = computed[id(mode_node)].literal if mode_node is not None else "r"
            if not isinstance(mode, str):
                return [self.unknown(module, node, state, "unresolved file mode")]
            if "r" not in mode and "+" not in mode:
                value = replace(value, origins=frozenset())
            if value.identity is not None:
                self.handles.add(value.identity)
            return [Outcome(state, value=value)]
        known = {
            "os.getenv",
            "os.environ.get",
            "os.environ.pop",
            "os.environ.copy",
            "os.environ.items",
            "os.environ.keys",
            "os.environ.values",
            "json.dumps",
            "json.loads",
            "urllib.parse.urlencode",
            "urllib.parse.quote",
            "urllib.parse.quote_plus",
            "base64.b64encode",
            "binascii.hexlify",
            "str",
            "bytes",
            "bytearray",
            "dict",
            "list",
            "tuple",
            "set",
            "int",
            "float",
            "print",
            "contextlib.nullcontext",
            "requests.Session",
            "httpx.Client",
        }
        if name in known | PAYLOAD_TRANSFORM_CALLS | HOST_RECON_CALLS | BROWSER_COOKIE_CALLS:
            return [Outcome(state, value=value)]
        exception = getattr(builtins, name, None)
        if isinstance(exception, type) and issubclass(exception, BaseException):
            return [Outcome(state)]
        if method in {"encode", "decode", "strip", "lstrip", "rstrip"} and value.origins:
            return [Outcome(state, value=value)]
        return [self.unknown(module, node, state, f"unmodeled call {name}")]

    def assign(self, state: State, target: ast.AST, value: Value, alias: str = _UNKNOWN) -> bool:
        if isinstance(target, ast.Name):
            state.forget({target.id})
            state.values[target.id] = value.origins
            state.identities[target.id] = value.identity or (
                "binding",
                target.id,
                id(target),
                self.steps,
            )
            state.aliases[target.id] = (
                value.identity[1] if value.identity and value.identity[0] == "instance" else alias
            )
            if value.identity and value.identity[0] in {"function", "class"}:
                state.definitions[target.id] = value.identity[2]
                state.aliases[target.id] = f"{value.identity[1]}.{value.identity[2].name}"
            if value.literal is not _UNKNOWN_VALUE:
                state.constants[target.id] = value.literal
                if isinstance(value.literal, str):
                    state.strings[target.id] = value.literal
            return True
        if isinstance(target, (ast.List, ast.Tuple)):
            if isinstance(value.literal, (tuple, list)) and len(value.literal) == len(target.elts):
                return all(
                    self.assign(state, item, Value(value.origins, literal))
                    for item, literal in zip(target.elts, value.literal)
                )
        return False

    def function(
        self,
        module: Module,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        incoming: Mapping[str, Value],
        path: tuple[str, ...],
        globals_state: State | None = None,
        guards: Mapping[Identity, bool] | None = None,
    ) -> list[Outcome]:
        state = (globals_state or self.globals.get(module.name, module.state)).clone()
        state.guards.update(guards or {})
        if isinstance(fn, ast.AsyncFunctionDef):
            return [Outcome(state, "return", Value(identity=("coroutine", module.name, fn)))]
        if any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in scope_nodes(fn)):
            return [Outcome(state, "return", Value(identity=("generator", module.name, fn)))]
        local = bound_names(fn)
        state.forget(local)
        state.unbound.update(local)
        parameters = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        state.forget({p.arg for p in parameters})
        for name, value in incoming.items():
            self.assign(state, ast.Name(id=name), value)
        return self.block(module, fn.body, [Outcome(state)], path)

    def block(
        self,
        module: Module,
        body: Sequence[ast.stmt],
        outcomes: list[Outcome],
        path: tuple[str, ...],
    ) -> list[Outcome]:
        for stmt in body:
            updated = []
            for outcome in outcomes:
                if outcome.kind != "normal":
                    updated.append(outcome)
                else:
                    updated.extend(self.statement(module, stmt, outcome.state, path))
            outcomes = updated
            if len(outcomes) > MAX_STATES:
                raise _Limit
        return outcomes

    def exception_name(self, node: ast.AST | None, state: State) -> str:
        if node is None:
            return state.handled_exception or "RuntimeError"
        if isinstance(node, ast.Call):
            node = node.func
        qualified = _qualified(node, state.aliases)
        if qualified == _UNKNOWN and isinstance(node, ast.Name):
            return node.id
        return qualified.removeprefix("builtins.")

    def catches(self, exception: str | None, node: ast.AST | None, state: State) -> bool:
        if node is None:
            return True
        if isinstance(node, ast.Tuple):
            return any(self.catches(exception, item, state) for item in node.elts)
        name = self.exception_name(node, state)
        if name == exception:
            return True
        raised = getattr(builtins, exception or "", None)
        caught = getattr(builtins, name, None)
        return (
            isinstance(raised, type)
            and isinstance(caught, type)
            and issubclass(raised, BaseException)
            and issubclass(caught, BaseException)
            and issubclass(raised, caught)
        )

    def statement(
        self, module: Module, stmt: ast.stmt, state: State, path: tuple[str, ...]
    ) -> list[Outcome]:
        self.tick()
        if _statically_unreachable(stmt, module.parents):
            return [Outcome(state)]
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self.import_binding(module, stmt, state)
            for alias in stmt.names:
                state.unbound.discard(alias.asname or alias.name.split(".")[0])
            return [Outcome(state)]
        if isinstance(stmt, ast.Pass):
            return [Outcome(state)]
        if isinstance(stmt, (ast.Break, ast.Continue)):
            return [Outcome(state, "break" if isinstance(stmt, ast.Break) else "continue")]
        if isinstance(stmt, ast.Delete):
            names = {
                n.id for target in stmt.targets for n in ast.walk(target) if isinstance(n, ast.Name)
            }
            state.forget(names)
            state.unbound.update(names)
            return [Outcome(state)]
        if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
            return [Outcome(state)]
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            expression = stmt.value
            assert expression is not None
            if isinstance(stmt, ast.AugAssign):
                expression = ast.copy_location(
                    ast.BinOp(left=stmt.target, op=stmt.op, right=stmt.value), stmt
                )
            results = []
            for evaluated in self.expression(module, expression, state, path):
                if evaluated.kind != "normal":
                    results.append(evaluated)
                    continue
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                alias = _qualified(expression, evaluated.state.aliases)
                if all(
                    self.assign(evaluated.state, target, evaluated.value, alias)
                    for target in targets
                ):
                    results.append(Outcome(evaluated.state))
                else:
                    results.append(
                        self.unknown(
                            module,
                            stmt,
                            evaluated.state,
                            "unsupported assignment target",
                        )
                    )
            return results
        if isinstance(stmt, (ast.Expr, ast.Return, ast.Raise)):
            expression = stmt.value if isinstance(stmt, (ast.Expr, ast.Return)) else stmt.exc
            evaluated = (
                self.expression(module, expression, state, path)
                if expression is not None
                else [Outcome(state, value=Value(literal=None))]
            )
            results = []
            for item in evaluated:
                if item.kind == "normal":
                    if isinstance(stmt, ast.Return):
                        item = replace(item, kind="return")
                    elif isinstance(stmt, ast.Raise):
                        item = replace(
                            item,
                            kind="raise",
                            exception=self.exception_name(stmt.exc, item.state),
                        )
                results.append(item)
            return results
        if isinstance(stmt, (ast.If, ast.Assert)):
            results = []
            for tested in self.expression(module, stmt.test, state, path):
                if tested.kind != "normal":
                    results.append(tested)
                    continue
                truth = self.truth(stmt.test, tested.state, tested.value)
                for selected in (True, False):
                    if truth is not None and selected != truth:
                        continue
                    chosen = self.branch(tested.state, tested.value, selected)
                    if isinstance(stmt, ast.Assert):
                        results.append(
                            Outcome(chosen)
                            if selected
                            else Outcome(chosen, "raise", exception="AssertionError")
                        )
                    else:
                        results.extend(
                            self.block(
                                module,
                                stmt.body if selected else stmt.orelse,
                                [Outcome(chosen)],
                                path,
                            )
                        )
            return results
        if isinstance(stmt, ast.Try):
            paths = []
            for outcome in self.block(module, stmt.body, [Outcome(state)], path):
                if outcome.kind == "normal":
                    paths.extend(self.block(module, stmt.orelse, [outcome], path))
                elif outcome.kind == "raise":
                    handler = next(
                        (
                            h
                            for h in stmt.handlers
                            if self.catches(outcome.exception, h.type, outcome.state)
                        ),
                        None,
                    )
                    if handler is None:
                        paths.append(outcome)
                    else:
                        old_exception = outcome.state.handled_exception
                        outcome.state.handled_exception = outcome.exception
                        if handler.name:
                            self.assign(outcome.state, ast.Name(id=handler.name), Value())
                        handled = self.block(module, handler.body, [Outcome(outcome.state)], path)
                        for item in handled:
                            item.state.handled_exception = old_exception
                            if handler.name:
                                item.state.forget({handler.name})
                                item.state.unbound.add(handler.name)
                        paths.extend(handled)
                else:
                    paths.append(outcome)
            results = []
            for original in paths:
                if original.kind == "unknown":
                    results.append(original)
                    continue
                for cleanup in self.block(module, stmt.finalbody, [Outcome(original.state)], path):
                    results.append(
                        replace(original, state=cleanup.state)
                        if cleanup.kind == "normal"
                        else cleanup
                    )
            return results
        if isinstance(stmt, (ast.For, ast.While)):
            return self.loop(module, stmt, state, path)
        if isinstance(stmt, ast.With):
            pending = [Outcome(state)]
            opened: set[tuple] = set()
            for item in stmt.items:
                updated = []
                for previous in pending:
                    if previous.kind != "normal":
                        updated.append(previous)
                        continue
                    for entered in self.expression(module, item.context_expr, previous.state, path):
                        if entered.kind != "normal":
                            updated.append(entered)
                            continue
                        call = item.context_expr
                        name = (
                            _normalized_call_name(call, entered.state.aliases)
                            if isinstance(call, ast.Call)
                            else ""
                        )
                        if name not in {
                            "contextlib.nullcontext",
                            "open",
                            "io.open",
                            "requests.Session",
                            "httpx.Client",
                        }:
                            updated.append(
                                self.unknown(
                                    module,
                                    stmt,
                                    entered.state,
                                    "unresolved context manager",
                                )
                            )
                            continue
                        if name in {"open", "io.open"}:
                            if entered.value.identity is not None:
                                opened.add(entered.value.identity)
                        if item.optional_vars is not None:
                            value = entered.value
                            if name == "contextlib.nullcontext":
                                assert isinstance(call, ast.Call)
                                argument = call.args[0] if call.args else None
                                value = (
                                    self.origin(module, argument, entered.state, {})
                                    if argument is not None
                                    else Value(literal=None)
                                )
                            if not self.assign(entered.state, item.optional_vars, value):
                                updated.append(
                                    self.unknown(
                                        module,
                                        stmt,
                                        entered.state,
                                        "unsupported context binding",
                                    )
                                )
                                continue
                            if isinstance(item.optional_vars, ast.Name) and name in {
                                "requests.Session",
                                "httpx.Client",
                            }:
                                entered.state.aliases[item.optional_vars.id] = name.split(".")[0]
                        updated.append(Outcome(entered.state))
                pending = updated
            outcomes = self.block(module, stmt.body, pending, path)
            for outcome in outcomes:
                outcome.state.closed.update(opened)
            return outcomes
        return [self.unknown(module, stmt, state, f"unsupported statement {type(stmt).__name__}")]

    def loop(
        self,
        module: Module,
        stmt: ast.For | ast.While,
        state: State,
        path: tuple[str, ...],
    ) -> list[Outcome]:
        finished: list[Outcome] = []
        pending: list[tuple[State, Iterator[object] | None, frozenset[str], bool]] = []
        if isinstance(stmt, ast.For):
            for iterable in self.expression(module, stmt.iter, state, path):
                if iterable.kind != "normal":
                    finished.append(iterable)
                    continue
                if iterable.value.identity and iterable.value.identity[0] in {
                    "generator",
                    "coroutine",
                }:
                    finished.append(
                        self.unknown(
                            module,
                            stmt,
                            iterable.state,
                            "deferred callable iteration is not modeled",
                        )
                    )
                    continue
                value = iterable.value.literal
                if isinstance(value, (tuple, list, str, range, dict)):
                    values = iter(value)
                    pending.append((iterable.state, values, iterable.value.origins, False))
                else:
                    # Both an empty iteration and one entered iteration are possible.
                    finished.extend(
                        self.block(module, stmt.orelse, [Outcome(iterable.state.clone())], path)
                    )
                    pending.append(
                        (
                            iterable.state,
                            iter([_UNKNOWN_VALUE]),
                            iterable.value.origins,
                            True,
                        )
                    )
        else:
            pending = [(state, None, frozenset(), False)]
        for iteration in range(MAX_ITERATIONS + 1):
            updated = []
            for current, iterator, origins, uncertain in pending:
                bodies = []
                if isinstance(stmt, ast.For):
                    assert iterator is not None
                    value = next(iterator, _LOOP_END)
                    if value is _LOOP_END:
                        finished.extend(self.block(module, stmt.orelse, [Outcome(current)], path))
                        continue
                    if not self.assign(current, stmt.target, Value(origins, value)):
                        finished.append(
                            self.unknown(module, stmt, current, "unsupported loop target")
                        )
                        continue
                    bodies = [Outcome(current)]
                else:
                    for tested in self.expression(module, stmt.test, current, path):
                        if tested.kind != "normal":
                            finished.append(tested)
                            continue
                        truth = self.truth(stmt.test, tested.state, tested.value)
                        if truth is not True:
                            finished.extend(
                                self.block(
                                    module,
                                    stmt.orelse,
                                    [Outcome(self.branch(tested.state, tested.value, False))],
                                    path,
                                )
                            )
                        if truth is not False:
                            bodies.append(Outcome(self.branch(tested.state, tested.value, True)))
                # Each fork gets an independent remaining iterator.
                if bodies and iteration == MAX_ITERATIONS:
                    raise _Limit
                remaining = iterator
                for result in self.block(module, stmt.body, bodies, path):
                    if result.kind == "break":
                        finished.append(replace(result, kind="normal"))
                    elif result.kind in {"normal", "continue"}:
                        if uncertain:
                            finished.extend(
                                self.block(module, stmt.orelse, [Outcome(result.state)], path)
                            )
                        else:
                            remaining, branch_iterator = (
                                tee(remaining) if remaining is not None else (None, None)
                            )
                            updated.append((result.state, branch_iterator, origins, False))
                    else:
                        finished.append(result)
            pending = updated
            if not pending:
                return finished
            if len(pending) + len(finished) > MAX_STATES:
                raise _Limit
        raise _Limit

    def run(self, setup_path: str) -> None:
        self.setup_path = setup_path
        for module in self.modules.values():
            module.state.constants["__name__"] = (
                "__main__" if module.path == setup_path else module.name
            )
            self.namespace(module, module.tree.body, module.state)
        for module, cls, setup, globals_state in self.registrations:
            if module.path != setup_path:
                continue
            run = next(
                (
                    n
                    for n in cls.body
                    if isinstance(n, ast.FunctionDef) and n.name == "run" and not n.decorator_list
                ),
                None,
            )
            if run is None:
                continue
            trigger = module.evidence(setup, "trigger")
            entry = module.evidence(run, "entrypoint")
            details = {"hook_class": cls.name, "method": "run"}
            self.result.findings.extend(
                [
                    Finding(
                        "py-install-hook",
                        "context",
                        SignalSeverity.MEDIUM,
                        0.99,
                        "build",
                        trigger,
                        details,
                        (module.evidence(cls, "hook_definition"),),
                    ),
                    Finding(
                        "py-install-hook-entrypoint",
                        "context",
                        SignalSeverity.MEDIUM,
                        0.98,
                        "build",
                        entry,
                        details,
                    ),
                ]
            )
            self.active_hook = (module, cls, setup, run)
            self.globals = {module.name: globals_state}
            invocation = ast.Call(
                func=ast.Attribute(value=ast.Name(id="self"), attr="run"),
                args=[],
                keywords=[],
            )
            incoming = self.arguments(
                invocation,
                run,
                {},
                Value(identity=("instance", f"{module.name}.{cls.name}", id(setup), cls)),
            )
            if incoming is not None:
                self.function(
                    module,
                    run,
                    incoming,
                    (f"{module.name}.{cls.name}.run",),
                    globals_state,
                )

    def emit(self, transfer: Transfer) -> None:
        if self.active_hook is None:
            return
        module, cls, setup, run = self.active_hook
        trigger = module.evidence(setup, "trigger")
        entry = module.evidence(run, "entrypoint")
        source, sink = transfer.source, transfer.sink
        path, call = transfer.call_path, transfer.sink_call
        identity = "|".join(
            (
                module.path,
                str(trigger.line_start),
                source.location,
                str(source.line_start),
                sink.location,
                str(sink.line_start),
                str(transfer.sink_column),
                call,
                *path,
            )
        )
        stages = [
            {"role": role, "location": ev.location, "line": ev.line_start}
            for role, ev in [
                ("trigger", trigger),
                ("entrypoint", entry),
                ("sensitive_source", source),
                ("network_sink", sink),
            ]
        ]
        self.result.findings.append(
            Finding(
                "py-install-hook-sensitive-exfil",
                "high_confidence",
                SignalSeverity.CRITICAL,
                0.98,
                "build",
                trigger,
                {
                    "chain_id": hashlib.sha256(identity.encode()).hexdigest()[:24],
                    "complete": True,
                    "link_method": "AST_EXACT_INSTALL_HOOK_CALL_GRAPH_V1",
                    "call_path": [*path, call],
                    "sink_call": call,
                    "sink_column": transfer.sink_column,
                    "stages": stages,
                },
                (entry, source, sink),
            )
        )


def analyze_install_hooks(
    sources: Mapping[str, str],
    setup_modules: frozenset[str],
    *,
    deadline: float | None = None,
) -> HookAnalysis:
    result = HookAnalysis()
    roots = sorted(
        {
            PurePosixPath(path).parent
            for path in sources
            if PurePosixPath(path).name == "setup.py"
            and path not in setup_modules
            and "cmdclass" in sources[path]
        }
    )
    for root in roots:
        try:
            candidates: dict[str, list[Module]] = {}
            for path, source in sources.items():
                if deadline is not None and time.monotonic() > deadline:
                    raise _Limit
                name = _module_name(path, root)
                if name is None:
                    continue
                try:
                    tree = parse_python(source, filename=path)
                except (SyntaxError, ValueError):
                    continue  # Main scan owns source diagnostics.
                candidates.setdefault(name, []).append(
                    Module(
                        path,
                        name,
                        tree,
                        source.splitlines(),
                        parent_map(tree),
                    )
                )
            modules = {name: items[0] for name, items in candidates.items() if len(items) == 1}
            _Chains(modules, result, deadline).run(str(root / "setup.py"))
        except (_Limit, RecursionError, AnalysisBudgetExceeded):
            result.diagnostics.append(
                {
                    "path": str(root / "setup.py"),
                    "reason": "install hook analysis budget exceeded",
                }
            )
    return result
