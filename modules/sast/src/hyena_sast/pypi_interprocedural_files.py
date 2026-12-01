"""Bounded, static interpretation of local Python file-staging effects.

Only modeled operations are interpreted. No source expression, decoder,
package import, filesystem operation, or process from the input is executed.
"""

from __future__ import annotations

import ast
import ipaddress
import ntpath
import posixpath
import re
import shlex
from dataclasses import dataclass, field, replace
from typing import Any, cast
from urllib.parse import urlsplit

from .pypi_function_bindings import bound_names, scope_nodes

MAX_STEPS = 20_000
MAX_CALL_DEPTH = 8
MAX_STATES = 16
MAX_TEXT = 4096


@dataclass(frozen=True)
class PathValue:
    anchor: tuple | None
    parts: tuple[str, ...] = ()
    resolved: bool = False
    assumptions: frozenset[str] = frozenset()

    def child(self, parts: tuple[str, ...]) -> PathValue:
        result = list(self.parts)
        for part in parts:
            if part in {"", "."}:
                continue
            if part == ".." and result and result[-1] != "..":
                result.pop()
            else:
                result.append(part)
        if len(result) > 64:
            raise _Limit
        return PathValue(self.anchor, tuple(result), self.resolved, self.assumptions)


@dataclass(frozen=True)
class Value:
    kind: str = "unknown"
    data: Any = None
    decoded: bool = False
    sources: frozenset[str] = frozenset()
    host_output: bool = False
    public_http: bool = False


UNKNOWN = Value()
NONE = Value("literal", None)
UNBOUND = Value("unbound")


@dataclass(frozen=True)
class Function:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    defaults: tuple[Value, ...]
    keyword_defaults: tuple[tuple[str, Value], ...]


@dataclass(frozen=True)
class FileFact:
    decoded: bool
    lines: frozenset[int]
    helpers: frozenset[str]
    conditions: frozenset[str]
    generation: int = 0
    flushed: bool = False


@dataclass
class State:
    windows: bool
    assume_absolute_env: bool
    cwd: PathValue
    globals: dict[str, Value] = field(default_factory=dict)
    frames: list[dict[str, Value]] = field(default_factory=list)
    files: dict[PathValue, FileFact] = field(default_factory=dict)
    environment: dict[str, Value] = field(default_factory=dict)
    overrides: dict[str, Value] = field(default_factory=dict)
    guards: list[tuple[Value, bool]] = field(default_factory=list)
    assumptions: dict[tuple, Value] = field(default_factory=dict)
    conditions: frozenset[str] = frozenset()
    helpers: tuple[str, ...] = ()
    env_version: int = 0
    raised: str | None = None
    closed: frozenset[int] = frozenset()

    def clone(self) -> State:
        return State(
            self.windows,
            self.assume_absolute_env,
            self.cwd,
            dict(self.globals),
            [dict(frame) for frame in self.frames],
            dict(self.files),
            dict(self.environment),
            dict(self.overrides),
            list(self.guards),
            dict(self.assumptions),
            self.conditions,
            self.helpers,
            self.env_version,
            self.raised,
            self.closed,
        )


@dataclass
class Outcome:
    state: State
    kind: str = "normal"
    value: Value = UNKNOWN


@dataclass(frozen=True)
class FileExecution:
    call_id: int
    line: int
    write_lines: tuple[int, ...]
    helpers: tuple[str, ...]
    conditions: tuple[str, ...]
    path_assumptions: tuple[str, ...]
    api: str


@dataclass(frozen=True)
class HostTransfer:
    call_id: int
    line: int
    api: str
    sources: tuple[str, ...]
    helpers: tuple[str, ...]
    conditions: tuple[str, ...]


@dataclass
class Analysis:
    executions: dict[int, FileExecution] = field(default_factory=dict)
    limited: bool = False
    host_transfers: dict[int, HostTransfer] = field(default_factory=dict)


class _Limit(Exception):
    pass


class _Interpreter:
    def __init__(self, transforms: frozenset[str], script: bool):
        self.transforms = transforms
        self.script = script
        self.steps = 0
        self.result = Analysis()

    def tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _Limit

    def literal(self, value):
        if isinstance(value, (str, bytes)) and len(value) > MAX_TEXT:
            return Value("opaque", type(value).__name__)
        return Value("literal", value, public_http=self.public_http(value))

    @staticmethod
    def public_http(value):
        if not isinstance(value, str):
            return False
        try:
            parsed = urlsplit(value)
            host = parsed.hostname
            if parsed.scheme not in {"http", "https"} or not host or host.lower() == "localhost":
                return False
            try:
                return ipaddress.ip_address(host).is_global
            except ValueError:
                return "." in host and not host.lower().endswith((".localhost", ".local"))
        except ValueError:
            return False

    def sealed_http_prefix(self, value):
        return (
            value.kind == "literal"
            and isinstance(value.data, str)
            and "#" not in value.data
            and self.public_http(value.data)
            and re.match(r"^https?://[^/?#]+[/?]", value.data) is not None
        )

    @staticmethod
    def host_sources(value):
        result = set(value.sources if value.host_output else ())
        if value.kind == "mapping":
            for item in value.data.values():
                result.update(_Interpreter.host_sources(item))
        elif value.kind == "sequence":
            for item in value.data:
                result.update(_Interpreter.host_sources(item))
        return frozenset(result)

    def lookup(self, state, name):
        if state.frames and name in state.frames[-1]:
            value = state.frames[-1][name]
            if value.kind == "unbound":
                state.raised = "UnboundLocalError"
                return UNKNOWN
            return self.materialize(value, state)
        if name in state.globals:
            return self.materialize(state.globals[name], state)
        if name in {
            "open",
            "print",
            "len",
            "str",
            "bytes",
            "bytearray",
            "chr",
            "__import__",
            "getattr",
            "setattr",
            "globals",
            "locals",
            "compile",
            "exec",
            "eval",
            "Exception",
            "ValueError",
            "TypeError",
            "RuntimeError",
            "SystemExit",
            "ImportError",
            "BaseException",
        }:
            return Value("symbol", name)
        if name == "__name__":
            return self.literal("__main__" if self.script else "<module>")
        if name == "__file__":
            return Value("path", PathValue(("source-file",), resolved=True))
        return Value("unknown", ("global", name))

    def store(self, state, name, value):
        (state.frames[-1] if state.frames else state.globals)[name] = value

    def materialize(self, value, state):
        if value.kind == "unknown" and value.data is not None:
            return state.assumptions.get(value.data, value)
        if value.kind == "path":
            path_data: Any = value.data
            if not path_data.parts and path_data.anchor in state.assumptions:
                return state.assumptions[path_data.anchor]
        if value.kind == "platform" and ("platform",) in state.assumptions:
            chosen = state.assumptions[("platform",)].data
            return self.literal(
                chosen
                if value.data == "sys"
                else {"linux": "Linux", "darwin": "Darwin"}.get(chosen, chosen)
            )
        return value

    def truth(self, value, state):
        value = self.materialize(value, state)
        if value.kind == "literal":
            return bool(value.data)
        if value.kind == "not":
            truth = self.truth(value.data, state)
            return None if truth is None else not truth
        if value.kind == "logic":
            operation, terms = value.data
            truths = [self.truth(term, state) for term in terms]
            if operation == "and":
                return (
                    False if False in truths else True if all(v is True for v in truths) else None
                )
            return True if True in truths else False if all(v is False for v in truths) else None
        if value.kind == "compare":
            operation, left, right = value.data
            left, right = self.materialize(left, state), self.materialize(right, state)
            if operation == "eq":
                if right.kind in {"path", "platform"}:
                    left, right = right, left
                if right.kind == "literal" and isinstance(right.data, str):
                    path_module = ntpath if state.windows else posixpath
                    if (
                        left.kind == "path"
                        and left.data.resolved
                        and not path_module.isabs(right.data)
                    ):
                        return False
                    if left.kind == "platform" and right.data in {"win32", "Windows"}:
                        return False
            if left.kind == right.kind == "literal":
                if operation == "eq":
                    return left.data == right.data
                if operation == "in" and isinstance(right.data, (str, bytes, tuple)):
                    try:
                        return left.data in right.data
                    except TypeError:
                        return None
        return None

    def refine(self, state, predicate, selected):
        if predicate.kind == "not":
            return self.refine(state, predicate.data, not selected)
        if predicate.kind == "compare" and selected:
            operation, left, right = predicate.data
            if operation == "eq":
                if left.kind == "literal":
                    left, right = right, left
                if left.kind == "unknown" and left.data is not None and right.kind == "literal":
                    previous = state.assumptions.get(left.data)
                    if previous is not None and previous != right:
                        return False
                    state.assumptions[left.data] = right
                elif (
                    left.kind == "path"
                    and not (left_path := cast(Any, left.data)).parts
                    and left_path.anchor
                    and left_path.anchor[0] == "environment"
                    and right.kind == "literal"
                    and isinstance(right.data, str)
                ):
                    path_module = ntpath if state.windows else posixpath
                    if state.assume_absolute_env and not path_module.isabs(right.data):
                        return False
                    state.assumptions[left_path.anchor] = right
                elif (
                    left.kind == "platform"
                    and right.kind == "literal"
                    and isinstance(right.data, str)
                ):
                    chosen = {"Linux": "linux", "Darwin": "darwin"}.get(right.data, right.data)
                    if chosen in {"win32", "Windows"}:
                        return False
                    previous = state.assumptions.get(("platform",))
                    if previous is not None and previous != self.literal(chosen):
                        return False
                    state.assumptions[("platform",)] = self.literal(chosen)
        if predicate.kind == "logic":
            operation, terms = predicate.data
            if (
                (operation == "and" and selected) or (operation == "or" and not selected)
            ) and not all(self.refine(state, term, selected) for term in terms):
                return False
        state.guards.append((predicate, selected))
        return all(
            (actual := self.truth(condition, state)) is None or actual == expected
            for condition, expected in state.guards
        )

    def as_path(self, value, state):
        value = self.materialize(value, state)
        if value.kind in {"path", "python"}:
            path = value.data
            if path.anchor in state.assumptions:
                base = self.as_path(state.assumptions[path.anchor], state)
                return base.child(path.parts) if base else None
            return path
        if value.kind != "literal" or not isinstance(value.data, str) or "\x00" in value.data:
            return None
        text = value.data
        if state.windows:
            drive, tail = ntpath.splitdrive(text)
            parts = tuple(part for part in tail.replace("\\", "/").split("/") if part)
            if drive and tail.startswith(("/", "\\")):
                return PathValue(("windows-root", drive.lower()), resolved=True).child(parts)
            if drive:
                return None  # Per-drive relative working directories are not modeled.
            if tail.startswith(("/", "\\")):
                return PathValue(("current-drive-root", state.cwd.anchor), resolved=True).child(
                    parts
                )
            return PathValue(None).child(parts)
        if text.startswith("/"):
            return PathValue(("posix-root",), resolved=True).child(tuple(text.split("/")))
        return PathValue(None).child(tuple(text.split("/")))

    def resolve(self, value, state, cwd=None):
        path = self.as_path(value, state)
        if path is None:
            return None
        cwd = cwd or state.cwd
        if path.resolved:
            return path
        if path.anchor is None:
            return cwd.child(path.parts)
        return PathValue(
            ("resolve", cwd, path.anchor),
            path.parts,
            True,
            cwd.assumptions | path.assumptions,
        )

    def path_join(self, values, state):
        if not values:
            return UNKNOWN
        result = self.as_path(values[0], state)
        if result is None:
            return UNKNOWN
        for value in values[1:]:
            part = self.as_path(value, state)
            if part is None:
                return UNKNOWN
            if part.resolved:
                result = part
            elif part.anchor is not None:
                return UNKNOWN
            else:
                result = result.child(part.parts)
        return Value("path", result)

    def environment(self, key, state):
        if key.kind != "literal" or not isinstance(key.data, str):
            return UNKNOWN
        if key.data in state.environment:
            return state.environment[key.data]
        assumptions = (
            frozenset({f"environment path {key.data!r} is absolute"})
            if state.assume_absolute_env
            else frozenset()
        )
        return Value(
            "path",
            PathValue(
                ("environment", key.data, state.env_version),
                resolved=state.assume_absolute_env,
                assumptions=assumptions,
            ),
        )

    def unknown_effect(self, state, node):
        state.files.clear()
        state.cwd = PathValue(("unknown-cwd", id(node), self.steps), resolved=True)

    def evaluate(self, node, state):
        self.tick()
        if state.raised:
            return UNKNOWN
        if isinstance(node, ast.Constant):
            return self.literal(node.value)
        if isinstance(node, ast.Name):
            return self.lookup(state, node.id)
        if isinstance(node, (ast.List, ast.Tuple)):
            if len(node.elts) > 128:
                self.unknown_effect(state, node)
                return UNKNOWN
            return Value("sequence", tuple(self.evaluate(item, state) for item in node.elts))
        if isinstance(node, ast.Dict):
            values = {}
            for key, expression in zip(node.keys, node.values, strict=False):
                if key is None:
                    unpacked = self.evaluate(expression, state)
                    if unpacked.kind != "mapping":
                        self.unknown_effect(state, node)
                        return UNKNOWN
                    values.update(unpacked.data)
                else:
                    key_value = self.evaluate(key, state)
                    value = self.evaluate(expression, state)
                    if key_value.kind != "literal" or not isinstance(key_value.data, str):
                        self.unknown_effect(state, node)
                        return UNKNOWN
                    values[key_value.data] = value
            return Value("mapping", values)
        if isinstance(node, ast.Attribute):
            receiver = self.evaluate(node.value, state)
            if receiver.kind in {"command-result", "command-process"}:
                captured, text_output = receiver.data
                if node.attr == "stdout" and captured:
                    kind = "str" if text_output else "bytes"
                    return (
                        Value("command-stream", kind, sources=receiver.sources)
                        if receiver.kind == "command-process"
                        else Value("opaque", kind, sources=receiver.sources, host_output=True)
                    )
                if node.attr == "communicate" and receiver.kind == "command-process":
                    return Value("method", (receiver, node.attr))
                return UNKNOWN
            if receiver.kind == "symbol":
                name = f"{receiver.data}.{node.attr}"
                if name in state.overrides:
                    return state.overrides[name]
                if name == "sys.executable":
                    return Value("python", PathValue(("python-executable",), resolved=True))
                if name == "os.name":
                    return self.literal("nt" if state.windows else "posix")
                if name == "sys.platform":
                    return (
                        self.literal("win32")
                        if state.windows
                        else self.materialize(Value("platform", "sys"), state)
                    )
                if name == "typing.TYPE_CHECKING":
                    return self.literal(False)
                return Value("symbol", name)
            return Value("method", (receiver, node.attr))
        if isinstance(node, ast.Subscript):
            container, key = (
                self.evaluate(node.value, state),
                self.evaluate(node.slice, state),
            )
            if container == Value("symbol", "os.environ"):
                return self.environment(key, state)
            if container == Value("symbol", "sys.argv"):
                return Value("unknown", ("argv", key.data)) if key.kind == "literal" else UNKNOWN
            if container.kind == "sequence" and key.kind == "literal" and isinstance(key.data, int):
                try:
                    return container.data[key.data]
                except IndexError:
                    state.raised = "IndexError"
            if container.kind == "mapping" and key.kind == "literal":
                return container.data.get(key.data, UNKNOWN)
            if container.kind == "segments" and key.kind == "literal" and isinstance(key.data, int):
                return container.data
            return UNKNOWN
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return Value("not", self.evaluate(node.operand, state))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = self.evaluate(node.operand, state)
            if value.kind == "literal" and isinstance(value.data, (int, float)):
                return self.literal(-value.data if isinstance(node.op, ast.USub) else value.data)
            return UNKNOWN
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = (
                self.evaluate(node.left, state),
                self.evaluate(node.comparators[0], state),
            )
            op = node.ops[0]
            if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
                value = Value(
                    "compare",
                    (
                        "in" if isinstance(op, (ast.In, ast.NotIn)) else "eq",
                        left,
                        right,
                    ),
                )
                return Value("not", value) if isinstance(op, (ast.NotEq, ast.NotIn)) else value
            return UNKNOWN
        if isinstance(node, ast.BoolOp):
            values = []
            for item in node.values:
                if values:
                    preceding = self.truth(values[-1], state)
                    if (isinstance(node.op, ast.And) and preceding is False) or (
                        isinstance(node.op, ast.Or) and preceding is True
                    ):
                        break
                    if preceding is None and any(
                        isinstance(x, (ast.Call, ast.NamedExpr)) for x in ast.walk(item)
                    ):
                        self.unknown_effect(state, node)
                        return UNKNOWN
                values.append(self.evaluate(item, state))
            return Value(
                "logic",
                ("and" if isinstance(node.op, ast.And) else "or", tuple(values)),
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = (
                self.evaluate(node.left, state),
                self.evaluate(node.right, state),
            )
            if (
                left.kind == right.kind == "literal"
                and isinstance(left.data, str)
                and isinstance(right.data, str)
            ):
                return self.literal(left.data + right.data)
            return Value(
                "opaque",
                "str",
                left.decoded or right.decoded,
                left.sources | right.sources,
                left.host_output or right.host_output,
                (left.public_http and left.kind != "literal") or self.sealed_http_prefix(left),
            )
        if isinstance(node, ast.JoinedStr):
            values = []
            for item in node.values:
                if isinstance(item, ast.FormattedValue):
                    if item.format_spec is not None or item.conversion not in {-1, 115}:
                        return UNKNOWN
                    values.append(self.evaluate(item.value, state))
                else:
                    values.append(self.evaluate(item, state))
            prefix = ""
            for value in values:
                if value.kind != "literal" or not isinstance(value.data, str):
                    break
                prefix += value.data
            return Value(
                "format",
                tuple(values),
                sources=frozenset().union(*(v.sources for v in values)),
                host_output=any(v.host_output for v in values),
                public_http=self.sealed_http_prefix(self.literal(prefix)),
            )
        if isinstance(node, ast.IfExp):
            test = self.evaluate(node.test, state)
            decision = self.truth(test, state)
            if decision is None:
                self.unknown_effect(state, node)
                return UNKNOWN
            return self.evaluate(node.body if decision else node.orelse, state)
        if isinstance(node, ast.NamedExpr):
            value = self.evaluate(node.value, state)
            self.assign(node.target, value, state)
            return value
        if isinstance(node, ast.Call):
            callee = self.evaluate(node.func, state)
            args = [self.evaluate(item, state) for item in node.args]
            kwargs = {
                item.arg: self.evaluate(item.value, state)
                for item in node.keywords
                if item.arg is not None
            }
            if any(isinstance(item, ast.Starred) for item in node.args) or any(
                item.arg is None for item in node.keywords
            ):
                self.unknown_effect(state, node)
                return UNKNOWN
            return self.call(callee, args, kwargs, node, state)
        if any(isinstance(item, (ast.Call, ast.NamedExpr)) for item in ast.walk(node)):
            self.unknown_effect(state, node)
        return UNKNOWN

    def call(self, callee, args, kwargs, node, state):
        if state.raised:
            return UNKNOWN
        if callee.kind == "function":
            return self.invoke(callee.data, args, kwargs, node, state)
        if callee.kind == "method":
            receiver, method = callee.data
            if receiver.kind == "command-stream" and method in {
                "read",
                "readline",
                "readlines",
            }:
                text = Value("opaque", receiver.data, sources=receiver.sources, host_output=True)
                return Value("segments", text) if method == "readlines" else text
            if receiver.kind == "command-process" and method == "communicate":
                captured, text_output = receiver.data
                stdout = (
                    Value(
                        "opaque",
                        "str" if text_output else "bytes",
                        sources=receiver.sources,
                        host_output=True,
                    )
                    if captured
                    else UNKNOWN
                )
                return Value("sequence", (stdout, UNKNOWN))
            if receiver.kind == "handle":
                path, writable, generation, binary = receiver.data
                if generation in state.closed and method != "close":
                    state.raised = "ValueError"
                    return UNKNOWN
                if method == "write" and args and writable:
                    previous = state.files.get(path)
                    if previous is None or previous.generation != generation:
                        return UNKNOWN
                    value = args[0]
                    kind = (
                        type(value.data).__name__
                        if value.kind == "literal"
                        else value.data
                        if value.kind == "opaque"
                        else None
                    )
                    if kind in {"str", "bytes"} and (kind == "bytes") != binary:
                        state.raised = "TypeError"
                        return UNKNOWN
                    if kind in {"str", "bytes"}:
                        state.files[path] = FileFact(
                            previous.decoded or value.decoded,
                            previous.lines | {node.lineno},
                            previous.helpers | set(state.helpers) | value.sources,
                            previous.conditions | state.conditions,
                            generation,
                        )
                elif method in {"seek", "truncate", "writelines"}:
                    if path in state.files and state.files[path].generation == generation:
                        state.files[path] = FileFact(
                            False, frozenset(), frozenset(), frozenset(), generation
                        )
                elif method in {"close", "flush"}:
                    self.flush_handle(receiver, state, close=method == "close")
                elif method not in {"close", "flush", "read"}:
                    self.unknown_effect(state, node)
                return UNKNOWN
            if method in {
                "encode",
                "decode",
                "strip",
                "rstrip",
                "lstrip",
                "lower",
                "upper",
                "split",
                "splitlines",
            } and receiver.kind in {
                "literal",
                "opaque",
            }:
                output_type = (
                    "bytes"
                    if method == "encode"
                    else "str"
                    if method == "decode"
                    else (
                        type(receiver.data).__name__
                        if receiver.kind == "literal"
                        else receiver.data
                    )
                )
                value = Value(
                    "opaque",
                    output_type,
                    receiver.decoded,
                    receiver.sources,
                    receiver.host_output,
                    receiver.public_http,
                )
                return Value("segments", value) if method in {"split", "splitlines"} else value
            if method == "replace" and len(args) >= 2:
                if receiver.kind == "python" and all(
                    a.kind == "literal" and isinstance(a.data, str) for a in args[:2]
                ):
                    allowed = {"python", "pythonw", "python.exe", "pythonw.exe"}
                    if args[0].data in allowed and args[1].data in allowed:
                        return Value(
                            "python",
                            PathValue(("python-variant", args[1].data), resolved=True),
                        )
                if (
                    receiver.kind == "literal"
                    and isinstance(receiver.data, str)
                    and all(a.kind == "literal" and isinstance(a.data, str) for a in args[:2])
                ):
                    return self.literal(receiver.data.replace(args[0].data, args[1].data))
            self.unknown_effect(state, node)
            return UNKNOWN
        if callee.kind != "symbol":
            self.unknown_effect(state, node)
            return UNKNOWN
        name = callee.data.removeprefix("builtins.")
        if name in self.transforms:
            return Value(
                "opaque",
                "bytes",
                True,
                frozenset().union(*(arg.sources for arg in args)) | {f"{name}@{node.lineno}"},
                any(arg.host_output for arg in args),
            )
        if name in {
            "urllib.parse.urlencode",
            "urllib.parse.quote",
            "urllib.parse.quote_plus",
            "json.dumps",
            "base64.b64encode",
        }:
            if "default" in kwargs:
                # Serializer callbacks can modify local files or bindings.
                self.unknown_effect(state, node)
                return UNKNOWN
            if (
                name == "json.dumps"
                and args
                and not self.json_compatible(args[0])
                and "default" not in kwargs
            ):
                state.raised = "TypeError"
                return UNKNOWN
            sources = frozenset().union(*(self.host_sources(arg) for arg in args))
            return Value("opaque", "str", sources=sources, host_output=bool(sources))
        if name == "urllib.request.Request":
            url = args[0] if args else kwargs.get("url", kwargs.get("fullurl", UNKNOWN))
            data = args[1] if len(args) > 1 else kwargs.get("data", UNKNOWN)
            sources = self.host_sources(url) | self.host_sources(data)
            return Value(
                "request",
                (url, data),
                sources=sources,
                host_output=bool(sources),
                public_http=url.public_http,
            )
        if name in {
            "urllib.request.urlopen",
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.request",
        }:
            index = 1 if name.endswith(".request") else 0
            url = args[index] if len(args) > index else kwargs.get("url", UNKNOWN)
            if "json" in kwargs and not self.json_compatible(kwargs["json"]):
                self.unknown_effect(state, node)
                return UNKNOWN
            sources = set(self.host_sources(url) if url.public_http else ())
            for key in ("data", "json", "content", "body", "headers"):
                sources.update(self.host_sources(kwargs.get(key, UNKNOWN)))
            if len(args) > index + 1:
                sources.update(self.host_sources(args[index + 1]))
            if sources and url.public_http:
                self.result.host_transfers[id(node)] = HostTransfer(
                    id(node),
                    node.lineno,
                    name,
                    tuple(sorted(sources)),
                    state.helpers,
                    tuple(sorted(state.conditions)),
                )
            self.unknown_effect(state, node)
            return UNKNOWN
        if (
            name in {"__import__", "importlib.import_module"}
            and args
            and args[0].kind == "literal"
            and isinstance(args[0].data, str)
        ):
            return Value(
                "symbol",
                args[0].data.split(".")[0] if name == "__import__" else args[0].data,
            )
        if (
            name == "getattr"
            and len(args) == 2
            and args[0].kind == "symbol"
            and args[1].kind == "literal"
            and isinstance(args[1].data, str)
        ):
            qualified = f"{args[0].data}.{args[1].data}"
            return state.overrides.get(qualified, Value("symbol", qualified))
        if name in {"os.getenv", "os.environ.get"} and args:
            return self.environment(args[0], state)
        if name == "platform.system":
            return (
                self.literal("Windows")
                if state.windows
                else self.materialize(Value("platform", "system"), state)
            )
        if name in {"os.path.join", "posixpath.join", "ntpath.join"}:
            return self.path_join(args, state)
        if name in {"os.path.abspath", "os.path.realpath"} and args:
            path = self.resolve(args[0], state)
            return Value("path", path) if path else UNKNOWN
        if name in {"os.path.dirname", "os.path.split"} and args:
            path = self.as_path(args[0], state)
            if path:
                if args[0].kind == "python" and not path.parts:
                    parent = PathValue(("python-directory",), resolved=True)
                elif path.parts:
                    parent = PathValue(
                        path.anchor, path.parts[:-1], path.resolved, path.assumptions
                    )
                else:
                    parent = PathValue(
                        ("parent", path.anchor),
                        resolved=path.resolved,
                        assumptions=path.assumptions,
                    )
                value = Value("path", parent)
                return (
                    Value(
                        "sequence",
                        (value, self.literal(path.parts[-1] if path.parts else "")),
                    )
                    if name.endswith("split")
                    else value
                )
        if name in {"os.getcwd", "pathlib.Path.cwd"}:
            return Value("path", state.cwd)
        if name == "os.chdir" and args:
            path = self.resolve(args[0], state)
            if path:
                state.cwd = path
            else:
                self.unknown_effect(state, node)
            return NONE
        if name in {"open", "io.open"} and args:
            path = self.resolve(args[0], state)
            mode = args[1] if len(args) > 1 else kwargs.get("mode", self.literal("r"))
            if path and mode.kind == "literal" and isinstance(mode.data, str):
                if mode.data not in {
                    "r",
                    "rb",
                    "rt",
                    "r+",
                    "r+b",
                    "rb+",
                    "rt+",
                    "r+t",
                    "w",
                    "wb",
                    "wt",
                    "w+",
                    "w+b",
                    "wb+",
                    "wt+",
                    "w+t",
                    "a",
                    "ab",
                    "at",
                    "a+",
                    "ab+",
                    "a+b",
                    "x",
                    "xb",
                    "xt",
                }:
                    state.raised = "ValueError"
                    return UNKNOWN
                writable = "w" in mode.data
                if writable:
                    state.files[path] = FileFact(
                        False, frozenset(), frozenset(), frozenset(), self.steps
                    )
                elif "a" in mode.data or "+" in mode.data:
                    state.files.pop(path, None)
                return Value("handle", (path, writable, self.steps, "b" in mode.data))
            self.unknown_effect(state, node)
            return UNKNOWN
        if name in {
            "subprocess.Popen",
            "subprocess.run",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
            "subprocess.getoutput",
            "os.system",
            "os.popen",
        }:
            output = self.command_output(name, args, kwargs, state, node)
            self.process(args, kwargs, node, state, name)
            state.files.clear()  # Unknown child effects cannot be carried to a later launch.
            return output
        if name in {"sys.exit", "os._exit"}:
            state.raised = "SystemExit"
            return UNKNOWN
        if name in {
            "print",
            "len",
            "os.path.exists",
            "os.path.isdir",
            "os.mkdir",
            "os.makedirs",
            "traceback.format_exc",
        }:
            return UNKNOWN
        if name in {"bytes", "bytearray", "chr", "str"}:
            return Value(
                "opaque",
                "str" if name in {"chr", "str"} else "bytes",
                any(a.decoded for a in args),
            )
        self.unknown_effect(state, node)
        return Value("unknown", ("call", id(node), self.steps))

    def is_python(self, value, state):
        data: Any = value.data
        if value.kind == "python":
            return state.windows or not any("pythonw" in str(part) for part in data.anchor)
        text = value.data if value.kind == "literal" and isinstance(value.data, str) else None
        if value.kind == "path" and data.parts:
            text = data.parts[-1]
        if text is None:
            return False
        basename = text.replace("\\", "/").rsplit("/", 1)[-1]
        return bool(
            re.fullmatch(r"python(?:w|\d+(?:\.\d+)*)?(?:\.exe)?", basename, re.IGNORECASE)
        ) and (state.windows or "pythonw" not in basename.lower())

    @staticmethod
    def json_compatible(value):
        if value.kind in {
            "command-stream",
            "command-process",
            "command-result",
            "handle",
            "function",
        }:
            return False
        if (value.kind == "literal" and isinstance(value.data, bytes)) or (
            value.kind == "opaque" and value.data == "bytes"
        ):
            return False
        if value.kind == "mapping":
            return all(_Interpreter.json_compatible(item) for item in value.data.values())
        if value.kind == "sequence":
            return all(_Interpreter.json_compatible(item) for item in value.data)
        return True

    def command_output(self, name, args, kwargs, state, node):
        if name not in {
            "os.popen",
            "subprocess.getoutput",
            "subprocess.check_output",
            "subprocess.run",
            "subprocess.Popen",
        }:
            return UNKNOWN
        if "executable" in kwargs:
            return UNKNOWN
        if name == "subprocess.Popen" and "capture_output" in kwargs:
            return UNKNOWN
        if (
            name == "subprocess.run"
            and self.truth(kwargs.get("capture_output", self.literal(False)), state) is True
            and any(key in kwargs for key in ("stdout", "stderr"))
        ):
            return UNKNOWN
        value = args[0] if args else kwargs.get("args", UNKNOWN)
        shell = self.truth(
            kwargs.get("shell", self.literal(name in {"os.popen", "subprocess.getoutput"})),
            state,
        )
        if shell is None or (value.kind == "sequence" and shell):
            return UNKNOWN
        if value.kind == "sequence":
            words = list(value.data)
        elif value.kind == "literal" and isinstance(value.data, str):
            if any(char in value.data for char in "\\$`%~*?[]&|<>^!\r\n"):
                return UNKNOWN
            try:
                words = [self.literal(word) for word in shlex.split(value.data)]
            except ValueError:
                return UNKNOWN
        else:
            return UNKNOWN
        if len(words) != 1 or words[0].kind != "literal" or not isinstance(words[0].data, str):
            return UNKNOWN
        command = words[0].data
        if command not in {"whoami", "hostname", "pwd"} or (command == "pwd" and state.windows):
            return UNKNOWN
        sources = frozenset({f"{name}:{command}@{node.lineno}"})
        text_output = (
            self.truth(
                kwargs.get("text", kwargs.get("universal_newlines", self.literal(False))),
                state,
            )
            is True
            or "encoding" in kwargs
        )
        if name == "os.popen":
            mode = args[1] if len(args) > 1 else kwargs.get("mode", self.literal("r"))
            return (
                Value("command-stream", "str", sources=sources)
                if mode == self.literal("r")
                else UNKNOWN
            )
        if name == "subprocess.getoutput":
            return Value("opaque", "str", sources=sources, host_output=True)
        if name == "subprocess.check_output":
            return (
                Value(
                    "opaque",
                    "str" if text_output else "bytes",
                    sources=sources,
                    host_output=True,
                )
                if "stdout" not in kwargs
                else UNKNOWN
            )
        captured = self.truth(
            kwargs.get("capture_output", self.literal(False)), state
        ) is True or kwargs.get("stdout") in (
            Value("symbol", "subprocess.PIPE"),
            self.literal(-1),
        )
        return Value(
            "command-process" if name == "subprocess.Popen" else "command-result",
            (captured, text_output),
            sources=sources,
        )

    def command(self, value, state):
        if value.kind == "sequence":
            return list(value.data), frozenset()
        assumptions = set()
        program_placeholder = False
        if value.kind == "format":
            chunks = []
            for part in value.data:
                if self.is_python(part, state):
                    chunks.append("__HYENA_PYTHON__")
                    program_placeholder = True
                    assumptions.add("formatted Python executable is a single shell token")
                elif part.kind == "literal" and isinstance(part.data, str):
                    chunks.append(part.data)
                else:
                    return None, frozenset()
            text = "".join(chunks)
        elif value.kind == "literal" and isinstance(value.data, str):
            text = value.data
        else:
            return None, frozenset()
        if (
            len(text) > MAX_TEXT
            or any(char in text for char in "\\$`%~*?[]")
            or (state.windows and "'" in text)
        ):
            return None, frozenset()
        try:
            tokens = shlex.split(text)
        except ValueError:
            return None, frozenset()
        values = [self.literal(token) for token in tokens]
        if program_placeholder and tokens and tokens[0] == "__HYENA_PYTHON__":
            values[0] = Value("python", PathValue(("python-executable",), resolved=True))
        return values, frozenset(assumptions)

    def process(self, args, kwargs, node, state, api):
        value = args[0] if args else kwargs.get("args", UNKNOWN)
        if "executable" in kwargs:
            return
        shell = self.truth(
            kwargs.get("shell", self.literal(api in {"os.system", "os.popen"})), state
        )
        if shell is None:
            return
        if api in {"os.system", "os.popen"} and value.kind == "sequence":
            state.raised = "TypeError"
            return
        if not state.windows and (
            (value.kind == "sequence" and shell) or (value.kind != "sequence" and not shell)
        ):
            return
        argv, assumptions = self.command(value, state)
        if not argv or not self.is_python(argv[0], state):
            return
        if state.windows and shell:
            comspec = state.environment.get("ComSpec", state.environment.get("COMSPEC"))
            if comspec is not None and (
                comspec.kind != "literal"
                or not isinstance(comspec.data, str)
                or ntpath.basename(comspec.data).lower() != "cmd.exe"
            ):
                return
            if any(
                arg.kind == "literal"
                and isinstance(arg.data, str)
                and any(c in arg.data for c in '&|<>^%!"\r\n')
                for arg in argv
            ):
                return
            if any(arg.kind != "literal" for arg in argv):
                assumptions |= {"Windows shell arguments contain no shell metacharacters"}
        argv = argv[1:]
        while (
            argv
            and argv[0].kind == "literal"
            and argv[0].data in {"-u", "-B", "-E", "-I", "-s", "-S", "-O", "-OO"}
        ):
            argv.pop(0)
        if not argv:
            return
        if (
            argv[0].kind == "literal"
            and isinstance(argv[0].data, str)
            and argv[0].data.startswith("-")
        ):
            return
        cwd = self.resolve(kwargs["cwd"], state) if "cwd" in kwargs else state.cwd
        if cwd is None:
            return
        path = self.resolve(argv[0], state, cwd)
        if path is None or not path.parts or not path.parts[-1].lower().endswith((".py", ".pyw")):
            return
        fact = state.files.get(path)
        if fact is None or not fact.decoded or not fact.flushed:
            return
        conditions = fact.conditions | state.conditions
        assumptions |= path.assumptions
        evidence = FileExecution(
            id(node),
            node.lineno,
            tuple(sorted(fact.lines)),
            tuple(sorted(fact.helpers | set(state.helpers))),
            tuple(sorted(conditions)),
            tuple(sorted(assumptions)),
            api,
        )
        previous = self.result.executions.get(id(node))
        if previous is None or len(evidence.path_assumptions) < len(previous.path_assumptions):
            self.result.executions[id(node)] = evidence

    def flush_handle(self, handle, state, *, close):
        path, _, generation, _ = handle.data
        if close:
            state.closed |= {generation}
        fact = state.files.get(path)
        if fact is not None:
            if fact.generation == generation:
                state.files[path] = replace(fact, flushed=True)
            else:
                state.files.pop(path, None)

    def assign(self, target, value, state):
        if isinstance(target, ast.Name):
            self.store(state, target.id, value)
        elif (
            isinstance(target, (ast.Tuple, ast.List))
            and value.kind == "sequence"
            and len(target.elts) == len(value.data)
        ):
            for node, item in zip(target.elts, value.data, strict=False):
                self.assign(node, item, state)
        elif isinstance(target, ast.Attribute):
            receiver = self.evaluate(target.value, state)
            if receiver.kind == "symbol":
                state.overrides[f"{receiver.data}.{target.attr}"] = value
            state.files.clear()
        elif isinstance(target, ast.Subscript):
            container, key = (
                self.evaluate(target.value, state),
                self.evaluate(target.slice, state),
            )
            if (
                container == Value("symbol", "os.environ")
                and key.kind == "literal"
                and isinstance(key.data, str)
            ):
                state.environment[key.data] = value
                state.env_version += 1
            state.files.clear()
        else:
            self.unknown_effect(state, target)

    def merge(self, states):
        state = states[0].clone()

        def shared(mappings):
            keys = set.intersection(*(set(mapping) for mapping in mappings))
            return {
                key: mappings[0][key]
                if all(mapping[key] == mappings[0][key] for mapping in mappings)
                else UNKNOWN
                for key in keys
            }

        state.globals = shared([s.globals for s in states])
        state.frames = [shared([s.frames[i] for s in states]) for i in range(len(state.frames))]
        keys = set.intersection(*(set(s.files) for s in states))
        state.files = {
            key: FileFact(
                all(s.files[key].decoded for s in states),
                frozenset().union(*(s.files[key].lines for s in states)),
                frozenset().union(*(s.files[key].helpers for s in states)),
                frozenset.intersection(*(s.files[key].conditions for s in states)),
                states[0].files[key].generation
                if all(s.files[key].generation == states[0].files[key].generation for s in states)
                else -1,
                all(s.files[key].flushed for s in states),
            )
            for key in keys
        }
        if any(s.cwd != state.cwd for s in states):
            state.files.clear()
            state.cwd = PathValue(("merged-cwd", self.steps), resolved=True)
        state.environment = shared([s.environment for s in states])
        state.overrides = shared([s.overrides for s in states])
        state.assumptions = shared([s.assumptions for s in states])
        state.guards = [guard for guard in state.guards if all(guard in s.guards for s in states)]
        state.conditions = frozenset.intersection(*(s.conditions for s in states))
        state.closed = frozenset().union(*(s.closed for s in states))
        return state

    def invoke(self, function, args, kwargs, node, state):
        if len(state.frames) >= MAX_CALL_DEPTH:
            raise _Limit
        parameters = function.node.args
        positional = [*parameters.posonlyargs, *parameters.args]
        values = {name: UNBOUND for name in bound_names(function.node)}
        names = [p.arg for p in positional]
        defaults = (
            dict(zip(names[len(names) - len(function.defaults) :], function.defaults, strict=False))
            if function.defaults
            else {}
        )
        valid = len(args) <= len(positional) or parameters.vararg is not None
        remaining = dict(kwargs)
        for index, parameter in enumerate(positional):
            if index < len(args):
                values[parameter.arg] = args[index]
                if parameter.arg in remaining:
                    valid = False
            elif parameter.arg in remaining and parameter not in parameters.posonlyargs:
                values[parameter.arg] = remaining.pop(parameter.arg)
            elif parameter.arg in defaults:
                values[parameter.arg] = defaults[parameter.arg]
            else:
                valid = False
        kw_defaults = dict(function.keyword_defaults)
        for parameter in parameters.kwonlyargs:
            if parameter.arg in remaining:
                values[parameter.arg] = remaining.pop(parameter.arg)
            elif parameter.arg in kw_defaults:
                values[parameter.arg] = kw_defaults[parameter.arg]
            else:
                valid = False
        if parameters.vararg:
            values[parameters.vararg.arg] = Value("sequence", tuple(args[len(positional) :]))
        if parameters.kwarg:
            values[parameters.kwarg.arg] = Value("mapping", remaining)
        elif remaining:
            valid = False
        if not valid:
            state.raised = "TypeError"
            return UNKNOWN
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in scope_nodes(function.node)):
            self.unknown_effect(state, node)
            return UNKNOWN
        called = state.clone()
        called.frames.append(values)
        called.helpers += (f"{function.node.name}@{node.lineno}",)
        outcomes = self.block(function.node.body, [Outcome(called)])
        returned = [outcome for outcome in outcomes if outcome.kind != "raise"]
        if not returned:
            state.raised = outcomes[0].state.raised if outcomes else "Exception"
            return UNKNOWN
        for outcome in returned:
            outcome.state.frames.pop()
            outcome.state.helpers = state.helpers
        merged = self.merge([outcome.state for outcome in returned])
        state.__dict__.update(merged.__dict__)
        values = [outcome.value if outcome.kind == "return" else NONE for outcome in returned]
        first = values[0]
        returned_value = (
            first
            if all(value == first for value in values)
            else Value(
                "opaque",
                None,
                all(value.decoded for value in values),
                frozenset().union(*(value.sources for value in values)),
                all(value.host_output for value in values),
                all(value.public_http for value in values),
            )
        )
        return (
            replace(
                returned_value,
                sources=returned_value.sources | {f"{function.node.name}@{node.lineno}"},
            )
            if returned_value.decoded or returned_value.host_output
            else returned_value
        )

    def block(self, body, outcomes):
        for node in body:
            updated = []
            for outcome in outcomes:
                if outcome.kind != "normal":
                    updated.append(outcome)
                else:
                    updated.extend(self.statement(node, outcome.state))
            outcomes = updated
            if len(outcomes) > MAX_STATES:
                raise _Limit
        return outcomes

    def statement(self, node, state):
        self.tick()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            valid = (
                isinstance(node, ast.FunctionDef) and not state.frames and not node.decorator_list
            )
            valid &= not any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in scope_nodes(node))
            defaults = tuple(self.evaluate(value, state) for value in node.args.defaults)
            keyword_defaults = tuple(
                (p.arg, self.evaluate(v, state))
                for p, v in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=False)
                if v is not None
            )
            if node.decorator_list:
                self.unknown_effect(state, node)
            self.store(
                state,
                node.name,
                Value("function", Function(node, defaults, keyword_defaults)) if valid else UNKNOWN,
            )
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                if item.name == "*":
                    self.unknown_effect(state, node)
                    state.globals = {key: UNKNOWN for key in state.globals}
                    continue
                name = item.asname or (
                    item.name if isinstance(node, ast.ImportFrom) else item.name.split(".")[0]
                )
                qualified = (
                    f"{node.module}.{item.name}"
                    if isinstance(node, ast.ImportFrom)
                    else item.name
                    if item.asname
                    else item.name.split(".")[0]
                )
                self.store(
                    state,
                    name,
                    self.literal(False)
                    if qualified == "typing.TYPE_CHECKING"
                    else Value("symbol", qualified),
                )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = self.evaluate(node.value, state)
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                self.assign(target, value, state)
        elif isinstance(node, ast.Expr):
            self.evaluate(node.value, state)
        elif isinstance(node, ast.If):
            test = self.evaluate(node.test, state)
            known = self.truth(test, state)
            results = []
            for selected, body in ((True, node.body), (False, node.orelse)):
                if known is not None and selected != known:
                    continue
                candidate = state.clone()
                if not self.refine(candidate, test, selected):
                    continue
                if known is None:
                    candidate.conditions |= {f"condition at line {node.lineno} is {selected}"}
                results.extend(self.block(body, [Outcome(candidate)]))
            return results
        elif isinstance(node, ast.With):
            handles = []
            for item in node.items:
                value = self.evaluate(item.context_expr, state)
                if value.kind != "handle":
                    self.unknown_effect(state, node)
                    for name in bound_names(node):
                        self.store(state, name, UNKNOWN)
                    return [Outcome(state)]
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value, state)
                handles.append(value)
            outcomes = self.block(node.body, [Outcome(state)])
            for outcome in outcomes:
                for handle in handles:
                    self.flush_handle(handle, outcome.state, close=True)
            return outcomes
        elif isinstance(node, (ast.Try, ast.TryStar)):
            outcomes = self.block(node.body, [Outcome(state.clone())])
            final = []
            for outcome in outcomes:
                if outcome.kind == "normal":
                    final.extend(self.block(node.orelse, [outcome]))
                elif outcome.kind == "raise":
                    handled = False
                    for handler in node.handlers:
                        catch = (
                            self.evaluate(handler.type, outcome.state)
                            if handler.type is not None
                            else None
                        )
                        matches = catch is None or (
                            catch.kind == "symbol"
                            and (
                                catch.data == outcome.state.raised
                                or catch.data == "BaseException"
                                or (
                                    catch.data == "Exception"
                                    and outcome.state.raised
                                    not in {"SystemExit", "KeyboardInterrupt", "<unknown>"}
                                )
                            )
                        )
                        if matches:
                            outcome.state.raised = None
                            if handler.name:
                                self.store(outcome.state, handler.name, UNKNOWN)
                            final.extend(self.block(handler.body, [Outcome(outcome.state)]))
                            handled = True
                            break
                    if not handled:
                        final.append(outcome)
                else:
                    final.append(outcome)
            results = []
            for original in final:
                saved_raise = original.state.raised
                original.state.raised = None
                cleanup = self.block(node.finalbody, [Outcome(original.state)])
                for outcome in cleanup:
                    if outcome.kind == "normal":
                        outcome.kind, outcome.value = original.kind, original.value
                        outcome.state.raised = saved_raise
                    results.append(outcome)
            return results
        elif isinstance(node, ast.Return):
            value = self.evaluate(node.value, state) if node.value is not None else NONE
            return [Outcome(state, "raise" if state.raised else "return", value)]
        elif isinstance(node, ast.Raise):
            if isinstance(node.exc, ast.Call):
                value = self.evaluate(node.exc.func, state)
                state.raised = value.data if value.kind == "symbol" else "<unknown>"
            else:
                state.raised = "<unknown>"
        elif isinstance(node, ast.Assert):
            if self.truth(self.evaluate(node.test, state), state) is False:
                state.raised = "AssertionError"
        elif not isinstance(node, ast.Pass):
            # Unknown control/effects cannot preserve a pending file chain.
            self.unknown_effect(state, node)
            for name in bound_names(ast.Module(body=[node], type_ignores=[])):
                self.store(state, name, UNKNOWN)
        return [Outcome(state, "raise" if state.raised else "normal")]


def analyze_file_effects(
    tree: ast.Module, transforms: frozenset[str], *, script: bool = True
) -> Analysis:
    interpreter = _Interpreter(transforms, script)
    for windows in (False, True):
        for conditional in (False, True):
            state = State(
                windows,
                conditional,
                PathValue(("initial-cwd", windows), resolved=True),
                conditions=frozenset(
                    {"filesystem semantics: Windows" if windows else "filesystem semantics: POSIX"}
                ),
            )
            try:
                interpreter.block(tree.body, [Outcome(state)])
            except _Limit:
                interpreter.result.limited = True
                return interpreter.result
    return interpreter.result
