"""Runtime facts: **when the code runs**, and loads or file-content execution that could not be traced.

Knowing only that a file is reachable from the entry does not tell whether the code in it runs right at import or only when someone
calls an exported function. Here we separate that within a single file. The package code is not executed.

All of these are observations. They are not used for the verdict, and the two new observations are not sent out in the bundle either.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Any

from hyena_sast import npm_jsast as js


class ExecAt(StrEnum):
    """Does the code at that site run when the file is loaded (require, import, direct execution)?"""

    # Top level, an immediately invoked function, or a function of this file called from the
    # top level: it runs as soon as it is loaded
    LOAD = "load"
    # Inside a function passed to some call at load time: it runs when that call invokes it
    # (callback, event handler, module wrapper)
    DEFERRED = "deferred"
    # Inside a function that is not seen being called within this file: an exported function,
    # a method
    CALL = "call"
    # Could not be parsed, or exceeded the limit
    UNKNOWN = "unknown"


_RANK = {ExecAt.CALL: 0, ExecAt.DEFERRED: 1, ExecAt.LOAD: 2}
_FUNCTION_TYPES = js._NESTED_FUNCTION_TYPES
# If a function value reaches an argument position of a call through these nodes, it is a "passed
# function".
_ARGUMENT_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "array",
        "object",
        "pair",
        "spread_element",
        "sequence_expression",
        "ternary_expression",
        "binary_expression",
        "await_expression",
    }
)
_CALLEE_WRAPPERS = frozenset({"parenthesized_expression", "unary_expression"})
_MAX_ROUNDS = 32

Key = tuple[int, int]


def _key(node) -> Key:
    return (node.start_byte, node.end_byte)


def _same(a, b) -> bool:
    return a is not None and b is not None and _key(a) == _key(b) and a.type == b.type


def _bound_name(function) -> str | None:
    """The name this function value is bound to: a declaration name, `const f = …`, `f = …`."""

    if function.type in ("function_declaration", "generator_function_declaration"):
        name = function.child_by_field_name("name")
        return js._text(name) if name is not None else None
    parent = function.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator" and _same(
        parent.child_by_field_name("value"), function
    ):
        name = parent.child_by_field_name("name")
        return js._text(name) if name is not None and name.type == "identifier" else None
    if parent.type == "assignment_expression" and _same(
        parent.child_by_field_name("right"), function
    ):
        left = parent.child_by_field_name("left")
        return js._text(left) if left is not None and left.type == "identifier" else None
    return None


def _class_name(method) -> str | None:
    """Name of the class the constructor method belongs to. `new Name()` calls that constructor."""

    name = method.child_by_field_name("name")
    if name is None or js._text(name) != "constructor":
        return None
    body = method.parent
    owner = body.parent if body is not None and body.type == "class_body" else None
    if owner is None:
        return None
    declared = owner.child_by_field_name("name")
    if declared is not None:
        return js._text(declared)
    return _bound_name(owner)


def _own_invocation(function) -> str | None:
    """Where the function value sits. `direct` (called right there), `callback` (passed to a call), or None."""

    cur = function
    parent = cur.parent
    while parent is not None and parent.type in _CALLEE_WRAPPERS:
        cur, parent = parent, parent.parent
    if parent is None:
        return None
    if parent.type == "call_expression" and _same(parent.child_by_field_name("function"), cur):
        return "direct"
    if parent.type == "member_expression" and _same(parent.child_by_field_name("object"), cur):
        prop = parent.child_by_field_name("property")
        call = parent.parent
        if (
            prop is not None
            and js._text(prop) in ("call", "apply")
            and call is not None
            and call.type == "call_expression"
            and _same(call.child_by_field_name("function"), parent)
        ):
            return "direct"
    cur, parent = function, function.parent
    while parent is not None and parent.type in _ARGUMENT_WRAPPERS:
        cur, parent = parent, parent.parent
    if parent is not None and parent.type == "arguments":
        return "callback"
    return None


@lru_cache(maxsize=2)
def _execution_index(source: str) -> dict[Key, ExecAt] | None:
    """Run time of each function in the file. Stored as byte ranges, not nodes (still correct after re-parsing)."""

    tree = js._tree(source)
    if tree is None:
        return None
    enclosing: dict[Key, Key | None] = {}
    invocations: dict[Key, list[tuple[Key | None, str]]] = {}
    named: dict[str, list[Key]] = {}
    calls: dict[str, list[Key | None]] = {}
    references: dict[str, list[Key | None]] = {}

    stack: list[tuple[Any, Key | None]] = [(tree.root_node, None)]
    seen = 0
    while stack:
        node, inside = stack.pop()
        seen += 1
        if seen > js._MAX_NODES:
            return None
        if seen % 4096 == 0:
            js._check_flow_deadline()
        kind = node.type
        if kind in _FUNCTION_TYPES:
            key = _key(node)
            enclosing[key] = inside
            invocations.setdefault(key, [])
            placed = _own_invocation(node)
            if placed is not None:
                invocations[key].append((inside, placed))
            name = _bound_name(node)
            if name is None and kind == "method_definition":
                name = _class_name(node)
            if name:
                named.setdefault(name, []).append(key)
            inside = key
        elif kind in ("call_expression", "new_expression"):
            callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if callee is not None:
                if callee.type == "identifier":
                    calls.setdefault(js._text(callee), []).append(inside)
                elif callee.type == "member_expression":
                    target = callee.child_by_field_name("object")
                    prop = callee.child_by_field_name("property")
                    if (
                        target is not None
                        and target.type == "identifier"
                        and prop is not None
                        and js._text(prop) in ("call", "apply")
                    ):
                        calls.setdefault(js._text(target), []).append(inside)
            arguments = node.child_by_field_name("arguments")
            if arguments is not None:
                for argument in arguments.named_children:
                    if argument.type == "identifier":
                        references.setdefault(js._text(argument), []).append(inside)
        stack.extend((child, inside) for child in node.children)

    # Functions that are called by name. Scopes are not separated: if a call with the same
    # name exists anywhere, it counts as called
    # (this errs toward moving the run time earlier).
    for name, keys in named.items():
        for key in keys:
            invocations[key].extend((site, "direct") for site in calls.get(name, ()))
            invocations[key].extend((site, "callback") for site in references.get(name, ()))

    status: dict[Key, ExecAt] = dict.fromkeys(enclosing, ExecAt.CALL)
    for _ in range(_MAX_ROUNDS):
        changed = False
        for key, sites in invocations.items():
            best = status[key]
            for site, how in sites:
                if site == key:
                    continue
                reached = ExecAt.LOAD if site is None else status.get(site, ExecAt.CALL)
                if how == "callback" and reached is ExecAt.LOAD:
                    reached = ExecAt.DEFERRED
                if _RANK[reached] > _RANK[best]:
                    best = reached
            if best is not status[key]:
                status[key] = best
                changed = True
        if not changed:
            break
    return status


def execution_time(source: str, offset: int) -> ExecAt:
    """When does the code at character `offset` run?"""

    index = _execution_index(source)
    tree = js._tree(source)
    if index is None or tree is None:
        return ExecAt.UNKNOWN
    position = js.char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(position, position)
    found: ExecAt | None = None
    while node is not None:
        if node.type == "ERROR":
            return ExecAt.UNKNOWN
        if found is None and node.type in _FUNCTION_TYPES:
            found = index.get(_key(node), ExecAt.UNKNOWN)
        node = node.parent
    return found if found is not None else ExecAt.LOAD


# ── Observations not yet emitted ────────────────────────────────────────────────────────────────

DYNAMIC_MODULE_LOAD = "dynamic-module-load"
EXECUTES_FILE_CONTENT = "executes-file-content"
DESCRIPTIONS = {
    DYNAMIC_MODULE_LOAD: "Loads a module by a computed value, not a name written in the code. Could not follow which file runs",
    EXECUTES_FILE_CONTENT: "Content read from a file is executed as code",
}
_MAX_PER_FLAG = 5

# The argument does not start with a quote, or it is a template string that interpolates values.
_DYNAMIC_LOAD_TEXT = re.compile(r"""\b(?:require|import)\s*\(\s*(?:[^\s"'`)]|`[^`]*\$\{)""")
_FILE_READ_TEXT = re.compile(r"\breadFile(?:Sync)?\s*\(")
_FILE_READ_CALLS = frozenset({"readfilesync", "readfile"})
# Only sites that run the content that was read **as code** are checked. Passing it to a child
# process is a different act.
_CODE_SINKS = frozenset({"eval", "function", "new function", "new vm.script"})


@dataclass(frozen=True, slots=True)
class RuntimeFact:
    flag_id: str
    offset: int
    facts: dict[str, object]


def _is_literal_specifier(node) -> bool:
    if node.type == "string":
        return True
    return node.type == "template_string" and not any(
        child.type == "template_substitution" for child in node.named_children
    )


def _specifier_shape(node) -> str:
    node = js._unwrap(node)
    if node is None:
        return "other"
    if node.type == "identifier":
        return "identifier"
    if node.type in ("binary_expression", "template_string"):
        return "concatenation"
    if node.type == "call_expression":
        return "call"
    return "other"


def dynamic_module_loads(source: str) -> list[RuntimeFact]:
    """Sites where the argument of `require(…)` or `import(…)` is not a literal."""

    if len(source) > js._MAX_PARSE_BYTES or not _DYNAMIC_LOAD_TEXT.search(source):
        return []
    tree = js._tree(source)
    if tree is None:
        return []
    found: list[RuntimeFact] = []
    stack, seen = [tree.root_node], 0
    while stack and seen < js._MAX_NODES and len(found) < _MAX_PER_FLAG:
        node = stack.pop()
        seen += 1
        if seen % 4096 == 0:
            js._check_flow_deadline()
        if node.type in ("comment", "string", "template_string"):
            continue
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            loader = None
            if callee is not None and callee.type == "import":
                loader = "import"
            elif (
                callee is not None and callee.type == "identifier" and js._text(callee) == "require"
            ):
                loader = "require"
            if loader and arguments is not None and arguments.named_children:
                specifier = arguments.named_children[0]
                if not _is_literal_specifier(specifier):
                    found.append(
                        RuntimeFact(
                            DYNAMIC_MODULE_LOAD,
                            js.byte_to_char(source, node.start_byte),
                            {"loader": loader, "specifier": _specifier_shape(specifier)},
                        )
                    )
        stack.extend(reversed(node.children))
    return found


def _reads_file(node, skip=None) -> bool:
    """Is the value of this subtree content read from a file? Bodies of inner functions are not examined."""

    stack, seen = [node], 0
    while stack and seen < 5000:
        cur = stack.pop()
        seen += 1
        if cur.type in _FUNCTION_TYPES or (skip is not None and skip(cur)):
            continue
        if cur.type == "call_expression":
            callee = cur.child_by_field_name("function")
            arguments = cur.child_by_field_name("arguments")
            name = js._text(callee).rsplit(".", 1)[-1].strip().lower() if callee is not None else ""
            if name in _FILE_READ_CALLS:
                # The return value of `readFile(path, cb)`, which takes a
                # callback, is not the content.
                takes_callback = arguments is not None and any(
                    child.type in _FUNCTION_TYPES for child in arguments.named_children
                )
                if name == "readfilesync" or not takes_callback:
                    return True
        stack.extend(cur.children)
    return False


def _code_sink(node, source: str) -> str | None:
    sink = js._exec_sink(node, js._module_instance_names(source), js._api_bindings(source))
    if sink is None:
        return None
    lowered = sink.lower()
    if lowered in _CODE_SINKS:
        return sink
    method = lowered.rsplit(".", 1)[-1]
    if method in js._VM_RUN_METHODS or method == "_compile":
        return sink
    return None


def file_content_executions(source: str) -> list[RuntimeFact]:
    """Sites where a value read from a file reaches an argument of `eval`, `Function`, `vm` or module compilation."""

    if len(source) > js._MAX_PARSE_BYTES:
        return []
    if not (_FILE_READ_TEXT.search(source) and js._EXEC_SINK_TEXT.search(source)):
        return []
    js._check_flow_deadline()
    tree = js._tree(source)
    if tree is None:
        return []
    index = js._FlowIndex(tree, _reads_file, callback_sources=False, descend_functions=False)
    found: list[RuntimeFact] = []
    for position, node in enumerate(index.calls):
        if len(found) >= _MAX_PER_FLAG:
            break
        if position % 512 == 0:
            js._check_flow_deadline()
        if index.local_function(node) is not None:
            continue
        sink = _code_sink(node, source)
        if sink is None:
            continue
        arguments = node.child_by_field_name("arguments")
        if arguments is None or not arguments.named_children:
            continue
        # For `Function(a, b, body)`, the last argument is the body.
        last = sink.lower() in ("function", "new function")
        code = arguments.named_children[-1] if last else arguments.named_children[0]
        if index.carries(code):
            found.append(
                RuntimeFact(
                    EXECUTES_FILE_CONTENT,
                    js.byte_to_char(source, node.start_byte),
                    {"sink": sink},
                )
            )
    return found


def runtime_facts(source: str) -> list[RuntimeFact]:
    return [*dynamic_module_loads(source), *file_content_executions(source)]
