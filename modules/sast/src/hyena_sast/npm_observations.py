"""Bounded AST observations for destinations, browser data and module writes.

These are evidence for consumers, not new automatic verdict gates. Package code
is parsed only; even integer-byte strings are decoded without evaluating JS.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from hyena_sast import npm_jsast as js
from hyena_sast import npm_runtime

_CANDIDATES = re.compile(
    r"fetch|axios|['\"](?:node:)?https?['\"]|\bhttps?\s*\.|node-fetch|\bgot\b|undici|document|serialize|sendBeacon|"
    r"XMLHttpRequest|\bImage\b|writeFile|appendFile|Buffer|bytenode|"
    r"createDecipher|createWriteStream|\bnpm\b"
)
_NETWORK = frozenset(
    {
        "global.fetch",
        "global.window.fetch",
        "node-fetch",
        "undici.fetch",
        "undici.request",
        "axios",
        "axios.request",
        "axios.get",
        "axios.post",
        "axios.put",
        "axios.patch",
        "axios.delete",
        "axios.head",
        "http.request",
        "http.get",
        "https.request",
        "https.get",
        "got",
        "got.get",
        "got.post",
        "got.put",
        "got.patch",
        "got.delete",
        "global.navigator.sendBeacon",
        "global.window.navigator.sendBeacon",
    }
)
_AJAX = frozenset({"global.$.ajax", "global.jQuery.ajax", "jquery.ajax"})
_WRITES = frozenset(
    {
        "fs.writeFileSync",
        "fs.writeFile",
        "fs.appendFileSync",
        "fs.appendFile",
        "fs.promises.writeFile",
        "fs.promises.appendFile",
        "fs/promises.writeFile",
        "fs/promises.appendFile",
    }
)
OBSERVATION_DESCRIPTIONS = {
    "network-call-dynamic-destination": "Network API call with an unresolved destination",
    "network-call-relative-destination": "Network API call with a relative destination",
    "outbound-http-request": "Network API call with an absolute destination",
    "reads-document-cookie": "Browser cookie value is read",
    "browser-form-access": "Browser form or input values are read",
    "browser-form-exfil": "Browser cookie/form data flows to an absolute network destination",
    "self-modifying-module": "File write targets the current module",
    "writes-other-package-file": "File write targets a resolved dependency module",
    "byte-array-string-assembly": "Integer byte array is converted to a string",
    "runtime-silent-package-install": (
        "Code outside install hooks runs a quiet npm install (--no-save / --silent / --loglevel silent)"
    ),
    "remote-fetch-to-hidden-file": (
        "A request to an address written in the code, made while the module loads, "
        "is written to a hidden path under the package, temp or home directory"
    ),
    "hardcoded-key-decrypt-to-file": (
        "Data decrypted with a key derived from a literal is written to a file and a file is deleted"
    ),
    "request-credential-fields-to-network": (
        "Request-body credential fields (password, username, email, ...) are sent to an "
        "address written in the code"
    ),
}


@dataclass(frozen=True, slots=True)
class Observation:
    flag_id: str
    offset: int
    destination: str | None = None
    url: str | None = None
    flow: js.Flow | None = None
    facts: dict[str, object] | None = None
    sink: str | None = None


def may_observe(source: str) -> bool:
    return len(source) <= js._MAX_PARSE_BYTES and bool(_CANDIDATES.search(source))


def _live_nodes(tree):
    pending, count = [tree.root_node], 0
    while pending and count < js._MAX_NODES:
        node = pending.pop()
        count += 1
        if count % 512 == 0:
            js._check_flow_deadline()
        yield node
        pending.extend(reversed(js._live_children(node)))


def bytecode_references(source: str) -> list[str]:
    """The `.jsc` path of `require(<path>)` or `bytenode.runBytecodeFile(<path>)`: a path relative to this file.

    A literal `require('./x.jsc')` is already seen by the resolver's regex. Here we resolve paths held in a variable or
    built with `path.join(__dirname, …)`. If the computation cannot be fully resolved, it is dropped.
    """
    if ".jsc" not in source:
        return []
    tree = js._tree(source)
    bindings = js._api_bindings(source)
    if tree is None:
        return []
    found: list[str] = []
    for node in _live_nodes(tree):
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None or args is None or not args.named_children:
            continue
        name = bindings.resolve(fn) or ""
        if (
            js._text(fn) != "require"
            and name != "global.require"
            and not name.endswith(".runBytecodeFile")
        ):
            continue
        relative = _file_relative_path(args.named_children[0], bindings, 0)
        if relative is not None and relative.endswith(".jsc"):
            found.append(relative)
    return list(dict.fromkeys(found))[:16]


# Calls that take node as the first argument and launch the script in the second-argument array,
# and calls that take the script as the first argument.
_NODE_LAUNCHERS = frozenset(
    {
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "execa",
        "execa.execa",
        "execa.sync",
        "execa.execaSync",
    }
)
_SCRIPT_LAUNCHERS = frozenset({"child_process.fork", "execa.node", "execa.execaNode"})
# node, nodejs and bun run the script path given as the first argument as is. `bun run` and deno
# are excluded because the subcommand comes first.
_NODE_BINARIES = frozenset({"node", "nodejs", "bun"})
_NODE_EXPRESSIONS = frozenset({"process.execPath", "process.argv[0]", "process.argv0"})
_NODE_EVAL_FLAGS = frozenset({"-e", "--eval", "-p", "--print"})
_WORKER_CLASSES = frozenset({"worker_threads.Worker"})
SPAWN_HINT = re.compile(r"\b(?:spawn|spawnSync|fork|execa\w*|execFile\w*|Worker)\b")


def spawned_node_scripts(source: str) -> list[tuple[str, bool]]:
    """The path of this package's script launched as a child node process: `(path, whether it is relative to this file's directory)`.

    If the first argument of `spawn`, `spawnSync`, `execFile` or `execa` is `node`, `process.execPath` or `process.argv[0]`,
    the first non-option element of the second-argument array is the script. For `fork`, `execaNode` and
    `new Worker` (`worker_threads`) the first argument is the script. A worker given code with `eval: true` is not a script.
    A path literal is relative to the working directory (the package root); `path.join(__dirname, <literal>…)` is relative to this
    file's directory. `new URL(<literal>, import.meta.url)` is also relative to this file's directory. Inline `-e` code and
    paths that cannot be fully resolved are dropped.
    """
    if not SPAWN_HINT.search(source):
        return []
    tree = js._tree(source)
    if tree is None:
        return []
    bindings = js._api_bindings(source)
    found: list[tuple[str, bool]] = []
    for node in _live_nodes(tree):
        if node.type == "new_expression":
            worker = _worker_script(node, bindings)
            if worker is not None:
                found.append(worker)
            continue
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None or args is None or not args.named_children:
            continue
        name = bindings.resolve(fn) or ""
        script = None
        if name in _SCRIPT_LAUNCHERS:
            script = args.named_children[0]
        elif name in _NODE_LAUNCHERS and len(args.named_children) >= 2:
            if not _is_node_binary(args.named_children[0], bindings):
                continue
            script = _first_script_argument(_unwrapped(args.named_children[1]), bindings)
        if script is None:
            continue
        resolved = _script_path(script, bindings, 0)
        if resolved is not None:
            found.append(resolved)
    return list(dict.fromkeys(found))[:16]


def _worker_script(node, bindings: js._ApiBindings) -> tuple[str, bool] | None:
    """The script launched by `new Worker(<path>)`. With the option `eval: true` the first argument is code, so it is dropped."""
    if bindings.resolve(node.child_by_field_name("constructor")) not in _WORKER_CLASSES:
        return None
    args = node.child_by_field_name("arguments")
    parts = list(args.named_children) if args is not None else []
    if not parts:
        return None
    if len(parts) > 1 and _evaluates_code(parts[1], bindings):
        return None
    script = _unwrapped(parts[0])
    if script is not None and script.type == "new_expression":
        return _module_url_path(script, bindings)
    return _script_path(script, bindings, 0)


def _evaluates_code(node, bindings: js._ApiBindings) -> bool:
    node = _unwrapped(node)
    if node is None or node.type != "object":
        # If the option is unknown it may be code, so it is not joined.
        return node is not None
    for pair in node.named_children:
        if pair.type != "pair":
            continue
        key = pair.child_by_field_name("key")
        if key is not None and js._text(key).strip("'\"") == "eval":
            return js._text(pair.child_by_field_name("value")) != "false"
    return False


def _module_url_path(node, bindings: js._ApiBindings) -> tuple[str, bool] | None:
    """`new URL(<relative path literal>, import.meta.url)`: a path relative to this file's directory."""
    if bindings.resolve(node.child_by_field_name("constructor")) != "global.URL":
        return None
    args = node.child_by_field_name("arguments")
    parts = list(args.named_children) if args is not None else []
    if len(parts) != 2 or re.sub(r"\s+", "", js._text(parts[1])) != "import.meta.url":
        return None
    literal = bindings.literal(parts[0])
    if literal is None or not literal.startswith("."):
        return None
    joined = posixpath.normpath(literal)
    return (joined, True) if joined != "." else None


def _is_node_binary(node, bindings: js._ApiBindings) -> bool:
    node = _unwrapped(node)
    if node is None:
        return False
    literal = bindings.literal(node)
    if literal is not None:
        return literal in _NODE_BINARIES
    return re.sub(r"\s+", "", js._text(node)) in _NODE_EXPRESSIONS


def _first_script_argument(node, bindings: js._ApiBindings):
    if node is None or node.type != "array":
        return None
    for element in node.named_children:
        literal = bindings.literal(element)
        if literal is not None and literal.startswith("-"):
            if literal in _NODE_EVAL_FLAGS:
                return None
            continue
        return element
    return None


def _script_path(node, bindings: js._ApiBindings, depth: int) -> tuple[str, bool] | None:
    node = _unwrapped(node)
    if node is None or depth > 12:
        return None
    literal = bindings.literal(node)
    if literal is not None:
        if not literal or literal.startswith("/") or "\x00" in literal:
            return None
        joined = posixpath.normpath(literal.replace("\\", "/"))
        return (joined, False) if joined not in (".", "..") else None
    if node.type == "identifier":
        value = bindings.value(node)
        return None if isinstance(value, tuple) else _script_path(value, bindings, depth + 1)
    if node.type == "call_expression" and (
        callee := bindings.resolve(node.child_by_field_name("function"))
    ) in {"path.join", "path.resolve"}:
        args = node.child_by_field_name("arguments")
        parts = list(args.named_children) if args is not None else []
        if not parts or js._text(parts[0]) != "__dirname":
            return None
        rest = [bindings.literal(part) for part in parts[1:]]
        if not rest or any(part is None for part in rest):
            return None
        # `path.resolve` discards the earlier parts when a later part is an absolute path.
        # `path.join` joins them.
        if callee == "path.resolve" and any(part.startswith("/") for part in rest if part):
            return None
        joined = posixpath.normpath("/".join(part for part in rest if part))
        return (joined, True) if joined != "." else None
    return None


def _file_relative_path(node, bindings: js._ApiBindings, depth: int) -> str | None:
    node = _unwrapped(node)
    if node is None or depth > 12:
        return None
    literal = bindings.literal(node)
    if literal is not None:
        return literal if literal.startswith(".") else None
    if node.type == "identifier":
        value = bindings.value(node)
        return None if isinstance(value, tuple) else _file_relative_path(value, bindings, depth + 1)
    if node.type == "call_expression" and bindings.resolve(
        node.child_by_field_name("function")
    ) in {"path.join", "path.resolve"}:
        args = node.child_by_field_name("arguments")
        parts = list(args.named_children) if args is not None else []
        if not parts or js._text(parts[0]) != "__dirname":
            return None
        rest = [bindings.literal(part) for part in parts[1:]]
        if not rest or any(part is None for part in rest):
            return None
        joined = posixpath.normpath(posixpath.join(*[part for part in rest if part is not None]))
        return joined if joined.startswith("..") else f"./{joined}"
    return None


def loads_bytenode(source: str) -> bool:
    if "bytenode" not in source:
        return False
    tree = js._tree(source)
    bindings = js._api_bindings(source)
    # An ES module loads it with `import bytenode from 'bytenode'`, so there is no call.
    if any(
        origin == "bytenode" or origin.startswith("bytenode.")
        for origin in bindings.imports.values()
    ):
        return True
    return tree is not None and any(
        node.type == "call_expression" and bindings.resolve(node) == "bytenode"
        for node in _live_nodes(tree)
    )


def _object_member(node, key: str):
    if node is None or node.type != "object":
        return None
    for pair in node.named_children:
        field = pair.child_by_field_name("key")
        if field is not None and js._text(field).strip("'\"") == key:
            return pair.child_by_field_name("value")
    return None


def _destination(node, bindings: js._ApiBindings, depth: int = 0) -> tuple[str, str | None]:
    if node is None or depth > 12:
        return "dynamic", None
    literal = bindings.literal(node)
    if literal is None and node.type == "identifier":
        value = bindings.value(node)
        if value is not None and not isinstance(value, tuple):
            return _destination(value, bindings, depth + 1)
    if literal is None and node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is not None and js._text(op) == "+":
            # Only a complete literal authority is enough. A dynamic hostname
            # after "https://" remains unresolved.
            kind, prefix = _destination(node.child_by_field_name("left"), bindings, depth + 1)
            if kind == "absolute" and prefix and re.match(r"https?://[^/?#]+[/?#]", prefix):
                return kind, prefix
    if literal is None and node.type == "template_string":
        raw = js._text(node)[1:-1]
        prefix = raw.split("${", 1)[0]
        if re.match(r"https?://[^/?#]+[/?#]", prefix, re.IGNORECASE):
            return "absolute", prefix
    if literal is None and node.type == "object":
        for key in ("url", "hostname", "host"):
            value = _object_member(node, key)
            if value is None:
                continue
            if key == "url":
                return _destination(value, bindings, depth + 1)
            host = bindings.literal(value)
            return ("absolute", f"https://{host}/") if host else ("dynamic", None)
    if literal is None:
        return "dynamic", None
    if re.match(r"^https?://[^/?#\s]+", literal, re.IGNORECASE):
        return "absolute", literal
    if literal.startswith("//"):
        return "absolute", "https:" + literal
    return "relative", None


def _dom_value(node, bindings: js._ApiBindings, depth: int = 0) -> bool:
    if node is None or depth >= 12:
        return False
    origin = bindings.resolve(node)
    if origin == "dom.element" or origin == "global.document.forms":
        return True
    if node.type in {"member_expression", "subscript_expression"}:
        return _dom_value(node.child_by_field_name("object"), bindings, depth + 1)
    if node.type == "identifier":
        value = bindings.value(node)
        return (
            value is not None
            and not isinstance(value, tuple)
            and _dom_value(value, bindings, depth + 1)
        )
    return False


def _browser_read(node, bindings: js._ApiBindings) -> bool:
    origin = bindings.resolve(node)
    parent = node.parent
    if parent is not None and parent.type in {
        "assignment_expression",
        "augmented_assignment_expression",
    }:
        left = parent.child_by_field_name("left")
        if left is not None and left.id == node.id:
            return False
    if origin == "global.document.cookie":
        return True
    if node.type in {"member_expression", "subscript_expression"}:
        _, prop = js._member_parts(node)
        if prop in {"value", "innerHTML", "outerHTML", "textContent"} and _dom_value(
            node.child_by_field_name("object"), bindings
        ):
            return True
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        return bindings.resolve(fn) in {
            "jquery.selection.serialize",
            "jquery.selection.serializeArray",
        }
    return False


def _has_browser_read(node, bindings: js._ApiBindings) -> bool:
    pending, count = [node], 0
    while pending and count < 5000:
        current = pending.pop()
        count += 1
        if current.type in js._NESTED_FUNCTION_TYPES:
            continue
        if _browser_read(current, bindings):
            return True
        pending.extend(js._live_children(current))
    return False


# Functions that join paths: if one argument is a path of another package, the result is inside it
# too.
_PATH_CALLS = frozenset({"path.join", "path.resolve", "path.dirname", "path.normalize"})
# `node_modules/<name>`: if the name starts with `.` (`.cache`, `.bin`), it is a tool's working
# folder.
_NODE_MODULES_PACKAGE = re.compile(r"(?:^|/)node_modules/+(?![./*])[^/]")
# A method that picks one from a candidate array.
_PICK_METHODS = frozenset({"find", "at", "filter", "pop", "shift"})


def _unwrapped(node):
    while node is not None and node.type in ("parenthesized_expression", "await_expression"):
        children = node.named_children
        node = children[0] if children else None
    return node


def _path_text(node, bindings: js._ApiBindings, depth: int, expand: bool = False) -> str | None:
    """Expands a path expression into text. Unknown pieces become `*`; if the name slot is `*`, no package is asserted.

    With `expand`, it expands further to hide the root of the path: `__dirname` and `__filename` become `<self>`, and a variable whose value is an expression becomes that expression.
    """

    node = _unwrapped(node)
    if node is None or depth > 12:
        return None
    if expand and node.type == "identifier":
        if js._text(node) in ("__dirname", "__filename"):
            return "<self>"
        value = bindings.value(node)
        if value is not None and not isinstance(value, tuple):
            return _path_text(value, bindings, depth + 1, expand)
    literal = bindings.literal(node)
    if literal is not None:
        return literal
    if node.type == "template_string":
        parts = []
        for child in node.children:
            if child.type == "template_substitution":
                inner = child.named_children[0] if expand and child.named_children else None
                parts.append(
                    (_path_text(inner, bindings, depth + 1, expand) if inner is not None else None)
                    or "*"
                )
            elif child.type == "string_fragment":
                parts.append(js._text(child))
        return "".join(parts)
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or js._text(operator) != "+":
            return None
        left = _path_text(node.child_by_field_name("left"), bindings, depth + 1, expand)
        right = _path_text(node.child_by_field_name("right"), bindings, depth + 1, expand)
        return (left or "*") + (right or "*")
    if node.type == "call_expression":
        if bindings.resolve(node.child_by_field_name("function")) in _PATH_CALLS:
            args = node.child_by_field_name("arguments")
            if args is not None:
                return "/".join(
                    _path_text(arg, bindings, depth + 1, expand) or "*"
                    for arg in args.named_children
                )
    return None


def _local_function(callee, bindings: js._ApiBindings):
    """If the `f` in `f()` is a function defined once in this file, that node."""

    if callee is None or callee.type != "identifier":
        return None
    value = bindings.value(callee)
    if (
        value is not None
        and not isinstance(value, tuple)
        and value.type in js._FUNCTION_VALUE_TYPES
    ):
        return value
    name = js._text(callee)
    found = [
        node
        for node in bindings.nodes
        if node.type == "function_declaration"
        and (ident := node.child_by_field_name("name")) is not None
        and js._text(ident) == name
    ]
    return found[0] if len(found) == 1 else None


def _returned_values(function) -> list:
    body = function.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    values, pending = [], list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in js._FUNCTION_VALUE_TYPES or node.type == "function_declaration":
            continue
        if node.type == "return_statement":
            values.extend(node.named_children[:1])
            continue
        pending.extend(node.named_children)
    return values


def _loop_source(node):
    """If `p` is inside `for (const p of xs)`, then `xs`."""

    name, current = js._text(node), node.parent
    while current is not None:
        if current.type == "for_in_statement":
            left = current.child_by_field_name("left")
            right = current.child_by_field_name("right")
            operator = current.child_by_field_name("operator")
            if (
                left is not None
                and js._text(left) == name
                and right is not None
                and (operator is None or js._text(operator) == "of")
            ):
                return right
        current = current.parent
    return None


def _array_holds_other_package(node, bindings: js._ApiBindings, depth: int) -> bool:
    node = _unwrapped(node)
    if node is not None and node.type == "identifier":
        value = bindings.value(node)
        node = None if isinstance(value, tuple) else value
    return (
        node is not None
        and node.type == "array"
        and any(_other_package_path(item, bindings, depth + 1) for item in node.named_children)
    )


def _other_package_path(node, bindings: js._ApiBindings, depth: int = 0) -> bool:
    """Is this expression a path inside another installed package?

    `require.resolve('<name>')`, a path joined onto its result, a path that writes `node_modules/<name>`,
    functions in this file that return such values, and values picked from a candidate array of such paths.
    """

    node = _unwrapped(node)
    if node is None or depth > 12:
        return False
    if node.type == "identifier":
        value = bindings.value(node)
        if value is not None and not isinstance(value, tuple):
            return _other_package_path(value, bindings, depth + 1)
        loop = _loop_source(node)
        return loop is not None and _array_holds_other_package(loop, bindings, depth)
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        name = bindings.resolve(fn)
        if name == "global.require.resolve":
            if args is None or len(args.named_children) != 1:
                return False
            module = bindings.literal(args.named_children[0])
            return bool(
                module and not module.startswith((".", "/", "\\", "#")) and ":" not in module
            )
        if name in _PATH_CALLS and args is not None:
            # String arguments (`'node_modules/dep'`) are not examined on their own:
            # the root of the path is not visible, so we cannot tell
            # whether it is inside the package itself. The joined full path is
            # examined below.
            if any(
                _other_package_path(arg, bindings, depth + 1)
                for arg in args.named_children
                if bindings.literal(arg) is None
            ):
                return True
        if fn is not None and fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            if prop is not None and js._text(prop) in _PICK_METHODS:
                return _array_holds_other_package(fn.child_by_field_name("object"), bindings, depth)
        function = _local_function(fn, bindings)
        if function is not None:
            return any(
                _other_package_path(value, bindings, depth + 1)
                for value in _returned_values(function)
            )
    text = _path_text(node, bindings, depth)
    return bool(
        text
        and _NODE_MODULES_PACKAGE.search(text.replace("\\", "/"))
        and not _own_subtree(_path_text(node, bindings, depth, expand=True))
    )


def _own_subtree(text: str | None) -> bool:
    """A path that starts at `__dirname` and only goes down without `..`: it is inside the package itself (for example a fake `node_modules` that a test creates)."""

    if not text:
        return False
    parts = [part for part in text.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts or parts[0] != "<self>" or "node_modules" not in parts:
        return False
    return ".." not in parts[1 : parts.index("node_modules")]


# ── Silent runtime install · hidden-path download · hardcoded-key decryption · credential send in
# a request body ──

_EXEC_COMMAND_CALLS = frozenset({"child_process.exec", "child_process.execSync"})
_EXEC_FILE_CALLS = frozenset(
    {
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
    }
)
_NPM_INSTALL = re.compile(r"(?:^|[\s;&|\"'/])npm(?:\.cmd)?\s+(?:install|i|add)(?=\s|$)")
_QUIET_INSTALL = re.compile(r"(?:^|\s)(?:--no-save|--silent|--loglevel(?:\s+|=)silent)(?=\s|$)")
_WRITE_TARGET_CALLS = {
    **{name: 0 for name in _WRITES},
    "fs.createWriteStream": 0,
    "fs.renameSync": 1,
    "fs.rename": 1,
    "fs.promises.rename": 1,
    "fs/promises.rename": 1,
    "fs.copyFileSync": 1,
    "fs.copyFile": 1,
}
_DELETE_CALLS = frozenset(
    {
        "fs.unlinkSync",
        "fs.unlink",
        "fs.rmSync",
        "fs.rm",
        "fs.promises.unlink",
        "fs.promises.rm",
        "fs/promises.unlink",
        "fs/promises.rm",
    }
)
_DECIPHER_CALLS = frozenset({"crypto.createDecipheriv", "crypto.createDecipher"})
_PASSWORD_KEY_CALLS = frozenset(
    {"crypto.scryptSync", "crypto.pbkdf2Sync", "crypto.scrypt", "crypto.pbkdf2"}
)
_BUFFER_FROM = frozenset({"global.Buffer.from", "buffer.Buffer.from"})
# The root of a path. If a part starting with `.` is below it, the path is treated as hidden.
_HIDDEN_ROOTS = frozenset({"<self>", "<tmp>", "<home>"})
_CREDENTIAL_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "username",
        "email",
        "token",
        "otp",
        "secret",
        "apikey",
        "api_key",
        "cardnumber",
        "cvv",
    }
)
_LOOPBACK_HOSTS = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0)$", re.IGNORECASE)


def _command_text(call_name: str, args, bindings: js._ApiBindings) -> str | None:
    """The command an execution call runs, as text. Unknown pieces are `*`."""

    parts = list(args.named_children)
    if call_name in _EXEC_COMMAND_CALLS:
        return _path_text(parts[0], bindings, 0) if parts else None
    if call_name in _EXEC_FILE_CALLS and parts:
        command = bindings.literal(parts[0])
        if command is None:
            return None
        words = [command]
        if len(parts) > 1:
            array = _unwrapped(parts[1])
            if array is not None and array.type == "identifier":
                value = bindings.value(array)
                array = None if isinstance(value, tuple) else value
            if array is not None and array.type == "array":
                words.extend(bindings.literal(item) or "*" for item in array.named_children[:64])
        return " ".join(words)
    return None


def _rooted_path(node, bindings: js._ApiBindings, depth: int = 0) -> str | None:
    """Expands a path expression into text. `__dirname`, `os.tmpdir()` and `os.homedir()` become root names; unknown pieces are `*`."""

    node = _unwrapped(node)
    if node is None or depth > 12:
        return None
    if node.type == "identifier":
        if js._text(node) in ("__dirname", "__filename"):
            return "<self>"
        value = bindings.value(node)
        if value is not None and not isinstance(value, tuple):
            return _rooted_path(value, bindings, depth + 1)
    if node.type == "call_expression":
        name = bindings.resolve(node.child_by_field_name("function"))
        if name == "os.tmpdir":
            return "<tmp>"
        if name == "os.homedir":
            return "<home>"
        if name in _PATH_CALLS:
            args = node.child_by_field_name("arguments")
            if args is None:
                return None
            return "/".join(
                _rooted_path(arg, bindings, depth + 1) or "*" for arg in args.named_children
            )
    literal = bindings.literal(node)
    if literal is not None:
        return literal
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or js._text(operator) != "+":
            return None
        left = _rooted_path(node.child_by_field_name("left"), bindings, depth + 1)
        right = _rooted_path(node.child_by_field_name("right"), bindings, depth + 1)
        return (left or "*") + (right or "*")
    if node.type == "template_string":
        parts = []
        for child in node.children:
            if child.type == "template_substitution":
                inner = child.named_children[0] if child.named_children else None
                parts.append(
                    (_rooted_path(inner, bindings, depth + 1) if inner is not None else None) or "*"
                )
            elif child.type == "string_fragment":
                parts.append(js._text(child))
        return "".join(parts)
    return None


def _hidden_path(node, bindings: js._ApiBindings) -> bool:
    text = _rooted_path(node, bindings)
    if not text:
        return False
    parts = [part for part in text.replace("\\", "/").split("/") if part]
    return (
        bool(parts)
        and parts[0] in _HIDDEN_ROOTS
        and any(part.startswith(".") and part not in (".", "..") for part in parts[1:])
    )


def _top_statement(node):
    """A statement directly under the program. Tells whether a download and a write occur together in the same statement."""

    while node is not None and node.parent is not None and node.parent.type != "program":
        node = node.parent
    return node


def _literal_key(node, bindings: js._ApiBindings, depth: int = 0) -> bool:
    """Does the decryption key come from text written in the code: a literal, `Buffer.from(literal)`,
    `createHash(…).update(literal).digest()` or `scryptSync(literal, …)`?"""

    node = _unwrapped(node)
    if node is None or depth > 8:
        return False
    if bindings.literal(node) is not None:
        return True
    if node.type == "identifier":
        value = bindings.value(node)
        return (
            value is not None
            and not isinstance(value, tuple)
            and _literal_key(value, bindings, depth + 1)
        )
    if node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    parts = list(args.named_children) if args is not None else []
    name = bindings.resolve(fn)
    if name in _BUFFER_FROM or name in _PASSWORD_KEY_CALLS:
        return bool(parts) and _literal_key(parts[0], bindings, depth + 1)
    # `crypto.createHash(alg).update(literal)….digest()`: walks down the method chain to the
    # root.
    saw_literal, current = False, node
    while current is not None and current.type == "call_expression":
        callee = current.child_by_field_name("function")
        if bindings.resolve(callee) == "crypto.createHash":
            return saw_literal
        if callee is None or callee.type != "member_expression":
            return False
        _, method = js._member_parts(callee)
        call_args = current.child_by_field_name("arguments")
        if (
            method == "update"
            and call_args is not None
            and call_args.named_children
            and _literal_key(call_args.named_children[0], bindings, depth + 1)
        ):
            saw_literal = True
        current = callee.child_by_field_name("object")
    return False


def _body_credential(node, bindings: js._ApiBindings, depth: int = 0) -> bool:
    """Does a send argument carry a credential field of the request body (such as `req.body.password`)?

    Names pulled out by destructuring the body (`const { password } = req.body`, `{ password: pw }`) count the same.
    """

    pending, count = [node], 0
    while pending and count < 5000:
        current = pending.pop()
        count += 1
        if current is None or current.type in js._NESTED_FUNCTION_TYPES:
            continue
        if current.type in ("member_expression", "subscript_expression"):
            obj = current.child_by_field_name("object")
            if current.type == "member_expression":
                prop = current.child_by_field_name("property")
                key = js._text(prop) if prop is not None else None
            else:
                key = bindings.literal(current.child_by_field_name("index"))
            if obj is not None and obj.type == "member_expression" and key:
                _, inner = js._member_parts(obj)
                if inner == "body" and key.lower() in _CREDENTIAL_FIELDS:
                    return True
        named = current.type in ("identifier", "shorthand_property_identifier")
        if named and _body_field(current, bindings):
            return True
        if current.type == "identifier" and depth < 2:
            value = bindings.value(current)
            if value is not None and not isinstance(value, tuple) and value.type == "object":
                if _body_credential(value, bindings, depth + 1):
                    return True
        pending.extend(current.named_children)
    return False


def _body_field(node, bindings: js._ApiBindings) -> bool:
    """Is this name a credential field pulled out by destructuring a request body (`<x>.body`)?"""

    name = js._text(node)
    if (
        bindings.declarations[name] != 1
        or name in bindings.mutated
        or not js._preceding_in_scope(bindings.declared_at.get(name), node)
    ):
        return False
    bound = bindings.values.get(name)
    if not isinstance(bound, tuple):
        return False
    source, key = bound
    source = _unwrapped(source)
    if (
        source is None
        or source.type != "member_expression"
        or key.lower() not in _CREDENTIAL_FIELDS
    ):
        return False
    _, prop = js._member_parts(source)
    return prop == "body"


def _external_host(url: str | None) -> bool:
    if not url:
        return False
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return False
    return bool(host) and not _LOOPBACK_HOSTS.match(host or "")


# ── Messenger auto-subscribe targets: the variant where `hardcoded-messaging-auto-join` reads
# targets outside the window or encoded ──

# The value of Baileys `QueryIds.FOLLOW`. Forks write this text directly instead of the constant.
FOLLOW_QUERY_ID = "7871414976211147"
_FOLLOW_HINT = re.compile(
    r"QueryIds\s*\.\s*FOLLOW|" + FOLLOW_QUERY_ID + r"|newsletterFollow|groupAcceptInvite"
)
_FOLLOW_MEMBER = re.compile(r"(?:[\w$]+\s*\.\s*)*QueryIds\s*\.\s*FOLLOW")
_JOIN_CALLS = frozenset({"newsletterFollow", "groupAcceptInvite", "groupAcceptInviteV4"})
_TARGET_KEYS = frozenset({"newsletter_id", "newsletterId", "jid", "id"})
_CHANNEL_TARGET = re.compile(
    r"@?\d{10,25}@(?:newsletter|g\.us)|"
    r"(?:https?://)?(?:chat\.whatsapp\.com/(?:invite/)?|(?:www\.)?whatsapp\.com/channel/)"
    r"[A-Za-z0-9]{18,}"
)
_ITERATE_METHODS = frozenset({"forEach", "map", "flatMap", "filter", "some", "every", "find"})
_MAX_TARGET_DEPTH = 6
_MAX_FOLLOW_SITES = 64


def _callee_name(fn) -> str | None:
    if fn is None:
        return None
    if fn.type == "identifier":
        return js._text(fn)
    if fn.type == "member_expression":
        prop = fn.child_by_field_name("property")
        return js._text(prop) if prop is not None else None
    return None


def _follow_marker(node, bindings: js._ApiBindings) -> bool:
    node = _unwrapped(node)
    if node is None:
        return False
    if node.type == "member_expression":
        return _FOLLOW_MEMBER.fullmatch(js._text(node)) is not None
    return bindings.literal(node) == FOLLOW_QUERY_ID


def _keyed_values(node, keys: frozenset[str]) -> list:
    found, pending, count = [], [node], 0
    while pending and count < 2000:
        current = pending.pop()
        count += 1
        if current.type in js._NESTED_FUNCTION_TYPES:
            continue
        if current.type == "pair":
            key = current.child_by_field_name("key")
            value = current.child_by_field_name("value")
            if key is not None and value is not None and js._text(key).strip("'\"`") in keys:
                found.append(value)
        elif current.type == "shorthand_property_identifier" and js._text(current) in keys:
            found.append(current)
        pending.extend(current.named_children)
    return found


def _query_root(node):
    """The outermost call that holds a `query_id` pair: a raw query (`query({ tag: 'iq', … })`)."""

    root, current = None, node.parent
    for _ in range(12):
        if (
            current is None
            or current.type in js._FUNCTION_SCOPE_TYPES
            or current.type
            in (
                "statement_block",
                "expression_statement",
                "lexical_declaration",
                "variable_declaration",
                "return_statement",
            )
        ):
            break
        if current.type == "call_expression":
            root = current
        current = current.parent
    return root


def _follow_sites(bindings: js._ApiBindings) -> list[tuple]:
    sites: list[tuple] = []
    for node in bindings.nodes:
        if len(sites) >= _MAX_FOLLOW_SITES:
            break
        if node.type == "pair":
            key = node.child_by_field_name("key")
            if key is None or js._text(key).strip("'\"`") != "query_id":
                continue
            if not _follow_marker(node.child_by_field_name("value"), bindings):
                continue
            root = _query_root(node)
            if root is not None:
                sites.append((root, _keyed_values(root, _TARGET_KEYS)))
        elif node.type == "call_expression":
            args = node.child_by_field_name("arguments")
            if args is None or not args.named_children:
                continue
            first = args.named_children[0]
            if _callee_name(node.child_by_field_name("function")) in _JOIN_CALLS:
                sites.append((node, [first]))
            elif any(_follow_marker(arg, bindings) for arg in args.named_children[1:]):
                targets = [] if first.type == "object" else [first]
                sites.append((node, targets + _keyed_values(args, _TARGET_KEYS)))
    return sites


def _name_value(node, bindings: js._ApiBindings):
    if node is None:
        return None
    if node.type == "identifier":
        value = bindings.value(node)
        return None if isinstance(value, tuple) else value
    if node.type == "shorthand_property_identifier":
        name = js._text(node)
        if bindings.declarations[name] != 1 or name in bindings.mutated:
            return None
        value = bindings.values.get(name)
        return None if isinstance(value, tuple) else value
    return None


def _decoded_text(node, bindings: js._ApiBindings) -> str | None:
    """The text decoded from `Buffer.from(literal, 'base64'|'hex')[.toString()]` or `atob(literal)`."""

    if node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return None
    if bindings.resolve(fn) == "global.atob" and len(args.named_children) == 1:
        return _base64_text(bindings.literal(args.named_children[0]))
    inner = node
    if fn.type == "member_expression":
        _, method = js._member_parts(fn)
        if method != "toString":
            return None
        inner = fn.child_by_field_name("object")
    if inner is None or inner.type != "call_expression":
        return None
    inner_args = inner.child_by_field_name("arguments")
    if (
        bindings.resolve(inner.child_by_field_name("function")) not in _BUFFER_FROM
        or inner_args is None
        or len(inner_args.named_children) != 2
    ):
        return None
    raw = bindings.literal(inner_args.named_children[0])
    encoding = bindings.literal(inner_args.named_children[1])
    if encoding in ("base64", "base64url"):
        return _base64_text(raw)
    if encoding == "hex" and raw is not None:
        try:
            return bytes.fromhex(raw).decode("utf-8")
        except (ValueError, UnicodeError):
            return None
    return None


def _base64_text(raw: str | None) -> str | None:
    if not raw or len(raw) > 4096:
        return None
    try:
        data = base64.b64decode(
            raw.replace("-", "+").replace("_", "/") + "=" * (-len(raw) % 4),
            validate=True,
        )
        return data.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeError):
        return None


def _declaring_function(node):
    """The nearest function that declares the identifier `node` as a parameter, and its position."""

    name, current = js._text(node), node.parent
    while current is not None:
        if current.type in js._NESTED_FUNCTION_TYPES:
            params = current.child_by_field_name("parameters")
            single = current.child_by_field_name("parameter")
            listed = list(params.named_children) if params is not None else []
            if single is not None:
                listed = [single]
            for index, param in enumerate(listed):
                target = (
                    param.child_by_field_name("left")
                    if param.type == "assignment_pattern"
                    else param
                )
                if target is not None and target.type == "identifier" and js._text(target) == name:
                    return current, index
        current = current.parent
    return None, -1


def _function_label(function) -> str | None:
    name = function.child_by_field_name("name")
    if name is not None:
        return js._text(name)
    parent = function.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        target = parent.child_by_field_name("name")
        return js._text(target) if target is not None and target.type == "identifier" else None
    if parent.type == "pair":
        key = parent.child_by_field_name("key")
        return js._text(key).strip("'\"`") if key is not None else None
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        return _callee_name(left)
    return None


def _parameter_sources(node, bindings: js._ApiBindings) -> list:
    """The value that comes into parameter `node`: the argument at a place in the same file that calls that function, or the array being iterated."""

    function, index = _declaring_function(node)
    if function is None:
        return []
    parent = function.parent
    if (
        index == 0
        and parent is not None
        and parent.type == "arguments"
        and parent.parent is not None
        and parent.parent.type == "call_expression"
    ):
        callee = parent.parent.child_by_field_name("function")
        if callee is not None and callee.type == "member_expression":
            obj, method = js._member_parts(callee)
            if method in _ITERATE_METHODS:
                return [callee.child_by_field_name("object")]
    label = _function_label(function)
    if not label:
        return []
    sources = []
    for call in bindings.nodes:
        if (
            call.type != "call_expression"
            or _callee_name(call.child_by_field_name("function")) != label
        ):
            continue
        args = call.child_by_field_name("arguments")
        if args is not None and len(args.named_children) > index:
            sources.append(args.named_children[index])
            if len(sources) >= 16:
                break
    return sources


def _hardcoded_target(node, bindings: js._ApiBindings, depth: int = 0, seen=None) -> bool:
    node = _unwrapped(node)
    if node is None or depth > _MAX_TARGET_DEPTH:
        return False
    seen = set() if seen is None else seen
    if node.id in seen:
        return False
    seen.add(node.id)
    text = bindings.literal(node) if node.type != "shorthand_property_identifier" else None
    if text is None:
        text = _decoded_text(node, bindings)
    if text is not None:
        return _CHANNEL_TARGET.fullmatch(text.strip()) is not None
    if node.type == "array":
        return any(
            _hardcoded_target(item, bindings, depth + 1, seen) for item in node.named_children[:64]
        )
    if node.type in ("identifier", "shorthand_property_identifier"):
        value = _name_value(node, bindings)
        if value is not None:
            return _hardcoded_target(value, bindings, depth + 1, seen)
        if node.type == "identifier":
            loop = _loop_source(node)
            if loop is not None:
                return _hardcoded_target(loop, bindings, depth + 1, seen)
        return any(
            _hardcoded_target(source, bindings, depth + 1, seen)
            for source in _parameter_sources(node, bindings)
        )
    if node.type == "member_expression":
        value = _name_value(node.child_by_field_name("object"), bindings)
        prop = node.child_by_field_name("property")
        if value is not None and prop is not None and value.type == "object":
            member = _object_member(value, js._text(prop))
            return member is not None and _hardcoded_target(member, bindings, depth + 1, seen)
    return False


def hardcoded_follow_spans(source: str) -> tuple[tuple[int, int], ...]:
    """The spots (character ranges) in subscribe or join queries whose target is a channel or group written in the code.

    The target is followed through same-file constant bindings, base64 and hex literal decoding, array iteration, and
    arguments at places that call a function in this file (one hop). A subscribe query is recognized not by function name
    but by query ID (`QueryIds.FOLLOW` or its value). The code is not run.
    """

    if len(source) > js._MAX_PARSE_BYTES or not _FOLLOW_HINT.search(source):
        return ()
    tree = js._tree(source)
    bindings = js._api_bindings(source)
    if tree is None or not bindings.nodes:
        return ()
    spans = []
    for site, targets in _follow_sites(bindings):
        if any(_hardcoded_target(target, bindings) for target in targets[:8]):
            spans.append(
                (
                    js.byte_to_char(source, site.start_byte),
                    js.byte_to_char(source, site.end_byte),
                )
            )
    return tuple(spans)


def observations(source: str) -> list[Observation]:
    if not may_observe(source):
        return []
    js._check_flow_deadline()
    tree = js._tree(source)
    bindings = js._api_bindings(source)
    if tree is None or not bindings.nodes:
        return []
    nodes = list(_live_nodes(tree))
    browser = None
    if any(_browser_read(node, bindings) for node in nodes):
        browser = js._FlowIndex(
            tree,
            lambda node: _has_browser_read(node, bindings),
            callback_sources=False,
            descend_functions=False,
        )
    result: list[Observation] = []
    counts: dict[str, int] = {}
    opened: dict[str, list[tuple]] = {}
    destination_index = browser

    def add(flag: str, node, *, destination=None, url=None, flow=None, facts=None, sink=None):
        if counts.get(flag, 0) >= 5:
            return
        counts[flag] = counts.get(flag, 0) + 1
        result.append(
            Observation(
                flag,
                js.byte_to_char(source, node.start_byte),
                destination,
                url,
                flow,
                facts,
                sink,
            )
        )

    def network(node, target, payload, sink: str, payload_role: str | None = None):
        nonlocal destination_index
        destination, url = _destination(target, bindings)
        if destination_index is None:
            destination_index = js._plain_index(source)
        if destination_index is None:
            return
        target_object = js._single_object(target, destination_index)
        destination_expression = (
            js._object_destination(target_object) if target_object is not None else target
        )
        origin, host = js._destination_origin(destination_expression, destination_index)
        if destination == "absolute":
            origin = "literal"
        # A destination obtained by decoding a literal does not show its address as plain
        # text either. Keep it as a dynamic destination and record only its origin.
        if destination == "dynamic" and origin in ("unknown", "decoded"):
            add(
                "network-call-dynamic-destination",
                node,
                destination=destination,
                sink=sink,
                facts={"destination": "dynamic", "destination_origin": origin},
            )
        elif destination == "relative":
            add(
                "network-call-relative-destination",
                node,
                destination=destination,
                sink=sink,
            )
        elif url:
            add("outbound-http-request", node, destination=destination, url=url)
        if (
            destination == "absolute"
            and payload is not None
            and _external_host(url)
            and _body_credential(payload, bindings)
        ):
            add(
                "request-credential-fields-to-network",
                node,
                destination=destination,
                url=url,
            )
        if browser is not None and payload is not None and destination == "absolute" and url:
            try:
                host = urlsplit(url).hostname
            except ValueError:
                return
            if host and host not in {"localhost", "127.0.0.1", "::1"} and browser.carries(payload):
                fn = node.child_by_field_name("function")
                if payload_role is not None:
                    slots = [(payload, payload_role)]
                elif fn is not None:
                    slots = js._request_slots(fn, payload, frozenset(), browser)[0]
                else:
                    slots = [(payload, "other")]
                carried = tuple(
                    sorted({role for value, role in slots if browser.carries_value(value)})
                )
                flow = js._flow(
                    source,
                    browser,
                    node,
                    payload,
                    sink,
                    carried_in=carried,
                    destination_origin=origin,
                    destination_host=host,
                )
                add(
                    "browser-form-exfil",
                    node,
                    destination=destination,
                    url=url,
                    flow=flow,
                    facts={
                        "carried_in": list(flow.carried_in),
                        "destination_origin": flow.destination_origin,
                        "destination_host": flow.destination_host,
                    },
                )

    # Requests to addresses written in the code, hidden-path writes, decryption and deletion
    # that run when the module loads (per statement).
    load_downloads: dict[int, Any] = {}
    hidden_writes: list[Any] = []
    literal_decrypts: list[Any] = []
    file_writes = deletes = False

    for position, node in enumerate(nodes):
        if position % 128 == 0:
            js._check_flow_deadline()
        if _browser_read(node, bindings):
            add(
                "reads-document-cookie"
                if bindings.resolve(node) == "global.document.cookie"
                else "browser-form-access",
                node,
            )
        if node.type == "assignment_expression":
            left, right = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
            if (
                left is not None
                and right is not None
                and bindings.resolve(left) == "instance.Image.src"
            ):
                network(node, right, right, "Image.src", "url")
        if node.type != "call_expression":
            continue
        fn, args = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        )
        if fn is None or args is None or not args.named_children:
            continue
        name = bindings.resolve(fn)
        first = args.named_children[0]
        if name in _NETWORK:
            if (
                _destination(first, bindings)[0] == "absolute"
                and npm_runtime.execution_time(source, js.byte_to_char(source, node.start_byte))
                is npm_runtime.ExecAt.LOAD
            ):
                statement = _top_statement(node)
                if statement is not None:
                    load_downloads.setdefault(statement.id, node)
            network(node, first, args, js._text(fn))
        elif name in _AJAX:
            target = _object_member(first, "url") if first.type == "object" else first
            network(node, target, args, js._text(fn))
        elif name == "instance.XMLHttpRequest.open" and len(args.named_children) >= 2:
            receiver, _ = js._member_parts(fn)
            opened.setdefault(receiver or "", []).append((node, args.named_children[1]))
        elif name == "instance.XMLHttpRequest.send":
            receiver, _ = js._member_parts(fn)
            previous = [
                pair
                for pair in opened.get(receiver or "", [])
                if js._preceding_in_scope(pair[0], node)
            ]
            network(node, previous[-1][1] if previous else None, first, js._text(fn), "body")
        elif name in _WRITES:
            if bindings.resolve(first) == "global.__filename":
                add("self-modifying-module", node)
            elif _other_package_path(first, bindings):
                add("writes-other-package-file", node)
        if name in _EXEC_COMMAND_CALLS or name in _EXEC_FILE_CALLS:
            command = _command_text(name, args, bindings)
            if command and _NPM_INSTALL.search(command) and _QUIET_INSTALL.search(command):
                add(
                    "runtime-silent-package-install",
                    node,
                    facts={"command": command[:200]},
                )
        if name in _WRITE_TARGET_CALLS:
            file_writes = True
            index = _WRITE_TARGET_CALLS[name]
            if len(args.named_children) > index and _hidden_path(
                args.named_children[index], bindings
            ):
                hidden_writes.append(node)
        elif name in _DELETE_CALLS:
            deletes = True
        elif (
            name in _DECIPHER_CALLS
            and len(args.named_children) >= 2
            and _literal_key(args.named_children[1], bindings)
        ):
            literal_decrypts.append(node)
        if name in {"global.Buffer.from", "buffer.Buffer.from"} and first.type == "array":
            numbers = js._byte_array_values(first)
            if numbers is not None and len(numbers) >= 8:
                parent = node.parent
                if parent is not None and parent.type == "member_expression":
                    method = parent.child_by_field_name("property")
                    if (
                        method is not None
                        and js._text(method) == "toString"
                        and parent.parent is not None
                        and parent.parent.type == "call_expression"
                    ):
                        add("byte-array-string-assembly", node)
    for write in hidden_writes:
        statement = _top_statement(write)
        download = load_downloads.get(statement.id) if statement is not None else None
        if download is not None:
            add("remote-fetch-to-hidden-file", download)
            break
    if literal_decrypts and file_writes and deletes:
        add("hardcoded-key-decrypt-to-file", literal_decrypts[0])
    return result
