"""Link decoded writes to exact Python script operands, without running code.

This intentionally handles literal paths and straight-line aliases within one
scope. Cross-function file effects and unresolved working directories are not
guessed. The caller supplies its existing source-origin analysis.
"""

from __future__ import annotations

import ast
import re
import shlex
from collections.abc import Callable, Mapping

from .pypi_function_bindings import guarded_function_bindings, scope_nodes
from .pypi_syntax import parent_map

Origin = Callable[[ast.AST, dict[str, str], Mapping[str, frozenset[str]]], frozenset[str]]
PROCESS = frozenset(
    {
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
        "os.popen",
    }
)
MUTATIONS = frozenset(
    {
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "shutil.move",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
    }
)


def decoded_file_executions(
    tree: ast.Module,
    aliases: dict[str, str],
    origin: Origin,
    *,
    on_limit: Callable[[], None] | None = None,
) -> frozenset[int]:
    bindings = guarded_function_bindings(tree, force=True)
    if bindings is None or not bindings.complete:
        if on_limit is not None:
            on_limit()
        return frozenset()
    parents = parent_map(tree)

    def branch(node):
        result = {}
        while id(node) in parents:
            parent = parents[id(node)]
            if isinstance(parent, ast.If):
                if node in parent.body:
                    result[id(parent)] = True
                elif node in parent.orelse:
                    result[id(parent)] = False
            node = parent
        return result

    def compatible(left, right):
        return all(right.get(key, value) == value for key, value in left.items())

    def qualified(node, imports):
        if isinstance(node, ast.Name):
            return imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            prefix = qualified(node.value, imports)
            return f"{prefix}.{node.attr}" if prefix else ""
        return ""

    def python(value):
        return bool(
            re.fullmatch(
                r"(?:.*[/\\])?python(?:w|\d+(?:\.\d+)*)?(?:\.exe)?",
                value,
                re.IGNORECASE,
            )
        )

    functions = [n for n in scope_nodes(tree) if isinstance(n, ast.FunctionDef)]
    mutating_helpers = {
        fn.name
        for fn in functions
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and (
            qualified(node.func, aliases) in MUTATIONS | {"os.chdir", "os.fchdir"}
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"write", "write_text", "write_bytes", "truncate"}
            )
        )
    }
    for _ in range(max(1, min(len(functions) + 1, 8))):
        expanded = mutating_helpers | {
            fn.name
            for fn in functions
            for node in ast.walk(fn)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in mutating_helpers
        }
        if expanded == mutating_helpers:
            break
        mutating_helpers = expanded
    else:
        return frozenset()

    result = set()
    scopes = [tree, *(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef))]

    def scan_scope(scope):
        imports = dict(aliases)
        parameters = []
        if isinstance(scope, ast.FunctionDef):
            args = scope.args
            parameters = [
                p.arg
                for p in [
                    *args.posonlyargs,
                    *args.args,
                    *args.kwonlyargs,
                    *([args.vararg] if args.vararg else []),
                    *([args.kwarg] if args.kwarg else []),
                ]
            ]
        values: dict[str, str] = {}
        value_guards = {}
        taints: dict[str, frozenset[str]] = {name: frozenset() for name in parameters}
        for name in parameters:
            imports[name] = f"<shadowed>.{name}"
        handles = {}
        written = {}
        cwd = 0

        def value_origin(node):
            guard = branch(node)
            visible = {
                name: markers
                if all(guard.get(k) == v for k, v in value_guards.get(name, {}).items())
                else frozenset()
                for name, markers in taints.items()
            }
            return origin(node, imports, visible)

        def literal(node):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and len(node.value) <= 1024
            ):
                return node.value
            if isinstance(node, ast.Name):
                guard = branch(node)
                if all(
                    guard.get(key) == value for key, value in value_guards.get(node.id, {}).items()
                ):
                    return values.get(node.id)
            return None

        def path_key(value, cwd_override=False):
            if value is None or "\x00" in value:
                return None
            normalized = value.replace("\\", "/")
            if ".." in normalized.split("/"):
                return None
            absolute = normalized.startswith("/") or bool(re.match(r"^[A-Za-z]:/", normalized))
            if cwd_override and not absolute:
                return None
            parts = tuple(part for part in normalized.split("/") if part not in {"", "."})
            return (None if absolute else cwd, absolute, parts)

        def discard(key, guard):
            if key in written:
                written[key] = [old for old in written[key] if not compatible(old, guard)]

        def open_target(call):
            if (
                not isinstance(call, ast.Call)
                or qualified(call.func, imports) not in {"open", "io.open"}
                or not call.args
            ):
                return None
            mode = (
                call.args[1]
                if len(call.args) > 1
                else next((k.value for k in call.keywords if k.arg == "mode"), None)
            )
            mode = literal(mode)
            return path_key(literal(call.args[0])) if mode and "w" in mode else None

        def script_target(call):
            if any(k.arg == "executable" for k in call.keywords):
                return None
            command = (
                call.args[0]
                if call.args
                else next((k.value for k in call.keywords if k.arg == "args"), None)
            )
            if isinstance(command, (ast.List, ast.Tuple)):
                if any(
                    k.arg == "shell"
                    and not (isinstance(k.value, ast.Constant) and k.value.value is False)
                    for k in call.keywords
                ):
                    return None
                argv = list(command.elts)
                if not argv:
                    return None
                program = literal(argv[0])
                if not (
                    qualified(argv[0], imports) == "sys.executable" or (program and python(program))
                ):
                    return None
                words = [literal(arg) for arg in argv[1:]]
            else:
                text = literal(command)
                if text is None or any(c in text for c in "\\$`%~*?[]"):
                    return None
                try:
                    argv = shlex.split(text)
                except ValueError:
                    return None
                if not argv or not python(argv[0]):
                    return None
                words = argv[1:]
            while words and words[0] in {
                "-u",
                "-B",
                "-E",
                "-I",
                "-s",
                "-S",
                "-O",
                "-OO",
            }:
                words.pop(0)
            if not words or words[0] is None or words[0].startswith("-"):
                return None
            if not words[0].lower().endswith((".py", ".pyw")):
                return None
            return path_key(words[0], any(k.arg == "cwd" for k in call.keywords))

        nodes = sorted(
            scope_nodes(scope),
            key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)),
        )
        for node in nodes:
            if id(node) not in bindings.active:
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and (
                node.name in imports
                or node.name
                in {
                    "open",
                    "bytes",
                    "bytearray",
                    "chr",
                }
            ):
                imports[node.name] = f"<shadowed>.{node.name}"
            if isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        key = open_target(item.context_expr)
                        handles.pop(item.optional_vars.id, None)
                        if key is not None:
                            handles[item.optional_vars.id] = key
                            discard(key, branch(item.context_expr))
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = literal(node.value)
                marker = value_origin(node.value)
                target = open_target(node.value)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for item in targets:
                    if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name):
                        imports[item.value.id] = f"<shadowed>.{item.value.id}"
                    if not isinstance(item, ast.Name):
                        continue
                    values.pop(item.id, None)
                    value_guards[item.id] = branch(node)
                    handles.pop(item.id, None)
                    taints[item.id] = marker
                    if item.id in imports or item.id in {
                        "open",
                        "bytes",
                        "bytearray",
                        "chr",
                    }:
                        imports[item.id] = f"<shadowed>.{item.id}"
                    if value is not None:
                        values[item.id] = value
                    if target is not None:
                        handles[item.id] = target
                        discard(target, branch(node))
            if not isinstance(node, ast.Call):
                continue
            name = qualified(node.func, imports)
            if (
                name in MUTATIONS
                or (isinstance(node.func, ast.Name) and node.func.id in mutating_helpers)
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"write_text", "write_bytes"}
                )
            ):
                written.clear()
            if name in {"os.chdir", "os.fchdir"}:
                cwd += 1
                continue
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                key = handles.get(node.func.value.id)
                if key is not None:
                    guard = branch(node)
                    if node.func.attr in {"seek", "truncate", "writelines"}:
                        discard(key, guard)
                    elif node.func.attr == "write" and node.args:
                        discard(key, guard)
                        if "decoded" in value_origin(node.args[0]):
                            written.setdefault(key, []).append(guard)
            if name in PROCESS:
                key = script_target(node)
                guard = branch(node)
                if key is not None and any(
                    all(guard.get(k) == v for k, v in old.items()) for old in written.get(key, ())
                ):
                    result.add(id(node))

    for scope in scopes:
        scan_scope(scope)
    return frozenset(result)
