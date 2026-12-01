"""Extract every rule declaration's checks without its result-construction code."""

from __future__ import annotations

import ast
from typing import Any


def inspection_paths(
    files: dict[str, str],
    rule_id: str,
    preferred_file: str | None,
    trees: dict[str, ast.Module],
    parents: dict[ast.AST, ast.AST],
    definitions: dict[tuple[str, str], Any],
    imports: dict[tuple[str, str], tuple[str, str]],
    origin: tuple[tuple[str, int], ...] = (),
) -> dict[str, Any]:
    declarations = []
    for filename, tree in trees.items():
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            pattern = isinstance(call.func, ast.Name) and call.func.id == "Pattern"
            identifier_keys = {"id"} if pattern else {"rule_id", "flag_id"}
            literal = any(
                kw.arg in identifier_keys
                and isinstance(kw.value, ast.Constant)
                and kw.value.value == rule_id
                for kw in call.keywords
            )
            recorded_dynamic = any(
                kw.arg in identifier_keys and not isinstance(kw.value, ast.Constant)
                for kw in call.keywords
            ) and any(
                filename == source and call.lineno <= line <= (call.end_lineno or call.lineno)
                for source, line in origin
            )
            if literal or recorded_dynamic:
                declarations.append((filename, call, pattern))
    # Prefer the active ecosystem's declarations over an unused legacy copy.
    if any(filename == preferred_file for filename, _, _ in declarations):
        declarations = [d for d in declarations if d[0] == preferred_file]
    paths, checks = [], []
    seen_checks: set[tuple[str, str]] = set()
    detector_keys: set[tuple[str, str]] = set()

    def text(filename: str, node: ast.AST) -> str:
        return ast.get_source_segment(files[filename], node) or ""

    def names(node: ast.AST) -> set[str]:
        return {
            n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        }

    def resolve(filename: str, name: str) -> tuple[str, str]:
        return imports.get((filename, name), (filename, name))

    def constant_text(filename: str, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            definition = definitions.get(resolve(filename, node.id))
            if isinstance(definition, (ast.Assign, ast.AnnAssign)) and definition.value is not None:
                node = definition.value
        return (
            node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None
        )

    def add_check(key: tuple[str, str]) -> None:
        if key in seen_checks:
            return
        node = definitions.get(key)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign)):
            return
        # Helper functions that construct findings are not predicate functions.
        if any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name)
            and n.func.id in {"Finding", "NpmFinding", "SignalEnvelope"}
            for n in ast.walk(node)
        ):
            return
        seen_checks.add(key)
        checks.append({"file": key[0], "title": key[1], "code": text(key[0], node)})
        # Include named constants needed to understand a check, not every utility.
        for name in sorted(names(node)):
            child = resolve(key[0], name)
            if isinstance(definitions.get(child), (ast.Assign, ast.AnnAssign)):
                add_check(child)

    for filename, call, pattern in sorted(declarations, key=lambda d: (d[0], d[1].lineno)):
        path_detectors: set[tuple[str, str]] = set()
        cursor: ast.AST = call
        controls = []
        owner = None
        while cursor in parents:
            parent = parents[cursor]
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = parent
                break
            if isinstance(parent, (ast.If, ast.While)):
                expression = parent.test
                # Preserve a negative guard when the declaration is in the else branch.
                negative = cursor in parent.orelse if isinstance(parent, ast.If) else False
                controls.append((expression, negative, "condition"))
            elif isinstance(parent, (ast.For, ast.AsyncFor)):
                controls.append((parent.iter, False, "iteration"))
            cursor = parent
        controls.reverse()
        if pattern:
            controls = [
                (kw.value, False, "pattern")
                for kw in call.keywords
                if kw.arg in {"match", "all_of", "reject"}
            ]
        used = set().union(*(names(node) for node, _, _ in controls)) if controls else set()
        bindings: dict[str, ast.AST] = {}
        # Top-level assignments in the same function establish the predicate's inputs.
        # Do not strip a conditional assignment out of its guard.
        if owner:
            for statement in owner.body:
                if statement.lineno >= call.lineno:
                    break
                targets = (
                    statement.targets
                    if isinstance(statement, ast.Assign)
                    else ([statement.target] if isinstance(statement, ast.AnnAssign) else [])
                )
                for target in targets:
                    if isinstance(target, ast.Name):
                        bindings[target.id] = statement
        # Only functions directly supplying a guard/iteration are detector code.
        # Follow their input bindings for context, but do not display input loaders.
        for name in used:
            binding = bindings.get(name)
            candidates = names(binding) if binding is not None else {name}
            for candidate in candidates:
                key = resolve(filename, candidate)
                if isinstance(definitions.get(key), (ast.FunctionDef, ast.AsyncFunctionDef)):
                    detector_keys.add(key)
                    path_detectors.add(key)
        setup: list[ast.AST] = []
        todo = list(used)
        visited: set[str] = set()
        while todo:
            name = todo.pop()
            if name in visited:
                continue
            visited.add(name)
            statement = bindings.get(name)
            if statement is not None and statement not in setup:
                setup.append(statement)
                todo.extend(names(statement))
            else:
                add_check(resolve(filename, name))
        setup.sort(key=lambda n: getattr(n, "lineno", 0))
        pieces = [text(filename, node) for node in setup]
        for node, negative, _kind in controls:
            expression = text(filename, node)
            pieces.append(f"not ({expression})" if negative else expression)
        for node in [*setup, *(n for n, _, _ in controls)]:
            for name in sorted(names(node)):
                add_check(resolve(filename, name))
        title = f"Detection path {len(paths) + 1}"
        if rule_id == "install-lifecycle-trigger":
            title = (
                "Automatic node-gyp build"
                if "implicit_node_gyp" in used
                else "Install script check"
            )
        paths.append(
            {
                "title": title,
                "file": filename,
                "line": call.lineno,
                "end_line": call.end_lineno,
                "selectors": {
                    kw.arg: value
                    for kw in call.keywords
                    if kw.arg in {"via", "entry_point", "location"}
                    and (value := constant_text(filename, kw.value)) is not None
                },
                "_detectors": path_detectors,
                "code": "\n".join(piece for piece in pieces if piece),
                "unconditional": not controls,
            }
        )
    display_keys = set(detector_keys)
    pending_constants = list(detector_keys)
    while pending_constants:
        key = pending_constants.pop()
        for name in names(definitions[key]):
            child = resolve(key[0], name)
            if child not in display_keys and isinstance(
                definitions.get(child), (ast.Assign, ast.AnnAssign)
            ):
                display_keys.add(child)
                pending_constants.append(child)
    display_checks = [check for check in checks if (check["file"], check["title"]) in display_keys]
    for path in paths:
        path_keys = path.pop("_detectors")
        pending = list(path_keys)
        while pending:
            key = pending.pop()
            for name in names(definitions[key]):
                child = resolve(key[0], name)
                if child not in path_keys and isinstance(
                    definitions.get(child), (ast.Assign, ast.AnnAssign)
                ):
                    path_keys.add(child)
                    pending.append(child)
        path["check_keys"] = sorted(path_keys)
    return {
        "inspection_paths": paths,
        "inspection_checks": checks,
        "display_checks": display_checks,
    }
