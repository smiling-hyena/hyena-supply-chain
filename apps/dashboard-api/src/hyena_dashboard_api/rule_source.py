"""Describe recorded or installed analyzer sources without executing their Python."""

from __future__ import annotations

import ast
import base64
import gzip
import hashlib
import io
import json
import os
import tokenize
from functools import lru_cache
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from hyena_dashboard_api.rule_paths import inspection_paths

LIMIT = 4_000_000


def comment_free_code(source: str) -> str:
    """Hide comments/docstrings for display while preserving literal string contents."""
    lines = source.split("\n")
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line) + 1)
    edits = []
    touched = set()

    def remove(start: tuple[int, int], end: tuple[int, int]) -> None:
        edits.append((offsets[start[0] - 1] + start[1], offsets[end[0] - 1] + end[1]))
        touched.update(range(start[0], end[0] + 1))

    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            remove(token.start, token.end)

    row_shift = 0
    try:
        tree = ast.parse(source)
    except IndentationError:
        # An extracted nested block can retain its original indentation. Wrapping
        # it preserves whitespace inside multiline strings, unlike dedenting it.
        try:
            tree = ast.parse("if True:\n" + source)
            row_shift = 1
        except SyntaxError:
            tree = None
    except SyntaxError:
        tree = None
    for node in ast.walk(tree) if tree is not None else ():
        if not isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        first = node.body[0] if node.body else None
        if not (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
            and first.end_lineno is not None
            and first.end_col_offset is not None
        ):
            continue
        start_row, end_row = first.lineno - row_shift, first.end_lineno - row_shift
        # AST columns count UTF-8 bytes; tokenize columns count Python characters.
        start_col = len(lines[start_row - 1].encode()[: first.col_offset].decode())
        end_col = len(lines[end_row - 1].encode()[: first.end_col_offset].decode())
        tail = lines[end_row - 1][end_col:]
        if tail.lstrip(" \t").startswith(";"):
            end_col += len(tail) - len(tail.lstrip(" \t")) + 1
        remove((start_row, start_col), (end_row, end_col))
    characters = list(source)
    for start, end in edits:
        for index in range(start, end):
            if characters[index] != "\n":
                characters[index] = ""
    # Drop lines emptied by annotations, retaining blank lines inside real strings.
    return "\n".join(
        line
        for row, line in enumerate("".join(characters).split("\n"), 1)
        if row not in touched or line.strip()
    ).strip("\n")


def decode_snapshot(snapshot: dict[str, Any]) -> dict[str, str]:
    if (
        snapshot.get("schema") != "hyena.sast.rule-source.v1"
        or snapshot.get("codec") != "gzip+base64"
    ):
        raise ValueError("unsupported source snapshot")
    encoded = snapshot.get("data", "")
    if not isinstance(encoded, str) or len(encoded) > LIMIT * 2:
        raise ValueError("source snapshot too large")
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded, validate=True))) as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != snapshot.get("sha256"):
        raise ValueError("source snapshot integrity mismatch")
    files = json.loads(raw)
    if not isinstance(files, dict) or not files or len(files) > 100:
        raise ValueError("invalid source files")
    if not all(isinstance(name, str) and isinstance(code, str) for name, code in files.items()):
        raise ValueError("invalid source file")
    return files


def describe_rule(
    files: dict[str, str],
    rule_id: str,
    *,
    preferred_file: str | None = None,
    origin: tuple[tuple[str, int], ...] = (),
) -> dict[str, Any]:
    sections = []
    definitions = {}
    imports = {}
    parents = {}
    trees = {}
    for filename, code in files.items():
        tree = ast.parse(code)
        trees[filename] = tree
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                definitions[(filename, node.name)] = node
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        definitions[(filename, target.id)] = node
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("hyena_sast."):
                target_file = (node.module or "").split(".")[-1] + ".py"
                for alias in node.names:
                    imports[(filename, alias.asname or alias.name)] = (target_file, alias.name)
    seen = set()
    pending = []

    def add(filename, node, title, kind):
        start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        key = (filename, start, node.end_lineno)
        if key in seen:
            return
        seen.add(key)
        display_title = title
        if kind == "rule":
            if isinstance(node, ast.Call):
                display_title = ast.unparse(node.func)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                display_title = node.name
            else:
                display_title = "Detection condition"
        sections.append(
            {
                "file": filename,
                "start": start,
                "end": node.end_lineno,
                "title": title,
                "display_title": display_title,
                "kind": kind,
                "core": False,
                "code": "\n".join(files[filename].splitlines()[start - 1 : node.end_lineno]),
            }
        )
        pending.append((filename, node))

    # Locate literal rule identifiers. A dynamic rule without a literal match is
    # explicitly unmapped; the complete pinned files are still available.
    matches = []
    enclosing = {}
    for filename, tree in trees.items():
        dynamic_values = set()
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not any(
                filename == source and call.lineno <= line <= (call.end_lineno or call.lineno)
                for source, line in origin
            ):
                continue
            dynamic_values.update(
                kw.value
                for kw in call.keywords
                if kw.arg in {"rule_id", "flag_id"} and not isinstance(kw.value, ast.Constant)
            )
        for node in ast.walk(tree):
            if node not in dynamic_values and (
                not isinstance(node, ast.Constant) or node.value != rule_id
            ):
                continue
            ancestors = []
            cursor = node
            while cursor in parents:
                cursor = parents[cursor]
                ancestors.append(cursor)
            # Pattern declarations are data-driven rules; include the entire constructor.
            pattern = next(
                (
                    a
                    for a in ancestors
                    if isinstance(a, ast.Call)
                    and isinstance(a.func, ast.Name)
                    and a.func.id == "Pattern"
                ),
                None,
            )
            # Include enclosing guards in the same function, so an inner
            # predicate is shown with its subject setup and outer type checks.
            guards = []
            for ancestor in ancestors:
                if isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    break
                if isinstance(ancestor, ast.If):
                    guards.append(ancestor)
            block = (
                pattern
                or (guards[-1] if guards else None)
                or next(
                    (
                        a
                        for a in ancestors
                        if isinstance(
                            a,
                            (
                                ast.If,
                                ast.For,
                                ast.AsyncFor,
                                ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.Assign,
                                ast.AnnAssign,
                            ),
                        )
                    ),
                    None,
                )
            )
            if (
                node in dynamic_values
                and isinstance(block, ast.If)
                and isinstance(block.test, ast.Name)
            ):
                # A generic `if rule_id: Finding(rule_id=rule_id)` needs the loop
                # that assigns the identifier, not just the emission statement.
                block = next((a for a in ancestors if isinstance(a, ast.For)), block)
            if isinstance(block, (ast.For, ast.AsyncFor)):
                parent = parents.get(block)
                body = next(
                    (
                        items
                        for _, items in (ast.iter_fields(parent) if parent is not None else [])
                        if isinstance(items, list) and block in items
                    ),
                    [],
                )
                previous = body[body.index(block) - 1] if body.index(block) > 0 else None
                reads = {
                    n.id
                    for n in ast.walk(block)
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
                }
                if isinstance(previous, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id in reads for t in previous.targets
                ):
                    group: Any = ast.Module(body=[previous, block], type_ignores=[])
                    group.lineno, group.end_lineno = previous.lineno, block.end_lineno
                    group.condition_setup = previous
                    block = group
            if block:
                owner = next(
                    (
                        a
                        for a in ancestors
                        if isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef))
                    ),
                    None,
                )
                if owner is not None:
                    enclosing[(filename, owner.lineno)] = owner
                emits = any(
                    isinstance(a, ast.Call)
                    and isinstance(a.func, ast.Name)
                    and a.func.id in {"Finding", "NpmFinding"}
                    for a in ancestors
                )
                matches.append((0 if emits else 1 if pattern else 2, filename, block))
    # Ignore incidental mentions in labels and score tables when a declaration exists.
    if any(rank < 2 for rank, _, _ in matches):
        matches = [entry for entry in matches if entry[0] < 2]
    if any(filename == preferred_file for _, filename, _ in matches):
        matches = [entry for entry in matches if entry[1] == preferred_file]
    for _, filename, block in sorted(
        matches, key=lambda item: (item[0], item[1] != preferred_file, item[1], item[2].lineno)
    ):
        add(filename, block, rule_id + " · identifier reference", "rule")
    # Only functions directly used by the primary rule's conditions belong in
    # the default view. Constructors, evidence formatting and recursive helper
    # dependencies stay accessible through the full source files.
    core_nodes = set()
    if pending:
        filename, primary_node = pending[0]
        setup = getattr(primary_node, "condition_setup", None)
        if setup is not None:
            for call in ast.walk(setup):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
                    key = imports.get((filename, call.func.id), (filename, call.func.id))
                    target = definitions.get(key)
                    if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        start = min([target.lineno] + [d.lineno for d in target.decorator_list])
                        core_nodes.add((key[0], start, target.end_lineno))
        for guard in ast.walk(primary_node):
            if not isinstance(guard, (ast.If, ast.IfExp, ast.While)):
                continue
            for call in ast.walk(guard.test):
                if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
                    continue
                key = imports.get((filename, call.func.id), (filename, call.func.id))
                target = definitions.get(key)
                if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    core_start = min([target.lineno] + [d.lineno for d in target.decorator_list])
                    core_nodes.add((key[0], core_start, target.end_lineno))
    conditions = []
    if pending:
        filename, primary_node = pending[0]
        candidates = []
        if isinstance(primary_node, ast.Call):
            candidates = [
                (
                    kw.value,
                    "Detection pattern" if kw.arg in {"match", "all_of"} else "Exclusion condition",
                )
                for kw in primary_node.keywords
                if kw.arg in {"match", "all_of", "reject"}
            ]
        elif isinstance(primary_node, (ast.If, ast.While)):
            candidates = [(primary_node.test, "Detection condition")]
        for expression, title in candidates:
            code = ast.get_source_segment(files[filename], expression)
            if code:
                conditions.append({"title": title, "code": code})
    direct_count = len(sections)
    inspection = inspection_paths(
        files, rule_id, preferred_file, trees, parents, definitions, imports, origin
    )
    checks = inspection["display_checks"]
    if checks:
        # Start dependency traversal at the predicates, not the surrounding scan
        # loop, which may continue on to many unrelated checks after this finding.
        pending.clear()
        for check in checks:
            key = (check["file"], check["title"])
            target = definitions.get(key)
            if target is not None:
                add(key[0], target, key[1], "reference")
                core_nodes.add((key[0], target.lineno, target.end_lineno))
    # Data-driven declarations rely on this shared matching/validation pipeline.
    if any(isinstance(node, ast.Call) for _, node in pending):
        for name in (
            "scan_content_for_candidates",
            "select_pattern_hits",
            "_collect_masked_candidates",
        ):
            # `npm_patterns.py` in the current SAST layout; older recorded sources say
            # `patterns.py`.
            for filename in ("npm_patterns.py", "patterns.py"):
                node = definitions.get((filename, name))
                if node is not None:
                    add(filename, node, name, "reference")
                    break
    # Referenced local definitions can be opened independently, including imports
    # from other analyzer modules. Full files cover globals, callers and dynamic calls.
    index = 0
    while index < len(pending) and len(sections) < 100:
        filename, node = pending[index]
        index += 1
        for name in sorted(
            {
                n.id
                for n in ast.walk(node)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
        ):
            key = imports.get((filename, name), (filename, name))
            target = definitions.get(key)
            if target is not None and len(sections) < 100:
                add(key[0], target, key[1], "reference")
    for section in sections:
        section["core"] = (section["file"], section["start"], section["end"]) in core_nodes
    references_limited = index < len(pending)
    # Keep the complete containing function available, including earlier guards,
    # local bindings and return statements outside the concise rule block.
    for (filename, _), owner in enclosing.items():
        if any(
            filename == f and owner.lineno <= n.lineno <= owner.end_lineno for _, f, n in matches
        ):
            add(filename, owner, owner.name, "enclosing")
    known_checks = {check["title"] for check in inspection["inspection_checks"]}
    for section in sections:
        if section["core"] and section["title"] not in known_checks:
            inspection["inspection_checks"].append(
                {"title": section["title"], "code": section["code"]}
            )
            known_checks.add(section["title"])
        if section["core"] and not any(
            item["title"] == section["title"] for item in inspection["display_checks"]
        ):
            inspection["display_checks"].append(
                {"title": section["title"], "code": section["code"]}
            )
    return {
        **inspection,
        "rule_id": rule_id,
        "sections": sections,
        "conditions": conditions,
        "mapped": direct_count > 0,
        "references_limited": references_limited,
        "files": files,
    }


@lru_cache(maxsize=8)
def _describe_snapshot(
    snapshot_json: str,
    rule_id: str,
    preferred_file: str | None,
    origin: tuple[tuple[str, int], ...] = (),
) -> dict[str, Any]:
    # A pinned analyzer/rule is identical across reports and repeated findings.
    # Keep bounded results, not the much larger parsed ASTs, alive between requests.
    files = decode_snapshot(json.loads(snapshot_json))
    result = describe_rule(files, rule_id, preferred_file=preferred_file, origin=origin)
    result.pop("files", None)
    return result


def _snapshot_store() -> Path | None:
    """Where analyzer sources are kept by digest (`<sha256>.json.gz`, the SAST export layout)."""

    configured = os.environ.get("HYENA_RULE_SNAPSHOT_DIR")
    return Path(configured) if configured else None


def _current_snapshot() -> dict[str, Any] | None:
    """The installed analyzer as a snapshot, built the way SAST builds its own digest."""

    try:
        root = _current_source_root()
        paths = sorted(root.glob("*.py"))
        if not paths or len(paths) > 100 or any(path.is_symlink() for path in paths):
            return None
        files = {path.name: path.read_text(encoding="utf-8") for path in paths}
    except (OSError, UnicodeError, ValueError):
        return None
    raw = json.dumps(files, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(raw) > LIMIT:
        return None
    return {
        "schema": "hyena.sast.rule-source.v1",
        "codec": "gzip+base64",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "data": base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii"),
    }


def keep_current_rule_source() -> Path | None:
    """Store the installed analyzer under its digest so reports written now stay readable.

    Reports carry only the digest of the analyzer that judged them. After the next image
    the installed analyzer differs, so the dashboard keeps each one it ran with.
    """

    store = _snapshot_store()
    snapshot = _current_snapshot()
    if store is None or snapshot is None:
        return None
    target = store / f"{snapshot['sha256']}.json.gz"
    if not target.exists():
        store.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(".tmp")
        temporary.write_bytes(base64.b64decode(snapshot["data"]))
        os.replace(temporary, target)
    return target


def _complete_snapshot(snapshot: dict[str, Any]) -> dict[str, Any] | None:
    """A recorded reference (`sha256` without `data`) resolved to its source, or None."""

    if "data" in snapshot:
        return snapshot
    digest = snapshot.get("sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not all(c in "0123456789abcdef" for c in digest)
    ):
        return None
    store = _snapshot_store()
    if store is not None:
        stored = store / f"{digest}.json.gz"
        if stored.is_file() and stored.stat().st_size <= LIMIT:
            return {**snapshot, "data": base64.b64encode(stored.read_bytes()).decode("ascii")}
    current = _current_snapshot()
    if current is not None and current["sha256"] == digest:
        return {**snapshot, "data": current["data"]}
    return None


def _current_source_root() -> Path:
    configured = os.environ.get("HYENA_DASHBOARD_RULE_SOURCE_DIR")
    if configured:
        return Path(configured).resolve(strict=True)
    # Locating a top-level package does not import its analyzer or run package code.
    spec = find_spec("hyena_sast")
    if spec is None or spec.origin is None:
        raise FileNotFoundError("analyzer source is not installed")
    return Path(spec.origin).resolve().parent


def _current_rule_source(rule_id: str, preferred_file: str | None) -> dict[str, Any]:
    root = _current_source_root()
    paths = sorted(root.glob("*.py"))
    if not paths or len(paths) > 100 or any(path.is_symlink() for path in paths):
        raise ValueError("invalid analyzer source directory")
    fingerprint = tuple((path.name, path.stat().st_mtime_ns, path.stat().st_size) for path in paths)
    return _describe_current_source(str(root), fingerprint, rule_id, preferred_file)


@lru_cache(maxsize=8)
def _describe_current_source(
    root: str,
    fingerprint: tuple[tuple[str, int, int], ...],
    rule_id: str,
    preferred_file: str | None,
) -> dict[str, Any]:
    files = {}
    remaining = LIMIT
    for name, _, size in fingerprint:
        if size > remaining:
            raise ValueError("analyzer source too large")
        with (Path(root) / name).open("rb") as stream:
            raw = stream.read(remaining + 1)
        remaining -= len(raw)
        if remaining < 0:
            raise ValueError("analyzer source too large")
        files[name] = raw.decode("utf-8")
    digest = hashlib.sha256(
        json.dumps(files, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    result = describe_rule(files, rule_id, preferred_file=preferred_file)
    result.pop("files", None)
    return {**result, "sha256": digest}


def _signal_implementation(result: dict[str, Any], signal: dict[str, Any]) -> dict[str, Any]:
    """Select from the pinned declarations using recorded provenance, never their order."""
    paths = result["inspection_paths"]
    sections = result["sections"]
    payload = signal.get("payload") or {}
    observed = {
        key: {payload[key]} if isinstance(payload.get(key), str) else set()
        for key in ("via", "entry_point")
    }
    observed["location"] = {
        e["location"] for e in signal.get("evidence", []) if isinstance(e.get("location"), str)
    }
    candidates = []
    for path in paths:
        comparisons = [
            value in observed[key] for key, value in path["selectors"].items() if observed[key]
        ]
        if all(comparisons):
            candidates.append((path, bool(comparisons)))
    selected = (
        candidates[0][0] if len(candidates) == 1 and (candidates[0][1] or len(paths) == 1) else None
    )
    basis = "metadata" if selected is not None and candidates[0][1] else "single"
    origin = payload.get("rule_origin")
    if isinstance(origin, list) and origin:
        # Recorded call sites take precedence; never replace an unmatched site
        # with a plausible but unrecorded branch.
        selected, basis = None, "unmatched_origin"
        for site in origin:
            if not isinstance(site, dict) or type(site.get("line")) is not int:
                continue
            matches = [
                path
                for path in paths
                if path["file"] == site.get("file")
                and path["line"] <= site["line"] <= (path["end_line"] or path["line"])
            ]
            if len(matches) == 1:
                selected, basis = matches[0], "recorded"
                break
    if selected is not None:
        keys = {tuple(key) for key in selected["check_keys"]}
        primary = [s for s in sections if (s["file"], s["title"]) in keys]
        if not primary:
            primary = [
                s
                for s in sections
                if s["kind"] == "rule"
                and s["file"] == selected["file"]
                and s["start"] <= selected["line"] <= s["end"]
            ]
        context = " · ".join(str(payload[key]) for key in ("via",) if payload.get(key))
        prefix = {
            "recorded": "Recorded detection path",
            "metadata": "Path matching the report evidence",
            "single": "Check path",
        }[basis]
        label = prefix + " · " + selected["title"] + (f" · {context}" if context else "")
    else:
        primary = [s for s in sections if s.get("core")]
        if not primary:
            primary = [s for s in sections if s["kind"] == "rule"]
        label = (
            (
                "The recorded origin could not be linked to the check code. Showing the shared "
                "check code."
            )
            if basis == "unmatched_origin"
            else "Shared check code · the detailed path for this signal cannot be determined."
        )
        if basis != "unmatched_origin":
            basis = "unknown"
    return {
        "primary_sections": [
            {**section, "display_code": comment_free_code(section["code"])} for section in primary
        ],
        "path_label": label,
        "path_identified": selected is not None,
        "path_basis": basis,
        "has_other_paths": len(paths) > 1,
    }


def report_rule_source(report: dict[str, Any], signal_id: str) -> dict[str, Any]:
    bundle = report.get("sast_signals") or {}
    signals = bundle.get("signals") or []
    signal = next((s for s in signals if s.get("signal_id") == signal_id), None)
    if signal is None:
        raise KeyError(signal_id)
    snapshot = next(
        (
            s.get("payload", {}).get("rule_source_snapshot")
            for s in signals
            if s.get("payload", {}).get("rule_source_snapshot")
        ),
        None,
    )
    source_kind = "recorded" if snapshot else "current"
    try:
        payload = signal.get("payload") or {}
        rule_id = payload.get("rule_id") or payload.get("flag_id") or signal["signal_type"]
        ecosystem = report.get("artifact", {}).get("package", {}).get("ecosystem")
        preferred_file = {"pypi": "pypi.py", "npm": "analyzer.py"}.get(ecosystem)
        origin = payload.get("rule_origin") if snapshot else None
        sites = ()
        if isinstance(origin, list) and origin:
            sites = tuple(
                (site["file"], site["line"])
                for site in origin[:8]
                if isinstance(site, dict)
                and isinstance(site.get("file"), str)
                and type(site.get("line")) is int
                and site["line"] > 0
            )
            if sites:
                preferred_file = sites[0][0]
        if snapshot:
            complete = _complete_snapshot(snapshot)
            if complete is None:
                return {
                    "status": "unavailable",
                    "source_kind": source_kind,
                    "reason": "The check code that produced this report is not retained",
                }
            result = _describe_snapshot(
                json.dumps(complete, sort_keys=True), rule_id, preferred_file, sites
            )
            source_hash = snapshot["sha256"]
            selected_signal = signal
        else:
            result = _current_rule_source(rule_id, preferred_file)
            if not result["mapped"]:
                return {
                    "status": "unavailable",
                    "source_kind": source_kind,
                    "reason": "The current analyzer has no implementation of this rule",
                }
            source_hash = result["sha256"]
            # Historical line numbers cannot identify a branch in today's source.
            selected_signal = {
                **signal,
                "payload": {key: value for key, value in payload.items() if key != "rule_origin"},
            }
        presentation = _signal_implementation(result, selected_signal)
    except (
        ValueError,
        TypeError,
        OSError,
        EOFError,
        SyntaxError,
        RecursionError,
        AttributeError,
        ImportError,
        UnicodeError,
        tokenize.TokenError,
    ):
        return {
            "status": "unavailable",
            "source_kind": source_kind,
            "reason": (
                "Could not read the stored check code or verify its integrity."
                if snapshot
                else "The current analyzer source file cannot be read"
            ),
        }
    return {
        "status": "available",
        "sha256": source_hash,
        "source_kind": source_kind,
        "producer": (signal.get("producer") or bundle.get("producer")) if snapshot else None,
        **result,
        **presentation,
    }
