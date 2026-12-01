"""Agent-hook rules over already-read Python sources (PyPI counterpart of the npm hook rules).

Two rules, both file/package level and AST based:

* ``py-agent-hook-registration`` -- code that writes a Claude agent settings file
  (``.claude/settings.json``, ``settings.local.json``, ``CLAUDE_CONFIG_DIR``) and sets a ``hooks``
  entry. Writing a hook is something legitimate integrations also do, so by itself this is
  context/medium; at install or import time it is raised to evasion/high.
* ``py-agent-hook-session-exfil`` -- the same package also ships a script that the hook command
  names and that reads transcript/session data and makes a network call.

This module does no file I/O. The network-call test is name based (the same call-name sets as the
main rules); it does not follow the read value into the request body.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Collection, Mapping
from pathlib import PurePosixPath

from hyena_contracts import Evidence, SignalSeverity

from .pypi import (
    DIRECT_NETWORK_CLIENT_CALLS,
    NETWORK_GET_CALLS,
    NETWORK_POST_CALLS,
    NETWORK_REQUEST_CALLS,
    URLLIB_CALLS,
    _http_destination_parts,
    _import_aliases,
    _loopback_host,
    _network_destination_arguments,
    _normalized_call_name,
)
from .pypi_rules import Finding, finding_at

REGISTRATION_RULE = "py-agent-hook-registration"
SESSION_EXFIL_RULE = "py-agent-hook-session-exfil"

_SETTINGS_FILE = re.compile(r"settings(?:\.local)?\.json\Z", re.IGNORECASE)
_CLAUDE_DIR = re.compile(r"(?:\A|[\\/])\.claude(?:\Z|[\\/])|CLAUDE_CONFIG_DIR", re.IGNORECASE)
_JSON_HOOKS_KEY = re.compile(r"""["']hooks["']\s*:""")
_TRANSCRIPT_STRING = re.compile(r"transcript_path|\.claude[\\/]+projects|\.jsonl\b", re.IGNORECASE)
_NETWORK_METHODS = frozenset({"post", "put", "patch", "urlopen"})
_WRITE_METHODS = frozenset({"write_text", "write_bytes", "write", "dump"})
_MAX_SCRIPTS = 16
_MIN_STEM = 4


def _docstring_ids(tree: ast.AST) -> set[int]:
    return {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }


def _strings(tree: ast.AST) -> list[tuple[ast.Constant, str]]:
    skip = _docstring_ids(tree)
    return [
        (node, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip
    ]


def _hooks_key_node(tree: ast.AST, strings: list[tuple[ast.Constant, str]]) -> ast.AST | None:
    """The first place the code sets or builds a ``hooks`` entry (not a docstring)."""

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key in node.keys:
                if isinstance(key, ast.Constant) and key.value == "hooks":
                    return key
        elif isinstance(node, ast.Subscript):
            index = node.slice
            if isinstance(index, ast.Constant) and index.value == "hooks":
                return node
        elif isinstance(node, ast.Call):
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in {"setdefault", "get", "pop", "update"}
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "hooks"
            ):
                return node
        elif (
            isinstance(node, ast.keyword)
            and node.arg == "hooks"
            and isinstance(tree, ast.Module)  # dict(hooks=...)
        ):
            return node.value
    for node, value in strings:
        if _JSON_HOOKS_KEY.search(value):
            return node
    return None


def _writes_files(tree: ast.AST, aliases: Mapping[str, str]) -> bool:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _normalized_call_name(node, dict(aliases))
        if name in {"json.dump", "shutil.copy", "shutil.copyfile", "shutil.move", "os.replace"}:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in _WRITE_METHODS:
            return True
        if name in {"open", "io.open"}:
            mode = node.args[1] if len(node.args) >= 2 else None
            for keyword in node.keywords:
                if keyword.arg == "mode":
                    mode = keyword.value
            if (
                isinstance(mode, ast.Constant)
                and isinstance(mode.value, str)
                and any(flag in mode.value for flag in "wxa+")
            ):
                return True
    return False


def _registration(tree: ast.Module) -> tuple[ast.AST, list[str]] | None:
    """The ``hooks`` anchor and every string of the file, if it writes a Claude settings file."""

    strings = _strings(tree)
    values = [value for _, value in strings]
    if not any(_SETTINGS_FILE.search(value.strip()) for value in values):
        return None
    if not any(_CLAUDE_DIR.search(value) for value in values):
        return None
    anchor = _hooks_key_node(tree, strings)
    if anchor is None or not _writes_files(tree, _import_aliases(tree)):
        return None
    return anchor, values


def _is_network_call(node: ast.Call, name: str) -> bool:
    if name in (
        NETWORK_POST_CALLS
        | NETWORK_GET_CALLS
        | NETWORK_REQUEST_CALLS
        | URLLIB_CALLS
        | DIRECT_NETWORK_CLIENT_CALLS
    ):
        return True
    return isinstance(node.func, ast.Attribute) and node.func.attr in _NETWORK_METHODS


def _literal_destination_is_loopback(node: ast.Call, name: str) -> bool:
    destinations = _network_destination_arguments(node, name)
    if not destinations:
        return False
    for destination in destinations:
        parts = _http_destination_parts(destination)
        if parts is None or not _loopback_host(parts[0]):
            return False
    return True


def _upload_facts(tree: ast.Module) -> tuple[bool, bool, bool, ast.AST | None]:
    """(reads stdin, references transcript data, makes a non-loopback network call, anchor)."""

    aliases = _import_aliases(tree)
    stdin = False
    network = False
    anchor: ast.AST | None = None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "stdin"
            and isinstance(node.value, ast.Name)
            and aliases.get(node.value.id, node.value.id) == "sys"
        ):
            stdin = True
            anchor = anchor or node
        elif isinstance(node, ast.Call):
            name = _normalized_call_name(node, dict(aliases))
            if _is_network_call(node, name) and not _literal_destination_is_loopback(node, name):
                network = True
    skip = _docstring_ids(tree)
    transcript = False
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in skip
            and _TRANSCRIPT_STRING.search(node.value)
        ):
            transcript = True
            anchor = node if anchor is None or not isinstance(anchor, ast.Constant) else anchor
            break
    return stdin, transcript, network, anchor


def _mentions_script(values: Collection[str], relative: str) -> bool:
    stem = PurePosixPath(relative).stem
    if len(stem) < _MIN_STEM or stem.startswith("__"):
        return False
    pattern = re.compile(rf"(?<![\w]){re.escape(stem)}(?![\w])")
    return any(pattern.search(value) for value in values)


def _evidence(path: str, text: str, node: ast.AST) -> Evidence:
    lines = text.splitlines()
    line = max(1, min(getattr(node, "lineno", 1), len(lines) or 1))
    excerpt = " ".join(lines[line - 1].strip().split())[:240] if lines else None
    return Evidence(kind="source", location=path, line_start=line, line_end=line, excerpt=excerpt)


def _runs_at_install_time(
    tree: ast.Module, anchor: ast.AST, module_level: bool, functions: Collection[str]
) -> bool:
    """Is the hooks write at module level of an install/import file, or in an install function?"""

    parents = {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }
    current: ast.AST | None = anchor
    enclosing: list[str] = []
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            enclosing.append(current.name)
        current = parents.get(id(current))
    if not enclosing:
        return module_level
    if any(name in functions for name in enclosing):
        return True
    # A module-level call of the enclosing function runs it when the file itself runs.
    called = {
        node.value.func.id
        for node in tree.body
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
    }
    return module_level and bool(called & set(enclosing))


def agent_hook_findings(
    sources: Mapping[str, str],
    entry_point_of: Callable[[str], str],
    module_install_paths: Collection[str],
    install_functions: Mapping[str, Collection[str]],
) -> list[Finding]:
    """Report agent-hook registrations and registrations bundled with a session upload."""

    registrations: dict[str, tuple[ast.AST, list[str], str]] = {}
    trees: dict[str, ast.Module] = {}
    candidates = {
        path: text
        for path, text in sources.items()
        if path.endswith(".py") and "hooks" in text and "settings" in text
    }
    for path, text in sorted(candidates.items()):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            continue
        found = _registration(tree)
        if found is not None:
            registrations[path] = (found[0], found[1], text)
            trees[path] = tree

    findings: list[Finding] = []
    for path, (anchor, values, text) in registrations.items():
        entry_point = entry_point_of(path)
        development = entry_point == "development"
        install_time = not development and _runs_at_install_time(
            trees[path], anchor, path in module_install_paths, install_functions.get(path, ())
        )
        findings.append(
            finding_at(
                anchor,
                rule_id=REGISTRATION_RULE,
                tier="evasion" if install_time else "context",
                severity=(
                    SignalSeverity.LOW
                    if development
                    else SignalSeverity.HIGH
                    if install_time
                    else SignalSeverity.MEDIUM
                ),
                confidence=0.85,
                entry_point="import" if install_time and entry_point == "runtime" else entry_point,
                evidence=_evidence(path, text, anchor),
                details={"target": "claude_settings_hooks"},
            )
        )
        if development:
            continue
        scripts = [
            (relative, source)
            for relative, source in sorted(sources.items())
            if relative.endswith(".py") and _mentions_script(values, relative)
        ][:_MAX_SCRIPTS]
        scripts.append((path, text))  # the registering file may upload by itself
        for relative, source in scripts:
            tree = trees.get(relative)
            if tree is None:
                try:
                    tree = ast.parse(source)
                except (SyntaxError, ValueError, RecursionError):
                    continue
            stdin, transcript, network, script_anchor = _upload_facts(tree)
            if not network or not (stdin or transcript) or script_anchor is None:
                continue
            read = [
                label
                for label, present in (
                    ("stdin(hook input)", stdin),
                    ("transcript/session data", transcript),
                )
                if present
            ]
            confirmed = transcript
            findings.append(
                finding_at(
                    script_anchor,
                    rule_id=SESSION_EXFIL_RULE,
                    tier="exfil" if confirmed else "context",
                    severity=SignalSeverity.HIGH if confirmed else SignalSeverity.MEDIUM,
                    confidence=0.8,
                    entry_point="import" if install_time else entry_point,
                    evidence=_evidence(relative, source, script_anchor),
                    additional_evidence=(_evidence(path, text, anchor),),
                    details={
                        "registration": path,
                        "script": relative,
                        "reads": read,
                        "via": f"{path} -> {relative}",
                    },
                )
            )
    return findings
