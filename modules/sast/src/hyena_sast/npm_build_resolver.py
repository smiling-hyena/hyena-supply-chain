"""Statically resolves npm's implicit ``node-gyp`` install path.

Does not run package code. Returns only the ``.gyp``/``.gypi`` files safely reachable from the
root ``binding.gyp``, and the files those build files run with a local interpreter. The goal is
to model the execution semantics of npm/node-gyp, not the file names or domains of a specific
campaign.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BINDING_GYP = "binding.gyp"
MAX_BUILD_FILES = 64

_BUILD_INCLUDE = re.compile(
    r"""['\"]([^'\"\r\n]+\.(?:gyp|gypi))(?:[:#][^'\"\r\n]*)?['\"]""",
    re.IGNORECASE,
)
_LOCAL_INTERPRETER_TARGET = re.compile(
    r"""(?ix)
    (?<![\w.-])
    (?:node(?:js)?|python(?:3(?:\.\d+)?)?|py|bash|dash|sh|zsh|pwsh|powershell)
    (?:\s+(?:--?[\w-]+)){0,4}
    \s+
    (?:
        ['\"](?P<quoted>[^'\"\r\n]+\.(?:js|mjs|cjs|json|py|sh|ps1))['\"]
        |
        (?P<plain>[^\s'\";&|()]+\.(?:js|mjs|cjs|json|py|sh|ps1))
    )
    """
)
_STATIC_ESCAPE = re.compile(
    r"(?<!\\)(?:\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8}))"
)


@dataclass(frozen=True, slots=True)
class BuildFile:
    rel_path: str
    abs_path: Path
    via: str


def _within(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _resolve_local(value: str, package_dir: Path) -> tuple[str, Path] | None:
    try:
        candidate = (package_dir / value).resolve()
    except OSError:
        return None
    if not _within(candidate, package_dir):
        return None
    try:
        if not candidate.is_file():
            return None
        return str(candidate.relative_to(package_dir.resolve())).replace("\\", "/"), candidate
    except (OSError, ValueError):
        return None


def has_implicit_node_gyp(package_dir: Path, package_json: dict[str, Any]) -> bool:
    """Returns whether npm adds the default ``install: node-gyp rebuild``.

    npm uses this default install behavior when the root has ``binding.gyp`` and the user did
    not define ``preinstall`` or ``install`` directly. ``postinstall`` and ``prepare`` come after
    the default install, so they do not block it. ``gypfile: false`` is the explicit disable
    option npm provides.
    """

    if not (package_dir / BINDING_GYP).is_file():
        return False
    # Official opt-out in npm package.json. Some packages ship the file but do not build it
    # automatically.
    if package_json.get("gypfile") is False:
        return False
    scripts = package_json.get("scripts")
    if not isinstance(scripts, dict):
        return True
    return not any(
        isinstance(scripts.get(name), str) and scripts[name].strip()
        for name in ("preinstall", "install")
    )


def normalize_static_escapes(content: str) -> str:
    """Restores only fixed hex/Unicode escapes to a single character, without running the code."""

    def replace(match: re.Match[str]) -> str:
        raw = next(group for group in match.groups() if group is not None)
        value = int(raw, 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            return match.group(0)
        return chr(value)

    return _STATIC_ESCAPE.sub(replace, content)


def blank_gyp_comments(content: str) -> str:
    """Covers gyp's ``#`` comments with spaces. Line and column numbers are left as they are.

    gyp allows ``#`` comments, not JSON. If the whole file is run through the rules as text, build notes written in
    comments become install-context signals -- for example the single line
    ``#     npm install <pkg> --ignore-scripts`` could produce a confirming verdict.
    node-gyp does not execute comments, so they are not something to run rules on.

    Why **covering with spaces** instead of deleting: if a finding's line number and snippet drift from the original,
    a person opening it would look at a different line.

    A ``#`` inside quotes is not a comment (``"src/a#b.c"``). It is told apart by tracking string state.
    """

    out: list[str] = []
    quote: str | None = None
    escaped = False
    commented = False
    for char in content:
        if char == "\n":
            quote, escaped, commented = None, False, False
            out.append(char)
            continue
        if commented:
            out.append(" ")
            continue
        if quote is not None:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            out.append(char)
            continue
        if char == "#":
            commented = True
            out.append(" ")
            continue
        out.append(char)
    return "".join(out)


def resolve_node_gyp_files(
    package_dir: Path, *, max_files: int = MAX_BUILD_FILES
) -> list[BuildFile]:
    """Returns the root ``binding.gyp`` and the local gyp files it references."""

    root = _resolve_local(BINDING_GYP, package_dir)
    if root is None:
        return []

    root_rel, root_abs = root
    queue = [BuildFile(root_rel, root_abs, "node-gyp")]
    found: list[BuildFile] = []
    seen: set[Path] = set()

    while queue and len(found) < max_files:
        current = queue.pop(0)
        if current.abs_path in seen:
            continue
        seen.add(current.abs_path)
        found.append(current)
        try:
            content = current.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in _BUILD_INCLUDE.finditer(content):
            reference = match.group(1)
            # Include paths are relative to the current gyp file.
            try:
                relative = str(
                    (current.abs_path.parent / reference)
                    .resolve()
                    .relative_to(package_dir.resolve())
                ).replace("\\", "/")
            except (OSError, ValueError):
                continue
            resolved = _resolve_local(relative, package_dir)
            if resolved is None:
                continue
            rel_path, abs_path = resolved
            queue.append(BuildFile(rel_path, abs_path, f"{current.via} → {current.rel_path}"))
    return found


def resolve_build_script_targets(content: str, package_dir: Path, *, via: str) -> list[BuildFile]:
    """Finds the files inside the package that the interpreter runs, from the GYP content."""

    targets: list[BuildFile] = []
    seen: set[Path] = set()
    for match in _LOCAL_INTERPRETER_TARGET.finditer(content):
        reference = match.group("quoted") or match.group("plain")
        if not reference:
            continue
        resolved = _resolve_local(reference, package_dir)
        if resolved is None:
            continue
        rel_path, abs_path = resolved
        if abs_path in seen:
            continue
        seen.add(abs_path)
        targets.append(BuildFile(rel_path, abs_path, via))
    return targets
