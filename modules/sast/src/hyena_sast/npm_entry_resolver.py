"""Collects the files reachable from the package entry (`main` / `bin` / `exports`) -- the stage-2 scan scope.

## How it differs from stage 1

| | Starting point | When it runs |
| --- | --- | --- |
| Stage 1 | the install hooks in `package.json` | automatically on `npm install` alone |
| Stage 2 | `main` / `bin` / `exports` | when the package is **imported** |

Stage 1 is certain, but with no hooks it sees nothing. A malicious package without hooks is as good as unscanned,
yet goes out as `benign`.

## Limits (intended)

- **Only relative paths are followed.** A dependency such as `require('lodash')` is not this package's code.
- **A dynamic `require(variable)` cannot be followed.** It needs value tracking.
- **It works per file.** It does not determine which function is actually called.

Signals from here **should be trusted less** than those from install hooks. A `child_process.spawn` in library
code is ordinary code. That handling is done by `escalates_outside_install` in `npm_patterns.py` and
`analyzer.decide_verdict`.
"""

from __future__ import annotations

import codecs
import os
import re
import stat
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hyena_sast.npm_lexer import mask_spans
from hyena_sast.source_text import source_encoding

# require('./x') / import ... from './x' / import('./x') / import './x' (side-effect import)
_RELATIVE_REF = re.compile(
    r"""(?:require|import)\s*\(\s*['"](\.[^'"]*)['"]\s*\)|from\s+['"](\.[^'"]*)['"]|"""
    r"""(?<![\w$.])import\s*['"](\.[^'"]*)['"]"""
)

_EXTENSIONS = (".js", ".mjs", ".cjs", ".json", ".node")
_INDEX_NAMES = tuple(f"index{extension}" for extension in _EXTENSIONS)

DEFAULT_ENTRY_DEPTH = 10
# Upper limit on files to follow in one package. Prevents a runaway on large bundled packages.
MAX_ENTRY_FILES = 400
MAX_RESOLVE_FILE_BYTES = 100 * 1024 * 1024
MAX_RESOLVE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_RESOLUTION_ISSUES = 100
_BINARY_SNIFF_BYTES = 8192
_READ_CHUNK_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class EntryFile:
    rel_path: str
    abs_path: Path
    via: str
    # Whether the preceding file starts this file as a child node process and chains to it
    # (the `spawn('node', ['./x.js'])` shape).
    spawned: bool = False


@dataclass(frozen=True, slots=True)
class ResolutionIssue:
    path: str
    reason: str
    via: str
    reference: str | None = None
    detail: str = ""


@dataclass
class ResolutionState:
    """One package's resolver-only read budget and bounded, non-verdict diagnostics.

    Share this across hook and runtime walks. Bytes actually returned by reads,
    including binary probes and reads preceding an error, count toward the budget.
    It is deliberately separate from the pattern scanner's byte accounting.
    """

    max_file_bytes: int = MAX_RESOLVE_FILE_BYTES
    max_total_bytes: int = MAX_RESOLVE_TOTAL_BYTES
    bytes_read: int = field(default=0, init=False)
    issues: list[ResolutionIssue] = field(default_factory=list, init=False)
    issues_dropped: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if self.max_file_bytes < 0 or self.max_total_bytes < 0:
            raise ValueError("resolver read limits must not be negative")

    def note(
        self,
        path: str,
        reason: str,
        via: str,
        reference: str | None = None,
        detail: str = "",
    ) -> None:
        if len(self.issues) < MAX_RESOLUTION_ISSUES:
            self.issues.append(ResolutionIssue(path, reason, via, reference, detail))
        else:
            self.issues_dropped += 1


@dataclass
class _Walk:
    files: list[EntryFile] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)
    # Raw text of the root package.json (read once, when checking bytecode compile
    # references). None means not read yet.
    manifest: str | None = None


_MAX_MANIFEST_BYTES = 1024 * 1024


def _real_reference(text: str, position: int | None) -> bool:
    """Whether a reference found by regex is outside comments and strings. A reference resolved from the syntax tree (`position=None`) counts as true."""

    if position is None:
        return True
    from hyena_sast.npm_jsast import classify

    site = classify(text, position)
    return not site.comment and not site.string


def _bytenode_source(
    reference: str, base: Path, root: Path, state: ResolutionState, source: str, via: str
) -> tuple[str, Path] | None:
    """The original with the same name as `x.jsc` (`x.cjs`, `x.js`)."""

    for suffix in (".cjs", ".js"):
        resolved = _resolve(
            reference[:-4] + suffix, base, root, state=state, source=source, via=via
        )
        if resolved is not None:
            return resolved
    return None


def _compiles(source_rel: str, text: str, root: Path, walk: _Walk) -> bool:
    """Whether this package compiles that original with bytenode: the original name appears in the calling file or in package.json."""

    name = source_rel.rsplit("/", 1)[-1]
    if name in text:
        return True
    if walk.manifest is None:
        try:
            manifest = root / "package.json"
            walk.manifest = (
                manifest.read_text(encoding="utf-8", errors="replace")
                if manifest.is_file() and manifest.stat().st_size <= _MAX_MANIFEST_BYTES
                else ""
            )
        except OSError:
            walk.manifest = ""
    return "bytenode" in walk.manifest and name in walk.manifest


def _resolve(
    reference: str,
    base: Path,
    root: Path,
    *,
    state: ResolutionState,
    source: str,
    via: str,
    case_fallback: bool = False,
) -> tuple[str, Path] | None:
    """Resolve `./x` to a real file, following node's resolution order.

    With `case_fallback`, if no exact name exists, look in the same order for a file that differs only in case
    (`npm_script_resolver.case_variant`). Used only for entry points (`main`, `bin`, `exports`).
    """

    try:
        resolved_root = root.resolve()
        candidate = (base / reference).resolve()
    except (OSError, RuntimeError, ValueError) as error:
        state.note(source, "unresolvable-reference", via, reference, type(error).__name__)
        return None
    if not candidate.is_relative_to(resolved_root):
        state.note(source, "outside-root", via, reference)
        return None
    # Node looks at the exact filename first and appends an extension if it is missing (it
    # does not replace one).
    options: list[Path] = [candidate]
    options.extend(Path(f"{candidate}{extension}") for extension in _EXTENSIONS)
    options.extend(candidate / name for name in _INDEX_NAMES)
    reason, detail = "reference-not-found", ""
    for option in options:
        try:
            if not option.resolve().is_relative_to(resolved_root):
                reason = "outside-root"
                continue
            if stat.S_ISREG(option.stat().st_mode):
                return str(option.relative_to(resolved_root)).replace("\\", "/"), option
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, RuntimeError, ValueError) as error:
            reason, detail = "unresolvable-reference", type(error).__name__
    if case_fallback:
        from hyena_sast.npm_script_resolver import case_variant

        for option in options:
            variant = case_variant(option)
            if variant is None:
                continue
            try:
                if variant.resolve().is_relative_to(resolved_root):
                    return variant.relative_to(resolved_root).as_posix(), variant
            except (OSError, RuntimeError, ValueError):
                continue
    state.note(source, reason, via, reference, detail)
    return None


def _binary_prefix(head: bytes) -> bool:
    # High-bit UTF-8 bytes are not by themselves binary. Unknown encodings are
    # reported separately by the strict incremental decoder below.
    if source_encoding(head).startswith(("utf-16", "utf-32")):
        return False
    controls = sum(
        (byte < 0x20 and byte not in b"\t\n\r\f\v\b\x1b") or byte == 0x7F for byte in head
    )
    return b"\0" in head or controls > len(head) * 0.30


def _read_source(
    root: Path,
    path: Path,
    relative: str,
    via: str,
    state: ResolutionState,
) -> str | None:
    """Read a regular, in-root text file only after size and prefix checks.

    No unbounded read or one-byte budget overshoot is needed: fstat validates the
    opened file before and after reading exactly its observed size. Partial reads
    and failed decoding never yield a misleading partial reference set.
    """

    try:
        resolved = path.resolve()
        if not resolved.is_relative_to(root.resolve()):
            state.note(relative, "outside-root", via)
            return None
        before = resolved.stat()
        if not stat.S_ISREG(before.st_mode):
            state.note(relative, "not-regular-file", via)
            return None
        size = before.st_size
        if size > state.max_file_bytes:
            state.note(relative, "file-size-limit", via)
            return None
        if size > state.max_total_bytes - state.bytes_read:
            state.note(relative, "read-budget-exceeded", via)
            return None

        def signature(info: os.stat_result) -> tuple[int, int, int, int]:
            return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

        # Unbuffered reads prevent implicit prefetch beyond the requested budget.
        with resolved.open("rb", buffering=0) as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or signature(opened) != signature(before):
                state.note(relative, "file-changed", via)
                return None

            def read_part(length: int) -> bytes:
                parts: list[bytes] = []
                while length:
                    part = handle.read(min(length, _READ_CHUNK_BYTES))
                    if not part:
                        raise EOFError("source shortened while reading")
                    state.bytes_read += len(part)
                    parts.append(part)
                    length -= len(part)
                return b"".join(parts)

            head = read_part(min(size, _BINARY_SNIFF_BYTES))
            if _binary_prefix(head):
                state.note(relative, "binary-file", via)
                return None
            remaining = size - len(head)
            decoder = codecs.getincrementaldecoder(source_encoding(head))("strict")
            text = [decoder.decode(head, final=remaining == 0)]
            while remaining:
                part = read_part(min(remaining, _READ_CHUNK_BYTES))
                remaining -= len(part)
                text.append(decoder.decode(part, final=remaining == 0))
            if signature(os.fstat(handle.fileno())) != signature(opened):
                state.note(relative, "file-changed", via)
                return None
        return "".join(text)
    except UnicodeError as error:
        state.note(relative, "decode-failed", via, detail=type(error).__name__)
    except EOFError:
        state.note(relative, "file-changed", via)
    except (OSError, RuntimeError, ValueError) as error:
        state.note(relative, "read-failed", via, detail=type(error).__name__)
    return None


def _entry_specs(package_json: dict[str, Any]) -> list[tuple[str, str]]:
    """(entry name, relative path) list. The caller removes duplicates with `seen`."""

    specs: list[tuple[str, str]] = []

    main = package_json.get("main")
    if isinstance(main, str) and main:
        specs.append(("main", main))

    binary = package_json.get("bin")
    if isinstance(binary, str) and binary:
        specs.append(("bin", binary))
    elif isinstance(binary, dict):
        specs.extend(("bin", value) for value in binary.values() if isinstance(value, str))

    # exports is a string or nested conditional objects. Only strings are walked.
    def walk_exports(node: Any) -> None:
        if isinstance(node, str):
            specs.append(("exports", node))
        elif isinstance(node, dict):
            for value in node.values():
                walk_exports(value)
        elif isinstance(node, list):
            for value in node:
                walk_exports(value)

    walk_exports(package_json.get("exports"))

    # If none of these exist, node uses index.js.
    if not specs:
        specs.append(("main", "./index.js"))
    return specs


def resolve_entry_files(
    package_dir: Path,
    package_json: dict[str, Any],
    *,
    depth: int = DEFAULT_ENTRY_DEPTH,
    max_files: int = MAX_ENTRY_FILES,
    state: ResolutionState | None = None,
) -> list[EntryFile]:
    """List of files reached from the entry by following relative imports.

    Pass a state to inspect omitted expansions separately from a valid file with
    no relative references. The list return type and BFS ordering are unchanged.
    """

    if state is None:
        state = ResolutionState()
    seeds: list[tuple[str, Path, str]] = []
    seen: set[str] = set()
    for entry_name, spec in _entry_specs(package_json):
        reference = spec if spec.startswith(".") else f"./{spec}"
        resolved = _resolve(
            reference,
            package_dir,
            package_dir,
            state=state,
            source="package.json",
            via=entry_name,
            case_fallback=True,
        )
        if resolved is None:
            continue
        rel_path, abs_path = resolved
        if rel_path in seen:
            continue
        seen.add(rel_path)
        seeds.append((rel_path, abs_path, entry_name))
    return resolve_from_files(package_dir, seeds, depth=depth, max_files=max_files, state=state)


def resolve_from_files(
    root: Path,
    seeds: list[tuple[str, Path, str]],
    *,
    depth: int = DEFAULT_ENTRY_DEPTH,
    max_files: int = MAX_ENTRY_FILES,
    state: ResolutionState | None = None,
) -> list[EntryFile]:
    """The list of files reached by following relative imports from the given files.

    ## Why it was split out
    Stage 1 (install hooks) looked **only at the file the command points at** and did not follow the files
    it `require`s (depth 1). So a `postinstall: node scripts/setup.js` that
    `require('./payload')`s went out as benign wholesale, and `payload.js` was in neither
    `scanned` nor `skipped`, so even the `decide_verdict` guard "do not cut off as benign if there is a blind spot"
    did not fire.

    It uses **the same BFS** as entry resolution with only the starting points changed. The caller passes `via` (= the hook name),
    so the reached files **keep the hook context** -- otherwise install-context files are wrongly attributed
    to `runtime` and demoted to `context`.
    """

    from hyena_sast.npm_observations import SPAWN_HINT, spawned_node_scripts

    if state is None:
        state = ResolutionState()
    walk = _Walk()
    frontier: deque[tuple[str, Path, str, int, bool]] = deque()
    for rel_path, abs_path, via in seeds:
        if rel_path in walk.seen:
            continue
        walk.seen.add(rel_path)
        frontier.append((rel_path, abs_path, via, 0, False))

    while frontier and len(walk.files) < max_files:
        rel_path, abs_path, via, level, spawned = frontier.popleft()
        walk.files.append(EntryFile(rel_path=rel_path, abs_path=abs_path, via=via, spawned=spawned))
        if level >= depth:
            state.note(rel_path, "depth-limit", via)
            continue
        if abs_path.suffix not in ("", ".js", ".mjs", ".cjs"):
            state.note(rel_path, "unsupported-source", via)
            continue
        text = _read_source(root, abs_path, rel_path, via, state)
        if text is None:
            continue
        # A `require('./x')` inside a comment is not executed.
        references: list[tuple[str, int | None]] = []
        for match in _RELATIVE_REF.finditer(mask_spans(text)):
            reference = match.group(1) or match.group(2) or match.group(3)
            if reference:
                references.append((reference, match.start()))
        loader: bool | None = None
        if ".jsc" in text:
            from hyena_sast.npm_observations import bytecode_references, loads_bytenode

            loader = loads_bytenode(text)
            if loader:
                # Bytecode paths held in a variable or built with
                # `path.join(__dirname, …)`. They are resolved from the syntax
                # tree as
                # arguments of real calls, so the comment and string checks are
                # not repeated.
                listed = {reference for reference, _ in references}
                references.extend(
                    (reference, None)
                    for reference in bytecode_references(text)
                    if reference not in listed
                )
        # A script started as a child node process also runs in the same entry point
        # context. It is resolved from the syntax tree as an
        # argument of a real call, so the comment and string checks are not repeated.
        launched: list[tuple[str, Path]] = []
        if SPAWN_HINT.search(text):
            launched = [
                (reference, abs_path.parent if from_file_dir else root)
                for reference, from_file_dir in spawned_node_scripts(text)
            ]
        for reference, position, base, launch in [
            *((reference, position, abs_path.parent, False) for reference, position in references),
            *((reference, None, base, True) for reference, base in launched),
        ]:
            resolved = _resolve(
                reference,
                base,
                root,
                state=state,
                source=rel_path,
                via=via,
            )
            targets: list[tuple[tuple[str, Path], bool]] = []
            if resolved is not None:
                targets.append((resolved, False))
            if reference.endswith(".jsc") and loader and _real_reference(text, position):
                source = _bytenode_source(reference, base, root, state, rel_path, via)
                # Without a `.jsc`, what runs is the original. Even with a `.jsc`,
                # if this package compiles that original
                # (`compileFile` in the same file, `bytenode -c` in an install
                # script), the two are the same code.
                if source is not None and (
                    resolved is None or _compiles(source[0], text, root, walk)
                ):
                    targets.append((source, True))
            for (next_rel, next_abs), inferred in targets:
                if next_rel in walk.seen:
                    continue
                walk.seen.add(next_rel)
                note = " (inferred bytenode source)" if inferred else ""
                frontier.append(
                    (next_rel, next_abs, f"{via} → {rel_path}{note}", level + 1, launch)
                )

    for rel_path, _, via, _, _ in frontier:
        state.note(rel_path, "file-count-limit", via)
    return walk.files
