"""Bounded, display-only source context; original detection evidence stays intact.

Extraction is verified against the recorded evidence (mmap-bounded reads, excerpt match, syntax
scope, explicit `code_context_unavailable` reasons). Storage follows the shared layout: when a
`sast-summary` signal is present, identical contexts are stored once on it as `code_contexts`
(each with an `id`) and every signal points at them through `context_ids`; match positions stay
in each signal's evidence and the per-match highlight offsets in `context_highlights`.
Without a summary each signal keeps its own `code_contexts`.
"""

from __future__ import annotations

import ast
import io
import json
import mmap
import re
import subprocess
import sys
import tokenize
from array import array
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import tree_sitter_javascript
from hyena_contracts import Evidence, SignalEnvelope
from tree_sitter import Language, Parser

from hyena_sast.source_text import source_encoding

MAX_FILE_SCAN = 64_000_000
MAX_TOTAL_SCAN = 256_000_000
MAX_CONTEXT_CHARS = 16_000
MAX_TOTAL_CHARS = 512_000
MAX_INDEXED_LINES = 1_000_000
MAX_PARSE_BYTES = 128_000
# UTF-16/32 sources are transcoded to UTF-8 in memory so byte-oriented line indexing works.
MAX_TRANSCODE_BYTES = 1_000_000
_NEWLINE = re.compile(rb"\r\n|\r|\n")


class ContextUnavailable(ValueError):
    """A display limitation, never an analysis failure."""


def _blocks(source: str, suffix: str) -> list[tuple[int, int]]:
    """Read syntax only; package code is never imported or executed."""
    try:
        if suffix == ".py":
            return [
                (min([n.lineno, *(d.lineno for d in n.decorator_list)]), n.end_lineno)
                for n in ast.walk(ast.parse(source))
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.end_lineno
            ]
        if suffix in {".js", ".cjs", ".mjs", ".jsx"}:
            parser = Parser(Language(tree_sitter_javascript.language()))
            tree = parser.parse(source.encode("utf-8"))
            pending = [tree.root_node]
            ranges = []
            visited = 0
            while pending and visited < 100_000:
                node = pending.pop()
                visited += 1
                if node.type in {
                    "function_declaration",
                    "function_expression",
                    "arrow_function",
                    "generator_function_declaration",
                    "method_definition",
                }:
                    ranges.append((node.start_point.row + 1, node.end_point.row + 1))
                pending.extend(node.named_children)
            return ranges
    except (SyntaxError, ValueError, RecursionError):
        pass
    return []


def _scope(evidence: Evidence, blocks: list[tuple[int, int]]) -> tuple[int, int, int, int, str]:
    match = evidence.line_start or 1
    # Some detectors record the starting line but their excerpt spans several lines.
    last = max(
        evidence.line_end or match, match + (getattr(evidence, "excerpt", "") or "").count("\n")
    )
    containing = [(a, b) for a, b in blocks if a <= match and b >= last]
    a, b = (
        min(containing, key=lambda x: x[1] - x[0])
        if containing
        else (max(1, match - 10), last + 10)
    )
    start = a if b - a < 160 else max(a, match - 40)
    return start, min(b, start + 159), a, b, "function" if containing else "surrounding"


def _normalize(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


@lru_cache(maxsize=16)
def _function_blocks(source: str, suffix: str) -> list[tuple[int, int]]:
    if suffix == ".py":
        return _blocks(source, suffix)
    if suffix not in {".js", ".cjs", ".mjs", ".jsx"}:
        return []
    # Native parser failures must not terminate an analysis for a display attachment.
    # The child runs this trusted parser helper, never the supplied source.
    try:
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "--blocks", suffix],
            input=source.encode(),
            capture_output=True,
            timeout=1,
            check=False,
        )
        if result.returncode == 0:
            return [(int(a), int(b)) for a, b in json.loads(result.stdout)]
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        pass
    return []


class _Source:
    """Index line boundaries without copying large files or retaining their contents."""

    def __init__(
        self,
        data: mmap.mmap | bytes,
        size: int,
        suffix: str,
        evidence: list[Evidence],
        parse: bool = True,
        *,
        transcoded: bool = False,
    ):
        self.data = data
        self.limited = len(data) < size
        encoding = (
            tokenize.detect_encoding(io.BytesIO(data[:8192]).readline)[0]
            if suffix == ".py" and not transcoded
            else "utf-8"
        )
        self.encoding = "utf-8" if encoding == "utf-8-sig" else encoding
        blocks = (
            _function_blocks(_normalize(data[:].decode(self.encoding)).lstrip("\ufeff"), suffix)
            if parse and size <= MAX_PARSE_BYTES and len(data) == size
            else []
        )
        self.scopes = [_scope(item, blocks) for item in evidence]
        last = min(MAX_INDEXED_LINES, max(scope[1] for scope in self.scopes))
        self.starts = array("Q", [0])
        for found in _NEWLINE.finditer(data):
            self.starts.append(found.end())
            if len(self.starts) > last:
                break
        else:
            if self.starts[-1] < len(data):
                self.starts.append(len(data))
        if data.find(b"\0", 0, self.starts[-1]) >= 0:
            raise ContextUnavailable("not_text")

    def context(
        self, evidence: Evidence, scope: tuple[int, int, int, int, str], cap: int
    ) -> dict[str, Any]:
        match = evidence.line_start or 1
        if match >= len(self.starts):
            raise ContextUnavailable(
                "scan_limit"
                if self.limited or len(self.starts) > MAX_INDEXED_LINES
                else "location_not_found"
            )
        start, end, scope_start, scope_end, kind = scope
        end = min(end, len(self.starts) - 1)
        left, right = self.starts[start - 1], self.starts[end]
        hit_start, hit_end = self.starts[match - 1], self.starts[match]
        snippet = (getattr(evidence, "excerpt", "") or "").strip()
        if snippet:
            # Verify the recorded text, including multi-line and detector-shortened excerpts.
            needle = snippet[:4096]
            variants = [needle, needle.removesuffix("...").removesuffix("…")]
            hit_start = -1
            search_end = self.starts[
                min(end, max(evidence.line_end or match, match + needle.count("\n")))
            ]
            for variant in variants:
                for newline in ("\n", "\r\n", "\r"):
                    encoded = _normalize(variant).replace("\n", newline).encode(self.encoding)
                    if not encoded:
                        continue
                    hit_start = self.data.find(encoded, self.starts[match - 1], search_end)
                    if hit_start >= 0:
                        hit_end = hit_start + len(encoded)
                        break
                if hit_start >= 0:
                    break
            if hit_start < 0:
                raise ContextUnavailable("source_mismatch")
        else:
            hit_end = min(hit_end, hit_start + 1)
        # Read a bounded region around the match. Never truncate from the file's start.
        begin, finish = max(left, hit_start - cap * 4), min(right, hit_end + cap * 4)
        if self.encoding == "utf-8":
            while begin < hit_start and self.data[begin] & 0xC0 == 0x80:
                begin += 1
            while finish < len(self.data) and finish > hit_end and self.data[finish] & 0xC0 == 0x80:
                finish -= 1
        text = self.data[begin:finish].decode(self.encoding)
        anchor = len(self.data[begin:hit_start].decode(self.encoding))
        anchor_end = len(self.data[begin:hit_end].decode(self.encoding))
        cut = max(0, min(anchor - cap // 3, len(text) - cap))
        stop = min(len(text), cut + cap)
        if stop < anchor_end:
            cut, stop = anchor, min(len(text), anchor + cap)
        byte_start = begin + len(text[:cut].encode(self.encoding))
        byte_end = begin + len(text[:stop].encode(self.encoding))
        line_start = bisect_right(self.starts, byte_start)
        excerpt = _normalize(text[cut:stop]).rstrip("\n")
        if not excerpt.strip():
            raise ContextUnavailable("location_not_found")
        line_end = line_start + excerpt.count("\n")
        highlight_start = _normalize(text[cut : max(cut, anchor)])
        highlight_end = _normalize(text[cut : min(stop, anchor_end)])
        partial_start = byte_start > self.starts[line_start - 1]
        tail = self.starts[line_end] - byte_end
        partial_end = tail > 2 or bool(self.data[byte_end : self.starts[line_end]].strip(b"\r\n"))
        full_index = self.starts[-1] == len(self.data) and not self.limited
        known_scope_end = min(scope_end, len(self.starts) - 1) if full_index else scope_end
        return {
            "location": evidence.location,
            "line_start": line_start,
            "line_end": line_end,
            "match_start": match,
            "match_end": evidence.line_end or match,
            "excerpt": excerpt,
            "scope": kind,
            "scope_start": scope_start,
            "scope_end": known_scope_end,
            "partial_start": partial_start,
            "partial_end": partial_end,
            # JavaScript string offsets use UTF-16 code units, including astral characters.
            "highlight_start": len(highlight_start.encode("utf-16-le")) // 2,
            "highlight_end": len(highlight_end.encode("utf-16-le")) // 2,
            "truncated": byte_start > left
            or byte_end < right
            or start > scope_start
            or end < known_scope_end
            or (self.limited and byte_end == len(self.data)),
        }


def add_code_context(signals: Sequence[SignalEnvelope], root: Path) -> None:
    """Attach verified display context and explicit failure reasons; never change evidence."""
    root = root.resolve()
    summary = next(
        (signal for signal in signals if getattr(signal, "signal_type", None) == "sast-summary"),
        None,
    )
    shared: list[dict[str, Any]] = []
    shared_ids: dict[tuple, str] = {}
    groups: dict[str, list[tuple[SignalEnvelope, Evidence]]] = defaultdict(list)
    for signal in signals:
        signal.payload.pop("code_contexts", None)
        signal.payload.pop("context_ids", None)
        signal.payload.pop("context_highlights", None)
        signal.payload.pop("code_context_unavailable", None)
        if signal is summary:
            continue
        for evidence in signal.evidence:
            if evidence.line_start:
                groups[evidence.location].append((signal, evidence))
    budget, scan_budget = MAX_TOTAL_CHARS, MAX_TOTAL_SCAN

    def unavailable(signal: SignalEnvelope, evidence: Evidence, reason: str) -> None:
        signal.payload.setdefault("code_context_unavailable", []).append(
            {
                "location": evidence.location,
                "match_start": evidence.line_start,
                "match_end": evidence.line_end or evidence.line_start,
                "reason": reason,
            }
        )

    def attach(signal: SignalEnvelope, context: dict[str, Any]) -> int:
        """Store a context; returns the characters it cost (0 when it was already shared)."""
        if summary is None:
            signal.payload.setdefault("code_contexts", []).append(context)
            return len(context["excerpt"])
        # Match positions belong to the signal's evidence, and the excerpt may serve several
        # matches, so neither they nor the per-match highlight offsets key the shared context.
        # The highlight stays available per signal as `context_highlights`.
        match_fields = {"match_start", "match_end", "highlight_start", "highlight_end"}
        body = {k: v for k, v in context.items() if k not in match_fields}
        key = tuple(sorted(body.items()))
        reference = shared_ids.get(key)
        cost = 0
        if reference is None:
            reference = f"ctx-{len(shared) + 1}"
            shared_ids[key] = reference
            shared.append({"id": reference, **body})
            cost = len(body["excerpt"])
        references = signal.payload.setdefault("context_ids", [])
        if reference not in references:
            references.append(reference)
        signal.payload.setdefault("context_highlights", []).append(
            {
                "id": reference,
                "match_start": context["match_start"],
                "match_end": context["match_end"],
                "highlight_start": context["highlight_start"],
                "highlight_end": context["highlight_end"],
            }
        )
        return cost

    for index, (location, items) in enumerate(groups.items()):
        try:
            path = (root / location).resolve(strict=True)
            if not path.is_relative_to(root) or not path.is_file():
                raise ContextUnavailable("unavailable_file")
            if budget <= 0 or scan_budget <= 0:
                raise ContextUnavailable("context_limit" if budget <= 0 else "scan_limit")
            size = path.stat().st_size
            if size == 0:
                raise ContextUnavailable("location_not_found")
            length = min(size, MAX_FILE_SCAN, scan_budget)
            scan_budget -= length
            with (
                path.open("rb") as stream,
                mmap.mmap(stream.fileno(), length, access=mmap.ACCESS_READ) as data,
            ):
                unicode_encoding = source_encoding(bytes(data[:8192]))
                if unicode_encoding in {"utf-8", "utf-8-sig"}:
                    source = _Source(data, size, path.suffix, [e for _, e in items], index < 8)
                else:
                    # A BOM or NUL pattern says UTF-16/32; the file is text, not binary.
                    if size > MAX_TRANSCODE_BYTES or length < size:
                        raise ContextUnavailable("scan_limit")
                    text = bytes(data[:]).decode(unicode_encoding)
                    if "\0" in text:
                        raise ContextUnavailable("not_text")
                    utf8 = text.encode("utf-8")
                    source = _Source(
                        utf8,
                        len(utf8),
                        path.suffix,
                        [e for _, e in items],
                        index < 8,
                        transcoded=True,
                    )
                for (signal, evidence), scope in zip(items, source.scopes, strict=True):
                    try:
                        if budget <= 0:
                            raise ContextUnavailable("context_limit")
                        context = source.context(evidence, scope, min(MAX_CONTEXT_CHARS, budget))
                        budget -= attach(signal, context)
                    except ContextUnavailable as error:
                        unavailable(signal, evidence, str(error))
                    except (UnicodeError, LookupError):
                        unavailable(signal, evidence, "not_text")
        except ContextUnavailable as error:
            for signal, evidence in items:
                unavailable(signal, evidence, str(error))
        except FileNotFoundError:
            for signal, evidence in items:
                unavailable(signal, evidence, "missing_file")
        except (UnicodeError, SyntaxError, LookupError):
            for signal, evidence in items:
                unavailable(signal, evidence, "not_text")
        except (OSError, ValueError, RecursionError):
            for signal, evidence in items:
                unavailable(signal, evidence, "unavailable_file")
    if summary is not None and shared:
        summary.payload["code_contexts"] = shared


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "--blocks":
    if sys.platform != "win32":
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    source = sys.stdin.buffer.read(MAX_PARSE_BYTES + 1)
    print(
        json.dumps(_blocks(source.decode(), sys.argv[2]) if len(source) <= MAX_PARSE_BYTES else [])
    )
