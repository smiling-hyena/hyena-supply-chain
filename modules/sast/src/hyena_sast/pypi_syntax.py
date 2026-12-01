"""Parsing Python the analyzers can read, including syntax newer than the running interpreter.

The analyzers run on Python 3.12. Python 3.14 (PEP 758) allows several exception types
without parentheses -- `except A, B:` -- which 3.12 rejects, so a file using it was
skipped whole: no finding of any kind came from it. A package can also use the form
on purpose to keep a payload file out of static analysis.

The fallback wraps the bare list in parentheses, which is what that syntax means, and
parses again. Line numbers are unchanged; only columns on those `except` lines move by
one. It runs only when the source does not parse as written.
"""

from __future__ import annotations

import ast
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
from typing import Any

# ASTs are read-only analysis inputs. Bound their lifetime to one package scan;
# standalone parser calls keep their original behavior.
_PARSE_CACHE: ContextVar[dict | None] = ContextVar("python_parse_cache", default=None)
_MAX_CACHED_SOURCES = 512
_MAX_CACHED_SOURCE_CHARS = 1_000_000
# ponytail: cap retained source/AST memory; raise only after RSS and latency profiling.
_MAX_CACHED_TOTAL_CHARS = 1_000_000
_MAX_PACKAGE_FACT_ITEMS = 100_000
_MAX_FILE_FACT_ITEMS = 1_000_000


@dataclass
class _Facts:
    limit: int
    values: dict = field(default_factory=dict)
    items: int = 0


@dataclass
class _FileParse:
    source: str
    filename: str
    result: ast.Module | tuple | None = None


_FACT_CACHES: ContextVar[_Facts | None] = ContextVar("python_fact_caches", default=None)
_FILE_PARSE: ContextVar[_FileParse | None] = ContextVar("python_file_parse", default=None)
_ANALYSIS_MEMOS: ContextVar[dict | None] = ContextVar("python_analysis_memos", default=None)


def parsing_session(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        if _PARSE_CACHE.get() is not None:
            return function(*args, **kwargs)
        token = _PARSE_CACHE.set({})
        facts_token = _FACT_CACHES.set(_Facts(_MAX_PACKAGE_FACT_ITEMS))
        memo_token = _ANALYSIS_MEMOS.set({})
        try:
            return function(*args, **kwargs)
        finally:
            _ANALYSIS_MEMOS.reset(memo_token)
            _FACT_CACHES.reset(facts_token)
            _PARSE_CACHE.reset(token)

    return wrapped


@contextmanager
def file_analysis(source: str, filename: str):
    """Pin one file's parse and bounded structural facts until its passes finish."""

    parse_token = _FILE_PARSE.set(_FileParse(source, filename))
    facts_token = _FACT_CACHES.set(_Facts(_MAX_FILE_FACT_ITEMS))
    memo_token = _ANALYSIS_MEMOS.set({})
    try:
        yield
    finally:
        _ANALYSIS_MEMOS.reset(memo_token)
        _FACT_CACHES.reset(facts_token)
        _FILE_PARSE.reset(parse_token)


def analysis_memo(name: str, standalone: dict) -> dict:
    """Scope mutable analysis caches to the current file or package scan."""

    memos = _ANALYSIS_MEMOS.get()
    return standalone if memos is None else memos.setdefault(name, {})


def cached_mapping(function):
    """Reuse structural facts within a scan; callers get their own mapping."""

    @wraps(function)
    def wrapped(*args):
        caches = _FACT_CACHES.get()
        if caches is None:
            return function(*args)
        key = (function, args)
        if key in caches.values:
            value = caches.values[key]
        else:
            value = function(*args)
            weight = max(1, len(value))
            # Do not cycle through evictions when a file has many small scopes.
            # Existing entries remain reusable; oversized new facts stay uncached.
            if caches.items + weight <= caches.limit:
                caches.values[key] = value
                caches.items += weight
        return value if isinstance(value, tuple) else value.copy()

    return wrapped


@cached_mapping
def ast_nodes(tree: ast.AST) -> tuple[ast.AST, ...]:
    """Share the original breadth-first traversal of a read-only syntax tree."""

    return tuple(ast.walk(tree))


@cached_mapping
def parent_map(tree: ast.AST) -> dict[int, ast.AST]:
    return {
        id(child): parent for parent in ast_nodes(tree) for child in ast.iter_child_nodes(parent)
    }


_BARE_MULTI_EXCEPT = re.compile(
    r"^(?P<lead>[ \t]*except\*?[ \t]+)"
    r"(?P<types>[^\n():#=\[\]{}'\"]+?,[^\n():#=\[\]{}'\"]+?)"
    r"(?P<tail>[ \t]*:)",
    re.MULTILINE,
)


def parenthesise_bare_except(source: str) -> str:
    """`except A, B:` -> `except (A, B):`; everything else untouched."""

    return _BARE_MULTI_EXCEPT.sub(
        lambda match: f"{match['lead']}({match['types'].strip()}){match['tail']}",
        source,
    )


def parse_python(source: str, filename: str = "<unknown>", **kwargs: Any) -> ast.Module:
    """`ast.parse`, retried once with PEP 758 except lists parenthesised."""

    cache = _PARSE_CACHE.get()
    key = (source, filename)
    pinned = _FILE_PARSE.get()
    if kwargs or pinned is None or pinned.source != source or pinned.filename != filename:
        pinned = None
    if pinned is not None and pinned.result is not None:
        if isinstance(pinned.result, tuple):
            error_type, arguments = pinned.result
            raise error_type(*arguments)
        return pinned.result
    cacheable = cache is not None and not kwargs and len(source) <= _MAX_CACHED_SOURCE_CHARS
    if cache is not None and cacheable and key in cache:
        cached = cache[key]
        if pinned is not None:
            pinned.result = cached
        if isinstance(cached, tuple):
            error_type, arguments = cached
            raise error_type(*arguments)
        return cached

    def remember(value: ast.Module | tuple) -> None:
        if pinned is not None:
            pinned.result = value
        if cache is not None and cacheable:
            kept_chars = sum(len(item[0]) for item in cache)
            while cache and (
                len(cache) >= _MAX_CACHED_SOURCES
                or kept_chars + len(source) > _MAX_CACHED_TOTAL_CHARS
            ):
                first = next(iter(cache))
                kept_chars -= len(first[0])
                del cache[first]
            if len(source) > _MAX_CACHED_TOTAL_CHARS:
                return
            cache[key] = value

    try:
        tree = ast.parse(source, filename=filename, **kwargs)
    except SyntaxError as original:
        rewritten = parenthesise_bare_except(source)
        if rewritten == source:
            remember((type(original), original.args))
            raise
        try:
            tree = ast.parse(rewritten, filename=filename, **kwargs)
        except SyntaxError:
            remember((type(original), original.args))
            raise original from None
    remember(tree)
    return tree
