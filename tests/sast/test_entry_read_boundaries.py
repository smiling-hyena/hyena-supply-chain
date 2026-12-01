"""Bounded reads over inert local fixtures; fixture source is never executed."""

import json
from pathlib import Path

import hyena_sast.analyzer as analyzer
import hyena_sast.npm_entry_resolver as resolver
import pytest


def _write(root: Path, name: str, data: bytes = b"") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("name", ["entry.js", "launcher"])
def test_binary_contents_do_not_create_dependency_edges(tmp_path, name):
    _write(tmp_path, name, b"\0require('./child');")
    _write(tmp_path, "child.js")
    files = resolver.resolve_entry_files(tmp_path, {"main": name})
    assert [file.rel_path for file in files] == [name]


@pytest.mark.parametrize("name", ["entry.js", "launcher"])
def test_resolver_does_not_use_unbounded_text_reads(tmp_path, monkeypatch, name):
    _write(tmp_path, name, b"require('./child');")
    _write(tmp_path, "child.js")
    original = Path.read_text
    unbounded = []

    def record(path, *args, **kwargs):
        unbounded.append(path.name)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", record)
    files = resolver.resolve_entry_files(tmp_path, {"main": name})
    assert [file.rel_path for file in files] == [name, "child.js"]
    assert unbounded == []


@pytest.fixture
def reads(monkeypatch):
    """Record requested and delivered bytes, including the binary prefix probe."""
    original = Path.open
    events = []

    class Reader:
        def __init__(self, path, handle):
            self.path = path
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.handle.close()

        def fileno(self):
            return self.handle.fileno()

        def read(self, size=-1):
            assert size >= 0, "resolver must always bound the read request"
            data = self.handle.read(size)
            events.append((self.path.name, size, len(data)))
            return data

    def open_file(path, mode="r", *args, **kwargs):
        handle = original(path, mode, *args, **kwargs)
        return Reader(path, handle) if mode == "rb" else handle

    monkeypatch.setattr(Path, "open", open_file)
    return events


@pytest.mark.parametrize("name", ["entry.js", "launcher"])
@pytest.mark.parametrize("size", [63, 64, 65])
def test_file_read_limit_is_inclusive(tmp_path, reads, name, size):
    _write(tmp_path, name, b"require('./child');".ljust(size, b" "))
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState(max_file_bytes=64, max_total_bytes=64)
    files = resolver.resolve_entry_files(tmp_path, {"main": name}, state=state)
    expected = [name, "child.js"] if size <= 64 else [name]
    assert [file.rel_path for file in files] == expected
    assert state.bytes_read == (size if size <= 64 else 0)
    assert sum(delivered for _, _, delivered in reads) == state.bytes_read
    assert [issue.reason for issue in state.issues] == ([] if size <= 64 else ["file-size-limit"])
    if size > 64:
        assert reads == []


@pytest.mark.parametrize("budget", [63, 64, 65])
def test_total_budget_preserves_order_and_does_not_overread(tmp_path, reads, budget):
    a = _write(tmp_path, "a.js", b"require('./one');".ljust(32, b" "))
    b = _write(tmp_path, "b.js", b"require('./two');".ljust(32, b" "))
    _write(tmp_path, "one.js")
    _write(tmp_path, "two.js")
    state = resolver.ResolutionState(max_file_bytes=64, max_total_bytes=budget)
    files = resolver.resolve_from_files(
        tmp_path, [("a.js", a, "install"), ("b.js", b, "install")], state=state
    )
    expected = ["a.js", "b.js", "one.js"]
    if budget >= 64:
        expected.append("two.js")
    assert [file.rel_path for file in files] == expected
    assert files[2].via == "install → a.js"
    assert state.bytes_read == (64 if budget >= 64 else 32)
    assert sum(delivered for _, _, delivered in reads) == state.bytes_read
    assert state.bytes_read <= budget
    assert [(issue.path, issue.reason) for issue in state.issues] == (
        [] if budget >= 64 else [("b.js", "read-budget-exceeded")]
    )


# Explicit ids: pytest exports the test id in PYTEST_CURRENT_TEST, and an 8 KiB byte
# string as the id overflows the 32767-character limit on environment variables on
# Windows, erroring the test before it runs.
@pytest.mark.parametrize("prefix", [b"\0", b"\x01" * 8192], ids=["nul", "8KiB-control"])
def test_binary_is_reported_after_only_a_bounded_prefix(tmp_path, reads, prefix):
    data = prefix + b"require('./child');" + b" " * 20000
    _write(tmp_path, "launcher", data)
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert [file.rel_path for file in files] == ["launcher"]
    assert [(issue.path, issue.reason) for issue in state.issues] == [("launcher", "binary-file")]
    assert 0 < state.bytes_read <= 8192 < len(data)
    assert sum(delivered for _, _, delivered in reads) == state.bytes_read


def test_unicode_text_and_split_utf8_character_keep_reachability(tmp_path, reads):
    data = ("//" + "一" * 3000 + "\nrequire('./child');").encode()
    _write(tmp_path, "launcher", data)
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert [file.rel_path for file in files] == ["launcher", "child.js"]
    assert state.issues == []
    assert state.bytes_read == len(data)


def test_read_failure_is_not_a_successful_empty_reference_set(tmp_path, monkeypatch):
    denied = _write(tmp_path, "denied.js", b"require('./child');")
    _write(tmp_path, "child.js")
    _write(tmp_path, "valid.js")
    original = Path.open

    def open_file(path, *args, **kwargs):
        if path == denied:
            raise PermissionError("fixture read denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_file)
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(
        tmp_path, {"main": "denied.js", "bin": "valid.js"}, state=state
    )
    assert [file.rel_path for file in files] == ["denied.js", "valid.js"]
    assert [(issue.path, issue.reason, issue.via) for issue in state.issues] == [
        ("denied.js", "read-failed", "main")
    ]
    assert state.bytes_read == 0


@pytest.mark.parametrize(
    ("data", "expected"),
    [(b"module.exports = 1;", []), (b"\xffrequire('./child');", ["decode-failed"])],
)
def test_decode_failure_is_distinct_from_no_references(tmp_path, data, expected):
    _write(tmp_path, "entry.js", data)
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": "entry.js"}, state=state)
    assert [file.rel_path for file in files] == ["entry.js"]
    assert [issue.reason for issue in state.issues] == expected


@pytest.mark.parametrize(
    ("reference", "reason"),
    [("./missing", "reference-not-found"), ("./bad\0name", "unresolvable-reference")],
)
def test_unresolved_reference_is_distinct_from_no_references(tmp_path, reference, reason):
    _write(tmp_path, "entry.js", f"require('{reference}');".encode())
    # A NUL in a manifest reference tests path resolution, not source binary detection.
    manifest = {"main": reference} if "\0" in reference else {"main": "entry.js"}
    state = resolver.ResolutionState()
    resolver.resolve_entry_files(tmp_path, manifest, state=state)
    assert [issue.reason for issue in state.issues] == [reason]
    assert state.issues[0].reference == reference


def test_zero_read_budget_still_allows_empty_sources(tmp_path, reads):
    _write(tmp_path, "empty.js")
    _write(tmp_path, "nonempty.js", b"module.exports = 1;")
    state = resolver.ResolutionState(max_file_bytes=32, max_total_bytes=0)
    files = resolver.resolve_entry_files(
        tmp_path, {"main": "empty.js", "bin": "nonempty.js"}, state=state
    )
    assert [file.rel_path for file in files] == ["empty.js", "nonempty.js"]
    assert state.bytes_read == 0
    assert [(issue.path, issue.reason) for issue in state.issues] == [
        ("nonempty.js", "read-budget-exceeded")
    ]


def test_oversize_source_is_not_even_opened(tmp_path, monkeypatch):
    _write(tmp_path, "launcher", b" " * 65)

    def forbidden_open(*args, **kwargs):
        pytest.fail("oversize file must be rejected before opening it")

    monkeypatch.setattr(Path, "open", forbidden_open)
    state = resolver.ResolutionState(max_file_bytes=64)
    resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert state.bytes_read == 0
    assert [issue.reason for issue in state.issues] == ["file-size-limit"]


def test_seed_stat_failure_is_reported(tmp_path, monkeypatch):
    path = _write(tmp_path, "launcher", b"require('./child');")
    original = Path.stat

    def stat_file(candidate, *args, **kwargs):
        if candidate == path:
            raise PermissionError("fixture stat denied")
        return original(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat_file)
    state = resolver.ResolutionState()
    files = resolver.resolve_from_files(tmp_path, [("launcher", path, "postinstall")], state=state)
    assert [file.rel_path for file in files] == ["launcher"]
    assert [(issue.reason, issue.detail) for issue in state.issues] == [
        ("read-failed", "PermissionError")
    ]
    assert state.bytes_read == 0


@pytest.mark.parametrize("mode", ["short-reads", "mid-read-error", "growth"])
def test_partial_io_never_emits_partial_reference_sets(tmp_path, monkeypatch, mode):
    path = _write(tmp_path, "launcher", b"require('./child');".ljust(9000, b" "))
    _write(tmp_path, "child.js")
    original = Path.open
    delivered = []

    class Reader:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.handle.close()

        def fileno(self):
            return self.handle.fileno()

        def read(self, size):
            assert size >= 0
            if mode == "mid-read-error" and delivered:
                raise OSError("fixture mid-read failure")
            data = self.handle.read(min(size, 32))
            if mode == "growth" and not delivered:
                with original(path, "ab") as output:
                    output.write(b" ")
            delivered.append(len(data))
            return data

    def open_file(candidate, mode="r", *args, **kwargs):
        handle = original(candidate, mode, *args, **kwargs)
        return Reader(handle) if candidate == path and mode == "rb" else handle

    monkeypatch.setattr(Path, "open", open_file)
    state = resolver.ResolutionState(max_file_bytes=9000, max_total_bytes=9000)
    files = resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert state.bytes_read == sum(delivered) <= 9000
    assert [file.rel_path for file in files] == (
        ["launcher", "child.js"] if mode == "short-reads" else ["launcher"]
    )
    assert [issue.reason for issue in state.issues] == {
        "short-reads": [],
        "mid-read-error": ["read-failed"],
        "growth": ["file-changed"],
    }[mode]


@pytest.mark.parametrize(
    ("kwargs", "files", "issues"),
    [
        ({"depth": 0}, ["a.js"], [("a.js", "depth-limit")]),
        (
            {"depth": 1},
            ["a.js", "b.js", "c.js"],
            [("b.js", "depth-limit"), ("c.js", "depth-limit")],
        ),
        (
            {"max_files": 2},
            ["a.js", "b.js"],
            [("c.js", "file-count-limit"), ("d.js", "file-count-limit")],
        ),
        ({"max_files": 0}, [], [("a.js", "file-count-limit")]),
    ],
)
def test_traversal_limits_are_diagnostic_without_reordering(tmp_path, kwargs, files, issues):
    _write(tmp_path, "a.js", b"require('./b');require('./c');")
    _write(tmp_path, "b.js", b"require('./a');require('./d');")
    _write(tmp_path, "c.js")
    _write(tmp_path, "d.js")
    state = resolver.ResolutionState()
    result = resolver.resolve_entry_files(tmp_path, {"main": "a.js"}, state=state, **kwargs)
    assert [file.rel_path for file in result] == files
    assert [(issue.path, issue.reason) for issue in state.issues] == issues


def test_diagnostics_are_bounded_with_an_explicit_dropped_count(tmp_path):
    _write(
        tmp_path,
        "entry.js",
        "".join(f"require('./absent-{index}');" for index in range(105)).encode(),
    )
    state = resolver.ResolutionState()
    resolver.resolve_entry_files(tmp_path, {"main": "entry.js"}, state=state)
    assert len(state.issues) == 100
    assert state.issues_dropped == 5
    assert {issue.reason for issue in state.issues} == {"reference-not-found"}


@pytest.mark.parametrize("limit_name", ["max_file_bytes", "max_total_bytes"])
def test_negative_read_limits_are_rejected(limit_name):
    with pytest.raises(ValueError, match="must not be negative"):
        resolver.ResolutionState(**{limit_name: -1})


@pytest.mark.parametrize("budget", [64, 96])
def test_analyzer_shares_resolver_budget_without_changing_routing(tmp_path, monkeypatch, budget):
    manifest = {
        "name": "inert-fixture",
        "version": "1.0.0",
        "main": "c.js",
        "scripts": {"preinstall": "node a.js", "postinstall": "node b.js"},
    }
    _write(tmp_path, "package.json", json.dumps(manifest).encode())
    for name in ("a", "b", "c"):
        _write(tmp_path, f"{name}.js", f"require('./{name}-leaf');".encode().ljust(32, b" "))
        _write(tmp_path, f"{name}-leaf.js")
    visits = []

    def scan(report, path, relative, *, entry_point, via, scanned_bytes, **kwargs):
        visits.append((relative, entry_point))
        report.scanned_files.add(relative)
        return scanned_bytes, False

    monkeypatch.setattr(analyzer, "_scan_path", scan)
    report = analyzer.analyze_package_dir(
        tmp_path,
        broad_scan=False,
        max_file_bytes=64,
        max_total_bytes=budget,
    )
    expected = [
        ("a.js", "preinstall"),
        ("a-leaf.js", "preinstall"),
        ("b.js", "postinstall"),
        ("b-leaf.js", "postinstall"),
        ("c.js", "runtime"),
    ]
    if budget >= 96:
        expected.append(("c-leaf.js", "runtime"))
    assert visits == expected
    assert report.resolution.bytes_read == budget
    assert [(issue.path, issue.reason) for issue in report.resolution.issues] == (
        [] if budget >= 96 else [("c.js", "read-budget-exceeded")]
    )
    assert report.skipped == []
    assert report.verdict == "benign"


@pytest.mark.parametrize("budget", [8223, 8224])
def test_binary_probe_counts_against_the_next_source_budget(tmp_path, reads, budget):
    _write(tmp_path, "launcher", b"\0" + b" " * 8192)
    _write(tmp_path, "text.js", b"require('./child');".ljust(32, b" "))
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState(max_total_bytes=budget)
    files = resolver.resolve_entry_files(
        tmp_path,
        {"main": "launcher", "bin": "text.js"},
        state=state,
    )
    expected = ["launcher", "text.js"]
    issues = [("launcher", "binary-file")]
    if budget == 8224:
        expected.append("child.js")
        assert files[-1].via == "bin → text.js"
    else:
        issues.append(("text.js", "read-budget-exceeded"))
    assert [file.rel_path for file in files] == expected
    assert [(issue.path, issue.reason) for issue in state.issues] == issues
    assert state.bytes_read == (8224 if budget == 8224 else 8192)
    assert sum(delivered for _, _, delivered in reads) == state.bytes_read <= budget


def test_nonfitting_source_does_not_starve_later_smaller_source(tmp_path, reads):
    _write(tmp_path, "large.js", b"require('./unread');".ljust(128, b" "))
    _write(tmp_path, "small.js", b"require('./child');".ljust(32, b" "))
    _write(tmp_path, "unread.js")
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState(max_file_bytes=128, max_total_bytes=32)
    files = resolver.resolve_entry_files(
        tmp_path,
        {"main": "large.js", "bin": "small.js"},
        state=state,
    )
    assert [(file.rel_path, file.via) for file in files] == [
        ("large.js", "main"),
        ("small.js", "bin"),
        ("child.js", "bin → small.js"),
    ]
    assert [(issue.path, issue.reason) for issue in state.issues] == [
        ("large.js", "read-budget-exceeded"),
    ]
    assert state.bytes_read == 32
    assert all(name != "large.js" for name, _, _ in reads)


@pytest.mark.parametrize("name", ["entry.js", "launcher"])
@pytest.mark.parametrize("offset", [8192 - 9, 8192 + 64 * 1024 - 9])
def test_reference_across_read_chunks_preserves_order_and_via(tmp_path, reads, name, offset):
    data = b" " * offset + b"require('./first'); require('./second');"
    _write(tmp_path, name, data)
    _write(tmp_path, "first.js")
    _write(tmp_path, "second.js")
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": name}, state=state)
    assert [(file.rel_path, file.via) for file in files] == [
        (name, "main"),
        ("first.js", f"main → {name}"),
        ("second.js", f"main → {name}"),
    ]
    assert state.issues == []
    assert state.bytes_read == len(data)
    assert sum(delivered for _, _, delivered in reads) == len(data)
    assert all(0 < requested <= 64 * 1024 for _, requested, _ in reads)


@pytest.mark.parametrize("name", ["entry.js", "launcher"])
def test_truncated_source_does_not_emit_partial_references(tmp_path, monkeypatch, name):
    path = _write(tmp_path, name, b"require('./child');".ljust(9000, b" "))
    _write(tmp_path, "child.js")
    original = Path.open
    delivered = []

    class Reader:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.handle.close()

        def fileno(self):
            return self.handle.fileno()

        def read(self, size):
            assert size >= 0
            data = self.handle.read(size)
            if not delivered:
                # Keep the returned prefix but remove the unread tail.
                with original(path, "r+b", buffering=0) as writer:
                    writer.truncate(len(data))
            delivered.append(len(data))
            return data

    def open_file(candidate, mode="r", *args, **kwargs):
        handle = original(candidate, mode, *args, **kwargs)
        return Reader(handle) if candidate == path and mode == "rb" else handle

    monkeypatch.setattr(Path, "open", open_file)
    state = resolver.ResolutionState(max_file_bytes=9000, max_total_bytes=9000)
    files = resolver.resolve_entry_files(tmp_path, {"main": name}, state=state)
    assert [file.rel_path for file in files] == [name]
    assert [(issue.reason, issue.via) for issue in state.issues] == [("file-changed", "main")]
    assert state.bytes_read == sum(delivered) == 8192
    assert delivered[-1] == 0


def test_changed_file_is_rejected_before_the_first_read(tmp_path, monkeypatch):
    path = _write(tmp_path, "launcher", b"require('./child');")
    _write(tmp_path, "child.js")
    original = Path.open

    def open_file(candidate, mode="r", *args, **kwargs):
        handle = original(candidate, mode, *args, **kwargs)
        if candidate == path and mode == "rb":
            with original(path, "ab") as writer:
                writer.write(b" ")
        return handle

    monkeypatch.setattr(Path, "open", open_file)
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert [file.rel_path for file in files] == ["launcher"]
    assert [issue.reason for issue in state.issues] == ["file-changed"]
    assert state.bytes_read == 0


def test_incomplete_final_utf8_character_is_not_a_partial_reference_set(tmp_path):
    data = b"require('./child');" + b"\xe2\x82"
    _write(tmp_path, "launcher", data)
    _write(tmp_path, "child.js")
    state = resolver.ResolutionState()
    files = resolver.resolve_entry_files(tmp_path, {"main": "launcher"}, state=state)
    assert [file.rel_path for file in files] == ["launcher"]
    assert [(issue.reason, issue.detail) for issue in state.issues] == [
        ("decode-failed", "UnicodeDecodeError"),
    ]
    assert state.bytes_read == len(data)
