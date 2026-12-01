from pathlib import Path
from types import SimpleNamespace
from typing import cast
from uuid import uuid4

import pytest
from hyena_contracts import Evidence, ProducerInfo, SignalEnvelope, SignalSeverity
from hyena_sast.code_context import add_code_context


def make_signal(
    *, evidence=(), signal_type="fixture", payload=None, artifact_id=None, run_id=None
) -> SignalEnvelope:
    return SignalEnvelope(
        artifact_id=artifact_id or uuid4(),
        run_id=run_id or uuid4(),
        producer=ProducerInfo(name="test", version="1"),
        signal_type=signal_type,
        severity=SignalSeverity.INFO,
        confidence=1,
        payload_schema="test.v1",
        evidence=list(evidence),
        payload=payload or {},
    )


def test_context_preserves_indentation_and_original_match(tmp_path: Path):
    source = "\n".join(f"    value_{n} = {n}" for n in range(1, 41))
    (tmp_path / "module.py").write_text(source)
    evidence = SimpleNamespace(
        location="module.py", line_start=20, line_end=20, excerpt="value_20 = 20"
    )
    signal = SimpleNamespace(evidence=[evidence], payload={})
    add_code_context([cast(SignalEnvelope, signal)], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert (context["line_start"], context["line_end"]) == (10, 30)
    assert context["excerpt"].splitlines()[10] == "    value_20 = 20"
    assert evidence.line_start == 20 and evidence.excerpt == "value_20 = 20"


def test_context_does_not_read_outside_root_or_binary(tmp_path: Path):
    root = tmp_path / "package"
    root.mkdir()
    (tmp_path / "outside.py").write_text("private = 1")
    (root / "link.py").symlink_to(tmp_path / "outside.py")
    (root / "binary").write_bytes(b"\0abc")
    for path in ["../outside.py", "link.py", "binary"]:
        signal = SimpleNamespace(
            evidence=[SimpleNamespace(location=path, line_start=1, line_end=1)],
            payload={},
        )
        add_code_context([cast(SignalEnvelope, signal)], root)
        assert not signal.payload.get("code_contexts")
        assert signal.payload["code_context_unavailable"][0]["reason"] in {
            "unavailable_file",
            "not_text",
        }


def test_complete_python_function_and_javascript_function(tmp_path: Path):
    for filename, source, match, expected in [
        (
            "sample.py",
            "def configure():\n" + "    value = 1\n" * 30 + "    return value\n",
            20,
            (1, 32),
        ),
        (
            "sample.js",
            "const configure = () => {\n" + "  let value = 1;\n" * 30 + "};\n",
            20,
            (1, 32),
        ),
    ]:
        (tmp_path / filename).write_text(source)
        signal = SimpleNamespace(
            evidence=[SimpleNamespace(location=filename, line_start=match, line_end=match)],
            payload={},
        )
        add_code_context([cast(SignalEnvelope, signal)], tmp_path)
        context = signal.payload["code_contexts"][0]
        assert (context["line_start"], context["line_end"]) == expected
        assert context["scope"] == "function"
        assert context["truncated"] is False


def test_large_function_keeps_match_and_reports_truncation(tmp_path: Path):
    (tmp_path / "sample.py").write_text("def configure():\n" + "    value = 1\n" * 300)
    signal = SimpleNamespace(
        evidence=[SimpleNamespace(location="sample.py", line_start=250, line_end=250)], payload={}
    )
    add_code_context([cast(SignalEnvelope, signal)], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert context["line_start"] <= 250 <= context["line_end"]
    assert context["truncated"] is True
    assert context["scope_start"] == 1


def _signal(location: str, line: int | None, excerpt: str = "") -> SignalEnvelope:
    return cast(
        SignalEnvelope,
        SimpleNamespace(
            evidence=[
                SimpleNamespace(location=location, line_start=line, line_end=line, excerpt=excerpt)
            ],
            payload={},
        ),
    )


def test_large_file_keeps_context_near_end(tmp_path: Path):
    prefix = "const padding = 'ordinary text';\n" * 40000
    (tmp_path / "large.js").write_text(
        prefix + "const mode = process.env.NODE_ENV;\nreturn mode;\n"
    )
    signal = _signal("large.js", 40001, "process.env.NODE_ENV")
    add_code_context([signal], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert context["line_start"] == 39991
    assert "return mode;" in context["excerpt"]
    assert "process.env.NODE_ENV" in context["excerpt"]
    assert "code_context_unavailable" not in signal.payload


def test_long_line_centers_the_match_and_preserves_unicode(tmp_path: Path):
    needle = "const mode = process.env.NODE_ENV;"
    (tmp_path / "packed.js").write_text("一😀" * 210000 + needle + "劘😀" * 10000)
    signal = _signal("packed.js", 1, needle)
    add_code_context([signal], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert len(context["excerpt"]) <= 16000
    assert needle in context["excerpt"]
    assert context["partial_start"] and context["partial_end"] and context["truncated"]
    assert context["line_start"] == context["line_end"] == 1
    encoded = context["excerpt"].encode("utf-16-le")
    assert (
        encoded[context["highlight_start"] * 2 : context["highlight_end"] * 2].decode("utf-16-le")
        == needle
    )


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_multiline_excerpt_is_verified_across_lines(tmp_path: Path, newline: str):
    lines = [
        "function configure() {",
        "  const mode =",
        "    process.env.NODE_ENV;",
        "  return mode;",
        "}",
    ]
    (tmp_path / "module.js").write_bytes(newline.join(lines).encode())
    signal = _signal("module.js", 2, "const mode =\n    process.env.NODE_ENV;\n  return mode;")
    add_code_context([signal], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert context["excerpt"] == "\n".join(lines)
    assert not context["truncated"]
    assert signal.evidence[0].line_end == 2


def test_character_limit_does_not_remove_match_in_function(tmp_path: Path):
    lines = ["function configure() {"] + ["  // " + "a" * 1000] * 50
    lines += ["  return process.env.NODE_ENV;", "}"]
    (tmp_path / "module.js").write_text("\n".join(lines))
    signal = _signal("module.js", 52, "return process.env.NODE_ENV;")
    add_code_context([signal], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert context["truncated"]
    assert context["line_start"] <= 52 <= context["line_end"]
    assert "return process.env.NODE_ENV;" in context["excerpt"]


def test_missing_mismatched_and_noncode_evidence_have_distinct_status(tmp_path: Path):
    (tmp_path / "module.js").write_text("const mode = 'development';")
    missing = _signal("missing.js", 1, "process.env.NODE_ENV")
    mismatch = _signal("module.js", 1, "process.env.NODE_ENV")
    metadata = _signal("registry-metadata", None, "published version")
    missing.payload["code_contexts"] = [{"excerpt": "stale"}]
    add_code_context([missing, mismatch, metadata], tmp_path)
    assert missing.payload["code_context_unavailable"][0]["reason"] == "missing_file"
    assert mismatch.payload["code_context_unavailable"][0]["reason"] == "source_mismatch"
    assert not missing.payload.get("code_contexts")
    assert not metadata.payload


def test_scan_limit_can_still_show_early_match(tmp_path: Path, monkeypatch):
    from hyena_sast import code_context

    monkeypatch.setattr(code_context, "MAX_FILE_SCAN", 100)
    (tmp_path / "module.js").write_text("process.env.NODE_ENV;\n" + "padding();\n" * 100)
    early = _signal("module.js", 1, "process.env.NODE_ENV")
    late = _signal("module.js", 99, "padding();")
    add_code_context([early, late], tmp_path)
    assert "process.env.NODE_ENV" in early.payload["code_contexts"][0]["excerpt"]
    assert early.payload["code_contexts"][0]["truncated"]
    assert late.payload["code_context_unavailable"][0]["reason"] == "scan_limit"


def test_report_context_budget_is_bounded_and_explicit(tmp_path: Path, monkeypatch):
    from hyena_sast import code_context

    monkeypatch.setattr(code_context, "MAX_TOTAL_CHARS", 100)
    (tmp_path / "module.js").write_text("process.env.NODE_ENV;" + "a" * 1000)
    signals = [_signal("module.js", 1, "process.env.NODE_ENV") for _ in range(3)]
    add_code_context(signals, tmp_path)
    assert (
        sum(len(c["excerpt"]) for s in signals for c in s.payload.get("code_contexts", [])) <= 100
    )
    assert signals[-1].payload["code_context_unavailable"][0]["reason"] == "context_limit"


def test_detector_shortened_excerpt_matches_original_text(tmp_path: Path):
    original = "const mode = '" + "x" * 500 + "';"
    (tmp_path / "module.js").write_text(original)
    signal = _signal("module.js", 1, original[:160] + "...")
    add_code_context([signal], tmp_path)
    assert signal.payload["code_contexts"][0]["excerpt"] == original


@pytest.mark.parametrize("failure", ["exit", "timeout"])
def test_optional_parser_failure_keeps_source_context(tmp_path: Path, monkeypatch, failure: str):
    import subprocess

    from hyena_sast import code_context

    def fail(*args, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired("parser", 1)
        return subprocess.CompletedProcess([], -11, b"", b"")

    monkeypatch.setattr(code_context.subprocess, "run", fail)
    source = f"function {failure}Fixture() {{\n  return process.env.NODE_ENV;\n}}"
    (tmp_path / "module.js").write_text(source)
    signal = _signal("module.js", 2, "process.env.NODE_ENV")
    add_code_context([signal], tmp_path)
    context = signal.payload["code_contexts"][0]
    assert context["excerpt"] == source
    assert context["scope"] == "surrounding"


def test_bundle_shares_duplicate_context_and_preserves_match_positions(tmp_path):
    (tmp_path / "index.js").write_text("const value = 1;\nconsole.log(value);\n")
    signals = [
        make_signal(
            evidence=[Evidence(kind="source", location="index.js", line_start=n, excerpt=text)]
        )
        for n, text in ((1, "const value = 1;"), (2, "console.log(value);"))
    ]
    summary = make_signal(signal_type="sast-summary")
    add_code_context([*signals, summary], tmp_path)
    assert len(summary.payload["code_contexts"]) == 1
    assert summary.payload["code_contexts"][0]["id"] == "ctx-1"
    assert signals[0].payload["context_ids"] == signals[1].payload["context_ids"] == ["ctx-1"]
    assert all("code_contexts" not in signal.payload for signal in signals)
    assert signals[0].evidence[0].line_start == 1
    assert signals[1].evidence[0].line_start == 2
    # Match positions are not stored on the shared context; each signal keeps its own highlight.
    assert "match_start" not in summary.payload["code_contexts"][0]
    first, second = (s.payload["context_highlights"][0] for s in signals)
    assert (first["match_start"], second["match_start"]) == (1, 2)
    assert first["highlight_start"] != second["highlight_start"]


def test_shared_context_costs_the_report_budget_once(tmp_path, monkeypatch):
    from hyena_sast import code_context

    (tmp_path / "index.js").write_text("const value = 1;\nconsole.log(value);\n")
    monkeypatch.setattr(code_context, "MAX_TOTAL_CHARS", 60)
    signals = [
        make_signal(
            evidence=[Evidence(kind="source", location="index.js", line_start=n, excerpt=text)]
        )
        for n, text in ((1, "const value = 1;"), (2, "console.log(value);"))
    ]
    summary = make_signal(signal_type="sast-summary")
    add_code_context([*signals, summary], tmp_path)
    assert all("code_context_unavailable" not in signal.payload for signal in signals)


def test_stale_context_fields_are_replaced_on_a_second_pass(tmp_path):
    (tmp_path / "index.js").write_text("const value = 1;\n")
    signal = make_signal(
        evidence=[
            Evidence(kind="source", location="index.js", line_start=1, excerpt="const value = 1;")
        ],
        payload={"context_ids": ["old"], "code_contexts": [{"stale": True}]},
    )
    summary = make_signal(signal_type="sast-summary", payload={"code_contexts": [{"stale": True}]})
    add_code_context([signal, summary], tmp_path)
    assert signal.payload["context_ids"] == ["ctx-1"]
    assert "code_contexts" not in signal.payload
    assert [c["id"] for c in summary.payload["code_contexts"]] == ["ctx-1"]
