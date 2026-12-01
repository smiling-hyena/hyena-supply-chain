"""Source ingestion regressions using inert fixtures; package code is never run."""

from pathlib import Path

import pytest
from hyena_sast.pypi import referenced_extensionless_python_scripts, scan_pypi


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "latin-1", "cp1252"])
def test_python_source_encoding_preserves_ast_and_evidence(tmp_path, encoding):
    source = (
        f"# coding: {encoding}\n"
        "import subprocess\n"
        "café = 'fixture'\n"
        "subprocess.run(['echo', café])\n"
    )
    (tmp_path / "setup.py").write_bytes(source.encode(encoding))

    findings, skipped = scan_pypi(tmp_path, ["setup.py"])

    assert skipped == []
    process = next(f for f in findings if f.rule_id == "py-build-command-execution")
    assert process.entry_point == "build"
    assert process.evidence.line_start == 4
    assert process.evidence.excerpt is not None
    assert "café" in process.evidence.excerpt


def test_encoding_cookie_on_second_line_and_extensionless_script(tmp_path):
    (tmp_path / "setup.py").write_bytes(
        (
            "#!/usr/bin/env python\n# coding: latin-1\n"
            "import os, subprocess, sys\n"
            "café = 'fixture'\n"
            "script = os.path.join(os.path.dirname(__file__), 'version')\n"
            "subprocess.run([sys.executable, script])\n"
        ).encode("latin-1")
    )
    (tmp_path / "version").write_bytes(
        "# coding: cp1252\nimport subprocess\ncafé = 'fixture'\n"
        "subprocess.run(['echo', café])\n".encode("cp1252")
    )
    paths = ["setup.py", "version"]

    assert referenced_extensionless_python_scripts(tmp_path, paths) == {"version"}
    findings, skipped = scan_pypi(tmp_path, paths)

    assert skipped == []
    assert any(
        f.rule_id == "py-build-command-execution"
        and f.evidence.location == "version"
        and f.entry_point == "build"
        for f in findings
    )


@pytest.mark.parametrize(
    "contents",
    [
        b"# coding: unknown-fixture-encoding\npass\n",
        b"\xef\xbb\xbf# coding: latin-1\npass\n",
        b"# comment\n# comment\nname = '\xff'\n",
        b"# coding: ascii\nname = '\xff'\n",
    ],
)
def test_invalid_encoding_reports_coverage_loss_and_continues(tmp_path, contents):
    (tmp_path / "broken.py").write_bytes(contents)
    (tmp_path / "setup.py").write_text("import subprocess\nsubprocess.run(['echo', 'fixture'])\n")

    findings, skipped = scan_pypi(tmp_path, ["broken.py", "setup.py"])

    assert len(skipped) == 1
    assert skipped[0]["path"] == "broken.py"
    assert skipped[0]["reason"].startswith("Python source decoding failed:")
    assert any(f.rule_id == "py-build-command-execution" for f in findings)


def test_syntax_error_reports_incomplete_ast_analysis(tmp_path: Path):
    (tmp_path / "broken.py").write_text("def unfinished(\n")

    _, skipped = scan_pypi(tmp_path, ["broken.py"])

    assert skipped == [{"path": "broken.py", "reason": "Python AST parse failed: SyntaxError"}]


def test_clean_python_source_has_no_coverage_warning(tmp_path):
    (tmp_path / "module.py").write_text("answer = 42\n")

    assert scan_pypi(tmp_path, ["module.py"]) == ([], [])


@pytest.mark.parametrize(
    "expression",
    [
        "''.join(chr(value ^ key) for value in data)",
        "''.join([chr(value ^ key) for value in data])",
        "bytes(value ^ key for value in data)",
        "bytearray([value ^ key for value in data]).decode()",
    ],
)
def test_integer_xor_reconstruction_reaches_dynamic_execution(tmp_path, expression):
    # Encoded text is only `pass`; this fixture is analyzed, never executed.
    (tmp_path / "setup.py").write_text(
        f"data = [113, 96, 114, 114]\nkey = 1\npayload = {expression}\nexec(payload)\n"
    )
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert skipped == []
    signal = next(f for f in findings if f.rule_id == "py-decoded-payload-execution")
    assert signal.tier == "high_confidence"
    assert signal.evidence.line_start == 4


@pytest.mark.parametrize(
    "tail",
    [
        "print(payload)",
        "payload = 'pass'\nexec(payload)",
        "exec('pass')",
        "exec('pass', {'data': payload})",
        "compile('pass', payload.decode(), 'exec')",
        "exec(compile('pass', payload.decode(), 'exec'))",
        "exec(t=payload)",
    ],
)
def test_xor_data_without_execution_flow_is_not_escalated(tmp_path, tail):
    (tmp_path / "setup.py").write_text(
        "data = [113, 96, 114, 114]\nkey = 1\n"
        "payload = bytes(value ^ key for value in data)\n" + tail + "\n"
    )
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert skipped == []
    assert not any(f.rule_id == "py-decoded-payload-execution" for f in findings)


def test_shadowed_byte_constructor_is_not_a_decoder(tmp_path):
    (tmp_path / "module.py").write_text(
        "def render(bytes, data, key):\n"
        "    payload = bytes(value ^ key for value in data)\n"
        "    exec(payload)\n"
    )
    findings, _ = scan_pypi(tmp_path, ["module.py"])
    assert not any(f.rule_id == "py-decoded-payload-execution" for f in findings)


@pytest.mark.parametrize(
    "binding",
    [
        "def bytes(value):\n    return 'pass'\n",
        "from fixture import bytes\n",
        "bytes = lambda value: 'pass'\n",
    ],
)
def test_rebound_byte_constructor_is_not_a_decoder(tmp_path, binding):
    (tmp_path / "module.py").write_text(
        binding + "payload = bytes(value ^ 1 for value in [113, 96, 114, 114])\nexec(payload)\n"
    )
    findings, _ = scan_pypi(tmp_path, ["module.py"])
    assert not any(f.rule_id == "py-decoded-payload-execution" for f in findings)


@pytest.mark.parametrize(
    "imports, expression",
    [
        ("", "getattr(__import__('base64'), 'b64decode')(b'cGFzcw==')"),
        ("import base64 as codec\n", "getattr(codec, 'b64decode')(b'cGFzcw==')"),
        (
            "import builtins as b\n",
            "b.getattr(b.__import__('base64'), 'b64decode')(b'cGFzcw==')",
        ),
    ],
)
def test_literal_decoder_dispatch_reaches_execution(tmp_path, imports, expression):
    (tmp_path / "setup.py").write_text(
        imports + f"code = {expression}\nexec(compile(code, '<fixture>', 'exec'))\n"
    )
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert skipped == []
    assert any(
        f.rule_id == "py-decoded-payload-execution" and f.tier == "high_confidence"
        for f in findings
    )


@pytest.mark.parametrize(
    "prefix, tail",
    [
        ("", "print(code)"),
        ("", "exec('pass', {'data': code})"),
        ("getattr = lambda *args: lambda value: 'pass'\n", "exec(code)"),
        ("def __import__(name):\n    return object()\n", "exec(code)"),
    ],
)
def test_indirect_decoder_requires_execution_and_trusted_builtins(tmp_path, prefix, tail):
    (tmp_path / "setup.py").write_text(
        prefix + "code = getattr(__import__('base64'), 'b64decode')(b'cGFzcw==')\n" + tail + "\n"
    )
    findings, _ = scan_pypi(tmp_path, ["setup.py"])
    assert not any(f.rule_id == "py-decoded-payload-execution" for f in findings)
