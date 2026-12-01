from __future__ import annotations

import json
import re
import subprocess
from html import unescape
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "apps/dashboard/assets"


def _highlight(payload: dict[str, Any]) -> dict[str, Any]:
    files = [
        ASSETS / "vendor/prism-core.min.js",
        ASSETS / "vendor/prism-clike.min.js",
        ASSETS / "vendor/prism-javascript.min.js",
        ASSETS / "vendor/prism-typescript.min.js",
        ASSETS / "vendor/prism-python.min.js",
        ASSETS / "vendor/prism-json.min.js",
        ASSETS / "code-highlight.js",
    ]
    loader = "\n".join(f"require({json.dumps(str(path))});" for path in files)
    script = f"""
      global.window = global;
      {loader}
      const payload = {json.dumps(payload)};
      if (payload.throwTokenizer) Prism.tokenize = () => {{ throw new Error('fixture'); }};
      const code = HyenaCode.lines(payload.code, payload.language);
      const html = HyenaCode.render(payload.code, payload.language);
      const marked = HyenaCode.markHtml(code[0] || '', payload.start || 0, payload.end || 0);
      const markedLine = HyenaCode.markedLine(
        payload.code, payload.language, payload.start || 0, payload.end || 0
      );
      process.stdout.write(JSON.stringify({{
        code, html, marked, markedLine,
        language: HyenaCode.languageOf(payload.language),
        pwned: global.pwned || false
      }}));
    """
    result = subprocess.run(
        ["node", "-e", script], cwd=ROOT, check=True, capture_output=True, text=True, timeout=15
    )
    return json.loads(result.stdout)


def _plain_text(markup: str) -> str:
    return unescape(re.sub(r"<[^>]*>", "", markup))


def _spans_are_balanced(markup: str) -> bool:
    depth = 0
    for tag in re.findall(r"</?span(?:\s+class=\"[^\"]*\")?>", markup):
        depth += -1 if tag.startswith("</") else 1
        if depth < 0:
            return False
    return depth == 0


def test_python_lines_keep_source_text_and_balance_multiline_tokens() -> None:
    source = 'def sample():\n    text = """first\nsecond"""\n    return text\n'
    result = _highlight({"code": source, "language": "rules/check.py"})

    assert [_plain_text(line) for line in result["code"]] == source.split("\n")
    assert all(_spans_are_balanced(line) for line in result["code"])
    assert "token keyword" in result["code"][0]
    assert result["language"] == "python"


def test_js_json_and_unknown_language_are_safe_and_preserve_content() -> None:
    source = "<script>globalThis.pwned = true</script>\n"
    javascript = _highlight({"code": source, "language": "src/index.ts"})
    typescript = _highlight({"code": "type Item = string;", "language": "index.ts"})
    plain = _highlight({"code": source, "language": "build.log"})
    data = _highlight({"code": '{"ok": true, "n": 3}', "language": "package.json"})

    assert [_plain_text(line) for line in javascript["code"]] == source.split("\n")
    assert "&lt;" in javascript["html"] and "<script>" not in javascript["html"]
    assert plain["html"] == "&lt;script&gt;globalThis.pwned = true&lt;/script&gt;\n"
    assert "token property" in data["html"]
    assert javascript["language"] == "typescript"
    assert "token keyword" in typescript["html"]
    assert javascript["pwned"] is False


def test_match_offsets_are_utf16_and_markup_remains_balanced() -> None:
    source = 'x = "<needle>"'
    result = _highlight({"code": source, "language": "python", "start": "5", "end": "12"})

    assert '<mark class="source-match">&lt;</mark>' in result["marked"]
    assert '<mark class="source-match">needle</mark>' in result["marked"]
    assert _plain_text(result["marked"]) == source
    assert _spans_are_balanced(result["marked"])
    assert "token string" in result["markedLine"]
    assert _plain_text(result["markedLine"]) == source


def test_unmarked_entities_stay_escaped_around_match_and_with_empty_range() -> None:
    source = "<before> focus <after>"
    result = _highlight({"code": source, "language": "build.log", "start": "9", "end": "14"})
    empty = _highlight({"code": source, "language": "build.log", "start": "0", "end": "0"})

    assert result["marked"] == (
        '&lt;before&gt; <mark class="source-match">focus</mark> &lt;after&gt;'
    )
    assert "<before>" not in result["marked"] and "<after>" not in result["marked"]
    assert empty["marked"] == "&lt;before&gt; focus &lt;after&gt;"
    assert "<mark" not in empty["marked"]
    assert _plain_text(result["marked"]) == source


def test_render_preserves_unicode_and_nonbreaking_spaces() -> None:
    source = "name\u00a0=\u00a0'café 🐕'\n"
    result = _highlight({"code": source, "language": "python"})

    assert _plain_text(result["html"]) == source
    assert "\u00a0" in result["html"]


def test_large_or_failed_highlighting_falls_back_to_escaped_source() -> None:
    large_source = "# " + ("x" * (64 * 1024))
    large = _highlight({"code": large_source, "language": "python"})
    failed = _highlight({"code": "<x>\u00a0", "language": "python", "throwTokenizer": True})

    assert large["html"] == large_source
    assert failed["html"] == "&lt;x&gt;\u00a0"
    assert _plain_text(failed["html"]) == "<x>\u00a0"
