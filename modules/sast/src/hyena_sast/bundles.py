"""Recognizes whether a file was produced by a bundler.

Bundler output is not the package's own code but a mixture with its dependencies melted into one file, and minification
squashes the lines. So "sensitive source, encoding, URL and sink close together in one file" or "identifiers
are obfuscated" becomes the very definition of a bundle. The verdict policy drew a boundary for the single rule `NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE`
by path (`dist/`...) and entry point (`broad`), but the path alone cannot separate a bundle from a real payload shipped in `dist/`
(bundle output easily becomes a false positive, and conversely some ship their payload in `dist/`).

Here the bundler is identified **by file content, not by path**. A bundler ships its own runtime
helpers in its output, so those traces remain. The verdict side uses this value to drop evidence only when all three of
"path + no entry point + bundler traces" hold -- if any one of the three is off, the evidence is
left as it is. This module does not decide verdicts; it only produces facts.
"""

from __future__ import annotations

import re

# Traces a bundler leaves together with its own runtime helpers. If any one matches, the
# output is treated as that bundler's. The name comes from the trace carried in the output;
# it does not mean the package depends on that tool.
_BUNDLER_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("bun", ("// @bun", "// @bun @bun-cjs")),
    (
        "webpack",
        (
            "__webpack_require__",
            "webpackBootstrap",
            "webpackChunk",
            "/******/ (() => {",
        ),
    ),
    ("esbuild", ("var __toESM = ", "var __commonJS = ", "__esbuild_")),
    ("parcel", ("parcelRequire", "$parcel$interopDefault")),
    ("vite", ("__vitePreload", "const __vite__mapDeps")),
    ("rollup", ("rollup.js", "@rollup/plugin", "//#region rollup:runtime")),
    ("browserify", ("require=function r(e,n,t)", "browserify")),
    ("ncc", ("/******/ (function(modules)", "@vercel/ncc")),
)

# Source map comments are left by transpilers as well as bundlers. Alone they are weak
# evidence and only count together with other traces -- they are reported separately as
# `sourcemap_only` and not used for the bundle decision.
_SOURCE_MAP = re.compile(r"^//[#@] sourceMappingURL=", re.MULTILINE)
# Observable result of minification. Human-written code does not produce lines of this length.
MINIFIED_LINE_CHARS = 2000


def longest_line(text: str) -> int:
    return max((len(line) for line in text.splitlines()), default=0)


def detect_bundler(text: str) -> str | None:
    """Name of the bundler that produced this file. `None` if there is no trace.

    Returns the first matching trace. Traces of several bundlers can appear together (a bundle
    wrapping another bundle), but the value the verdict uses is the **fact that it is a
    bundle**, not which one.
    """

    head = text[:200_000]
    for name, markers in _BUNDLER_MARKERS:
        if any(marker in head for marker in markers):
            return name
    return None


def bundle_evidence(text: str) -> dict[str, object]:
    """Facts for judging whether a file is a bundle. It does not decide a verdict.

    Only the first 200KB is looked at. A bundle is a bundle from its first line, and running line splitting over an entire large file
    would leak the scan budget there.
    """

    head = text[:200_000]
    bundler = detect_bundler(text)
    line_chars = longest_line(head)
    return {
        "bundler": bundler,
        "minified": line_chars >= MINIFIED_LINE_CHARS,
        "longest_line_chars": line_chars,
        "source_map": bool(_SOURCE_MAP.search(head)),
    }
