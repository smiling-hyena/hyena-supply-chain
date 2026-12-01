"""Keeps the **guard** right next to the line that raised the signal.

This is the shape of a false positive from bundle output. The cited evidence is the single line in the bundle file
`for (const [key, value5] of Object.entries(process.env)) {`, and the model read it as
"dumps the whole environment". But the **next line** is
`if (value5 !== void 0 && ALLOWED_ENV_VARS.has(key))` -- only variables on the allow list are passed on.
Because the excerpt was one line, that line was not in the model input at all.

Widening the whole excerpt to ±2 lines is not used: the model input has
a limit, and widening increases the signals cut off by that limit. So **it selects rather than widens** -- a neighboring line is attached only when it
looks like a guard and uses the same name as the signal line.

The place it is attached is the payload, not the excerpt. The verdict rules parse the excerpt string to build tags
(`hyena_llm.semantic`), so mixing a guard line into the excerpt could let a token such as `fetch(` inside the guard create a chain
that was not there. Only the model and reviewers read the payload.
"""

from __future__ import annotations

import re

# Lines that look like guards. Conditions, filters, allow lists, exception handling --
# lines that say "so in practice it does not do that".
_GUARD_SHAPE = re.compile(
    r"\b(if|else|return|continue|break|catch|filter|every|some|includes|has|indexOf|"
    r"startsWith|endsWith|test|match|allow|allowed|allowlist|whitelist|deny|denied|block|"
    r"skip|ignore|exclude|consent|optout|opt_out|optOut|disabled|enabled|dry[_-]?run)\b"
    r"|\?\s|&&|\|\||!==|===|!=",
    re.IGNORECASE,
)
# At least one name must overlap for them to be the same story. Short tokens overlap by chance.
_TOKEN = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{3,}")
# If a line is longer than this, the file is minified. "Neighboring lines" mean nothing in such a
# file.
MAX_LINE_CHARS = 2000
# Length to take from one guard line. Comfortably below the payload string limit of the model
# input.
MAX_GUARD_CHARS = 160
# How many lines above and below to look at.
LOOKAROUND = 2


def _tokens(text: str) -> set[str]:
    return {match.group(0) for match in _TOKEN.finditer(text)}


def guard_context(content: str, index: int) -> str | None:
    """One guard line, within two lines above or below the signal line, that restricts that line. `None` if none.

    `index` is where the match starts. It returns only the nearest guard line. Attaching
    several lines would cost the same as widening the excerpt.
    """

    lines = content.splitlines()
    if not lines:
        return None
    hit_index = content.count("\n", 0, index)
    if hit_index >= len(lines):
        return None
    hit_line = lines[hit_index]
    if len(hit_line) > MAX_LINE_CHARS:
        return None  # Minified single-line file
    names = _tokens(hit_line)
    if not names:
        return None
    for distance in range(1, LOOKAROUND + 1):
        for neighbour_index in (hit_index + distance, hit_index - distance):
            if not 0 <= neighbour_index < len(lines):
                continue
            neighbour = lines[neighbour_index]
            if not neighbour.strip() or len(neighbour) > MAX_LINE_CHARS:
                continue
            if not _GUARD_SHAPE.search(neighbour):
                continue
            if not (_tokens(neighbour) & names):
                continue
            text = " ".join(neighbour.split())
            if len(text) > MAX_GUARD_CHARS:
                text = text[:MAX_GUARD_CHARS] + "..."
            return f"L{neighbour_index + 1}: {text}"
    return None
