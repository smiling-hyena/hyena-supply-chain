"""Finds **comment and string spans** in JS source and masks them out of the match target.

## Why this is needed
A regex sees the file as plain text. So all of these look like the same characters:

    // apiKey: process.env.OPENAI_API_KEY        <- JSDoc comment
    const deny = ["curl | sh", "curl | bash"];   <- block list (string array)
    process.env.OPENAI_API_KEY                   <- real code

This kind is the main cause of false positives of `reads-ai-api-keys`, `reads-github-tokens` and `reads-mcp-config`
in benign packages. A security scanner can be read as malicious merely because it carries its own detection patterns.

## Mask != delete
**It is covered with spaces of the same length.** Line breaks are preserved. That way the match offset and
line number stay identical to the original, and the evidence (`location:line`) does not drift.

And **the original stays as it is.** Comments are passed on to the next stage (DAST·LLM) unchanged --
there really are cases where intent shows in a comment (for example a note telling the reader to replace a placeholder token with
the real value).

## Strings are a per-rule choice
Comments are not executed, so they may **always** be masked. Strings are different --
a payload hides in a string, as in `eval(atob("bWFsaWNpb3Vz"))`. So string masking is done
only when a rule says `ignore_strings=True` explicitly.

## Limits
Telling a regex literal (`/foo/g`) from a division (`a / b`) needs context. The usual heuristic based on the preceding significant character is used -- when wrong it leaves that span as code, so it **errs on the safe side**
(looking at more by not masking rather than missing by masking).
"""

from __future__ import annotations

import re

# If one of these characters comes before `/`, it is treated as the start of a regex literal.
# Division
# comes after an operand, that is, after an identifier, a number or a closing bracket.
_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%~^<>") | {"\n"}


def mask_spans(source: str, *, strings: bool = False) -> str:
    """Returns a copy with comments (and optionally strings) covered with spaces.

    Length and newline positions are the same as in the original.
    """
    out = list(source)
    i, n = 0, len(source)
    prev = "\n"  # The start of a file is a place where a regex can appear

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if c == "/" and nxt == "/":
            j = source.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue

        if c == "/" and nxt == "*":
            j = source.find("*/", i + 2)
            j = n if j == -1 else j + 2
            blank(i, j)
            i = j
            continue

        if c == "/" and prev in _REGEX_PRECEDERS:
            # Regex literal -- skipped as a whole so that a `//` inside it is not
            # mistaken for a comment.
            start = i
            j, in_class = i + 1, False
            while j < n:
                ch = source[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "\n":
                    break  # A regex does not span lines, so this was a division
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    j += 1
                    break
                j += 1
            if strings:
                blank(start, j)
            i = j
            prev = "/"
            continue

        if c in "\"'`":
            quote, j = c, i + 1
            while j < n:
                ch = source[j]
                if ch == "\\":
                    j += 2
                    continue
                if quote == "`" and ch == "$" and j + 1 < n and source[j + 1] == "{":
                    # Inside a template substitution is code. Skip it by
                    # counting brace depth.
                    depth, j = 1, j + 2
                    while j < n and depth:
                        if source[j] == "{":
                            depth += 1
                        elif source[j] == "}":
                            depth -= 1
                        j += 1
                    continue
                if ch == quote:
                    j += 1
                    break
                if ch == "\n" and quote != "`":
                    break  # Unclosed quote -- it was not a string
                j += 1
            if strings:
                blank(i + 1, j - 1 if j <= n else n)
            i = j
            prev = quote
            continue

        if not c.isspace():
            prev = c
        i += 1

    return "".join(out)


# In a shell, the arguments of `echo` and `printf` are **text to print**, not execution. Example:
# a `preinstall` prints
# guidance blocking a wrong install with `echo 'ERROR: Run pnpm install from the monorepo
# root...'`, and the
# "pnpm install from" in that sentence must not be caught by
# `install-time-package-install` (high_confidence).
_MESSAGE_COMMANDS = re.compile(r"\b(?:echo|printf)\b")
# Where an argument ends -- shell operators and redirects.
_ARG_END = re.compile(r"&&|\|\||[;\n)|&<>]")
# Places where the output is **consumed**. Once it is passed on through a pipe or redirect, that
# text is not "something shown" but
# data. For example, a dropper of the form `echo "<base64 payload>" | base64 -d | sh` and the path
# escape in `echo 'Hello' > ../../../12.txt`
# disappear from detection if masked, so they are not masked.
_CONSUMED = ("|", ">", "<")
# An install hook printing a banner with `node -e "console.log(...)"` raises the same problem.
# Example: the "SDK: npm i <pkg>" notice inside a postinstall banner, if caught by
# `install-time-package-install` (high_confidence), can produce a **confirming verdict**.
_CONSOLE_CALL = re.compile(r"\bconsole\s*\.\s*(?:log|error|warn|info|debug)\s*\(")


def mask_message_args(command: str) -> str:
    """Covers the text that `echo` and `printf` print with spaces of the same length.

    This masks, not deletes. Offsets and line numbers must match the original so that
    evidence locations do not drift (same principle as `mask_spans`).

    **Nothing is covered if a command substitution is present.** `echo $(curl ... | sh)` really
    runs inside the argument. Leaving it uncovered is the safe direction.
    """

    out = list(command)
    for match in _MESSAGE_COMMANDS.finditer(command):
        start = match.end()
        end_match = _arg_end(command, start)
        end = end_match.start() if end_match else len(command)
        # If the output goes into a pipe or redirect, it is an execution target, so it is
        # not masked.
        if end_match is not None and end_match.group()[0] in _CONSUMED:
            continue
        segment = command[start:end]
        if "$(" in segment or "`" in segment:
            continue
        _blank(out, start, end)
    for match in _CONSOLE_CALL.finditer(command):
        span = _string_literal_span(command, match.end())
        if span is not None:
            _blank(out, *span)
    return "".join(out)


_QUOTE = re.compile(r"['\"]")


def _arg_end(command: str, start: int) -> re.Match[str] | None:
    """The first shell operator or redirect after `start` that is outside quotes.

    A `&`, `;` or `|` inside quotes is a character of the text to print. Cutting there would leave only the closing quote,
    and the following command would be read as part of the string. If the quote is never closed, quotes are ignored and
    the cut is made at the first operator.
    """

    index = start
    while True:
        found = _ARG_END.search(command, index)
        quote = _QUOTE.search(command, index, found.start() if found else len(command))
        if quote is None:
            return found
        close = (
            command.find(quote.group(), quote.end())
            if quote.group() == "'"
            else _double_close(command, quote.end())
        )
        if close < 0:
            return _ARG_END.search(command, start)
        index = close + 1


def _double_close(command: str, index: int) -> int:
    """The position that closes a double-quoted string. The character after a backslash is skipped. -1 if there is none."""

    while index < len(command):
        char = command[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index
        index += 1
    return -1


def _string_literal_span(command: str, start: int) -> tuple[int, int] | None:
    """If **a string literal** comes right after `console.log(`, the range inside it.

    Cutting at the first `)` breaks at a parenthesis inside the message --
    the notice in `console.error('... (https://nodejs.org) ... curl ... | bash ...')`
    was not masked because of the parenthesis. A literal's boundary is a quote, which is unambiguous.

    **If the argument is not a literal, nothing is masked** -- `console.log(exec("curl x | sh"))`
    actually executes inside the argument, so it is left as is.
    """

    index = start
    while index < len(command) and command[index] in " \t":
        index += 1
    if index >= len(command) or command[index] not in "\"'`":
        return None
    quote = command[index]
    index += 1
    begin = index
    while index < len(command):
        char = command[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            # The value of `${...}` in a template literal is determined at run time,
            # so it is not masked.
            if quote == "`" and "${" in command[begin:index]:
                return None
            return (begin, index)
        index += 1
    return None


def _blank(out: list[str], start: int, end: int) -> None:
    """Cover with spaces of the same length and keep newlines. Offsets must not drift."""
    for i in range(start, end):
        if out[i] != "\n":
            out[i] = " "


# The payload of `node -e "<code>"` is **JavaScript, not shell**. Scanned as plain text,
# the AST validation (`string_needs_sink`) is not applied, and text shown to people is read as
# execution.
# The same family of false positives arises (echo text, console banners,
# support links, Node version guard notices). Looking at the payload separately as JS closes the
# family.
_EVAL_FLAG = re.compile(r"(?:^|\s)(?:-e|--eval)(?:=|\s+)")


def eval_payload_spans(command: str) -> list[tuple[int, int]]:
    """List of **inner ranges of the JS payload** that follows `-e`/`--eval`.

    Only quoted payloads are handled. Without quotes, we cannot tell where it ends without shell parsing.
    Ranges are relative to the original `command`, so evidence locations do not drift.
    """

    spans: list[tuple[int, int]] = []
    for match in _EVAL_FLAG.finditer(command):
        index = match.end()
        while index < len(command) and command[index] in " \t":
            index += 1
        if index >= len(command) or command[index] not in "\"'":
            continue
        quote = command[index]
        index += 1
        begin = index
        while index < len(command):
            if command[index] == "\\":
                index += 2
                continue
            if command[index] == quote:
                spans.append((begin, index))
                break
            index += 1
    return spans


def mask_ranges(text: str, spans: list[tuple[int, int]]) -> str:
    """Covers the given ranges with spaces of the same length (newlines are kept)."""

    if not spans:
        return text
    out = list(text)
    for start, end in spans:
        _blank(out, start, end)
    return "".join(out)
