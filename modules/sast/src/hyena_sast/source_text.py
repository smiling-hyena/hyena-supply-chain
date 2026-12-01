"""Recognize Unicode source encodings without treating UTF-16 NULs as binary."""

from __future__ import annotations

import codecs


def utf16_encoding(head: bytes) -> str | None:
    """Recognize BOMs or a strong alternating-NUL pattern in ASCII-like text."""
    if head.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return None
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    if len(head) < 16:
        return None
    even, odd = head[0::2], head[1::2]
    for nul_side, text_side, encoding in (
        (odd, even, "utf-16-le"),
        (even, odd, "utf-16-be"),
    ):
        if (
            nul_side.count(0) / len(nul_side) >= 0.9
            and text_side.count(0) / len(text_side) <= 0.1
            and sum(byte in b"\t\n\r\f" or 32 <= byte < 127 for byte in text_side)
            >= len(text_side) * 0.7
        ):
            return encoding
    return None


def decodes_as_utf8(head: bytes) -> bool:
    """Accept a truncated final code point at a bounded sniff boundary."""
    try:
        codecs.getincrementaldecoder("utf-8")("strict").decode(head, final=False)
    except UnicodeError:
        return False
    return True


def source_encoding(head: bytes) -> str:
    # All consumers make the same decision, including whole-file reads and
    # bounded streaming/resolver prefixes.
    head = head[:8192]
    # UTF-32LE starts with the UTF-16LE BOM, so test the longer markers first.
    if head.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf-32"
    if encoding := utf16_encoding(head):
        return encoding
    return "utf-8-sig" if head.startswith(codecs.BOM_UTF8) else "utf-8"


# The density at which NULs left in the decoded text are treated as binary -- denser than one per
# 256 characters means binary.
# Reading UTF-16 as UTF-8 gives one in every two characters, binary that got past the leading-part
# check usually exceeds one in sixteen,
# and NULs mixed into source (raw bytes in a string literal, zero padding at the end, a single
# broken byte) are
# a few per file. The value is well away from both.
NUL_DENSE_PER_CHARS = 256


def nul_is_dense(nul_count: int, char_count: int) -> bool:
    return nul_count > 0 and nul_count * NUL_DENSE_PER_CHARS > char_count


def replace_sparse_nul(text: str) -> str:
    """Rare NULs are replaced with characters of the same width to keep line and column positions. If dense, the file is treated as unreadable."""
    count = text.count("\0")
    if not count:
        return text
    if nul_is_dense(count, len(text)):
        raise UnicodeError("source contains NUL characters after decoding")
    return text.replace("\0", " ")


def decode_source(raw: bytes) -> str:
    encoding = source_encoding(raw)
    # Preserve the scanner's existing fallback for legacy non-UTF-8 files, but
    # reject malformed files that explicitly declare a Unicode encoding.
    text = raw.decode(encoding, errors="replace" if encoding == "utf-8" else "strict")
    return replace_sparse_nul(text)
