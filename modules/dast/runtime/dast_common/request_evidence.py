"""Bounded decoding and value matching for captured sandbox requests."""

from __future__ import annotations

import base64
import json
import re
import zlib
from urllib.parse import parse_qs, unquote_plus

_LIMIT = 65536
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{12,}")
_BASE32_RUN = re.compile(r"[a-zA-Z2-7]{16,}")


def _json_strings(value) -> list[str]:
    """Expose nested JSON string values within a fixed traversal budget."""
    found = []
    pending = [(value, 0)]
    while pending and len(found) < 256:
        item, depth = pending.pop()
        if isinstance(item, str):
            found.append(item[:_LIMIT])
        elif depth < 32 and isinstance(item, dict):
            pending.extend((child, depth + 1) for child in list(item.values())[:256])
        elif depth < 32 and isinstance(item, list):
            pending.extend((child, depth + 1) for child in item[:256])
    return found


def lowercase_headers(headers: dict | None) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in (headers or {}).items()}


def body_text(record: dict) -> str:
    body = str(record.get("body") or "")
    if record.get("body_encoding") == "hex":
        try:
            decoded = bytes.fromhex(body[: _LIMIT * 2])
            try:
                return decoded.decode("utf-8")
            except UnicodeDecodeError:
                return decoded.decode("latin-1")
        except ValueError:
            return ""
    return body[:_LIMIT]


def body_decoded(record: dict):
    """Return form or JSON values; leave unsupported and partial bodies unset."""
    if record.get("body_capture_status") in {"partial", "incomplete_headers", "unsupported_transfer_encoding"}:
        return None
    body = body_text(record)
    if not body:
        return None
    content_type = lowercase_headers(record.get("headers")).get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type == "application/x-www-form-urlencoded":
        try:
            return parse_qs(body, keep_blank_values=True, max_num_fields=256)
        except ValueError:
            return None
    if content_type == "application/json" or content_type.endswith("+json"):
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return None
    return None


def decoded_views(value: str) -> set[str]:
    """Decode a captured part at most three times without unbounded inflation."""
    views = {value[:_LIMIT]}
    frontier = set(views)
    for _ in range(3):
        next_views: set[str] = set()
        for part in frontier:
            if part.startswith("\x1f\x8b"):
                try:
                    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    decompressed = inflater.decompress(part.encode("latin-1"), _LIMIT + 1)
                    if len(decompressed) <= _LIMIT and inflater.eof and not inflater.unconsumed_tail:
                        next_views.add(decompressed.decode("utf-8", "ignore"))
                except (UnicodeEncodeError, zlib.error):
                    pass
            unquoted = unquote_plus(part)
            if unquoted != part:
                next_views.add(unquoted[:_LIMIT])
            for run in _HEX_RUN.findall(part)[:128]:
                if len(run) % 2 == 0:
                    try:
                        next_views.add(bytes.fromhex(run).decode("utf-8", "ignore")[:_LIMIT])
                    except ValueError:
                        pass
            for run in _BASE32_RUN.findall(part)[:128]:
                try:
                    decoded = base64.b32decode(run.upper() + "=" * (-len(run) % 8))
                    next_views.add(decoded.decode("utf-8", "ignore")[:_LIMIT])
                except (ValueError, base64.binascii.Error):
                    pass
            if part.startswith(('"', "{", "[")):
                try:
                    parsed = json.loads(part)
                    if isinstance(parsed, str):
                        next_views.add(parsed[:_LIMIT])
                    elif isinstance(parsed, (dict, list)):
                        next_views.add(json.dumps(parsed, ensure_ascii=False)[:_LIMIT])
                        next_views.update(_json_strings(parsed))
                except json.JSONDecodeError:
                    pass
            for run in _BASE64_RUN.findall(part)[:128]:
                if len(run) > _LIMIT * 2:
                    continue
                try:
                    decoded = base64.b64decode(run + "=" * (-len(run) % 4), altchars=b"-_", validate=True)
                except (ValueError, base64.binascii.Error):
                    continue
                if len(decoded) > _LIMIT:
                    continue
                if decoded.startswith(b"\x1f\x8b"):
                    try:
                        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        decompressed = inflater.decompress(decoded, _LIMIT + 1)
                        if len(decompressed) <= _LIMIT and inflater.eof and not inflater.unconsumed_tail:
                            next_views.add(decompressed.decode("utf-8", "ignore"))
                    except zlib.error:
                        pass
                else:
                    next_views.add(decoded.decode("utf-8", "ignore"))
        next_views -= views
        if not next_views:
            break
        views.update(next_views)
        if len(views) >= 256:
            break
        frontier = next_views
    return views


def carries_values(parts: list[str], values: dict[str, str]) -> list[str]:
    """Return names only. No matching sandbox value is copied into the result."""
    views = set().union(*(
        decoded_views(fragment)
        for part in parts if part
        for fragment in (str(part), *str(part).split("."))
    ))
    found = []
    for name, value in values.items():
        if not value or len(value) < 3:
            continue
        if name in {"username", "env:USER", "env:LOGNAME"}:
            matched = any(re.search(rf"(?<![\w/]){re.escape(value)}(?!\w)", view) for view in views)
        else:
            matched = any(value in view for view in views)
        if matched:
            found.append(name)
    return sorted(found)


def request_carries(record: dict, values: dict[str, str]) -> list[str]:
    headers = lowercase_headers(record.get("headers"))
    decoded = body_decoded(record)
    parts = [str(record.get("path") or ""), body_text(record), *headers.values()]
    if decoded is not None:
        parts.append(json.dumps(decoded, ensure_ascii=False))
    return carries_values(parts, values)
