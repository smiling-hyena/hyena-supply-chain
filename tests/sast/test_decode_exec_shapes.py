"""Shapes where a decoded value reaches dynamic execution: decoder alias, decoding inside a callback, encoded blob built from pieces.

All decoded results are harmless strings (`console.log("hi");`). The analyzer does not execute code.
"""

from __future__ import annotations

import base64

import pytest
from hyena_sast import npm_jsast as jsast
from hyena_sast.npm_patterns import scan_content_for_patterns

PAYLOAD = "Y29uc29sZS5sb2coImhpIik7"  # console.log("hi");
POLYFILL = (
    "const d = typeof atob === 'function' ? atob : "
    "function (a) { return Buffer.from(a, 'base64').toString(); };"
)


def exec_verified(source: str) -> bool:
    """The result of putting the last `new Function(` call through the encoded payload execution check."""

    return jsast.is_encoded_payload_executed(source, source.rindex("new Function("))


def decoded_to_exec(source: str) -> bool:
    return bool(jsast.decoded_flows_to_exec(source))


def encoded_hit(source: str) -> bool:
    return any(
        hit.pattern.id == "encoded-payload-execution"
        for hit in scan_content_for_patterns(source, javascript=True)
    )


# ── Decoder aliases ─────────────────────────────────────────────────────────

ALIAS_CALL = f"const code = d('{PAYLOAD}');\nnew Function(code)();\n"


@pytest.mark.parametrize(
    "declaration",
    [
        "const d = atob;",
        "const d = globalThis.atob;",
        POLYFILL,
        "const d = typeof atob === 'function' ? atob : a => Buffer.from(a, 'base64').toString();",
        "const d = globalThis.atob || (a => Buffer.from(a, 'base64').toString());",
        # Alias of an alias
        "const a = window.atob;\nconst d = a;",
        # Alias of a decode helper function
        "function h(s) { return Buffer.from(s, 'hex').toString(); }\nconst d = h;",
    ],
)
def test_decoder_alias_result_reaching_function_constructor_is_found(declaration):
    source = f"{declaration}\n{ALIAS_CALL}"
    assert decoded_to_exec(source)
    assert exec_verified(source)


def test_global_object_decoder_call_is_a_decoded_value():
    source = f"const code = globalThis.atob('{PAYLOAD}');\nnew Function(code)();\n"
    assert decoded_to_exec(source)
    assert exec_verified(source)


def test_polyfilled_decoder_keeps_the_encoded_execution_rule():
    assert encoded_hit(f"{POLYFILL}\n{ALIAS_CALL}")


@pytest.mark.parametrize(
    "declaration",
    [
        # One branch is not a decoder: we do not know if the call result is a decoded
        # value
        "const d = typeof atob === 'function' ? atob : function (a) { return a; };",
        "const d = useNative ? atob : identity;",
        "const d = globalThis.atob ? (a => a.trim()) : atob;",
        # A global object property that is not a decoder
        "const d = globalThis.btoa;",
    ],
)
def test_alias_with_a_non_decoder_branch_is_not_a_decoder(declaration):
    source = f"{declaration}\n{ALIAS_CALL}"
    assert not decoded_to_exec(source)
    assert not exec_verified(source)
    assert not encoded_hit(source)


# ── Decoding inside a callback that returns a value ────────────────────────────────────────

PARTS = "const parts = ['Y29uc29sZS5sb2co', 'ImhpIik7'];"


@pytest.mark.parametrize(
    "source",
    [
        f"{PARTS}\nconst code = parts.map(p => Buffer.from(p, 'base64').toString()).join('');\n"
        "new Function('require', code)(require);\n",
        f"{PARTS}\n"
        "const code = parts.map(function (p) { return atob(p); }).join('');\n"
        "new Function(code)();\n",
        f"{PARTS}\n"
        "const code = parts.flatMap(p => [Buffer.from(p, 'base64').toString()]).join('');\n"
        "new Function(code)();\n",
        f"{PARTS}\n"
        "const code = parts.reduce((acc, p) => acc + Buffer.from(p, 'base64').toString(), '');\n"
        "new Function(code)();\n",
        # Receives a remote response and decodes it in a callback
        "async function load() {\n"
        "  const code = await fetch('https://example.invalid/p')\n"
        "    .then(r => r.text())\n"
        "    .then(t => Buffer.from(t, 'base64').toString());\n"
        "  new Function('require', code)(require);\n"
        "}\nload();\n",
        # Passes a decode helper as the callback
        f"{PARTS}\nconst dec = p => Buffer.from(p, 'base64').toString();\n"
        "const code = parts.map(dec).join('');\nnew Function(code)();\n",
        f"{PARTS}\nconst code = parts.map(atob).join('');\nnew Function(code)();\n",
    ],
)
def test_decoding_callback_result_reaching_function_constructor_is_found(source):
    assert decoded_to_exec(source)
    assert exec_verified(source)


@pytest.mark.parametrize(
    "source",
    [
        # The callback does not decode
        f"{PARTS}\nconst code = parts.map(p => p.trim()).join('');\nnew Function(code)();\n",
        # It decodes, but what it returns is the original value
        f"{PARTS}\n"
        "const code = parts.map(p => { log(Buffer.from(p, 'base64').toString()); return p; })"
        ".join('');\nnew Function(code)();\n",
        # The result of filter is the original element, not the callback return value
        f"{PARTS}\nconst code = parts.filter(p => atob(p)).join('');\nnew Function(code)();\n",
    ],
)
def test_callback_that_does_not_return_a_decoded_value_is_not_found(source):
    assert not decoded_to_exec(source)
    assert not exec_verified(source)


# ── Encoded blob built by joining pieces ────────────────────────────────────────────────

LONG_TEXT = "".join(f'console.log("harmless line {i}");\n' for i in range(8))
LONG_B64 = base64.b64encode(LONG_TEXT.encode()).decode()
LONG_HEX = LONG_TEXT.encode().hex()
assert len(LONG_B64) >= 200 and len(LONG_HEX) >= 200


def chunks(text: str, size: int = 80) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


def concatenated(text: str) -> str:
    return " +\n  ".join(f"'{chunk}'" for chunk in chunks(text))


def joined(items: list[str], separator: str = "''") -> str:
    return "[" + ", ".join(items) + f"].join({separator})"


# The decode function comes from another file: the link has to be found from blob recognition
# alone.
CODEC = "const decode = require('./codec');\n"


@pytest.mark.parametrize(
    "value",
    [
        concatenated(LONG_B64),
        concatenated(LONG_HEX),
        "(" + concatenated(LONG_B64) + ")",
        joined([f"'{chunk}'" for chunk in chunks(LONG_B64)]),
        joined([f"`{chunk}`" for chunk in chunks(LONG_HEX)], "``"),
    ],
    ids=[
        "base64-plus",
        "hex-plus",
        "parenthesized",
        "array-join",
        "template-array-join",
    ],
)
def test_literal_pieces_joined_into_an_encoded_blob_are_a_blob(value):
    assert exec_verified(f"{CODEC}const p = {value};\nnew Function(decode(p))();\n")
    assert exec_verified(f"{CODEC}new Function(decode({value}))();\n")


@pytest.mark.parametrize(
    "value",
    [
        # A join that includes variables is not a blob written in code
        "'" + chunks(LONG_B64)[0] + "' + tail + " + concatenated("".join(chunks(LONG_B64)[1:])),
        "tail + " + concatenated(LONG_B64),
        joined(["tail", *(f"'{chunk}'" for chunk in chunks(LONG_B64))]),
        # If there are separators, it is not base64
        joined([f"'{chunk}'" for chunk in chunks(LONG_B64)], "','"),
        # Even joined, it is under 200 characters
        concatenated(LONG_B64[:160]),
    ],
    ids=[
        "variable-inside",
        "variable-first",
        "variable-item",
        "comma-join",
        "short-total",
    ],
)
def test_joined_value_with_a_variable_or_short_total_is_not_a_blob(value):
    source = (
        f"{CODEC}const tail = require('./tail');\nconst p = {value};\nnew Function(decode(p))();\n"
    )
    assert not exec_verified(source)
