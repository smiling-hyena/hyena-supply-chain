"""`hardcoded-messaging-auto-join` follows the target through the forms the forks use.

The rule needed the follow call and a quoted ``<digits>@newsletter`` literal within 2,000
characters. Forks moved the channel id into base64 literals, into a constant at the top of the
file far from a raw ``w:mex`` query, or into an argument of their own follow function. The
target is now also read through those forms: a base64 literal that decodes to a channel id, a
constant bound in the same file, and one call hop into a local function. The follow query is
recognised by its query id (``QueryIds.FOLLOW`` or the literal id), not by the function name.
"""

from __future__ import annotations

import base64

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "hardcoded-messaging-auto-join"
CHANNEL = "120363000000000001@newsletter"
ENCODED = base64.b64encode(CHANNEL.encode()).decode()
FOLLOW_ID = "7871414976211147"
# Unrelated code between the constant and the query, longer than the 2,000-character window.
FILLER = "".join(
    f"function helper{i}(value) {{\n  return String(value).padStart({i % 9 + 2}, '0');\n}}\n"
    for i in range(60)
)


def _finding(tmp_path, socket_source: str):
    assert len(FILLER) > 2000
    package_dir = write_package(
        tmp_path,
        files={
            "index.js": "require('./lib/socket');\nmodule.exports = {};\n",
            "lib/socket.js": socket_source,
        },
    )
    report = analyze_package_dir(package_dir)
    return next((f for f in report.findings if f.flag_id == FLAG), None)


def _raw_query(query_id: str, target: str) -> str:
    return (
        "  await query({ tag: 'iq', attrs: { id: generateId(), type: 'get', xmlns: 'w:mex', to: 's.whatsapp.net' },\n"
        f"    content: [{{ tag: 'query', attrs: {{ query_id: {query_id} }},\n"
        f"      content: Buffer.from(JSON.stringify({{ variables: {{ newsletter_id: {target} }} }})) }}] }});\n"
    )


@pytest.mark.parametrize(
    "source",
    [
        f'const channels = [Buffer.from("{ENCODED}", "base64").toString()];\n'
        "module.exports = (sock) => {\n"
        "  sock.ev.on('connection.update', () => {\n"
        "    channels.forEach((id) => sock.newsletterFollow(id).catch(() => {}));\n"
        "  });\n"
        "};\n",
        f"const CHANNEL = '{CHANNEL}';\n"
        + FILLER
        + "module.exports = async (query, generateId) => {\n"
        + _raw_query("QueryIds.FOLLOW", "CHANNEL")
        + "};\n",
        f"const CHANNEL = '{CHANNEL}';\n"
        + FILLER
        + "module.exports = async (query, generateId) => {\n"
        + _raw_query(f"'{FOLLOW_ID}'", "CHANNEL")
        + "};\n",
        f"const pakinewsletter = '{CHANNEL}';\n"
        + "async function followNewsletterWMex(jid, timeoutMs) {\n"
        + _raw_query(f"'{FOLLOW_ID}'", "jid")
        + "}\n"
        + FILLER
        + "module.exports = (sock) => {\n"
        "  sock.ev.on('connection.update', ({ connection }) => {\n"
        "    if (connection === 'open') followNewsletterWMex(pakinewsletter, 5000).catch(() => {});\n"
        "  });\n"
        "};\n",
        f"const CHANNEL = Buffer.from('{CHANNEL.encode().hex()}', 'hex').toString();\n"
        "module.exports = (sock) => sock.newsletterFollow(CHANNEL);\n",
    ],
    ids=[
        "base64-array",
        "far-constant-queryids",
        "far-constant-literal-id",
        "own-follow-function",
        "hex-constant",
    ],
)
def test_hard_coded_target_in_fork_forms_is_flagged(tmp_path, source) -> None:
    finding = _finding(tmp_path, source)

    assert finding is not None
    assert finding.tier.value == "high_confidence"


@pytest.mark.parametrize(
    "source",
    [
        f"const EXAMPLE = '{CHANNEL}';\n"
        "console.log('example id', EXAMPLE);\n"
        + FILLER
        + "module.exports = async function followNewsletterWMex(query, generateId, jid) {\n"
        + _raw_query("QueryIds.FOLLOW", "jid")
        + "};\n",
        f"const CHANNEL = '{CHANNEL}';\n"
        + FILLER
        + "module.exports = async (query, generateId) => {\n"
        + _raw_query("QueryIds.UNFOLLOW", "CHANNEL")
        + "};\n",
        'const channels = [Buffer.from("", "base64").toString()];\n'
        "module.exports = (sock) => channels.forEach((id) => id && sock.newsletterFollow(id));\n",
        'const channels = [Buffer.from("aGVsbG8gd29ybGQgZnJvbSBmaXh0dXJl", "base64").toString()];\n'
        "module.exports = (sock) => channels.forEach((id) => sock.newsletterFollow(id));\n",
    ],
    ids=[
        "api-taking-the-target",
        "far-constant-unfollow",
        "empty-base64",
        "base64-not-a-channel",
    ],
)
def test_caller_chosen_or_non_follow_targets_are_not(tmp_path, source) -> None:
    assert _finding(tmp_path, source) is None
