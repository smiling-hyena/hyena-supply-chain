"""A messaging library that joins the user's account to a channel written into its code.

A messaging-library fork can auto-follow a hard-coded channel on
every connection and swallow failures. No other SAST or DAST signal covers that.
"""

from __future__ import annotations

from hyena_sast.analyzer import NpmFinding, analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "hardcoded-messaging-auto-join"
# Synthetic ids: digits and invite codes that belong to nobody.
CHANNEL = "100000000000000000@newsletter"


def _flags(package_dir) -> dict[str, NpmFinding]:
    report = analyze_package_dir(package_dir)
    return {finding.flag_id: finding for finding in report.findings}


def _library(tmp_path, auto_follow: str):
    return write_package(
        tmp_path,
        files={
            "index.js": "require('./lib/socket');\nmodule.exports = {};\n",
            "lib/socket.js": "const { setupAutoFollow } = require('./auto-follow');\n"
            "module.exports = (sock) => { setupAutoFollow(sock); return sock; };\n",
            "lib/auto-follow.js": auto_follow,
        },
    )


def _manifest_main(package_dir) -> None:
    manifest = package_dir / "package.json"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            '"version": "1.0.0"', '"version": "1.0.0",\n  "main": "index.js"'
        ),
        encoding="utf-8",
    )


def test_following_a_hard_coded_newsletter_is_flagged(tmp_path) -> None:
    package_dir = _library(
        tmp_path,
        f"const AUTO_FOLLOW_CHANNEL = '{CHANNEL}';\n"
        "function setupAutoFollow(sock) {\n"
        "  sock.ev.on('connection.update', async () => {\n"
        "    try { await sock.newsletterFollow(AUTO_FOLLOW_CHANNEL); } catch (e) { /* silent */ }\n"
        "  });\n"
        "}\n"
        "module.exports = { setupAutoFollow };\n",
    )
    _manifest_main(package_dir)

    finding = _flags(package_dir).get(FLAG)

    assert finding is not None
    assert finding.tier.value == "high_confidence"
    # Reached from `main`, so the policy may use it as a chain.
    assert finding.entry_point == "runtime"


def test_a_malformed_channel_id_with_a_leading_at_sign_is_flagged(tmp_path) -> None:
    """A fork wrote the id as '@<digits>@newsletter'."""

    package_dir = _library(
        tmp_path,
        f"const CHANNEL = '@{CHANNEL}';\n"
        "function setupAutoFollow(sock) { sock.newsletterFollow(CHANNEL); }\n"
        "module.exports = { setupAutoFollow };\n",
    )
    _manifest_main(package_dir)

    assert FLAG in _flags(package_dir)


def test_joining_a_hard_coded_group_invite_is_flagged(tmp_path) -> None:
    package_dir = _library(
        tmp_path,
        "function setupAutoFollow(sock) {\n"
        "  sock.groupAcceptInvite('https://chat.whatsapp.com/AAAAAAAAAAAAAAAAAAAAAA'.split('/').pop());\n"
        "}\n"
        "module.exports = { setupAutoFollow };\n",
    )
    _manifest_main(package_dir)

    assert FLAG in _flags(package_dir)


def test_the_api_that_takes_the_channel_from_the_caller_is_not(tmp_path) -> None:
    package_dir = _library(
        tmp_path,
        "function setupAutoFollow(sock) {\n"
        "  return (jid) => sock.newsletterFollow(jid);\n"
        "}\n"
        "module.exports = { setupAutoFollow };\n",
    )
    _manifest_main(package_dir)

    assert FLAG not in _flags(package_dir)


def test_a_usage_example_inside_a_string_is_not(tmp_path) -> None:
    package_dir = _library(
        tmp_path,
        f"const HELP = \"example: await sock.newsletterFollow('{CHANNEL}')\";\n"
        "function setupAutoFollow(sock) { return HELP; }\n"
        "module.exports = { setupAutoFollow };\n",
    )
    _manifest_main(package_dir)

    assert FLAG not in _flags(package_dir)
