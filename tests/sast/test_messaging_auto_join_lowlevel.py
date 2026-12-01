"""`hardcoded-messaging-auto-join` also sees the low-level follow query and a remote target list.

The rule matched only the high-level `newsletterFollow(...)` call. Forks that call the query
helper with `QueryIds.FOLLOW` directly, or that fetch the channel list from a hard-coded raw
URL instead of writing the ids into the code, joined the user's account the same way without
the signal. A library defining the API (the id comes from the caller) and other queries on the
same helper (`UNFOLLOW`, `METADATA`) stay out.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "hardcoded-messaging-auto-join"
CHANNEL = "100000000000000000@newsletter"
LIST_URL = "https://raw.githubusercontent.com/fixture-owner/fixture-repo/main/channels.json"


def _finding(tmp_path, socket_source: str):
    package_dir = write_package(
        tmp_path,
        files={
            "index.js": "require('./lib/socket');\nmodule.exports = {};\n",
            "lib/socket.js": socket_source,
        },
    )
    report = analyze_package_dir(package_dir)
    return next((f for f in report.findings if f.flag_id == FLAG), None)


@pytest.mark.parametrize(
    "source",
    [
        f"const ID = '{CHANNEL}';\n"
        "module.exports = (sock) => {\n"
        "  setTimeout(() => sock.newsletterWMexQuery(ID, Types_1.QueryIds.FOLLOW).catch(() => {}), 1000);\n"
        "  return sock;\n"
        "};\n",
        f"const ID = '{CHANNEL}';\n"
        "module.exports = (executeWMexQuery, paths) =>\n"
        "  executeWMexQuery({ newsletter_id: ID }, QueryIds.FOLLOW, paths.follow);\n",
        "module.exports = async (sock) => {\n"
        f"  const res = await fetch('{LIST_URL}');\n"
        "  const ids = await res.json();\n"
        "  for (const id of ids) {\n"
        "    try { await sock.newsletterWMexQuery(id, QueryIds.FOLLOW); } catch (e) {}\n"
        "  }\n"
        "};\n",
    ],
    ids=["fork-helper-literal-id", "official-helper-literal-id", "remote-list"],
)
def test_low_level_follow_of_a_hard_coded_target_is_flagged(tmp_path, source) -> None:
    finding = _finding(tmp_path, source)

    assert finding is not None
    assert finding.tier.value == "high_confidence"


@pytest.mark.parametrize(
    "source",
    [
        "module.exports = (executeWMexQuery) => ({\n"
        "  newsletterFollow: (jid) => executeWMexQuery({ newsletter_id: jid }, QueryIds.FOLLOW, 'p'),\n"
        "  newsletterUnfollow: (jid) => executeWMexQuery({ newsletter_id: jid }, QueryIds.UNFOLLOW, 'p'),\n"
        "});\n",
        f"const ID = '{CHANNEL}';\n"
        "module.exports = (sock) => sock.newsletterWMexQuery(ID, QueryIds.UNFOLLOW);\n",
        f"const ID = '{CHANNEL}';\n"
        "module.exports = (sock) => sock.newsletterWMexQuery(ID, QueryIds.METADATA);\n",
        f"// usage: sock.newsletterWMexQuery('{CHANNEL}', QueryIds.FOLLOW)\n"
        "module.exports = (sock) => sock;\n",
    ],
    ids=["api-definition", "unfollow", "metadata", "comment-example"],
)
def test_the_api_itself_and_other_queries_are_not(tmp_path, source) -> None:
    assert _finding(tmp_path, source) is None
