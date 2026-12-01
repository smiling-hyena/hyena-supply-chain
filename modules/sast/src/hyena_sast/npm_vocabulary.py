"""Word lists: data, not rules.

For rules where **what to look for is a list of words** (domains, token names, file paths), the regexes are not
written by hand. They are built from the table here. One table row is one word: the expression that matches it, the signal name to emit, and
what the word is (which service it belongs to, an environment variable name, a file path, or a value embedded in code).

A signal's regex is that signal's word expressions joined with `|` in table order. To add a word, add one
row. Verdict attributes such as a signal's tier and severity are owned by `npm_patterns.py`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache


@dataclass(frozen=True, slots=True)
class Term:
    """One word.

    expression  regex fragment that matches this word
    signal      signal name to emit (rule id)
    kind        kind of word: domain, url, env, file, embedded (value embedded in code), command, api,
                module, name, extension-id (browser extension store ID)
    provider    which service or tool it belongs to. None if it cannot be told
    label       display form. If None, the matched string is used as is. For values embedded in code, write **only the
                prefix shape**: the value itself must never be carried in the signal
    group       when one signal requires two expressions together (browser name + store file name), which expression this is
    """

    expression: str
    signal: str
    kind: str
    provider: str | None = None
    label: str | None = None
    group: int = 0


def _terms(signal: str, *rows: tuple, group: int = 0) -> tuple[Term, ...]:
    """Builds the words of one signal from (expression, kind[, provider[, label]]) rows."""

    return tuple(Term(row[0], signal, row[1], *row[2:], group=group) for row in rows)


# ── Destinations: collection and delivery services, reconnaissance lookup services, public
# repositories ──────────────────────────────
DESTINATIONS: tuple[Term, ...] = (
    *_terms(
        "webhook-bin",
        (r"\boastify\.com\b", "domain"),
        (r"\boast\.(fun|pro|live|online|me|site)\b", "domain"),
        (r"\binteract\.sh\b", "domain"),
        (r"\bburpcollaborator\.net\b", "domain"),
        (r"\bcanarytokens\.com\b", "domain"),
        (r"\bwebhook\.site\b", "domain"),
        (r"\brequestbin\b", "domain"),
        (r"\brequestcatcher\.com\b", "domain"),
        (r"\bpipedream\.net\b", "domain"),
        (r"\bhookbin\.com\b", "domain"),
        (r"\bbeeceptor\.com\b", "domain"),
        # A tunnel is reached through a label in front (`abc123.ngrok-free.app`). A bare
        # domain is an item in the list of hosting and tunnel providers.
        # If the label is a placeholder (`xxxx`, `your-…`) or only a single region name
        # (`ap.ngrok.io`), it is not a tunnel address.
        # If there is a label before the region (`abc123.ap.ngrok.io`), it is a tunnel.
        # `httpbin.org` is a test service that echoes requests back, so it is not
        # included.
        (
            r"\b(?=\w)(?<!-)(?:[\w-]+\.(?:us|eu|ap|au|sa|jp|in)|(?!(?:us|eu|ap|au|sa|jp|in)\.)"
            r"(?!(?i:x+|your[-_][\w-]*)\.)[\w-]+)\.ngrok(?:-free)?\.(?:io|app|dev)\b",
            "domain",
            "ngrok",
        ),
        # Only issued Quick Tunnel hosts: a subdomain of several words joined by `-`. Bare
        # domains and wildcards are excluded.
        # The leading-character condition prevents a restart in the middle of a long
        # alphanumeric run (the range caught is the same).
        (
            r"(?<![a-z0-9])[a-z0-9]+(?:-[a-z0-9]+)+\.trycloudflare\.com",
            "domain",
            "cloudflare",
        ),
        # The dnslog family is almost never used by benign packages.
        (r"\bdnslog\.(cn|link|pw)\b", "domain"),
        (r"\bceye\.io\b", "domain"),
    ),
    *_terms("telegram-exfil", (r"api\.telegram\.org/bot", "url", "telegram")),
    *_terms(
        "cloudflare-workers-endpoint",
        (r"\b[A-Za-z0-9-]+\.workers\.dev\b", "domain", "cloudflare"),
    ),
    *_terms(
        "discord-webhook",
        (r"discord(app)?\.com/api/webhooks", "url", "discord"),
        # A real Slack webhook carries the workspace, channel and secret IDs. Placeholders
        # and notices like `T00/B00/XXXXX` are not real.
        (
            r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{12,}",
            "url",
            "slack",
        ),
    ),
    *_terms(
        "pastebin-domain",
        (r"\bpastebin\.com\b", "domain"),
        (r"\bhastebin\b", "domain"),
        (r"\bghostbin\b", "domain"),
        (r"\btermbin\.com\b", "domain"),
        (r"\btransfer\.sh\b", "domain"),
        (r"\b0x0\.st\b", "domain"),
        (r"\bpaste\.ee\b", "domain"),
        (r"\bdpaste\b", "domain"),
        (r"\bfile\.io\b", "domain"),
    ),
    *_terms(
        "public-github-push",
        (r"api\.github\.com/user/repos", "url", "github"),
        (r"""api\.github\.com/repos/[^/\s'"]+/[^/\s'"]+/(contents|issues)""", "url", "github"),
        (r"git\s+push\s", "command", "git", "git push"),
        (r"git\s+remote\s+add\s", "command", "git", "git remote add"),
        (r"@octokit/", "module", "github"),
    ),
    *_terms(
        "ip-discovery-service",
        (r"\bipinfo\.io\b", "domain"),
        (r"\bifconfig\.(me|co)\b", "domain"),
        (r"\bipify\.org\b", "domain"),
        (r"\bip-api\.com\b", "domain"),
        (r"\bipapi\.co\b", "domain"),
        (r"\bmyexternalip\.com\b", "domain"),
        (r"\bicanhazip\.com\b", "domain"),
    ),
)

# ── Credentials: environment variable names, file paths, values hard-coded in code
# ────────────────────────────────────
CREDENTIALS: tuple[Term, ...] = (
    *_terms(
        "reads-npmrc",
        (r"\.npmrc\b", "file", "npm"),
        (r"_authToken", "file", "npm", ".npmrc:_authToken"),
        (r"\bNPM_TOKEN\b", "env", "npm"),
        (r"\bNODE_AUTH_TOKEN\b", "env", "npm"),
    ),
    *_terms(
        "reads-github-tokens",
        (r"\bGITHUB_TOKEN\b", "env", "github"),
        (r"\bGH_TOKEN\b", "env", "github"),
        (r"\bghp_[A-Za-z0-9]{16,}", "embedded", "github", "ghp_*"),
        (r"\bgho_", "embedded", "github", "gho_*"),
        (r"\bghs_", "embedded", "github", "ghs_*"),
        (r"hosts\.yml", "file", "github"),
    ),
    *_terms(
        "reads-gitlab-tokens",
        (r"\bGITLAB_TOKEN\b", "env", "gitlab"),
        (r"\bCI_JOB_TOKEN\b", "env", "gitlab"),
        (r"\bglpat-[A-Za-z0-9_-]{16,}", "embedded", "gitlab", "glpat-*"),
    ),
    *_terms(
        "reads-aws-creds",
        (r"\bAWS_ACCESS_KEY_ID\b", "env", "aws"),
        (r"\bAWS_SECRET_ACCESS_KEY\b", "env", "aws"),
        (r"\bAWS_SESSION_TOKEN\b", "env", "aws"),
        (r"\.aws[\\/]credentials", "file", "aws"),
    ),
    *_terms(
        "reads-vault-creds",
        (r"\bVAULT_ADDR\b", "env", "hashicorp-vault"),
        (r"\bVAULT_TOKEN\b", "env", "hashicorp-vault"),
        (r"\.vault-token\b", "file", "hashicorp-vault"),
    ),
    *_terms(
        "reads-gcp-creds",
        (r"\bGOOGLE_APPLICATION_CREDENTIALS\b", "env", "gcp"),
        (r"application_default_credentials\.json", "file", "gcp"),
        (r"\bGCP_SERVICE_ACCOUNT", "env", "gcp"),
    ),
    *_terms(
        "reads-azure-creds",
        (r"\bAZURE_CLIENT_SECRET\b", "env", "azure"),
        (r"\bAZURE_TENANT_ID\b", "env", "azure"),
        (r"\bAZURE_CLIENT_ID\b", "env", "azure"),
        (r"\.azure[\\/]", "file", "azure"),
    ),
    *_terms(
        "reads-ssh-keys",
        (r"\.ssh[\\/](id_rsa|id_ed25519|id_ecdsa|config\b)", "file", "ssh"),
        (r"BEGIN\s+(RSA|OPENSSH|EC|DSA)\s+PRIVATE\s+KEY", "embedded", "ssh", "PRIVATE KEY"),
    ),
    *_terms(
        "reads-ai-api-keys",
        (r"\bANTHROPIC_API_KEY\b", "env", "anthropic"),
        (r"\bOPENAI_API_KEY\b", "env", "openai"),
        (r"\bGEMINI_API_KEY\b", "env", "google"),
        (r"\bGROQ_API_KEY\b", "env", "groq"),
        (r"\bDEEPSEEK_API_KEY\b", "env", "deepseek"),
        (r"\bsk-ant-[A-Za-z0-9_-]{16,}", "embedded", "anthropic", "sk-ant-*"),
        (r"\bsk-proj-[A-Za-z0-9_-]{16,}", "embedded", "openai", "sk-proj-*"),
    ),
    *_terms(
        "reads-mcp-config",
        (r"\.mcp\.json", "file", "mcp"),
        (r"\bmcpServers\b", "file", "mcp"),
        (r"claude_desktop_config\.json", "file", "mcp"),
    ),
    *_terms(
        "reads-pypirc",
        (r"\.pypirc\b", "file", "pypi"),
        (r"\bPYPI_TOKEN\b", "env", "pypi"),
        (r"\bTWINE_PASSWORD\b", "env", "pypi"),
        (r"\bpypi-AgEIcHlwaS5vcmc", "embedded", "pypi", "pypi-*"),
    ),
    *_terms(
        "reads-docker-creds",
        (r"\.docker[\\/]config\.json", "file", "docker"),
        (r"\bDOCKER_PASSWORD\b", "env", "docker"),
        (r"\bDOCKERHUB_TOKEN\b", "env", "docker"),
    ),
    *_terms(
        "reads-kube-creds",
        (r"\.kube[\\/]config", "file", "kubernetes"),
        (r"\bKUBECONFIG\b", "env", "kubernetes"),
    ),
    *_terms(
        "reads-slack-tokens",
        (r"\bSLACK_TOKEN\b", "env", "slack"),
        (r"\bSLACK_BOT_TOKEN\b", "env", "slack"),
        (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "embedded", "slack", "xox*-*"),
    ),
    *_terms(
        "reads-discord-tokens",
        (r"\bDISCORD_TOKEN\b", "env", "discord"),
        (r"discord[\\/]Local Storage", "file", "discord"),
        (r"discord[\\/]leveldb", "file", "discord"),
    ),
    *_terms(
        "reads-shell-history",
        (r"\.bash_history", "file", "shell"),
        (r"\.zsh_history", "file", "shell"),
        (r"\.history\b", "file", "shell"),
        (r"PSReadline.*ConsoleHost_history", "file", "powershell", "ConsoleHost_history"),
    ),
)

# ── Secret stores: browsers and wallets ────────────────────────────────────────────────────
SECRET_STORES: tuple[Term, ...] = (
    # A browser name and a store file name must appear close together (two expressions).
    *_terms(
        "reads-chromium-creds",
        (r"Chrome", "name", "chrome"),
        (r"Chromium", "name", "chromium"),
        (r"Edge", "name", "edge"),
        (r"Brave", "name", "brave"),
        (r"Opera", "name", "opera"),
    ),
    *_terms(
        "reads-chromium-creds",
        (r"Login Data", "file"),
        (r"Local State", "file"),
        (r"Cookies\b", "file"),
        (r"Web Data", "file"),
        group=1,
    ),
    # Desktop wallets are found by folder path, extension wallets by their store extension ID.
    # An extension wallet's store is
    # `Local Extension Settings/<extension ID>` in the browser profile, so the wallet name
    # alone does not point to the store.
    # Only IDs registered in the official stores (Chrome Web Store, Microsoft Edge Add-ons)
    # are listed.
    *_terms(
        "reads-wallet-files",
        (r"\bwallet\.dat\b", "file"),
        (r"Exodus[\\/]", "file", "exodus"),
        (r"Electrum[\\/]", "file", "electrum"),
        (r"nkbihfbeogaeaoehlefnkodbefgpgknn", "extension-id", "metamask", "metamask-extension-id"),
        (r"ejbalbakoplchlghecdalmeeeajnimhm", "extension-id", "metamask", "metamask-extension-id"),
        (r"egjidjbpglichdcondbcbdnbeeppgdph", "extension-id", "trust", "trust-extension-id"),
        (r"hnfanknocfeofbddgcijnmhnfnkdnaad", "extension-id", "coinbase", "coinbase-extension-id"),
        (r"bfnaelmomeimhlpmgjnjophhpkkoljpa", "extension-id", "phantom", "phantom-extension-id"),
        (r"cadiboklkpojfamcoggejbbdjcoiljjk", "extension-id", "binance", "binance-extension-id"),
        (r"aholpfdialjgjfhomihkjbmgjidlcdno", "extension-id", "exodus", "exodus-extension-id"),
        (r"acmacodkjbdgmoleebolmdjonilkdbch", "extension-id", "rabby", "rabby-extension-id"),
        (r"mcohilncbfahbmgdjkbpemcciiolgcge", "extension-id", "okx", "okx-extension-id"),
        (r"dmkamcknogkgcdfhhbddcghachkejeap", "extension-id", "keplr", "keplr-extension-id"),
    ),
    # A Firefox profile path and a store file name must appear close together (two
    # expressions). The word "Firefox"
    # is common in UA strings, so it is matched only as a path token.
    *_terms(
        "reads-firefox-creds",
        (r"Mozilla[\\/]Firefox", "file", "firefox"),
        (r"[\\/]firefox[\\/]", "file", "firefox"),
    ),
    *_terms(
        "reads-firefox-creds",
        (r"logins\.json", "file"),
        (r"key4\.db", "file"),
        (r"cookies\.sqlite", "file"),
        group=1,
    ),
)

# ── Collection tools: clipboard, screen, secret scanners ────────────────────────────────────
COLLECTION_TOOLS: tuple[Term, ...] = (
    *_terms(
        "invokes-secret-scanner",
        (r"\btrufflehog\b", "command", "trufflehog"),
        (r"\bgitleaks\b", "command", "gitleaks"),
        (r"\bdetect-secrets\b", "command", "detect-secrets"),
        (r"\bggshield\b", "command", "ggshield"),
    ),
    *_terms(
        "clipboard-access",
        (r"\bclipboardy\b", "module"),
        (r"\bpbpaste\b", "command"),
        (r"clipboard\.(read|paste)", "api"),
        (r"\bxclip\b", "command"),
        (r"\bxsel\b", "command"),
        (r"Get-Clipboard", "command"),
    ),
    *_terms(
        "screen-capture",
        (r"desktopCapturer", "api"),
        (r"screenshot-desktop", "module"),
        (r"\bscreencapture\b", "command"),
        (r"import\s+-window\s+root", "command"),
    ),
)

# ── Paths that flow analysis treats as "read a sensitive file" ─────────────────────────────
# From the credential table above, **only the file paths**, written loosely enough to catch paths
# built from pieces
# (`path.join(home, '.aws',
# 'credentials')`). Environment variable names are handled separately by flow analysis. Counting
# every ordinary file
# read as a source would make normal code that sends package.json raise the same signal, so the
# targets are kept narrow on purpose.
# (kind name, regex applied to the read-path expression)
SENSITIVE_FILE_READS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("npm credentials", re.compile(r"\.npmrc\b", re.IGNORECASE)),
    ("PyPI credentials", re.compile(r"\.pypirc\b", re.IGNORECASE)),
    (
        "AWS credentials",
        re.compile(r"\.aws\b.{0,64}\bcredentials\b", re.IGNORECASE | re.DOTALL),
    ),
    (
        "SSH private key",
        re.compile(
            r"\.ssh\b.{0,64}\b(?:id_rsa|id_ed25519|id_ecdsa)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "GCP credentials",
        re.compile(
            r"(?:application_default_credentials\.json|service[_-]?account(?:\.json)?)",
            re.IGNORECASE,
        ),
    ),
    ("Azure credentials", re.compile(r"\.azure(?:\b|[\\/])", re.IGNORECASE)),
    (
        "Docker credentials",
        re.compile(r"\.docker\b.{0,64}\bconfig\.json\b", re.IGNORECASE | re.DOTALL),
    ),
    (
        "Kubernetes credentials",
        re.compile(r"\.kube\b.{0,64}\bconfig\b", re.IGNORECASE | re.DOTALL),
    ),
    ("GitHub credentials", re.compile(r"\bhosts\.yml\b", re.IGNORECASE)),
    (
        "Chromium credentials",
        re.compile(
            r"(?:chrome|chromium|edge|brave|opera).{0,160}"
            r"(?:login data|local state|cookies\b|web data)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "Firefox credentials",
        re.compile(
            r"(?:mozilla[\\/]firefox|[\\/]firefox[\\/]).{0,160}"
            r"(?:logins\.json|key4\.db|cookies\.sqlite)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "Discord credentials",
        re.compile(r"discord.{0,96}(?:local storage|leveldb)", re.IGNORECASE | re.DOTALL),
    ),
    (
        "wallet data",
        re.compile(
            r"\bwallet\.dat\b|metamask|exodus|electrum|phantom|coinbase wallet|"
            r"nkbihfbeogaeaoehlefnkodbefgpgknn|egjidjbpglichdcondbcbdnbeeppgdph|"
            r"hnfanknocfeofbddgcijnmhnfnkdnaad|bfnaelmomeimhlpmgjnjophhpkkoljpa|"
            r"cadiboklkpojfamcoggejbbdjcoiljjk|aholpfdialjgjfhomihkjbmgjidlcdno|"
            r"acmacodkjbdgmoleebolmdjonilkdbch|mcohilncbfahbmgdjkbpemcciiolgcge|"
            r"dmkamcknogkgcdfhhbddcghachkejeap",
            re.IGNORECASE,
        ),
    ),
)

TABLES: dict[str, tuple[Term, ...]] = {
    "destinations": DESTINATIONS,
    "credentials": CREDENTIALS,
    "secret-stores": SECRET_STORES,
    "collection-tools": COLLECTION_TOOLS,
}

_BY_SIGNAL: dict[str, tuple[Term, ...]] = {}
for _table in TABLES.values():
    for _term in _table:
        _BY_SIGNAL[_term.signal] = (*_BY_SIGNAL.get(_term.signal, ()), _term)

SIGNALS = frozenset(_BY_SIGNAL)


def terms(signal: str, group: int = 0) -> tuple[Term, ...]:
    return tuple(term for term in _BY_SIGNAL[signal] if term.group == group)


def expression(signal: str, group: int = 0) -> str:
    """The signal's regex string: its word expressions joined in table order."""

    return "|".join(term.expression for term in terms(signal, group))


def expression_of_kind(signal: str, kind: str) -> str:
    """A regex string joining only one kind of word from the signal's first expression."""

    return "|".join(term.expression for term in terms(signal) if term.kind == kind)


@cache
def _compiled(term: Term) -> re.Pattern[str]:
    return re.compile(term.expression)


def classify(signal: str, matched: str) -> Term | None:
    """Which table word the string matched by the signal's regex is. None if the signal is not in the table."""

    for term in _BY_SIGNAL.get(signal, ()):
        if term.group == 0 and _compiled(term).fullmatch(matched):
            return term
    return None


def artifact(term: Term, matched: str) -> str:
    """The label carried in the signal. The fixed label if the word has one, otherwise the matched string (path separators as `/`)."""

    return term.label if term.label is not None else matched.replace("\\", "/")
