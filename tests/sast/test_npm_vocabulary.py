from __future__ import annotations

import pytest
from hyena_sast import npm_vocabulary as vocabulary
from hyena_sast.npm_patterns import PATTERNS

RULES = {pattern.id: pattern for pattern in PATTERNS}

# (signal, text containing the string the rule should match, expected kind, provider, label)
SAMPLES = [
    ("webhook-bin", "https://abc.oastify.com/x", "domain", None, "oastify.com"),
    ("webhook-bin", "tunnel.ngrok-free.app", "domain", "ngrok", "tunnel.ngrok-free.app"),
    ("telegram-exfil", "https://api.telegram.org/bot1:x/send", "url", "telegram", None),
    ("cloudflare-workers-endpoint", "x.example.workers.dev", "domain", "cloudflare", None),
    ("discord-webhook", "https://discordapp.com/api/webhooks/1/x", "url", "discord", None),
    (
        "discord-webhook",
        "https://hooks.slack.com/services/T0FIXTURE/B0FIXTURE/aBcDeFgHiJkLmNoP",
        "url",
        "slack",
        None,
    ),
    ("pastebin-domain", "https://transfer.sh/x", "domain", None, "transfer.sh"),
    ("public-github-push", "git  push origin main", "command", "git", "git push"),
    ("public-github-push", "require('@octokit/rest')", "module", "github", "@octokit/"),
    ("ip-discovery-service", "https://api.ipify.org", "domain", None, "ipify.org"),
    ("reads-npmrc", "path.join(home, '.npmrc')", "file", "npm", ".npmrc"),
    ("reads-npmrc", "//registry/:_authToken=", "file", "npm", ".npmrc:_authToken"),
    ("reads-npmrc", "process.env.NPM_TOKEN", "env", "npm", "NPM_TOKEN"),
    ("reads-github-tokens", "process.env.GH_TOKEN", "env", "github", "GH_TOKEN"),
    ("reads-github-tokens", "t = 'ghp_0123456789abcdefABCD'", "embedded", "github", "ghp_*"),
    ("reads-github-tokens", "~/.config/gh/hosts.yml", "file", "github", "hosts.yml"),
    ("reads-gitlab-tokens", "glpat-0123456789abcdef_-xy", "embedded", "gitlab", "glpat-*"),
    ("reads-aws-creds", "env.AWS_SECRET_ACCESS_KEY", "env", "aws", "AWS_SECRET_ACCESS_KEY"),
    ("reads-vault-creds", "process.env.VAULT_ADDR", "env", "hashicorp-vault", None),
    ("reads-vault-creds", "process.env.VAULT_TOKEN", "env", "hashicorp-vault", None),
    ("reads-vault-creds", "home + '/.vault-token'", "file", "hashicorp-vault", None),
    ("reads-aws-creds", "home + '\\.aws\\credentials'", "file", "aws", ".aws/credentials"),
    ("reads-gcp-creds", "GOOGLE_APPLICATION_CREDENTIALS", "env", "gcp", None),
    ("reads-gcp-creds", "application_default_credentials.json", "file", "gcp", None),
    ("reads-azure-creds", "AZURE_CLIENT_SECRET", "env", "azure", None),
    ("reads-azure-creds", "home + '/.azure/'", "file", "azure", ".azure/"),
    ("reads-ssh-keys", "~/.ssh/id_ed25519", "file", "ssh", ".ssh/id_ed25519"),
    ("reads-ssh-keys", "-----BEGIN OPENSSH PRIVATE KEY-----", "embedded", "ssh", "PRIVATE KEY"),
    ("reads-ai-api-keys", "OPENAI_API_KEY", "env", "openai", None),
    ("reads-ai-api-keys", "sk-ant-0123456789abcdefgh", "embedded", "anthropic", "sk-ant-*"),
    ("reads-mcp-config", "claude_desktop_config.json", "file", "mcp", None),
    ("reads-pypirc", "pypi-AgEIcHlwaS5vcmcXYZ", "embedded", "pypi", "pypi-*"),
    ("reads-docker-creds", "~/.docker/config.json", "file", "docker", ".docker/config.json"),
    ("reads-kube-creds", "process.env.KUBECONFIG", "env", "kubernetes", "KUBECONFIG"),
    ("reads-slack-tokens", "xo" + "xb-0123456789-abc", "embedded", "slack", "xox*-*"),
    ("reads-discord-tokens", "discord/Local Storage/x", "file", "discord", "discord/Local Storage"),
    ("reads-shell-history", "~/.zsh_history", "file", "shell", ".zsh_history"),
    ("reads-wallet-files", "Exodus/exodus.wallet", "file", "exodus", "Exodus/"),
    (
        "reads-wallet-files",
        "nkbihfbeogaeaoehlefnkodbefgpgknn",
        "extension-id",
        "metamask",
        "metamask-extension-id",
    ),
    ("reads-chromium-creds", "Brave", "name", "brave", "Brave"),
    ("reads-firefox-creds", "~/Mozilla/Firefox/Profiles", "file", "firefox", None),
    ("invokes-secret-scanner", "trufflehog filesystem .", "command", "trufflehog", "trufflehog"),
    ("clipboard-access", "navigator.clipboard.read()", "api", None, "clipboard.read"),
    ("screen-capture", "require('screenshot-desktop')", "module", None, "screenshot-desktop"),
]


def test_every_table_signal_is_a_rule_built_from_the_table():
    assert set(RULES) >= vocabulary.SIGNALS
    for signal in vocabulary.SIGNALS:
        rule = RULES[signal]
        expressions = [rule.match] if rule.match is not None else list(rule.all_of)
        assert [e.pattern for e in expressions] == [
            vocabulary.expression(signal, group) for group in range(len(expressions))
        ]


def test_samples_cover_every_signal_in_the_table():
    assert {signal for signal, *_ in SAMPLES} == vocabulary.SIGNALS


@pytest.mark.parametrize(("signal", "text", "kind", "provider", "label"), SAMPLES)
def test_what_the_rule_matches_is_classified(signal, text, kind, provider, label):
    rule = RULES[signal]
    expression = rule.match if rule.match is not None else rule.all_of[0]
    match = expression.search(text)
    assert match is not None

    term = vocabulary.classify(signal, match.group(0))
    assert term is not None
    assert (term.kind, term.provider) == (kind, provider)
    if label is not None:
        assert vocabulary.artifact(term, match.group(0)) == label


def test_embedded_values_are_never_carried_verbatim():
    embedded = [
        term for table in vocabulary.TABLES.values() for term in table if term.kind == "embedded"
    ]
    assert embedded
    assert all(term.label is not None for term in embedded)

    term = vocabulary.classify("reads-github-tokens", "ghp_0123456789abcdefABCD")
    assert term is not None
    assert "0123456789" not in vocabulary.artifact(term, "ghp_0123456789abcdefABCD")


def test_unknown_signal_or_text_is_not_classified():
    assert vocabulary.classify("child-process-spawn", "exec(") is None
    assert vocabulary.classify("reads-aws-creds", "something else") is None


def test_second_expression_words_are_not_used_for_classification():
    # The browser store file name is the second expression: the rule's match position is the
    # first expression (the browser name).
    assert vocabulary.classify("reads-chromium-creds", "Login Data") is None
    assert [term.expression for term in vocabulary.terms("reads-chromium-creds", 1)] == [
        "Login Data",
        "Local State",
        r"Cookies\b",
        "Web Data",
    ]


def test_flow_analysis_reads_sensitive_paths_from_the_vocabulary():
    import hashlib

    from hyena_sast import npm_jsast

    assert npm_jsast._SENSITIVE_FILE_TARGETS is vocabulary.SENSITIVE_FILE_READS
    rows = [(label, e.pattern, int(e.flags)) for label, e in vocabulary.SENSITIVE_FILE_READS]
    # List of sensitive paths that flow analysis looks at: includes wallet extension IDs and
    # Firefox credentials.
    assert len(rows) == 13
    assert hashlib.sha256(repr(rows).encode()).hexdigest()[:16] == "009b5d443798ef95"


def test_rules_sharing_a_shape_are_built_from_one_fragment():
    from hyena_sast import npm_patterns

    def expressions(rule_id: str) -> list[str]:
        rule = RULES[rule_id]
        found = [rule.match] if rule.match is not None else list(rule.all_of)
        return [expression.pattern for expression in found]

    assert expressions("numeric-array-payload")[0] == npm_patterns._DYNAMIC_EXEC_CALL
    assert expressions("encoded-payload-execution")[0] == npm_patterns._DYNAMIC_EXEC_CALL
    assert expressions("eval-dynamic") == [npm_patterns._EVAL_CALL]
    assert expressions("function-constructor") == [npm_patterns._FUNCTION_CONSTRUCTOR]
    assert npm_patterns._CHILD_PROCESS_CALL in expressions("child-process-spawn")[0]
    assert expressions("long-base64-literal") == [npm_patterns._LONG_BASE64_LITERAL]
    assert expressions("long-hex-literal") == [npm_patterns._LONG_HEX_LITERAL]
    assert expressions("encoded-payload-execution")[1].startswith(
        f"{npm_patterns._LONG_BASE64_LITERAL}|{npm_patterns._LONG_HEX_LITERAL}|"
    )
    assert expressions("env-dump")[0].startswith(npm_patterns._ENV_STRINGIFY + "|")
    assert expressions("http-module-exfil")[1].startswith(npm_patterns._ENV_STRINGIFY + "|")
    assert expressions("obfuscated-identifiers") == [
        f"{npm_patterns._OBFUSCATED_NAME}|{npm_patterns._STRING_ARRAY_INDEX_SHIFT}"
    ]
    assert expressions("obfuscated-literal-execution") == [npm_patterns._OBFUSCATED_NAME]
    assert expressions("py-process-exec") == [npm_patterns._PY_PROCESS_EXEC]
    assert expressions("py-object-graph-command-exec")[1] == npm_patterns._PY_PROCESS_EXEC
