"""Policy v23: installers fetching their own release, library env switches, loopback probes.

These shapes are ordinary in benign tools.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_chain_bounds_v19 import _rules, _sast
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict, _summary_with


def _add(value, signal_type: str, detail: dict[str, Any]) -> None:
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type=signal_type, payload={"ecosystem": "npm", "detail": detail})
    )


def _shell_to_network(requests: list[dict[str, Any]]):
    value, signal = make_input()
    _summary_with(value, shell_spawns=1, sinkholed_requests=len(requests), sensitive_requires=1)
    _add(
        value,
        "dast.npm.process.execve",
        {"pid": 65, "ppid": 1, "argv": ["/bin/sh", "-c", "node install.js"]},
    )
    for request in requests:
        _add(value, "dast.npm.network.sinkholed_request", request)
    return value, signal


def _labels(value, signal) -> list[str]:
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


def test_an_installer_downloading_its_own_release_binary_is_not_a_chain() -> None:
    value, signal = _shell_to_network(
        [
            {
                "method": "GET",
                "sni": "github.com",
                "headers": {"Host": "github.com"},
                "path": "/evilmartians/lefthook/releases/download/v2.1.14/lefthook_Linux_x86_64",
            }
        ]
    )

    assert "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK" not in _labels(value, signal)


def test_posting_to_a_webhook_is_still_a_chain() -> None:
    value, signal = _shell_to_network(
        [
            {
                "method": "POST",
                "sni": "webhook.site",
                "headers": {"Host": "webhook.site"},
                "path": "/abc",
            }
        ]
    )

    assert "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK" in _labels(value, signal)


def test_a_release_download_plus_a_beacon_elsewhere_is_still_a_chain() -> None:
    value, signal = _shell_to_network(
        [
            {
                "method": "GET",
                "headers": {"Host": "github.com"},
                "path": "/o/r/releases/download/v1/bin",
            },
            {"method": "GET", "headers": {"Host": "ipinfo.io"}, "path": "/json"},
        ]
    )

    assert "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK" in _labels(value, signal)


def _env_to_network(caller: str):
    value, signal = make_input()
    _summary_with(value, env_enum_near_network=1)
    _add(value, "dast.npm.env.enumerate", {"pid": 68, "caller_file": caller, "count": 40})
    _add(value, "dast.npm.dns.query", {"domain": "collector.invalid"})
    return value, signal


def test_the_debug_library_reading_its_switches_is_not_a_sensitive_source() -> None:
    value, signal = _env_to_network("/app/node_modules/safe/node_modules/debug/src/node.js")

    assert "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK" not in _labels(value, signal)


def test_package_code_enumerating_the_environment_still_is() -> None:
    value, signal = _env_to_network("/app/node_modules/safe/index.js")

    assert "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK" in _labels(value, signal)


def test_a_shell_socket_to_this_machine_is_a_port_check() -> None:
    """A tunnel helper package: waiting for its own forwarded port inside the user's session."""

    value, _ = make_input()
    _sast(
        value,
        "py-reverse-shell",
        excerpt="bash -lc 'true >/dev/tcp/127.0.0.1/{port}'",
        tier="high_confidence",
    )

    assert "SAST_HIGH_CONFIDENCE_TIER_CHAIN" not in _rules(value)


def test_a_telegram_bot_token_from_configuration_is_not_an_exfiltration_destination() -> None:
    value, _ = make_input()
    for signal_type, excerpt, tier in [
        ("reads-env-vars", "const debug = process.env.DEBUG;", "context"),
        ("base64-decode", 'Buffer.from(value, "base64")', "context"),
        ("outbound-http-request", 'fetch("https://api.invalid/v1")', "context"),
        (
            "telegram-exfil",
            "fetch(`https://api.telegram.org/bot${telegramBotToken}/sendMessage`)",
            "exfil",
        ),
    ]:
        _sast(value, signal_type, line=10, excerpt=excerpt, tier=tier)

    assert "NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE" not in _rules(value, VerdictLabel.MALICIOUS)
