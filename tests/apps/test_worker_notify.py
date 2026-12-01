"""What reaches the Discord channel, and what must not.

A notifier goes wrong in four ways worth a test: it floods the channel with a backlog or
with every suspicious report, it loses a malicious report because a send failed, it lets
package-controlled text ping people or break out of formatting, or it leaks the webhook
credential into a log or an error.
"""

from __future__ import annotations

import io
import json
import logging
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
from hyena_worker.notify import (
    DOWNLOADS_CACHE_SECONDS,
    DOWNLOADS_COOLDOWN_SECONDS,
    DOWNLOADS_SPACING_SECONDS,
    DOWNLOADS_UNKNOWN_CACHE_SECONDS,
    MAX_DIGEST_NAMES,
    MAX_DOWNLOADS_PER_PASS,
    MAX_IMMEDIATE_PER_PASS,
    MAX_MESSAGE_CHARS,
    Downloads,
    NotifyConfig,
    NotifyError,
    chunks,
    clean,
    duration,
    fetch_downloads,
    load_state,
    notify_once,
    post,
    read_webhook,
)

WEBHOOK = "https://discord.com/api/webhooks/1/fixture-token-not-real"


class Clock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value


class Channel:
    """A fake webhook. Records messages; can be told to refuse."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.fail_next = 0

    def __call__(self, url: str, content: str) -> None:
        assert url == WEBHOOK
        if self.fail_next:
            self.fail_next -= 1
            raise NotifyError("Discord refused the message: HTTP 429")
        self.messages.append(content)


def _config(tmp_path: Path, **overrides: Any) -> NotifyConfig:
    reports = tmp_path / "data" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    webhook = tmp_path / "discord-webhook"
    webhook.write_text(WEBHOOK + "\n", encoding="utf-8")
    defaults: dict[str, Any] = {
        "reports_root": reports,
        "state_path": tmp_path / "notify-state.json",
        "webhook_file": webhook,
        "dashboard_url": "https://dashboard.example.run.app",
        "digest_every_seconds": 3600.0,
        # The registry's statistics service is asked for real only where a test says so.
        "downloads": False,
    }
    return NotifyConfig(**{**defaults, **overrides})


def _report(
    config: NotifyConfig,
    stem: str,
    label: str,
    *,
    name: str = "left-pad",
    version: str = "1.0.0",
    ecosystem: str = "npm",
    raw: str | None = None,
    rules: tuple[str, ...] = (),
    published_at: str | None = None,
    collected_at: str | None = None,
    created_at: str | None = None,
    probability: float | None = None,
    processing: float | None = None,
    risk: float | None = None,
) -> Path:
    path = config.reports_root / f"{stem}.json"
    path.write_text(
        json.dumps(
            {
                "report_id": stem,
                "artifact": {
                    "package": {"ecosystem": ecosystem, "name": name, "version": version},
                    "published_at": published_at,
                    "artifact_reference": {"collected_at": collected_at},
                },
                "created_at": created_at,
                "total_processing_seconds": processing,
                "raw_llm_verdict": {"label": raw or label, "rationale": "RATIONALE-MUST-NOT-LEAVE"},
                "final_verdict": {
                    "label": label,
                    "probability_score": probability,
                    "risk_score": risk,
                    "rationale": "RATIONALE-MUST-NOT-LEAVE",
                },
                "sast_signals": {
                    "signals": [{"evidence": [{"excerpt": "EXCERPT-MUST-NOT-LEAVE"}]}]
                },
                "adjudication_records": [{"rule_id": rule, "applied": True} for rule in rules]
                + [{"rule_id": "NOT_APPLIED_RULE", "applied": False}],
            }
        ),
        encoding="utf-8",
    )
    return path


def _started(tmp_path: Path, **overrides: Any) -> tuple[NotifyConfig, Channel, Clock]:
    config = _config(tmp_path, **overrides)
    channel, clock = Channel(), Clock()
    notify_once(config, poster=channel, now=clock)  # the baseline pass
    return config, channel, clock


def test_turning_it_on_mid_run_does_not_replay_the_backlog(tmp_path: Path) -> None:
    config = _config(tmp_path)
    for index in range(5):
        _report(config, f"old-{index}", "malicious")
    channel = Channel()

    result = notify_once(config, poster=channel, now=Clock())

    assert result.baseline == 5
    assert channel.messages == []
    # And those reports stay quiet on the next pass too.
    assert notify_once(config, poster=channel, now=Clock()).sent_immediate == 0
    assert channel.messages == []


def test_a_malicious_report_is_sent_on_the_next_pass_with_a_link(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    _report(
        config,
        "r1",
        "malicious",
        name="evil-pkg",
        version="9.9.9",
        raw="suspicious",
        rules=("DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK",),
    )

    result = notify_once(config, poster=channel, now=clock)

    assert result.sent_immediate == 1
    [message] = channel.messages
    assert "`evil-pkg`" in message and "`9.9.9`" in message
    assert "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK" in message
    assert "NOT_APPLIED_RULE" not in message
    assert "<https://dashboard.example.run.app/#/report/r1>" in message
    assert "raw verdict suspicious" in message
    # Sent once.
    notify_once(config, poster=channel, now=clock)
    assert len(channel.messages) == 1


def test_no_evidence_or_model_rationale_leaves(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, digest_every_seconds=1.0)
    _report(config, "m", "malicious")
    _report(config, "s", "suspicious")
    notify_once(config, poster=channel, now=clock)
    clock.value += 10
    notify_once(config, poster=channel, now=clock)

    text = "\n".join(channel.messages)
    assert channel.messages
    assert "MUST-NOT-LEAVE" not in text


def test_suspicious_reports_wait_for_one_digest(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    for index in range(3):
        _report(config, f"s{index}", "suspicious", name=f"maybe-{index}")

    first = notify_once(config, poster=channel, now=clock)
    assert first.queued_for_digest == 3
    assert channel.messages == []

    clock.value += 3599
    notify_once(config, poster=channel, now=clock)
    assert channel.messages == []

    clock.value += 1
    result = notify_once(config, poster=channel, now=clock)
    assert result.digest_sent == 3
    [digest] = channel.messages
    assert "3 suspicious" in digest
    assert all(f"`maybe-{index}`" in digest for index in range(3))
    assert load_state(config.state_path).pending_digest == []


def test_a_large_digest_names_some_and_counts_the_rest(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, digest_every_seconds=1.0)
    for index in range(MAX_DIGEST_NAMES + 7):
        _report(config, f"s{index:03d}", "suspicious", name=f"pkg-{index}")
    clock.value += 5

    notify_once(config, poster=channel, now=clock)

    text = "\n".join(channel.messages)
    assert f"{MAX_DIGEST_NAMES + 7} suspicious" in text
    assert "and 7 more" in text
    assert all(len(message) <= MAX_MESSAGE_CHARS for message in channel.messages)


def test_benign_and_unsure_reports_are_never_sent(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, digest_every_seconds=1.0)
    _report(config, "b", "benign")
    _report(config, "i", "insufficient_evidence")
    clock.value += 5

    notify_once(config, poster=channel, now=clock)

    assert channel.messages == []


def test_a_refused_send_keeps_the_report_for_the_next_pass(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    _report(config, "r1", "malicious", name="evil")
    channel.fail_next = 1

    with pytest.raises(NotifyError):
        notify_once(config, poster=channel, now=clock)
    assert channel.messages == []

    result = notify_once(config, poster=channel, now=clock)
    assert result.sent_immediate == 1
    assert "`evil`" in channel.messages[0]


def test_a_refused_digest_is_not_lost(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, digest_every_seconds=1.0)
    _report(config, "s", "suspicious", name="maybe")
    clock.value += 5
    channel.fail_next = 1

    with pytest.raises(NotifyError):
        notify_once(config, poster=channel, now=clock)

    assert len(load_state(config.state_path).pending_digest) == 1
    notify_once(config, poster=channel, now=clock)
    assert "`maybe`" in channel.messages[0]


def test_package_text_cannot_ping_or_break_formatting(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    _report(config, "r1", "malicious", name="@everyone`\n**boom** <@123>", version="1.0\r\n# x")

    notify_once(config, poster=channel, now=clock)

    [message] = channel.messages
    lines = message.split("\n")
    # The name sits in one code span on the title line: the backtick that would close it
    # and the newline that would start a line of markdown are both gone.
    assert "`@everyone  **boom** <@123>`" in lines[0]
    assert "`1.0  # x`" in lines[0]
    assert not any(line.startswith(("#", "**boom**")) for line in lines)


def test_every_message_forbids_mentions(tmp_path: Path) -> None:
    sent: list[Any] = []

    class Response(io.BytesIO):
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    def opener(request: Any, timeout: float) -> Response:
        sent.append(request)
        return Response(b"")

    post(WEBHOOK, "hello @everyone", opener=opener)

    [request] = sent
    body = json.loads(request.data)
    assert body["allowed_mentions"] == {"parse": []}
    assert request.get_header("User-agent")


def test_errors_never_carry_the_webhook_url(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    headers = Message()
    headers["Retry-After"] = "2"

    def refusing(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(WEBHOOK, 429, "Too Many Requests", headers, None)

    with caplog.at_level(logging.DEBUG), pytest.raises(NotifyError) as raised:
        post(WEBHOOK, "x", opener=refusing)

    assert "fixture-token" not in str(raised.value)
    assert raised.value.__cause__ is None and raised.value.__suppress_context__
    assert "429" in str(raised.value) and "retry after 2s" in str(raised.value)
    assert "fixture-token" not in caplog.text


def test_a_file_that_is_not_a_webhook_is_refused_without_echoing_it(tmp_path: Path) -> None:
    path = tmp_path / "hook"
    path.write_text("https://evil.example/collect?token=secret-value", encoding="utf-8")

    with pytest.raises(ValueError) as raised:
        read_webhook(path)

    assert "secret-value" not in str(raised.value)


def test_a_dashboard_link_must_be_https(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _config(tmp_path, dashboard_url="http://10.20.30.6:8000")


def test_long_lines_are_packed_under_the_limit() -> None:
    lines = [f"line {index} " + "x" * 300 for index in range(20)] + ["y" * 5000]

    messages = chunks(lines)

    assert all(len(message) <= MAX_MESSAGE_CHARS for message in messages)
    assert sum(message.count("line ") for message in messages) == 20


def test_clean_keeps_ordinary_names_readable() -> None:
    assert clean("@scope/name") == "@scope/name"
    assert clean("") == "?"
    assert clean("a" * 500).endswith("…")


def test_a_malicious_message_carries_the_grade_and_the_three_times(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    _report(
        config,
        "r1",
        "malicious",
        name="example-pkg",
        version="10.0.3",
        raw="suspicious",
        rules=("DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK",),
        published_at="2026-01-01T17:10:05.123Z",
        collected_at="2026-01-01T17:11:40Z",
        created_at="2026-01-01T17:12:14.900000Z",
        probability=0.9945,
        processing=34.2,
        risk=1.0,
    )

    notify_once(config, poster=channel, now=clock)

    [message] = channel.messages
    assert message.split("\n") == [
        "🚨 **Malicious · risk 100** · npm `example-pkg` `10.0.3`",
        "Grade  Malicious · Probability 0.99 · raw verdict suspicious",
        "Published  2026-01-02 02:10:05 KST",
        "Collected  2026-01-02 02:11:40 KST (1m 35s after publish)",
        "Done  2026-01-02 02:12:14 KST (2m 10s after publish · analysis 34s)",
        "Evidence  DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK",
        "<https://dashboard.example.run.app/#/report/r1>",
    ]


def test_an_unknown_publish_time_is_said_not_invented(tmp_path: Path) -> None:
    """A replayed research sample has no registry record; its collection time is not it."""

    config, channel, clock = _started(tmp_path)
    _report(
        config,
        "r1",
        "malicious",
        collected_at="2026-09-13T17:11:40Z",
        created_at="2026-09-13T17:12:14Z",
        processing=34.0,
    )

    notify_once(config, poster=channel, now=clock)

    [message] = channel.messages
    assert "Published  (no time)" in message
    assert "after publish" not in message
    assert "Done  2026-09-14 02:12:14 KST (analysis 34s)" in message


def test_a_digest_line_says_when_each_package_was_published_and_judged(tmp_path: Path) -> None:
    config = _config(tmp_path, digest_every_seconds=3600.0)
    channel = Channel()
    # 2026-09-13T17:00:00Z = 2026-09-14 02:00 KST
    clock = Clock(start=1_789_318_800.0)
    notify_once(config, poster=channel, now=clock)
    _report(
        config,
        "s1",
        "suspicious",
        name="left-padx",
        version="1.0.2",
        published_at="2026-09-13T16:12:00Z",
        created_at="2026-09-13T17:05:30Z",
    )
    _report(config, "s2", "suspicious", name="chalk-nextgen", created_at="2026-09-13T17:44:00Z")
    notify_once(config, poster=channel, now=clock)
    clock.value += 3600

    notify_once(config, poster=channel, now=clock)

    [digest] = channel.messages
    lines = digest.split("\n")
    assert lines[0] == "🟡 **2 suspicious** · 2026-09-14 02:00 ~ 03:00 KST · awaiting review"
    assert (
        "· npm `left-padx` `1.0.2` · Published 01:12 · Done 02:05 (53m 30s) "
        "<https://dashboard.example.run.app/#/report/s1>"
    ) in lines
    assert (
        "· npm `chalk-nextgen` `1.0.0` · no publish time · Done 02:44 "
        "<https://dashboard.example.run.app/#/report/s2>"
    ) in lines


def test_many_malicious_reports_split_across_messages_are_each_sent_once(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path)
    for index in range(MAX_IMMEDIATE_PER_PASS):
        _report(
            config,
            f"r{index:02d}",
            "malicious",
            name=f"evil-{index:02d}",
            rules=tuple(f"RULE_{index}_{n}_" + "X" * 40 for n in range(4)),
            published_at="2026-09-13T17:10:05Z",
            collected_at="2026-09-13T17:11:40Z",
            created_at="2026-09-13T17:12:14Z",
        )

    result = notify_once(config, poster=channel, now=clock)

    assert result.sent_immediate == MAX_IMMEDIATE_PER_PASS
    assert len(channel.messages) > 1
    assert all(len(message) <= MAX_MESSAGE_CHARS for message in channel.messages)
    text = "\n".join(channel.messages)
    assert all(text.count(f"`evil-{index:02d}`") == 1 for index in range(MAX_IMMEDIATE_PER_PASS))
    # Nothing is left to send on the next pass.
    assert notify_once(config, poster=channel, now=clock).sent_immediate == 0


def test_a_backlog_of_malicious_reports_is_one_summary_not_a_flood(tmp_path: Path) -> None:
    """A notifier turned back on after a backlog would otherwise send one alert per package."""

    config, channel, clock = _started(tmp_path)
    count = MAX_DIGEST_NAMES + 5
    for index in range(count):
        _report(config, f"r{index:03d}", "malicious", name=f"evil-{index:03d}")

    result = notify_once(config, poster=channel, now=clock)

    assert result.sent_immediate == count
    assert len(channel.messages) <= 2
    text = "\n".join(channel.messages)
    assert f"{count} malicious reports arrived at once" in text
    assert "and 5 more" in text
    assert notify_once(config, poster=channel, now=clock).sent_immediate == 0


def test_durations_read_the_way_a_person_says_them() -> None:
    assert duration(34.2) == "34s"
    assert duration(129) == "2m 9s"
    assert duration(3600 + 300) == "1h 5m"
    assert duration(2 * 86_400 + 3 * 3600 + 59) == "2d 3h"
    assert duration(-5) == "0s"


class Registry:
    """The statistics service, as a counter of who was asked."""

    def __init__(
        self,
        counts: dict[str, int | None] | None = None,
        *,
        refusing: bool = False,
    ) -> None:
        self.counts = counts or {}
        self.refusing = refusing
        self.asked: list[tuple[str, str]] = []

    def __call__(self, ecosystem: str, name: str) -> Downloads:
        self.asked.append((ecosystem, name))
        if self.refusing:
            return Downloads(slow_down=True)
        return Downloads(count=self.counts.get(name))


def test_a_malicious_message_says_how_many_installs_a_week(tmp_path: Path) -> None:
    """ "Malicious" reads differently for a package nobody installs."""

    config, channel, clock = _started(tmp_path, downloads=True)
    _report(config, "r1", "malicious", name="left-pad", version="1.0.0")
    registry = Registry({"left-pad": 1_234_567})

    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)

    [message] = channel.messages
    assert "Weekly installs  1,234,567/week" in message
    assert registry.asked == [("npm", "left-pad")]


def test_a_digest_line_carries_the_count_too(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    _report(config, "s1", "suspicious", name="quiet-pkg")
    registry = Registry({"quiet-pkg": 12})

    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)
    clock.value += 2.0
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)

    assert "`quiet-pkg` `1.0.0` · 12/week" in channel.messages[-1]


def test_a_service_that_does_not_answer_leaves_the_line_out(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True)
    _report(config, "r1", "malicious", name="unknown-pkg")

    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=Registry())

    [message] = channel.messages
    assert "Weekly installs" not in message
    assert "`unknown-pkg`" in message


def test_the_count_is_asked_once_and_reused_until_it_goes_stale(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True)
    registry = Registry({"left-pad": 7})

    _report(config, "r1", "malicious")
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)
    clock.value += 60.0
    _report(config, "r2", "malicious")
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)
    assert registry.asked == [("npm", "left-pad")]

    clock.value += DOWNLOADS_CACHE_SECONDS + 1.0
    _report(config, "r3", "malicious")
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)

    assert registry.asked == [("npm", "left-pad"), ("npm", "left-pad")]


def test_the_deployment_can_turn_the_question_off(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=False)
    _report(config, "r1", "malicious")
    registry = Registry({"left-pad": 7})

    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=registry)

    assert registry.asked == []
    assert "Weekly installs" not in channel.messages[0]


def test_the_package_name_is_escaped_into_the_url() -> None:
    asked: list[str] = []

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"downloads": 5}'

    def opener(request: Any, timeout: float) -> Response:
        asked.append(request.full_url)
        return Response()

    assert fetch_downloads("npm", "@scope/pkg", opener=opener) == Downloads(count=5)
    assert asked == ["https://api.npmjs.org/downloads/point/last-week/@scope/pkg"]


def test_a_refusing_service_never_breaks_a_message() -> None:
    def refuse(code: int) -> Any:
        def opener(request: Any, timeout: float) -> Any:
            raise urllib.error.HTTPError(request.full_url, code, "no", Message(), None)

        return opener

    # 404 is an answer about the package; 429 and 503 are the service saying "stop".
    assert fetch_downloads("pypi", "gone", opener=refuse(404)) == Downloads()
    assert fetch_downloads("pypi", "busy", opener=refuse(429)) == Downloads(slow_down=True)
    assert fetch_downloads("pypi", "down", opener=refuse(503)) == Downloads(slow_down=True)
    assert fetch_downloads("cargo", "anything") == Downloads()


def test_a_service_that_says_stop_is_left_alone_for_a_while(tmp_path: Path) -> None:
    """A refusal is about us asking too fast, so the next packages are not asked."""

    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    for index in range(4):
        _report(config, f"s{index}", "suspicious", ecosystem="pypi", name=f"pkg-{index}")
    registry = Registry(refusing=True)

    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )

    assert len(registry.asked) == 1
    assert "/week" not in channel.messages[-1]

    # Still inside the cooldown: the next pass does not ask either.
    _report(config, "s9", "suspicious", ecosystem="pypi", name="pkg-9")
    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )
    assert len(registry.asked) == 1

    # Once it has passed, the service is asked again.
    clock.value += DOWNLOADS_COOLDOWN_SECONDS
    _report(config, "s10", "suspicious", ecosystem="pypi", name="pkg-10")
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )
    assert len(registry.asked) == 2


def test_a_refusal_is_not_remembered_as_the_package_count(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True)
    _report(config, "r1", "malicious", name="left-pad")
    notify_once(
        config,
        poster=channel,
        now=clock,
        fetch_weekly_downloads=Registry(refusing=True),
        pause=lambda _: None,
    )
    assert "Weekly installs" not in channel.messages[-1]

    # The next pass after the cooldown asks again and gets a count -- a refusal must
    # not have been cached as "this package has no count" for six hours.
    clock.value += DOWNLOADS_COOLDOWN_SECONDS + 1.0
    _report(config, "r2", "malicious", name="left-pad")
    notify_once(
        config,
        poster=channel,
        now=clock,
        fetch_weekly_downloads=Registry({"left-pad": 42}),
        pause=lambda _: None,
    )
    assert "Weekly installs  42/week" in channel.messages[-1]


def test_one_pass_asks_a_bounded_number_of_questions(tmp_path: Path) -> None:
    """A digest of fifty packages must not turn into fifty questions at once."""

    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    for index in range(MAX_DOWNLOADS_PER_PASS + 5):
        _report(config, f"s{index}", "suspicious", name=f"pkg-{index}")
    registry = Registry({f"pkg-{index}": index for index in range(30)})

    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )

    assert len(registry.asked) == MAX_DOWNLOADS_PER_PASS


def test_questions_to_one_service_are_spaced(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    for index in range(3):
        _report(config, f"s{index}", "suspicious", name=f"pkg-{index}")
    waits: list[float] = []

    clock.value += 2.0
    notify_once(
        config,
        poster=channel,
        now=clock,
        fetch_weekly_downloads=Registry({f"pkg-{index}": 1 for index in range(3)}),
        pause=waits.append,
    )

    # Three questions, two gaps between them.
    gap = DOWNLOADS_SPACING_SECONDS["npm"]
    assert waits == [gap, gap]


def test_pypi_is_asked_once_a_pass_and_never_waits_inside_one(tmp_path: Path) -> None:
    """pypistats.org refuses anything asked
    less than ~30 seconds apart. Waiting that long inside a pass would hold up a
    malicious verdict, so the pass asks once and the next pass takes the next one."""

    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    for index in range(4):
        _report(config, f"s{index}", "suspicious", ecosystem="pypi", name=f"pkg-{index}")
    registry = Registry({f"pkg-{index}": index + 1 for index in range(4)})
    waits: list[float] = []

    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=waits.append
    )
    assert len(registry.asked) == 1
    assert waits == []  # nothing slept inside the pass

    _report(config, "s9", "suspicious", ecosystem="pypi", name="pkg-9")
    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=waits.append
    )

    assert len(registry.asked) == 2
    assert waits == []


def test_a_pypi_question_does_not_use_up_the_npm_questions(tmp_path: Path) -> None:
    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=1.0)
    for index in range(3):
        _report(config, f"n{index}", "suspicious", name=f"npm-pkg-{index}")
    for index in range(2):
        _report(config, f"p{index}", "suspicious", ecosystem="pypi", name=f"pypi-pkg-{index}")
    registry = Registry()

    clock.value += 2.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )

    assert [eco for eco, _ in registry.asked].count("npm") == 3
    assert [eco for eco, _ in registry.asked].count("pypi") == 1


def test_a_pypi_name_is_asked_the_way_that_service_spells_it() -> None:
    """PyPI treats "Fink_Client" and "fink-client" as one project; the service knows one."""

    asked: list[str] = []

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"data": {"last_week": 7}}'

    def opener(request: Any, timeout: float) -> Response:
        asked.append(request.full_url)
        return Response()

    assert fetch_downloads("pypi", "Fink_Client", opener=opener) == Downloads(count=7)
    assert asked == ["https://pypistats.org/api/packages/fink-client/recent"]
    # npm names are case-sensitive and are asked as they are.
    fetch_downloads("npm", "Left-Pad", opener=opener)
    assert asked[-1] == "https://api.npmjs.org/downloads/point/last-week/Left-Pad"


def test_an_unknown_package_is_asked_again_sooner_than_a_known_one(tmp_path: Path) -> None:
    """The packages here are new, and a service with no figure today may have one
    tomorrow. A count that was answered is kept longer than a shrug."""

    config, channel, clock = _started(tmp_path, downloads=True)
    _report(config, "r1", "malicious", name="left-pad")
    known = Registry({"left-pad": 12})
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=known)

    _report(config, "r2", "malicious", name="unknown-pkg")
    unknown = Registry()
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=unknown)
    assert len(unknown.asked) == 1

    clock.value += DOWNLOADS_UNKNOWN_CACHE_SECONDS + 1.0
    _report(config, "r3", "malicious", name="unknown-pkg")
    _report(config, "r4", "malicious", name="left-pad")
    again = Registry({"left-pad": 12})
    notify_once(config, poster=channel, now=clock, fetch_weekly_downloads=again)

    # The shrug has expired; the answered count has not (it is kept six hours).
    assert [name for _, name in again.asked] == ["unknown-pkg"]


def test_the_waiting_digest_is_asked_before_it_is_sent(tmp_path: Path) -> None:
    """PyPI takes one question a pass. Asking only when the digest is due meant its
    message carried one count and nothing else"""

    config, channel, clock = _started(tmp_path, downloads=True, digest_every_seconds=600.0)
    for index in range(3):
        _report(config, f"s{index}", "suspicious", ecosystem="pypi", name=f"pkg-{index}")
    registry = Registry({f"pkg-{index}": (index + 1) * 10 for index in range(3)})

    # Three quiet passes while the digest waits: one question each.
    for _ in range(3):
        clock.value += 60.0
        notify_once(
            config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
        )
    assert len(registry.asked) == 3
    assert channel.messages == []  # nothing sent yet

    clock.value += 600.0
    notify_once(
        config, poster=channel, now=clock, fetch_weekly_downloads=registry, pause=lambda _: None
    )

    digest = channel.messages[-1]
    for weekly in ("10/week", "20/week", "30/week"):
        assert weekly in digest
